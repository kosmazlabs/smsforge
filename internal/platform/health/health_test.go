package health

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/buildinfo"
)

func TestProbeLifecycle(t *testing.T) {
	t.Parallel()

	probe := New(buildinfo.Info{
		Service:   "control-api",
		Version:   "v1.2.3",
		Commit:    "abc123",
		BuildTime: "2026-08-23T00:00:00Z",
	})
	mux := http.NewServeMux()
	probe.Register(mux)

	assertStatus(t, mux, "/health/live", http.StatusOK, "ok")
	assertStatus(t, mux, "/health/ready", http.StatusServiceUnavailable, "not_ready")

	probe.SetReady(true)
	assertStatus(t, mux, "/health/ready", http.StatusOK, "ok")

	probe.SetReady(false)
	assertStatus(t, mux, "/health/live", http.StatusOK, "ok")
	assertStatus(t, mux, "/health/ready", http.StatusServiceUnavailable, "not_ready")
}

func TestProbeRejectsNonGETAndDisablesCaching(t *testing.T) {
	t.Parallel()

	probe := New(buildinfo.Current("message-api"))
	mux := http.NewServeMux()
	probe.Register(mux)
	request := httptest.NewRequest(http.MethodPost, "/health/live", nil)
	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusMethodNotAllowed)
	}
	if got := recorder.Header().Get("Allow"); got != http.MethodGet {
		t.Fatalf("Allow = %q, want GET", got)
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
}

func TestReadinessCheckReflectsLiveDependencyWithoutLeakingError(t *testing.T) {
	t.Parallel()
	probe := New(buildinfo.Current("pipeline-worker"))
	mux := http.NewServeMux()
	probe.Register(mux)
	probe.SetReady(true)
	dependencyErr := errors.New("broker diagnostic containing a credential")
	if !probe.SetReadinessCheck(func(context.Context) error { return dependencyErr }, time.Second) {
		t.Fatal("valid readiness check rejected")
	}
	request := httptest.NewRequest(http.MethodGet, "/health/ready", nil)
	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusServiceUnavailable || strings.Contains(recorder.Body.String(), "credential") {
		t.Fatalf("readiness response = %d %q", recorder.Code, recorder.Body.String())
	}
	if probe.SetReadinessCheck(nil, time.Second) || probe.SetReadinessCheck(func(context.Context) error { return nil }, 0) {
		t.Fatal("invalid readiness check accepted")
	}
}

func assertStatus(t *testing.T, handler http.Handler, path string, wantCode int, wantStatus string) {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, path, nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)

	if recorder.Code != wantCode {
		t.Fatalf("GET %s status = %d, want %d", path, recorder.Code, wantCode)
	}
	if got := recorder.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Fatalf("GET %s Content-Type = %q", path, got)
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("GET %s Cache-Control = %q, want no-store", path, got)
	}

	var body struct {
		Status    string `json:"status"`
		Service   string `json:"service"`
		Version   string `json:"version"`
		Commit    string `json:"commit"`
		BuildTime string `json:"build_time"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("GET %s response is not JSON: %v", path, err)
	}
	if body.Status != wantStatus {
		t.Fatalf("GET %s status body = %q, want %q", path, body.Status, wantStatus)
	}
	if body.Service == "" || body.Version == "" || body.Commit == "" || body.BuildTime == "" {
		t.Fatalf("GET %s omitted safe build metadata: %#v", path, body)
	}
}
