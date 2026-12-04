package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/webhook"
)

var fixtureNow = time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)

func newTestFixture(t *testing.T, maxEntries int) (*fixture, webhook.Secret) {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	secret := webhook.Secret{
		Version:   "local-v1",
		Key:       []byte(strings.Repeat("k", 32)),
		NotBefore: fixtureNow.Add(-time.Hour),
		NotAfter:  fixtureNow.Add(time.Hour),
	}
	name, err := webhook.ProjectedSecretFileName(secretReference)
	if err != nil {
		t.Fatal(err)
	}
	contents := fmt.Sprintf(
		"%s\n%s\n%s\n%s\n",
		secret.Version,
		secret.NotBefore.Format(time.RFC3339Nano),
		secret.NotAfter.Format(time.RFC3339Nano),
		base64.StdEncoding.EncodeToString(secret.Key),
	)
	if err := os.WriteFile(filepath.Join(directory, name), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	fixture, err := newFixture(directory, maxEntries, func() time.Time { return fixtureNow })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fixture.close)
	return fixture, secret
}

func signedRequest(t *testing.T, eventID string, body []byte, secret webhook.Secret) *http.Request {
	t.Helper()
	headers, err := webhook.Sign(eventID, body, fixtureNow, secret)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "http://"+listenAddress+deliveryPath, bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Webhook-ID", headers.ID)
	request.Header.Set("X-Webhook-Timestamp", headers.Timestamp)
	request.Header.Set("X-Webhook-Signature", headers.Signature)
	return request
}

func TestSignedDeliveryIsObservedWithoutBodyDisclosure(t *testing.T) {
	fixture, secret := newTestFixture(t, maximumEntries)
	body := []byte(`{"tenant_id":"safe-fixture","status":"delivered"}`)
	request := signedRequest(t, "event-0001", body, secret)
	response := httptest.NewRecorder()
	fixture.handler().ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 {
		t.Fatalf("delivery response = %d %q", response.Code, response.Body.String())
	}

	observationRequest := httptest.NewRequest(
		http.MethodGet,
		"http://"+listenAddress+observationPrefix+"event-0001",
		nil,
	)
	observationResponse := httptest.NewRecorder()
	fixture.handler().ServeHTTP(observationResponse, observationRequest)
	if observationResponse.Code != http.StatusOK {
		t.Fatalf("observation response = %d", observationResponse.Code)
	}
	var got receipt
	if err := json.Unmarshal(observationResponse.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	expectedHash := fmt.Sprintf("%x", sha256.Sum256(body))
	if got.EventID != "event-0001" || got.DeliveryCount != 1 || got.BodySHA256 != expectedHash {
		t.Fatalf("observation = %#v", got)
	}
	if bytes.Contains(observationResponse.Body.Bytes(), body) || strings.Contains(observationResponse.Body.String(), "tenant_id") {
		t.Fatal("observation disclosed request body")
	}
}

func TestReplayAndChangedBodyAreRejected(t *testing.T) {
	fixture, secret := newTestFixture(t, maximumEntries)
	body := []byte(`{"status":"delivered"}`)
	first := httptest.NewRecorder()
	fixture.handler().ServeHTTP(first, signedRequest(t, "event-replay", body, secret))
	if first.Code != http.StatusNoContent {
		t.Fatalf("first response = %d", first.Code)
	}

	replay := httptest.NewRecorder()
	fixture.handler().ServeHTTP(replay, signedRequest(t, "event-replay", body, secret))
	if replay.Code != http.StatusConflict {
		t.Fatalf("replay response = %d", replay.Code)
	}

	changed := httptest.NewRecorder()
	fixture.handler().ServeHTTP(changed, signedRequest(t, "event-replay", []byte(`{"status":"failed"}`), secret))
	if changed.Code != http.StatusConflict {
		t.Fatalf("changed-body response = %d", changed.Code)
	}
}

func TestInvalidSignatureAndOversizedBodyFailClosed(t *testing.T) {
	fixture, secret := newTestFixture(t, maximumEntries)
	invalid := signedRequest(t, "event-invalid", []byte(`{"ok":true}`), secret)
	invalid.Header.Set("X-Webhook-Signature", "v1="+strings.Repeat("0", 64))
	invalidResponse := httptest.NewRecorder()
	fixture.handler().ServeHTTP(invalidResponse, invalid)
	if invalidResponse.Code != http.StatusUnauthorized {
		t.Fatalf("invalid signature response = %d", invalidResponse.Code)
	}

	oversized := signedRequest(t, "event-large", []byte(`{"ok":true}`), secret)
	oversized.Body = io.NopCloser(bytes.NewReader(make([]byte, webhook.MaxWebhookBodyBytes+1)))
	oversized.ContentLength = webhook.MaxWebhookBodyBytes + 1
	oversizedResponse := httptest.NewRecorder()
	fixture.handler().ServeHTTP(oversizedResponse, oversized)
	if oversizedResponse.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized response = %d", oversizedResponse.Code)
	}
}

func TestReceiptAndReplayCapacityStayBoundedUnderConcurrency(t *testing.T) {
	fixture, secret := newTestFixture(t, 4)
	handler := fixture.handler()
	var wait sync.WaitGroup
	for index := 0; index < 32; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			eventID := fmt.Sprintf("event-%02d", index)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, signedRequest(t, eventID, []byte(`{"ok":true}`), secret))
			if response.Code != http.StatusNoContent &&
				response.Code != http.StatusInsufficientStorage &&
				response.Code != http.StatusServiceUnavailable {
				t.Errorf("response = %d", response.Code)
			}
		}(index)
	}
	wait.Wait()
	fixture.mu.RLock()
	defer fixture.mu.RUnlock()
	if len(fixture.receipts) > 4 {
		t.Fatalf("receipt count = %d", len(fixture.receipts))
	}
}

func TestWorkerReadinessProbeIsBoundedAndFailClosed(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		status      int
		contentType string
		cache       string
		body        string
		wantError   bool
	}{
		{name: "ready", status: http.StatusOK, contentType: "application/json; charset=utf-8", cache: "no-store", body: `{"status":"ok","service":"pipeline-worker"}`},
		{name: "unavailable", status: http.StatusServiceUnavailable, contentType: "application/json; charset=utf-8", cache: "no-store", body: `{"status":"not_ready"}`, wantError: true},
		{name: "wrong content type", status: http.StatusOK, contentType: "text/plain; charset=utf-8", cache: "no-store", body: `{"status":"ok"}`, wantError: true},
		{name: "cacheable", status: http.StatusOK, contentType: "application/json; charset=utf-8", body: `{"status":"ok"}`, wantError: true},
		{name: "wrong body", status: http.StatusOK, contentType: "application/json; charset=utf-8", cache: "no-store", body: `{"status":"not_ready"}`, wantError: true},
		{name: "oversized", status: http.StatusOK, contentType: "application/json; charset=utf-8", cache: "no-store", body: strings.Repeat("x", maximumProbeBytes+1), wantError: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
				response.Header().Set("Content-Type", test.contentType)
				if test.cache != "" {
					response.Header().Set("Cache-Control", test.cache)
				}
				response.WriteHeader(test.status)
				_, _ = io.WriteString(response, test.body)
			}))
			defer server.Close()
			err := probeWorkerReadiness(server.Client(), server.URL)
			if (err != nil) != test.wantError {
				t.Fatalf("error = %v, wantError = %t", err, test.wantError)
			}
		})
	}
	if err := probeWorkerReadiness(nil, workerReadinessURL); err == nil {
		t.Fatal("nil client was accepted")
	}
}
