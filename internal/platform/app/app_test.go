package app

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/buildinfo"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/platform/service"
)

type integritySource struct {
	value config.RuntimeIntegrity
	err   error
}

func (source integritySource) Current(context.Context) (config.RuntimeIntegrity, error) {
	return source.value, source.err
}

func TestRuntimeIntegrityEvidenceIsMandatoryAndExactInProduction(t *testing.T) {
	t.Parallel()
	loaded := config.Config{
		Environment:                  EnvironmentProductionPrimaryForTest,
		ExpectedMigrationVersion:     "20260823003200",
		ExpectedRLSMigrationChecksum: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}
	if err := verifyRuntimeIntegrity(context.Background(), loaded, nil); !errors.Is(err, ErrRuntimeIntegrityUnavailable) {
		t.Fatalf("missing source did not fail closed: %v", err)
	}
	matching := config.RuntimeIntegrity{
		AppliedMigrationVersion: loaded.ExpectedMigrationVersion,
		RLSMigrationChecksum:    loaded.ExpectedRLSMigrationChecksum,
	}
	if err := verifyRuntimeIntegrity(context.Background(), loaded, integritySource{value: matching}); err != nil {
		t.Fatalf("matching evidence rejected: %v", err)
	}
	mismatch := matching
	mismatch.AppliedMigrationVersion = "20260823003100"
	if err := verifyRuntimeIntegrity(context.Background(), loaded, integritySource{value: mismatch}); err == nil {
		t.Fatal("migration mismatch was accepted")
	}
	if err := verifyRuntimeIntegrity(context.Background(), loaded, integritySource{err: errors.New("database unavailable")}); !errors.Is(err, ErrRuntimeIntegrityUnavailable) {
		t.Fatalf("source error did not fail closed: %v", err)
	}
}

func TestLocalDoesNotRequireProductionIntegritySource(t *testing.T) {
	t.Parallel()
	if err := verifyRuntimeIntegrity(context.Background(), config.Config{Environment: config.EnvironmentLocal}, nil); err != nil {
		t.Fatalf("local source unexpectedly required: %v", err)
	}
}

func TestRunWithDependenciesServesApplicationAndOwnsWorkloadLifecycle(t *testing.T) {
	t.Parallel()
	loaded := localConfigAt(t, unusedAddress(t))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	workloadStarted := make(chan struct{})
	workloadStopped := make(chan struct{})
	var dependencyHealthy atomic.Bool
	dependencyHealthy.Store(true)
	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/v1/test" {
			http.NotFound(writer, request)
			return
		}
		writer.Header().Set("X-Application-Handler", "true")
		writer.WriteHeader(http.StatusNoContent)
	})
	dependencies := Dependencies{
		Handler: handler,
		Ready: func(context.Context) error {
			if !dependencyHealthy.Load() {
				return errors.New("synthetic dependency outage")
			}
			return nil
		},
		Workload: WorkloadFunc(func(ctx context.Context) error {
			close(workloadStarted)
			<-ctx.Done()
			close(workloadStopped)
			return ctx.Err()
		}),
	}
	done := make(chan error, 1)
	go func() {
		done <- RunWithDependencies(
			ctx, loaded, buildinfo.Current(service.ControlAPI.Name), discardLogger(), dependencies,
		)
	}()

	waitSignal(t, workloadStarted, "workload start")
	applicationResponse := getEventually(t, "http://"+loaded.HTTPAddress+"/v1/test")
	defer applicationResponse.Body.Close()
	if applicationResponse.StatusCode != http.StatusNoContent ||
		applicationResponse.Header.Get("X-Application-Handler") != "true" {
		t.Fatalf("application handler response = %d, marker %q", applicationResponse.StatusCode,
			applicationResponse.Header.Get("X-Application-Handler"))
	}
	healthResponse := getEventually(t, "http://"+loaded.HTTPAddress+"/health/ready")
	defer healthResponse.Body.Close()
	if healthResponse.StatusCode != http.StatusOK ||
		healthResponse.Header.Get("X-Application-Handler") != "" {
		t.Fatalf("canonical health route was shadowed: status=%d marker=%q",
			healthResponse.StatusCode, healthResponse.Header.Get("X-Application-Handler"))
	}
	dependencyHealthy.Store(false)
	unreadyResponse := getEventually(t, "http://"+loaded.HTTPAddress+"/health/ready")
	defer unreadyResponse.Body.Close()
	if unreadyResponse.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("live dependency outage readiness status = %d", unreadyResponse.StatusCode)
	}

	cancel()
	waitSignal(t, workloadStopped, "workload stop")
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("graceful RunWithDependencies() error = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunWithDependencies did not stop")
	}
}

func TestReadinessFailurePreventsListenerAndWorkloadStart(t *testing.T) {
	t.Parallel()
	address := unusedAddress(t)
	loaded := localConfigAt(t, address)
	readyErr := errors.New("synthetic dependency failure")
	workloadStarted := false
	err := RunWithDependencies(
		context.Background(), loaded, buildinfo.Current(service.ControlAPI.Name), discardLogger(),
		Dependencies{
			Ready: func(context.Context) error { return readyErr },
			Workload: WorkloadFunc(func(context.Context) error {
				workloadStarted = true
				return nil
			}),
		},
	)
	if !errors.Is(err, ErrDependencyUnavailable) || !errors.Is(err, readyErr) {
		t.Fatalf("readiness failure = %v", err)
	}
	if workloadStarted {
		t.Fatal("workload started before readiness passed")
	}
	listener, listenErr := net.Listen("tcp", address)
	if listenErr != nil {
		t.Fatalf("readiness failure opened listener: %v", listenErr)
	}
	_ = listener.Close()
}

func TestUnexpectedWorkloadCompletionFailsProcess(t *testing.T) {
	t.Parallel()
	loaded := localConfigAt(t, unusedAddress(t))
	err := RunWithDependencies(
		context.Background(), loaded, buildinfo.Current(service.ControlAPI.Name), discardLogger(),
		Dependencies{Workload: WorkloadFunc(func(context.Context) error { return nil })},
	)
	if !errors.Is(err, ErrWorkloadStopped) {
		t.Fatalf("unexpected workload completion = %v", err)
	}
}

func localConfigAt(t *testing.T, address string) config.Config {
	t.Helper()
	loaded, err := config.LoadFrom(service.ControlAPI, func(key string) (string, bool) {
		switch key {
		case "HTTP_ADDR":
			return address, true
		case "SHUTDOWN_TIMEOUT":
			return "2s", true
		default:
			return "", false
		}
	})
	if err != nil {
		t.Fatalf("local config: %v", err)
	}
	return loaded
}

func unusedAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve test address: %v", err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatalf("release test address: %v", err)
	}
	return address
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func waitSignal(t *testing.T, signal <-chan struct{}, name string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for %s", name)
	}
}

func getEventually(t *testing.T, endpoint string) *http.Response {
	t.Helper()
	client := &http.Client{Timeout: 200 * time.Millisecond}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		response, err := client.Get(endpoint)
		if err == nil {
			return response
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("HTTP endpoint did not become ready: %s", endpoint)
	return nil
}

const EnvironmentProductionPrimaryForTest = config.EnvironmentProductionPrimary
