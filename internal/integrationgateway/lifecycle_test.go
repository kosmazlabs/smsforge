package integrationgateway

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/app"
	"github.com/kosmazlabs/smsforge/internal/platform/buildinfo"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/platform/service"
)

func TestGatewayServesCanonicalHealthAndShutsDownGracefully(t *testing.T) {
	address := unusedAddress(t)
	lookup := mapLookup(map[string]string{"HTTP_ADDR": address, "SHUTDOWN_TIMEOUT": "2s"})
	loaded, err := config.LoadFrom(service.IntegrationGateway, lookup)
	if err != nil {
		t.Fatalf("LoadFrom() error = %v", err)
	}
	dependencies, err := builder(Ports{}, lookup)(context.Background(), loaded, nil)
	if err != nil {
		t.Fatalf("builder() error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- app.RunWithDependencies(ctx, loaded, buildinfo.Current(service.IntegrationGateway.Name),
			slog.New(slog.NewTextHandler(io.Discard, nil)), dependencies)
	}()

	for _, path := range []string{"/health/live", "/health/ready"} {
		response := getEventually(t, "http://"+address+path)
		_ = response.Body.Close()
		if response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s response = %d", path, response.StatusCode)
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunWithDependencies() error = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("gateway did not shut down")
	}
	if err := dependencies.Close(context.Background()); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}

func unusedAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	return address
}

func getEventually(t *testing.T, endpoint string) *http.Response {
	t.Helper()
	client := &http.Client{Timeout: 250 * time.Millisecond}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		response, err := client.Get(endpoint)
		if err == nil {
			return response
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("endpoint did not become ready: %s", endpoint)
	return nil
}
