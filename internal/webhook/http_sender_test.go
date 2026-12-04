package webhook

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTPSenderLocalRealTCPPreservesSignedBytesAndBoundsResponse(t *testing.T) {
	now := time.Date(2026, 8, 24, 13, 0, 0, 0, time.UTC)
	body := []byte(`{"event_id":"customer-event"}`)
	headers, err := Sign("customer-event", body, now, Secret{Version: "v1", Key: []byte(strings.Repeat("k", 32)), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	responseBody := []byte(`{"accepted":true}`)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.URL.Path != "/hook" || request.Header.Get("X-Webhook-ID") != headers.ID ||
			request.Header.Get("X-Webhook-Timestamp") != headers.Timestamp || request.Header.Get("X-Webhook-Signature") != headers.Signature ||
			request.Header.Get("User-Agent") != "sms-platform-webhook/1" {
			t.Errorf("request=%s %s headers=%#v", request.Method, request.URL.Path, request.Header)
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		received, readErr := io.ReadAll(request.Body)
		if readErr != nil || string(received) != string(body) {
			t.Errorf("body=%q err=%v", received, readErr)
		}
		writer.WriteHeader(http.StatusAccepted)
		_, _ = writer.Write(responseBody)
	}))
	defer server.Close()
	parsed, _ := url.Parse(server.URL)
	sender, err := NewHTTPSender(HTTPConfig{
		Environment:    "local",
		AllowedHosts:   []string{parsed.Hostname()},
		AllowLocalHTTP: true,
		Timeout:        time.Second,
		Transport:      server.Client().Transport,
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := sender.Send(context.Background(), OutboundRequest{URL: server.URL + "/hook", Body: body, Headers: headers})
	if err != nil || result.StatusCode != http.StatusAccepted || result.BodyHash != sha256.Sum256(responseBody) {
		t.Fatalf("result=%#v err=%v", result, err)
	}
}

func TestHTTPSenderDeniesRedirectAndOversizedResponse(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"redirect": func(writer http.ResponseWriter, request *http.Request) {
			http.Redirect(writer, request, "/other", http.StatusFound)
		},
		"oversized": func(writer http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(writer, strings.Repeat("x", maxWebhookResponseBytes+1))
		},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(handler)
			defer server.Close()
			parsed, _ := url.Parse(server.URL)
			sender, err := NewHTTPSender(HTTPConfig{
				Environment:    "ci",
				AllowedHosts:   []string{parsed.Hostname()},
				AllowLocalHTTP: true,
				Timeout:        time.Second,
				Transport:      server.Client().Transport,
			})
			if err != nil {
				t.Fatal(err)
			}
			_, err = sender.Send(context.Background(), OutboundRequest{
				URL:     server.URL + "/hook",
				Body:    []byte(`{}`),
				Headers: Headers{ID: "event", Timestamp: "1", Signature: "v1=test"},
			})
			if err == nil {
				t.Fatal("unsafe response was accepted")
			}
		})
	}
}

func TestHTTPSenderProductionConfigurationAndExactURLFailClosed(t *testing.T) {
	transport := &countingTransport{}
	for name, config := range map[string]HTTPConfig{
		"missing-transport": {Environment: "production", AllowedHosts: []string{"callbacks.example.com"}, Timeout: time.Second},
		"local-http-escape": {Environment: "production", AllowedHosts: []string{"callbacks.example.com"}, AllowLocalHTTP: true, Timeout: time.Second, Transport: transport},
		"literal-ip":        {Environment: "production", AllowedHosts: []string{"127.0.0.1"}, Timeout: time.Second, Transport: transport},
		"metadata-ip":       {Environment: "production", AllowedHosts: []string{"169.254.169.254"}, Timeout: time.Second, Transport: transport},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewHTTPSender(config); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("err=%v", err)
			}
		})
	}
	sender, err := NewHTTPSender(HTTPConfig{Environment: "production", AllowedHosts: []string{"callbacks.example.com"}, Timeout: time.Second, Transport: transport})
	if err != nil {
		t.Fatal(err)
	}
	for name, endpoint := range map[string]string{
		"http":       "http://callbacks.example.com/hook",
		"wrong-port": "https://callbacks.example.com:444/hook",
		"query":      "https://callbacks.example.com/hook?redirect=https://evil.example",
		"userinfo":   "https://user@callbacks.example.com/hook",
		"wrong-host": "https://evil.example/hook",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := sender.Send(context.Background(), OutboundRequest{
				URL:     endpoint,
				Body:    []byte(`{}`),
				Headers: Headers{ID: "event", Timestamp: "1", Signature: "v1=test"},
			})
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("err=%v", err)
			}
		})
	}
	if transport.calls.Load() != 0 {
		t.Fatalf("denied URL reached transport: %d", transport.calls.Load())
	}
}

type countingTransport struct{ calls atomic.Int32 }

func (transport *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	transport.calls.Add(1)
	return nil, errors.New("unexpected transport call")
}
