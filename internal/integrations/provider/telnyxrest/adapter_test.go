package telnyxrest

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
)

const (
	testProviderID = "telnyx-rest-primary"
	testProfileID  = "4000eba1-a0c0-4563-9925-b25e842a7cb6"
	testMessageID  = "50000000-0000-4000-8000-000000000001"
	testAttemptID  = "60000000-0000-4000-8000-000000000001"
)

var testNow = time.Date(2026, 8, 24, 15, 0, 0, 0, time.UTC)

type secretFixture struct {
	mu       sync.Mutex
	value    string
	err      error
	last     []byte
	ref      string
	readCall int
}

func (fixture *secretFixture) ReadSecret(_ context.Context, reference string) ([]byte, error) {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	fixture.ref = reference
	fixture.readCall++
	if fixture.err != nil {
		return nil, fixture.err
	}
	fixture.last = []byte(fixture.value)
	return fixture.last, nil
}

func (fixture *secretFixture) zeroed() bool {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	for _, value := range fixture.last {
		if value != 0 {
			return false
		}
	}
	return len(fixture.last) > 0
}

type payloadFixture struct {
	payload Payload
	err     error
	calls   int
}

func (fixture *payloadFixture) Resolve(_ context.Context, _ provider.DispatchAttempt) (Payload, error) {
	fixture.calls++
	return fixture.payload, fixture.err
}

func newTLSServerConfig(t *testing.T, handler http.Handler) (Config, *httptest.Server, *secretFixture, *payloadFixture) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	secrets := &secretFixture{value: "KEY_test_1234567890abcdef"}
	payloads := &payloadFixture{payload: Payload{
		To: "+15559876543", From: "SmsBrand", Text: "synthetic contract message",
	}}
	return Config{
		ProviderID: testProviderID, BaseURL: server.URL + "/v2",
		APIKeyRef: "telnyx-api-key", MessagingProfile: testProfileID,
		Capabilities: provider.Capabilities{
			SupportsAlphaSender: true, SupportsConcat: true, ConcatMode: provider.ConcatUDH,
			SupportsUCS2: true, SupportsDLR: true, SupportsMO: true, MaxTPS: 500,
			SupportedCountries: []string{"US"},
			SupportedMessageClasses: []provider.MessageClass{
				provider.ClassCommercial, provider.ClassTransactional, provider.ClassOTP,
			},
		},
		AllowLocalFixture: true, RequestTimeout: 2 * time.Second,
		MaxResponseBytes: 4096, RootCAs: roots, Now: func() time.Time { return testNow },
		Secrets: secrets, Payloads: payloads,
	}, server, secrets, payloads
}

func validMeta(effect bool) core.RequestMeta {
	meta := core.RequestMeta{
		TenantID: "tenant_synthetic", AggregateID: testMessageID,
		RequestHash: core.HashCanonical("telnyx", testMessageID),
	}
	if effect {
		meta.IdempotencyKey = "fixture-fixture-00000001"
	}
	return meta
}

func validAttempt() provider.DispatchAttempt {
	return provider.DispatchAttempt{
		Meta: validMeta(true), DeploymentID: "deployment-primary", DeploymentEpoch: 7,
		MessageID: testMessageID, AttemptID: testAttemptID, RouteID: "route-telnyx-rest",
		ProviderID: testProviderID, DuplicatePolicy: provider.PreferNoDuplicate,
		Message: provider.NormalizedMessage{
			MessageID: testMessageID, Class: provider.ClassTransactional,
			DestinationToken: "destination_token", EncryptedDestinationRef: "cipher_destination_ref",
			EncryptedBodyRef: "cipher_body_ref", Encoding: provider.EncodingGSM7, EncodedUnits: 26,
		},
	}
}

func TestSubmitUsesOfficialShapeAndReturnsCanonicalID(t *testing.T) {
	var calls atomic.Int32
	config, server, secrets, payloads := newTLSServerConfig(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		if request.Method != http.MethodPost || request.URL.Path != "/v2/messages" ||
			request.Header.Get("Authorization") != "Bearer KEY_test_1234567890abcdef" ||
			request.Header.Get("Content-Type") != "application/json" {
			t.Errorf("unexpected request: %s %s headers=%v", request.Method, request.URL.Path, request.Header)
		}
		body, err := io.ReadAll(io.LimitReader(request.Body, 8193))
		if err != nil || len(body) > 8192 {
			t.Fatalf("request body: %v size=%d", err, len(body))
		}
		var value map[string]string
		if err := json.Unmarshal(body, &value); err != nil || value["to"] != "+15559876543" ||
			value["from"] != "SmsBrand" || value["text"] != "synthetic contract message" ||
			value["messaging_profile_id"] != testProfileID || value["encoding"] != "gsm7" {
			t.Errorf("unexpected payload: %s err=%v", body, err)
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"data":{"id":"40385f64-5717-4562-b3fc-2c963f66afa6","to":[{"phone_number":"+15559876543","status":"queued"}],"text":"echo must be erased"}}`)
	}))
	defer server.Close()
	adapter, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	result, err := adapter.Submit(context.Background(), validAttempt())
	if err != nil || result.Outcome != provider.SubmitAccepted ||
		result.ProviderMessageIDRaw != "40385f64-5717-4562-b3fc-2c963f66afa6" ||
		result.ProviderMessageIDNormalized != result.ProviderMessageIDRaw ||
		result.EvidenceRef == "" || calls.Load() != 1 || payloads.calls != 1 {
		t.Fatalf("result=%+v calls=%d payload_calls=%d err=%v", result, calls.Load(), payloads.calls, err)
	}
	if secrets.ref != "telnyx-api-key" || secrets.readCall != 1 || !secrets.zeroed() {
		t.Fatalf("secret lifecycle not bounded: ref=%q calls=%d zeroed=%v", secrets.ref, secrets.readCall, secrets.zeroed())
	}
}

func TestQuoteUsesExactDecimalAndRouteCapabilities(t *testing.T) {
	config, server, _, _ := newTLSServerConfig(t, http.NotFoundHandler())
	defer server.Close()
	adapter, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	request := provider.QuoteRequest{
		Meta: validMeta(false), DeploymentID: "deployment-primary",
		Message: provider.NormalizedMessage{
			MessageID: testMessageID, DestinationToken: "destination_token",
			EncryptedDestinationRef: "cipher_destination_ref", EncryptedBodyRef: "cipher_body_ref",
			Encoding: provider.EncodingGSM7, EncodedUnits: 161,
		},
		Route: provider.Route{
			RouteID: "route-telnyx-rest", ProviderID: testProviderID,
			UnitPrice: core.Money{Amount: "0.012345", Currency: "USD"},
		},
	}
	result, err := adapter.Quote(context.Background(), request)
	if err != nil || result.Segments != 2 || result.Amount.Amount != "0.02469" ||
		result.Amount.Currency != "USD" || result.CapabilitySnapshot == "" ||
		!result.ExpiresAt.Equal(testNow.Add(5*time.Minute)) {
		t.Fatalf("quote=%+v err=%v", result, err)
	}
}

func TestSubmitNeverBlindRetriesAmbiguousOutcomes(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{name: "server-error", status: http.StatusServiceUnavailable, body: `{"errors":[{"detail":"sensitive provider detail"}]}`},
		{name: "malformed-success", status: http.StatusOK, body: `{"data":{"id":"not-a-uuid","text":"sensitive echo"}}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			config, server, _, _ := newTLSServerConfig(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				writer.WriteHeader(test.status)
				_, _ = io.WriteString(writer, test.body)
			}))
			defer server.Close()
			adapter, err := New(config)
			if err != nil {
				t.Fatal(err)
			}
			result, err := adapter.Submit(context.Background(), validAttempt())
			var adapterErr *core.AdapterError
			if !errors.As(err, &adapterErr) || !adapterErr.Ambiguous || adapterErr.Retryable ||
				result.Outcome != provider.SubmitUnknown || result.ReconciliationAfter.IsZero() ||
				result.EvidenceRef == "" || calls.Load() != 1 ||
				strings.Contains(err.Error(), "sensitive") {
				t.Fatalf("result=%+v adapterErr=%+v calls=%d err=%v", result, adapterErr, calls.Load(), err)
			}
		})
	}
}

func TestSubmitMapsRateLimitAndPermanentFailures(t *testing.T) {
	t.Run("rate-limit", func(t *testing.T) {
		config, server, _, _ := newTLSServerConfig(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			writer.Header().Set("Retry-After", "7")
			writer.WriteHeader(http.StatusTooManyRequests)
		}))
		defer server.Close()
		adapter, _ := New(config)
		result, err := adapter.Submit(context.Background(), validAttempt())
		var adapterErr *core.AdapterError
		if !errors.As(err, &adapterErr) || adapterErr.Code != provider.ErrorTemporaryThrottled ||
			!adapterErr.Retryable || adapterErr.RetryAfter != 7*time.Second ||
			result.Outcome != provider.SubmitRetryableFailure || result.RetryAfter != 7*time.Second {
			t.Fatalf("result=%+v err=%+v", result, adapterErr)
		}
	})

	t.Run("authentication", func(t *testing.T) {
		config, server, _, _ := newTLSServerConfig(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			writer.WriteHeader(http.StatusUnauthorized)
		}))
		defer server.Close()
		adapter, _ := New(config)
		result, err := adapter.Submit(context.Background(), validAttempt())
		var adapterErr *core.AdapterError
		if !errors.As(err, &adapterErr) || adapterErr.Code != provider.ErrorAuthenticationFailed ||
			result.Outcome != provider.SubmitRejected {
			t.Fatalf("result=%+v err=%+v", result, adapterErr)
		}
	})
}

func TestCredentialAndPayloadFailuresCreateNoNetworkEffect(t *testing.T) {
	var calls atomic.Int32
	config, server, secrets, payloads := newTLSServerConfig(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		calls.Add(1)
	}))
	defer server.Close()
	secrets.err = errors.New("vault detail must not escape")
	adapter, _ := New(config)
	result, err := adapter.Submit(context.Background(), validAttempt())
	var adapterErr *core.AdapterError
	if !errors.As(err, &adapterErr) || adapterErr.Code != provider.ErrorAuthenticationFailed ||
		result.Outcome != provider.SubmitRejected || calls.Load() != 0 || strings.Contains(err.Error(), "vault") {
		t.Fatalf("credential failure: result=%+v calls=%d err=%v", result, calls.Load(), err)
	}

	secrets.err = nil
	payloads.err = errors.New("decrypt detail must not escape")
	result, err = adapter.Submit(context.Background(), validAttempt())
	if !errors.As(err, &adapterErr) || !adapterErr.Retryable ||
		result.Outcome != provider.SubmitRetryableFailure || calls.Load() != 0 ||
		strings.Contains(err.Error(), "decrypt") {
		t.Fatalf("payload failure: result=%+v calls=%d err=%v", result, calls.Load(), err)
	}
}

func TestRedirectIsNotFollowedAndCannotReceiveAuthorization(t *testing.T) {
	var redirected atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		redirected.Add(1)
	}))
	defer target.Close()
	config, source, _, _ := newTLSServerConfig(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Location", target.URL+"/stolen")
		writer.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer source.Close()
	adapter, _ := New(config)
	result, err := adapter.Submit(context.Background(), validAttempt())
	var adapterErr *core.AdapterError
	if !errors.As(err, &adapterErr) || !adapterErr.Ambiguous ||
		result.Outcome != provider.SubmitUnknown || redirected.Load() != 0 {
		t.Fatalf("redirect escaped: result=%+v redirected=%d err=%v", result, redirected.Load(), err)
	}
}

func TestHealthCapabilitiesAndProviderPayloadParsing(t *testing.T) {
	config, server, _, _ := newTLSServerConfig(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/v2/messaging_profiles/"+testProfileID {
			t.Errorf("unexpected health path %q", request.URL.Path)
		}
		_, _ = io.WriteString(writer, `{"data":{"id":"`+testProfileID+`","v1_secret":"must-be-erased"}}`)
	}))
	defer server.Close()
	adapter, _ := New(config)
	health, err := adapter.Health(context.Background(), provider.HealthRequest{Meta: validMeta(false)})
	if err != nil || health.Status != provider.HealthHealthy || health.AvailableTPS != 500 ||
		health.CircuitState != provider.CircuitClosed {
		t.Fatalf("health=%+v err=%v", health, err)
	}
	capabilities, err := adapter.Capabilities(context.Background(), provider.CapabilitiesRequest{Meta: validMeta(false)})
	if err != nil || !capabilities.SupportsDLR || !capabilities.SupportsMO || capabilities.MaxTPS != 500 {
		t.Fatalf("capabilities=%+v err=%v", capabilities, err)
	}
	capabilities.SupportedCountries[0] = "MUTATED"
	repeated, _ := adapter.Capabilities(context.Background(), provider.CapabilitiesRequest{Meta: validMeta(false)})
	if repeated.SupportedCountries[0] != "US" {
		t.Fatal("capabilities were not defensively cloned")
	}

	delivery, err := adapter.ParseDeliveryReport(context.Background(), provider.RawDelivery{
		Meta: validMeta(false), EventID: "event-finalized-1", ProviderID: testProviderID,
		ProviderMessageIDRaw: "40385f64-5717-4562-b3fc-2c963f66afa6",
		RawStatus:            "delivery_failed", ProviderOccurredAt: testNow, ReceivedAt: testNow.Add(time.Second),
		EvidenceRef: "evidence://telnyx/webhook/synthetic",
	})
	if err != nil || delivery.Status != provider.DeliveryUndelivered ||
		delivery.ProviderMessageIDNormalized != "40385f64-5717-4562-b3fc-2c963f66afa6" {
		t.Fatalf("delivery=%+v err=%v", delivery, err)
	}
	inbound, err := adapter.ParseInbound(context.Background(), provider.RawInbound{
		Meta: validMeta(false), ProviderID: testProviderID, InboundID: "inbound-event-1",
		ShortCode: "15551234567", SourceToken: "source_token", EncryptedSourceRef: "cipher_source",
		EncryptedBodyRef: "cipher_body", RawAction: "STOP", ReceivedAt: testNow,
	})
	if err != nil || inbound.Action != provider.InboundRET {
		t.Fatalf("inbound=%+v err=%v", inbound, err)
	}
}

func TestProductionAndFixtureConfigurationFailsClosed(t *testing.T) {
	secrets := &secretFixture{value: "KEY_test_1234567890abcdef"}
	payloads := &payloadFixture{payload: Payload{To: "+15559876543", From: "Brand", Text: "text"}}
	base := Config{
		ProviderID: testProviderID, BaseURL: officialBaseURL, APIKeyRef: "telnyx-api-key",
		MessagingProfile: testProfileID, Production: true,
		Capabilities: provider.Capabilities{SupportsConcat: true, SupportsUCS2: true},
		Secrets:      secrets, Payloads: payloads,
	}
	if _, err := New(base); err != nil {
		t.Fatalf("official production config rejected: %v", err)
	}
	invalid := []Config{
		func() Config { value := base; value.BaseURL = "http://api.telnyx.com/v2"; return value }(),
		func() Config { value := base; value.BaseURL = "https://example.com/v2"; return value }(),
		func() Config { value := base; value.AllowLocalFixture = true; return value }(),
		func() Config { value := base; value.APIKeyRef = "../secret"; return value }(),
		func() Config { value := base; value.MessagingProfile = "not-a-uuid"; return value }(),
		func() Config { value := base; value.RequestTimeout = 31 * time.Second; return value }(),
		func() Config { value := base; value.MaxResponseBytes = 5 << 20; return value }(),
		func() Config { value := base; value.Capabilities.SupportsTRNLI = true; return value }(),
	}
	for index, config := range invalid {
		if _, err := New(config); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("invalid config %d accepted: %+v err=%v", index, config, err)
		}
	}
}

func TestMultiTenantMessagingProfilesRouteAndFailClosed(t *testing.T) {
	const (
		tenantA  = "a0000000-0000-4000-8000-00000000000a"
		tenantB  = "a0000000-0000-4000-8000-00000000000b"
		tenantC  = "a0000000-0000-4000-8000-00000000000c"
		profileA = "4000eba1-a0c0-4563-9925-b25e842a7cb1"
		profileB = "4000eba1-a0c0-4563-9925-b25e842a7cb2"
	)
	var mu sync.Mutex
	var capturedProfiles []string
	config, server, _, _ := newTLSServerConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req sendRequest
		_ = json.Unmarshal(body, &req)
		mu.Lock()
		capturedProfiles = append(capturedProfiles, req.MessagingProfileID)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":{"id":"40385f64-5717-4562-b3fc-2c963f66afa6","to":[{"phone_number":"+15559876543","status":"queued"}]}}`))
	}))
	defer server.Close()
	config.MessagingProfile = ""
	config.TenantMessagingProfiles = map[string]string{
		tenantA: profileA,
		tenantB: profileB,
	}
	adapter, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	defer adapter.Close()

	attemptA := validAttempt()
	attemptA.Meta.TenantID = tenantA
	if _, err := adapter.Submit(context.Background(), attemptA); err != nil {
		t.Fatalf("tenantA submit err=%v", err)
	}

	attemptB := validAttempt()
	attemptB.Meta.TenantID = tenantB
	if _, err := adapter.Submit(context.Background(), attemptB); err != nil {
		t.Fatalf("tenantB submit err=%v", err)
	}

	attemptC := validAttempt()
	attemptC.Meta.TenantID = tenantC
	resC, err := adapter.Submit(context.Background(), attemptC)
	if err == nil || resC.Outcome != provider.SubmitRejected || resC.CanonicalError != provider.ErrorNoRoute {
		t.Fatalf("unmapped tenantC must fail closed: res=%+v err=%v", resC, err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(capturedProfiles) != 2 || capturedProfiles[0] != profileA || capturedProfiles[1] != profileB {
		t.Fatalf("unexpected messaging profiles: %v", capturedProfiles)
	}
}
