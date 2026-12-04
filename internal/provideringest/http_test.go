package provideringest

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
)

const (
	ingestDeployment = "10000000-0000-4000-8000-000000000001"
	ingestTenantA    = "20000000-0000-4000-8000-000000000001"
	ingestTenantB    = "20000000-0000-4000-8000-000000000002"
	ingestActor      = "30000000-0000-4000-8000-000000000001"
)

type ingestClock struct{ now time.Time }

func (clock ingestClock) Now() time.Time { return clock.now }

type memoryIngestRepository struct {
	mu         sync.Mutex
	deliveries map[string]DeliveryCommand
	inbound    map[string]InboundCommand
	commands   []any
}

func newMemoryIngestRepository() *memoryIngestRepository {
	return &memoryIngestRepository{deliveries: make(map[string]DeliveryCommand), inbound: make(map[string]InboundCommand)}
}

func (repository *memoryIngestRepository) ApplyDelivery(ctx context.Context, command DeliveryCommand) (ApplyResult, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if scope, ok := ctx.Value(requestScopeKey{}).(RequestScope); !ok || scope.TenantID != command.TenantID || !validUUID(scope.RequestID) {
		return ApplyResult{}, ErrInvalidCallback
	}
	repository.commands = append(repository.commands, command)
	if existing, ok := repository.deliveries[command.EventID]; ok {
		if existing.RequestHash != command.RequestHash {
			return ApplyResult{}, ErrConflict
		}
		return ApplyResult{Outcome: OutcomeReplay, ResourceID: command.EventID}, nil
	}
	repository.deliveries[command.EventID] = command
	return ApplyResult{Outcome: OutcomeApplied, ResourceID: command.EventID}, nil
}

func (repository *memoryIngestRepository) ApplyInbound(ctx context.Context, command InboundCommand) (ApplyResult, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if scope, ok := ctx.Value(requestScopeKey{}).(RequestScope); !ok || scope.TenantID != command.TenantID || !validUUID(scope.RequestID) {
		return ApplyResult{}, ErrInvalidCallback
	}
	repository.commands = append(repository.commands, command)
	if existing, ok := repository.inbound[command.ID]; ok {
		if existing.RequestHash != command.RequestHash {
			return ApplyResult{}, ErrConflict
		}
		return ApplyResult{Outcome: OutcomeReplay, ResourceID: command.ID}, nil
	}
	repository.inbound[command.ID] = command
	return ApplyResult{Outcome: OutcomeApplied, ResourceID: command.ID}, nil
}

func TestFixtureHTTPDeliveryReplayAndTenantIsolation(t *testing.T) {
	now := time.Date(2026, 8, 24, 8, 0, 0, 0, time.UTC)
	repository := newMemoryIngestRepository()
	handler := newFixtureHandler(t, now, repository, provider.ScenarioImmediateDelivered)
	body := marshalCallback(t, DeliveryCallback{ProviderEventID: "dlr-event-1", ProviderMessageIDRaw: "12345",
		RawStatus: "DELIVRD", ProviderOccurredAt: now.Add(-time.Second), ReceivedAt: now,
		EvidenceRef: "evidence://fixture/dlr-event-1"})

	first := fixtureRequest(t, handler, DeliveryPath, ingestTenantA, body, "fixture-key")
	replay := fixtureRequest(t, handler, DeliveryPath, ingestTenantA, body, "fixture-key")
	otherTenant := fixtureRequest(t, handler, DeliveryPath, ingestTenantB, body, "fixture-key")
	if first.Code != http.StatusOK || replay.Code != http.StatusOK || otherTenant.Code != http.StatusOK {
		t.Fatalf("status first=%d replay=%d other=%d; bodies=%q %q %q", first.Code, replay.Code, otherTenant.Code, first.Body.String(), replay.Body.String(), otherTenant.Body.String())
	}
	var firstResult, replayResult, otherResult ApplyResult
	decodeResult(t, first, &firstResult)
	decodeResult(t, replay, &replayResult)
	decodeResult(t, otherTenant, &otherResult)
	if firstResult.Outcome != OutcomeApplied || replayResult.Outcome != OutcomeReplay || otherResult.Outcome != OutcomeApplied ||
		firstResult.ResourceID != replayResult.ResourceID || firstResult.ResourceID == otherResult.ResourceID {
		t.Fatalf("first=%#v replay=%#v other=%#v", firstResult, replayResult, otherResult)
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if len(repository.deliveries) != 2 || len(repository.commands) != 3 {
		t.Fatalf("deliveries=%d commands=%d", len(repository.deliveries), len(repository.commands))
	}
}

func TestFixtureHTTPInboundRETUsesReferencesAndStableTenantIdentity(t *testing.T) {
	now := time.Date(2026, 8, 24, 8, 30, 0, 0, time.UTC)
	repository := newMemoryIngestRepository()
	handler := newFixtureHandler(t, now, repository, provider.ScenarioInboundRET)
	body := marshalCallback(t, InboundCallback{ProviderInboundID: "mo-event-1", ShortCode: "12345",
		SourceToken: "source-token-only", EncryptedSourceRef: "enc://fixture/source/one",
		EncryptedBodyRef: "enc://fixture/body/one", RawAction: "RET", ReceivedAt: now})
	response := fixtureRequest(t, handler, InboundPath, ingestTenantA, body, "fixture-key")
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", response.Code, response.Body.String())
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if len(repository.inbound) != 1 {
		t.Fatalf("inbound=%#v", repository.inbound)
	}
	for _, command := range repository.inbound {
		if command.Action != "ret" || command.EncryptedBodyRef != "enc://fixture/body/one" ||
			command.SourceToken == ([32]byte{}) || command.ShortCodeID == "" {
			t.Fatalf("command=%#v", command)
		}
	}
}

func TestHTTPRejectsUnknownFieldsInvalidScopeAndUnknownOutcomeBeforePersistence(t *testing.T) {
	now := time.Date(2026, 8, 24, 9, 0, 0, 0, time.UTC)
	repository := newMemoryIngestRepository()
	handler := newFixtureHandler(t, now, repository, provider.ScenarioImmediateDelivered)
	valid := DeliveryCallback{ProviderEventID: "dlr-event-2", ProviderMessageIDRaw: "67890", RawStatus: "DELIVRD",
		ProviderOccurredAt: now, ReceivedAt: now, EvidenceRef: "evidence://fixture/dlr-event-2"}
	raw := marshalCallback(t, valid)
	unknown := append(bytes.TrimSuffix(raw, []byte("}")), []byte(",\"provider_id\":\"attacker\"}")...)
	for name, testCase := range map[string]struct {
		tenant string
		key    string
		body   []byte
		want   int
	}{
		"unknown-field": {ingestTenantA, "fixture-key", unknown, http.StatusBadRequest},
		"bad-tenant":    {"not-a-uuid", "fixture-key", raw, http.StatusUnauthorized},
		"bad-key":       {ingestTenantA, "wrong-key", raw, http.StatusUnauthorized},
		"unknown-status": {ingestTenantA, "fixture-key", func() []byte {
			invalid := valid
			invalid.RawStatus = "MAYBE"
			return marshalCallback(t, invalid)
		}(), http.StatusUnprocessableEntity},
	} {
		t.Run(name, func(t *testing.T) {
			response := fixtureRequest(t, handler, DeliveryPath, testCase.tenant, testCase.body, testCase.key)
			if response.Code != testCase.want {
				t.Fatalf("status=%d want=%d body=%q", response.Code, testCase.want, response.Body.String())
			}
		})
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if len(repository.commands) != 0 {
		t.Fatalf("invalid requests reached persistence: %#v", repository.commands)
	}
}

func TestHMACAuthenticatorBindsConfiguredTenantAndRejectsReplayWindow(t *testing.T) {
	now := time.Date(2026, 8, 24, 10, 0, 0, 0, time.UTC)
	secret := []byte(strings.Repeat("s", 32))
	authenticator := HMACAuthenticator{TenantID: ingestTenantA, ProviderID: "mock", SecretRef: "vault://provider/callback",
		Secrets: staticCallbackSecret{value: secret}, Tolerance: 5 * time.Minute}
	body := []byte("{\"provider_event_id\":\"dlr-1\"}")
	headers := make(http.Header)
	timestamp := strconv.FormatInt(now.Unix(), 10)
	headers.Set("X-Provider-Timestamp", timestamp)
	headers.Set("X-Provider-Signature", callbackSignature(secret, timestamp, CallbackDelivery, body))
	headers.Set("X-Provider-Fixture-Tenant", ingestTenantB)
	principal, err := authenticator.Authenticate(context.Background(), CallbackDelivery, headers, body, now)
	if err != nil || principal.TenantID != ingestTenantA || principal.ProviderID != "mock" {
		t.Fatalf("principal=%#v err=%v", principal, err)
	}
	if _, err := authenticator.Authenticate(context.Background(), CallbackDelivery, headers, body, now.Add(6*time.Minute)); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("stale signature err=%v", err)
	}
	headers.Set("X-Provider-Signature", "v1="+strings.Repeat("0", 64))
	if _, err := authenticator.Authenticate(context.Background(), CallbackDelivery, headers, body, now); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("invalid signature err=%v", err)
	}
}

func TestClassifyProviderParseErrorFailsClosedAndSeparatesSemanticErrors(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want error
	}{
		{name: "nil", want: nil},
		{name: "untyped", err: errors.New("provider response contained a secret"), want: ErrUnavailable},
		{name: "malformed", err: core.NewAdapterError(core.CodeMalformedResponse, core.ErrorMalformed), want: ErrInvalidProviderSemantics},
		{name: "permanent", err: core.NewAdapterError(core.CodePermanentRejection, core.ErrorPermanent), want: ErrInvalidProviderSemantics},
		{name: "validation", err: core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation), want: ErrInvalidCallback},
		{name: "transient", err: core.NewAdapterError(core.CodeTemporaryUnavailable, core.ErrorTransient), want: ErrUnavailable},
		{name: "timeout", err: core.NewAdapterError(core.CodeTimeout, core.ErrorTimeout), want: ErrUnavailable},
		{name: "rate-limit", err: core.NewAdapterError(core.CodeRateLimited, core.ErrorRateLimit), want: ErrUnavailable},
		{name: "security", err: core.NewAdapterError(core.CodeSecurityFence, core.ErrorSecurity), want: ErrUnavailable},
		{name: "unknown-kind", err: core.NewAdapterError(core.CodeOutcomeUnknown, core.ErrorAmbiguous), want: ErrUnavailable},
		{name: "empty-code", err: core.NewAdapterError("", core.ErrorMalformed), want: ErrUnavailable},
		{name: "unsafe-code", err: core.NewAdapterError("bad code", core.ErrorPermanent), want: ErrUnavailable},
	}

	retryable := core.NewAdapterError(core.CodeMalformedResponse, core.ErrorMalformed)
	retryable.Retryable = true
	tests = append(tests, struct {
		name string
		err  error
		want error
	}{name: "retryable-malformed", err: retryable, want: ErrUnavailable})

	ambiguous := core.NewAdapterError(core.CodePermanentRejection, core.ErrorPermanent)
	ambiguous.Ambiguous = true
	tests = append(tests, struct {
		name string
		err  error
		want error
	}{name: "ambiguous-permanent", err: ambiguous, want: ErrUnavailable})

	committed := core.NewAdapterError(core.CodePermanentRejection, core.ErrorPermanent)
	committed.Committed = true
	tests = append(tests, struct {
		name string
		err  error
		want error
	}{name: "committed-permanent", err: committed, want: ErrUnavailable})

	retryAfter := core.NewAdapterError(core.CodePermanentRejection, core.ErrorPermanent)
	retryAfter.RetryAfter = time.Second
	tests = append(tests, struct {
		name string
		err  error
		want error
	}{name: "retry-after-permanent", err: retryAfter, want: ErrUnavailable})

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			actual := classifyProviderParseError(test.err)
			if test.want == nil {
				if actual != nil {
					t.Fatalf("error=%v want nil", actual)
				}
				return
			}
			if !errors.Is(actual, test.want) {
				t.Fatalf("error=%v want=%v", actual, test.want)
			}
		})
	}
}

type staticCallbackSecret struct{ value []byte }

func (provider staticCallbackSecret) ReadSecret(context.Context, string) ([]byte, error) {
	return append([]byte(nil), provider.value...), nil
}

func callbackSignature(secret []byte, timestamp string, kind CallbackKind, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte{'.'})
	_, _ = mac.Write([]byte(kind))
	_, _ = mac.Write([]byte{'.'})
	_, _ = mac.Write(body)
	return "v1=" + hex.EncodeToString(mac.Sum(nil))
}

func newFixtureHandler(t *testing.T, now time.Time, repository Repository, scenario string) *Handler {
	t.Helper()
	adapter, err := provider.NewMockProvider(provider.MockConfig{Scenario: core.ScenarioConfig{Environment: core.EnvironmentTest,
		ScenarioID: scenario, Clock: core.NewManualClock(now), IDs: core.NewCounterIDSource("provider-ingest-" + scenario)}, CurrentDeploymentEpoch: 7})
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(ingestDeployment, "mock", adapter, repository, ingestClock{now})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewHandler(service, FixtureAuthenticator{Environment: "local", ProviderID: "mock", Key: "fixture-key"}, ingestActor, ingestClock{now})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func fixtureRequest(t *testing.T, handler http.Handler, path, tenant string, body []byte, key string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Provider-Fixture-Key", key)
	request.Header.Set("X-Provider-Fixture-Tenant", tenant)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func marshalCallback(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func decodeResult(t *testing.T, response *httptest.ResponseRecorder, target *ApplyResult) {
	t.Helper()
	if err := json.Unmarshal(response.Body.Bytes(), target); err != nil {
		t.Fatal(err)
	}
}
