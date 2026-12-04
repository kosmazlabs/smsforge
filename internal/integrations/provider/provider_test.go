package provider

import (
	"context"
	"errors"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

var testNow = time.Date(2026, 8, 23, 7, 0, 0, 0, time.UTC)

func TestPAD01To03DeterministicQuoteBoundaries(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		encoding Encoding
		units    uint32
		segments uint32
	}{
		{"PAD-01 GSM7 single", EncodingGSM7, 160, 1},
		{"PAD-01 GSM7 multipart", EncodingGSM7, 161, 2},
		{"PAD-02 Turkish NLI single", EncodingGSM7TR, 155, 1},
		{"PAD-02 Turkish NLI multipart", EncodingGSM7TR, 156, 2},
		{"PAD-03 UCS2 single", EncodingUCS2, 70, 1},
		{"PAD-03 UCS2 multipart", EncodingUCS2, 71, 2},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mock := newMock(t, ScenarioRouteSpecific)
			request := quoteRequest(test.encoding, test.units)
			result, err := mock.Quote(context.Background(), request)
			if err != nil {
				t.Fatal(err)
			}
			if result.Segments != test.segments || result.Amount.Amount != map[uint32]string{1: "0.012345", 2: "0.02469"}[test.segments] {
				t.Fatalf("unexpected quote: %#v", result)
			}
			repeated, err := mock.Quote(context.Background(), request)
			if err != nil || repeated.QuoteID != result.QuoteID || repeated.CapabilitySnapshot != result.CapabilitySnapshot {
				t.Fatalf("quote was not deterministic: first=%#v repeated=%#v err=%v", result, repeated, err)
			}
		})
	}
}

func TestRouteSuffixChangesBoundaryExactly(t *testing.T) {
	t.Parallel()
	mock := newMock(t, ScenarioRouteSpecific)
	request := quoteRequest(EncodingGSM7, 155)
	request.Route.Capabilities.SuffixReservedUnits = 5
	result, err := mock.Quote(context.Background(), request)
	if err != nil || result.Segments != 1 {
		t.Fatalf("155 units with suffix should fit: %#v %v", result, err)
	}
	request.Message.EncodedUnits = 156
	request.Meta.RequestHash = core.HashCanonical("quote", "156")
	result, err = mock.Quote(context.Background(), request)
	if err != nil || result.Segments != 2 {
		t.Fatalf("156 units with suffix should split: %#v %v", result, err)
	}
}

func TestPAD04SuccessfulSubmitAndStableID(t *testing.T) {
	t.Parallel()
	mock := newMock(t, ScenarioImmediateDelivered)
	attempt := dispatchAttempt("attempt-pad04", "idem-pad04", "payload")
	first, err := mock.Submit(context.Background(), attempt)
	if err != nil || first.Outcome != SubmitAccepted || first.ProviderMessageIDRaw == "" || first.ProviderMessageIDNormalized == "" || !first.AcceptedAt.Equal(testNow) {
		t.Fatalf("unexpected first submit: %#v %v", first, err)
	}
	second, err := mock.Submit(context.Background(), attempt)
	if err != nil || second != first {
		t.Fatalf("idempotent submit changed: first=%#v second=%#v err=%v", first, second, err)
	}
	conflict := attempt
	conflict.Meta.RequestHash = core.HashCanonical("different payload")
	_, err = mock.Submit(context.Background(), conflict)
	assertAdapterError(t, err, core.CodeIdempotencyConflict, core.ErrorConflict)
}

func TestPAD05PermanentRejection(t *testing.T) {
	t.Parallel()
	mock := newMock(t, ScenarioRejected)
	result, err := mock.Submit(context.Background(), dispatchAttempt("attempt-pad05", "idem-pad05", "payload"))
	assertAdapterError(t, err, ErrorPermanentContentRejected, core.ErrorPermanent)
	if result.Outcome != SubmitRejected || result.CanonicalError != ErrorPermanentContentRejected {
		t.Fatalf("rejection was not canonical: %#v", result)
	}
}

func TestPAD06ThrottleAndQueueFull(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		scenario string
		code     string
	}{
		{ScenarioThrottled, ErrorTemporaryThrottled},
		{ScenarioQueueFull, ErrorTemporaryQueueFull},
	} {
		t.Run(test.scenario, func(t *testing.T) {
			mock := newMock(t, test.scenario)
			result, err := mock.Submit(context.Background(), dispatchAttempt("attempt-"+test.scenario, "idem-"+test.scenario, "payload"))
			adapterErr := assertAdapterError(t, err, test.code, map[string]core.ErrorKind{
				ScenarioThrottled: core.ErrorRateLimit, ScenarioQueueFull: core.ErrorTransient}[test.scenario])
			if !adapterErr.Retryable || adapterErr.RetryAfter <= 0 || result.Outcome != SubmitRetryableFailure {
				t.Fatalf("retry classification missing: result=%#v error=%#v", result, adapterErr)
			}
		})
	}
}

func TestPAD07ConnectionLostIsAmbiguous(t *testing.T) {
	t.Parallel()
	mock := newMock(t, ScenarioBindDropBeforeSubmitResponse)
	result, err := mock.Submit(context.Background(), dispatchAttempt("attempt-pad07", "idem-pad07", "payload"))
	adapterErr := assertAdapterError(t, err, ErrorTemporaryConnectionLost, core.ErrorAmbiguous)
	if !adapterErr.Ambiguous || adapterErr.Retryable || result.Outcome != SubmitUnknown || result.ReconciliationAfter.IsZero() {
		t.Fatalf("ambiguous result authorised unsafe retry: result=%#v error=%#v", result, adapterErr)
	}
}

func TestPAD08DecimalSubmitHexDLRMatches(t *testing.T) {
	t.Parallel()
	mock := newMock(t, ScenarioDecimalSubmitHexDLRID)
	attempt := dispatchAttempt("attempt-pad08", "idem-pad08", "payload")
	submit, err := mock.Submit(context.Background(), attempt)
	if err != nil {
		t.Fatal(err)
	}
	fixtures, err := mock.DeliveryFixtures(attempt.AttemptID)
	if err != nil || len(fixtures) != 1 || fixtures[0].ProviderMessageIDRaw[:2] != "0x" {
		t.Fatalf("unexpected hex fixture: %#v %v", fixtures, err)
	}
	delivery, err := mock.ParseDeliveryReport(context.Background(), fixtures[0])
	if err != nil || delivery.ProviderMessageIDNormalized != submit.ProviderMessageIDNormalized {
		t.Fatalf("hex DLR did not match decimal submit: submit=%#v dlr=%#v err=%v", submit, delivery, err)
	}
}

func TestMockProviderBindsConfiguredProviderIdentity(t *testing.T) {
	t.Parallel()
	mock, err := NewMockProvider(MockConfig{
		ProviderID: "fixture_provider",
		Scenario: core.ScenarioConfig{
			Environment: core.EnvironmentLocal, ScenarioID: ScenarioImmediateDelivered,
			Clock: core.NewManualClock(testNow), IDs: core.NewCounterIDSource("provider-identity"),
		},
		CurrentDeploymentEpoch: 7,
	})
	if err != nil {
		t.Fatal(err)
	}
	attempt := dispatchAttempt("attempt-provider-identity", "idem-provider-identity", "payload")
	attempt.ProviderID = "other"
	_, err = mock.Submit(context.Background(), attempt)
	assertAdapterError(t, err, core.CodeInvalidRequest, core.ErrorValidation)

	attempt.ProviderID = "fixture_provider"
	if _, err := mock.Submit(context.Background(), attempt); err != nil {
		t.Fatal(err)
	}
	fixtures, err := mock.DeliveryFixtures(attempt.AttemptID)
	if err != nil || len(fixtures) != 1 || fixtures[0].ProviderID != "fixture_provider" {
		t.Fatalf("fixtures=%#v err=%v", fixtures, err)
	}
	wrong := fixtures[0]
	wrong.ProviderID = "other"
	_, err = mock.ParseDeliveryReport(context.Background(), wrong)
	assertAdapterError(t, err, core.CodeMalformedResponse, core.ErrorMalformed)

	_, err = NewMockProvider(MockConfig{
		ProviderID: "invalid provider",
		Scenario: core.ScenarioConfig{
			Environment: core.EnvironmentLocal, ScenarioID: ScenarioImmediateDelivered,
			Clock: core.NewManualClock(testNow), IDs: core.NewCounterIDSource("provider-invalid-identity"),
		},
		CurrentDeploymentEpoch: 7,
	})
	if err == nil {
		t.Fatal("invalid provider identity was accepted")
	}
}

func TestPAD09DuplicateAndLateDLRFixtures(t *testing.T) {
	t.Parallel()
	duplicate := newMock(t, ScenarioDuplicateDLR)
	attempt := dispatchAttempt("attempt-pad09-duplicate", "idem-pad09-duplicate", "payload")
	if _, err := duplicate.Submit(context.Background(), attempt); err != nil {
		t.Fatal(err)
	}
	fixtures, err := duplicate.DeliveryFixtures(attempt.AttemptID)
	if err != nil || len(fixtures) != 2 || fixtures[0] != fixtures[1] {
		t.Fatalf("duplicate DLR identity changed: %#v %v", fixtures, err)
	}
	for _, fixture := range fixtures {
		if _, err := duplicate.ParseDeliveryReport(context.Background(), fixture); err != nil {
			t.Fatal(err)
		}
	}
	if records := duplicate.Records(); records[0].CallbackCount != 2 {
		t.Fatalf("callback trace count was not updated: %#v", records)
	}

	late := newMock(t, ScenarioLateDLR)
	lateAttempt := dispatchAttempt("attempt-pad09-late", "idem-pad09-late", "payload")
	if _, err := late.Submit(context.Background(), lateAttempt); err != nil {
		t.Fatal(err)
	}
	lateFixtures, err := late.DeliveryFixtures(lateAttempt.AttemptID)
	if err != nil || len(lateFixtures) != 1 || lateFixtures[0].ProviderOccurredAt.Sub(testNow) != 25*time.Hour {
		t.Fatalf("late DLR timing is wrong: %#v %v", lateFixtures, err)
	}
}

func TestPAD10NoDLR(t *testing.T) {
	t.Parallel()
	mock := newMock(t, ScenarioNoDLR)
	attempt := dispatchAttempt("attempt-pad10", "idem-pad10", "payload")
	if _, err := mock.Submit(context.Background(), attempt); err != nil {
		t.Fatal(err)
	}
	fixtures, err := mock.DeliveryFixtures(attempt.AttemptID)
	if err != nil || len(fixtures) != 0 {
		t.Fatalf("no-DLR scenario emitted a callback: %#v %v", fixtures, err)
	}
}

func TestPAD11InboundRETUsesReferencesOnly(t *testing.T) {
	t.Parallel()
	mock := newMock(t, ScenarioInboundRET)
	fixtures, err := mock.InboundFixtures("tenant_synthetic")
	if err != nil || len(fixtures) != 1 {
		t.Fatalf("unexpected inbound fixtures: %#v %v", fixtures, err)
	}
	inbound, err := mock.ParseInbound(context.Background(), fixtures[0])
	if err != nil || inbound.Action != InboundRET || inbound.EncryptedBodyRef == "" || inbound.SourceToken == "" {
		t.Fatalf("RET was not normalized safely: %#v %v", inbound, err)
	}
}

func TestPAD12StaleEpochPreventsEffect(t *testing.T) {
	t.Parallel()
	mock := newMock(t, ScenarioStaleDeploymentEpoch)
	attempt := dispatchAttempt("attempt-pad12", "idem-pad12", "payload")
	result, err := mock.Submit(context.Background(), attempt)
	assertAdapterError(t, err, core.CodeSecurityFence, core.ErrorSecurity)
	if result.Outcome != SubmitRejected {
		t.Fatalf("stale epoch was not rejected: %#v", result)
	}
	if _, err := mock.DeliveryFixtures(attempt.AttemptID); err == nil {
		t.Fatal("stale epoch created an external effect")
	}
}

func TestPAD13CredentialFailureDoesNotExposeSecret(t *testing.T) {
	t.Parallel()
	mock := newMock(t, ScenarioCredentialAbsent)
	_, err := mock.Submit(context.Background(), dispatchAttempt("attempt-pad13", "idem-pad13", "payload"))
	assertAdapterError(t, err, ErrorAuthenticationFailed, core.ErrorPermanent)
	if err.Error() != "integration adapter: AUTHENTICATION_FAILED" {
		t.Fatalf("error contains unexpected detail: %q", err)
	}
	health, err := mock.Health(context.Background(), healthRequest("pad13"))
	if err != nil || health.Status != HealthUnhealthy || health.CircuitState != CircuitOpen || health.AvailableTPS != 0 {
		t.Fatalf("credential health did not fail closed: %#v %v", health, err)
	}
}

func TestPAD14MalformedPayloadIsQuarantined(t *testing.T) {
	t.Parallel()
	mock := newMock(t, ScenarioImmediateDelivered)
	raw := RawDelivery{Meta: nonEffectMeta("pad14"), EventID: "event", ProviderID: "mock",
		ProviderMessageIDRaw: "not-an-id", RawStatus: "MAYBE", ProviderOccurredAt: testNow,
		ReceivedAt: testNow, EvidenceRef: "evidence_token"}
	_, err := mock.ParseDeliveryReport(context.Background(), raw)
	assertAdapterError(t, err, core.CodeMalformedResponse, core.ErrorMalformed)
	if records := mock.Records(); len(records) != 1 || records[0].Outcome != "quarantined" {
		t.Fatalf("malformed payload was not quarantined: %#v", records)
	}
}

func TestPAD15RestartReusesPersistedSemanticResult(t *testing.T) {
	t.Parallel()
	mock := newMock(t, ScenarioCancelRestart)
	attempt := dispatchAttempt("attempt-pad15", "idem-pad15", "payload")
	first, err := mock.Submit(context.Background(), attempt)
	if err != nil {
		t.Fatal(err)
	}
	second, err := mock.Submit(context.Background(), attempt)
	if err != nil || first != second {
		t.Fatalf("restart replay created a different effect: first=%#v second=%#v err=%v", first, second, err)
	}
	fixtures, err := mock.DeliveryFixtures(attempt.AttemptID)
	if err != nil || len(fixtures) != 1 {
		t.Fatalf("persisted attempt could not reconcile: %#v %v", fixtures, err)
	}
}

func TestAfterCommitTimeoutReplaysCommittedSubmit(t *testing.T) {
	t.Parallel()
	mock := newMock(t, ScenarioTimeoutAfterCommit)
	attempt := dispatchAttempt("attempt-timeout", "idem-timeout", "payload")
	first, err := mock.Submit(context.Background(), attempt)
	adapterErr := assertAdapterError(t, err, core.CodeOutcomeUnknown, core.ErrorAmbiguous)
	if !adapterErr.Committed || first.Outcome != SubmitAccepted {
		t.Fatalf("after-commit timeout lost effect: %#v %#v", first, adapterErr)
	}
	second, err := mock.Submit(context.Background(), attempt)
	if err != nil || second != first {
		t.Fatalf("reconciliation replay did not expose committed result: %#v %v", second, err)
	}
}

func TestCancelledContextIsTypedAndHasNoEffect(t *testing.T) {
	t.Parallel()
	mock := newMock(t, ScenarioImmediateDelivered)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	attempt := dispatchAttempt("attempt-cancelled", "idem-cancelled", "payload")
	_, err := mock.Submit(ctx, attempt)
	assertAdapterError(t, err, core.CodeTimeout, core.ErrorTimeout)
	if _, err := mock.DeliveryFixtures(attempt.AttemptID); err == nil {
		t.Fatal("cancelled context created an effect")
	}
}

func newMock(t *testing.T, scenario string) *MockProvider {
	t.Helper()
	mock, err := NewMockProvider(MockConfig{Scenario: core.ScenarioConfig{Environment: core.EnvironmentTest,
		ScenarioID: scenario, Clock: core.NewManualClock(testNow), IDs: core.NewCounterIDSource("provider-" + scenario)},
		CurrentDeploymentEpoch: 7, Capabilities: Capabilities{SupportsAlphaSender: true,
			SupportsConcat: true, ConcatMode: ConcatUDH, SupportsUCS2: true, SupportsTRNLI: true,
			SupportsDLR: true, SupportsMO: true, MaxTPS: 1000, SupportedCountries: []string{"TR"},
			SupportedMessageClasses: []MessageClass{ClassCommercial, ClassTransactional, ClassOTP}}})
	if err != nil {
		t.Fatal(err)
	}
	return mock
}

func quoteRequest(encoding Encoding, units uint32) QuoteRequest {
	return QuoteRequest{Meta: core.RequestMeta{TenantID: "tenant_synthetic", AggregateID: "message_quote",
		RequestHash: core.HashCanonical("quote", string(encoding), uintString(units))}, DeploymentID: "deployment_synthetic",
		Message: NormalizedMessage{MessageID: "message_quote", Class: ClassCommercial,
			DestinationToken: "msisdn_token", EncryptedDestinationRef: "cipher_destination",
			EncryptedBodyRef: "cipher_body", Encoding: encoding, EncodedUnits: units},
		Route: Route{RouteID: "route_mock", ProviderID: "mock", CountryCode: "TR",
			UnitPrice: core.Money{Amount: "0.012345", Currency: "TRY"},
			Capabilities: Capabilities{SupportsConcat: true, ConcatMode: ConcatUDH, SupportsUCS2: true,
				SupportsTRNLI: true, SupportsDLR: true, SupportsMO: true}}}
}

func dispatchAttempt(attemptID, key, payload string) DispatchAttempt {
	return DispatchAttempt{Meta: core.RequestMeta{TenantID: "tenant_synthetic", AggregateID: attemptID,
		IdempotencyKey: key, RequestHash: core.HashCanonical(attemptID, payload)},
		DeploymentID: "deployment_synthetic", DeploymentEpoch: 7, MessageID: "message_synthetic",
		AttemptID: attemptID, RouteID: "route_mock", ProviderID: "mock", DuplicatePolicy: PreferNoDuplicate,
		Message: NormalizedMessage{MessageID: "message_synthetic", Class: ClassCommercial,
			DestinationToken: "msisdn_token", EncryptedDestinationRef: "cipher_destination",
			EncryptedBodyRef: "cipher_body", Encoding: EncodingGSM7, EncodedUnits: 20}}
}

func nonEffectMeta(aggregate string) core.RequestMeta {
	return core.RequestMeta{TenantID: "tenant_synthetic", AggregateID: aggregate, RequestHash: core.HashCanonical(aggregate)}
}

func healthRequest(aggregate string) HealthRequest {
	return HealthRequest{Meta: nonEffectMeta(aggregate)}
}

func assertAdapterError(t *testing.T, err error, code string, kind core.ErrorKind) *core.AdapterError {
	t.Helper()
	var adapterErr *core.AdapterError
	if !errors.As(err, &adapterErr) {
		t.Fatalf("expected adapter error %q, got %v", code, err)
	}
	if adapterErr.Code != code || adapterErr.Kind != kind {
		t.Fatalf("unexpected adapter error: %#v; want code=%q kind=%q", adapterErr, code, kind)
	}
	return adapterErr
}
