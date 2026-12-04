package provider

import (
	"context"
	"errors"
	"math/big"
	"strings"
	"sync"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

const (
	ScenarioImmediateDelivered           = "immediate_delivered"
	ScenarioDelayedDLR                   = "delayed_dlr"
	ScenarioUndelivered                  = "undelivered"
	ScenarioExpired                      = "expired"
	ScenarioRejected                     = "rejected"
	ScenarioNoDLR                        = "no_dlr"
	ScenarioDecimalSubmitHexDLRID        = "decimal_submit_hex_dlr_id"
	ScenarioThrottled                    = "throttled"
	ScenarioQueueFull                    = "queue_full"
	ScenarioBindDropBeforeSubmitResponse = "bind_drop_before_submit_response"
	ScenarioDuplicateDLR                 = "duplicate_dlr"
	ScenarioLateDLR                      = "late_dlr"
	ScenarioInboundRET                   = "inbound_ret"
	ScenarioRouteSpecific                = "route_specific_suffix_encoding_concat"
	ScenarioValidationRejection          = "validation_rejection"
	ScenarioTimeoutBeforeCommit          = "timeout_before_commit"
	ScenarioTimeoutAfterCommit           = "timeout_after_commit"
	ScenarioTransientFailure             = "transient_failure"
	ScenarioPermanentFailure             = "permanent_failure"
	ScenarioStaleDeploymentEpoch         = "stale_deployment_epoch"
	ScenarioCredentialAbsent             = "credential_absent"
	ScenarioMalformedResponse            = "malformed_response"
	ScenarioCancelRestart                = "cancel_restart"
)

type CredentialState string

const (
	CredentialValid   CredentialState = "valid"
	CredentialAbsent  CredentialState = "absent"
	CredentialExpired CredentialState = "expired"
)

type MockConfig struct {
	Scenario               core.ScenarioConfig
	ProviderID             string
	CurrentDeploymentEpoch uint64
	Capabilities           Capabilities
	CredentialState        CredentialState
}

// ImmediateDeliveryFixtureRequest contains only durable dispatch identity. It is
// intentionally independent of MockProvider's process-local submission effects so
// local/CI completed replays can reconstruct exactly the same immediate DLR.
type ImmediateDeliveryFixtureRequest struct {
	TenantID       string
	AttemptID      string
	ReadyAt        time.Time
	RecordCallback bool
}

type providerEffect struct {
	tenantID         string
	deploymentID     string
	messageID        string
	providerID       string
	requestHash      string
	result           SubmitResult
	callID           string
	when             time.Time
	callbackRecorded bool
}

// MockProvider is a deterministic, network-free implementation of Adapter.
type MockProvider struct {
	runtime      *core.Runtime
	providerID   string
	currentEpoch uint64
	capabilities Capabilities
	credential   CredentialState
	submissions  *core.IdempotencyStore[SubmitResult]

	mu      sync.RWMutex
	effects map[string]providerEffect
}

var _ ProviderAdapter = (*MockProvider)(nil)

func NewMockProvider(config MockConfig) (*MockProvider, error) {
	runtime, err := core.NewRuntime("mock_provider", config.Scenario, providerScenarios())
	if err != nil {
		return nil, err
	}
	if config.CurrentDeploymentEpoch == 0 {
		return nil, errors.New("mock provider deployment epoch is required")
	}
	providerID := config.ProviderID
	if providerID == "" {
		providerID = "mock"
	}
	if !validMockProviderID(providerID) {
		return nil, errors.New("mock provider id is invalid")
	}
	credential := config.CredentialState
	if credential == "" {
		credential = CredentialValid
	}
	if credential != CredentialValid && credential != CredentialAbsent && credential != CredentialExpired {
		return nil, errors.New("mock provider credential state is invalid")
	}
	capabilities := withCapabilityDefaults(config.Capabilities)
	return &MockProvider{
		runtime: runtime, providerID: providerID, currentEpoch: config.CurrentDeploymentEpoch,
		capabilities: capabilities, credential: credential,
		submissions: core.NewIdempotencyStore[SubmitResult](),
		effects:     make(map[string]providerEffect),
	}, nil
}

func providerScenarios() map[string]struct{} {
	return map[string]struct{}{
		ScenarioImmediateDelivered: {}, ScenarioDelayedDLR: {}, ScenarioUndelivered: {},
		ScenarioExpired: {}, ScenarioRejected: {}, ScenarioNoDLR: {},
		ScenarioDecimalSubmitHexDLRID: {}, ScenarioThrottled: {}, ScenarioQueueFull: {},
		ScenarioBindDropBeforeSubmitResponse: {}, ScenarioDuplicateDLR: {}, ScenarioLateDLR: {},
		ScenarioInboundRET: {}, ScenarioRouteSpecific: {}, ScenarioValidationRejection: {},
		ScenarioTimeoutBeforeCommit: {}, ScenarioTimeoutAfterCommit: {}, ScenarioTransientFailure: {},
		ScenarioPermanentFailure: {}, ScenarioStaleDeploymentEpoch: {}, ScenarioCredentialAbsent: {},
		ScenarioMalformedResponse: {}, ScenarioCancelRestart: {},
	}
}

func (m *MockProvider) Records() []core.CallRecord { return m.runtime.Records() }

func (m *MockProvider) Quote(ctx context.Context, request QuoteRequest) (QuoteResult, error) {
	call, err := m.runtime.Begin(request.Meta, false)
	if err != nil {
		return QuoteResult{}, err
	}
	if adapterErr := contextAdapterError(ctx); adapterErr != nil {
		call.Finish("timeout", adapterErr, 0)
		return QuoteResult{}, adapterErr
	}
	if err := validateQuote(request); err != nil || m.runtime.Scenario() == ScenarioValidationRejection {
		adapterErr := core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
		call.Finish("rejected", adapterErr, 0)
		return QuoteResult{}, adapterErr
	}

	capabilities := withCapabilityDefaults(request.Route.Capabilities)
	segments, err := segmentCount(request.Message.Encoding, request.Message.EncodedUnits, capabilities)
	if err != nil {
		adapterErr := core.NewAdapterError(ErrorNoRoute, core.ErrorPermanent)
		call.Finish("rejected", adapterErr, 0)
		return QuoteResult{}, adapterErr
	}
	amount, err := core.MultiplyMoney(request.Route.UnitPrice, segments)
	if err != nil {
		adapterErr := core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
		call.Finish("rejected", adapterErr, 0)
		return QuoteResult{}, adapterErr
	}
	snapshot := core.HashCanonical(request.Route.RouteID, request.Route.ProviderID,
		string(request.Message.Encoding), request.Route.UnitPrice.Amount, request.Route.UnitPrice.Currency,
		string(capabilities.ConcatMode), uintString(capabilities.SuffixReservedUnits))
	result := QuoteResult{
		QuoteID: "quote_" + core.HashCanonical(request.DeploymentID, request.Message.MessageID, request.Route.RouteID, snapshot)[:32],
		RouteID: request.Route.RouteID, ProviderID: request.Route.ProviderID,
		Encoding: request.Message.Encoding, Segments: segments, Amount: amount,
		CapabilitySnapshot: snapshot, ExpiresAt: m.runtime.Now().Add(5 * time.Minute),
	}
	call.Finish("quoted", nil, 0)
	return result, nil
}

func (m *MockProvider) Submit(ctx context.Context, attempt DispatchAttempt) (SubmitResult, error) {
	call, err := m.runtime.Begin(attempt.Meta, true)
	if err != nil {
		return SubmitResult{}, err
	}
	if adapterErr := contextAdapterError(ctx); adapterErr != nil {
		call.Finish("timeout", adapterErr, 0)
		return SubmitResult{}, adapterErr
	}
	if err := validateAttempt(attempt); err != nil || attempt.ProviderID != m.providerID {
		adapterErr := core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
		call.Finish("rejected", adapterErr, 0)
		return SubmitResult{}, adapterErr
	}

	result, adapterErr, replayed := m.submissions.Execute(core.ScopedIdempotencyKey(attempt.Meta), attempt.Meta.RequestHash,
		func() (SubmitResult, *core.AdapterError, *core.AdapterError) {
			return m.firstSubmit(attempt)
		})

	if result.ProviderMessageIDNormalized != "" && result.Outcome == SubmitAccepted {
		m.mu.Lock()
		if _, exists := m.effects[attempt.AttemptID]; !exists {
			m.effects[attempt.AttemptID] = providerEffect{
				tenantID: attempt.Meta.TenantID, deploymentID: attempt.DeploymentID,
				messageID: attempt.MessageID, providerID: attempt.ProviderID,
				requestHash: attempt.Meta.RequestHash, result: result,
				callID: call.ID(), when: m.runtime.Now(),
			}
		}
		m.mu.Unlock()
	}
	outcome := string(result.Outcome)
	if outcome == "" {
		outcome = "failed"
	}
	if replayed {
		outcome = "replayed"
	}
	call.Finish(outcome, adapterErr, 0)
	if adapterErr != nil {
		return result, adapterErr
	}
	return result, nil
}

func (m *MockProvider) firstSubmit(attempt DispatchAttempt) (SubmitResult, *core.AdapterError, *core.AdapterError) {
	now := m.runtime.Now()
	if attempt.DeploymentEpoch != m.currentEpoch || m.runtime.Scenario() == ScenarioStaleDeploymentEpoch {
		adapterErr := core.NewAdapterError(core.CodeSecurityFence, core.ErrorSecurity)
		return SubmitResult{Outcome: SubmitRejected, AcceptedAt: now, CanonicalError: adapterErr.Code}, adapterErr, nil
	}
	if m.credential != CredentialValid || m.runtime.Scenario() == ScenarioCredentialAbsent {
		adapterErr := core.NewAdapterError(ErrorAuthenticationFailed, core.ErrorPermanent)
		return SubmitResult{Outcome: SubmitRejected, AcceptedAt: now, CanonicalError: adapterErr.Code}, adapterErr, nil
	}

	scenario := m.runtime.Scenario()
	switch scenario {
	case ScenarioValidationRejection:
		adapterErr := core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
		return SubmitResult{Outcome: SubmitRejected, AcceptedAt: now, CanonicalError: adapterErr.Code}, adapterErr, nil
	case ScenarioRejected, ScenarioPermanentFailure:
		adapterErr := core.NewAdapterError(ErrorPermanentContentRejected, core.ErrorPermanent)
		return SubmitResult{Outcome: SubmitRejected, AcceptedAt: now, CanonicalError: adapterErr.Code}, adapterErr, nil
	case ScenarioThrottled:
		adapterErr := core.NewAdapterError(ErrorTemporaryThrottled, core.ErrorRateLimit)
		adapterErr.Retryable, adapterErr.RetryAfter = true, 2*time.Second
		return SubmitResult{Outcome: SubmitRetryableFailure, AcceptedAt: now, CanonicalError: adapterErr.Code, RetryAfter: adapterErr.RetryAfter}, adapterErr, nil
	case ScenarioQueueFull:
		adapterErr := core.NewAdapterError(ErrorTemporaryQueueFull, core.ErrorTransient)
		adapterErr.Retryable, adapterErr.RetryAfter = true, 5*time.Second
		return SubmitResult{Outcome: SubmitRetryableFailure, AcceptedAt: now, CanonicalError: adapterErr.Code, RetryAfter: adapterErr.RetryAfter}, adapterErr, nil
	case ScenarioTransientFailure:
		adapterErr := core.NewAdapterError(ErrorTemporarySystem, core.ErrorTransient)
		adapterErr.Retryable = true
		return SubmitResult{Outcome: SubmitRetryableFailure, AcceptedAt: now, CanonicalError: adapterErr.Code}, adapterErr, nil
	case ScenarioTimeoutBeforeCommit:
		adapterErr := core.NewAdapterError(core.CodeTimeout, core.ErrorTimeout)
		adapterErr.Retryable = true
		return SubmitResult{Outcome: SubmitRetryableFailure, AcceptedAt: now, CanonicalError: adapterErr.Code}, adapterErr, nil
	case ScenarioBindDropBeforeSubmitResponse:
		adapterErr := core.NewAdapterError(ErrorTemporaryConnectionLost, core.ErrorAmbiguous)
		adapterErr.Ambiguous = true
		return SubmitResult{Outcome: SubmitUnknown, AcceptedAt: now, CanonicalError: adapterErr.Code, ReconciliationAfter: now.Add(time.Minute)}, adapterErr, nil
	case ScenarioMalformedResponse:
		adapterErr := core.NewAdapterError(ErrorUnknownProvider, core.ErrorMalformed)
		adapterErr.Ambiguous = true
		return SubmitResult{Outcome: SubmitUnknown, AcceptedAt: now, CanonicalError: adapterErr.Code,
			ReconciliationAfter: now.Add(time.Minute), EvidenceRef: "evidence_" + core.HashCanonical(attempt.AttemptID)[:24]}, adapterErr, nil
	}

	rawID := decimalProviderID(attempt.AttemptID)
	accepted := SubmitResult{Outcome: SubmitAccepted, AcceptedAt: now,
		ProviderMessageIDRaw: rawID, ProviderMessageIDNormalized: rawID}
	if scenario == ScenarioTimeoutAfterCommit {
		adapterErr := core.NewAdapterError(core.CodeOutcomeUnknown, core.ErrorAmbiguous)
		adapterErr.Ambiguous, adapterErr.Committed = true, true
		return accepted, nil, adapterErr
	}
	return accepted, nil, nil
}

func (m *MockProvider) Health(ctx context.Context, request HealthRequest) (Health, error) {
	call, err := m.runtime.Begin(request.Meta, false)
	if err != nil {
		return Health{}, err
	}
	if adapterErr := contextAdapterError(ctx); adapterErr != nil {
		call.Finish("timeout", adapterErr, 0)
		return Health{}, adapterErr
	}
	result := Health{Status: HealthHealthy, ObservedAt: m.runtime.Now(), LatencyMS: 7,
		AvailableTPS: m.capabilities.MaxTPS, CircuitState: CircuitClosed}
	if m.credential != CredentialValid {
		result.Status, result.AvailableTPS, result.CircuitState = HealthUnhealthy, 0, CircuitOpen
	}
	switch m.runtime.Scenario() {
	case ScenarioCredentialAbsent:
		result.Status, result.AvailableTPS, result.CircuitState = HealthUnhealthy, 0, CircuitOpen
	case ScenarioThrottled, ScenarioQueueFull:
		result.Status, result.AvailableTPS, result.CircuitState = HealthDegraded, m.capabilities.MaxTPS/2, CircuitHalfOpen
	case ScenarioTimeoutBeforeCommit, ScenarioTransientFailure:
		result.Status, result.AvailableTPS, result.CircuitState = HealthUnknown, 0, CircuitOpen
	}
	call.Finish(string(result.Status), nil, 0)
	return result, nil
}

func (m *MockProvider) Capabilities(ctx context.Context, request CapabilitiesRequest) (Capabilities, error) {
	call, err := m.runtime.Begin(request.Meta, false)
	if err != nil {
		return Capabilities{}, err
	}
	if adapterErr := contextAdapterError(ctx); adapterErr != nil {
		call.Finish("timeout", adapterErr, 0)
		return Capabilities{}, adapterErr
	}
	call.Finish("success", nil, 0)
	return cloneCapabilities(m.capabilities), nil
}

func (m *MockProvider) ParseDeliveryReport(ctx context.Context, raw RawDelivery) (NormalizedDelivery, error) {
	call, err := m.runtime.Begin(raw.Meta, false)
	if err != nil {
		return NormalizedDelivery{}, err
	}
	if adapterErr := contextAdapterError(ctx); adapterErr != nil {
		call.Finish("timeout", adapterErr, 0)
		return NormalizedDelivery{}, adapterErr
	}
	normalizedID, err := normalizeProviderID(raw.ProviderMessageIDRaw)
	status, statusOK := normalizeDeliveryStatus(raw.RawStatus)
	if err != nil || !statusOK || raw.ProviderID != m.providerID || raw.EventID == "" || raw.EvidenceRef == "" {
		adapterErr := core.NewAdapterError(core.CodeMalformedResponse, core.ErrorMalformed)
		call.Finish("quarantined", adapterErr, 0)
		return NormalizedDelivery{}, adapterErr
	}
	result := NormalizedDelivery{EventID: raw.EventID, ProviderID: raw.ProviderID,
		ProviderMessageIDRaw: raw.ProviderMessageIDRaw, ProviderMessageIDNormalized: normalizedID,
		Status: status, ProviderOccurredAt: raw.ProviderOccurredAt.UTC(), ReceivedAt: raw.ReceivedAt.UTC(), EvidenceRef: raw.EvidenceRef}
	call.Finish("normalized", nil, 0)
	return result, nil
}

func (m *MockProvider) ParseInbound(ctx context.Context, raw RawInbound) (NormalizedInbound, error) {
	call, err := m.runtime.Begin(raw.Meta, false)
	if err != nil {
		return NormalizedInbound{}, err
	}
	if adapterErr := contextAdapterError(ctx); adapterErr != nil {
		call.Finish("timeout", adapterErr, 0)
		return NormalizedInbound{}, adapterErr
	}
	action := InboundMessage
	switch strings.ToUpper(raw.RawAction) {
	case "RET", "IPTAL", "İPTAL", "CIKIS", "ÇIKIŞ":
		action = InboundRET
	case "MESSAGE":
	default:
		adapterErr := core.NewAdapterError(core.CodeMalformedResponse, core.ErrorMalformed)
		call.Finish("quarantined", adapterErr, 0)
		return NormalizedInbound{}, adapterErr
	}
	if raw.ProviderID != m.providerID || raw.InboundID == "" || raw.ShortCode == "" || raw.SourceToken == "" ||
		raw.EncryptedSourceRef == "" || raw.EncryptedBodyRef == "" {
		adapterErr := core.NewAdapterError(core.CodeMalformedResponse, core.ErrorMalformed)
		call.Finish("quarantined", adapterErr, 0)
		return NormalizedInbound{}, adapterErr
	}
	result := NormalizedInbound{ProviderID: raw.ProviderID, InboundID: raw.InboundID,
		ShortCode: raw.ShortCode, SourceToken: raw.SourceToken,
		EncryptedSourceRef: raw.EncryptedSourceRef, EncryptedBodyRef: raw.EncryptedBodyRef,
		Action: action, ReceivedAt: raw.ReceivedAt.UTC()}
	call.Finish("normalized", nil, 0)
	return result, nil
}

// DeliveryFixtures produces only reference-level DLR data; no raw provider payload is
// retained. The returned duplicate fixture has the same event identity intentionally.
func (m *MockProvider) DeliveryFixtures(attemptID string) ([]RawDelivery, error) {
	m.mu.RLock()
	effect, exists := m.effects[attemptID]
	m.mu.RUnlock()
	if !exists {
		return nil, errors.New("mock provider attempt has no committed effect")
	}
	scenario := m.runtime.Scenario()
	if scenario == ScenarioNoDLR || scenario == ScenarioRejected {
		return nil, nil
	}
	status, delay := "DELIVRD", time.Second
	switch scenario {
	case ScenarioDelayedDLR:
		delay = 5 * time.Minute
	case ScenarioUndelivered:
		status = "UNDELIV"
	case ScenarioExpired:
		status = "EXPIRED"
	case ScenarioLateDLR:
		delay = 25 * time.Hour
	}
	rawID := effect.result.ProviderMessageIDRaw
	if scenario == ScenarioDecimalSubmitHexDLRID {
		value := new(big.Int)
		value.SetString(effect.result.ProviderMessageIDNormalized, 10)
		rawID = "0x" + strings.ToUpper(value.Text(16))
	}
	eventID := "dlr_" + core.HashCanonical(attemptID, status, delay.String())[:24]
	fixture := RawDelivery{
		Meta: core.RequestMeta{TenantID: effect.tenantID, AggregateID: attemptID,
			RequestHash: core.HashCanonical(attemptID, status, "dlr")},
		EventID: eventID, ProviderID: m.providerID, ProviderMessageIDRaw: rawID, RawStatus: status,
		ProviderOccurredAt: effect.when.Add(delay), ReceivedAt: effect.when.Add(delay),
		EvidenceRef: "evidence://mock/" + core.HashCanonical(eventID)[:24],
	}
	fixtures := []RawDelivery{fixture}
	if scenario == ScenarioDuplicateDLR {
		fixtures = append(fixtures, fixture)
	}
	m.runtime.AddCallbacks(effect.callID, len(fixtures))
	return fixtures, nil
}

// BuildImmediateDeliveryFixture deterministically reconstructs the single DLR
// owned by the local/CI immediate_delivered scenario. MockProvider construction
// supplies the fake-environment fence; callers must additionally enforce their
// own mode/site-role boundary before exposing this fixture to an application.
func (m *MockProvider) BuildImmediateDeliveryFixture(request ImmediateDeliveryFixtureRequest) (RawDelivery, error) {
	if m == nil || m.runtime == nil || m.runtime.Scenario() != ScenarioImmediateDelivered ||
		!m.capabilities.SupportsDLR || request.ReadyAt.IsZero() {
		return RawDelivery{}, errors.New("mock provider immediate delivery fixture is unavailable")
	}
	meta := core.RequestMeta{
		TenantID: request.TenantID, AggregateID: request.AttemptID,
		RequestHash: core.HashCanonical(request.AttemptID, "DELIVRD", "dlr"),
	}
	if err := core.ValidateRequestMeta(meta, false); err != nil {
		return RawDelivery{}, errors.New("mock provider immediate delivery fixture is invalid")
	}

	if request.RecordCallback {
		m.mu.Lock()
		effect, exists := m.effects[request.AttemptID]
		if !exists || effect.tenantID != request.TenantID || effect.result.Outcome != SubmitAccepted ||
			effect.result.ProviderMessageIDRaw != decimalProviderID(request.AttemptID) {
			m.mu.Unlock()
			return RawDelivery{}, errors.New("mock provider immediate delivery effect is unavailable")
		}
		record := !effect.callbackRecorded
		if record {
			effect.callbackRecorded = true
			m.effects[request.AttemptID] = effect
		}
		m.mu.Unlock()
		if record {
			m.runtime.AddCallbacks(effect.callID, 1)
		}
	}

	delay := time.Second
	eventID := "dlr_" + core.HashCanonical(request.AttemptID, "DELIVRD", delay.String())[:24]
	callbackAt := request.ReadyAt.UTC().Add(delay)
	return RawDelivery{
		Meta: meta, EventID: eventID, ProviderID: m.providerID,
		ProviderMessageIDRaw: decimalProviderID(request.AttemptID), RawStatus: "DELIVRD",
		ProviderOccurredAt: callbackAt, ReceivedAt: callbackAt,
		EvidenceRef: "evidence://mock/" + core.HashCanonical(eventID)[:24],
	}, nil
}
func (m *MockProvider) InboundFixtures(tenantID string) ([]RawInbound, error) {
	if m.runtime.Scenario() != ScenarioInboundRET {
		return nil, nil
	}
	if tenantID == "" {
		return nil, errors.New("synthetic tenant token is required")
	}
	inboundID := m.runtime.NewID("inbound")
	return []RawInbound{{
		Meta: core.RequestMeta{TenantID: tenantID, AggregateID: inboundID,
			RequestHash: core.HashCanonical(tenantID, inboundID, "ret")},
		ProviderID: m.providerID, InboundID: inboundID, ShortCode: "TEST_SHORT_CODE",
		SourceToken:        "msisdn_token_" + core.HashCanonical(inboundID)[:16],
		EncryptedSourceRef: "cipher_ref_" + core.HashCanonical(inboundID, "source")[:16],
		EncryptedBodyRef:   "cipher_ref_" + core.HashCanonical(inboundID, "body")[:16],
		RawAction:          "RET", ReceivedAt: m.runtime.Now(),
	}}, nil
}

func validateQuote(request QuoteRequest) error {
	if request.DeploymentID == "" || request.Message.MessageID == "" || request.Message.DestinationToken == "" ||
		request.Message.EncryptedDestinationRef == "" || request.Message.EncryptedBodyRef == "" ||
		request.Message.EncodedUnits == 0 || request.Route.RouteID == "" || request.Route.ProviderID == "" {
		return errors.New("invalid quote")
	}
	return request.Route.UnitPrice.ValidatePositive()
}

func validateAttempt(attempt DispatchAttempt) error {
	if attempt.DeploymentID == "" || attempt.DeploymentEpoch == 0 || attempt.MessageID == "" ||
		attempt.AttemptID == "" || attempt.RouteID == "" || attempt.ProviderID == "" ||
		(attempt.DuplicatePolicy != PreferNoDuplicate && attempt.DuplicatePolicy != PreferDelivery) {
		return errors.New("invalid attempt")
	}
	return nil
}

func validMockProviderID(value string) bool {
	if len(value) < 1 || len(value) > 128 || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if !((character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("._:-", character)) {
			return false
		}
	}
	return true
}

func segmentCount(encoding Encoding, units uint32, capabilities Capabilities) (uint32, error) {
	if units == 0 {
		return 0, errors.New("empty message")
	}
	var single, multipart uint32
	switch encoding {
	case EncodingGSM7:
		single, multipart = capabilities.GSM7SingleUnits, capabilities.GSM7MultipartUnits
	case EncodingGSM7TR:
		if !capabilities.SupportsTRNLI {
			return 0, errors.New("TR NLI unsupported")
		}
		single, multipart = capabilities.GSM7TRSingleUnits, capabilities.GSM7TRMultipartUnits
	case EncodingUCS2:
		if !capabilities.SupportsUCS2 {
			return 0, errors.New("UCS2 unsupported")
		}
		single, multipart = capabilities.UCS2SingleUnits, capabilities.UCS2MultipartUnits
	default:
		return 0, errors.New("unknown encoding")
	}
	if capabilities.SuffixReservedUnits >= single || capabilities.SuffixReservedUnits >= multipart {
		return 0, errors.New("invalid suffix reservation")
	}
	single -= capabilities.SuffixReservedUnits
	multipart -= capabilities.SuffixReservedUnits
	if units <= single {
		return 1, nil
	}
	if !capabilities.SupportsConcat {
		return 0, errors.New("concat unsupported")
	}
	return (units + multipart - 1) / multipart, nil
}

func withCapabilityDefaults(capabilities Capabilities) Capabilities {
	if capabilities.ConcatMode == "" {
		capabilities.ConcatMode = ConcatUDH
	}
	if capabilities.MaxTPS == 0 {
		capabilities.MaxTPS = 1000
	}
	if capabilities.MaxValiditySeconds == 0 {
		capabilities.MaxValiditySeconds = 86400
	}
	if capabilities.GSM7SingleUnits == 0 {
		capabilities.GSM7SingleUnits = 160
	}
	if capabilities.GSM7MultipartUnits == 0 {
		capabilities.GSM7MultipartUnits = 153
	}
	if capabilities.GSM7TRSingleUnits == 0 {
		capabilities.GSM7TRSingleUnits = 155
	}
	if capabilities.GSM7TRMultipartUnits == 0 {
		capabilities.GSM7TRMultipartUnits = 149
	}
	if capabilities.UCS2SingleUnits == 0 {
		capabilities.UCS2SingleUnits = 70
	}
	if capabilities.UCS2MultipartUnits == 0 {
		capabilities.UCS2MultipartUnits = 67
	}
	return capabilities
}

func cloneCapabilities(capabilities Capabilities) Capabilities {
	copy := capabilities
	copy.SupportedCountries = append([]string(nil), capabilities.SupportedCountries...)
	copy.SupportedMessageClasses = append([]MessageClass(nil), capabilities.SupportedMessageClasses...)
	return copy
}

func normalizeProviderID(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("empty provider id")
	}
	base, value := 10, raw
	if strings.HasPrefix(raw, "0x") || strings.HasPrefix(raw, "0X") {
		base, value = 16, raw[2:]
	}
	integer := new(big.Int)
	if value == "" {
		return "", errors.New("empty provider id")
	}
	if _, ok := integer.SetString(value, base); !ok || integer.Sign() < 0 {
		return "", errors.New("invalid provider id")
	}
	return integer.Text(10), nil
}

func normalizeDeliveryStatus(raw string) (DeliveryStatus, bool) {
	switch strings.ToUpper(raw) {
	case "DELIVRD", "DELIVERED":
		return DeliveryDelivered, true
	case "UNDELIV", "UNDELIVERED":
		return DeliveryUndelivered, true
	case "EXPIRED":
		return DeliveryExpired, true
	case "REJECTD", "REJECTED":
		return DeliveryRejected, true
	case "UNKNOWN":
		return DeliveryUnknown, true
	default:
		return "", false
	}
}

func decimalProviderID(attemptID string) string {
	digest := core.HashCanonical(attemptID)
	integer := new(big.Int)
	integer.SetString(digest[:16], 16)
	return integer.Text(10)
}

func contextAdapterError(ctx context.Context) *core.AdapterError {
	select {
	case <-ctx.Done():
		adapterErr := core.NewAdapterError(core.CodeTimeout, core.ErrorTimeout)
		adapterErr.Retryable = true
		return adapterErr
	default:
		return nil
	}
}

func uintString(value uint32) string {
	return new(big.Int).SetUint64(uint64(value)).String()
}
