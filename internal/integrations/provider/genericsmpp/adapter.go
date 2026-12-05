// Package genericsmpp implements the common SMPP 3.4 ProviderAdapter. Message
// plaintext is resolved only at Submit and is zeroed before the method returns.
package genericsmpp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider/smppclient"
)

var ErrInvalidConfig = errors.New("generic smpp: invalid configuration")

type Part = smppclient.SubmitPart

// PayloadResolver decrypts destination/body references into fresh byte slices.
// Parts are provider-ready encoded bytes; the adapter validates data coding and
// concat metadata and zeroes every slice after Submit.
type PayloadResolver interface {
	Resolve(context.Context, provider.DispatchAttempt) (Payload, error)
}

type Payload struct {
	SourceAddress      []byte
	DestinationAddress []byte
	Parts              []Part
}

// PartRecorder durably records every provider part ID before the next part is
// submitted. It closes the singular PAD result/multipart SMPP impedance gap and
// allows DLR/reconciliation to match each real provider effect.
type PartRecorder interface {
	RecordProviderPart(context.Context, provider.DispatchAttempt, uint32, uint32, string, string) error
}

type Config struct {
	ProviderID       string
	AllowedTenantID  string
	Capabilities     provider.Capabilities
	Transport        smppclient.Config
	Payloads         PayloadResolver
	Parts            PartRecorder
	SourceTON        byte
	SourceNPI        byte
	DestinationTON   byte
	DestinationNPI   byte
	ReconciliationIn time.Duration
	FinalizeTimeout  time.Duration
	Now              func() time.Time
}

type Adapter struct {
	providerID       string
	allowedTenantID  string
	capabilities     provider.Capabilities
	transport        *smppclient.Client
	payloads         PayloadResolver
	parts            PartRecorder
	sourceTON        byte
	sourceNPI        byte
	destinationTON   byte
	destinationNPI   byte
	reconciliationIn time.Duration
	finalizeTimeout  time.Duration
	now              func() time.Time
}

var _ provider.ProviderAdapter = (*Adapter)(nil)

func New(config Config) (*Adapter, error) {
	capabilities := withCapabilityDefaults(config.Capabilities)
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.ReconciliationIn == 0 {
		config.ReconciliationIn = time.Minute
	}
	if config.FinalizeTimeout == 0 {
		config.FinalizeTimeout = 5 * time.Second
	}
	if config.Transport.MaxTPS == 0 {
		config.Transport.MaxTPS = capabilities.MaxTPS
	}
	if !safeIdentifier(config.ProviderID, 128) || config.Payloads == nil ||
		(config.AllowedTenantID != "" && !validUUID(config.AllowedTenantID)) ||
		!validCapabilities(capabilities) ||
		config.ReconciliationIn < 10*time.Second || config.ReconciliationIn > 24*time.Hour ||
		config.FinalizeTimeout < 100*time.Millisecond || config.FinalizeTimeout > 30*time.Second ||
		(capabilities.SupportsConcat && capabilities.ConcatMode != provider.ConcatProviderManaged && config.Parts == nil) ||
		((capabilities.SupportsDLR || capabilities.SupportsMO) && config.Transport.Inbound == nil) {
		return nil, ErrInvalidConfig
	}
	transport, err := smppclient.New(config.Transport)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	return &Adapter{
		providerID: config.ProviderID, allowedTenantID: config.AllowedTenantID, capabilities: cloneCapabilities(capabilities), transport: transport,
		payloads: config.Payloads, parts: config.Parts,
		sourceTON: config.SourceTON, sourceNPI: config.SourceNPI,
		destinationTON: config.DestinationTON, destinationNPI: config.DestinationNPI,
		reconciliationIn: config.ReconciliationIn, finalizeTimeout: config.FinalizeTimeout, now: config.Now,
	}, nil
}

func (adapter *Adapter) Close() error {
	if adapter == nil {
		return nil
	}
	return adapter.transport.Close()
}

func (adapter *Adapter) Quote(ctx context.Context, request provider.QuoteRequest) (provider.QuoteResult, error) {
	if adapter == nil || ctx == nil || ctx.Err() != nil ||
		core.ValidateRequestMeta(request.Meta, false) != nil || request.DeploymentID == "" ||
		request.Message.MessageID == "" || request.Message.DestinationToken == "" ||
		request.Message.EncryptedDestinationRef == "" || request.Message.EncryptedBodyRef == "" ||
		request.Route.RouteID == "" || request.Route.ProviderID != adapter.providerID ||
		request.Route.UnitPrice.ValidatePositive() != nil {
		return provider.QuoteResult{}, adapterError(core.CodeInvalidRequest, core.ErrorValidation)
	}
	segments, err := segmentCount(request.Message.Encoding, request.Message.EncodedUnits, adapter.capabilities)
	if err != nil {
		return provider.QuoteResult{}, adapterError(provider.ErrorNoRoute, core.ErrorPermanent)
	}
	amount, err := core.MultiplyMoney(request.Route.UnitPrice, segments)
	if err != nil {
		return provider.QuoteResult{}, adapterError(core.CodeInvalidRequest, core.ErrorValidation)
	}
	snapshot := core.HashCanonical(
		request.Route.RouteID, adapter.providerID, string(request.Message.Encoding),
		request.Route.UnitPrice.Amount, request.Route.UnitPrice.Currency,
		string(adapter.capabilities.ConcatMode), strconv.FormatBool(adapter.capabilities.SupportsTRNLI),
		strconv.FormatUint(uint64(adapter.capabilities.SuffixReservedUnits), 10),
		strconv.FormatUint(uint64(adapter.capabilities.MaxTPS), 10),
	)
	return provider.QuoteResult{
		QuoteID: "quote_" + core.HashCanonical(request.DeploymentID, request.Message.MessageID, request.Route.RouteID, snapshot)[:32],
		RouteID: request.Route.RouteID, ProviderID: adapter.providerID,
		Encoding: request.Message.Encoding, Segments: segments, Amount: amount,
		CapabilitySnapshot: snapshot, ExpiresAt: adapter.now().UTC().Add(5 * time.Minute),
	}, nil
}

func (adapter *Adapter) Submit(ctx context.Context, attempt provider.DispatchAttempt) (provider.SubmitResult, error) {
	if adapter == nil || ctx == nil || ctx.Err() != nil || !adapter.validAttempt(attempt) {
		return rejected(core.CodeInvalidRequest, core.ErrorValidation)
	}
	// When an upstream SMPP gateway instance is bound to a single callback
	// tenant, reject outbound traffic from any other tenant fail-closed so its
	// delivery receipts and inbound replies can never be lost or misrouted.
	if adapter.allowedTenantID != "" && attempt.Meta.TenantID != adapter.allowedTenantID {
		return rejected(provider.ErrorNoRoute, core.ErrorPermanent)
	}
	payload, err := adapter.payloads.Resolve(ctx, attempt)
	if err != nil {
		return retryable(provider.ErrorTemporarySystem, time.Second, adapter.now().UTC())
	}
	defer zeroPayload(&payload)
	expected, err := segmentCount(attempt.Message.Encoding, attempt.Message.EncodedUnits, adapter.capabilities)
	if err != nil || !validPayload(payload, attempt.Message.Encoding, expected, adapter.capabilities) {
		return rejected(core.CodeInvalidRequest, core.ErrorValidation)
	}

	rawIDs := make([]string, 0, len(payload.Parts))
	normalizedIDs := make([]string, 0, len(payload.Parts))
	for index := range payload.Parts {
		response, submitErr := adapter.transport.Submit(ctx, smppclient.SubmitRequest{
			SourceAddress: payload.SourceAddress, DestinationAddress: payload.DestinationAddress,
			SourceTON: adapter.sourceTON, SourceNPI: adapter.sourceNPI,
			DestinationTON: adapter.destinationTON, DestinationNPI: adapter.destinationNPI,
			RegisteredDelivery: 1, Reference: smppclient.Reference(attempt.AttemptID), Part: payload.Parts[index],
		})
		if submitErr != nil {
			if len(rawIDs) > 0 {
				return adapter.unknown(attempt, core.CodeOutcomeUnknown, rawIDs)
			}
			return adapter.classifyTransportFailure(attempt, submitErr)
		}
		if response.Status != smppclient.StatusOK {
			if len(rawIDs) > 0 {
				return adapter.unknown(attempt, core.CodeOutcomeUnknown, rawIDs)
			}
			return adapter.classifyProviderStatus(attempt, response.Status)
		}
		normalized, normalizeErr := smppclient.NormalizeMessageID(response.MessageID)
		if normalizeErr != nil {
			return adapter.unknown(attempt, core.CodeMalformedResponse, rawIDs)
		}
		rawIDs = append(rawIDs, response.MessageID)
		normalizedIDs = append(normalizedIDs, normalized)
		if len(payload.Parts) > 1 {
			finalizeContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), adapter.finalizeTimeout)
			recordErr := adapter.parts.RecordProviderPart(
				finalizeContext, attempt, uint32(index+1), uint32(len(payload.Parts)), response.MessageID, normalized,
			)
			cancel()
			if recordErr != nil {
				return adapter.unknown(attempt, core.CodeOutcomeUnknown, rawIDs)
			}
		}
	}
	now := adapter.now().UTC()
	return provider.SubmitResult{
		Outcome: provider.SubmitAccepted, AcceptedAt: now,
		ProviderMessageIDRaw: rawIDs[0], ProviderMessageIDNormalized: normalizedIDs[0],
		EvidenceRef: adapter.evidenceRef("submit", attempt.AttemptID, strings.Join(normalizedIDs, ",")),
	}, nil
}

func (adapter *Adapter) Health(ctx context.Context, request provider.HealthRequest) (provider.Health, error) {
	now := time.Now().UTC()
	if adapter != nil {
		now = adapter.now().UTC()
	}
	if adapter == nil || ctx == nil || ctx.Err() != nil || core.ValidateRequestMeta(request.Meta, false) != nil {
		return provider.Health{Status: provider.HealthUnknown, ObservedAt: now, CircuitState: provider.CircuitOpen},
			adapterError(core.CodeInvalidRequest, core.ErrorValidation)
	}
	latency, err := adapter.transport.Ping(ctx)
	stats := adapter.transport.Stats()
	if err != nil {
		state := provider.CircuitHalfOpen
		if stats.CircuitOpen {
			state = provider.CircuitOpen
		}
		return provider.Health{Status: provider.HealthUnhealthy, ObservedAt: now, CircuitState: state},
			adapterError(core.CodeTemporaryUnavailable, core.ErrorTransient)
	}
	latencyMS := latency.Milliseconds()
	if latencyMS < 0 {
		latencyMS = 0
	}
	if latencyMS > int64(^uint32(0)) {
		latencyMS = int64(^uint32(0))
	}
	available := adapter.capabilities.MaxTPS
	if stats.AvailableWindow < available {
		available = stats.AvailableWindow
	}
	return provider.Health{
		Status: provider.HealthHealthy, ObservedAt: now, LatencyMS: uint32(latencyMS),
		AvailableTPS: available, CircuitState: provider.CircuitClosed,
	}, nil
}

func (adapter *Adapter) Capabilities(ctx context.Context, request provider.CapabilitiesRequest) (provider.Capabilities, error) {
	if adapter == nil || ctx == nil || ctx.Err() != nil || core.ValidateRequestMeta(request.Meta, false) != nil {
		return provider.Capabilities{}, adapterError(core.CodeInvalidRequest, core.ErrorValidation)
	}
	return cloneCapabilities(adapter.capabilities), nil
}

func (adapter *Adapter) ParseDeliveryReport(ctx context.Context, raw provider.RawDelivery) (provider.NormalizedDelivery, error) {
	if adapter == nil || ctx == nil || ctx.Err() != nil || core.ValidateRequestMeta(raw.Meta, false) != nil ||
		raw.EventID == "" || raw.ProviderID != adapter.providerID || raw.ProviderMessageIDRaw == "" ||
		raw.ProviderOccurredAt.IsZero() || raw.ReceivedAt.IsZero() || raw.EvidenceRef == "" {
		return provider.NormalizedDelivery{}, adapterError(core.CodeInvalidRequest, core.ErrorValidation)
	}
	normalizedID, err := smppclient.NormalizeMessageID(raw.ProviderMessageIDRaw)
	if err != nil {
		return provider.NormalizedDelivery{}, adapterError(core.CodeMalformedResponse, core.ErrorMalformed)
	}
	status, ok := deliveryStatus(raw.RawStatus)
	if !ok {
		return provider.NormalizedDelivery{}, adapterError(core.CodeMalformedResponse, core.ErrorMalformed)
	}
	return provider.NormalizedDelivery{
		EventID: raw.EventID, ProviderID: adapter.providerID,
		ProviderMessageIDRaw: raw.ProviderMessageIDRaw, ProviderMessageIDNormalized: normalizedID,
		Status: status, ProviderOccurredAt: raw.ProviderOccurredAt.UTC(), ReceivedAt: raw.ReceivedAt.UTC(),
		EvidenceRef: raw.EvidenceRef,
	}, nil
}

func (adapter *Adapter) ParseInbound(ctx context.Context, raw provider.RawInbound) (provider.NormalizedInbound, error) {
	if adapter == nil || ctx == nil || ctx.Err() != nil || core.ValidateRequestMeta(raw.Meta, false) != nil ||
		raw.ProviderID != adapter.providerID || raw.InboundID == "" || raw.ShortCode == "" ||
		raw.SourceToken == "" || raw.EncryptedSourceRef == "" || raw.EncryptedBodyRef == "" || raw.ReceivedAt.IsZero() {
		return provider.NormalizedInbound{}, adapterError(core.CodeInvalidRequest, core.ErrorValidation)
	}
	action := provider.InboundMessage
	switch strings.ToUpper(strings.TrimSpace(raw.RawAction)) {
	case "RET", "STOP", "IPTAL", "İPTAL", "CIKIS", "ÇIKIŞ":
		action = provider.InboundRET
	case "", "MESSAGE", "MO":
	default:
		return provider.NormalizedInbound{}, adapterError(core.CodeMalformedResponse, core.ErrorMalformed)
	}
	return provider.NormalizedInbound{
		ProviderID: adapter.providerID, InboundID: raw.InboundID, ShortCode: raw.ShortCode,
		SourceToken: raw.SourceToken, EncryptedSourceRef: raw.EncryptedSourceRef,
		EncryptedBodyRef: raw.EncryptedBodyRef, Action: action, ReceivedAt: raw.ReceivedAt.UTC(),
	}, nil
}

func (adapter *Adapter) validAttempt(attempt provider.DispatchAttempt) bool {
	return core.ValidateRequestMeta(attempt.Meta, true) == nil && attempt.DeploymentID != "" &&
		attempt.DeploymentEpoch > 0 && attempt.MessageID != "" && attempt.AttemptID != "" &&
		attempt.RouteID != "" && attempt.ProviderID == adapter.providerID &&
		(attempt.DuplicatePolicy == provider.PreferNoDuplicate || attempt.DuplicatePolicy == provider.PreferDelivery) &&
		attempt.Message.MessageID == attempt.MessageID && attempt.Message.DestinationToken != "" &&
		attempt.Message.EncryptedDestinationRef != "" && attempt.Message.EncryptedBodyRef != "" &&
		attempt.Message.EncodedUnits > 0
}

func (adapter *Adapter) classifyTransportFailure(attempt provider.DispatchAttempt, failure error) (provider.SubmitResult, error) {
	var transportError *smppclient.Error
	if !errors.As(failure, &transportError) {
		return rejected(core.CodeInvalidRequest, core.ErrorValidation)
	}
	switch transportError.Failure {
	case smppclient.FailureCredential, smppclient.FailureAuth:
		return rejected(provider.ErrorAuthenticationFailed, core.ErrorPermanent)
	case smppclient.FailureThrottled:
		delay := transportError.RetryAfter
		if delay <= 0 || delay > time.Minute {
			delay = time.Second
		}
		return retryable(provider.ErrorTemporaryThrottled, delay, adapter.now().UTC())
	case smppclient.FailureBeforeWrite:
		delay := transportError.RetryAfter
		if delay <= 0 || delay > time.Minute {
			delay = time.Second
		}
		return retryable(provider.ErrorTemporaryConnectionLost, delay, adapter.now().UTC())
	case smppclient.FailureAmbiguous, smppclient.FailureProtocol:
		return adapter.unknown(attempt, provider.ErrorTemporaryConnectionLost, nil)
	default:
		return adapter.unknown(attempt, provider.ErrorUnknownProvider, nil)
	}
}

func (adapter *Adapter) classifyProviderStatus(attempt provider.DispatchAttempt, status uint32) (provider.SubmitResult, error) {
	switch status {
	case smppclient.StatusInvalidDest:
		return rejected(provider.ErrorPermanentInvalidDestination, core.ErrorPermanent)
	case smppclient.StatusInvalidSource:
		return rejected(provider.ErrorPermanentSenderRejected, core.ErrorPermanent)
	case smppclient.StatusInvalidMessageLen, smppclient.StatusInvalidDataCoding:
		return rejected(provider.ErrorPermanentContentRejected, core.ErrorPermanent)
	case smppclient.StatusThrottled:
		return retryable(provider.ErrorTemporaryThrottled, time.Second, adapter.now().UTC())
	case smppclient.StatusQueueFull:
		return retryable(provider.ErrorTemporaryQueueFull, time.Second, adapter.now().UTC())
	case smppclient.StatusSystemError:
		return retryable(provider.ErrorTemporarySystem, time.Second, adapter.now().UTC())
	case smppclient.StatusBindFailed, smppclient.StatusInvalidPassword, smppclient.StatusInvalidSystemID:
		return rejected(provider.ErrorAuthenticationFailed, core.ErrorPermanent)
	default:
		return rejected(provider.ErrorUnknownProvider, core.ErrorMalformed)
	}
}

func (adapter *Adapter) unknown(attempt provider.DispatchAttempt, code string, acceptedIDs []string) (provider.SubmitResult, error) {
	err := adapterError(code, core.ErrorAmbiguous)
	err.Ambiguous = true
	now := adapter.now().UTC()
	return provider.SubmitResult{
		Outcome: provider.SubmitUnknown, AcceptedAt: now, CanonicalError: code,
		ReconciliationAfter: now.Add(adapter.reconciliationIn),
		EvidenceRef:         adapter.evidenceRef("unknown", attempt.AttemptID, strings.Join(acceptedIDs, ",")),
	}, err
}

func rejected(code string, kind core.ErrorKind) (provider.SubmitResult, error) {
	err := adapterError(code, kind)
	return provider.SubmitResult{Outcome: provider.SubmitRejected, CanonicalError: code}, err
}

func retryable(code string, delay time.Duration, now time.Time) (provider.SubmitResult, error) {
	err := adapterError(code, core.ErrorTransient)
	if code == provider.ErrorTemporaryThrottled {
		err.Kind = core.ErrorRateLimit
	}
	err.Retryable, err.RetryAfter = true, delay
	return provider.SubmitResult{
		Outcome: provider.SubmitRetryableFailure, AcceptedAt: now,
		CanonicalError: code, RetryAfter: delay,
	}, err
}

func adapterError(code string, kind core.ErrorKind) *core.AdapterError {
	return core.NewAdapterError(code, kind)
}

func validPayload(payload Payload, encoding provider.Encoding, expected uint32, capabilities provider.Capabilities) bool {
	if !validAddress(payload.SourceAddress, true) || !validAddress(payload.DestinationAddress, false) ||
		expected == 0 || expected > 255 || len(payload.Parts) == 0 {
		return false
	}
	if capabilities.ConcatMode == provider.ConcatProviderManaged {
		if len(payload.Parts) != 1 {
			return false
		}
	} else if uint32(len(payload.Parts)) != expected {
		return false
	}
	for index := range payload.Parts {
		part := payload.Parts[index]
		if len(part.Body) == 0 || len(part.Body) > 32*1024 {
			return false
		}
		switch encoding {
		case provider.EncodingGSM7:
			if part.DataCoding != 0 && part.DataCoding != 1 {
				return false
			}
		case provider.EncodingGSM7TR:
			if !capabilities.SupportsTRNLI || part.DataCoding != 0 {
				return false
			}
		case provider.EncodingUCS2:
			if !capabilities.SupportsUCS2 || part.DataCoding != 8 || len(part.Body)%2 != 0 {
				return false
			}
		default:
			return false
		}
		if expected > 1 {
			switch capabilities.ConcatMode {
			case provider.ConcatUDH:
				if part.ESMClass&0x40 == 0 || part.SARTotal != 0 {
					return false
				}
			case provider.ConcatSARTLV:
				if part.ESMClass&0x40 != 0 || part.SARTotal != byte(expected) || part.SARSequence != byte(index+1) || part.SARReference == 0 {
					return false
				}
			}
		}
	}
	return true
}

func validAddress(value []byte, alphaAllowed bool) bool {
	if len(value) < 1 || len(value) > 20 {
		return false
	}
	if value[0] == '+' {
		if len(value) < 9 || len(value) > 16 || value[1] == '0' {
			return false
		}
		for _, character := range value[1:] {
			if character < '0' || character > '9' {
				return false
			}
		}
		return true
	}
	if !alphaAllowed || len(value) < 3 || len(value) > 11 {
		return false
	}
	for _, character := range value {
		if !((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9')) {
			return false
		}
	}
	return true
}

func segmentCount(encoding provider.Encoding, units uint32, capabilities provider.Capabilities) (uint32, error) {
	if units == 0 {
		return 0, ErrInvalidConfig
	}
	var single, multipart uint32
	switch encoding {
	case provider.EncodingGSM7:
		single, multipart = capabilities.GSM7SingleUnits, capabilities.GSM7MultipartUnits
	case provider.EncodingGSM7TR:
		if !capabilities.SupportsTRNLI {
			return 0, ErrInvalidConfig
		}
		single, multipart = capabilities.GSM7TRSingleUnits, capabilities.GSM7TRMultipartUnits
	case provider.EncodingUCS2:
		if !capabilities.SupportsUCS2 {
			return 0, ErrInvalidConfig
		}
		single, multipart = capabilities.UCS2SingleUnits, capabilities.UCS2MultipartUnits
	default:
		return 0, ErrInvalidConfig
	}
	if capabilities.SuffixReservedUnits >= single || capabilities.SuffixReservedUnits >= multipart {
		return 0, ErrInvalidConfig
	}
	single -= capabilities.SuffixReservedUnits
	multipart -= capabilities.SuffixReservedUnits
	if units <= single {
		return 1, nil
	}
	if !capabilities.SupportsConcat {
		return 0, ErrInvalidConfig
	}
	return (units + multipart - 1) / multipart, nil
}

func withCapabilityDefaults(capabilities provider.Capabilities) provider.Capabilities {
	if capabilities.ConcatMode == "" {
		capabilities.ConcatMode = provider.ConcatUDH
	}
	if capabilities.MaxTPS == 0 {
		capabilities.MaxTPS = 100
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

func validCapabilities(capabilities provider.Capabilities) bool {
	if capabilities.ConcatMode != provider.ConcatUDH && capabilities.ConcatMode != provider.ConcatSARTLV &&
		capabilities.ConcatMode != provider.ConcatProviderManaged {
		return false
	}
	if capabilities.MaxTPS == 0 || capabilities.MaxTPS > 100_000 || capabilities.MaxValiditySeconds == 0 ||
		capabilities.MaxValiditySeconds > 7*24*60*60 || capabilities.GSM7SingleUnits == 0 ||
		capabilities.GSM7MultipartUnits == 0 || capabilities.UCS2SingleUnits == 0 || capabilities.UCS2MultipartUnits == 0 ||
		capabilities.SuffixReservedUnits >= capabilities.GSM7SingleUnits ||
		capabilities.SuffixReservedUnits >= capabilities.GSM7MultipartUnits ||
		capabilities.SuffixReservedUnits >= capabilities.UCS2SingleUnits ||
		capabilities.SuffixReservedUnits >= capabilities.UCS2MultipartUnits ||
		(capabilities.SupportsTRNLI && (capabilities.GSM7TRSingleUnits == 0 || capabilities.GSM7TRMultipartUnits == 0 ||
			capabilities.SuffixReservedUnits >= capabilities.GSM7TRSingleUnits ||
			capabilities.SuffixReservedUnits >= capabilities.GSM7TRMultipartUnits)) {
		return false
	}
	for _, country := range capabilities.SupportedCountries {
		if len(country) != 2 || strings.ToUpper(country) != country {
			return false
		}
	}
	for _, class := range capabilities.SupportedMessageClasses {
		if class != provider.ClassCommercial && class != provider.ClassTransactional && class != provider.ClassOTP {
			return false
		}
	}
	return true
}

func deliveryStatus(raw string) (provider.DeliveryStatus, bool) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "DELIVRD", "DELIVERED":
		return provider.DeliveryDelivered, true
	case "UNDELIV", "UNDELIVERABLE", "FAILED":
		return provider.DeliveryUndelivered, true
	case "EXPIRED":
		return provider.DeliveryExpired, true
	case "REJECTD", "REJECTED":
		return provider.DeliveryRejected, true
	case "ACCEPTD", "ACCEPTED", "ENROUTE", "UNKNOWN":
		return provider.DeliveryUnknown, true
	default:
		return "", false
	}
}

func cloneCapabilities(value provider.Capabilities) provider.Capabilities {
	copyValue := value
	copyValue.SupportedCountries = append([]string(nil), value.SupportedCountries...)
	copyValue.SupportedMessageClasses = append([]provider.MessageClass(nil), value.SupportedMessageClasses...)
	return copyValue
}

func (adapter *Adapter) evidenceRef(kind, left, right string) string {
	digest := sha256.Sum256([]byte(kind + "\x00" + left + "\x00" + right))
	return "evidence://smpp/" + adapter.providerID + "/" + kind + "/" + hex.EncodeToString(digest[:16])
}

func safeIdentifier(value string, maximum int) bool {
	if len(value) < 1 || len(value) > maximum || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\x00\r\n\t/") {
		return false
	}
	for _, character := range value {
		if !((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("._:-", character)) {
			return false
		}
	}
	return true
}

func validUUID(input string) bool {
	if len(input) != 36 || input[8] != '-' || input[13] != '-' || input[18] != '-' || input[23] != '-' {
		return false
	}
	for index, character := range input {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return input[14] >= '1' && input[14] <= '8' && strings.ContainsRune("89ab", rune(input[19]))
}

func zeroPayload(payload *Payload) {
	if payload == nil {
		return
	}
	zero(payload.SourceAddress)
	zero(payload.DestinationAddress)
	for index := range payload.Parts {
		zero(payload.Parts[index].Body)
	}
}

func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
