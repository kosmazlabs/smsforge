// Package provider defines the provider-gateway port and a deterministic MockProvider.
// It operates on tokenised destinations and encrypted payload references only.
package provider

import (
	"context"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

type Encoding string

const (
	EncodingGSM7   Encoding = "gsm7"
	EncodingGSM7TR Encoding = "gsm7_tr_nli"
	EncodingUCS2   Encoding = "ucs2"
)

type MessageClass string

const (
	ClassCommercial    MessageClass = "commercial"
	ClassTransactional MessageClass = "transactional"
	ClassOTP           MessageClass = "otp"
)

type ConcatMode string

const (
	ConcatUDH             ConcatMode = "udh"
	ConcatSARTLV          ConcatMode = "sar_tlv"
	ConcatProviderManaged ConcatMode = "provider_managed"
)

type Capabilities struct {
	SupportsAlphaSender     bool
	SupportsConcat          bool
	ConcatMode              ConcatMode
	SupportsUCS2            bool
	SupportsTRNLI           bool
	SupportsDLR             bool
	SupportsMO              bool
	SuffixReservedUnits     uint32
	MaxTPS                  uint32
	MaxValiditySeconds      uint32
	SupportedCountries      []string
	SupportedMessageClasses []MessageClass
	GSM7SingleUnits         uint32
	GSM7MultipartUnits      uint32
	GSM7TRSingleUnits       uint32
	GSM7TRMultipartUnits    uint32
	UCS2SingleUnits         uint32
	UCS2MultipartUnits      uint32
}

type NormalizedMessage struct {
	MessageID               string
	Class                   MessageClass
	DestinationToken        string
	EncryptedDestinationRef string
	EncryptedBodyRef        string
	Encoding                Encoding
	EncodedUnits            uint32
}

type Route struct {
	RouteID      string
	ProviderID   string
	CountryCode  string
	UnitPrice    core.Money
	Capabilities Capabilities
}

type QuoteRequest struct {
	Meta         core.RequestMeta
	DeploymentID string
	Message      NormalizedMessage
	Route        Route
}

type QuoteResult struct {
	QuoteID            string
	RouteID            string
	ProviderID         string
	Encoding           Encoding
	Segments           uint32
	Amount             core.Money
	CapabilitySnapshot string
	ExpiresAt          time.Time
}

type DuplicatePolicy string

const (
	PreferNoDuplicate DuplicatePolicy = "prefer_no_duplicate"
	PreferDelivery    DuplicatePolicy = "prefer_delivery"
)

type DispatchAttempt struct {
	Meta            core.RequestMeta
	DeploymentID    string
	DeploymentEpoch uint64
	MessageID       string
	AttemptID       string
	RouteID         string
	ProviderID      string
	DuplicatePolicy DuplicatePolicy
	Message         NormalizedMessage
}

type SubmitOutcome string

const (
	SubmitAccepted         SubmitOutcome = "accepted"
	SubmitRejected         SubmitOutcome = "rejected"
	SubmitRetryableFailure SubmitOutcome = "retryable_failure"
	SubmitUnknown          SubmitOutcome = "unknown"
)

const (
	ErrorPermanentInvalidDestination = "PERMANENT_INVALID_DESTINATION"
	ErrorPermanentSenderRejected     = "PERMANENT_SENDER_REJECTED"
	ErrorPermanentContentRejected    = "PERMANENT_CONTENT_REJECTED"
	ErrorTemporaryThrottled          = "TEMPORARY_THROTTLED"
	ErrorTemporaryQueueFull          = "TEMPORARY_QUEUE_FULL"
	ErrorTemporarySystem             = "TEMPORARY_SYSTEM_ERROR"
	ErrorTemporaryConnectionLost     = "TEMPORARY_CONNECTION_LOST"
	ErrorAuthenticationFailed        = "AUTHENTICATION_FAILED"
	ErrorNoRoute                     = "NO_ROUTE"
	ErrorUnknownProvider             = "UNKNOWN_PROVIDER_ERROR"
)

type SubmitResult struct {
	Outcome                     SubmitOutcome
	AcceptedAt                  time.Time
	ProviderMessageIDRaw        string
	ProviderMessageIDNormalized string
	CanonicalError              string
	RetryAfter                  time.Duration
	ReconciliationAfter         time.Time
	EvidenceRef                 string
}

type HealthStatus string
type CircuitState string

const (
	HealthHealthy   HealthStatus = "healthy"
	HealthDegraded  HealthStatus = "degraded"
	HealthUnhealthy HealthStatus = "unhealthy"
	HealthUnknown   HealthStatus = "unknown"

	CircuitClosed   CircuitState = "closed"
	CircuitHalfOpen CircuitState = "half_open"
	CircuitOpen     CircuitState = "open"
)

type HealthRequest struct{ Meta core.RequestMeta }

type Health struct {
	Status       HealthStatus
	ObservedAt   time.Time
	LatencyMS    uint32
	AvailableTPS uint32
	CircuitState CircuitState
}

type CapabilitiesRequest struct{ Meta core.RequestMeta }

type DeliveryStatus string

const (
	DeliveryDelivered   DeliveryStatus = "delivered"
	DeliveryUndelivered DeliveryStatus = "undelivered"
	DeliveryExpired     DeliveryStatus = "expired"
	DeliveryRejected    DeliveryStatus = "rejected"
	DeliveryUnknown     DeliveryStatus = "unknown"
)

type RawDelivery struct {
	Meta                 core.RequestMeta
	EventID              string
	ProviderID           string
	ProviderMessageIDRaw string
	RawStatus            string
	ProviderOccurredAt   time.Time
	ReceivedAt           time.Time
	EvidenceRef          string
}

type NormalizedDelivery struct {
	EventID                     string
	ProviderID                  string
	ProviderMessageIDRaw        string
	ProviderMessageIDNormalized string
	Status                      DeliveryStatus
	ProviderOccurredAt          time.Time
	ReceivedAt                  time.Time
	EvidenceRef                 string
}

type InboundAction string

const (
	InboundMessage InboundAction = "message"
	InboundRET     InboundAction = "ret"
)

type RawInbound struct {
	Meta               core.RequestMeta
	ProviderID         string
	InboundID          string
	ShortCode          string
	SourceToken        string
	EncryptedSourceRef string
	EncryptedBodyRef   string
	RawAction          string
	ReceivedAt         time.Time
}

type NormalizedInbound struct {
	ProviderID         string
	InboundID          string
	ShortCode          string
	SourceToken        string
	EncryptedSourceRef string
	EncryptedBodyRef   string
	Action             InboundAction
	ReceivedAt         time.Time
}

// ProviderAdapter is the common port implemented by MockProvider and future real transports.
type ProviderAdapter interface {
	Quote(context.Context, QuoteRequest) (QuoteResult, error)
	Submit(context.Context, DispatchAttempt) (SubmitResult, error)
	Health(context.Context, HealthRequest) (Health, error)
	Capabilities(context.Context, CapabilitiesRequest) (Capabilities, error)
	ParseDeliveryReport(context.Context, RawDelivery) (NormalizedDelivery, error)
	ParseInbound(context.Context, RawInbound) (NormalizedInbound, error)
}

// Adapter is retained as a concise alias for callers that already scope imports as provider.
type Adapter = ProviderAdapter
