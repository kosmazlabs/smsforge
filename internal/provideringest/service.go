// Package provideringest owns the authenticated provider DLR/MO ingress
// boundary. Provider-specific parsing stops at the adapter; all durable state,
// ledger and webhook effects are delegated to one transactional repository RPC.
package provideringest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
)

const (
	OutcomeApplied   = "applied"
	OutcomeReplay    = "replay"
	OutcomeStale     = "stale"
	OutcomeUnmatched = "unmatched"
)

var (
	ErrInvalidConfig            = errors.New("provider ingest: invalid configuration")
	ErrInvalidCallback          = errors.New("provider ingest: invalid callback")
	ErrInvalidProviderSemantics = errors.New("provider ingest: invalid provider semantics")
	ErrUnauthorized             = errors.New("provider ingest: callback authentication failed")
	ErrUnknownOutcome           = errors.New("provider ingest: unknown outcome quarantined")
	ErrUnavailable              = errors.New("provider ingest: durable application unavailable")
	ErrConflict                 = errors.New("provider ingest: event identity conflict")
)

type Clock interface{ Now() time.Time }

type Principal struct {
	TenantID   string
	ProviderID string
}

type DeliveryCallback struct {
	ProviderEventID      string    `json:"provider_event_id"`
	ProviderMessageIDRaw string    `json:"provider_message_id"`
	RawStatus            string    `json:"status"`
	ProviderOccurredAt   time.Time `json:"provider_occurred_at"`
	ReceivedAt           time.Time `json:"received_at"`
	EvidenceRef          string    `json:"evidence_ref"`
}

type InboundCallback struct {
	ProviderInboundID  string    `json:"provider_inbound_id"`
	ShortCode          string    `json:"short_code"`
	SourceToken        string    `json:"source_token"`
	EncryptedSourceRef string    `json:"encrypted_source_ref"`
	EncryptedBodyRef   string    `json:"encrypted_body_ref"`
	RawAction          string    `json:"action"`
	ReceivedAt         time.Time `json:"received_at"`
}

type DeliveryCommand struct {
	TenantID                    string
	EventID                     string
	ProviderEventID             string
	ProviderID                  string
	ProviderMessageIDRaw        string
	ProviderMessageIDNormalized string
	ProviderMessageToken        string
	CanonicalStatus             string
	ProviderOccurredAt          time.Time
	ReceivedAt                  time.Time
	EvidenceRef                 string
	RequestHash                 [sha256.Size]byte
	DeliveryOutboxID            string
}

type InboundCommand struct {
	TenantID           string
	ID                 string
	ProviderID         string
	ProviderInboundID  string
	ShortCode          string
	ShortCodeID        string
	SourceToken        [sha256.Size]byte
	EncryptedSourceRef string
	EncryptedBodyRef   string
	Action             string
	ReceivedAt         time.Time
	RequestHash        [sha256.Size]byte
	InboundOutboxID    string
}

type ApplyResult struct {
	Outcome    string `json:"outcome"`
	ResourceID string `json:"resource_id"`
}

type Repository interface {
	ApplyDelivery(context.Context, DeliveryCommand) (ApplyResult, error)
	ApplyInbound(context.Context, InboundCommand) (ApplyResult, error)
}

type Service struct {
	deploymentID string
	providerID   string
	adapter      provider.ProviderAdapter
	repository   Repository
	clock        Clock
}

func NewService(deploymentID, providerID string, adapter provider.ProviderAdapter, repository Repository, clock Clock) (*Service, error) {
	if !validUUID(deploymentID) || !safeOpaque(providerID, 128) || adapter == nil || repository == nil || clock == nil {
		return nil, ErrInvalidConfig
	}
	return &Service{deploymentID: deploymentID, providerID: providerID, adapter: adapter, repository: repository, clock: clock}, nil
}

func (service *Service) ApplyDelivery(ctx context.Context, principal Principal, callback DeliveryCallback) (ApplyResult, error) {
	if service == nil || ctx == nil || ctx.Err() != nil || !service.validPrincipal(principal) || !validDeliveryCallback(callback, service.clock.Now()) {
		return ApplyResult{}, ErrInvalidCallback
	}
	rawHash := callbackHash("delivery", principal.TenantID, principal.ProviderID, callback.ProviderEventID,
		callback.ProviderMessageIDRaw, callback.RawStatus, callback.ProviderOccurredAt.UTC().Format(time.RFC3339Nano),
		callback.ReceivedAt.UTC().Format(time.RFC3339Nano), callback.EvidenceRef)
	normalized, err := service.adapter.ParseDeliveryReport(ctx, provider.RawDelivery{
		Meta:    core.RequestMeta{TenantID: principal.TenantID, AggregateID: callback.ProviderEventID, RequestHash: hex.EncodeToString(rawHash[:])},
		EventID: callback.ProviderEventID, ProviderID: principal.ProviderID,
		ProviderMessageIDRaw: callback.ProviderMessageIDRaw, RawStatus: callback.RawStatus,
		ProviderOccurredAt: callback.ProviderOccurredAt.UTC(), ReceivedAt: callback.ReceivedAt.UTC(), EvidenceRef: callback.EvidenceRef,
	})
	if err != nil {
		return ApplyResult{}, classifyProviderParseError(err)
	}
	if normalized.Status == provider.DeliveryUnknown {
		return ApplyResult{}, ErrUnknownOutcome
	}
	canonical, ok := canonicalDeliveryStatus(normalized.Status)
	if !ok || normalized.EventID != callback.ProviderEventID || normalized.ProviderID != principal.ProviderID ||
		normalized.ProviderMessageIDRaw != callback.ProviderMessageIDRaw || !safeOpaque(normalized.ProviderMessageIDNormalized, 128) ||
		normalized.ProviderOccurredAt.IsZero() || normalized.ReceivedAt.IsZero() || normalized.EvidenceRef != callback.EvidenceRef {
		return ApplyResult{}, ErrInvalidProviderSemantics
	}
	eventID := StableUUID(service.deploymentID, principal.TenantID, principal.ProviderID, "delivery", callback.ProviderEventID)
	command := DeliveryCommand{
		TenantID: principal.TenantID, EventID: eventID, ProviderEventID: callback.ProviderEventID,
		ProviderID: principal.ProviderID, ProviderMessageIDRaw: normalized.ProviderMessageIDRaw,
		ProviderMessageIDNormalized: normalized.ProviderMessageIDNormalized,
		ProviderMessageToken:        token(normalized.ProviderMessageIDNormalized),
		CanonicalStatus:             canonical, ProviderOccurredAt: normalized.ProviderOccurredAt.UTC(),
		ReceivedAt: normalized.ReceivedAt.UTC(), EvidenceRef: normalized.EvidenceRef,
		RequestHash: rawHash, DeliveryOutboxID: StableUUID(eventID, "delivery-outbox"),
	}
	result, err := service.repository.ApplyDelivery(ctx, command)
	return validateResult(result, eventID, err)
}

func (service *Service) ApplyInbound(ctx context.Context, principal Principal, callback InboundCallback) (ApplyResult, error) {
	if service == nil || ctx == nil || ctx.Err() != nil || !service.validPrincipal(principal) || !validInboundCallback(callback, service.clock.Now()) {
		return ApplyResult{}, ErrInvalidCallback
	}
	rawHash := callbackHash("inbound", principal.TenantID, principal.ProviderID, callback.ProviderInboundID,
		callback.ShortCode, callback.SourceToken, callback.EncryptedSourceRef, callback.EncryptedBodyRef,
		callback.RawAction, callback.ReceivedAt.UTC().Format(time.RFC3339Nano))
	normalized, err := service.adapter.ParseInbound(ctx, provider.RawInbound{
		Meta:       core.RequestMeta{TenantID: principal.TenantID, AggregateID: callback.ProviderInboundID, RequestHash: hex.EncodeToString(rawHash[:])},
		ProviderID: principal.ProviderID, InboundID: callback.ProviderInboundID, ShortCode: callback.ShortCode,
		SourceToken: callback.SourceToken, EncryptedSourceRef: callback.EncryptedSourceRef,
		EncryptedBodyRef: callback.EncryptedBodyRef, RawAction: callback.RawAction, ReceivedAt: callback.ReceivedAt.UTC(),
	})
	if err != nil {
		return ApplyResult{}, classifyProviderParseError(err)
	}
	if normalized.ProviderID != principal.ProviderID || normalized.InboundID != callback.ProviderInboundID ||
		!validShortCode(normalized.ShortCode) || !safeOpaque(normalized.SourceToken, 256) ||
		!encryptedReference(normalized.EncryptedSourceRef) || !encryptedReference(normalized.EncryptedBodyRef) || normalized.ReceivedAt.IsZero() {
		return ApplyResult{}, ErrInvalidProviderSemantics
	}
	action := string(normalized.Action)
	if action != string(provider.InboundMessage) && action != string(provider.InboundRET) {
		return ApplyResult{}, ErrUnknownOutcome
	}
	id := StableUUID(service.deploymentID, principal.TenantID, principal.ProviderID, "inbound", callback.ProviderInboundID)
	command := InboundCommand{
		TenantID: principal.TenantID, ID: id, ProviderID: principal.ProviderID,
		ProviderInboundID: normalized.InboundID, ShortCode: normalized.ShortCode,
		ShortCodeID: StableUUID(service.deploymentID, principal.TenantID, "short-code", normalized.ShortCode),
		SourceToken: sha256.Sum256([]byte(normalized.SourceToken)), EncryptedSourceRef: normalized.EncryptedSourceRef,
		EncryptedBodyRef: normalized.EncryptedBodyRef, Action: action, ReceivedAt: normalized.ReceivedAt.UTC(),
		RequestHash: rawHash, InboundOutboxID: StableUUID(id, "inbound-outbox"),
	}
	result, err := service.repository.ApplyInbound(ctx, command)
	return validateResult(result, id, err)
}

func (service *Service) validPrincipal(principal Principal) bool {
	return validUUID(principal.TenantID) && principal.ProviderID == service.providerID
}

func classifyProviderParseError(err error) error {
	if err == nil {
		return nil
	}
	var adapterErr *core.AdapterError
	if !errors.As(err, &adapterErr) || adapterErr == nil || !safeOpaque(adapterErr.Code, 128) {
		return ErrUnavailable
	}
	if adapterErr.Retryable || adapterErr.Ambiguous || adapterErr.Committed ||
		adapterErr.RetryAfter != 0 {
		return ErrUnavailable
	}
	switch adapterErr.Kind {
	case core.ErrorMalformed, core.ErrorPermanent:
		return ErrInvalidProviderSemantics
	case core.ErrorValidation:
		return ErrInvalidCallback
	default:
		return ErrUnavailable
	}
}

func validateResult(result ApplyResult, expectedID string, err error) (ApplyResult, error) {
	if err != nil {
		if errors.Is(err, ErrConflict) {
			return ApplyResult{}, ErrConflict
		}
		return ApplyResult{}, ErrUnavailable
	}
	if result.ResourceID != expectedID || (result.Outcome != OutcomeApplied && result.Outcome != OutcomeReplay &&
		result.Outcome != OutcomeStale && result.Outcome != OutcomeUnmatched) {
		return ApplyResult{}, ErrUnavailable
	}
	return result, nil
}

func canonicalDeliveryStatus(status provider.DeliveryStatus) (string, bool) {
	switch status {
	case provider.DeliveryDelivered:
		return "DELIVERED", true
	case provider.DeliveryUndelivered:
		return "UNDELIVERED", true
	case provider.DeliveryExpired:
		return "EXPIRED", true
	case provider.DeliveryRejected:
		return "REJECTED_BY_PROVIDER", true
	default:
		return "", false
	}
}

func callbackHash(parts ...string) [sha256.Size]byte {
	hash := sha256.New()
	for _, part := range parts {
		_, _ = fmt.Fprintf(hash, "%d:", len(part))
		_, _ = hash.Write([]byte(part))
	}
	var result [sha256.Size]byte
	copy(result[:], hash.Sum(nil))
	return result
}

func token(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

// StableUUID derives a lower-case RFC 4122 UUID from non-secret canonical
// identity. It is stable across provider retries and never embeds provider data.
func StableUUID(parts ...string) string {
	digest := callbackHash(parts...)
	digest[6] = (digest[6] & 0x0f) | 0x50
	digest[8] = (digest[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", digest[0:4], digest[4:6], digest[6:8], digest[8:10], digest[10:16])
}

func validDeliveryCallback(callback DeliveryCallback, now time.Time) bool {
	return safeOpaque(callback.ProviderEventID, 200) && safeOpaque(callback.ProviderMessageIDRaw, 128) &&
		safeOpaque(callback.RawStatus, 64) && !callback.ProviderOccurredAt.IsZero() && !callback.ReceivedAt.IsZero() &&
		!now.IsZero() && !callback.ProviderOccurredAt.After(callback.ReceivedAt.Add(24*time.Hour)) &&
		!callback.ReceivedAt.After(now.UTC().Add(5*time.Minute)) && evidenceReference(callback.EvidenceRef)
}

func validInboundCallback(callback InboundCallback, now time.Time) bool {
	return safeOpaque(callback.ProviderInboundID, 128) && validShortCode(callback.ShortCode) &&
		safeOpaque(callback.SourceToken, 256) && encryptedReference(callback.EncryptedSourceRef) &&
		encryptedReference(callback.EncryptedBodyRef) && safeOpaque(callback.RawAction, 32) &&
		!callback.ReceivedAt.IsZero() && !now.IsZero() && !callback.ReceivedAt.After(now.UTC().Add(5*time.Minute))
}

func evidenceReference(value string) bool {
	return reference(value, []string{"evidence://", "vault://", "enc://"}, 512)
}

func encryptedReference(value string) bool {
	return reference(value, []string{"enc://", "vault://"}, 512)
}

func reference(value string, prefixes []string, maximum int) bool {
	if len(value) < 9 || len(value) > maximum || strings.ContainsAny(value, "\x00\r\n\t ") {
		return false
	}
	for _, prefix := range prefixes {
		if strings.HasPrefix(value, prefix) && len(value) >= len(prefix)+3 {
			return true
		}
	}
	return false
}

func validShortCode(value string) bool {
	if len(value) < 2 || len(value) > 20 {
		return false
	}
	for _, character := range value {
		if !((character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9')) {
			return false
		}
	}
	return true
}

func safeOpaque(value string, maximum int) bool {
	if value == "" || len(value) > maximum || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if character < 0x21 || character == 0x7f {
			return false
		}
	}
	return true
}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return value[14] >= '1' && value[14] <= '8' && strings.ContainsRune("89ab", rune(value[19]))
}
