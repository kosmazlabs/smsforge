package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	providerport "github.com/kosmazlabs/smsforge/internal/integrations/provider"
	"github.com/kosmazlabs/smsforge/internal/messaging"
)

// reconciliationPersistenceMinimumDelay covers the five-second settlement
// budget, the database functions' statement_timestamp()+1 second lower bound,
// and a bounded clock/transport margin. A provider's RetryAfter is a minimum,
// so extending a shorter hint is safe; sending a one-second absolute timestamp
// unchanged can already be stale when PostgreSQL validates it.
const reconciliationPersistenceMinimumDelay = 10 * time.Second

type ReconciliationWork struct {
	CaseID      string
	TenantID    string
	AttemptID   string
	MessageID   string
	ProviderID  string
	RequestHash [sha256.Size]byte
	CheckCount  int
}

type ReconciliationResolution struct {
	TenantID                    string
	AttemptID                   string
	Resolution                  string
	ProviderMessageIDRaw        *string
	ProviderMessageIDNormalized *string
	DeliveryStatus              *string
	ProviderOccurredAt          *time.Time
	EvidenceRef                 string
	RetryAt                     *time.Time
	EventID                     string
	OutboxID                    *string
	OutboxPayload               []byte
}

type ReconciliationDeferral struct {
	TenantID    string
	AttemptID   string
	NextCheck   time.Time
	ErrorCode   string
	EvidenceRef *string
}

// ReconciliationSettlement binds a due-work observation to exactly one
// atomic resolution or deferral. Persistence implementations must compare
// Expected with the row they claim before applying either command.
type ReconciliationSettlement struct {
	Expected   ReconciliationWork
	Resolution *ReconciliationResolution
	Deferral   *ReconciliationDeferral
}

// DueReconciliationRepository discovers work inside an already authenticated
// tenant scope and atomically claims and settles the exact row observed. The
// discovery call is read-only; provider lookup therefore happens before the
// first reconciliation mutation.
type DueReconciliationRepository interface {
	FindDueReconciliation(context.Context, Identity, string) (ReconciliationWork, bool, error)
	SettleReconciliation(context.Context, Identity, ReconciliationSettlement) (string, error)
}

type Reconciler struct {
	deploymentID string
	provider     providerport.OutcomeQuerier
	repository   DueReconciliationRepository
	ids          IDPort
	clock        Clock
}

func NewReconciler(deploymentID string, provider providerport.OutcomeQuerier, repository DueReconciliationRepository, ids IDPort, clock Clock) (*Reconciler, error) {
	if !validUUID(deploymentID) || provider == nil || repository == nil || ids == nil || clock == nil {
		return nil, ErrInvalidRequest
	}
	return &Reconciler{deploymentID: deploymentID, provider: provider, repository: repository, ids: ids, clock: clock}, nil
}

type ReconciliationResult struct {
	AttemptID string
	Decision  string
	Applied   bool
}

func (reconciler *Reconciler) resolutionCommand(identity Identity, work ReconciliationWork, result providerport.QueryOutcomeResult) (ReconciliationResolution, error) {
	now := reconciler.clock.Now().UTC()
	if result.ObservedAt.IsZero() || result.ObservedAt.Before(now.Add(-5*time.Minute)) ||
		result.ObservedAt.After(now.Add(5*time.Minute)) || !validEvidenceReference(result.EvidenceRef) {
		return ReconciliationResolution{}, ErrUnavailable
	}
	eventID, err := reconciler.ids.NewID()
	if err != nil || !validUUID(eventID) {
		return ReconciliationResolution{}, ErrUnavailable
	}
	command := ReconciliationResolution{TenantID: work.TenantID, AttemptID: work.AttemptID,
		Resolution: string(result.Status), EvidenceRef: result.EvidenceRef, EventID: eventID}

	switch result.Status {
	case providerport.ReconciliationAccepted, providerport.ReconciliationDeliveryObserved:
		if !result.Authoritative || result.ProviderMessageIDRaw == "" {
			return ReconciliationResolution{}, ErrUnavailable
		}
		normalized := result.ProviderMessageIDNormalized
		if normalized == "" {
			normalized, _ = messaging.NormalizeProviderMessageID(result.ProviderMessageIDRaw, messaging.ProviderIDAuto)
		}
		if normalized == "" {
			return ReconciliationResolution{}, ErrUnavailable
		}
		command.ProviderMessageIDRaw = nullable(result.ProviderMessageIDRaw)
		command.ProviderMessageIDNormalized = nullable(normalized)
		if result.Status == providerport.ReconciliationDeliveryObserved {
			status, ok := canonicalDeliveryStatus(result.DeliveryStatus)
			if !ok || result.ProviderOccurredAt.IsZero() || result.ProviderOccurredAt.After(now.Add(5*time.Minute)) {
				return ReconciliationResolution{}, ErrUnavailable
			}
			command.DeliveryStatus = nullable(status)
			occurred := result.ProviderOccurredAt.UTC()
			command.ProviderOccurredAt = &occurred
			outboxID, idErr := reconciler.ids.NewID()
			if idErr != nil || !validUUID(outboxID) {
				return ReconciliationResolution{}, ErrUnavailable
			}
			command.OutboxID = nullable(outboxID)
			token := sha256.Sum256([]byte(work.ProviderID + "\x00" + normalized))
			payload, marshalErr := json.Marshal(map[string]any{
				"event_id": eventID, "event_type": "delivery.received", "schema_version": 1,
				"deployment_id": identity.DeploymentID, "tenant_id": identity.TenantID,
				"aggregate_id": work.MessageID, "correlation_id": identity.RequestID,
				"causation_id": nil, "traceparent": nil, "occurred_at": now,
				"payload": map[string]any{
					"attempt_id": work.AttemptID, "provider_id": work.ProviderID,
					"provider_message_token": hex.EncodeToString(token[:]),
					"delivery_status":        string(result.DeliveryStatus), "canonical_error": nil,
					"provider_occurred_at": occurred, "received_at": now, "evidence_ref": result.EvidenceRef,
				},
			})
			if marshalErr != nil || len(payload) > messaging.MaxEventBytes {
				return ReconciliationResolution{}, ErrUnavailable
			}
			command.OutboxPayload = payload
		}
	case providerport.ReconciliationNotFound:
		if !result.Authoritative || result.ProviderMessageIDRaw != "" || result.ProviderMessageIDNormalized != "" || result.DeliveryStatus != "" {
			return ReconciliationResolution{}, ErrUnavailable
		}
		retryAfter := result.RetryAfter
		if retryAfter < reconciliationPersistenceMinimumDelay {
			retryAfter = reconciliationPersistenceMinimumDelay
		}
		if retryAfter > 15*time.Minute {
			retryAfter = 15 * time.Minute
		}
		retryAt := now.Add(retryAfter)
		command.RetryAt = &retryAt
	case providerport.ReconciliationManual:
		if result.ProviderMessageIDRaw != "" || result.ProviderMessageIDNormalized != "" || result.DeliveryStatus != "" {
			return ReconciliationResolution{}, ErrUnavailable
		}
	default:
		return ReconciliationResolution{}, ErrUnavailable
	}
	return command, nil
}

func validQueryOutcomeResult(now time.Time, result providerport.QueryOutcomeResult) bool {
	if now.IsZero() || result.ObservedAt.IsZero() ||
		result.ObservedAt.Before(now.Add(-5*time.Minute)) ||
		result.ObservedAt.After(now.Add(5*time.Minute)) ||
		!validEvidenceReference(result.EvidenceRef) {
		return false
	}
	noProviderIdentity := result.ProviderMessageIDRaw == "" &&
		result.ProviderMessageIDNormalized == ""
	noDelivery := result.DeliveryStatus == "" && result.ProviderOccurredAt.IsZero()
	boundedRetry := result.RetryAfter >= time.Second && result.RetryAfter <= 15*time.Minute

	switch result.Status {
	case providerport.ReconciliationAccepted:
		normalized, err := messaging.NormalizeProviderMessageID(
			result.ProviderMessageIDRaw, messaging.ProviderIDAuto,
		)
		return result.Authoritative && err == nil && normalized != "" &&
			normalized == result.ProviderMessageIDNormalized &&
			result.DeliveryStatus == "" && result.ProviderOccurredAt.IsZero() &&
			result.RetryAfter == 0
	case providerport.ReconciliationDeliveryObserved:
		normalized, err := messaging.NormalizeProviderMessageID(
			result.ProviderMessageIDRaw, messaging.ProviderIDAuto,
		)
		_, deliveryOK := canonicalDeliveryStatus(result.DeliveryStatus)
		return result.Authoritative && err == nil && normalized != "" &&
			normalized == result.ProviderMessageIDNormalized && deliveryOK &&
			!result.ProviderOccurredAt.IsZero() &&
			!result.ProviderOccurredAt.After(now.Add(5*time.Minute)) &&
			result.RetryAfter == 0
	case providerport.ReconciliationNotFound:
		return result.Authoritative && noProviderIdentity && noDelivery && boundedRetry
	case providerport.ReconciliationInconclusive:
		return !result.Authoritative && noProviderIdentity && noDelivery && boundedRetry
	case providerport.ReconciliationManual:
		return !result.Authoritative && noProviderIdentity && noDelivery && result.RetryAfter == 0
	default:
		return false
	}
}

func validReconciliationWork(work ReconciliationWork, tenantID, attemptID string) bool {
	return work.TenantID == tenantID && work.AttemptID == attemptID && validUUID(work.CaseID) &&
		validUUID(work.MessageID) && work.ProviderID != "" && work.RequestHash != ([sha256.Size]byte{}) &&
		work.CheckCount >= 1 && work.CheckCount <= 100
}

func validEvidenceReference(value string) bool {
	if len(value) < 9 || len(value) > 512 {
		return false
	}
	for _, prefix := range []string{"evidence://", "vault://", "enc://"} {
		if len(value) >= len(prefix)+3 && value[:len(prefix)] == prefix {
			for index := len(prefix); index < len(value); index++ {
				character := value[index]
				if !((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
					(character >= '0' && character <= '9') || character == '.' || character == '_' ||
					character == ':' || character == '/' || character == '-') {
					return false
				}
			}
			return true
		}
	}
	return false
}

func canonicalDeliveryStatus(status providerport.DeliveryStatus) (string, bool) {
	switch status {
	case providerport.DeliveryDelivered:
		return "DELIVERED", true
	case providerport.DeliveryUndelivered:
		return "UNDELIVERED", true
	case providerport.DeliveryExpired:
		return "EXPIRED", true
	case providerport.DeliveryRejected:
		return "REJECTED_BY_PROVIDER", true
	default:
		return "", false
	}
}
