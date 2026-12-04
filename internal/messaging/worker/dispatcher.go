package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	providerport "github.com/kosmazlabs/smsforge/internal/integrations/provider"
	"github.com/kosmazlabs/smsforge/internal/messaging"
	"github.com/kosmazlabs/smsforge/internal/platform/telemetry"
)

var ErrDispatchConflict = errors.New("conflicting dispatch replay")

// DispatchEvent is the immutable provider-I/O command carried by
// message.dispatch.v1. EventID and AttemptID are broker-stable identities; a
// consumer must never manufacture either value while handling a replay.
type DispatchEvent struct {
	EventID         string
	DeploymentID    string
	TenantID        string
	MessageID       string
	AttemptID       string
	AttemptNumber   int
	RouteID         string
	ProviderID      string
	MessageClass    string
	DuplicatePolicy string
	RequestHash     [sha256.Size]byte
	DeploymentEpoch uint64
	CorrelationID   string
	ReadyAt         time.Time
}

type DispatchRecord struct {
	TenantID                string
	MessageID               string
	MessageClass            string
	DestinationToken        []byte
	EncryptedDestinationRef string
	EncryptedBodyRef        string
	Encoding                string
	EncodedUnits            uint32
	DuplicatePolicy         string
	RouteID                 string
	ProviderID              string
	RequestHash             [sha256.Size]byte
	DeploymentEpoch         uint64
}

type ClaimDecision string

const (
	Claimed           ClaimDecision = "claimed"
	CompletedReplay   ClaimDecision = "completed_replay"
	InFlightUnknown   ClaimDecision = "in_flight_unknown"
	ConflictingReplay ClaimDecision = "conflict"
)

type ClaimResult struct {
	Decision  ClaimDecision
	Work      DispatchRecord
	ClaimHash [sha256.Size]byte
}

type OutcomeCommand struct {
	TenantID                    string
	AttemptID                   string
	Outcome                     string
	ProviderMessageIDRaw        *string
	ProviderMessageIDNormalized *string
	CanonicalError              *string
	RespondedAt                 time.Time
	RetryAt                     *time.Time
	ReconciliationAfter         *time.Time
	ReconciliationID            *string
	EventID                     string
}

type DispatchRepository interface {
	ClaimAttempt(context.Context, DispatchEvent) (ClaimResult, error)
	StoreOutcome(context.Context, OutcomeCommand) (string, error)
}

type Dispatcher struct {
	deploymentID string
	provider     messaging.ProviderAdapter
	repository   DispatchRepository
	clock        Clock
}

// ids remains in the constructor for source compatibility with the other
// Phase 3 application services. Dispatch and reconciliation identities now
// come from the durable event and are deliberately not generated on replay.
func NewDispatcher(deploymentID string, provider messaging.ProviderAdapter, repository DispatchRepository, ids IDPort, clock Clock) (*Dispatcher, error) {
	if !validUUID(deploymentID) || provider == nil || repository == nil || ids == nil || clock == nil {
		return nil, ErrInvalidRequest
	}
	return &Dispatcher{deploymentID: deploymentID, provider: provider, repository: repository, clock: clock}, nil
}

type DispatchResult struct {
	AttemptID string
	Outcome   string
	Applied   bool
}

func (dispatcher *Dispatcher) Dispatch(ctx context.Context, event DispatchEvent) (DispatchResult, error) {
	if dispatcher == nil || ctx == nil || ctx.Err() != nil || !validDispatchEvent(event) || event.DeploymentID != dispatcher.deploymentID {
		return DispatchResult{}, ErrInvalidRequest
	}

	claim, err := dispatcher.repository.ClaimAttempt(ctx, event)
	if err != nil {
		return DispatchResult{}, ErrUnavailable
	}
	switch claim.Decision {
	case CompletedReplay:
		if claim.ClaimHash != DispatchClaimHash(event) {
			return DispatchResult{AttemptID: event.AttemptID}, ErrUnavailable
		}
		return DispatchResult{AttemptID: event.AttemptID, Outcome: string(CompletedReplay)}, nil
	case InFlightUnknown:
		if claim.ClaimHash != DispatchClaimHash(event) {
			return DispatchResult{AttemptID: event.AttemptID}, ErrUnavailable
		}
		return DispatchResult{AttemptID: event.AttemptID, Outcome: string(InFlightUnknown), Applied: true}, nil
	case ConflictingReplay:
		return DispatchResult{AttemptID: event.AttemptID, Outcome: string(ConflictingReplay)}, ErrDispatchConflict
	case Claimed:
		if !validClaim(event, claim) {
			return DispatchResult{AttemptID: event.AttemptID}, ErrUnavailable
		}
	default:
		return DispatchResult{AttemptID: event.AttemptID}, ErrUnavailable
	}

	work := claim.Work
	if cancellationErr := ctx.Err(); cancellationErr != nil {
		stored := dispatcher.outcome(event, providerport.SubmitResult{
			Outcome:        providerport.SubmitUnknown,
			CanonicalError: core.CodeOutcomeUnknown,
		}, cancellationErr)
		decision, storeErr := dispatcher.persistOutcome(context.WithoutCancel(ctx), stored)
		if storeErr != nil {
			return DispatchResult{AttemptID: event.AttemptID}, ErrUnavailable
		}
		return DispatchResult{AttemptID: event.AttemptID, Outcome: decision, Applied: decision != "not_applied"}, cancellationErr
	}

	providerContext, providerSpan, providerStarted := telemetry.StartProviderSubmit(ctx, event.ProviderID)
	result, submitErr := dispatcher.provider.Submit(providerContext, providerport.DispatchAttempt{
		Meta: core.RequestMeta{
			TenantID:       event.TenantID,
			AggregateID:    event.MessageID,
			IdempotencyKey: event.AttemptID,
			RequestHash:    hex.EncodeToString(event.RequestHash[:]),
		},
		DeploymentID:    dispatcher.deploymentID,
		DeploymentEpoch: event.DeploymentEpoch,
		MessageID:       event.MessageID,
		AttemptID:       event.AttemptID,
		RouteID:         event.RouteID,
		ProviderID:      event.ProviderID,
		DuplicatePolicy: providerport.DuplicatePolicy(event.DuplicatePolicy),
		Message: providerport.NormalizedMessage{
			MessageID:               event.MessageID,
			Class:                   providerport.MessageClass(event.MessageClass),
			DestinationToken:        hex.EncodeToString(work.DestinationToken),
			EncryptedDestinationRef: work.EncryptedDestinationRef,
			EncryptedBodyRef:        work.EncryptedBodyRef,
			Encoding:                providerport.Encoding(work.Encoding),
			EncodedUnits:            work.EncodedUnits,
		},
	})
	stored := dispatcher.outcome(event, result, submitErr)
	telemetry.RecordProviderSubmit(providerContext, providerSpan, providerStarted, event.ProviderID, stored.Outcome)
	decision, storeErr := dispatcher.persistOutcome(context.WithoutCancel(ctx), stored)
	if storeErr != nil {
		return DispatchResult{AttemptID: event.AttemptID}, ErrUnavailable
	}
	// Provider errors are application outcomes once the result (including an
	// ambiguous one) is durable. Returning nil lets the broker commit instead of
	// using transport redelivery as a provider retry mechanism.
	return DispatchResult{AttemptID: event.AttemptID, Outcome: decision, Applied: decision != "not_applied"}, nil
}

func (dispatcher *Dispatcher) persistOutcome(ctx context.Context, command OutcomeCommand) (string, error) {
	return dispatcher.repository.StoreOutcome(ctx, command)
}

func (dispatcher *Dispatcher) outcome(event DispatchEvent, result providerport.SubmitResult, submitErr error) OutcomeCommand {
	now := dispatcher.clock.Now().UTC()
	outcome := string(result.Outcome)
	canonicalError := nullableCanonicalError(result.CanonicalError)
	var adapterErr *core.AdapterError
	if errors.As(submitErr, &adapterErr) {
		switch {
		case adapterErr.Code == core.CodeSecurityFence, adapterErr.Ambiguous, adapterErr.Committed:
			outcome = string(providerport.SubmitUnknown)
		case adapterErr.Retryable:
			outcome = string(providerport.SubmitRetryableFailure)
		default:
			outcome = string(providerport.SubmitRejected)
		}
		canonicalError = nullableCanonicalError(adapterErr.Code)
	} else if submitErr != nil {
		outcome = string(providerport.SubmitUnknown)
		canonicalError = nullableCanonicalError(core.CodeOutcomeUnknown)
	}
	if outcome != string(providerport.SubmitAccepted) &&
		outcome != string(providerport.SubmitRejected) &&
		outcome != string(providerport.SubmitRetryableFailure) &&
		outcome != string(providerport.SubmitUnknown) {
		outcome = string(providerport.SubmitUnknown)
		canonicalError = nullableCanonicalError(core.CodeMalformedResponse)
	}
	command := OutcomeCommand{
		TenantID: event.TenantID, AttemptID: event.AttemptID, Outcome: outcome,
		CanonicalError: canonicalError, RespondedAt: now, EventID: event.EventID,
	}
	if result.ProviderMessageIDRaw != "" {
		command.ProviderMessageIDRaw = nullable(result.ProviderMessageIDRaw)
		normalized := result.ProviderMessageIDNormalized
		if normalized == "" {
			normalized, _ = messaging.NormalizeProviderMessageID(result.ProviderMessageIDRaw, messaging.ProviderIDAuto)
		}
		command.ProviderMessageIDNormalized = nullable(normalized)
	}
	switch outcome {
	case string(providerport.SubmitRetryableFailure):
		retryAt := now.Add(result.RetryAfter)
		if result.RetryAfter <= 0 {
			retryAt = now.Add(time.Second)
		}
		command.RetryAt = &retryAt
	case string(providerport.SubmitUnknown):
		reconcileAt := result.ReconciliationAfter
		if reconcileAt.IsZero() || !reconcileAt.After(now) {
			reconcileAt = now.Add(30 * time.Second)
		}
		// The dispatch event is already a unique, durable UUID. Reusing it for
		// the reconciliation case makes crash/replay creation deterministic.
		reconciliationID := event.EventID
		command.ReconciliationAfter = &reconcileAt
		command.ReconciliationID = &reconciliationID
	}
	return command
}

// DispatchClaimHash is shared with the PostgreSQL repository validation. The
// SQL RPC computes the same LF-delimited v1 canonical record and returns its
// SHA-256 digest; all variable identifiers are restricted to safe ASCII.
func DispatchClaimHash(event DispatchEvent) [sha256.Size]byte {
	canonical := "v1\n" + event.DeploymentID + "\n" + event.TenantID + "\n" + event.EventID + "\n" +
		event.MessageID + "\n" + event.AttemptID + "\n" + strconv.Itoa(event.AttemptNumber) + "\n" +
		event.RouteID + "\n" + event.ProviderID + "\n" + event.MessageClass + "\n" + event.DuplicatePolicy + "\n" +
		hex.EncodeToString(event.RequestHash[:]) + "\n" + strconv.FormatUint(event.DeploymentEpoch, 10) + "\n"
	return sha256.Sum256([]byte(canonical))
}

func validDispatchEvent(event DispatchEvent) bool {
	if !validUUID(event.EventID) || !validUUID(event.DeploymentID) || !validUUID(event.TenantID) ||
		!validUUID(event.MessageID) || !validUUID(event.AttemptID) || !validUUID(event.CorrelationID) ||
		event.AttemptNumber < 1 || event.AttemptNumber > 16 || event.DeploymentEpoch == 0 ||
		event.RequestHash == ([sha256.Size]byte{}) || event.ReadyAt.IsZero() ||
		!safeDispatchID(event.RouteID) || !safeDispatchID(event.ProviderID) {
		return false
	}
	switch event.MessageClass {
	case "otp", "transactional", "commercial":
	default:
		return false
	}
	return event.DuplicatePolicy == "prefer_no_duplicate" || event.DuplicatePolicy == "prefer_delivery"
}

func validClaim(event DispatchEvent, claim ClaimResult) bool {
	work := claim.Work
	return claim.ClaimHash == DispatchClaimHash(event) &&
		work.TenantID == event.TenantID && work.MessageID == event.MessageID &&
		work.MessageClass == event.MessageClass && work.DuplicatePolicy == event.DuplicatePolicy &&
		work.RouteID == event.RouteID && work.ProviderID == event.ProviderID &&
		work.RequestHash == event.RequestHash && work.DeploymentEpoch == event.DeploymentEpoch &&
		len(work.DestinationToken) == sha256.Size && work.EncryptedDestinationRef != "" &&
		work.EncryptedBodyRef != "" && work.Encoding != "" && work.EncodedUnits > 0
}

func safeDispatchID(value string) bool {
	if len(value) < 1 || len(value) > 128 {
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

func nullable(value string) *string {
	if value == "" {
		return nil
	}
	copy := value
	return &copy
}

func nullableCanonicalError(value string) *string {
	if value == "" {
		return nil
	}
	normalized := strings.Builder{}
	normalized.Grow(min(len(value)+2, 128))
	lastUnderscore := false
	for index := 0; index < len(value) && normalized.Len() < 128; index++ {
		character := value[index]
		if character >= 'a' && character <= 'z' {
			character -= 'a' - 'A'
		}
		valid := (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || character == '_'
		if !valid {
			character = '_'
		}
		if character == '_' && lastUnderscore {
			continue
		}
		normalized.WriteByte(character)
		lastUnderscore = character == '_'
	}
	result := strings.Trim(normalized.String(), "_")
	if result == "" {
		result = "INTEGRATION_ERROR"
	}
	if result[0] < 'A' || result[0] > 'Z' {
		result = "E_" + result
	}
	if len(result) < 3 {
		result += strings.Repeat("_", 3-len(result))
	}
	if len(result) > 128 {
		result = result[:128]
	}
	return nullable(result)
}
