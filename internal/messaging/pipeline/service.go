// Package pipeline implements the broker-facing compliance, quote, billing, and routing
// stages. PostgreSQL remains the state machine and idempotency authority; this
// package only validates contracts and prepares closed stage commands.
package pipeline

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
	"github.com/kosmazlabs/smsforge/internal/platform/redpanda"
	"github.com/kosmazlabs/smsforge/internal/platform/telemetry"
)

const (
	StageCompliance = "compliance"
	StageQuote      = "quote"
	StageBilling    = "billing"
	StageRouting    = "routing"

	TopicAccepted    = "messages.accepted.v1"
	TopicCleared     = "messages.cleared.v1"
	TopicFunded      = "messages.funded.v1"
	TopicQuoted      = "messages.quoted.v1"
	TopicDispatch    = "messages.dispatch.v1"
	TopicPriorityOTP = "messages.priority.otp.v1"
)

var (
	ErrInvalidConfig   = errors.New("pipeline: invalid configuration")
	ErrInvalidEvent    = errors.New("pipeline: invalid event")
	ErrPoisonEvent     = errors.New("pipeline: unscoped poison event")
	ErrRetryable       = errors.New("pipeline: retryable dependency failure")
	ErrStageConflict   = errors.New("pipeline: durable stage conflict")
	ErrCorruptSnapshot = errors.New("pipeline: corrupt message snapshot")
	ErrProviderPayload = errors.New("pipeline: provider payload preparation failed")
)

type Scope struct {
	TenantID  string
	ActorID   string
	RequestID string
}

type MessageSnapshot struct {
	MessageID               string
	BatchID                 string
	State                   string
	MessageClass            string
	DuplicatePolicy         string
	AcceptedAt              time.Time
	RouteID                 string
	ProviderID              string
	Encoding                string
	EncodedUnits            int
	Segments                int
	EncryptedDestinationRef string
	EncryptedBodyRef        string
	QuotedAmountMinor       int64
	QuotedCurrency          string
	QuoteSnapshotHash       []byte
	QuoteID                 string
	QuoteExpiresAt          time.Time
	RequestHash             []byte
	ComplianceSnapshotID    string
	CompliancePolicyVersion string
}

type ComplianceDecision struct {
	SnapshotID    string
	Decision      string
	ReasonCode    string
	PolicyVersion string
	DecidedAt     time.Time
	Found         bool
}

type ApplyCommand struct {
	Scope            Scope
	Stage            string
	EventID          string
	EventType        string
	SchemaVersion    int
	MessageID        string
	EventPayloadHash [sha256.Size]byte
	Result           map[string]any
	OutboxID         string
	OutboxTopic      string
	OutboxPayload    []byte
	ProviderPayload  *ProviderPayloadMaterial
}

type ProviderPayloadRequest struct {
	Scope                   Scope
	MessageID               string
	ProviderID              string
	EncryptedDestinationRef string
	EncryptedBodyRef        string
}

type ProviderPayloadMaterial struct {
	ProviderID              string
	EncryptedDestinationRef string
	EncryptedBodyRef        string
	Format                  string
	KeyRef                  string
	Nonce                   []byte
	Ciphertext              []byte
	CiphertextHash          [sha256.Size]byte
}

type ProviderPayloadWriter interface {
	Prepare(context.Context, ProviderPayloadRequest) (ProviderPayloadMaterial, error)
}

type DeadLetter struct {
	Scope         Scope
	ID            string
	EventID       string
	EventType     string
	SchemaVersion int
	FailureClass  string
	OriginalEvent []byte
	FailedAt      time.Time
}

type Repository interface {
	Replayed(context.Context, Scope, string, string, [sha256.Size]byte) (bool, error)
	Snapshot(context.Context, Scope, string) (MessageSnapshot, error)
	ComplianceDecision(context.Context, Scope, string) (ComplianceDecision, error)
	Apply(context.Context, ApplyCommand) (string, error)
	StoreDeadLetter(context.Context, DeadLetter) error
}

type Clock interface{ Now() time.Time }

// ComplianceDecisionEvaluator optionally evaluates and records an immutable
// compliance.dispatch_decisions snapshot when no prior decision exists.
type ComplianceDecisionEvaluator interface {
	EvaluateComplianceDecision(context.Context, Scope, string) (ComplianceDecision, error)
}

type Config struct {
	DeploymentID           string
	SiteID                 string
	Stage                  string
	ActorID                string
	ProviderID             string
	QuoteTTL               time.Duration
	Repository             Repository
	ComplianceEvaluator    ComplianceDecisionEvaluator
	EpochAuthority         fencing.Authority
	Clock                  Clock
	ProviderPayloads       ProviderPayloadWriter
	RequireProviderPayload bool
}

type Service struct {
	deploymentID           string
	siteID                 string
	stage                  string
	actorID                string
	providerID             string
	quoteTTL               time.Duration
	repository             Repository
	complianceEvaluator    ComplianceDecisionEvaluator
	epoch                  fencing.Authority
	clock                  Clock
	providerPayloads       ProviderPayloadWriter
	requireProviderPayload bool
}

func New(config Config) (*Service, error) {
	if !validUUID(config.DeploymentID) || !validUUID(config.SiteID) || !validUUID(config.ActorID) ||
		config.Repository == nil || config.Clock == nil || !validStage(config.Stage) ||
		config.QuoteTTL < time.Minute || config.QuoteTTL > 24*time.Hour {
		return nil, ErrInvalidConfig
	}
	if (config.Stage == StageQuote || config.Stage == StageRouting) && !validUUID(config.ProviderID) {
		return nil, ErrInvalidConfig
	}
	if config.Stage == StageRouting && config.EpochAuthority == nil {
		return nil, ErrInvalidConfig
	}
	if (config.Stage != StageRouting && (config.ProviderPayloads != nil || config.RequireProviderPayload)) ||
		(config.Stage == StageRouting && config.RequireProviderPayload && config.ProviderPayloads == nil) {
		return nil, ErrInvalidConfig
	}
	return &Service{
		deploymentID: config.DeploymentID, siteID: config.SiteID, stage: config.Stage,
		actorID: config.ActorID, providerID: config.ProviderID, quoteTTL: config.QuoteTTL,
		repository: config.Repository, complianceEvaluator: config.ComplianceEvaluator,
		epoch: config.EpochAuthority, clock: config.Clock,
		providerPayloads: config.ProviderPayloads, requireProviderPayload: config.RequireProviderPayload,
	}, nil
}

func (service *Service) HandleMessage(ctx context.Context, message redpanda.Message) (returnErr error) {
	if service == nil || ctx == nil || ctx.Err() != nil || message.Topic != inputTopic(service.stage) ||
		message.Key == "" || len(message.Value) < 2 {
		return ErrInvalidEvent
	}
	now := service.clock.Now().UTC()
	if now.IsZero() {
		return ErrRetryable
	}
	envelope, err := decodeEnvelope(message.Value)
	if err != nil {
		return ErrPoisonEvent
	}
	if envelope.DeploymentID != service.deploymentID {
		return ErrPoisonEvent
	}
	ctx, err = telemetry.ContextWithTraceParent(ctx, envelope.Traceparent)
	if err != nil {
		return ErrPoisonEvent
	}
	ctx, span, started := telemetry.StartPipelineStage(ctx, service.stage)
	telemetryResult := "retryable"
	processedSegments := 0
	defer func() {
		result := telemetryResult
		if result == "dead_letter" && returnErr != nil {
			result = "retryable"
		}
		telemetry.RecordPipelineStage(ctx, span, started, service.stage, result, processedSegments)
	}()
	// Every downstream envelope is parented by this durable stage span rather
	// than remaining a sibling of the original HTTP acceptance span.
	envelope.Traceparent = telemetry.TraceParent(ctx)
	scope := Scope{TenantID: envelope.TenantID, ActorID: service.actorID, RequestID: envelope.CorrelationID}
	if message.Key != envelope.TenantID+":"+envelope.AggregateID ||
		envelope.EventType != inputEventType(service.stage) || envelope.SchemaVersion != 1 ||
		envelope.OccurredAt.After(now.Add(5*time.Minute)) {
		telemetryResult = "dead_letter"
		return service.deadLetter(ctx, scope, envelope, message.Value, "schema", now)
	}
	payloadHash := sha256.Sum256(message.Value)
	replayed, err := service.repository.Replayed(ctx, scope, service.stage, envelope.EventID, payloadHash)
	if err != nil {
		if errors.Is(err, ErrStageConflict) || errors.Is(err, ErrCorruptSnapshot) {
			telemetryResult = "dead_letter"
			return service.deadLetter(ctx, scope, envelope, message.Value, "permanent_domain", now)
		}
		return errors.Join(ErrRetryable, err)
	}
	if replayed {
		telemetryResult = "replay"
		return nil
	}

	snapshot, err := service.repository.Snapshot(ctx, scope, envelope.AggregateID)
	if err != nil {
		if errors.Is(err, ErrStageConflict) || errors.Is(err, ErrCorruptSnapshot) {
			telemetryResult = "dead_letter"
			return service.deadLetter(ctx, scope, envelope, message.Value, "permanent_domain", now)
		}
		return errors.Join(ErrRetryable, err)
	}
	if snapshot.MessageID != envelope.AggregateID {
		telemetryResult = "dead_letter"
		return service.deadLetter(ctx, scope, envelope, message.Value, "permanent_domain", now)
	}

	command, err := service.command(ctx, envelope, snapshot, payloadHash, now)
	if err != nil {
		if errors.Is(err, ErrInvalidEvent) || errors.Is(err, ErrStageConflict) || errors.Is(err, ErrCorruptSnapshot) {
			telemetryResult = "dead_letter"
			return service.deadLetter(ctx, scope, envelope, message.Value, "permanent_domain", now)
		}
		return errors.Join(ErrRetryable, err)
	}
	if command.ProviderPayload != nil {
		defer zeroProviderPayload(command.ProviderPayload)
	}
	decision, err := service.repository.Apply(ctx, command)
	if err != nil {
		if errors.Is(err, ErrStageConflict) {
			telemetryResult = "dead_letter"
			return service.deadLetter(ctx, scope, envelope, message.Value, "permanent_domain", now)
		}
		return errors.Join(ErrRetryable, err)
	}
	if decision != "applied" && decision != "replay" {
		return errors.Join(ErrRetryable, ErrCorruptSnapshot)
	}
	telemetryResult = decision
	if decision == "applied" {
		processedSegments = snapshot.Segments
	}
	return nil
}

func (service *Service) command(
	ctx context.Context,
	envelope eventEnvelope,
	snapshot MessageSnapshot,
	payloadHash [sha256.Size]byte,
	now time.Time,
) (ApplyCommand, error) {
	base := ApplyCommand{
		Scope: Scope{TenantID: envelope.TenantID, ActorID: service.actorID, RequestID: envelope.CorrelationID},
		Stage: service.stage, EventID: envelope.EventID, EventType: envelope.EventType,
		SchemaVersion: envelope.SchemaVersion, MessageID: envelope.AggregateID,
		EventPayloadHash: payloadHash,
	}
	switch service.stage {
	case StageCompliance:
		payload, err := decodePayload[acceptedPayload](envelope.Payload)
		if err != nil || payload.MessageID != envelope.AggregateID || payload.BatchID != snapshot.BatchID ||
			payload.MessageClass != snapshot.MessageClass || payload.DuplicatePolicy != snapshot.DuplicatePolicy ||
			!payload.AcceptedAt.Equal(snapshot.AcceptedAt.UTC()) || snapshot.State != "ACCEPTED" {
			return ApplyCommand{}, ErrInvalidEvent
		}
		decision, err := service.repository.ComplianceDecision(ctx, base.Scope, snapshot.MessageID)
		if err != nil {
			return ApplyCommand{}, err
		}
		if !decision.Found && service.complianceEvaluator != nil {
			decision, err = service.complianceEvaluator.EvaluateComplianceDecision(ctx, base.Scope, snapshot.MessageID)
			if err != nil {
				return ApplyCommand{}, err
			}
		}
		if !decision.Found {
			base.Result = map[string]any{
				"outcome": "blocked", "reason_code": "compliance_evidence_missing",
				"snapshot_id": nil, "policy_version": nil,
			}
			return base, nil
		}
		base.Result = map[string]any{
			"outcome": "blocked", "reason_code": decision.ReasonCode,
			"snapshot_id": decision.SnapshotID, "policy_version": decision.PolicyVersion,
		}
		if decision.Decision != "allow" {
			return base, nil
		}
		base.Result["outcome"] = "cleared"
		base.OutboxID = derivedUUID(envelope.EventID, "cleared-outbox")
		base.OutboxTopic = TopicCleared
		base.OutboxPayload, err = marshalEnvelope(envelope, base.OutboxID, "message.cleared", map[string]any{
			"message_id": snapshot.MessageID, "compliance_snapshot_id": decision.SnapshotID,
			"policy_version": decision.PolicyVersion, "cleared_at": envelope.OccurredAt,
		})
		return base, err

	case StageQuote:
		payload, err := decodePayload[clearedPayload](envelope.Payload)
		if err != nil || payload.MessageID != snapshot.MessageID || snapshot.State != "CLEARED" ||
			payload.ComplianceSnapshotID != snapshot.ComplianceSnapshotID ||
			payload.PolicyVersion != snapshot.CompliancePolicyVersion {
			return ApplyCommand{}, ErrInvalidEvent
		}
		if !validUUID(snapshot.RouteID) || snapshot.Encoding == "" || snapshot.Segments < 1 ||
			len(snapshot.QuoteSnapshotHash) != sha256.Size || snapshot.QuotedCurrency == "" ||
			snapshot.QuotedAmountMinor < 0 {
			base.Result = map[string]any{
				"outcome": "no_route", "reason_code": "no_eligible_route",
				"quote_id": nil, "provider_id": nil, "expires_at": nil,
			}
			return base, nil
		}
		expiresAt := envelope.OccurredAt.Add(service.quoteTTL).UTC()
		if !expiresAt.After(now) {
			base.Result = map[string]any{
				"outcome": "no_route", "reason_code": "quote_window_expired",
				"quote_id": nil, "provider_id": nil, "expires_at": nil,
			}
			return base, nil
		}
		quoteID := derivedUUID(envelope.EventID, "quote")
		base.OutboxID = derivedUUID(envelope.EventID, "quoted-outbox")
		base.OutboxTopic = TopicQuoted
		base.Result = map[string]any{
			"outcome": "quoted", "reason_code": "quote_snapshotted", "quote_id": quoteID,
			"provider_id": service.providerID, "expires_at": expiresAt,
		}
		base.OutboxPayload, err = marshalEnvelope(envelope, base.OutboxID, "message.quoted", map[string]any{
			"message_id": snapshot.MessageID, "quote_id": quoteID, "route_id": snapshot.RouteID,
			"provider_id": service.providerID, "encoding": snapshot.Encoding,
			"segments": snapshot.Segments, "amount": strconv.FormatInt(snapshot.QuotedAmountMinor, 10),
			"currency": snapshot.QuotedCurrency, "expires_at": expiresAt,
		})
		return base, err

	case StageBilling:
		payload, err := decodePayload[quotedPayload](envelope.Payload)
		if err != nil || payload.MessageID != snapshot.MessageID || snapshot.State != "QUOTED" ||
			payload.QuoteID != snapshot.QuoteID || payload.RouteID != snapshot.RouteID ||
			payload.ProviderID != snapshot.ProviderID || payload.Encoding != snapshot.Encoding ||
			payload.Segments != snapshot.Segments ||
			payload.Amount != strconv.FormatInt(snapshot.QuotedAmountMinor, 10) ||
			payload.Currency != snapshot.QuotedCurrency ||
			!payload.ExpiresAt.Equal(snapshot.QuoteExpiresAt.UTC()) ||
			!validUUID(payload.QuoteID) || !validOpaqueID(payload.RouteID) ||
			!validOpaqueID(payload.ProviderID) || payload.ExpiresAt.IsZero() ||
			!payload.ExpiresAt.After(now) || snapshot.QuotedAmountMinor <= 0 ||
			len(snapshot.QuoteSnapshotHash) != sha256.Size {
			return ApplyCommand{}, ErrInvalidEvent
		}
		holdID := derivedUUID(envelope.EventID, "hold")
		base.OutboxID = derivedUUID(envelope.EventID, "funded-outbox")
		base.OutboxTopic = TopicFunded
		base.Result = map[string]any{
			"reason_code": "message_quote_funding", "quote_id": payload.QuoteID,
			"route_id": payload.RouteID, "provider_id": payload.ProviderID,
			"encoding": payload.Encoding, "segments": payload.Segments,
			"amount": payload.Amount, "currency": payload.Currency,
			"expires_at": payload.ExpiresAt.UTC(), "hold_id": holdID, "funded_at": now,
		}
		fundedParent := envelope
		fundedParent.OccurredAt = now
		base.OutboxPayload, err = marshalEnvelope(fundedParent, base.OutboxID, "message.funded", map[string]any{
			"message_id": snapshot.MessageID, "hold_id": holdID,
			"amount": payload.Amount, "currency": payload.Currency, "funded_at": now,
		})
		return base, err

	case StageRouting:
		payload, err := decodePayload[fundedPayload](envelope.Payload)
		if err != nil || payload.MessageID != snapshot.MessageID || snapshot.State != "FUNDED" ||
			payload.Amount != strconv.FormatInt(snapshot.QuotedAmountMinor, 10) ||
			payload.Currency != snapshot.QuotedCurrency || snapshot.ProviderID != service.providerID ||
			!validOpaqueID(snapshot.RouteID) || len(snapshot.RequestHash) != sha256.Size {
			return ApplyCommand{}, ErrInvalidEvent
		}
		epoch, err := service.currentEpoch(ctx, now)
		if err != nil {
			return ApplyCommand{}, err
		}
		attemptID := derivedUUID(envelope.EventID, "attempt")
		base.OutboxID = derivedUUID(envelope.EventID, "dispatch-outbox")
		base.OutboxTopic = TopicDispatch
		if snapshot.MessageClass == "otp" {
			base.OutboxTopic = TopicPriorityOTP
		}
		base.Result = map[string]any{
			"outcome": "dispatch_ready", "reason_code": "funding_confirmed",
			"attempt_id": attemptID, "attempt_number": 1, "route_id": snapshot.RouteID,
			"provider_id": snapshot.ProviderID, "deployment_epoch": epoch,
		}
		base.OutboxPayload, err = marshalEnvelope(envelope, base.OutboxID, "message.dispatch", map[string]any{
			"message_id": snapshot.MessageID, "attempt_id": attemptID, "attempt_number": 1,
			"route_id": snapshot.RouteID, "provider_id": snapshot.ProviderID,
			"message_class": snapshot.MessageClass, "duplicate_policy": snapshot.DuplicatePolicy,
			"request_hash": hex.EncodeToString(snapshot.RequestHash), "deployment_epoch": epoch,
			"ready_at": envelope.OccurredAt,
		})
		if err != nil {
			return ApplyCommand{}, err
		}
		if service.providerPayloads == nil {
			if service.requireProviderPayload {
				return ApplyCommand{}, ErrProviderPayload
			}
			return base, nil
		}
		material, err := service.providerPayloads.Prepare(ctx, ProviderPayloadRequest{
			Scope: base.Scope, MessageID: snapshot.MessageID, ProviderID: snapshot.ProviderID,
			EncryptedDestinationRef: snapshot.EncryptedDestinationRef,
			EncryptedBodyRef:        snapshot.EncryptedBodyRef,
		})
		if err != nil || !validProviderPayloadMaterial(material, snapshot) {
			zeroProviderPayload(&material)
			return ApplyCommand{}, ErrProviderPayload
		}
		base.ProviderPayload = &material
		return base, nil
	default:
		return ApplyCommand{}, ErrInvalidConfig
	}
}

func (service *Service) currentEpoch(ctx context.Context, now time.Time) (uint64, error) {
	if service.epoch == nil {
		return 0, ErrRetryable
	}
	snapshot, err := service.epoch.Current(ctx)
	if err != nil || snapshot.DeploymentID != service.deploymentID || snapshot.ActiveSiteID != service.siteID ||
		snapshot.Epoch == 0 || snapshot.Stage != fencing.StageAsyncEnabled || snapshot.ObservedAt.IsZero() ||
		snapshot.ValidUntil.IsZero() || snapshot.ObservedAt.After(now.Add(time.Second)) ||
		now.Sub(snapshot.ObservedAt) > 5*time.Second || !now.Before(snapshot.ValidUntil) {
		return 0, ErrRetryable
	}
	return snapshot.Epoch, nil
}

func validProviderPayloadMaterial(material ProviderPayloadMaterial, snapshot MessageSnapshot) bool {
	if material.ProviderID != snapshot.ProviderID ||
		material.EncryptedDestinationRef != snapshot.EncryptedDestinationRef ||
		material.EncryptedBodyRef != snapshot.EncryptedBodyRef ||
		(material.Format != "telnyx_rest_v1" && material.Format != "smpp_v1") ||
		(!strings.HasPrefix(material.KeyRef, "vault://") && !strings.HasPrefix(material.KeyRef, "kms://")) ||
		len(material.Nonce) != 12 || len(material.Ciphertext) < 18 || len(material.Ciphertext) > 256<<10 {
		return false
	}
	return sha256.Sum256(material.Ciphertext) == material.CiphertextHash
}

func zeroProviderPayload(material *ProviderPayloadMaterial) {
	if material == nil {
		return
	}
	for index := range material.Nonce {
		material.Nonce[index] = 0
	}
	for index := range material.Ciphertext {
		material.Ciphertext[index] = 0
	}
}

func (service *Service) deadLetter(
	ctx context.Context,
	scope Scope,
	envelope eventEnvelope,
	raw []byte,
	failureClass string,
	failedAt time.Time,
) error {
	err := service.repository.StoreDeadLetter(ctx, DeadLetter{
		Scope: scope, ID: derivedUUID(envelope.EventID, "pipeline-dead-letter"),
		EventID: envelope.EventID, EventType: envelope.EventType,
		SchemaVersion: envelope.SchemaVersion, FailureClass: failureClass,
		OriginalEvent: append([]byte(nil), raw...), FailedAt: failedAt,
	})
	if err != nil {
		return errors.Join(ErrRetryable, err)
	}
	return nil
}

type eventEnvelope struct {
	EventID       string          `json:"event_id"`
	EventType     string          `json:"event_type"`
	SchemaVersion int             `json:"schema_version"`
	DeploymentID  string          `json:"deployment_id"`
	TenantID      string          `json:"tenant_id"`
	AggregateID   string          `json:"aggregate_id"`
	CorrelationID string          `json:"correlation_id"`
	CausationID   *string         `json:"causation_id"`
	OccurredAt    time.Time       `json:"occurred_at"`
	Traceparent   *string         `json:"traceparent"`
	Payload       json.RawMessage `json:"payload"`
}

type acceptedPayload struct {
	MessageID       string    `json:"message_id"`
	BatchID         string    `json:"batch_id"`
	MessageClass    string    `json:"message_class"`
	DuplicatePolicy string    `json:"duplicate_policy"`
	AcceptedAt      time.Time `json:"accepted_at"`
}

type clearedPayload struct {
	MessageID            string    `json:"message_id"`
	ComplianceSnapshotID string    `json:"compliance_snapshot_id"`
	PolicyVersion        string    `json:"policy_version"`
	ClearedAt            time.Time `json:"cleared_at"`
}

type fundedPayload struct {
	MessageID string    `json:"message_id"`
	HoldID    string    `json:"hold_id"`
	Amount    string    `json:"amount"`
	Currency  string    `json:"currency"`
	FundedAt  time.Time `json:"funded_at"`
}

type quotedPayload struct {
	MessageID  string    `json:"message_id"`
	QuoteID    string    `json:"quote_id"`
	RouteID    string    `json:"route_id"`
	ProviderID string    `json:"provider_id"`
	Encoding   string    `json:"encoding"`
	Segments   int       `json:"segments"`
	Amount     string    `json:"amount"`
	Currency   string    `json:"currency"`
	ExpiresAt  time.Time `json:"expires_at"`
}

func decodeEnvelope(raw []byte) (eventEnvelope, error) {
	var envelope eventEnvelope
	if decodeStrict(raw, &envelope) != nil || !validUUID(envelope.EventID) ||
		!validUUID(envelope.DeploymentID) || !validUUID(envelope.TenantID) ||
		!validUUID(envelope.AggregateID) || !validUUID(envelope.CorrelationID) ||
		envelope.EventType == "" || envelope.SchemaVersion < 1 || envelope.OccurredAt.IsZero() ||
		len(envelope.Payload) < 2 {
		return eventEnvelope{}, ErrInvalidEvent
	}
	if envelope.CausationID != nil && !validUUID(*envelope.CausationID) {
		return eventEnvelope{}, ErrInvalidEvent
	}
	if _, err := telemetry.ContextWithTraceParent(context.Background(), envelope.Traceparent); err != nil {
		return eventEnvelope{}, ErrInvalidEvent
	}
	return envelope, nil
}

func decodePayload[T any](raw []byte) (T, error) {
	var value T
	if err := decodeStrict(raw, &value); err != nil {
		return value, ErrInvalidEvent
	}
	return value, nil
}

func decodeStrict(raw []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ErrInvalidEvent
	}
	return nil
}

func marshalEnvelope(parent eventEnvelope, eventID, eventType string, payload map[string]any) ([]byte, error) {
	encoded, err := json.Marshal(map[string]any{
		"event_id": eventID, "event_type": eventType, "schema_version": 1,
		"deployment_id": parent.DeploymentID, "tenant_id": parent.TenantID,
		"aggregate_id": parent.AggregateID, "correlation_id": parent.CorrelationID,
		"causation_id": parent.EventID, "occurred_at": parent.OccurredAt,
		"traceparent": parent.Traceparent, "payload": payload,
	})
	if err != nil || len(encoded) < 2 || len(encoded) > redpanda.MaxMessageBytes {
		return nil, ErrInvalidEvent
	}
	return encoded, nil
}

func derivedUUID(eventID, label string) string {
	digest := sha256.Sum256([]byte("pipeline-v1\x00" + eventID + "\x00" + label))
	digest[6] = (digest[6] & 0x0f) | 0x50
	digest[8] = (digest[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		digest[0:4], digest[4:6], digest[6:8], digest[8:10], digest[10:16])
}

func inputTopic(stage string) string {
	switch stage {
	case StageCompliance:
		return TopicAccepted
	case StageQuote:
		return TopicCleared
	case StageBilling:
		return TopicQuoted
	case StageRouting:
		return TopicFunded
	default:
		return ""
	}
}

func inputEventType(stage string) string {
	switch stage {
	case StageCompliance:
		return "message.accepted"
	case StageQuote:
		return "message.cleared"
	case StageBilling:
		return "message.quoted"
	case StageRouting:
		return "message.funded"
	default:
		return ""
	}
}

func validStage(stage string) bool {
	return stage == StageCompliance || stage == StageQuote || stage == StageBilling || stage == StageRouting
}

func validOpaqueID(value string) bool {
	if len(value) < 1 || len(value) > 128 {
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
