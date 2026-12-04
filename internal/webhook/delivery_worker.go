package webhook

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/kosmazlabs/smsforge/internal/messaging"
	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
	"github.com/kosmazlabs/smsforge/internal/platform/redpanda"
)

const (
	PendingTopic  = "webhooks.pending.v1"
	ConsumerGroup = "pipeline-webhook-v1"
)

var (
	ErrInvalidDeliveryEvent = errors.New("webhook delivery: invalid event")
	ErrDeliveryUnavailable  = errors.New("webhook delivery: durable operation unavailable")
)

type PendingPayload struct {
	WebhookEventID    string    `json:"webhook_event_id"`
	EndpointID        string    `json:"endpoint_id"`
	CustomerEventType string    `json:"customer_event_type"`
	PayloadRef        string    `json:"payload_ref"`
	DueAt             time.Time `json:"due_at"`
}

type PendingEvent struct {
	EventID, DeploymentID, TenantID, CorrelationID            string
	WebhookEventID, EndpointID, CustomerEventType, PayloadRef string
	DueAt                                                     time.Time
}

type ClaimRequest struct {
	DeploymentID, TenantID, ActorID, RequestID                         string
	EventID, WebhookEventID, EndpointID, CustomerEventType, PayloadRef string
	DueAt                                                              time.Time
	EventHash                                                          [sha256.Size]byte
}

type Task struct {
	DeploymentID, TenantID, DeliveryID, EndpointID string
	CustomerEventID, CustomerEventType, ResourceID string
	URL, SecretRef, SiteID                         string
	Body                                           []byte
	DeploymentEpoch                                uint64
	Attempt                                        uint32
	FirstAttemptAt                                 time.Time
}

type Settlement struct {
	DeploymentID, TenantID, ActorID, RequestID         string
	DeliveryID, EndpointID, CustomerEventID            string
	Attempt                                            uint32
	Action                                             ResponseAction
	HTTPStatus                                         int
	ResponseHash                                       [sha256.Size]byte
	ErrorCode                                          string
	FinishedAt                                         time.Time
	NextAttemptAt                                      time.Time
	RetryEventID, RetryOutboxID, DeadLetterID, AuditID string
}

type DeliveryStore interface {
	Claim(context.Context, ClaimRequest) (Task, bool, error)
	Settle(context.Context, Settlement) error
}

type SecretResolver interface {
	Resolve(context.Context, string, time.Time) (Secret, error)
}
type Fence interface {
	Check(context.Context, fencing.Claim) error
}

type OutboundRequest struct {
	URL     string
	Body    []byte
	Headers Headers
}

type OutboundResponse struct {
	StatusCode int
	BodyHash   [sha256.Size]byte
}

type Sender interface {
	Send(context.Context, OutboundRequest) (OutboundResponse, error)
}
type Clock interface{ Now() time.Time }

type WorkerConfig struct {
	DeploymentID string
	ActorID      string
	Retry        RetryPolicy
}

type Worker struct {
	config   WorkerConfig
	store    DeliveryStore
	secrets  SecretResolver
	fence    Fence
	sender   Sender
	clock    Clock
	jitter   JitterSource
	registry *messaging.EventRegistry
}

func RegisterPendingEvent(registry *messaging.EventRegistry) error {
	if registry == nil {
		return ErrInvalidDeliveryEvent
	}
	return registry.Register("webhook.pending", 1, decodePendingPayload)
}

func NewWorker(config WorkerConfig, store DeliveryStore, secrets SecretResolver, fence Fence, sender Sender, clock Clock, jitter JitterSource) (*Worker, error) {
	if !validUUID(config.DeploymentID) || !validUUID(config.ActorID) || store == nil || secrets == nil || fence == nil || sender == nil || clock == nil || jitter == nil || invalidRetryPolicy(config.Retry) {
		return nil, ErrInvalidInput
	}
	registry := messaging.NewEventRegistry()
	if RegisterPendingEvent(registry) != nil {
		return nil, ErrInvalidInput
	}
	return &Worker{config: config, store: store, secrets: secrets, fence: fence, sender: sender, clock: clock, jitter: jitter, registry: registry}, nil
}

func (worker *Worker) HandleMessage(ctx context.Context, message redpanda.Message) error {
	if worker == nil || ctx == nil || ctx.Err() != nil || message.Topic != PendingTopic || len(message.Value) < 2 || len(message.Value) > messaging.MaxEventBytes {
		return ErrInvalidDeliveryEvent
	}
	wire, err := decodePendingWire(message.Value)
	if err != nil || wire.EventType != "webhook.pending" || wire.SchemaVersion != 1 ||
		wire.DeploymentID != worker.config.DeploymentID || message.Key != wire.TenantID+":"+wire.AggregateID {
		return ErrInvalidDeliveryEvent
	}
	decoded, err := worker.registry.Decode(message.Value, worker.clock.Now().UTC())
	if err != nil || decoded.Disposition != messaging.EventProcess {
		return ErrInvalidDeliveryEvent
	}
	event, err := PendingEventFromDecoded(decoded.Event)
	if err != nil || event.DeploymentID != worker.config.DeploymentID || message.Key != event.TenantID+":"+event.EndpointID {
		return ErrInvalidDeliveryEvent
	}
	hash := sha256.Sum256(message.Value)
	task, found, err := worker.store.Claim(ctx, ClaimRequest{
		DeploymentID: event.DeploymentID, TenantID: event.TenantID, ActorID: worker.config.ActorID, RequestID: event.CorrelationID,
		EventID: event.EventID, WebhookEventID: event.WebhookEventID, EndpointID: event.EndpointID,
		CustomerEventType: event.CustomerEventType, PayloadRef: event.PayloadRef, DueAt: event.DueAt, EventHash: hash,
	})
	if err != nil {
		return ErrDeliveryUnavailable
	}
	if !found {
		return nil
	}
	if !validTask(task, event) {
		return ErrDeliveryUnavailable
	}
	now := worker.clock.Now().UTC()
	secret, err := worker.secrets.Resolve(ctx, task.SecretRef, now)
	if err != nil {
		return ErrDeliveryUnavailable
	}
	headers, err := Sign(task.CustomerEventID, task.Body, now, secret)
	zeroBytes(secret.Key)
	if err != nil {
		return ErrDeliveryUnavailable
	}
	if err := worker.fence.Check(ctx, fencing.Claim{DeploymentID: task.DeploymentID, SiteID: task.SiteID, Epoch: task.DeploymentEpoch, MinimumStage: fencing.StageAsyncEnabled}); err != nil {
		return ErrDeliveryUnavailable
	}
	response, sendErr := worker.sender.Send(ctx, OutboundRequest{URL: task.URL, Body: bytes.Clone(task.Body), Headers: headers})
	finishedAt := worker.clock.Now().UTC()
	action := ActionRetry
	errorCode := "WEBHOOK_TRANSPORT_ERROR"
	if sendErr == nil {
		action, err = ClassifyHTTPStatus(response.StatusCode)
		if err != nil {
			return ErrDeliveryUnavailable
		}
		errorCode = ""
		if action == ActionRetry {
			errorCode = "WEBHOOK_HTTP_RETRYABLE"
		}
		if action == ActionDisableEndpoint {
			errorCode = "WEBHOOK_ENDPOINT_GONE"
		}
	}
	settlement := Settlement{
		DeploymentID: task.DeploymentID, TenantID: task.TenantID, ActorID: worker.config.ActorID, RequestID: event.CorrelationID,
		DeliveryID: task.DeliveryID, EndpointID: task.EndpointID, CustomerEventID: task.CustomerEventID,
		Attempt: task.Attempt, Action: action, HTTPStatus: response.StatusCode, ResponseHash: response.BodyHash,
		ErrorCode: errorCode, FinishedAt: finishedAt,
	}
	if action == ActionRetry {
		next, nextErr := NextAttempt(Delivery{ID: task.DeliveryID, EndpointID: task.EndpointID, EventID: task.CustomerEventID, Attempt: task.Attempt, FirstAt: task.FirstAttemptAt}, finishedAt, worker.config.Retry, worker.jitter)
		if errors.Is(nextErr, ErrRetryWindowEnded) {
			settlement.Action = "dlq"
			settlement.ErrorCode = "WEBHOOK_RETRY_WINDOW_ENDED"
			settlement.DeadLetterID = stableUUID(task.DeliveryID, "webhook-dlq")
			settlement.AuditID = stableUUID(task.DeliveryID, "webhook-dlq-audit")
		} else if nextErr != nil {
			return ErrDeliveryUnavailable
		} else {
			settlement.NextAttemptAt = next
			settlement.RetryEventID = stableUUID(task.DeliveryID, fmt.Sprintf("retry-%d", task.Attempt+1))
			settlement.RetryOutboxID = settlement.RetryEventID
		}
	} else if action == ActionDisableEndpoint {
		settlement.AuditID = stableUUID(task.DeliveryID, "endpoint-gone-audit")
	}
	if err := worker.store.Settle(ctx, settlement); err != nil {
		return ErrDeliveryUnavailable
	}
	return nil
}

type pendingWire struct {
	EventID       string          `json:"event_id"`
	EventType     string          `json:"event_type"`
	SchemaVersion int             `json:"schema_version"`
	DeploymentID  string          `json:"deployment_id"`
	TenantID      string          `json:"tenant_id"`
	AggregateID   string          `json:"aggregate_id"`
	CorrelationID string          `json:"correlation_id"`
	CausationID   json.RawMessage `json:"causation_id"`
	OccurredAt    time.Time       `json:"occurred_at"`
	Traceparent   json.RawMessage `json:"traceparent"`
	Payload       json.RawMessage `json:"payload"`
}

func decodePendingWire(raw []byte) (pendingWire, error) {
	var wire pendingWire
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&wire) != nil {
		return pendingWire{}, ErrInvalidDeliveryEvent
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF || !validUUID(wire.EventID) || !validUUID(wire.DeploymentID) || !validUUID(wire.TenantID) || !validUUID(wire.AggregateID) || !validUUID(wire.CorrelationID) || wire.EventType == "" || wire.SchemaVersion < 1 || wire.OccurredAt.IsZero() || !nullableWireUUID(wire.CausationID) || !nullableWireTraceparent(wire.Traceparent) || !jsonWireObject(wire.Payload) {
		return pendingWire{}, ErrInvalidDeliveryEvent
	}
	return wire, nil
}

func nullableWireUUID(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if bytes.Equal(trimmed, []byte("null")) {
		return true
	}
	var value string
	return len(trimmed) > 0 && json.Unmarshal(trimmed, &value) == nil && validUUID(value)
}

func nullableWireTraceparent(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if bytes.Equal(trimmed, []byte("null")) {
		return true
	}
	var value string
	if json.Unmarshal(trimmed, &value) != nil || len(value) != 55 || value[2] != '-' || value[35] != '-' || value[52] != '-' {
		return false
	}
	for index, character := range value {
		if index == 2 || index == 35 || index == 52 {
			continue
		}
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return true
}

func jsonWireObject(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) >= 2 && trimmed[0] == '{' && trimmed[len(trimmed)-1] == '}'
}

func PendingEventFromDecoded(decoded messaging.DecodedEvent) (PendingEvent, error) {
	payload, ok := decoded.Payload.(PendingPayload)
	envelope := decoded.Envelope
	event := PendingEvent{EventID: envelope.EventID, DeploymentID: envelope.DeploymentID, TenantID: envelope.TenantID, CorrelationID: envelope.CorrelationID, WebhookEventID: payload.WebhookEventID, EndpointID: payload.EndpointID, CustomerEventType: payload.CustomerEventType, PayloadRef: payload.PayloadRef, DueAt: payload.DueAt}
	if !ok || envelope.EventType != "webhook.pending" || envelope.SchemaVersion != 1 || envelope.AggregateID != payload.EndpointID || !validPendingEvent(event) {
		return PendingEvent{}, ErrInvalidDeliveryEvent
	}
	return event, nil
}

func decodePendingPayload(raw json.RawMessage) (any, error) {
	var payload PendingPayload
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&payload) != nil {
		return nil, ErrInvalidDeliveryEvent
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF || !validUUID(payload.WebhookEventID) || !validUUID(payload.EndpointID) || !customerEventType(payload.CustomerEventType) || !payloadReference(payload.PayloadRef) || payload.DueAt.IsZero() {
		return nil, ErrInvalidDeliveryEvent
	}
	return payload, nil
}

func validPendingEvent(event PendingEvent) bool {
	return validUUID(event.EventID) && validUUID(event.DeploymentID) && validUUID(event.TenantID) && validUUID(event.CorrelationID) && validUUID(event.WebhookEventID) && validUUID(event.EndpointID) && customerEventType(event.CustomerEventType) && payloadReference(event.PayloadRef) && !event.DueAt.IsZero()
}

func validTask(task Task, event PendingEvent) bool {
	return task.DeploymentID == event.DeploymentID && task.TenantID == event.TenantID && task.EndpointID == event.EndpointID && validUUID(task.DeliveryID) && validUUID(task.CustomerEventID) && task.CustomerEventID == event.WebhookEventID && task.CustomerEventType == event.CustomerEventType && validUUID(task.ResourceID) && len(task.Body) >= 2 && len(task.Body) <= MaxWebhookBodyBytes && secretRef(task.SecretRef) && safeID(task.SiteID) && task.DeploymentEpoch > 0 && task.Attempt > 0 && task.Attempt <= 1000 && !task.FirstAttemptAt.IsZero()
}

func invalidRetryPolicy(policy RetryPolicy) bool {
	return policy.Base <= 0 || policy.Maximum < policy.Base || policy.MinimumWindow < 72*time.Hour || policy.JitterBasisPoints > 10000
}
func payloadReference(value string) bool {
	return strings.HasPrefix(value, "db://webhook-deliveries/") && len(value) <= 512 && !strings.ContainsAny(value, " \t\r\n\x00")
}
func secretRef(value string) bool {
	return (strings.HasPrefix(value, "vault://") || strings.HasPrefix(value, "kms://") || strings.HasPrefix(value, "secret://")) && len(value) >= 12 && len(value) <= 512 && !strings.ContainsAny(value, " \t\r\n\x00")
}
func customerEventType(value string) bool {
	switch value {
	case "message.accepted", "message.delivered", "message.failed", "campaign.started", "campaign.completed", "inbound.received", "consent.changed", "balance.low", "tenant.suspended":
		return true
	}
	return false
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
func stableUUID(parts ...string) string {
	hash := sha256.New()
	for _, part := range parts {
		_, _ = fmt.Fprintf(hash, "%d:", len(part))
		_, _ = hash.Write([]byte(part))
	}
	digest := hash.Sum(nil)
	digest[6] = (digest[6] & 0x0f) | 0x50
	digest[8] = (digest[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", digest[0:4], digest[4:6], digest[6:8], digest[8:10], digest[10:16])
}
func zeroBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
func hashHex(value [sha256.Size]byte) string { return hex.EncodeToString(value[:]) }

var _ redpanda.MessageHandler = (*Worker)(nil)
