package providergateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/kosmazlabs/smsforge/internal/messaging"
	messaginginbox "github.com/kosmazlabs/smsforge/internal/messaging/inbox"
	messagingpostgres "github.com/kosmazlabs/smsforge/internal/messaging/postgres"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
	"github.com/kosmazlabs/smsforge/internal/platform/redpanda"
	"github.com/kosmazlabs/smsforge/internal/platform/telemetry"
)

var (
	ErrInvalidDispatchEvent = errors.New("provider gateway: invalid dispatch event")
	ErrDispatchUnavailable  = errors.New("provider gateway: durable dispatch unavailable")
)

const (
	dispatchDeadLetterConsumer = "provider-gateway.dispatch.v1"
	unknownMajorFailureClass   = "UNKNOWN_SCHEMA_MAJOR"
)

type dispatchPort interface {
	Dispatch(context.Context, worker.DispatchEvent) (worker.DispatchResult, error)
}

type dispatchDeadLetterPort interface {
	StoreDeadLetter(context.Context, messaginginbox.DeadLetter) error
}

// DispatchHandler is the strict broker ingress boundary. It acknowledges no
// business result itself: returning nil only tells the manual-commit consumer
// that Dispatcher or the dead-letter store made the outcome durable.
type DispatchHandler struct {
	deploymentID string
	providerID   string
	actorID      string
	dispatcher   dispatchPort
	deadLetters  dispatchDeadLetterPort
	registry     *messaging.EventRegistry
	clock        worker.Clock
	observeDLQ   func(context.Context, string, string)
}

func NewDispatchHandler(
	deploymentID string,
	providerID string,
	actorID string,
	dispatcher dispatchPort,
	deadLetters dispatchDeadLetterPort,
	clock worker.Clock,
) (*DispatchHandler, error) {
	if !validUUID(deploymentID) || !safeIdentifier(providerID, 128) || !validUUID(actorID) ||
		dispatcher == nil || deadLetters == nil {
		return nil, ErrInvalidRuntimeConfig
	}
	if clock == nil {
		clock = systemClock{}
	}
	registry := messaging.NewEventRegistry()
	if err := worker.RegisterDispatchEvent(registry); err != nil {
		return nil, ErrInvalidRuntimeConfig
	}
	return &DispatchHandler{
		deploymentID: deploymentID, providerID: providerID, actorID: actorID,
		dispatcher: dispatcher, deadLetters: deadLetters, registry: registry, clock: clock,
		observeDLQ: telemetry.RecordDeadLetter,
	}, nil
}

func (handler *DispatchHandler) HandleMessage(ctx context.Context, message redpanda.Message) error {
	if handler == nil || handler.dispatcher == nil || handler.deadLetters == nil || handler.registry == nil || handler.clock == nil ||
		handler.observeDLQ == nil ||
		ctx == nil || ctx.Err() != nil || !approvedTopic(message.Topic) ||
		len(message.Value) < 2 || len(message.Value) > messaging.MaxEventBytes {
		return ErrInvalidDispatchEvent
	}
	wire, err := decodeStrictEnvelope(message.Value)
	if err != nil || wire.EventType != worker.MessageDispatchEventType ||
		wire.DeploymentID != handler.deploymentID || message.Key != wire.TenantID+":"+wire.AggregateID {
		return ErrInvalidDispatchEvent
	}
	traceParent, err := decodedTraceParent(wire.Traceparent)
	if err != nil {
		return ErrInvalidDispatchEvent
	}
	ctx, err = telemetry.ContextWithTraceParent(ctx, traceParent)
	if err != nil {
		return ErrInvalidDispatchEvent
	}
	scoped, err := messagingpostgres.WithRequestScope(ctx, messagingpostgres.RequestScope{
		TenantID: wire.TenantID, ActorID: handler.actorID, RequestID: wire.CorrelationID,
	})
	if err != nil {
		return ErrDispatchUnavailable
	}
	failedAt := handler.clock.Now().UTC()
	decoded, err := handler.registry.Decode(message.Value, failedAt)
	if err != nil {
		return ErrInvalidDispatchEvent
	}
	if wire.SchemaVersion != 1 {
		if decoded.Disposition != messaging.EventDLQ || decoded.DLQ.EventID != wire.EventID ||
			decoded.DLQ.EventType != wire.EventType || decoded.DLQ.SchemaVersion != wire.SchemaVersion ||
			!bytes.Equal(decoded.DLQ.OriginalEvent, message.Value) {
			return ErrInvalidDispatchEvent
		}
		if err := handler.deadLetters.StoreDeadLetter(scoped, messaginginbox.DeadLetter{
			Scope: messaginginbox.Scope{
				DeploymentID: handler.deploymentID, TenantID: wire.TenantID,
				ActorID: handler.actorID, RequestID: wire.CorrelationID,
			},
			ID: dispatchDeadLetterID(wire.EventID), Consumer: dispatchDeadLetterConsumer,
			EventID: wire.EventID, EventType: wire.EventType, SchemaVersion: wire.SchemaVersion,
			FailureClass: unknownMajorFailureClass, OriginalEvent: bytes.Clone(message.Value), FailedAt: failedAt,
		}); err != nil {
			return ErrDispatchUnavailable
		}
		// The record is durable at this point and the nil return is the manual
		// commit boundary. Emit only between those two events.
		handler.observeDLQ(scoped, "provider_dispatch", "unknown_schema_major")
		return nil
	}
	if decoded.Disposition != messaging.EventProcess {
		return ErrInvalidDispatchEvent
	}
	event, err := worker.DispatchEventFromDecoded(decoded.Event)
	if err != nil || event.EventID != wire.EventID || event.DeploymentID != handler.deploymentID ||
		event.TenantID != wire.TenantID || event.MessageID != wire.AggregateID ||
		event.ProviderID != handler.providerID || (message.Topic == OTPTopic && event.MessageClass != "otp") {
		return ErrInvalidDispatchEvent
	}
	result, err := handler.dispatcher.Dispatch(scoped, event)
	if err != nil || result.AttemptID != event.AttemptID {
		return ErrDispatchUnavailable
	}
	return nil
}

func dispatchDeadLetterID(eventID string) string {
	digest := sha256.Sum256([]byte("provider-gateway-dispatch-dlq-v1\x00" + eventID))
	digest[6] = (digest[6] & 0x0f) | 0x50
	digest[8] = (digest[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		digest[0:4], digest[4:6], digest[6:8], digest[8:10], digest[10:16])
}

func decodedTraceParent(raw json.RawMessage) (*string, error) {
	trimmed := bytes.TrimSpace(raw)
	if bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var value string
	if json.Unmarshal(trimmed, &value) != nil {
		return nil, ErrInvalidDispatchEvent
	}
	return &value, nil
}

type strictEnvelope struct {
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

func decodeStrictEnvelope(raw []byte) (strictEnvelope, error) {
	if len(raw) < 2 || len(raw) > messaging.MaxEventBytes {
		return strictEnvelope{}, ErrInvalidDispatchEvent
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var envelope strictEnvelope
	if err := decoder.Decode(&envelope); err != nil {
		return strictEnvelope{}, ErrInvalidDispatchEvent
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return strictEnvelope{}, ErrInvalidDispatchEvent
	}
	if !validUUID(envelope.EventID) || !validUUID(envelope.DeploymentID) ||
		!validUUID(envelope.TenantID) || !validUUID(envelope.AggregateID) ||
		!validUUID(envelope.CorrelationID) || envelope.EventType == "" || envelope.SchemaVersion < 1 ||
		envelope.SchemaVersion > 32767 ||
		envelope.OccurredAt.IsZero() || !nullableUUID(envelope.CausationID) ||
		!nullableTraceparent(envelope.Traceparent) || !jsonObject(envelope.Payload) {
		return strictEnvelope{}, ErrInvalidDispatchEvent
	}
	return envelope, nil
}

func nullableUUID(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return true
	}
	var value string
	return json.Unmarshal(trimmed, &value) == nil && validUUID(value)
}

func nullableTraceparent(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false
	}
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

func jsonObject(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) >= 2 && trimmed[0] == '{' && trimmed[len(trimmed)-1] == '}'
}

func approvedTopic(topic string) bool {
	return topic == DispatchTopic || topic == OTPTopic
}

var _ redpanda.MessageHandler = (*DispatchHandler)(nil)
