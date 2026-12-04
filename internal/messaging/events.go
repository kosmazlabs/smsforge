package messaging

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"sync"
	"time"
)

type EventEnvelope struct {
	EventID       string          `json:"event_id"`
	EventType     string          `json:"event_type"`
	SchemaVersion int             `json:"schema_version"`
	DeploymentID  string          `json:"deployment_id"`
	TenantID      string          `json:"tenant_id"`
	AggregateID   string          `json:"aggregate_id"`
	CorrelationID string          `json:"correlation_id"`
	CausationID   string          `json:"causation_id,omitempty"`
	OccurredAt    time.Time       `json:"occurred_at"`
	Traceparent   string          `json:"traceparent,omitempty"`
	Payload       json.RawMessage `json:"payload"`
}

type PayloadDecoder func(json.RawMessage) (any, error)

type EventRegistry struct {
	mu       sync.RWMutex
	decoders map[string]map[int]PayloadDecoder
}

func NewEventRegistry() *EventRegistry {
	return &EventRegistry{decoders: make(map[string]map[int]PayloadDecoder)}
}

func (r *EventRegistry) Register(eventType string, major int, decoder PayloadDecoder) error {
	if !safeID(eventType) || major <= 0 || decoder == nil {
		return ErrInvalidInput
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.decoders[eventType] == nil {
		r.decoders[eventType] = make(map[int]PayloadDecoder)
	}
	if _, exists := r.decoders[eventType][major]; exists {
		return ErrDuplicateRecord
	}
	r.decoders[eventType][major] = decoder
	return nil
}

type EventDisposition string

const (
	EventProcess EventDisposition = "process"
	EventDLQ     EventDisposition = "dlq"
)

type DecodedEvent struct {
	Envelope EventEnvelope
	Payload  any
}

type DLQRecord struct {
	EventID       string
	EventType     string
	SchemaVersion int
	FailureClass  string
	OriginalEvent []byte
	FirstFailedAt time.Time
}

type DecodeResult struct {
	Disposition EventDisposition
	Event       DecodedEvent
	DLQ         DLQRecord
}

// Decode returns an explicit DLQ disposition for unsupported majors. It never
// dispatches an event to a decoder registered for another major.
func (r *EventRegistry) Decode(raw []byte, failedAt time.Time) (DecodeResult, error) {
	if len(raw) == 0 || len(raw) > MaxEventBytes || failedAt.IsZero() {
		return DecodeResult{}, ErrInvalidInput
	}
	var envelope EventEnvelope
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&envelope); err != nil {
		return DecodeResult{}, ErrInvalidInput
	}
	var trailing any
	if trailingErr := decoder.Decode(&trailing); trailingErr != io.EOF {
		return DecodeResult{}, ErrInvalidInput
	}
	if !safeID(envelope.EventID) || !safeID(envelope.EventType) || envelope.SchemaVersion <= 0 ||
		!safeID(envelope.DeploymentID) || !safeID(envelope.TenantID) || !safeID(envelope.AggregateID) ||
		!safeID(envelope.CorrelationID) || envelope.OccurredAt.IsZero() || len(envelope.Payload) == 0 {
		return DecodeResult{}, ErrInvalidInput
	}
	r.mu.RLock()
	typeDecoders := r.decoders[envelope.EventType]
	payloadDecoder := typeDecoders[envelope.SchemaVersion]
	r.mu.RUnlock()
	if payloadDecoder == nil {
		return DecodeResult{
			Disposition: EventDLQ,
			DLQ: DLQRecord{
				EventID: envelope.EventID, EventType: envelope.EventType, SchemaVersion: envelope.SchemaVersion,
				FailureClass: ErrUnknownEventMajor.Error(), OriginalEvent: bytes.Clone(raw), FirstFailedAt: failedAt,
			},
		}, nil
	}
	payload, err := payloadDecoder(envelope.Payload)
	if err != nil {
		return DecodeResult{}, ErrInvalidInput
	}
	return DecodeResult{Disposition: EventProcess, Event: DecodedEvent{Envelope: envelope, Payload: payload}}, nil
}

// ProcessEventOnce takes the inbox claim and domain effect in the same business
// transaction. A production consumer commits its broker offset only after this
// function commits.
func ProcessEventOnce(ctx context.Context, store UnitOfWork, consumer string, event DecodedEvent, processedAt time.Time, effect func(BusinessTx, DecodedEvent) error) (bool, error) {
	if store == nil || effect == nil || !safeID(consumer) || !safeID(event.Envelope.EventID) || processedAt.IsZero() {
		return false, ErrInvalidInput
	}
	processed := false
	err := store.WithinTransaction(ctx, func(tx BusinessTx) error {
		claimed, err := tx.ClaimInbox(consumer, event.Envelope.EventID, processedAt)
		if err != nil || !claimed {
			return err
		}
		if err := effect(tx, event); err != nil {
			return err
		}
		processed = true
		return nil
	})
	return processed, err
}

func JSONPayloadDecoder[T any](validate func(T) error) PayloadDecoder {
	return func(raw json.RawMessage) (any, error) {
		var value T
		decoder := json.NewDecoder(bytes.NewReader(raw))
		if err := decoder.Decode(&value); err != nil {
			return nil, ErrInvalidInput
		}
		if validate != nil {
			if err := validate(value); err != nil {
				return nil, ErrInvalidInput
			}
		}
		return value, nil
	}
}

func EventDLQKey(eventType string, major int) string {
	return fmt.Sprintf("%s.v%d", eventType, major)
}

func ParseMajor(value string) (int, error) {
	major, err := strconv.Atoi(value)
	if err != nil || major <= 0 {
		return 0, ErrInvalidInput
	}
	return major, nil
}
