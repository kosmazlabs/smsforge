package inbox

import (
	"bytes"
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/messaging"
)

var inboxTestNow = time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)

type inboxRepository struct {
	mu      sync.Mutex
	claims  int
	dlqs    int
	lastDLQ DeadLetter
	claimed bool
}

func (repository *inboxRepository) Apply(_ context.Context, _ Claim, _ []OutboxEffect) (bool, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.claims++
	if repository.claimed {
		return false, nil
	}
	repository.claimed = true
	return true, nil
}

func (repository *inboxRepository) StoreDeadLetter(_ context.Context, record DeadLetter) error {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.dlqs++
	repository.lastDLQ = record
	return nil
}

type inboxHandler struct{ calls int }

func (handler *inboxHandler) Handle(_ context.Context, event messaging.DecodedEvent) ([]OutboxEffect, error) {
	handler.calls++
	return []OutboxEffect{{ID: "a0000000-0000-4000-8000-000000000050",
		AggregateType: "message", AggregateID: event.Envelope.AggregateID,
		Topic: "messages.cleared.v1", PartitionKey: event.Envelope.TenantID + ":" + event.Envelope.AggregateID,
		Payload: []byte(`{"cleared":true}`)}}, nil
}

type inboxIDs struct{}

func (inboxIDs) NewID() (string, error) { return "a0000000-0000-4000-8000-000000000099", nil }

type payload struct {
	MessageID string `json:"message_id"`
}

func testScope() Scope {
	return Scope{DeploymentID: "30000000-0000-4000-8000-000000000001",
		TenantID:  "40000000-0000-4000-8000-00000000000a",
		RequestID: "a0000000-0000-4000-8000-000000000001"}
}

func testEnvelope(t *testing.T, major int, tenant string) []byte {
	t.Helper()
	encoded, err := json.Marshal(messaging.EventEnvelope{
		EventID: "a0000000-0000-4000-8000-000000000010", EventType: "message.accepted",
		SchemaVersion: major, DeploymentID: testScope().DeploymentID, TenantID: tenant,
		AggregateID:   "a0000000-0000-4000-8000-000000000011",
		CorrelationID: "a0000000-0000-4000-8000-000000000012", OccurredAt: inboxTestNow,
		Payload: json.RawMessage(`{"message_id":"a0000000-0000-4000-8000-000000000011"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func newConsumerForTest(t *testing.T, repository *inboxRepository, handler *inboxHandler) *Consumer {
	t.Helper()
	registry := messaging.NewEventRegistry()
	if err := registry.Register("message.accepted", 1, messaging.JSONPayloadDecoder[payload](nil)); err != nil {
		t.Fatal(err)
	}
	consumer, err := NewConsumer("compliance.worker", registry, repository, handler, inboxIDs{}, func() time.Time { return inboxTestNow })
	if err != nil {
		t.Fatal(err)
	}
	return consumer
}

func TestKnownEventClaimAndEffectsAreSubmittedTogetherOnce(t *testing.T) {
	t.Parallel()
	repository := &inboxRepository{}
	handler := &inboxHandler{}
	consumer := newConsumerForTest(t, repository, handler)
	raw := testEnvelope(t, 1, testScope().TenantID)
	for index := 0; index < 2; index++ {
		disposition, applied, err := consumer.Process(context.Background(), testScope(), raw)
		if err != nil || disposition != messaging.EventProcess || applied != (index == 0) {
			t.Fatalf("iteration=%d disposition=%s applied=%v err=%v", index, disposition, applied, err)
		}
	}
	if repository.claims != 2 || handler.calls != 2 {
		t.Fatalf("claims=%d handler=%d", repository.claims, handler.calls)
	}
}

func TestUnknownMajorIsDurablyDLQedIntact(t *testing.T) {
	t.Parallel()
	repository := &inboxRepository{}
	handler := &inboxHandler{}
	consumer := newConsumerForTest(t, repository, handler)
	raw := testEnvelope(t, 2, testScope().TenantID)
	disposition, applied, err := consumer.Process(context.Background(), testScope(), raw)
	if err != nil || disposition != messaging.EventDLQ || applied || repository.dlqs != 1 || handler.calls != 0 {
		t.Fatalf("disposition=%s applied=%v dlq=%d handler=%d err=%v", disposition, applied, repository.dlqs, handler.calls, err)
	}
	if repository.lastDLQ.FailureClass != "UNKNOWN_SCHEMA_MAJOR" || !bytes.Equal(repository.lastDLQ.OriginalEvent, raw) {
		t.Fatal("unknown major was not retained byte-for-byte")
	}
}

func TestEnvelopeTenantCannotOverrideAuthoritativeScope(t *testing.T) {
	t.Parallel()
	repository := &inboxRepository{}
	handler := &inboxHandler{}
	consumer := newConsumerForTest(t, repository, handler)
	_, _, err := consumer.Process(context.Background(), testScope(), testEnvelope(t, 1, "40000000-0000-4000-8000-00000000000b"))
	if err != ErrInvalidEvent || repository.claims != 0 || handler.calls != 0 {
		t.Fatalf("tenant spoof reached effects: claims=%d handler=%d err=%v", repository.claims, handler.calls, err)
	}
}
