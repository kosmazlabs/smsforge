// Package inbox decodes versioned events and commits the inbox claim in the
// same PostgreSQL transaction as any derived outbox effects.
package inbox

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/kosmazlabs/smsforge/internal/messaging"
)

var (
	ErrInvalidEvent = errors.New("invalid inbox event")
	ErrUnavailable  = errors.New("inbox unavailable")
)

type Scope struct {
	DeploymentID string
	TenantID     string
	ActorID      string
	RequestID    string
}

type Claim struct {
	Scope         Scope
	Consumer      string
	EventID       string
	EventType     string
	SchemaVersion int
	AggregateID   string
	PayloadHash   [sha256.Size]byte
}

type OutboxEffect struct {
	ID              string
	AggregateType   string
	AggregateID     string
	Topic           string
	PartitionKey    string
	Payload         []byte
	DeploymentEpoch uint64
}

type DeadLetter struct {
	Scope         Scope
	ID            string
	Consumer      string
	EventID       string
	EventType     string
	SchemaVersion int
	FailureClass  string
	OriginalEvent []byte
	FailedAt      time.Time
}

type Repository interface {
	Apply(context.Context, Claim, []OutboxEffect) (bool, error)
	StoreDeadLetter(context.Context, DeadLetter) error
}

type Handler interface {
	Handle(context.Context, messaging.DecodedEvent) ([]OutboxEffect, error)
}

type IDPort interface {
	NewID() (string, error)
}

type Consumer struct {
	name       string
	registry   *messaging.EventRegistry
	repository Repository
	handler    Handler
	ids        IDPort
	now        func() time.Time
}

func NewConsumer(name string, registry *messaging.EventRegistry, repository Repository, handler Handler, ids IDPort, now func() time.Time) (*Consumer, error) {
	if name == "" || len(name) > 128 || registry == nil || repository == nil || handler == nil || ids == nil || now == nil {
		return nil, ErrInvalidEvent
	}
	return &Consumer{name: name, registry: registry, repository: repository, handler: handler, ids: ids, now: now}, nil
}

func (consumer *Consumer) Process(ctx context.Context, scope Scope, raw []byte) (messaging.EventDisposition, bool, error) {
	if consumer == nil || ctx == nil || len(raw) < 2 || len(raw) > messaging.MaxEventBytes || !validScope(scope) {
		return "", false, ErrInvalidEvent
	}
	now := consumer.now().UTC()
	result, err := consumer.registry.Decode(raw, now)
	if err != nil {
		return "", false, ErrInvalidEvent
	}
	if result.Disposition == messaging.EventDLQ {
		id, idErr := consumer.ids.NewID()
		if idErr != nil {
			return messaging.EventDLQ, false, ErrUnavailable
		}
		dlq := DeadLetter{Scope: scope, ID: id, Consumer: consumer.name,
			EventID: result.DLQ.EventID, EventType: result.DLQ.EventType,
			SchemaVersion: result.DLQ.SchemaVersion, FailureClass: "UNKNOWN_SCHEMA_MAJOR",
			OriginalEvent: append([]byte(nil), result.DLQ.OriginalEvent...), FailedAt: now}
		if err := consumer.repository.StoreDeadLetter(ctx, dlq); err != nil {
			return messaging.EventDLQ, false, ErrUnavailable
		}
		return messaging.EventDLQ, false, nil
	}
	envelope := result.Event.Envelope
	if envelope.DeploymentID != scope.DeploymentID || envelope.TenantID != scope.TenantID {
		return "", false, ErrInvalidEvent
	}
	effects, err := consumer.handler.Handle(ctx, result.Event)
	if err != nil {
		return messaging.EventProcess, false, err
	}
	for _, effect := range effects {
		if len(effect.Payload) < 2 || len(effect.Payload) > messaging.MaxEventBytes ||
			effect.PartitionKey != scope.TenantID+":"+effect.AggregateID {
			return messaging.EventProcess, false, ErrInvalidEvent
		}
	}
	claim := Claim{Scope: scope, Consumer: consumer.name, EventID: envelope.EventID,
		EventType: envelope.EventType, SchemaVersion: envelope.SchemaVersion,
		AggregateID: envelope.AggregateID, PayloadHash: sha256.Sum256(raw)}
	claimed, err := consumer.repository.Apply(ctx, claim, effects)
	if err != nil {
		return messaging.EventProcess, false, ErrUnavailable
	}
	return messaging.EventProcess, claimed, nil
}

func validScope(scope Scope) bool {
	return scope.DeploymentID != "" && scope.TenantID != "" && scope.RequestID != ""
}
