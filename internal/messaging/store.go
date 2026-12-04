package messaging

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

type IdempotencyScope struct {
	TenantID    string
	PrincipalID string
	Key         string
}

type StoredResponse struct {
	StatusCode int
	Body       []byte
	ResourceID string
}

type IdempotencyResult string

const (
	IdempotencyNew      IdempotencyResult = "new"
	IdempotencyReplay   IdempotencyResult = "replay"
	IdempotencyConflict IdempotencyResult = "conflict"
	IdempotencyPending  IdempotencyResult = "pending"
)

type MessageRecord struct {
	TenantID                string
	MessageID               string
	DestinationToken        string
	EncryptedBodyRef        string
	EncryptedDestinationRef string
	State                   MessageState
	RequestHash             string
	CreatedAt               time.Time
}

type OutboxRecord struct {
	ID           string
	TenantID     string
	AggregateID  string
	Topic        string
	PartitionKey string
	Payload      []byte
	CreatedAt    time.Time
	PublishedAt  time.Time
	ClaimedBy    string
	ClaimedUntil time.Time
}

// BusinessTx is the PostgreSQL transaction boundary. A production adapter must
// implement all methods on one connection/transaction and rollback on callback
// error. Idempotency, message, inbox, and outbox may not commit separately.
type BusinessTx interface {
	ClaimIdempotency(scope IdempotencyScope, requestHash string, expiresAt time.Time) (IdempotencyResult, StoredResponse, error)
	CompleteIdempotency(scope IdempotencyScope, requestHash string, response StoredResponse) error
	InsertMessage(record MessageRecord) error
	AppendOutbox(record OutboxRecord) error
	ClaimInbox(consumer, eventID string, processedAt time.Time) (bool, error)
}

type UnitOfWork interface {
	WithinTransaction(context.Context, func(BusinessTx) error) error
}

type AcceptCommand struct {
	Scope       IdempotencyScope
	RequestHash string
	ExpiresAt   time.Time
	Message     MessageRecord
	Outbox      OutboxRecord
	Response    StoredResponse
}

type AcceptResult struct {
	Response StoredResponse
	Replayed bool
}

// AcceptMessage persists the durable idempotency result, message, and outbox row
// atomically. Redis is intentionally absent from this correctness path.
func AcceptMessage(ctx context.Context, store UnitOfWork, command AcceptCommand) (AcceptResult, error) {
	if store == nil || ctx == nil {
		return AcceptResult{}, ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return AcceptResult{}, err
	}
	if err := validateAccept(command); err != nil {
		return AcceptResult{}, err
	}
	result := AcceptResult{}
	err := store.WithinTransaction(ctx, func(tx BusinessTx) error {
		decision, stored, err := tx.ClaimIdempotency(command.Scope, command.RequestHash, command.ExpiresAt)
		if err != nil {
			return err
		}
		switch decision {
		case IdempotencyReplay:
			result = AcceptResult{Response: cloneResponse(stored), Replayed: true}
			return nil
		case IdempotencyConflict:
			return ErrIdempotencyConflict
		case IdempotencyPending:
			return ErrIdempotencyPending
		case IdempotencyNew:
		default:
			return ErrInvalidInput
		}
		if err := tx.InsertMessage(command.Message); err != nil {
			return err
		}
		if err := tx.AppendOutbox(command.Outbox); err != nil {
			return err
		}
		if err := tx.CompleteIdempotency(command.Scope, command.RequestHash, command.Response); err != nil {
			return err
		}
		result = AcceptResult{Response: cloneResponse(command.Response)}
		return nil
	})
	return result, err
}

func validateAccept(command AcceptCommand) error {
	if !validScope(command.Scope) || len(command.RequestHash) != 64 || command.ExpiresAt.IsZero() ||
		!safeID(command.Message.MessageID) || command.Message.TenantID != command.Scope.TenantID || !safeID(command.Message.DestinationToken) ||
		!safeID(command.Message.EncryptedBodyRef) || !safeID(command.Message.EncryptedDestinationRef) || command.Message.State != MessageAccepted ||
		command.Message.RequestHash != command.RequestHash || command.Message.CreatedAt.IsZero() ||
		!safeID(command.Outbox.ID) || command.Outbox.TenantID != command.Scope.TenantID || command.Outbox.AggregateID != command.Message.MessageID ||
		!safeID(command.Outbox.Topic) || !safeID(command.Outbox.PartitionKey) || len(command.Outbox.Payload) == 0 || len(command.Outbox.Payload) > MaxEventBytes ||
		command.Outbox.CreatedAt.IsZero() || command.Response.StatusCode < 200 || command.Response.StatusCode > 299 || len(command.Response.Body) > MaxResponseBytes || !safeID(command.Response.ResourceID) {
		return ErrInvalidInput
	}
	return nil
}

func validScope(scope IdempotencyScope) bool {
	return safeID(scope.TenantID) && safeID(scope.PrincipalID) && scope.Key != "" && len(scope.Key) <= MaxIdempotencyBytes
}

type idempotencyEntry struct {
	hash      string
	expiresAt time.Time
	complete  bool
	response  StoredResponse
}

type memoryData struct {
	idempotency map[string]idempotencyEntry
	messages    map[string]MessageRecord
	outbox      map[string]OutboxRecord
	inbox       map[string]time.Time
}

// MemoryStore is a transactionally faithful fake for unit/local/CI use. Its
// constructor is environment-fenced; it is not a production persistence option.
type MemoryStore struct {
	mu   sync.Mutex
	data memoryData
}

func NewMemoryStore(environment core.Environment) (*MemoryStore, error) {
	if err := core.ValidateFakeEnvironment(environment); err != nil {
		return nil, err
	}
	return &MemoryStore{data: newMemoryData()}, nil
}

func newMemoryData() memoryData {
	return memoryData{
		idempotency: make(map[string]idempotencyEntry), messages: make(map[string]MessageRecord),
		outbox: make(map[string]OutboxRecord), inbox: make(map[string]time.Time),
	}
}

func (s *MemoryStore) WithinTransaction(ctx context.Context, callback func(BusinessTx) error) error {
	if ctx == nil || callback == nil {
		return ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	working := cloneMemoryData(s.data)
	if err := callback((*memoryTx)(&working)); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.data = working
	return nil
}

type memoryTx memoryData

func (tx *memoryTx) ClaimIdempotency(scope IdempotencyScope, requestHash string, expiresAt time.Time) (IdempotencyResult, StoredResponse, error) {
	if !validScope(scope) || !validSHA256(requestHash) || expiresAt.IsZero() {
		return "", StoredResponse{}, ErrInvalidInput
	}
	key := scopeKey(scope)
	if entry, ok := tx.idempotency[key]; ok {
		if entry.hash != requestHash {
			return IdempotencyConflict, StoredResponse{}, nil
		}
		if !entry.complete {
			return IdempotencyPending, StoredResponse{}, nil
		}
		return IdempotencyReplay, cloneResponse(entry.response), nil
	}
	tx.idempotency[key] = idempotencyEntry{hash: requestHash, expiresAt: expiresAt}
	return IdempotencyNew, StoredResponse{}, nil
}

func (tx *memoryTx) CompleteIdempotency(scope IdempotencyScope, requestHash string, response StoredResponse) error {
	key := scopeKey(scope)
	entry, ok := tx.idempotency[key]
	if !ok || entry.hash != requestHash || entry.complete || len(response.Body) > MaxResponseBytes {
		return ErrInvalidInput
	}
	entry.complete, entry.response = true, cloneResponse(response)
	tx.idempotency[key] = entry
	return nil
}

func (tx *memoryTx) InsertMessage(record MessageRecord) error {
	key := record.TenantID + "\x00" + record.MessageID
	if _, ok := tx.messages[key]; ok {
		return ErrDuplicateRecord
	}
	tx.messages[key] = record
	return nil
}

func (tx *memoryTx) AppendOutbox(record OutboxRecord) error {
	if _, ok := tx.outbox[record.ID]; ok {
		return ErrDuplicateRecord
	}
	record.Payload = bytes.Clone(record.Payload)
	tx.outbox[record.ID] = record
	return nil
}

func (tx *memoryTx) ClaimInbox(consumer, eventID string, processedAt time.Time) (bool, error) {
	if !safeID(consumer) || !safeID(eventID) || processedAt.IsZero() {
		return false, ErrInvalidInput
	}
	key := consumer + "\x00" + eventID
	if _, ok := tx.inbox[key]; ok {
		return false, nil
	}
	tx.inbox[key] = processedAt
	return true, nil
}

func cloneMemoryData(source memoryData) memoryData {
	target := newMemoryData()
	for key, value := range source.idempotency {
		value.response = cloneResponse(value.response)
		target.idempotency[key] = value
	}
	for key, value := range source.messages {
		target.messages[key] = value
	}
	for key, value := range source.outbox {
		value.Payload = bytes.Clone(value.Payload)
		target.outbox[key] = value
	}
	for key, value := range source.inbox {
		target.inbox[key] = value
	}
	return target
}

func scopeKey(scope IdempotencyScope) string {
	return canonicalHash(scope.TenantID, scope.PrincipalID, scope.Key)
}

func validSHA256(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func cloneResponse(response StoredResponse) StoredResponse {
	response.Body = bytes.Clone(response.Body)
	return response
}

func (s *MemoryStore) Counts() (messages, outbox, idempotency, inbox int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.data.messages), len(s.data.outbox), len(s.data.idempotency), len(s.data.inbox)
}

var _ UnitOfWork = (*MemoryStore)(nil)
var _ BusinessTx = (*memoryTx)(nil)

var errLeaseLost = errors.New("outbox lease lost")
