package evidence

import (
	"context"
	"sync"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

type WORMObject struct {
	TenantID        string
	Key             string
	ContentHash     string
	ChainHash       string
	RetentionUntil  time.Time
	LegalHold       bool
	ObjectVersionID string
}

type WORMStore interface {
	PutImmutable(context.Context, WORMObject) (WORMObject, error)
	Get(context.Context, string, string) (WORMObject, error)
}

type MutationAttempt struct {
	TenantID    string
	Key         string
	Operation   string
	ActorID     string
	ReasonCode  string
	AttemptedAt time.Time
}

type MemoryWORM struct {
	mu       sync.RWMutex
	objects  map[string]WORMObject
	attempts []MutationAttempt
	now      func() time.Time
}

func NewMemoryWORM(environment core.Environment, now func() time.Time) (*MemoryWORM, error) {
	if err := core.ValidateFakeEnvironment(environment); err != nil {
		return nil, err
	}
	if now == nil {
		return nil, ErrInvalidEvidence
	}
	return &MemoryWORM{objects: make(map[string]WORMObject), now: now}, nil
}

func (store *MemoryWORM) PutImmutable(_ context.Context, object WORMObject) (WORMObject, error) {
	if object.TenantID == "" || object.Key == "" || !core.IsSHA256(object.ContentHash) || !core.IsSHA256(object.ChainHash) {
		return WORMObject{}, ErrInvalidEvidence
	}
	key := object.TenantID + "\x00" + object.Key
	store.mu.Lock()
	defer store.mu.Unlock()
	if existing, found := store.objects[key]; found {
		if existing.ContentHash == object.ContentHash && existing.ChainHash == object.ChainHash &&
			existing.RetentionUntil.Equal(object.RetentionUntil) && existing.LegalHold == object.LegalHold {
			return existing, nil
		}
		return WORMObject{}, ErrImmutable
	}
	if object.RetentionUntil.Before(store.now().UTC().AddDate(3, 0, 0)) {
		return WORMObject{}, ErrInvalidEvidence
	}
	object.ObjectVersionID = "worm_" + core.HashCanonical(object.TenantID, object.Key, object.ContentHash)[:24]
	store.objects[key] = object
	return object, nil
}

func (store *MemoryWORM) Get(_ context.Context, tenantID, key string) (WORMObject, error) {
	store.mu.RLock()
	defer store.mu.RUnlock()
	object, found := store.objects[tenantID+"\x00"+key]
	if !found {
		return WORMObject{}, ErrInvalidEvidence
	}
	return object, nil
}

func (store *MemoryWORM) AttemptUpdate(tenantID, key, actorID, reason string) error {
	store.recordAttempt(tenantID, key, "update", actorID, reason)
	return ErrImmutable
}

func (store *MemoryWORM) AttemptDelete(tenantID, key, actorID, reason string) error {
	store.recordAttempt(tenantID, key, "delete", actorID, reason)
	return ErrImmutable
}

func (store *MemoryWORM) Attempts() []MutationAttempt {
	store.mu.RLock()
	defer store.mu.RUnlock()
	return append([]MutationAttempt(nil), store.attempts...)
}

func (store *MemoryWORM) recordAttempt(tenantID, key, operation, actorID, reason string) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.attempts = append(store.attempts, MutationAttempt{TenantID: tenantID, Key: key, Operation: operation,
		ActorID: actorID, ReasonCode: reason, AttemptedAt: store.now().UTC()})
}
