package phase2

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

type memoryIdempotencyEntry struct {
	hash      [32]byte
	done      chan struct{}
	response  StoredResponse
	err       error
	expiresAt time.Time
}

// MemoryIdempotencyStore is bounded and race-safe, but deliberately reports
// Durable=false. It is suitable for local/test only: process loss can replay a
// mutation, so New rejects it when Production=true.
type MemoryIdempotencyStore struct {
	mu         sync.Mutex
	entries    map[string]*memoryIdempotencyEntry
	maxEntries int
	ttl        time.Duration
	now        func() time.Time
}

func NewMemoryIdempotencyStore(maxEntries int, ttl time.Duration) (*MemoryIdempotencyStore, error) {
	if maxEntries < 1 || maxEntries > 1_000_000 ||
		ttl < time.Minute || ttl > 7*24*time.Hour {
		return nil, ErrInvalidConfig
	}
	return &MemoryIdempotencyStore{
		entries:    make(map[string]*memoryIdempotencyEntry),
		maxEntries: maxEntries, ttl: ttl, now: time.Now,
	}, nil
}

func (*MemoryIdempotencyStore) Durable() bool { return false }

func (store *MemoryIdempotencyStore) Execute(
	ctx context.Context,
	request IdempotencyRequest,
	operation func() (StoredResponse, error),
) (response StoredResponse, replayed bool, err error) {
	if store == nil || operation == nil || !validIdempotencyRequest(request) {
		return StoredResponse{}, false, ErrInvalidRequest
	}
	key := request.DeploymentID + "\x00" + request.TenantID + "\x00" +
		request.ActorID + "\x00" + request.Operation + "\x00" + request.Key
	now := store.now().UTC()

	store.mu.Lock()
	store.removeExpiredLocked(now)
	if existing, ok := store.entries[key]; ok {
		if existing.hash != request.RequestHash {
			store.mu.Unlock()
			return StoredResponse{}, false, ErrIdempotencyConflict
		}
		done := existing.done
		store.mu.Unlock()
		select {
		case <-ctx.Done():
			return StoredResponse{}, false, ctx.Err()
		case <-done:
		}
		store.mu.Lock()
		response, err = cloneStoredResponse(existing.response), existing.err
		store.mu.Unlock()
		return response, true, err
	}
	if len(store.entries) >= store.maxEntries {
		store.mu.Unlock()
		return StoredResponse{}, false, ErrIdempotencyCapacity
	}
	entry := &memoryIdempotencyEntry{
		hash: request.RequestHash, done: make(chan struct{}),
	}
	store.entries[key] = entry
	store.mu.Unlock()

	defer func() {
		if recovered := recover(); recovered != nil {
			store.mu.Lock()
			delete(store.entries, key)
			close(entry.done)
			store.mu.Unlock()
			panic(recovered)
		}
	}()
	response, err = operation()

	store.mu.Lock()
	if err != nil {
		delete(store.entries, key)
		entry.err = err
	} else {
		entry.response = cloneStoredResponse(response)
		entry.expiresAt = store.now().UTC().Add(store.ttl)
	}
	close(entry.done)
	store.mu.Unlock()
	return cloneStoredResponse(response), false, err
}

func (store *MemoryIdempotencyStore) removeExpiredLocked(now time.Time) {
	for key, entry := range store.entries {
		if !entry.expiresAt.IsZero() && !now.Before(entry.expiresAt) {
			delete(store.entries, key)
		}
	}
}

type cryptoUUIDGenerator struct{}

func (cryptoUUIDGenerator) New() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	milliseconds := uint64(time.Now().UTC().UnixMilli())
	raw[0] = byte(milliseconds >> 40)
	raw[1] = byte(milliseconds >> 32)
	raw[2] = byte(milliseconds >> 24)
	raw[3] = byte(milliseconds >> 16)
	raw[4] = byte(milliseconds >> 8)
	raw[5] = byte(milliseconds)
	raw[6] = (raw[6] & 0x0f) | 0x70
	raw[8] = (raw[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(raw[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" +
		encoded[16:20] + "-" + encoded[20:], nil
}

func validIdempotencyRequest(request IdempotencyRequest) bool {
	return validUUID(request.DeploymentID) && validUUID(request.TenantID) &&
		validUUID(request.ActorID) && len(request.Operation) >= 3 &&
		len(request.Operation) <= 128 && validIdempotencyKey(request.Key)
}

func validIdempotencyKey(key string) bool {
	if len(key) < 16 || len(key) > 128 {
		return false
	}
	for _, character := range key {
		if (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			character == '.' || character == '_' || character == ':' ||
			character == '-' {
			continue
		}
		return false
	}
	return true
}
