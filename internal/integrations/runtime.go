package integrations

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ScenarioConfig is accepted by every fake constructor. Scenario selection therefore
// remains deployment/test configuration and is never controlled by an API request.
type ScenarioConfig struct {
	Environment Environment
	ScenarioID  string
	Clock       Clock
	IDs         IDSource
}

// RequestMeta contains the safe cross-adapter identity required for traces and
// durable idempotency. RequestHash must be a lower-case SHA-256 hexadecimal string.
type RequestMeta struct {
	TenantID       string
	AggregateID    string
	IdempotencyKey string
	RequestHash    string
}

// CallRecord is deliberately allowlisted. Do not add protocol payloads to it.
type CallRecord struct {
	ScenarioID     string    `json:"scenario_id"`
	AdapterCallID  string    `json:"adapter_call_id"`
	TenantID       string    `json:"tenant_id"`
	AggregateID    string    `json:"aggregate_id"`
	RequestHash    string    `json:"request_hash"`
	CalledAt       time.Time `json:"called_at"`
	CompletedAt    time.Time `json:"completed_at"`
	Outcome        string    `json:"outcome"`
	CanonicalError string    `json:"canonical_error,omitempty"`
	CallbackCount  int       `json:"callback_count"`
}

// Runtime centralises environment fencing, deterministic identity and PII-minimised
// tracing for a fake adapter.
type Runtime struct {
	adapter  string
	scenario string
	clock    Clock
	ids      IDSource

	mu      sync.RWMutex
	records []CallRecord
}

func NewRuntime(adapter string, config ScenarioConfig, allowedScenarios map[string]struct{}) (*Runtime, error) {
	if err := ValidateFakeEnvironment(config.Environment); err != nil {
		return nil, err
	}
	if adapter == "" || config.ScenarioID == "" || config.Clock == nil || config.IDs == nil {
		return nil, errors.New("fake adapter configuration is incomplete")
	}
	if _, exists := allowedScenarios[config.ScenarioID]; !exists {
		return nil, errors.New("fake adapter scenario is not supported")
	}
	return &Runtime{adapter: adapter, scenario: config.ScenarioID, clock: config.Clock, ids: config.IDs}, nil
}

func (r *Runtime) Scenario() string           { return r.scenario }
func (r *Runtime) Now() time.Time             { return r.clock.Now().UTC() }
func (r *Runtime) NewID(prefix string) string { return r.ids.NewID(prefix) }

// Begin validates safe trace metadata. Side-effecting calls set requireIdempotency.
func (r *Runtime) Begin(meta RequestMeta, requireIdempotency bool) (*Call, error) {
	if err := ValidateRequestMeta(meta, requireIdempotency); err != nil {
		return nil, err
	}
	return &Call{
		runtime: r,
		record: CallRecord{
			ScenarioID:    r.scenario,
			AdapterCallID: r.ids.NewID(r.adapter + "_call"),
			TenantID:      meta.TenantID,
			AggregateID:   meta.AggregateID,
			RequestHash:   meta.RequestHash,
			CalledAt:      r.clock.Now().UTC(),
		},
	}, nil
}

func (r *Runtime) Records() []CallRecord {
	r.mu.RLock()
	defer r.mu.RUnlock()
	records := make([]CallRecord, len(r.records))
	copy(records, r.records)
	return records
}

func (r *Runtime) AddCallbacks(adapterCallID string, count int) {
	if count <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for index := range r.records {
		if r.records[index].AdapterCallID == adapterCallID {
			r.records[index].CallbackCount += count
			return
		}
	}
}

type Call struct {
	runtime *Runtime
	record  CallRecord
	once    sync.Once
}

func (c *Call) ID() string { return c.record.AdapterCallID }

func (c *Call) Finish(outcome string, adapterError *AdapterError, callbackCount int) {
	c.once.Do(func() {
		c.record.CompletedAt = c.runtime.clock.Now().UTC()
		c.record.Outcome = outcome
		c.record.CallbackCount = callbackCount
		if adapterError != nil {
			c.record.CanonicalError = adapterError.Code
		}
		c.runtime.mu.Lock()
		defer c.runtime.mu.Unlock()
		c.runtime.records = append(c.runtime.records, c.record)
	})
}

func ValidateRequestMeta(meta RequestMeta, requireIdempotency bool) error {
	if !safeIdentifier(meta.TenantID) || !safeIdentifier(meta.AggregateID) || !IsSHA256(meta.RequestHash) {
		return NewAdapterError(CodeInvalidRequest, ErrorValidation)
	}
	if requireIdempotency && !safeIdentifier(meta.IdempotencyKey) {
		return NewAdapterError(CodeInvalidRequest, ErrorValidation)
	}
	return nil
}

func safeIdentifier(value string) bool {
	if value == "" || len(value) > 200 || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if character < 0x21 || character == 0x7f {
			return false
		}
	}
	return true
}

// IsSHA256 reports whether value is a canonical lower-case SHA-256 hexadecimal digest.
func IsSHA256(value string) bool {
	if len(value) != sha256.Size*2 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

// HashCanonical hashes length-delimited fields to avoid ambiguous concatenation.
// Callers must pass only the canonical representation of a request.
func HashCanonical(parts ...string) string {
	hash := sha256.New()
	for _, part := range parts {
		_, _ = fmt.Fprintf(hash, "%d:", len(part))
		_, _ = hash.Write([]byte(part))
	}
	return hex.EncodeToString(hash.Sum(nil))
}

// IdempotencyStore serialises first execution and retains its semantic result. It is
// intentionally in-memory only because these are local/CI fakes; production callers
// still persist idempotency before reaching a real adapter.
type IdempotencyStore[T any] struct {
	mu      sync.Mutex
	entries map[string]idempotencyEntry[T]
}

type idempotencyEntry[T any] struct {
	hash  string
	value T
	err   *AdapterError
}

func NewIdempotencyStore[T any]() *IdempotencyStore[T] {
	return &IdempotencyStore[T]{entries: make(map[string]idempotencyEntry[T])}
}

// Execute stores semanticErr. responseErr may model an after-commit timeout; on an
// exact replay the stored semantic result is returned instead, enabling reconciliation.
func (s *IdempotencyStore[T]) Execute(
	key string,
	hash string,
	effect func() (value T, semanticErr *AdapterError, responseErr *AdapterError),
) (value T, adapterErr *AdapterError, replayed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if entry, exists := s.entries[key]; exists {
		if entry.hash != hash {
			var zero T
			return zero, NewAdapterError(CodeIdempotencyConflict, ErrorConflict), false
		}
		return entry.value, entry.err.Clone(), true
	}

	value, semanticErr, responseErr := effect()
	s.entries[key] = idempotencyEntry[T]{hash: hash, value: value, err: semanticErr.Clone()}
	if responseErr != nil {
		return value, responseErr.Clone(), false
	}
	return value, semanticErr.Clone(), false
}

func ParseUintToken(value string) (uint64, error) {
	return strconv.ParseUint(value, 10, 64)
}

// ScopedIdempotencyKey prevents equal caller keys in different tenants from sharing
// a fake-store entry. Production persistence applies the same tenant/key namespace.
func ScopedIdempotencyKey(meta RequestMeta) string {
	return HashCanonical(meta.TenantID, meta.IdempotencyKey)
}
