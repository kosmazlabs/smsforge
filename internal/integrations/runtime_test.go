package integrations

import (
	"encoding/json"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidateFakeEnvironmentFailsClosed(t *testing.T) {
	t.Parallel()
	for _, environment := range []Environment{EnvironmentLocal, EnvironmentCI, EnvironmentTest} {
		if err := ValidateFakeEnvironment(environment); err != nil {
			t.Fatalf("expected %q to allow fake: %v", environment, err)
		}
	}
	for _, environment := range []Environment{"", EnvironmentStaging, EnvironmentProductionPrimary, EnvironmentProductionDR, EnvironmentRestore, "unknown"} {
		if err := ValidateFakeEnvironment(environment); !errors.Is(err, ErrFakeAdapterForbidden) {
			t.Fatalf("expected %q to fail closed, got %v", environment, err)
		}
	}
}

func TestDeterministicClockAndIDs(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 23, 10, 0, 0, 0, time.FixedZone("TR", 3*60*60))
	clock := NewManualClock(now)
	if got := clock.Now(); !got.Equal(now.UTC()) || got.Location() != time.UTC {
		t.Fatalf("clock was not normalised to UTC: %v", got)
	}
	clock.Advance(2 * time.Minute)
	if got := clock.Now(); !got.Equal(now.UTC().Add(2 * time.Minute)) {
		t.Fatalf("unexpected advanced time: %v", got)
	}
	clock.Set(now)

	first := NewCounterIDSource("seed")
	second := NewCounterIDSource("seed")
	for index := 0; index < 10; index++ {
		if left, right := first.NewID("Call-ID"), second.NewID("Call-ID"); left != right {
			t.Fatalf("deterministic ID mismatch: %q != %q", left, right)
		}
	}
}

func TestRuntimeRecordsOnlyAllowlistedFields(t *testing.T) {
	t.Parallel()
	runtime, err := NewRuntime("adapter", ScenarioConfig{Environment: EnvironmentTest, ScenarioID: "success",
		Clock: NewManualClock(time.Unix(100, 0)), IDs: NewCounterIDSource("seed")}, map[string]struct{}{"success": {}})
	if err != nil {
		t.Fatal(err)
	}
	meta := RequestMeta{TenantID: "tenant_token", AggregateID: "aggregate_token", IdempotencyKey: "idem_token", RequestHash: HashCanonical("safe canonical request")}
	call, err := runtime.Begin(meta, true)
	if err != nil {
		t.Fatal(err)
	}
	call.Finish("success", nil, 2)
	records := runtime.Records()
	if len(records) != 1 || records[0].CallbackCount != 2 {
		t.Fatalf("unexpected trace records: %#v", records)
	}
	encoded, err := json.Marshal(records[0])
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	expected := []string{"scenario_id", "adapter_call_id", "tenant_id", "aggregate_id", "request_hash", "called_at", "completed_at", "outcome", "callback_count"}
	for _, field := range expected {
		if _, exists := decoded[field]; !exists {
			t.Fatalf("missing allowlisted trace field %q", field)
		}
	}
	if len(decoded) != len(expected) {
		t.Fatalf("trace gained a non-allowlisted populated field: %v", reflect.ValueOf(decoded).MapKeys())
	}
	copy := runtime.Records()
	copy[0].TenantID = "mutated"
	if runtime.Records()[0].TenantID != "tenant_token" {
		t.Fatal("Records exposed mutable internal storage")
	}
}

func TestIdempotencyStoreReplayConflictAndAfterCommit(t *testing.T) {
	t.Parallel()
	store := NewIdempotencyStore[string]()
	var calls atomic.Int32
	effect := func() (string, *AdapterError, *AdapterError) {
		calls.Add(1)
		outward := NewAdapterError(CodeOutcomeUnknown, ErrorAmbiguous)
		outward.Ambiguous, outward.Committed = true, true
		return "committed-result", nil, outward
	}
	value, adapterErr, replayed := store.Execute("key", HashCanonical("a"), effect)
	if value != "committed-result" || adapterErr == nil || !adapterErr.Committed || replayed {
		t.Fatalf("unexpected first execution: value=%q error=%v replayed=%v", value, adapterErr, replayed)
	}
	value, adapterErr, replayed = store.Execute("key", HashCanonical("a"), effect)
	if value != "committed-result" || adapterErr != nil || !replayed || calls.Load() != 1 {
		t.Fatalf("after-commit replay was not semantic: value=%q error=%v replayed=%v calls=%d", value, adapterErr, replayed, calls.Load())
	}
	_, adapterErr, replayed = store.Execute("key", HashCanonical("b"), effect)
	if adapterErr == nil || adapterErr.Code != CodeIdempotencyConflict || replayed || calls.Load() != 1 {
		t.Fatalf("different hash did not conflict safely: error=%v replayed=%v calls=%d", adapterErr, replayed, calls.Load())
	}
}

func TestIdempotencyStoreExecutesOnceConcurrently(t *testing.T) {
	t.Parallel()
	store := NewIdempotencyStore[int]()
	var calls atomic.Int32
	const workers = 32
	var wait sync.WaitGroup
	wait.Add(workers)
	values := make(chan int, workers)
	for range workers {
		go func() {
			defer wait.Done()
			value, adapterErr, _ := store.Execute("same-key", HashCanonical("same-request"), func() (int, *AdapterError, *AdapterError) {
				calls.Add(1)
				return 42, nil, nil
			})
			if adapterErr != nil {
				t.Errorf("unexpected adapter error: %v", adapterErr)
			}
			values <- value
		}()
	}
	wait.Wait()
	close(values)
	for value := range values {
		if value != 42 {
			t.Fatalf("unexpected replayed value %d", value)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("effect executed %d times", calls.Load())
	}
}

func TestRequestMetaValidation(t *testing.T) {
	t.Parallel()
	valid := RequestMeta{TenantID: "tenant", AggregateID: "aggregate", IdempotencyKey: "key", RequestHash: HashCanonical("request")}
	if err := ValidateRequestMeta(valid, true); err != nil {
		t.Fatal(err)
	}
	invalid := []RequestMeta{
		{},
		{TenantID: "tenant\nsecret", AggregateID: "aggregate", IdempotencyKey: "key", RequestHash: valid.RequestHash},
		{TenantID: "tenant", AggregateID: "aggregate", IdempotencyKey: "", RequestHash: valid.RequestHash},
		{TenantID: "tenant", AggregateID: "aggregate", IdempotencyKey: "key", RequestHash: "not-a-hash"},
	}
	for _, meta := range invalid {
		var adapterErr *AdapterError
		if err := ValidateRequestMeta(meta, true); !errors.As(err, &adapterErr) || adapterErr.Code != CodeInvalidRequest {
			t.Fatalf("expected typed validation error for %#v, got %v", meta, err)
		}
	}
}
func TestScopedIdempotencyKeySeparatesTenants(t *testing.T) {
	t.Parallel()
	left := ScopedIdempotencyKey(RequestMeta{TenantID: "tenant_a", IdempotencyKey: "same-key"})
	right := ScopedIdempotencyKey(RequestMeta{TenantID: "tenant_b", IdempotencyKey: "same-key"})
	if left == right {
		t.Fatal("equal caller keys in different tenants shared an idempotency namespace")
	}
}
