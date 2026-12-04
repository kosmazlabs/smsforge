package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
	"github.com/kosmazlabs/smsforge/internal/platform/redpanda"
)

const (
	testDeployment = "10000000-0000-4000-8000-000000000001"
	testSite       = "20000000-0000-4000-8000-000000000001"
	testTenant     = "30000000-0000-4000-8000-000000000001"
	testActor      = "40000000-0000-4000-8000-000000000001"
	testRequest    = "50000000-0000-4000-8000-000000000001"
	testMessage    = "60000000-0000-4000-8000-000000000001"
	testBatch      = "70000000-0000-4000-8000-000000000001"
	testRoute      = "80000000-0000-4000-8000-000000000001"
	testProvider   = "90000000-0000-4000-8000-000000000001"
	testSnapshot   = "a0000000-0000-4000-8000-000000000001"
)

type fixedClock struct{ now time.Time }

func (clock fixedClock) Now() time.Time { return clock.now }

type fixedAuthority struct {
	snapshot fencing.Snapshot
	calls    atomic.Int32
}

func (authority *fixedAuthority) Current(context.Context) (fencing.Snapshot, error) {
	authority.calls.Add(1)
	return authority.snapshot, nil
}

type fakeRepository struct {
	mu            sync.Mutex
	snapshot      MessageSnapshot
	decision      ComplianceDecision
	receipts      map[string]ApplyCommand
	applyCalls    int
	decisionCalls int
	deadLetters   []DeadLetter
}

func (repository *fakeRepository) Replayed(
	_ context.Context, _ Scope, _ string, eventID string, payloadHash [sha256.Size]byte,
) (bool, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	stored, found := repository.receipts[eventID]
	if !found {
		return false, nil
	}
	if stored.EventPayloadHash != payloadHash {
		return false, ErrStageConflict
	}
	return true, nil
}

func (repository *fakeRepository) Snapshot(context.Context, Scope, string) (MessageSnapshot, error) {
	return repository.snapshot, nil
}

func (repository *fakeRepository) ComplianceDecision(context.Context, Scope, string) (ComplianceDecision, error) {
	repository.mu.Lock()
	repository.decisionCalls++
	repository.mu.Unlock()
	return repository.decision, nil
}

func (repository *fakeRepository) Apply(_ context.Context, command ApplyCommand) (string, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.receipts == nil {
		repository.receipts = make(map[string]ApplyCommand)
	}
	if existing, found := repository.receipts[command.EventID]; found {
		if !reflect.DeepEqual(existing, command) {
			return "", ErrStageConflict
		}
		return "replay", nil
	}
	repository.receipts[command.EventID] = command
	repository.applyCalls++
	return "applied", nil
}

func (repository *fakeRepository) StoreDeadLetter(_ context.Context, record DeadLetter) error {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	for _, existing := range repository.deadLetters {
		if existing.ID == record.ID {
			if !reflect.DeepEqual(existing.OriginalEvent, record.OriginalEvent) {
				return ErrStageConflict
			}
			return nil
		}
	}
	repository.deadLetters = append(repository.deadLetters, record)
	return nil
}

func TestComplianceReplayAndConcurrencyProduceOneDurableEffect(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 24, 10, 0, 0, 0, time.UTC)
	repository := &fakeRepository{
		snapshot: MessageSnapshot{
			MessageID: testMessage, BatchID: testBatch, State: "ACCEPTED",
			MessageClass: "transactional", DuplicatePolicy: "prefer_no_duplicate", AcceptedAt: now,
			RequestHash: bytesOf(32, 7),
		},
		decision: ComplianceDecision{
			SnapshotID: testSnapshot, Decision: "allow", ReasonCode: "all_hard_gates_passed",
			PolicyVersion: "tr-2026.08", DecidedAt: now, Found: true,
		},
		receipts: make(map[string]ApplyCommand),
	}
	service := mustService(t, Config{
		DeploymentID: testDeployment, SiteID: testSite, Stage: StageCompliance,
		ActorID: testActor, QuoteTTL: 15 * time.Minute, Repository: repository, Clock: fixedClock{now},
	})
	message := redpanda.Message{Topic: TopicAccepted, Key: testTenant + ":" + testMessage, Value: eventJSON(t,
		"b0000000-0000-4000-8000-000000000001", "message.accepted", now,
		map[string]any{
			"message_id": testMessage, "batch_id": testBatch, "message_class": "transactional",
			"duplicate_policy": "prefer_no_duplicate", "accepted_at": now,
		},
	)}

	start := make(chan struct{})
	errorsChannel := make(chan error, 2)
	for index := 0; index < 2; index++ {
		go func() {
			<-start
			errorsChannel <- service.HandleMessage(context.Background(), message)
		}()
	}
	close(start)
	for index := 0; index < 2; index++ {
		if err := <-errorsChannel; err != nil {
			t.Fatal(err)
		}
	}
	if err := service.HandleMessage(context.Background(), message); err != nil {
		t.Fatal(err)
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.applyCalls != 1 || repository.decisionCalls < 1 || repository.decisionCalls > 2 {
		t.Fatalf("apply calls=%d decision calls=%d", repository.applyCalls, repository.decisionCalls)
	}
	command := repository.receipts["b0000000-0000-4000-8000-000000000001"]
	if command.OutboxTopic != TopicCleared || command.Result["outcome"] != "cleared" {
		t.Fatalf("command = %#v", command)
	}
	assertOutput(t, command.OutboxPayload, "message.cleared", command.OutboxID)
}

func TestQuoteUsesPersistedSnapshotAndCanonicalContract(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 24, 11, 0, 0, 0, time.UTC)
	repository := &fakeRepository{
		snapshot: MessageSnapshot{
			MessageID: testMessage, State: "CLEARED", RouteID: testRoute, Encoding: "gsm7",
			Segments: 2, QuotedAmountMinor: 42, QuotedCurrency: "TRY",
			QuoteSnapshotHash: bytesOf(32, 8), RequestHash: bytesOf(32, 9),
			ComplianceSnapshotID: testSnapshot, CompliancePolicyVersion: "tr-2026.08",
		}, receipts: make(map[string]ApplyCommand),
	}
	service := mustService(t, Config{
		DeploymentID: testDeployment, SiteID: testSite, Stage: StageQuote, ActorID: testActor,
		ProviderID: testProvider, QuoteTTL: 15 * time.Minute, Repository: repository, Clock: fixedClock{now},
	})
	message := redpanda.Message{Topic: TopicCleared, Key: testTenant + ":" + testMessage, Value: eventJSON(t,
		"b0000000-0000-4000-8000-000000000002", "message.cleared", now,
		map[string]any{
			"message_id": testMessage, "compliance_snapshot_id": testSnapshot,
			"policy_version": "tr-2026.08", "cleared_at": now,
		},
	)}
	if err := service.HandleMessage(context.Background(), message); err != nil {
		t.Fatal(err)
	}
	command := repository.receipts["b0000000-0000-4000-8000-000000000002"]
	if command.OutboxTopic != TopicQuoted || command.Result["provider_id"] != testProvider {
		t.Fatalf("command = %#v", command)
	}
	assertOutput(t, command.OutboxPayload, "message.quoted", command.OutboxID)
}

func TestBillingBindsExactQuoteAndConcurrentReplayProducesOneFundingIntent(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 24, 11, 30, 0, 0, time.UTC)
	expiresAt := now.Add(15 * time.Minute)
	quoteID := "b1000000-0000-4000-8000-000000000001"
	eventID := "b1000000-0000-4000-8000-000000000002"
	repository := &fakeRepository{
		snapshot: MessageSnapshot{
			MessageID: testMessage, State: "QUOTED", RouteID: testRoute,
			ProviderID: testProvider, Encoding: "gsm7", Segments: 2,
			QuotedAmountMinor: 42, QuotedCurrency: "TRY",
			QuoteSnapshotHash: bytesOf(32, 8), QuoteID: quoteID, QuoteExpiresAt: expiresAt,
			RequestHash: bytesOf(32, 9),
		}, receipts: make(map[string]ApplyCommand),
	}
	service := mustService(t, Config{
		DeploymentID: testDeployment, SiteID: testSite, Stage: StageBilling,
		ActorID: testActor, QuoteTTL: 15 * time.Minute, Repository: repository, Clock: fixedClock{now},
	})
	message := redpanda.Message{Topic: TopicQuoted, Key: testTenant + ":" + testMessage, Value: eventJSON(t,
		eventID, "message.quoted", now.Add(-time.Second), map[string]any{
			"message_id": testMessage, "quote_id": quoteID, "route_id": testRoute,
			"provider_id": testProvider, "encoding": "gsm7", "segments": 2,
			"amount": "42", "currency": "TRY", "expires_at": expiresAt,
		},
	)}

	start := make(chan struct{})
	errorsChannel := make(chan error, 2)
	for index := 0; index < 2; index++ {
		go func() {
			<-start
			errorsChannel <- service.HandleMessage(context.Background(), message)
		}()
	}
	close(start)
	for index := 0; index < 2; index++ {
		if err := <-errorsChannel; err != nil {
			t.Fatal(err)
		}
	}
	repository.mu.Lock()
	command := repository.receipts[eventID]
	applyCalls := repository.applyCalls
	repository.mu.Unlock()
	if applyCalls != 1 || command.OutboxTopic != TopicFunded ||
		command.Result["quote_id"] != quoteID || command.Result["amount"] != "42" {
		t.Fatalf("apply calls=%d command=%#v", applyCalls, command)
	}
	assertOutput(t, command.OutboxPayload, "message.funded", command.OutboxID)

	changed := message
	changed.Value = eventJSON(t, eventID, "message.quoted", now.Add(-time.Second), map[string]any{
		"message_id": testMessage, "quote_id": quoteID, "route_id": testRoute,
		"provider_id": testProvider, "encoding": "gsm7", "segments": 2,
		"amount": "43", "currency": "TRY", "expires_at": expiresAt,
	})
	if err := service.HandleMessage(context.Background(), changed); err != nil {
		t.Fatal(err)
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if len(repository.deadLetters) != 1 || repository.deadLetters[0].FailureClass != "permanent_domain" {
		t.Fatalf("changed replay dead letters=%#v", repository.deadLetters)
	}
}

func TestRoutingUsesFreshEpochAndReplaySkipsAuthority(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	authority := &fixedAuthority{snapshot: fencing.Snapshot{
		DeploymentID: testDeployment, ActiveSiteID: testSite, Epoch: 7,
		Stage: fencing.StageAsyncEnabled, ObservedAt: now.Add(-time.Second), ValidUntil: now.Add(time.Second),
	}}
	repository := &fakeRepository{
		snapshot: MessageSnapshot{
			MessageID: testMessage, State: "FUNDED", MessageClass: "otp",
			DuplicatePolicy: "prefer_delivery", RouteID: testRoute, ProviderID: testProvider,
			QuotedAmountMinor: 42, QuotedCurrency: "TRY", RequestHash: bytesOf(32, 10),
		}, receipts: make(map[string]ApplyCommand),
	}
	service := mustService(t, Config{
		DeploymentID: testDeployment, SiteID: testSite, Stage: StageRouting,
		ActorID: testActor, ProviderID: testProvider, QuoteTTL: 15 * time.Minute,
		Repository: repository, EpochAuthority: authority, Clock: fixedClock{now},
	})
	message := redpanda.Message{Topic: TopicFunded, Key: testTenant + ":" + testMessage, Value: eventJSON(t,
		"b0000000-0000-4000-8000-000000000003", "message.funded", now,
		map[string]any{
			"message_id": testMessage, "hold_id": "c0000000-0000-4000-8000-000000000001",
			"amount": "42", "currency": "TRY", "funded_at": now,
		},
	)}
	if err := service.HandleMessage(context.Background(), message); err != nil {
		t.Fatal(err)
	}
	if err := service.HandleMessage(context.Background(), message); err != nil {
		t.Fatal(err)
	}
	if authority.calls.Load() != 1 {
		t.Fatalf("authority calls = %d", authority.calls.Load())
	}
	command := repository.receipts["b0000000-0000-4000-8000-000000000003"]
	if command.OutboxTopic != TopicPriorityOTP || command.Result["deployment_epoch"] != uint64(7) {
		t.Fatalf("command = %#v", command)
	}
	assertOutput(t, command.OutboxPayload, "message.dispatch", command.OutboxID)
}

func TestScopedSchemaPoisonIsDurablyDeadLettered(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 24, 13, 0, 0, 0, time.UTC)
	repository := &fakeRepository{snapshot: MessageSnapshot{
		MessageID: testMessage, BatchID: testBatch, State: "ACCEPTED", MessageClass: "transactional",
		DuplicatePolicy: "prefer_no_duplicate", AcceptedAt: now, RequestHash: bytesOf(32, 1),
	}, receipts: make(map[string]ApplyCommand)}
	service := mustService(t, Config{
		DeploymentID: testDeployment, SiteID: testSite, Stage: StageCompliance,
		ActorID: testActor, QuoteTTL: 15 * time.Minute, Repository: repository, Clock: fixedClock{now},
	})
	value := eventJSON(t, "b0000000-0000-4000-8000-000000000004", "message.accepted", now,
		map[string]any{"message_id": testMessage, "unknown": true})
	if err := service.HandleMessage(context.Background(), redpanda.Message{
		Topic: TopicAccepted, Key: testTenant + ":" + testMessage, Value: value,
	}); err != nil {
		t.Fatal(err)
	}
	if len(repository.deadLetters) != 1 || repository.deadLetters[0].FailureClass != "permanent_domain" {
		t.Fatalf("dead letters = %#v", repository.deadLetters)
	}

	if err := service.HandleMessage(context.Background(), redpanda.Message{
		Topic: TopicAccepted, Key: "safe", Value: []byte("{not-json"),
	}); !errors.Is(err, ErrPoisonEvent) {
		t.Fatalf("unscoped poison error = %v", err)
	}
}

func TestInvalidTraceParentIsUnscopedPoison(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 24, 13, 30, 0, 0, time.UTC)
	repository := &fakeRepository{receipts: make(map[string]ApplyCommand)}
	service := mustService(t, Config{
		DeploymentID: testDeployment, SiteID: testSite, Stage: StageCompliance,
		ActorID: testActor, QuoteTTL: 15 * time.Minute, Repository: repository, Clock: fixedClock{now},
	})
	var envelope map[string]any
	if err := json.Unmarshal(eventJSON(t, "b0000000-0000-4000-8000-000000000009", "message.accepted", now,
		map[string]any{
			"message_id": testMessage, "batch_id": testBatch, "message_class": "transactional",
			"duplicate_policy": "prefer_no_duplicate", "accepted_at": now,
		}), &envelope); err != nil {
		t.Fatal(err)
	}
	envelope["traceparent"] = "00-00000000000000000000000000000000-0123456789abcdef-01"
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.HandleMessage(context.Background(), redpanda.Message{
		Topic: TopicAccepted, Key: testTenant + ":" + testMessage, Value: raw,
	}); !errors.Is(err, ErrPoisonEvent) {
		t.Fatalf("invalid traceparent error=%v", err)
	}
	if len(repository.deadLetters) != 0 {
		t.Fatal("invalid trace identity reached tenant-scoped persistence")
	}
}

func TestTenantMessageKeyConfusionIsDurablyRejected(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 24, 14, 0, 0, 0, time.UTC)
	repository := &fakeRepository{receipts: make(map[string]ApplyCommand)}
	service := mustService(t, Config{
		DeploymentID: testDeployment, SiteID: testSite, Stage: StageCompliance,
		ActorID: testActor, QuoteTTL: 15 * time.Minute, Repository: repository, Clock: fixedClock{now},
	})
	value := eventJSON(t, "b0000000-0000-4000-8000-000000000005", "message.accepted", now,
		map[string]any{
			"message_id": testMessage, "batch_id": testBatch, "message_class": "transactional",
			"duplicate_policy": "prefer_no_duplicate", "accepted_at": now,
		})
	if err := service.HandleMessage(context.Background(), redpanda.Message{
		Topic: TopicAccepted, Key: "30000000-0000-4000-8000-000000000002:" + testMessage, Value: value,
	}); err != nil {
		t.Fatal(err)
	}
	if len(repository.deadLetters) != 1 || repository.deadLetters[0].FailureClass != "schema" {
		t.Fatalf("dead letters = %#v", repository.deadLetters)
	}
}

func mustService(t *testing.T, config Config) *Service {
	t.Helper()
	service, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func eventJSON(t *testing.T, eventID, eventType string, occurredAt time.Time, payload map[string]any) []byte {
	t.Helper()
	value, err := json.Marshal(map[string]any{
		"event_id": eventID, "event_type": eventType, "schema_version": 1,
		"deployment_id": testDeployment, "tenant_id": testTenant,
		"aggregate_id": testMessage, "correlation_id": testRequest,
		"causation_id": nil, "occurred_at": occurredAt, "traceparent": nil, "payload": payload,
	})
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func assertOutput(t *testing.T, raw []byte, eventType, eventID string) {
	t.Helper()
	var envelope map[string]any
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope["event_type"] != eventType || envelope["event_id"] != eventID ||
		envelope["deployment_id"] != testDeployment || envelope["tenant_id"] != testTenant {
		t.Fatalf("output envelope = %#v", envelope)
	}
}

func bytesOf(length int, value byte) []byte {
	result := make([]byte, length)
	for index := range result {
		result[index] = value
	}
	return result
}
