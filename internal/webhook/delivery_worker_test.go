package webhook

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
	"github.com/kosmazlabs/smsforge/internal/platform/redpanda"
)

const (
	workerDeployment    = "10000000-0000-4000-8000-000000000001"
	workerTenant        = "20000000-0000-4000-8000-000000000001"
	workerActor         = "30000000-0000-4000-8000-000000000001"
	workerEvent         = "40000000-0000-4000-8000-000000000001"
	workerEndpoint      = "50000000-0000-4000-8000-000000000001"
	workerCustomerEvent = "60000000-0000-4000-8000-000000000001"
	workerDelivery      = "70000000-0000-4000-8000-000000000001"
	workerResource      = "80000000-0000-4000-8000-000000000001"
	workerCorrelation   = "90000000-0000-4000-8000-000000000001"
	workerSite          = "a0000000-0000-4000-8000-000000000001"
)

type workerFixedClock struct{ value time.Time }

func (clock workerFixedClock) Now() time.Time { return clock.value }

type workerStore struct {
	mu          sync.Mutex
	task        Task
	found       bool
	claimCount  int
	settlements []Settlement
	settleErr   error
}

func (store *workerStore) Claim(_ context.Context, request ClaimRequest) (Task, bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.claimCount++
	if request.TenantID != workerTenant || request.EndpointID != workerEndpoint {
		return Task{}, false, errors.New("unsafe scope")
	}
	if !store.found {
		return Task{}, false, nil
	}
	store.found = false
	return store.task, true, nil
}
func (store *workerStore) Settle(_ context.Context, settlement Settlement) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.settleErr != nil {
		return store.settleErr
	}
	store.settlements = append(store.settlements, settlement)
	return nil
}

type workerSecretResolver struct{ key []byte }

func (resolver workerSecretResolver) Resolve(_ context.Context, reference string, at time.Time) (Secret, error) {
	if reference != "vault://webhooks/endpoint-one" {
		return Secret{}, errors.New("not found")
	}
	return Secret{Version: "v1", Key: append([]byte(nil), resolver.key...), NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour)}, nil
}

type workerFence struct {
	mu    sync.Mutex
	calls int
	err   error
}

func (guard *workerFence) Check(_ context.Context, claim fencing.Claim) error {
	guard.mu.Lock()
	defer guard.mu.Unlock()
	guard.calls++
	if claim.DeploymentID != workerDeployment || claim.SiteID != workerSite || claim.Epoch != 7 || claim.MinimumStage != fencing.StageAsyncEnabled {
		return errors.New("bad claim")
	}
	return guard.err
}

type workerSender struct {
	mu       sync.Mutex
	calls    int
	response OutboundResponse
	err      error
	request  OutboundRequest
}

func (sender *workerSender) Send(_ context.Context, request OutboundRequest) (OutboundResponse, error) {
	sender.mu.Lock()
	defer sender.mu.Unlock()
	sender.calls++
	sender.request = request
	return sender.response, sender.err
}

func TestDeliveryWorkerSuccessUsesStableSignatureAndDurableSettlement(t *testing.T) {
	now := time.Date(2026, 8, 24, 5, 0, 0, 0, time.UTC)
	store := &workerStore{found: true, task: workerTask(now)}
	sender := &workerSender{response: OutboundResponse{StatusCode: 204, BodyHash: sha256.Sum256(nil)}}
	guard := &workerFence{}
	key := []byte(strings.Repeat("k", 32))
	worker := mustDeliveryWorker(t, now, store, workerSecretResolver{key}, guard, sender)
	if err := worker.HandleMessage(context.Background(), workerMessage(t, now, nil)); err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	settlements := append([]Settlement(nil), store.settlements...)
	store.mu.Unlock()
	if len(settlements) != 1 || settlements[0].Action != ActionSuccess || settlements[0].CustomerEventID != workerCustomerEvent {
		t.Fatalf("settlements=%#v", settlements)
	}
	sender.mu.Lock()
	request := sender.request
	sender.mu.Unlock()
	expected, _ := Sign(workerCustomerEvent, store.task.Body, now, Secret{Version: "v1", Key: key, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)})
	if request.Headers != expected || string(request.Body) != string(store.task.Body) {
		t.Fatalf("request=%#v", request)
	}
}

func TestDeliveryWorkerRetryDLQAndFenceAreFailClosed(t *testing.T) {
	now := time.Date(2026, 8, 24, 6, 0, 0, 0, time.UTC)
	for name, configure := range map[string]func(*workerStore, *workerFence, *workerSender){
		"retry": func(_ *workerStore, _ *workerFence, sender *workerSender) { sender.response.StatusCode = 500 },
		"dlq": func(store *workerStore, _ *workerFence, sender *workerSender) {
			store.task.FirstAttemptAt = now.Add(-72 * time.Hour)
			sender.err = errors.New("safe transport error")
		},
		"fence": func(_ *workerStore, guard *workerFence, _ *workerSender) { guard.err = errors.New("stale epoch") },
	} {
		t.Run(name, func(t *testing.T) {
			store := &workerStore{found: true, task: workerTask(now)}
			guard := &workerFence{}
			sender := &workerSender{}
			configure(store, guard, sender)
			worker := mustDeliveryWorker(t, now, store, workerSecretResolver{[]byte(strings.Repeat("s", 32))}, guard, sender)
			err := worker.HandleMessage(context.Background(), workerMessage(t, now, nil))
			if name == "fence" {
				if !errors.Is(err, ErrDeliveryUnavailable) || sender.calls != 0 || len(store.settlements) != 0 {
					t.Fatalf("err=%v sender=%d settlements=%d", err, sender.calls, len(store.settlements))
				}
				return
			}
			if err != nil || len(store.settlements) != 1 {
				t.Fatalf("err=%v settlements=%#v", err, store.settlements)
			}
			settlement := store.settlements[0]
			if name == "retry" && (settlement.Action != ActionRetry || settlement.NextAttemptAt.IsZero() || !validUUID(settlement.RetryEventID) || settlement.RetryOutboxID != settlement.RetryEventID) {
				t.Fatalf("retry=%#v", settlement)
			}
			if name == "dlq" && (settlement.Action != ResponseAction("dlq") || !validUUID(settlement.DeadLetterID) || !validUUID(settlement.AuditID)) {
				t.Fatalf("dlq=%#v", settlement)
			}
		})
	}
}

func TestDeliveryWorkerRejectsUnknownEnvelopeAndCrossTenantKeyBeforeClaim(t *testing.T) {
	now := time.Date(2026, 8, 24, 7, 0, 0, 0, time.UTC)
	for name, message := range map[string]redpanda.Message{
		"unknown": workerMessage(t, now, map[string]any{"unexpected": true}),
		"tenant-key": func() redpanda.Message {
			value := workerMessage(t, now, nil)
			value.Key = "b0000000-0000-4000-8000-000000000001:" + workerEndpoint
			return value
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			store := &workerStore{found: true, task: workerTask(now)}
			worker := mustDeliveryWorker(t, now, store, workerSecretResolver{[]byte(strings.Repeat("z", 32))}, &workerFence{}, &workerSender{})
			if err := worker.HandleMessage(context.Background(), message); !errors.Is(err, ErrInvalidDeliveryEvent) {
				t.Fatalf("err=%v", err)
			}
			if store.claimCount != 0 {
				t.Fatalf("claim count=%d", store.claimCount)
			}
		})
	}
}

func workerTask(now time.Time) Task {
	return Task{DeploymentID: workerDeployment, TenantID: workerTenant, DeliveryID: workerDelivery,
		EndpointID: workerEndpoint, CustomerEventID: workerCustomerEvent, CustomerEventType: "message.delivered",
		ResourceID: workerResource, URL: "https://callbacks.example.test/hook",
		SecretRef: "vault://webhooks/endpoint-one", SiteID: workerSite,
		Body:            []byte(`{"event_id":"60000000-0000-4000-8000-000000000001"}`),
		DeploymentEpoch: 7, Attempt: 1, FirstAttemptAt: now}
}

func mustDeliveryWorker(t *testing.T, now time.Time, store DeliveryStore, secrets SecretResolver, fence Fence, sender Sender) *Worker {
	t.Helper()
	worker, err := NewWorker(WorkerConfig{DeploymentID: workerDeployment, ActorID: workerActor, Retry: DefaultRetryPolicy()}, store, secrets, fence, sender, workerFixedClock{now}, webhookJitter(0))
	if err != nil {
		t.Fatal(err)
	}
	return worker
}

func workerMessage(t *testing.T, now time.Time, extra map[string]any) redpanda.Message {
	t.Helper()
	envelope := map[string]any{
		"event_id": workerEvent, "event_type": "webhook.pending", "schema_version": 1,
		"deployment_id": workerDeployment, "tenant_id": workerTenant, "aggregate_id": workerEndpoint,
		"correlation_id": workerCorrelation, "causation_id": workerCustomerEvent,
		"occurred_at": now, "traceparent": nil,
		"payload": map[string]any{"webhook_event_id": workerCustomerEvent, "endpoint_id": workerEndpoint,
			"customer_event_type": "message.delivered", "payload_ref": "db://webhook-deliveries/" + workerDelivery, "due_at": now},
	}
	for key, value := range extra {
		envelope[key] = value
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	return redpanda.Message{Topic: PendingTopic, Key: workerTenant + ":" + workerEndpoint, Value: encoded}
}
