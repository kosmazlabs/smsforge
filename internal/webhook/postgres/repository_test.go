package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
	"github.com/kosmazlabs/smsforge/internal/webhook"
)

const (
	postgresDeployment  = "10000000-0000-4000-8000-000000000001"
	postgresTenant      = "20000000-0000-4000-8000-000000000001"
	postgresActor       = "30000000-0000-4000-8000-000000000001"
	postgresRequest     = "40000000-0000-4000-8000-000000000001"
	postgresEvent       = "50000000-0000-4000-8000-000000000001"
	postgresWebhook     = "60000000-0000-4000-8000-000000000001"
	postgresEndpoint    = "70000000-0000-4000-8000-000000000001"
	postgresDelivery    = "80000000-0000-4000-8000-000000000001"
	postgresResource    = "90000000-0000-4000-8000-000000000001"
	postgresSite        = "a0000000-0000-4000-8000-000000000001"
	postgresRetryEvent  = "b0000000-0000-4000-8000-000000000001"
	postgresRetryOutbox = "c0000000-0000-4000-8000-000000000001"
	postgresDead        = "d0000000-0000-4000-8000-000000000001"
	postgresAudit       = "e0000000-0000-4000-8000-000000000001"
)

type recordedCall struct {
	query string
	args  []any
}
type recordingRunner struct {
	mu      sync.Mutex
	scopes  []platformpostgres.Scope
	calls   []recordedCall
	rowFunc func(string, []any) row
}

func (runner *recordingRunner) WithinSerializableTenant(_ context.Context, scope platformpostgres.Scope, callback func(transaction) error) error {
	runner.mu.Lock()
	runner.scopes = append(runner.scopes, scope)
	runner.mu.Unlock()
	return callback(recordingTransaction{runner})
}

type recordingTransaction struct{ runner *recordingRunner }

func (tx recordingTransaction) QueryRow(_ context.Context, query string, args ...any) row {
	cloned := append([]any(nil), args...)
	tx.runner.mu.Lock()
	tx.runner.calls = append(tx.runner.calls, recordedCall{query: query, args: cloned})
	rowFunc := tx.runner.rowFunc
	tx.runner.mu.Unlock()
	return rowFunc(query, cloned)
}

type valueRow struct {
	values []any
	err    error
}

func (result valueRow) Scan(dest ...any) error {
	if result.err != nil {
		return result.err
	}
	if len(dest) != len(result.values) {
		return errors.New("unexpected scan arity")
	}
	for index, value := range result.values {
		target := reflect.ValueOf(dest[index])
		if target.Kind() != reflect.Pointer || target.IsNil() {
			return errors.New("invalid scan target")
		}
		if value == nil {
			target.Elem().Set(reflect.Zero(target.Elem().Type()))
			continue
		}
		source := reflect.ValueOf(value)
		if !source.Type().AssignableTo(target.Elem().Type()) {
			return errors.New("scan type mismatch")
		}
		target.Elem().Set(source)
	}
	return nil
}

func TestClaimUsesExactSerializableScopeAndZeroesScannedPayload(t *testing.T) {
	now := time.Date(2026, 8, 24, 11, 0, 0, 0, time.UTC)
	databaseBody := []byte("{\"event_id\":\"fixture\"}")
	runner := &recordingRunner{rowFunc: func(query string, args []any) row {
		if !strings.Contains(query, "messaging.claim_webhook_delivery_v1") || len(args) != 7 || args[0] != postgresTenant || args[5] != "db://webhook-deliveries/"+postgresDelivery {
			t.Fatalf("query=%s args=%#v", query, args)
		}
		return valueRow{values: []any{true, stringPointer(postgresDelivery), stringPointer(postgresEndpoint),
			stringPointer(postgresWebhook), stringPointer("message.delivered"), stringPointer(postgresResource),
			stringPointer("https://callbacks.example.test/hook"), stringPointer("vault://webhooks/endpoint-one"),
			databaseBody, stringPointer(postgresSite), int64Pointer(7), int32Pointer(2), timePointer(now)}}
	}}
	repository, err := newRepository(runner, postgresDeployment)
	if err != nil {
		t.Fatal(err)
	}
	task, found, err := repository.Claim(context.Background(), validClaimRequest(now))
	if err != nil || !found || task.DeliveryID != postgresDelivery || task.Attempt != 2 || task.DeploymentEpoch != 7 || string(task.Body) != "{\"event_id\":\"fixture\"}" {
		t.Fatalf("task=%#v found=%v err=%v", task, found, err)
	}
	for _, value := range databaseBody {
		if value != 0 {
			t.Fatalf("database body was not zeroed: %x", databaseBody)
		}
	}
	if string(task.Body) != "{\"event_id\":\"fixture\"}" {
		t.Fatalf("owned task body was mutated: %q", task.Body)
	}
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if len(runner.scopes) != 1 || runner.scopes[0] != (platformpostgres.Scope{DeploymentID: postgresDeployment, TenantID: postgresTenant, ActorID: postgresActor, RequestID: postgresRequest}) {
		t.Fatalf("scope=%#v", runner.scopes)
	}
}

func TestClaimReplayNotFoundIsStrictAndCrossDeploymentNeverReachesDatabase(t *testing.T) {
	now := time.Date(2026, 8, 24, 11, 30, 0, 0, time.UTC)
	runner := &recordingRunner{rowFunc: func(string, []any) row {
		return valueRow{values: []any{false, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil}}
	}}
	repository, _ := newRepository(runner, postgresDeployment)
	_, found, err := repository.Claim(context.Background(), validClaimRequest(now))
	if err != nil || found {
		t.Fatalf("found=%v err=%v", found, err)
	}
	request := validClaimRequest(now)
	request.DeploymentID = "f0000000-0000-4000-8000-000000000001"
	if _, _, err := repository.Claim(context.Background(), request); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("cross deployment err=%v", err)
	}
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if len(runner.calls) != 1 {
		t.Fatalf("cross-deployment request reached DB: %#v", runner.calls)
	}
}

func TestSettleUsesExactLeaseIdentityAndTerminalIDs(t *testing.T) {
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	runner := &recordingRunner{rowFunc: func(query string, args []any) row {
		if !strings.Contains(query, "messaging.settle_webhook_delivery_v1") || len(args) != 14 || args[0] != postgresTenant ||
			args[1] != postgresDelivery || args[2] != postgresEndpoint || args[3] != postgresWebhook || args[4] != int32(2) ||
			args[5] != "dlq" || args[13] != postgresDead+":"+postgresAudit {
			t.Fatalf("query=%s args=%#v", query, args)
		}
		return valueRow{values: []any{true}}
	}}
	repository, _ := newRepository(runner, postgresDeployment)
	settlement := webhook.Settlement{DeploymentID: postgresDeployment, TenantID: postgresTenant, ActorID: postgresActor,
		RequestID: postgresRequest, DeliveryID: postgresDelivery, EndpointID: postgresEndpoint,
		CustomerEventID: postgresWebhook, Attempt: 2, Action: webhook.ResponseAction("dlq"), HTTPStatus: 503,
		ResponseHash: sha256.Sum256([]byte("busy")), ErrorCode: "WEBHOOK_RETRY_WINDOW_ENDED", FinishedAt: now,
		DeadLetterID: postgresDead, AuditID: postgresAudit}
	if err := repository.Settle(context.Background(), settlement); err != nil {
		t.Fatal(err)
	}
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if len(runner.scopes) != 1 || runner.scopes[0].TenantID != postgresTenant || runner.scopes[0].ActorID != postgresActor || runner.scopes[0].RequestID != postgresRequest {
		t.Fatalf("scope=%#v", runner.scopes)
	}
}

func TestSettleFalseAndInvalidIdentityFailClosed(t *testing.T) {
	now := time.Date(2026, 8, 24, 12, 30, 0, 0, time.UTC)
	runner := &recordingRunner{rowFunc: func(string, []any) row { return valueRow{values: []any{false}} }}
	repository, _ := newRepository(runner, postgresDeployment)
	settlement := webhook.Settlement{DeploymentID: postgresDeployment, TenantID: postgresTenant, ActorID: postgresActor,
		RequestID: postgresRequest, DeliveryID: postgresDelivery, EndpointID: postgresEndpoint,
		CustomerEventID: postgresWebhook, Attempt: 1, Action: webhook.ActionSuccess, FinishedAt: now}
	if err := repository.Settle(context.Background(), settlement); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("false settle err=%v", err)
	}
	settlement.TenantID = "attacker"
	if err := repository.Settle(context.Background(), settlement); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("invalid settle err=%v", err)
	}
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if len(runner.calls) != 1 {
		t.Fatalf("invalid identity reached DB: %#v", runner.calls)
	}
}

func validClaimRequest(now time.Time) webhook.ClaimRequest {
	return webhook.ClaimRequest{DeploymentID: postgresDeployment, TenantID: postgresTenant, ActorID: postgresActor,
		RequestID: postgresRequest, EventID: postgresEvent, WebhookEventID: postgresWebhook, EndpointID: postgresEndpoint,
		CustomerEventType: "message.delivered", PayloadRef: "db://webhook-deliveries/" + postgresDelivery,
		DueAt: now, EventHash: sha256.Sum256([]byte("event-envelope"))}
}
func stringPointer(value string) *string     { return &value }
func int64Pointer(value int64) *int64        { return &value }
func int32Pointer(value int32) *int32        { return &value }
func timePointer(value time.Time) *time.Time { return &value }
