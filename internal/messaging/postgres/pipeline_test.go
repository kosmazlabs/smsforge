package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	messageinbox "github.com/kosmazlabs/smsforge/internal/messaging/inbox"
	"github.com/kosmazlabs/smsforge/internal/messaging/pipeline"
)

func TestPipelineRepositoryUsesScopedRPCsAndExactSnapshot(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 24, 10, 0, 0, 0, time.UTC)
	messageID := "a0000000-0000-4000-8000-000000000010"
	batchID := "a0000000-0000-4000-8000-000000000011"
	snapshotID := "a0000000-0000-4000-8000-000000000012"
	routeID := "a0000000-0000-4000-8000-000000000013"
	providerID := "a0000000-0000-4000-8000-000000000014"
	eventID := "a0000000-0000-4000-8000-000000000015"
	outboxID := "a0000000-0000-4000-8000-000000000016"
	digest := sha256.Sum256([]byte("pipeline-event"))
	requestHash := sha256.Sum256([]byte("request"))
	quoteHash := sha256.Sum256([]byte("quote"))

	runner := &recordingRunner{
		rowFunc: func(query string, _ []any) Row {
			switch {
			case strings.Contains(query, "pipeline_routing_replayed_v1"):
				return valueRow{values: []any{false}}
			case strings.Contains(query, "FROM messaging.messages"):
				return valueRow{values: []any{
					messageID, batchID, "FUNDED", "transactional", "prefer_no_duplicate", now,
					routeID, providerID, "gsm7", 1, 15,
					"enc://pipeline/destination", "enc://pipeline/body",
					int64(7), "TRY", quoteHash[:], requestHash[:],
					snapshotID, "tr-2026.08", "", "",
				}}
			case strings.Contains(query, "apply_pipeline_routing_v1"):
				return valueRow{values: []any{"applied"}}
			default:
				return valueRow{err: ErrCorruptRecord}
			}
		},
		rowsFunc: func(query string, _ []any) Rows {
			if !strings.Contains(query, "pipeline_message_decision_v1") {
				return &valueRows{err: ErrCorruptRecord}
			}
			return &valueRows{rows: [][]any{{snapshotID, "allow", "all_hard_gates_passed", "tr-2026.08", now}}}
		},
	}
	inbox, err := newInboxRepository(runner, postgresDeployment)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := newPipelineRepository(runner, inbox, postgresDeployment)
	if err != nil {
		t.Fatal(err)
	}
	scope := pipeline.Scope{TenantID: postgresTenant, ActorID: postgresActor, RequestID: postgresRequest}
	replayed, err := repository.Replayed(context.Background(), scope, pipeline.StageRouting, eventID, digest)
	if err != nil || replayed {
		t.Fatalf("replayed=%v err=%v", replayed, err)
	}
	snapshot, err := repository.Snapshot(context.Background(), scope, messageID)
	if err != nil || snapshot.ProviderID != providerID || snapshot.ComplianceSnapshotID != snapshotID ||
		len(snapshot.RequestHash) != sha256.Size {
		t.Fatalf("snapshot=%#v err=%v", snapshot, err)
	}
	decision, err := repository.ComplianceDecision(context.Background(), scope, messageID)
	if err != nil || !decision.Found || decision.SnapshotID != snapshotID || decision.Decision != "allow" {
		t.Fatalf("decision=%#v err=%v", decision, err)
	}
	result, err := repository.Apply(context.Background(), pipeline.ApplyCommand{
		Scope: scope, Stage: pipeline.StageRouting, EventID: eventID, EventType: "message.funded",
		SchemaVersion: 1, MessageID: messageID, EventPayloadHash: digest,
		Result: map[string]any{
			"outcome": "dispatch_ready", "reason_code": "funding_confirmed",
			"attempt_id": "a0000000-0000-4000-8000-000000000017", "attempt_number": 1,
			"route_id": routeID, "provider_id": providerID, "deployment_epoch": uint64(7),
		},
		OutboxID: outboxID, OutboxTopic: pipeline.TopicDispatch,
		OutboxPayload: []byte(`{"event_id":"a0000000-0000-4000-8000-000000000016"}`),
	})
	if err != nil || result != "applied" {
		t.Fatalf("result=%s err=%v", result, err)
	}
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if len(runner.scopes) != 4 {
		t.Fatalf("scopes = %#v", runner.scopes)
	}
	for _, current := range runner.scopes {
		if current.DeploymentID != postgresDeployment || current.TenantID != postgresTenant ||
			current.ActorID != postgresActor || current.RequestID != postgresRequest {
			t.Fatalf("unsafe scope = %#v", current)
		}
	}
}

func TestPipelineRepositoryMapsBillingToDedicatedScopedRPCs(t *testing.T) {
	t.Parallel()
	eventID := "a0000000-0000-4000-8000-000000000040"
	messageID := "a0000000-0000-4000-8000-000000000041"
	outboxID := "a0000000-0000-4000-8000-000000000042"
	digest := sha256.Sum256([]byte("quoted-event"))
	runner := &recordingRunner{rowFunc: func(query string, _ []any) Row {
		switch {
		case strings.Contains(query, "pipeline_billing_replayed_v1"):
			return valueRow{values: []any{false}}
		case strings.Contains(query, "apply_pipeline_billing_v1"):
			return valueRow{values: []any{"applied"}}
		default:
			return valueRow{err: ErrCorruptRecord}
		}
	}}
	inbox, err := newInboxRepository(runner, postgresDeployment)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := newPipelineRepository(runner, inbox, postgresDeployment)
	if err != nil {
		t.Fatal(err)
	}
	scope := pipeline.Scope{TenantID: postgresTenant, ActorID: postgresActor, RequestID: postgresRequest}
	if replayed, replayErr := repository.Replayed(context.Background(), scope, pipeline.StageBilling, eventID, digest); replayErr != nil || replayed {
		t.Fatalf("replayed=%v err=%v", replayed, replayErr)
	}
	result, err := repository.Apply(context.Background(), pipeline.ApplyCommand{
		Scope: scope, Stage: pipeline.StageBilling, EventID: eventID,
		EventType: "message.quoted", SchemaVersion: 1, MessageID: messageID,
		EventPayloadHash: digest,
		Result:           map[string]any{"reason_code": "message_quote_funding"},
		OutboxID:         outboxID, OutboxTopic: pipeline.TopicFunded,
		OutboxPayload: []byte(`{"event_id":"a0000000-0000-4000-8000-000000000042"}`),
	})
	if err != nil || result != "applied" {
		t.Fatalf("result=%q err=%v", result, err)
	}
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if len(runner.scopes) != 2 ||
		!strings.Contains(runner.queries[0].query, "pipeline_billing_replayed_v1") ||
		!strings.Contains(runner.queries[1].query, "apply_pipeline_billing_v1") {
		t.Fatalf("queries=%#v scopes=%#v", runner.queries, runner.scopes)
	}
}

func TestInboxDeadLetterReplayIsExactAndSideEffectFree(t *testing.T) {
	t.Parallel()
	record := messageinbox.DeadLetter{
		Scope: messageinbox.Scope{
			DeploymentID: postgresDeployment, TenantID: postgresTenant,
			ActorID: postgresActor, RequestID: postgresRequest,
		},
		ID: "a0000000-0000-4000-8000-000000000030", Consumer: "pipeline.dead-letter.v1",
		EventID: "a0000000-0000-4000-8000-000000000031", EventType: "message.accepted",
		SchemaVersion: 1, FailureClass: "permanent_domain", OriginalEvent: []byte(`{"event_id":"safe"}`),
		FailedAt: time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC),
	}
	runner := &recordingRunner{
		execFunc: func(query string, _ []any) (int64, error) {
			if !strings.Contains(query, "ON CONFLICT (deployment_id, id) DO NOTHING") {
				t.Fatalf("dead-letter insert is not replay safe: %s", query)
			}
			return 0, nil
		},
		rowFunc: func(query string, _ []any) Row {
			if !strings.Contains(query, "FROM messaging.dead_letters") {
				return valueRow{err: ErrCorruptRecord}
			}
			return valueRow{values: []any{true}}
		},
	}
	repository, err := newInboxRepository(runner, postgresDeployment)
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.StoreDeadLetter(context.Background(), record); err != nil {
		t.Fatal(err)
	}

	conflictRunner := &recordingRunner{
		execFunc: func(string, []any) (int64, error) { return 0, nil },
		rowFunc:  func(string, []any) Row { return valueRow{values: []any{false}} },
	}
	conflictRepository, err := newInboxRepository(conflictRunner, postgresDeployment)
	if err != nil {
		t.Fatal(err)
	}
	if err := conflictRepository.StoreDeadLetter(context.Background(), record); !errors.Is(err, ErrCorruptRecord) {
		t.Fatalf("changed dead-letter replay error = %v", err)
	}
}

func TestPipelineRoutingPayloadUsesAtomicRPCAndRejectsInvalidHash(t *testing.T) {
	t.Parallel()
	const (
		messageID  = "a3000000-0000-4000-8000-000000000001"
		eventID    = "a3000000-0000-4000-8000-000000000002"
		outboxID   = "a3000000-0000-4000-8000-000000000003"
		providerID = "carrier-a"
		destRef    = "enc://routing/provider-destination"
		bodyRef    = "enc://routing/provider-body"
		keyRef     = "kms://providers/carrier-a/payload/v2"
	)
	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	ciphertext := []byte("authenticated-provider-ready-ciphertext")
	ciphertextHash := sha256.Sum256(ciphertext)
	eventHash := sha256.Sum256([]byte("funded-event"))
	runner := &recordingRunner{rowFunc: func(query string, arguments []any) Row {
		if !strings.Contains(query, "messaging.apply_pipeline_routing_with_provider_payload_v1") ||
			strings.Contains(query, "SELECT messaging.apply_pipeline_routing_v1") || len(arguments) != 19 {
			t.Fatalf("routing did not use exact atomic RPC: query=%s args=%#v", query, arguments)
		}
		if arguments[0] != postgresTenant || arguments[1] != eventID || arguments[4] != messageID ||
			arguments[10] != providerID || arguments[11] != destRef || arguments[12] != bodyRef ||
			arguments[13] != "telnyx_rest_v1" || arguments[14] != keyRef || arguments[18] != postgresActor ||
			string(arguments[15].([]byte)) != string(nonce) || string(arguments[16].([]byte)) != string(ciphertext) ||
			string(arguments[17].([]byte)) != string(ciphertextHash[:]) {
			t.Fatalf("atomic routing args are not exact: %#v", arguments)
		}
		return valueRow{values: []any{"applied"}}
	}}
	inbox, err := newInboxRepository(runner, postgresDeployment)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := newPipelineRepository(runner, inbox, postgresDeployment)
	if err != nil {
		t.Fatal(err)
	}
	material := &pipeline.ProviderPayloadMaterial{
		ProviderID: providerID, EncryptedDestinationRef: destRef, EncryptedBodyRef: bodyRef,
		Format: "telnyx_rest_v1", KeyRef: keyRef, Nonce: append([]byte(nil), nonce...),
		Ciphertext: append([]byte(nil), ciphertext...), CiphertextHash: ciphertextHash,
	}
	command := pipeline.ApplyCommand{
		Scope: pipeline.Scope{TenantID: postgresTenant, ActorID: postgresActor, RequestID: postgresRequest},
		Stage: pipeline.StageRouting, EventID: eventID, EventType: "message.funded", SchemaVersion: 1,
		MessageID: messageID, EventPayloadHash: eventHash,
		Result:   map[string]any{"outcome": "dispatch_ready", "deployment_epoch": uint64(9)},
		OutboxID: outboxID, OutboxTopic: pipeline.TopicDispatch,
		OutboxPayload:   []byte(`{"event_id":"a3000000-0000-4000-8000-000000000003"}`),
		ProviderPayload: material,
	}
	decision, err := repository.Apply(context.Background(), command)
	if err != nil || decision != "applied" {
		t.Fatalf("decision=%q err=%v", decision, err)
	}
	runner.mu.Lock()
	queryCount := len(runner.queries)
	runner.mu.Unlock()
	material.CiphertextHash = [sha256.Size]byte{}
	if _, err := repository.Apply(context.Background(), command); !errors.Is(err, pipeline.ErrStageConflict) {
		t.Fatalf("invalid material hash error=%v", err)
	}
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if len(runner.queries) != queryCount {
		t.Fatal("invalid provider material reached PostgreSQL")
	}
}
