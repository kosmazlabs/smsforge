package pipeline

import (
	"context"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/redpanda"
)

type fakeComplianceEvaluator struct {
	calls    int
	decision ComplianceDecision
	err      error
}

func (f *fakeComplianceEvaluator) EvaluateComplianceDecision(
	_ context.Context, _ Scope, _ string,
) (ComplianceDecision, error) {
	f.calls++
	if f.err != nil {
		return ComplianceDecision{}, f.err
	}
	return f.decision, nil
}

func TestComplianceStageEvaluatesWhenDecisionAbsentAndClears(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	repository := &fakeRepository{
		snapshot: MessageSnapshot{
			MessageID: testMessage, BatchID: testBatch, State: "ACCEPTED",
			MessageClass: "transactional", DuplicatePolicy: "prefer_no_duplicate", AcceptedAt: now,
			RequestHash: bytesOf(32, 7),
		},
		decision: ComplianceDecision{Found: false},
		receipts: make(map[string]ApplyCommand),
	}
	evaluator := &fakeComplianceEvaluator{
		decision: ComplianceDecision{
			SnapshotID: testSnapshot, Decision: "allow", ReasonCode: "policy_cleared",
			PolicyVersion: "intl-policy-v1", DecidedAt: now, Found: true,
		},
	}
	svc := mustService(t, Config{
		DeploymentID: testDeployment, SiteID: testSite, Stage: StageCompliance,
		ActorID: testActor, QuoteTTL: 15 * time.Minute, Repository: repository,
		ComplianceEvaluator: evaluator, Clock: fixedClock{now},
	})
	eventID := "b0000000-0000-4000-8000-000000000821"
	msg := redpanda.Message{
		Topic: TopicAccepted,
		Key:   testTenant + ":" + testMessage,
		Value: eventJSON(t, eventID, "message.accepted", now, map[string]any{
			"message_id": testMessage, "batch_id": testBatch, "message_class": "transactional",
			"duplicate_policy": "prefer_no_duplicate", "accepted_at": now,
		}),
	}

	if err := svc.HandleMessage(context.Background(), msg); err != nil {
		t.Fatalf("HandleMessage failed: %v", err)
	}
	if evaluator.calls != 1 {
		t.Fatalf("expected 1 evaluator call, got %d", evaluator.calls)
	}
	cmd := repository.receipts[eventID]
	if cmd.Result["outcome"] != "cleared" || cmd.OutboxTopic != TopicCleared {
		t.Fatalf("expected cleared + %s outbox, got outcome=%v topic=%s", TopicCleared, cmd.Result["outcome"], cmd.OutboxTopic)
	}
}

func TestComplianceStageBlocksWhenEvaluatorDenies(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	repository := &fakeRepository{
		snapshot: MessageSnapshot{
			MessageID: testMessage, BatchID: testBatch, State: "ACCEPTED",
			MessageClass: "transactional", DuplicatePolicy: "prefer_no_duplicate", AcceptedAt: now,
			RequestHash: bytesOf(32, 7),
		},
		decision: ComplianceDecision{Found: false},
		receipts: make(map[string]ApplyCommand),
	}
	evaluator := &fakeComplianceEvaluator{
		decision: ComplianceDecision{
			SnapshotID: testSnapshot, Decision: "block", ReasonCode: "recipient_suppressed",
			PolicyVersion: "intl-policy-v1", DecidedAt: now, Found: true,
		},
	}
	svc := mustService(t, Config{
		DeploymentID: testDeployment, SiteID: testSite, Stage: StageCompliance,
		ActorID: testActor, QuoteTTL: 15 * time.Minute, Repository: repository,
		ComplianceEvaluator: evaluator, Clock: fixedClock{now},
	})
	eventID := "b0000000-0000-4000-8000-000000000822"
	msg := redpanda.Message{
		Topic: TopicAccepted,
		Key:   testTenant + ":" + testMessage,
		Value: eventJSON(t, eventID, "message.accepted", now, map[string]any{
			"message_id": testMessage, "batch_id": testBatch, "message_class": "transactional",
			"duplicate_policy": "prefer_no_duplicate", "accepted_at": now,
		}),
	}

	if err := svc.HandleMessage(context.Background(), msg); err != nil {
		t.Fatalf("HandleMessage failed: %v", err)
	}
	cmd := repository.receipts[eventID]
	if cmd.Result["outcome"] != "blocked" || cmd.Result["reason_code"] != "recipient_suppressed" || cmd.OutboxTopic != "" {
		t.Fatalf("expected blocked without outbox, got outcome=%v reason=%v topic=%q",
			cmd.Result["outcome"], cmd.Result["reason_code"], cmd.OutboxTopic)
	}
}
