package provider

import (
	"context"
	"errors"
	"testing"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

func reconciliationRequest(attempt DispatchAttempt) QueryOutcomeRequest {
	return QueryOutcomeRequest{
		Meta: core.RequestMeta{
			TenantID:    attempt.Meta.TenantID,
			AggregateID: attempt.MessageID,
			RequestHash: attempt.Meta.RequestHash,
		},
		DeploymentID: attempt.DeploymentID,
		AttemptID:    attempt.AttemptID,
		MessageID:    attempt.MessageID,
		ProviderID:   attempt.ProviderID,
	}
}

func TestQueryOutcomeFindsCommittedAfterSubmitResponseWasLost(t *testing.T) {
	t.Parallel()
	mock := newMock(t, ScenarioTimeoutAfterCommit)
	attempt := dispatchAttempt("attempt-reconcile-committed", "idem-reconcile-committed", "payload")
	_, err := mock.Submit(context.Background(), attempt)
	var adapterErr *core.AdapterError
	if !errors.As(err, &adapterErr) || !adapterErr.Committed {
		t.Fatalf("submit did not model lost committed response: %v", err)
	}

	result, err := mock.QueryOutcome(context.Background(), reconciliationRequest(attempt))
	if err != nil || result.Status != ReconciliationAccepted || !result.Authoritative ||
		result.ProviderMessageIDRaw == "" || result.ProviderMessageIDNormalized == "" || result.EvidenceRef == "" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if records := mock.Records(); len(records) != 2 || records[1].Outcome != "accepted" {
		t.Fatalf("query was not a separate side-effect-free call: %+v", records)
	}
}

func TestQueryOutcomeAuthoritativelyFindsNoEffectBeforeCommit(t *testing.T) {
	t.Parallel()
	mock := newMock(t, ScenarioTimeoutBeforeCommit)
	attempt := dispatchAttempt("attempt-reconcile-missing", "idem-reconcile-missing", "payload")
	_, _ = mock.Submit(context.Background(), attempt)

	result, err := mock.QueryOutcome(context.Background(), reconciliationRequest(attempt))
	if err != nil || result.Status != ReconciliationNotFound || !result.Authoritative ||
		result.ProviderMessageIDRaw != "" || result.ProviderMessageIDNormalized != "" || result.EvidenceRef == "" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestQueryOutcomeReturnsTerminalDeliveryEvidenceWithoutSubmitting(t *testing.T) {
	t.Parallel()
	mock := newMock(t, ScenarioImmediateDelivered)
	attempt := dispatchAttempt("attempt-reconcile-delivered", "idem-reconcile-delivered", "payload")
	if _, err := mock.Submit(context.Background(), attempt); err != nil {
		t.Fatal(err)
	}

	result, err := mock.QueryOutcome(context.Background(), reconciliationRequest(attempt))
	if err != nil || result.Status != ReconciliationDeliveryObserved || result.DeliveryStatus != DeliveryDelivered ||
		result.ProviderOccurredAt.IsZero() || result.ProviderMessageIDNormalized == "" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}
