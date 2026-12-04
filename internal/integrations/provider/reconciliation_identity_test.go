package provider

import (
	"context"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

func TestQueryOutcomeRejectsWrongProviderBeforeAuthoritativeLookup(t *testing.T) {
	t.Parallel()
	mock := newMock(t, ScenarioTimeoutBeforeCommit)
	attempt := dispatchAttempt("attempt-reconcile-provider", "idem-reconcile-provider", "payload")
	_, _ = mock.Submit(context.Background(), attempt)

	request := reconciliationRequest(attempt)
	request.ProviderID = "other-provider"
	result, err := mock.QueryOutcome(context.Background(), request)
	assertAdapterError(t, err, core.CodeInvalidRequest, core.ErrorValidation)
	if result.Status != "" || result.Authoritative {
		t.Fatalf("invalid provider authorized retry: %+v", result)
	}
}

func TestQueryOutcomeRejectsCommittedEffectIdentityMismatch(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func(*QueryOutcomeRequest)
	}{
		{"tenant", func(request *QueryOutcomeRequest) { request.Meta.TenantID = "tenant_other" }},
		{"deployment", func(request *QueryOutcomeRequest) { request.DeploymentID = "deployment_other" }},
		{"message", func(request *QueryOutcomeRequest) {
			request.MessageID = "message_other"
			request.Meta.AggregateID = request.MessageID
		}},
		{"request hash", func(request *QueryOutcomeRequest) {
			request.Meta.RequestHash = core.HashCanonical("different-request")
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mock := newMock(t, ScenarioTimeoutAfterCommit)
			attempt := dispatchAttempt("attempt-reconcile-bound", "idem-reconcile-bound", "payload")
			_, _ = mock.Submit(context.Background(), attempt)
			request := reconciliationRequest(attempt)
			test.mutate(&request)

			result, err := mock.QueryOutcome(context.Background(), request)
			assertAdapterError(t, err, core.CodeInvalidRequest, core.ErrorValidation)
			if result.Status != "" || result.Authoritative {
				t.Fatalf("identity mismatch authorized retry: %+v", result)
			}
		})
	}
}
func TestQueryOutcomeProcessLocalMissNeverAuthorizesRetry(t *testing.T) {
	t.Parallel()
	mock := newMock(t, ScenarioTimeoutAfterCommit)
	attempt := dispatchAttempt("attempt-reconcile-restart", "idem-reconcile-restart", "payload")

	result, err := mock.QueryOutcome(context.Background(), reconciliationRequest(attempt))
	if err != nil || result.Status != ReconciliationInconclusive || result.Authoritative ||
		result.RetryAfter < time.Second || result.EvidenceRef == "" {
		t.Fatalf("process-local miss authorized retry: result=%+v err=%v", result, err)
	}
}
