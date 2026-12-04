package worker

import (
	"context"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	providerport "github.com/kosmazlabs/smsforge/internal/integrations/provider"
)

func TestReconcileDueRejectsMalformedOutcomeShapesBeforeResolution(t *testing.T) {
	t.Parallel()
	accepted := providerport.QueryOutcomeResult{
		Status: providerport.ReconciliationAccepted, Authoritative: true,
		ProviderMessageIDRaw: "0x2a", ProviderMessageIDNormalized: "42",
		ObservedAt: serviceTestNow, EvidenceRef: "evidence://provider/reconciliation/shape",
	}
	delivery := accepted
	delivery.Status = providerport.ReconciliationDeliveryObserved
	delivery.DeliveryStatus = providerport.DeliveryDelivered
	delivery.ProviderOccurredAt = serviceTestNow.Add(-time.Second)
	notFound := providerport.QueryOutcomeResult{
		Status: providerport.ReconciliationNotFound, Authoritative: true,
		ObservedAt: serviceTestNow, EvidenceRef: "evidence://provider/reconciliation/shape",
		RetryAfter: time.Second,
	}
	inconclusive := providerport.QueryOutcomeResult{
		Status:     providerport.ReconciliationInconclusive,
		ObservedAt: serviceTestNow, EvidenceRef: "evidence://provider/reconciliation/shape",
		RetryAfter: time.Second,
	}
	manual := providerport.QueryOutcomeResult{
		Status:     providerport.ReconciliationManual,
		ObservedAt: serviceTestNow, EvidenceRef: "evidence://provider/reconciliation/shape",
	}

	tests := []struct {
		name   string
		result providerport.QueryOutcomeResult
	}{
		{"accepted not authoritative", func() providerport.QueryOutcomeResult {
			value := accepted
			value.Authoritative = false
			return value
		}()},
		{"accepted normalized mismatch", func() providerport.QueryOutcomeResult {
			value := accepted
			value.ProviderMessageIDNormalized = "43"
			return value
		}()},
		{"accepted carries retry", func() providerport.QueryOutcomeResult {
			value := accepted
			value.RetryAfter = time.Second
			return value
		}()},
		{"accepted carries delivery", func() providerport.QueryOutcomeResult {
			value := accepted
			value.DeliveryStatus = providerport.DeliveryDelivered
			return value
		}()},
		{"not found missing retry", func() providerport.QueryOutcomeResult {
			value := notFound
			value.RetryAfter = 0
			return value
		}()},
		{"not found carries occurrence", func() providerport.QueryOutcomeResult {
			value := notFound
			value.ProviderOccurredAt = serviceTestNow
			return value
		}()},
		{"inconclusive authoritative", func() providerport.QueryOutcomeResult {
			value := inconclusive
			value.Authoritative = true
			return value
		}()},
		{"inconclusive carries provider id", func() providerport.QueryOutcomeResult {
			value := inconclusive
			value.ProviderMessageIDRaw = "42"
			return value
		}()},
		{"manual authoritative", func() providerport.QueryOutcomeResult {
			value := manual
			value.Authoritative = true
			return value
		}()},
		{"manual carries retry", func() providerport.QueryOutcomeResult {
			value := manual
			value.RetryAfter = time.Second
			return value
		}()},
		{"delivery unknown status", func() providerport.QueryOutcomeResult {
			value := delivery
			value.DeliveryStatus = providerport.DeliveryUnknown
			return value
		}()},
		{"stale observation", func() providerport.QueryOutcomeResult {
			value := accepted
			value.ObservedAt = serviceTestNow.Add(-6 * time.Minute)
			return value
		}()},
		{"invalid evidence", func() providerport.QueryOutcomeResult {
			value := accepted
			value.EvidenceRef = "https://provider.invalid/raw"
			return value
		}()},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			query := &dueOutcomeQueryFake{result: test.result}
			repository := newDueRepositoryFake()
			reconciler := newFocusedDueReconciler(t, query, repository, nil)

			result, found, err := reconciler.ReconcileDue(
				context.Background(), reconciliationIdentity(), repository.work.ProviderID,
			)
			if err != nil || !found || !result.Applied || result.Decision != "deferred" {
				t.Fatalf("malformed result was not deferred: result=%+v found=%v err=%v", result, found, err)
			}
			repository.mu.Lock()
			defer repository.mu.Unlock()
			if repository.settlement.Resolution != nil || repository.settlement.Deferral == nil ||
				repository.settlement.Deferral.ErrorCode != "MALFORMED_INTEGRATION_RESPONSE" ||
				(repository.settlement.Deferral.EvidenceRef != nil &&
					!validEvidenceReference(*repository.settlement.Deferral.EvidenceRef)) {
				t.Fatalf("resolution=%+v deferral=%+v", repository.settlement.Resolution, repository.settlement.Deferral)
			}
		})
	}
}

func TestReconcileDueHonorsBoundedProviderRetryAfterOnTypedError(t *testing.T) {
	t.Parallel()
	adapterErr := core.NewAdapterError(core.CodeTemporaryUnavailable, core.ErrorTransient)
	adapterErr.Retryable = true
	adapterErr.RetryAfter = 7 * time.Second
	query := &dueOutcomeQueryFake{err: adapterErr}
	repository := newDueRepositoryFake()
	reconciler := newFocusedDueReconciler(t, query, repository, nil)

	result, found, err := reconciler.ReconcileDue(
		context.Background(), reconciliationIdentity(), repository.work.ProviderID,
	)
	if err != nil || !found || !result.Applied || result.Decision != "deferred" {
		t.Fatalf("result=%+v found=%v err=%v", result, found, err)
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.settlement.Deferral == nil ||
		!repository.settlement.Deferral.NextCheck.Equal(serviceTestNow.Add(reconciliationPersistenceMinimumDelay)) {
		t.Fatalf("provider retry-after was not preserved: %+v", repository.settlement.Deferral)
	}
}

func TestReconcileDueDefersValidInconclusiveWithEvidence(t *testing.T) {
	t.Parallel()
	query := &dueOutcomeQueryFake{result: providerport.QueryOutcomeResult{
		Status:     providerport.ReconciliationInconclusive,
		ObservedAt: serviceTestNow, EvidenceRef: "evidence://provider/reconciliation/inconclusive",
		RetryAfter: 9 * time.Second,
	}}
	repository := newDueRepositoryFake()
	reconciler := newFocusedDueReconciler(t, query, repository, nil)

	result, found, err := reconciler.ReconcileDue(
		context.Background(), reconciliationIdentity(), repository.work.ProviderID,
	)
	if err != nil || !found || !result.Applied || result.Decision != "deferred" {
		t.Fatalf("result=%+v found=%v err=%v", result, found, err)
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.settlement.Resolution != nil || repository.settlement.Deferral == nil ||
		repository.settlement.Deferral.EvidenceRef == nil ||
		*repository.settlement.Deferral.EvidenceRef != "evidence://provider/reconciliation/inconclusive" ||
		!repository.settlement.Deferral.NextCheck.Equal(serviceTestNow.Add(reconciliationPersistenceMinimumDelay)) {
		t.Fatalf("resolution=%+v deferral=%+v", repository.settlement.Resolution, repository.settlement.Deferral)
	}
}
