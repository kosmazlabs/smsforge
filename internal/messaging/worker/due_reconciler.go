package worker

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	providerport "github.com/kosmazlabs/smsforge/internal/integrations/provider"
)

const dueReconciliationSettleTimeout = 5 * time.Second

// ReconcileDue performs a side-effect-free provider lookup for one due case,
// then asks the repository to claim and settle that exact observation in one
// transaction. The bool reports whether due work was discovered.
func (reconciler *Reconciler) ReconcileDue(
	ctx context.Context,
	identity Identity,
	providerID string,
) (ReconciliationResult, bool, error) {
	if reconciler == nil || ctx == nil || ctx.Err() != nil || !validIdentity(identity) ||
		identity.DeploymentID != reconciler.deploymentID || !validReconciliationProviderID(providerID) {
		return ReconciliationResult{}, false, ErrInvalidRequest
	}
	work, found, err := reconciler.repository.FindDueReconciliation(ctx, identity, providerID)
	if err != nil {
		return ReconciliationResult{}, false, ErrUnavailable
	}
	if !found {
		return ReconciliationResult{}, false, nil
	}
	if !validDueReconciliationWork(work, identity, providerID) {
		return ReconciliationResult{AttemptID: work.AttemptID}, true, ErrUnavailable
	}

	providerResult, queryErr := reconciler.provider.QueryOutcome(ctx, providerport.QueryOutcomeRequest{
		Meta: core.RequestMeta{
			TenantID:    work.TenantID,
			AggregateID: work.MessageID,
			RequestHash: hex.EncodeToString(work.RequestHash[:]),
		},
		DeploymentID: identity.DeploymentID,
		AttemptID:    work.AttemptID,
		MessageID:    work.MessageID,
		ProviderID:   work.ProviderID,
	})

	settlement, semanticDecision, prepareErr := reconciler.prepareDueSettlement(
		identity, work, providerResult, queryErr,
	)
	if prepareErr != nil {
		return ReconciliationResult{AttemptID: work.AttemptID}, true, prepareErr
	}

	settleCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dueReconciliationSettleTimeout)
	defer cancel()
	decision, settleErr := reconciler.repository.SettleReconciliation(settleCtx, identity, settlement)
	if settleErr != nil {
		return ReconciliationResult{AttemptID: work.AttemptID}, true, ErrUnavailable
	}
	switch decision {
	case "not_claimed":
		return ReconciliationResult{AttemptID: work.AttemptID, Decision: decision}, true, nil
	case "applied":
		return ReconciliationResult{
			AttemptID: work.AttemptID,
			Decision:  semanticDecision,
			Applied:   true,
		}, true, nil
	default:
		return ReconciliationResult{AttemptID: work.AttemptID}, true, ErrUnavailable
	}
}

func (reconciler *Reconciler) prepareDueSettlement(
	identity Identity,
	work ReconciliationWork,
	providerResult providerport.QueryOutcomeResult,
	queryErr error,
) (ReconciliationSettlement, string, error) {
	if queryErr != nil {
		code := core.CodeTemporaryUnavailable
		retryAfter := time.Second
		var adapterErr *core.AdapterError
		if errors.As(queryErr, &adapterErr) {
			code = adapterErr.Code
			if adapterErr.RetryAfter > 0 {
				retryAfter = adapterErr.RetryAfter
			}
		}
		return reconciler.dueDeferralOrExhaustion(identity, work, retryAfter, code, nil)
	}

	now := reconciler.clock.Now().UTC()
	if !validQueryOutcomeResult(now, providerResult) {
		var evidence *string
		if validEvidenceReference(providerResult.EvidenceRef) {
			evidence = nullable(providerResult.EvidenceRef)
		}
		return reconciler.dueDeferralOrExhaustion(
			identity, work, time.Second, core.CodeMalformedResponse, evidence,
		)
	}
	if providerResult.Status == providerport.ReconciliationInconclusive {
		return reconciler.dueDeferralOrExhaustion(
			identity,
			work,
			providerResult.RetryAfter,
			core.CodeOutcomeUnknown,
			nullable(providerResult.EvidenceRef),
		)
	}

	resolution, err := reconciler.resolutionCommand(identity, work, providerResult)
	if err != nil {
		// The outcome shape was already validated above. A failure here is local
		// (for example, event-ID generation) and must not be persisted as a
		// malformed provider response.
		return ReconciliationSettlement{}, "", ErrUnavailable
	}
	return ReconciliationSettlement{Expected: work, Resolution: &resolution}, string(providerResult.Status), nil
}

func (reconciler *Reconciler) dueDeferralOrExhaustion(
	identity Identity,
	work ReconciliationWork,
	retryAfter time.Duration,
	code string,
	evidence *string,
) (ReconciliationSettlement, string, error) {
	if work.CheckCount == 100 {
		result := providerport.QueryOutcomeResult{
			Status:      providerport.ReconciliationManual,
			ObservedAt:  reconciler.clock.Now().UTC(),
			EvidenceRef: "evidence://smsplatform/reconciliation/exhausted/" + work.CaseID,
		}
		resolution, err := reconciler.resolutionCommand(identity, work, result)
		if err != nil {
			return ReconciliationSettlement{}, "", ErrUnavailable
		}
		return ReconciliationSettlement{Expected: work, Resolution: &resolution}, "manual", nil
	}
	if retryAfter < reconciliationPersistenceMinimumDelay {
		retryAfter = reconciliationPersistenceMinimumDelay
	}
	if retryAfter > 15*time.Minute {
		retryAfter = 15 * time.Minute
	}
	normalized := nullableCanonicalError(code)
	if normalized == nil {
		normalized = nullableCanonicalError(core.CodeOutcomeUnknown)
	}
	deferral := ReconciliationDeferral{
		TenantID:    work.TenantID,
		AttemptID:   work.AttemptID,
		NextCheck:   reconciler.clock.Now().UTC().Add(retryAfter),
		ErrorCode:   *normalized,
		EvidenceRef: evidence,
	}
	return ReconciliationSettlement{Expected: work, Deferral: &deferral}, "deferred", nil
}

func validDueReconciliationWork(work ReconciliationWork, identity Identity, providerID string) bool {
	return validReconciliationWork(work, identity.TenantID, work.AttemptID) &&
		validUUID(work.AttemptID) && work.ProviderID == providerID
}

func validReconciliationProviderID(value string) bool {
	if value == "" || len(value) > 128 || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if !((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("._:-", character)) {
			return false
		}
	}
	return true
}
