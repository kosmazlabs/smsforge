package postgres

import (
	"context"
	"crypto/sha256"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/kosmazlabs/smsforge/internal/messaging"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

// FindDueReconciliation discovers one provider reconciliation candidate without
// mutating or locking it. The subsequent provider outcome lookup is deliberately
// performed before SettleReconciliation atomically claims and settles the exact
// work item in a single tenant transaction.
func (repository *ProviderRepository) FindDueReconciliation(ctx context.Context, identity worker.Identity, providerID string) (worker.ReconciliationWork, bool, error) {
	if repository == nil || !validProviderOpaque(providerID, 128) {
		return worker.ReconciliationWork{}, false, ErrInvalidScope
	}
	scope, err := dueReconciliationScope(ctx, repository.deploymentID, identity)
	if err != nil {
		return worker.ReconciliationWork{}, false, err
	}
	work := worker.ReconciliationWork{TenantID: identity.TenantID}
	var requestHash []byte
	err = repository.runner.WithinTenant(ctx, scope, func(tx transaction) error {
		return tx.QueryRow(ctx, `
			SELECT candidate.id, candidate.attempt_id, candidate.message_id,
			       attempt.provider_id, attempt.request_hash, candidate.check_count + 1
			  FROM messaging.reconciliation_cases AS candidate
			  JOIN messaging.submit_attempts AS attempt
			    ON attempt.deployment_id = candidate.deployment_id
			   AND attempt.tenant_id = candidate.tenant_id
			   AND attempt.id = candidate.attempt_id
			   AND attempt.message_id = candidate.message_id
			  JOIN messaging.messages AS message
			    ON message.deployment_id = candidate.deployment_id
			   AND message.tenant_id = candidate.tenant_id
			   AND message.id = candidate.message_id
			 WHERE candidate.deployment_id = $1
			   AND candidate.tenant_id = $2
			   AND candidate.state = 'open'
			   AND candidate.next_check_at <= statement_timestamp()
			   AND candidate.check_count < 100
			   AND attempt.state = 'AMBIGUOUS'
			   AND attempt.provider_id = $3
			   AND message.state = 'SUBMITTING'
			 ORDER BY candidate.next_check_at, candidate.id
			 LIMIT 1
		`, identity.DeploymentID, identity.TenantID, providerID).Scan(
			&work.CaseID, &work.AttemptID, &work.MessageID, &work.ProviderID, &requestHash, &work.CheckCount,
		)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return worker.ReconciliationWork{}, false, nil
	}
	if err != nil {
		return worker.ReconciliationWork{}, false, mapError(err)
	}
	if !validDueReconciliationWork(work, identity.TenantID, providerID) || len(requestHash) != sha256.Size {
		return worker.ReconciliationWork{}, false, ErrCorruptRecord
	}
	copy(work.RequestHash[:], requestHash)
	if work.RequestHash == ([sha256.Size]byte{}) {
		return worker.ReconciliationWork{}, false, ErrCorruptRecord
	}
	return work, true, nil
}

// SettleReconciliation atomically claims the exact work observed by
// FindDueReconciliation and either resolves or defers it. Any stale discovery,
// replay, or unsuccessful settlement is returned as an error so WithinTenant
// rolls the claim back rather than leaving the case in "checking".
func (repository *ProviderRepository) SettleReconciliation(ctx context.Context, identity worker.Identity, settlement worker.ReconciliationSettlement) (string, error) {
	if repository == nil || !validReconciliationSettlement(identity, settlement) {
		return "", ErrInvalidScope
	}
	scope, err := dueReconciliationScope(ctx, repository.deploymentID, identity)
	if err != nil {
		return "", err
	}
	decision := ""
	err = repository.runner.WithinTenant(ctx, scope, func(tx transaction) error {
		work, claimed, claimErr := claimReconciliationInTransaction(ctx, tx, settlement.Expected.TenantID, settlement.Expected.AttemptID)
		if claimErr != nil {
			return claimErr
		}
		if !claimed {
			decision = "not_claimed"
			return nil
		}
		if work != settlement.Expected {
			return ErrCorruptRecord
		}

		if settlement.Resolution != nil {
			input := *settlement.Resolution
			var resolved string
			if queryErr := tx.QueryRow(ctx, `
				SELECT messaging.resolve_reconciliation($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
			`, input.TenantID, input.AttemptID, input.Resolution,
				input.ProviderMessageIDRaw, input.ProviderMessageIDNormalized,
				input.DeliveryStatus, input.ProviderOccurredAt, input.EvidenceRef,
				input.RetryAt, input.EventID, input.OutboxID, input.OutboxPayload).Scan(&resolved); queryErr != nil {
				return queryErr
			}
			if resolved != "applied" {
				return ErrCorruptRecord
			}
		} else {
			input := *settlement.Deferral
			var deferred bool
			if queryErr := tx.QueryRow(ctx, `
				SELECT messaging.defer_reconciliation($1,$2,$3,$4,$5)
			`, input.TenantID, input.AttemptID, input.NextCheck.UTC(), input.ErrorCode, input.EvidenceRef).Scan(&deferred); queryErr != nil {
				return queryErr
			}
			if !deferred {
				return ErrCorruptRecord
			}
		}
		decision = "applied"
		return nil
	})
	if err != nil {
		return "", mapError(err)
	}
	return decision, nil
}

func claimReconciliationInTransaction(ctx context.Context, tx transaction, tenantID, attemptID string) (worker.ReconciliationWork, bool, error) {
	work := worker.ReconciliationWork{TenantID: tenantID, AttemptID: attemptID}
	var claimed bool
	var caseID, messageID, providerID *string
	var requestHash []byte
	var checkCount *int
	if err := tx.QueryRow(ctx, `
		SELECT claimed, case_id, message_id, provider_id, request_hash, check_count
		  FROM messaging.claim_reconciliation($1,$2)
	`, tenantID, attemptID).Scan(&claimed, &caseID, &messageID, &providerID, &requestHash, &checkCount); err != nil {
		return worker.ReconciliationWork{}, false, err
	}
	if !claimed {
		if caseID != nil || messageID != nil || providerID != nil || requestHash != nil || checkCount != nil {
			return worker.ReconciliationWork{}, false, ErrCorruptRecord
		}
		return work, false, nil
	}
	if caseID == nil || messageID == nil || providerID == nil || checkCount == nil ||
		!validUUID(*caseID) || !validUUID(*messageID) || !validProviderOpaque(*providerID, 128) ||
		len(requestHash) != sha256.Size || *checkCount < 1 || *checkCount > 100 {
		return worker.ReconciliationWork{}, false, ErrCorruptRecord
	}
	work.CaseID, work.MessageID, work.ProviderID, work.CheckCount = *caseID, *messageID, *providerID, *checkCount
	copy(work.RequestHash[:], requestHash)
	if work.RequestHash == ([sha256.Size]byte{}) {
		return worker.ReconciliationWork{}, false, ErrCorruptRecord
	}
	return work, true, nil
}

func validReconciliationResolution(input worker.ReconciliationResolution) bool {
	if !validUUID(input.TenantID) || !validUUID(input.AttemptID) || !validUUID(input.EventID) ||
		len(input.EvidenceRef) < 9 || len(input.EvidenceRef) > 512 || len(input.OutboxPayload) > messaging.MaxEventBytes {
		return false
	}
	switch input.Resolution {
	case "accepted":
		return input.ProviderMessageIDRaw != nil && input.ProviderMessageIDNormalized != nil &&
			input.DeliveryStatus == nil && input.ProviderOccurredAt == nil && input.RetryAt == nil &&
			input.OutboxID == nil && len(input.OutboxPayload) == 0
	case "delivery_observed":
		return input.ProviderMessageIDRaw != nil && input.ProviderMessageIDNormalized != nil &&
			input.DeliveryStatus != nil && input.ProviderOccurredAt != nil &&
			!input.ProviderOccurredAt.IsZero() && input.RetryAt == nil && input.OutboxID != nil &&
			validUUID(*input.OutboxID) && len(input.OutboxPayload) > 0
	case "not_found":
		return input.ProviderMessageIDRaw == nil && input.ProviderMessageIDNormalized == nil &&
			input.DeliveryStatus == nil && input.ProviderOccurredAt == nil && input.RetryAt != nil &&
			!input.RetryAt.IsZero() && input.OutboxID == nil && len(input.OutboxPayload) == 0
	case "manual":
		return input.ProviderMessageIDRaw == nil && input.ProviderMessageIDNormalized == nil &&
			input.DeliveryStatus == nil && input.ProviderOccurredAt == nil && input.RetryAt == nil &&
			input.OutboxID == nil && len(input.OutboxPayload) == 0
	default:
		return false
	}
}

func dueReconciliationScope(ctx context.Context, deploymentID string, identity worker.Identity) (platformpostgres.Scope, error) {
	if ctx == nil || ctx.Err() != nil || !validUUID(deploymentID) || identity.DeploymentID != deploymentID ||
		!validUUID(identity.DeploymentID) || !validUUID(identity.TenantID) ||
		!validUUID(identity.PrincipalID) || !validUUID(identity.RequestID) {
		return platformpostgres.Scope{}, ErrInvalidScope
	}
	if metadata, ok := ctx.Value(requestScopeKey{}).(RequestScope); ok &&
		(metadata.TenantID != identity.TenantID || metadata.ActorID != identity.PrincipalID || metadata.RequestID != identity.RequestID) {
		return platformpostgres.Scope{}, ErrInvalidScope
	}
	return platformpostgres.Scope{
		DeploymentID: identity.DeploymentID,
		TenantID:     identity.TenantID,
		ActorID:      identity.PrincipalID,
		RequestID:    identity.RequestID,
	}, nil
}

func validDueReconciliationWork(work worker.ReconciliationWork, tenantID, providerID string) bool {
	return work.TenantID == tenantID && work.ProviderID == providerID && validUUID(work.CaseID) &&
		validUUID(work.AttemptID) && validUUID(work.MessageID) && validProviderOpaque(work.ProviderID, 128) &&
		work.CheckCount >= 1 && work.CheckCount <= 100
}

func validReconciliationSettlement(identity worker.Identity, settlement worker.ReconciliationSettlement) bool {
	expected := settlement.Expected
	if expected.TenantID != identity.TenantID || !validDueReconciliationWork(expected, identity.TenantID, expected.ProviderID) ||
		expected.RequestHash == ([sha256.Size]byte{}) || (settlement.Resolution == nil) == (settlement.Deferral == nil) {
		return false
	}
	if settlement.Resolution != nil {
		return settlement.Resolution.TenantID == expected.TenantID &&
			settlement.Resolution.AttemptID == expected.AttemptID && validReconciliationResolution(*settlement.Resolution)
	}
	deferral := settlement.Deferral
	return deferral.TenantID == expected.TenantID && deferral.AttemptID == expected.AttemptID &&
		!deferral.NextCheck.IsZero() && safeErrorCode(deferral.ErrorCode) &&
		(deferral.EvidenceRef == nil || (len(*deferral.EvidenceRef) >= 9 && len(*deferral.EvidenceRef) <= 512))
}

var _ worker.DueReconciliationRepository = (*ProviderRepository)(nil)
