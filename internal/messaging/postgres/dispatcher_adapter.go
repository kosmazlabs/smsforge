package postgres

import (
	"context"
	"crypto/sha256"

	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
)

func (repository *ProviderRepository) ClaimAttempt(ctx context.Context, event worker.DispatchEvent) (worker.ClaimResult, error) {
	if event.DeploymentID != repository.deploymentID || !validUUID(event.TenantID) ||
		!validUUID(event.EventID) || !validUUID(event.AttemptID) || !validUUID(event.MessageID) ||
		event.AttemptNumber < 1 || event.AttemptNumber > 16 || event.DeploymentEpoch == 0 ||
		event.DeploymentEpoch > uint64(^uint64(0)>>1) || event.RequestHash == ([sha256.Size]byte{}) {
		return worker.ClaimResult{}, ErrInvalidScope
	}
	scope, err := tenantScope(ctx, repository.deploymentID, event.TenantID)
	if err != nil {
		return worker.ClaimResult{}, err
	}

	var decision string
	var messageClass, encryptedDestinationRef, encryptedBodyRef, encoding *string
	var duplicatePolicy, routeID, providerID *string
	var destinationToken, requestHash, claimHash []byte
	var encodedUnits *int32
	var deploymentEpoch *int64
	err = repository.runner.WithinTenant(ctx, scope, func(tx transaction) error {
		return tx.QueryRow(ctx, `
			SELECT decision, message_class, destination_token,
			       encrypted_destination_ref, encrypted_body_ref, encoding,
			       encoded_units, duplicate_policy, route_id, provider_id,
			       request_hash, deployment_epoch, dispatch_claim_hash
			  FROM messaging.claim_dispatch_attempt_v2(
			       $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11
			  )
		`, event.TenantID, event.EventID, event.AttemptID, event.MessageID,
			event.AttemptNumber, event.RouteID, event.ProviderID, event.MessageClass,
			event.DuplicatePolicy, event.RequestHash[:], int64(event.DeploymentEpoch)).Scan(
			&decision, &messageClass, &destinationToken, &encryptedDestinationRef,
			&encryptedBodyRef, &encoding, &encodedUnits, &duplicatePolicy,
			&routeID, &providerID, &requestHash, &deploymentEpoch, &claimHash,
		)
	})
	if err != nil {
		return worker.ClaimResult{}, mapError(err)
	}

	result := worker.ClaimResult{Decision: worker.ClaimDecision(decision)}
	if len(claimHash) == sha256.Size {
		copy(result.ClaimHash[:], claimHash)
	} else if decision != string(worker.ConflictingReplay) {
		return worker.ClaimResult{}, ErrCorruptRecord
	}
	switch result.Decision {
	case worker.CompletedReplay, worker.InFlightUnknown:
		return result, nil
	case worker.ConflictingReplay:
		return result, nil
	case worker.Claimed:
		if messageClass == nil || encryptedDestinationRef == nil || encryptedBodyRef == nil ||
			encoding == nil || encodedUnits == nil || *encodedUnits < 1 || duplicatePolicy == nil ||
			routeID == nil || providerID == nil || deploymentEpoch == nil || *deploymentEpoch < 1 ||
			len(destinationToken) != sha256.Size || len(requestHash) != sha256.Size {
			return worker.ClaimResult{}, ErrCorruptRecord
		}
		result.Work = worker.DispatchRecord{
			TenantID:                event.TenantID,
			MessageID:               event.MessageID,
			MessageClass:            *messageClass,
			DestinationToken:        append([]byte(nil), destinationToken...),
			EncryptedDestinationRef: *encryptedDestinationRef,
			EncryptedBodyRef:        *encryptedBodyRef,
			Encoding:                *encoding,
			EncodedUnits:            uint32(*encodedUnits),
			DuplicatePolicy:         *duplicatePolicy,
			RouteID:                 *routeID,
			ProviderID:              *providerID,
			DeploymentEpoch:         uint64(*deploymentEpoch),
		}
		copy(result.Work.RequestHash[:], requestHash)
		return result, nil
	default:
		return worker.ClaimResult{}, ErrCorruptRecord
	}
}

func (repository *ProviderRepository) StoreOutcome(ctx context.Context, input worker.OutcomeCommand) (string, error) {
	return repository.RecordSubmitOutcome(ctx, SubmitOutcomeInput{
		TenantID: input.TenantID, AttemptID: input.AttemptID, Outcome: input.Outcome,
		ProviderMessageIDRaw:        input.ProviderMessageIDRaw,
		ProviderMessageIDNormalized: input.ProviderMessageIDNormalized,
		CanonicalError:              input.CanonicalError, RespondedAt: input.RespondedAt,
		RetryAt: input.RetryAt, ReconciliationAfter: input.ReconciliationAfter,
		ReconciliationID: input.ReconciliationID, EventID: input.EventID,
	})
}

var _ worker.DispatchRepository = (*ProviderRepository)(nil)
