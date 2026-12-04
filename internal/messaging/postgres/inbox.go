package postgres

import (
	"context"

	messageinbox "github.com/kosmazlabs/smsforge/internal/messaging/inbox"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

type InboxRepository struct {
	runner       scopedRunner
	deploymentID string
}

func NewInboxRepository(pool *platformpostgres.Pool, deploymentID string) (*InboxRepository, error) {
	runner, err := newRunner(pool, deploymentID)
	if err != nil {
		return nil, err
	}
	return newInboxRepository(runner, deploymentID)
}

func newInboxRepository(runner scopedRunner, deploymentID string) (*InboxRepository, error) {
	if runner == nil || !validUUID(deploymentID) {
		return nil, ErrInvalidConfig
	}
	return &InboxRepository{runner: runner, deploymentID: deploymentID}, nil
}

func (repository *InboxRepository) Apply(ctx context.Context, claim messageinbox.Claim, effects []messageinbox.OutboxEffect) (bool, error) {
	scope, err := repository.inboxScope(claim.Scope)
	if err != nil || !validUUID(claim.EventID) || !validUUID(claim.AggregateID) ||
		!safeWorkerID(claim.Consumer) || claim.SchemaVersion < 1 || claim.SchemaVersion > 32767 {
		return false, ErrInvalidScope
	}
	claimed := false
	err = repository.runner.WithinSerializableTenant(ctx, scope, func(tx transaction) error {
		if scanErr := tx.QueryRow(ctx, `
			SELECT messaging.claim_inbox($1,$2,$3,$4,$5,$6,$7)
		`, claim.Scope.TenantID, claim.Consumer, claim.EventID, claim.EventType,
			claim.SchemaVersion, claim.AggregateID, claim.PayloadHash[:]).Scan(&claimed); scanErr != nil {
			return scanErr
		}
		if !claimed {
			return nil
		}
		for _, effect := range effects {
			if !validUUID(effect.ID) || !validUUID(effect.AggregateID) ||
				effect.PartitionKey != claim.Scope.TenantID+":"+effect.AggregateID {
				return ErrInvalidScope
			}
			var epoch *int64
			if effect.DeploymentEpoch != 0 {
				if effect.DeploymentEpoch > uint64(^uint64(0)>>1) {
					return ErrInvalidScope
				}
				value := int64(effect.DeploymentEpoch)
				epoch = &value
			}
			if _, execErr := tx.Exec(ctx, `
				INSERT INTO messaging.outbox (
					deployment_id, tenant_id, id, aggregate_type, aggregate_id,
					topic, partition_key, payload, deployment_epoch
				) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
			`, repository.deploymentID, claim.Scope.TenantID, effect.ID, effect.AggregateType,
				effect.AggregateID, effect.Topic, effect.PartitionKey, effect.Payload, epoch); execErr != nil {
				return execErr
			}
		}
		return nil
	})
	if err != nil {
		return false, mapError(err)
	}
	return claimed, nil
}

func (repository *InboxRepository) StoreDeadLetter(ctx context.Context, record messageinbox.DeadLetter) error {
	scope, err := repository.inboxScope(record.Scope)
	if err != nil || !validUUID(record.ID) || !validUUID(record.EventID) || !safeWorkerID(record.Consumer) ||
		record.FailureClass == "" || len(record.OriginalEvent) < 1 || len(record.OriginalEvent) > 1024*1024 || record.FailedAt.IsZero() {
		return ErrInvalidScope
	}
	err = repository.runner.WithinTenant(ctx, scope, func(tx transaction) error {
		inserted, execErr := tx.Exec(ctx, `
			INSERT INTO messaging.dead_letters (
				deployment_id, tenant_id, id, consumer, event_id, event_type,
				schema_version, failure_class, attempt_count, original_event,
				first_failed_at, last_failed_at
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,1,$9,$10,$10)
			ON CONFLICT (deployment_id, id) DO NOTHING
		`, repository.deploymentID, record.Scope.TenantID, record.ID, record.Consumer,
			record.EventID, record.EventType, record.SchemaVersion, record.FailureClass,
			record.OriginalEvent, record.FailedAt.UTC())
		if execErr != nil || inserted == 1 {
			return execErr
		}
		var exact bool
		if scanErr := tx.QueryRow(ctx, `
			SELECT tenant_id = $2 AND consumer = $4 AND event_id = $5
			       AND event_type = $6 AND schema_version = $7
			       AND failure_class = $8 AND original_event = $9
			  FROM messaging.dead_letters
			 WHERE deployment_id = $1 AND id = $3
		`, repository.deploymentID, record.Scope.TenantID, record.ID, record.Consumer,
			record.EventID, record.EventType, record.SchemaVersion, record.FailureClass,
			record.OriginalEvent).Scan(&exact); scanErr != nil {
			return scanErr
		}
		if !exact {
			return ErrCorruptRecord
		}
		return nil
	})
	return mapError(err)
}

func (repository *InboxRepository) inboxScope(input messageinbox.Scope) (platformpostgres.Scope, error) {
	if input.DeploymentID != repository.deploymentID || !validUUID(input.TenantID) ||
		(input.ActorID != "" && !validUUID(input.ActorID)) || !validUUID(input.RequestID) {
		return platformpostgres.Scope{}, ErrInvalidScope
	}
	return platformpostgres.Scope{DeploymentID: repository.deploymentID, TenantID: input.TenantID,
		ActorID: input.ActorID, RequestID: input.RequestID}, nil
}

var _ messageinbox.Repository = (*InboxRepository)(nil)
