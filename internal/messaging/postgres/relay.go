package postgres

import (
	"context"
	"time"

	messageoutbox "github.com/kosmazlabs/smsforge/internal/messaging/outbox"
)

func (repository *OutboxRepository) Claim(ctx context.Context, workerID string, limit int, lease time.Duration) ([]messageoutbox.Record, error) {
	if ctx == nil || !safeWorkerID(workerID) || limit < 1 || limit > 1000 || lease < time.Second || lease > 5*time.Minute {
		return nil, ErrInvalidScope
	}
	scope, err := deploymentScope(ctx, repository.deploymentID)
	if err != nil {
		return nil, err
	}
	records := make([]messageoutbox.Record, 0, limit)
	err = repository.runner.WithinDeployment(ctx, scope, func(tx transaction) error {
		rows, queryErr := tx.Query(ctx, `
			SELECT id, tenant_id, aggregate_id, topic, partition_key, payload,
			       deployment_epoch, attempt_count
			  FROM messaging.claim_outbox($1,$2,$3)
		`, workerID, limit, lease)
		if queryErr != nil {
			return queryErr
		}
		defer rows.Close()
		for rows.Next() {
			var record messageoutbox.Record
			var epoch *int64
			if scanErr := rows.Scan(&record.ID, &record.TenantID, &record.AggregateID,
				&record.Topic, &record.PartitionKey, &record.Payload, &epoch,
				&record.AttemptCount); scanErr != nil {
				return scanErr
			}
			if epoch != nil {
				if *epoch < 1 {
					return ErrCorruptRecord
				}
				record.DeploymentEpoch = uint64(*epoch)
			}
			records = append(records, record)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, mapError(err)
	}
	return records, nil
}

func (repository *OutboxRepository) MarkPublished(ctx context.Context, id, workerID string) error {
	return repository.MarkOutboxPublished(ctx, id, workerID, time.Now().UTC())
}

func (repository *OutboxRepository) Release(ctx context.Context, id, workerID string) error {
	return repository.ReleaseOutbox(ctx, id, workerID)
}

func (repository *OutboxRepository) Fail(ctx context.Context, id, workerID, code string, retryAfter time.Duration, maxAttempts int, deadLetterID string) (string, error) {
	return repository.FailOutbox(ctx, id, workerID, code, retryAfter, maxAttempts, deadLetterID)
}

var _ messageoutbox.Repository = (*OutboxRepository)(nil)
