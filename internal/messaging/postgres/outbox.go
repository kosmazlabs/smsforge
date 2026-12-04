package postgres

import (
	"context"
	"time"

	"github.com/kosmazlabs/smsforge/internal/messaging"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

type OutboxRepository struct {
	runner       scopedRunner
	deploymentID string
}

func NewOutboxRepository(pool *platformpostgres.Pool, deploymentID string) (*OutboxRepository, error) {
	runner, err := newRunner(pool, deploymentID)
	if err != nil {
		return nil, err
	}
	return newOutboxRepository(runner, deploymentID)
}

func newOutboxRepository(runner scopedRunner, deploymentID string) (*OutboxRepository, error) {
	if runner == nil || !validUUID(deploymentID) {
		return nil, ErrInvalidConfig
	}
	return &OutboxRepository{runner: runner, deploymentID: deploymentID}, nil
}

func (repository *OutboxRepository) ClaimOutbox(ctx context.Context, workerID string, limit int, now time.Time, lease time.Duration) ([]messaging.OutboxRecord, error) {
	if ctx == nil || now.IsZero() || !safeWorkerID(workerID) || limit < 1 || limit > 1000 || lease < time.Second || lease > 5*time.Minute {
		return nil, ErrInvalidScope
	}
	scope, err := deploymentScope(ctx, repository.deploymentID)
	if err != nil {
		return nil, err
	}
	records := make([]messaging.OutboxRecord, 0, limit)
	err = repository.runner.WithinDeployment(ctx, scope, func(tx transaction) error {
		rows, queryErr := tx.Query(ctx, `
			SELECT id, tenant_id, aggregate_id, topic, partition_key, payload,
			       created_at, claimed_until, attempt_count
			  FROM messaging.claim_outbox($1, $2, $3)
		`, workerID, limit, lease)
		if queryErr != nil {
			return queryErr
		}
		defer rows.Close()
		for rows.Next() {
			var record messaging.OutboxRecord
			var attemptCount int
			if scanErr := rows.Scan(&record.ID, &record.TenantID, &record.AggregateID,
				&record.Topic, &record.PartitionKey, &record.Payload, &record.CreatedAt,
				&record.ClaimedUntil, &attemptCount); scanErr != nil {
				return scanErr
			}
			if !validUUID(record.ID) || !validUUID(record.TenantID) || !validUUID(record.AggregateID) ||
				len(record.Payload) < 2 || len(record.Payload) > messaging.MaxEventBytes ||
				attemptCount < 0 || attemptCount > 100 || record.ClaimedUntil.IsZero() {
				return ErrCorruptRecord
			}
			record.ClaimedBy = workerID
			records = append(records, record)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, mapError(err)
	}
	return records, nil
}

func (repository *OutboxRepository) MarkOutboxPublished(ctx context.Context, id, workerID string, at time.Time) error {
	if !validUUID(id) || !safeWorkerID(workerID) || at.IsZero() {
		return ErrInvalidScope
	}
	return repository.outboxBool(ctx, `SELECT messaging.mark_outbox_published($1,$2)`, id, workerID)
}

func (repository *OutboxRepository) ReleaseOutbox(ctx context.Context, id, workerID string) error {
	if !validUUID(id) || !safeWorkerID(workerID) {
		return ErrInvalidScope
	}
	return repository.outboxBool(ctx, `SELECT messaging.release_outbox($1,$2)`, id, workerID)
}

func (repository *OutboxRepository) FailOutbox(ctx context.Context, id, workerID, errorCode string, retryAfter time.Duration, maxAttempts int, deadLetterID string) (string, error) {
	if !validUUID(id) || !validUUID(deadLetterID) || !safeWorkerID(workerID) || !safeErrorCode(errorCode) ||
		retryAfter < 100*time.Millisecond || retryAfter > time.Hour || maxAttempts < 1 || maxAttempts > 100 {
		return "", ErrInvalidScope
	}
	scope, err := deploymentScope(ctx, repository.deploymentID)
	if err != nil {
		return "", err
	}
	var decision string
	err = repository.runner.WithinDeployment(ctx, scope, func(tx transaction) error {
		return tx.QueryRow(ctx, `SELECT messaging.fail_outbox($1,$2,$3,$4,$5,$6)`,
			id, workerID, errorCode, retryAfter, maxAttempts, deadLetterID).Scan(&decision)
	})
	if err != nil {
		return "", mapError(err)
	}
	if decision != "retry_scheduled" && decision != "dead_lettered" && decision != "lease_lost" {
		return "", ErrCorruptRecord
	}
	return decision, nil
}

func (repository *OutboxRepository) outboxBool(ctx context.Context, query, id, workerID string) error {
	scope, err := deploymentScope(ctx, repository.deploymentID)
	if err != nil {
		return err
	}
	var applied bool
	err = repository.runner.WithinDeployment(ctx, scope, func(tx transaction) error {
		return tx.QueryRow(ctx, query, id, workerID).Scan(&applied)
	})
	if err != nil {
		return mapError(err)
	}
	if !applied {
		return ErrLeaseLost
	}
	return nil
}

func safeWorkerID(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if !((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || character == '.' || character == '_' || character == ':' || character == '-') {
			return false
		}
	}
	return true
}

func safeErrorCode(value string) bool {
	if len(value) < 3 || len(value) > 128 || value[0] < 'A' || value[0] > 'Z' {
		return false
	}
	for _, character := range value {
		if !((character >= 'A' && character <= 'Z') || (character >= '0' && character <= '9') || character == '_') {
			return false
		}
	}
	return true
}

var _ messaging.OutboxRepository = (*OutboxRepository)(nil)
