package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
	"github.com/kosmazlabs/smsforge/internal/reporting"
)

type WorkerTransactor interface {
	WithinTenantTx(context.Context, platformpg.Scope, func(DBTX) error) error
	WithinDeploymentTx(context.Context, platformpg.Scope, func(DBTX) error) error
}

func (adapter poolTransactor) WithinDeploymentTx(
	ctx context.Context, scope platformpg.Scope, fn func(DBTX) error,
) error {
	if adapter.pool == nil || fn == nil {
		return ErrUnavailable
	}
	return adapter.pool.WithinDeploymentTx(ctx, scope, func(tx pgx.Tx) error { return fn(pgxDB{tx}) })
}

type WorkerRepository struct {
	transactions WorkerTransactor
	deploymentID string
}

func NewWorkerRepository(pool *platformpg.Pool, deploymentID string) (*WorkerRepository, error) {
	return NewWorkerRepositoryWithTransactor(poolTransactor{pool: pool}, deploymentID)
}

func NewWorkerRepositoryWithTransactor(
	transactions WorkerTransactor, deploymentID string,
) (*WorkerRepository, error) {
	if transactions == nil || !validUUID(deploymentID) {
		return nil, ErrInvalidInput
	}
	return &WorkerRepository{transactions: transactions, deploymentID: deploymentID}, nil
}

func (repository *WorkerRepository) Claim(
	ctx context.Context, workerID, actorID, requestID string, lease time.Duration, at time.Time,
) (reporting.WorkerClaim, bool, error) {
	if !repository.valid(ctx) || !safeWorker(workerID) || !validUUID(actorID) ||
		!validUUID(requestID) || lease < 30*time.Second || lease > 15*time.Minute ||
		lease%time.Second != 0 || at.IsZero() {
		return reporting.WorkerClaim{}, false, ErrInvalidInput
	}
	var claim reporting.WorkerClaim
	var filters []byte
	err := repository.transactions.WithinDeploymentTx(ctx, platformpg.Scope{
		DeploymentID: repository.deploymentID, ActorID: actorID, RequestID: requestID,
	}, func(database DBTX) error {
		return database.QueryRow(ctx, `
			SELECT tenant_id::text, job_id::text, report_code, export_format,
				filters, requested_at, attempt_count
			FROM reporting.worker_claim_export_v1($1,$2::uuid,$3::uuid,$4,$5)
		`, workerID, actorID, requestID, int(lease/time.Second), at.UTC()).Scan(
			&claim.TenantID, &claim.JobID, &claim.ReportCode, &claim.Format,
			&filters, &claim.RequestedAt, &claim.Attempt,
		)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return reporting.WorkerClaim{}, false, nil
	}
	if err != nil {
		return reporting.WorkerClaim{}, false, classify(err)
	}
	claim.Filters = append(json.RawMessage(nil), filters...)
	if !validUUID(claim.TenantID) || !validUUID(claim.JobID) ||
		len(filters) == 0 || len(filters) > 16<<10 || !json.Valid(filters) ||
		claim.RequestedAt.IsZero() || claim.Attempt < 1 || claim.Attempt > 10 {
		return reporting.WorkerClaim{}, false, ErrUnavailable
	}
	return claim, true, nil
}

func (repository *WorkerRepository) Snapshot(
	ctx context.Context, claim reporting.WorkerClaim, actorID, requestID string, at time.Time,
) (reporting.Snapshot, error) {
	if !repository.validTenantCall(ctx, claim.TenantID, claim.JobID, actorID, requestID, at) {
		return reporting.Snapshot{}, ErrInvalidInput
	}
	var snapshot reporting.Snapshot
	var rows, hash []byte
	err := repository.withTenant(ctx, claim.TenantID, actorID, requestID, func(database DBTX) error {
		return database.QueryRow(ctx, `
			SELECT rows_json, snapshot_hash, source_from, source_until, replayed
			FROM reporting.worker_snapshot_export_v1($1::uuid,$2::uuid,$3::uuid,$4::uuid,$5)
		`, claim.TenantID, claim.JobID, actorID, requestID, at.UTC()).Scan(
			&rows, &hash, &snapshot.From, &snapshot.Until, &snapshot.Replayed,
		)
	})
	if err != nil {
		return reporting.Snapshot{}, classify(err)
	}
	if len(rows) == 0 || len(rows) > 8<<20 || !json.Valid(rows) || len(hash) != sha256.Size ||
		snapshot.From.IsZero() || !snapshot.Until.After(snapshot.From) {
		return reporting.Snapshot{}, ErrUnavailable
	}
	snapshot.Rows = append(json.RawMessage(nil), rows...)
	copy(snapshot.Hash[:], hash)
	snapshot.ReportCode = claim.ReportCode
	return snapshot, nil
}

func (repository *WorkerRepository) RecordProjection(
	ctx context.Context, claim reporting.WorkerClaim, receipt reporting.ProjectionReceipt,
	actorID, requestID string,
) (bool, error) {
	if !repository.validTenantCall(ctx, claim.TenantID, claim.JobID, actorID, requestID, receipt.ProjectedAt) ||
		!validUUID(receipt.ID) || len(receipt.InsertID) < 1 || len(receipt.InsertID) > 128 ||
		strings.ContainsAny(receipt.InsertID, "\x00\r\n") || receipt.BatchHash == ([sha256.Size]byte{}) ||
		receipt.RowCount < 0 || receipt.RowCount > 10_000 {
		return false, ErrInvalidInput
	}
	var replayed bool
	err := repository.withTenant(ctx, claim.TenantID, actorID, requestID, func(database DBTX) error {
		return database.QueryRow(ctx, `SELECT reporting.worker_record_projection_v1(
			$1::uuid,$2::uuid,$3::uuid,$4,$5::bytea,$6,$7::uuid,$8::uuid,$9
		)`, claim.TenantID, claim.JobID, receipt.ID, receipt.InsertID,
			receipt.BatchHash[:], receipt.RowCount, actorID, requestID, receipt.ProjectedAt.UTC(),
		).Scan(&replayed)
	})
	return replayed, classify(err)
}

func (repository *WorkerRepository) RegisterArtifact(
	ctx context.Context, artifact reporting.ArtifactRegistration,
) (bool, error) {
	if !repository.validTenantCall(ctx, artifact.TenantID, artifact.ObjectID,
		artifact.ActorID, artifact.RequestID, artifact.At) ||
		artifact.SizeBytes < 1 || artifact.SizeBytes > 64<<20 ||
		artifact.ContentHash == ([sha256.Size]byte{}) || len(artifact.EncryptionMetadata) == 0 ||
		len(artifact.EncryptionMetadata) > 2048 || !json.Valid(artifact.EncryptionMetadata) {
		return false, ErrInvalidInput
	}
	var replayed bool
	var objectID string
	err := repository.withTenant(ctx, artifact.TenantID, artifact.ActorID, artifact.RequestID,
		func(database DBTX) error {
			return database.QueryRow(ctx, `
				SELECT object_id::text, replayed
				FROM objectstore.register_generated_artifact_v1(
					$1::uuid,$2::uuid,$3,$4,$5,$6,$7::bytea,$8,$9,$10::jsonb,
					$11::uuid,$12::uuid,$13
				)
			`, artifact.TenantID, artifact.ObjectID, artifact.Bucket, artifact.Category,
				artifact.ContentType, artifact.SizeBytes, artifact.ContentHash[:], nullableTime(artifact.RetentionUntil),
				artifact.LegalHold, artifact.EncryptionMetadata, artifact.ActorID,
				artifact.RequestID, artifact.At.UTC()).Scan(&objectID, &replayed)
		})
	if err != nil {
		return false, classify(err)
	}
	if objectID != artifact.ObjectID {
		return false, ErrUnavailable
	}
	return replayed, nil
}

func (repository *WorkerRepository) Complete(
	ctx context.Context, completion reporting.ExportCompletion,
) (bool, error) {
	if !repository.validTenantCall(ctx, completion.TenantID, completion.JobID,
		completion.ActorID, completion.RequestID, completion.At) ||
		!validUUID(completion.ObjectID) || !validUUID(completion.OutboxID) ||
		completion.ContentHash == ([sha256.Size]byte{}) ||
		completion.DeliveryTokenHash == ([sha256.Size]byte{}) ||
		completion.ProjectionHash == ([sha256.Size]byte{}) ||
		len(completion.OutboxPayload) < 2 || len(completion.OutboxPayload) > 1<<20 {
		return false, ErrInvalidInput
	}
	var replayed bool
	err := repository.withTenant(ctx, completion.TenantID, completion.ActorID, completion.RequestID,
		func(database DBTX) error {
			return database.QueryRow(ctx, `SELECT reporting.worker_complete_export_v1(
				$1::uuid,$2::uuid,$3::uuid,$4::bytea,$5::bytea,$6::bytea,
				$7::uuid,$8::bytea,$9::uuid,$10::uuid,$11
			)`, completion.TenantID, completion.JobID, completion.ObjectID,
				completion.ContentHash[:], completion.DeliveryTokenHash[:], completion.ProjectionHash[:],
				completion.OutboxID, completion.OutboxPayload, completion.ActorID,
				completion.RequestID, completion.At.UTC()).Scan(&replayed)
		})
	return replayed, classify(err)
}

func (repository *WorkerRepository) Fail(
	ctx context.Context, claim reporting.WorkerClaim, code, actorID, requestID string, at time.Time,
) (bool, error) {
	if !repository.validTenantCall(ctx, claim.TenantID, claim.JobID, actorID, requestID, at) ||
		!safeReason(code) {
		return false, ErrInvalidInput
	}
	var replayed bool
	err := repository.withTenant(ctx, claim.TenantID, actorID, requestID, func(database DBTX) error {
		return database.QueryRow(ctx, `SELECT reporting.worker_fail_export_v1(
			$1::uuid,$2::uuid,$3,$4::uuid,$5::uuid,$6
		)`, claim.TenantID, claim.JobID, code, actorID, requestID, at.UTC()).Scan(&replayed)
	})
	return replayed, classify(err)
}

func (repository *WorkerRepository) withTenant(
	ctx context.Context, tenantID, actorID, requestID string, callback func(DBTX) error,
) error {
	return repository.transactions.WithinTenantTx(ctx, platformpg.Scope{
		DeploymentID: repository.deploymentID, TenantID: tenantID,
		ActorID: actorID, RequestID: requestID,
	}, callback)
}

func (repository *WorkerRepository) valid(ctx context.Context) bool {
	return repository != nil && repository.transactions != nil && ctx != nil && validUUID(repository.deploymentID)
}

func (repository *WorkerRepository) validTenantCall(
	ctx context.Context, tenantID, resourceID, actorID, requestID string, at time.Time,
) bool {
	return repository.valid(ctx) && validUUID(tenantID) && validUUID(resourceID) &&
		validUUID(actorID) && validUUID(requestID) && !at.IsZero()
}

func safeWorker(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("._:-", character) {
			continue
		}
		return false
	}
	return true
}

func nullableTime(value time.Time) any {
	if value.IsZero() {
		return nil
	}
	return value.UTC()
}

var _ reporting.WorkerRepository = (*WorkerRepository)(nil)
