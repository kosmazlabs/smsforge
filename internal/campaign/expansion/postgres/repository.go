// Package postgres implements the campaign expansion worker's guarded RPC
// boundary. The connection role receives no direct campaign/contact grants.
package postgres

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/kosmazlabs/smsforge/internal/campaign/expansion"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

var (
	ErrInvalidConfig = errors.New("campaign expansion postgres: invalid configuration")
	ErrUnavailable   = errors.New("campaign expansion postgres: unavailable")
)

type row interface{ Scan(...any) error }
type transaction interface {
	QueryRow(context.Context, string, ...any) row
}
type runner interface {
	WithinDeployment(context.Context, platformpostgres.Scope, func(transaction) error) error
}

type poolRunner struct{ pool *platformpostgres.Pool }

func (adapter poolRunner) WithinDeployment(ctx context.Context, scope platformpostgres.Scope, callback func(transaction) error) error {
	return adapter.pool.WithinDeploymentTx(ctx, scope, func(tx pgx.Tx) error { return callback(pgxTransaction{Tx: tx}) })
}

type pgxTransaction struct{ pgx.Tx }

func (tx pgxTransaction) QueryRow(ctx context.Context, query string, args ...any) row {
	return tx.Tx.QueryRow(ctx, query, args...)
}

type Repository struct {
	runner       runner
	deploymentID string
}

func New(pool *platformpostgres.Pool, deploymentID string) (*Repository, error) {
	if pool == nil {
		return nil, ErrInvalidConfig
	}
	return newWithRunner(poolRunner{pool: pool}, deploymentID)
}

func newWithRunner(transactions runner, deploymentID string) (*Repository, error) {
	if transactions == nil || !validUUID(deploymentID) {
		return nil, ErrInvalidConfig
	}
	return &Repository{runner: transactions, deploymentID: deploymentID}, nil
}

func (repository *Repository) Claim(ctx context.Context, claim expansion.Claim) (expansion.Job, bool, error) {
	var job expansion.Job
	if repository == nil || repository.runner == nil || ctx == nil || ctx.Err() != nil ||
		claim.DeploymentID != repository.deploymentID || !validUUID(claim.SiteID) ||
		!validUUID(claim.WorkerID) || !validUUID(claim.ActorID) || !validUUID(claim.RequestID) ||
		claim.Epoch < 1 || claim.Lease.Seconds() < 10 || claim.Lease.Seconds() > 600 {
		return job, false, ErrInvalidConfig
	}
	var raw []byte
	err := repository.runner.WithinDeployment(ctx, scope(claim.DeploymentID, claim.ActorID, claim.RequestID), func(tx transaction) error {
		return tx.QueryRow(ctx, `SELECT campaign.expander_claim($1,$2,$3,$4,$5,$6,$7)`,
			claim.DeploymentID, claim.ActorID, claim.RequestID, claim.SiteID,
			claim.WorkerID, claim.Epoch, int(claim.Lease.Seconds())).Scan(&raw)
	})
	if err != nil || len(raw) < 2 || len(raw) > 512<<10 || json.Unmarshal(raw, &job) != nil {
		return expansion.Job{}, false, ErrUnavailable
	}
	if job.ID == "" {
		return expansion.Job{}, false, nil
	}
	return job, true, nil
}

func (repository *Repository) LoadBatch(ctx context.Context, lease expansion.Lease, cursor string, limit int) (expansion.Batch, error) {
	var batch expansion.Batch
	if !repository.validLease(ctx, lease) || (cursor != "" && !validUUID(cursor)) || limit < 1 || limit > 1000 {
		return batch, ErrInvalidConfig
	}
	var raw []byte
	err := repository.runner.WithinDeployment(ctx, scope(lease.DeploymentID, lease.ActorID, lease.RequestID), func(tx transaction) error {
		var cursorArg any
		if cursor != "" {
			cursorArg = cursor
		}
		return tx.QueryRow(ctx, `SELECT campaign.expander_load_batch($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			lease.DeploymentID, lease.ActorID, lease.RequestID, lease.SiteID,
			lease.WorkerID, lease.JobID, lease.Epoch, cursorArg, limit).Scan(&raw)
	})
	if err != nil || len(raw) < 2 || len(raw) > 16<<20 || json.Unmarshal(raw, &batch) != nil || len(batch.Contacts) > limit {
		return expansion.Batch{}, ErrUnavailable
	}
	return batch, nil
}

func (repository *Repository) Apply(ctx context.Context, apply expansion.Apply) error {
	if !repository.validLease(ctx, apply.Lease) || !validUUID(apply.NextCursor) ||
		(apply.ExpectedCursor != "" && !validUUID(apply.ExpectedCursor)) || apply.ExpectedScanned < 0 ||
		apply.ScannedDelta < 1 || apply.ScannedDelta > 1000 || apply.TotalDelta < 0 ||
		apply.EligibleDelta < 0 || apply.SuppressedDelta < 0 || apply.InvalidDelta < 0 ||
		apply.TotalDelta > apply.ScannedDelta ||
		apply.TotalDelta != apply.EligibleDelta+apply.SuppressedDelta+apply.InvalidDelta ||
		int64(len(apply.Items)) != apply.EligibleDelta || len(strings.TrimSpace(apply.PriceVersion)) > 128 ||
		(apply.EligibleDelta > 0 && strings.TrimSpace(apply.PriceVersion) == "") {
		return ErrInvalidConfig
	}
	prior, priorErr := decodeHash(apply.PriorManifestHash)
	next, nextErr := decodeHash(apply.NextManifestHash)
	source, sourceErr := decodeHash(apply.SourceHash)
	items, marshalErr := json.Marshal(apply.Items)
	if priorErr != nil || nextErr != nil || sourceErr != nil || marshalErr != nil || len(items) > 8<<20 {
		return ErrInvalidConfig
	}
	var result string
	err := repository.runner.WithinDeployment(ctx, scope(apply.DeploymentID, apply.ActorID, apply.RequestID), func(tx transaction) error {
		var expectedCursor any
		if apply.ExpectedCursor != "" {
			expectedCursor = apply.ExpectedCursor
		}
		return tx.QueryRow(ctx, `SELECT campaign.expander_apply_batch(
			$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20::jsonb
		)`, apply.DeploymentID, apply.ActorID, apply.RequestID, apply.SiteID, apply.WorkerID,
			apply.JobID, apply.Epoch, expectedCursor, apply.NextCursor, apply.ExpectedScanned,
			apply.ScannedDelta, apply.TotalDelta, apply.EligibleDelta, apply.SuppressedDelta,
			apply.InvalidDelta, strings.TrimSpace(apply.PriceVersion), prior, next, source, items).Scan(&result)
	})
	if err != nil {
		return ErrUnavailable
	}
	switch result {
	case "applied", "replay":
		return nil
	case "cancelled":
		return expansion.ErrCancelled
	case "lease_lost":
		return expansion.ErrLeaseLost
	default:
		return ErrUnavailable
	}
}

func (repository *Repository) Finalize(ctx context.Context, finalize expansion.Finalize) error {
	if !repository.validLease(ctx, finalize.Lease) {
		return ErrInvalidConfig
	}
	manifest, err := decodeHash(finalize.ManifestHash)
	if err != nil {
		return ErrInvalidConfig
	}
	var result string
	err = repository.runner.WithinDeployment(ctx, scope(finalize.DeploymentID, finalize.ActorID, finalize.RequestID), func(tx transaction) error {
		return tx.QueryRow(ctx, `SELECT campaign.expander_finalize($1,$2,$3,$4,$5,$6,$7,$8)`,
			finalize.DeploymentID, finalize.ActorID, finalize.RequestID, finalize.SiteID,
			finalize.WorkerID, finalize.JobID, finalize.Epoch, manifest).Scan(&result)
	})
	if err != nil {
		return ErrUnavailable
	}
	switch result {
	case "finalized", "replay":
		return nil
	case "cancelled":
		return expansion.ErrCancelled
	case "lease_lost":
		return expansion.ErrLeaseLost
	default:
		return ErrUnavailable
	}
}

func (repository *Repository) validLease(ctx context.Context, lease expansion.Lease) bool {
	return repository != nil && repository.runner != nil && ctx != nil && ctx.Err() == nil &&
		lease.DeploymentID == repository.deploymentID && validUUID(lease.SiteID) && validUUID(lease.WorkerID) &&
		validUUID(lease.ActorID) && validUUID(lease.RequestID) && validUUID(lease.JobID) && lease.Epoch >= 1
}

func scope(deploymentID, actorID, requestID string) platformpostgres.Scope {
	return platformpostgres.Scope{DeploymentID: deploymentID, ActorID: actorID, RequestID: requestID}
}

func decodeHash(value string) ([]byte, error) {
	if len(value) != 64 || value != strings.ToLower(value) {
		return nil, ErrInvalidConfig
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != 32 {
		return nil, ErrInvalidConfig
	}
	return decoded, nil
}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return value[14] >= '1' && value[14] <= '8' && strings.ContainsRune("89ab", rune(value[19]))
}

var _ expansion.Repository = (*Repository)(nil)
