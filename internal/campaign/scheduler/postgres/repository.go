// Package postgres implements the campaign scheduler's single deployment-wide
// claim RPC. The runtime role has no direct campaign or outbox table grants.
package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/kosmazlabs/smsforge/internal/campaign/scheduler"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

var (
	ErrInvalidConfig = errors.New("campaign scheduler postgres: invalid configuration")
	ErrUnavailable   = errors.New("campaign scheduler postgres: unavailable")
)

type row interface{ Scan(...any) error }
type transaction interface {
	QueryRow(context.Context, string, ...any) row
}
type runner interface {
	WithinDeployment(context.Context, platformpostgres.Scope, func(transaction) error) error
}

type poolRunner struct{ pool *platformpostgres.Pool }

func (adapter poolRunner) WithinDeployment(
	ctx context.Context,
	scope platformpostgres.Scope,
	callback func(transaction) error,
) error {
	return adapter.pool.WithinDeploymentTx(ctx, scope, func(tx pgx.Tx) error {
		return callback(pgxTransaction{Tx: tx})
	})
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

func (repository *Repository) ClaimDue(ctx context.Context, claim scheduler.Claim) ([]scheduler.RunRequest, error) {
	if repository == nil || repository.runner == nil || ctx == nil || ctx.Err() != nil ||
		claim.DeploymentID != repository.deploymentID || !validUUID(claim.SiteID) ||
		!validUUID(claim.ActorID) || !validUUID(claim.RequestID) || claim.Epoch < 1 ||
		claim.Limit < 1 || claim.Limit > 100 {
		return nil, ErrInvalidConfig
	}
	var raw []byte
	err := repository.runner.WithinDeployment(ctx, platformpostgres.Scope{
		DeploymentID: repository.deploymentID, ActorID: claim.ActorID, RequestID: claim.RequestID,
	}, func(tx transaction) error {
		return tx.QueryRow(ctx, `
			SELECT campaign.scheduler_claim_due($1,$2,$3,$4,$5,$6)
		`, claim.DeploymentID, claim.ActorID, claim.RequestID, claim.SiteID, claim.Epoch, claim.Limit).Scan(&raw)
	})
	if err != nil || len(raw) < 2 || len(raw) > 512<<10 {
		return nil, ErrUnavailable
	}
	var result []scheduler.RunRequest
	if json.Unmarshal(raw, &result) != nil || len(result) > claim.Limit {
		return nil, ErrUnavailable
	}
	return result, nil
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

var _ scheduler.Repository = (*Repository)(nil)
