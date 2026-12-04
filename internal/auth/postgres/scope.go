// Package postgres implements the Auth persistence ports on top of the
// transaction-scoped platform PostgreSQL pool.  It never exposes the underlying
// pgx pool and calls only the bounded iam.control_* repository functions.
package postgres

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"

	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

var (
	ErrInvalidConfig = errors.New("invalid Auth PostgreSQL configuration")
	ErrInvalidScope  = errors.New("invalid Auth PostgreSQL request scope")
	ErrNotFound      = errors.New("Auth PostgreSQL record not found")
	ErrUnavailable   = errors.New("Auth PostgreSQL unavailable")
)

type Row interface {
	Scan(dest ...any) error
}

type transaction interface {
	QueryRow(ctx context.Context, sql string, args ...any) Row
}

type scopedRunner interface {
	WithinDeployment(ctx context.Context, scope platformpostgres.Scope, callback func(transaction) error) error
}

type poolRunner struct {
	pool *platformpostgres.Pool
}

func (runner poolRunner) WithinDeployment(
	ctx context.Context,
	scope platformpostgres.Scope,
	callback func(transaction) error,
) error {
	return runner.pool.WithinDeploymentTx(ctx, scope, func(tx pgx.Tx) error {
		return callback(pgxTransaction{tx: tx})
	})
}

type pgxTransaction struct {
	tx pgx.Tx
}

func (tx pgxTransaction) QueryRow(ctx context.Context, sql string, args ...any) Row {
	return tx.tx.QueryRow(ctx, sql, args...)
}

func (tx pgxTransaction) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return tx.tx.Query(ctx, sql, args...)
}

// RequestScope carries only server-verified request metadata.  ActorID is never
// populated from JWT tenant/app metadata or an untrusted tenant header.
type RequestScope struct {
	ActorID   string
	RequestID string
}

type requestScopeKey struct{}

// WithRequestScope binds verified actor/request identifiers to repository work.
// Both identifiers use canonical lowercase UUID text so the platform Pool can
// reject malformed transaction context before opening a transaction.
func WithRequestScope(ctx context.Context, scope RequestScope) (context.Context, error) {
	if ctx == nil || (scope.ActorID != "" && !validUUID(scope.ActorID)) ||
		(scope.RequestID != "" && !validUUID(scope.RequestID)) {
		return nil, ErrInvalidScope
	}
	return context.WithValue(ctx, requestScopeKey{}, scope), nil
}

func newRunner(pool *platformpostgres.Pool, deploymentID string) (scopedRunner, error) {
	if pool == nil || !validUUID(deploymentID) {
		return nil, ErrInvalidConfig
	}
	return poolRunner{pool: pool}, nil
}

func transactionScope(
	ctx context.Context,
	deploymentID string,
	fallbackActor string,
	requireActor bool,
) (platformpostgres.Scope, error) {
	if ctx == nil || !validUUID(deploymentID) {
		return platformpostgres.Scope{}, ErrInvalidScope
	}
	metadata, _ := ctx.Value(requestScopeKey{}).(RequestScope)
	actorID := metadata.ActorID
	if actorID == "" {
		actorID = fallbackActor
	} else if fallbackActor != "" && actorID != fallbackActor {
		return platformpostgres.Scope{}, ErrInvalidScope
	}
	if requireActor && !validUUID(actorID) {
		return platformpostgres.Scope{}, ErrInvalidScope
	}
	if actorID != "" && !validUUID(actorID) {
		return platformpostgres.Scope{}, ErrInvalidScope
	}
	if metadata.RequestID != "" && !validUUID(metadata.RequestID) {
		return platformpostgres.Scope{}, ErrInvalidScope
	}
	return platformpostgres.Scope{
		DeploymentID: deploymentID,
		ActorID:      actorID,
		RequestID:    metadata.RequestID,
	}, nil
}

func mapStoreError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if errors.Is(err, ErrInvalidScope) || errors.Is(err, ErrInvalidConfig) {
		return err
	}
	return ErrUnavailable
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
