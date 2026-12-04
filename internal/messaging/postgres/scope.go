// Package postgres implements durable messaging repositories on the platform
// transaction-scoped PostgreSQL pool. It never exposes a raw/global pgx pool.
package postgres

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"

	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

var (
	ErrInvalidConfig = errors.New("invalid messaging PostgreSQL configuration")
	ErrInvalidScope  = errors.New("invalid messaging PostgreSQL request scope")
	ErrCorruptRecord = errors.New("corrupt messaging PostgreSQL record")
	ErrUnavailable   = errors.New("messaging PostgreSQL unavailable")
	ErrLeaseLost     = errors.New("messaging outbox lease lost")
)

type Row interface {
	Scan(dest ...any) error
}

type Rows interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
	Close()
}

type transaction interface {
	QueryRow(context.Context, string, ...any) Row
	Query(context.Context, string, ...any) (Rows, error)
	Exec(context.Context, string, ...any) (int64, error)
}

type scopedRunner interface {
	WithinTenant(context.Context, platformpostgres.Scope, func(transaction) error) error
	WithinSerializableTenant(context.Context, platformpostgres.Scope, func(transaction) error) error
	WithinDeployment(context.Context, platformpostgres.Scope, func(transaction) error) error
}

type poolRunner struct{ pool *platformpostgres.Pool }

func (runner poolRunner) WithinTenant(ctx context.Context, scope platformpostgres.Scope, callback func(transaction) error) error {
	return runner.pool.WithinTenantTx(ctx, scope, func(tx pgx.Tx) error { return callback(pgxTransaction{tx}) })
}

func (runner poolRunner) WithinSerializableTenant(ctx context.Context, scope platformpostgres.Scope, callback func(transaction) error) error {
	return runner.pool.WithinSerializableTenantTx(ctx, scope, func(tx pgx.Tx) error { return callback(pgxTransaction{tx}) })
}

func (runner poolRunner) WithinDeployment(ctx context.Context, scope platformpostgres.Scope, callback func(transaction) error) error {
	return runner.pool.WithinDeploymentTx(ctx, scope, func(tx pgx.Tx) error { return callback(pgxTransaction{tx}) })
}

type pgxTransaction struct{ pgx.Tx }

func (tx pgxTransaction) QueryRow(ctx context.Context, query string, args ...any) Row {
	return tx.Tx.QueryRow(ctx, query, args...)
}

func (tx pgxTransaction) Query(ctx context.Context, query string, args ...any) (Rows, error) {
	return tx.Tx.Query(ctx, query, args...)
}

func (tx pgxTransaction) Exec(ctx context.Context, query string, args ...any) (int64, error) {
	tag, err := tx.Tx.Exec(ctx, query, args...)
	return tag.RowsAffected(), err
}

type RequestScope struct {
	TenantID  string
	ActorID   string
	RequestID string
}

type requestScopeKey struct{}

func WithRequestScope(ctx context.Context, scope RequestScope) (context.Context, error) {
	if ctx == nil || !validUUID(scope.TenantID) || !validUUID(scope.ActorID) || !validUUID(scope.RequestID) {
		return nil, ErrInvalidScope
	}
	return context.WithValue(ctx, requestScopeKey{}, scope), nil
}

func newRunner(pool *platformpostgres.Pool, deploymentID string) (scopedRunner, error) {
	if pool == nil || !validUUID(deploymentID) {
		return nil, ErrInvalidConfig
	}
	return poolRunner{pool}, nil
}

func tenantScope(ctx context.Context, deploymentID, expectedTenant string) (platformpostgres.Scope, error) {
	if ctx == nil || !validUUID(deploymentID) || !validUUID(expectedTenant) {
		return platformpostgres.Scope{}, ErrInvalidScope
	}
	metadata, ok := ctx.Value(requestScopeKey{}).(RequestScope)
	if !ok || metadata.TenantID != expectedTenant || !validUUID(metadata.ActorID) || !validUUID(metadata.RequestID) {
		return platformpostgres.Scope{}, ErrInvalidScope
	}
	return platformpostgres.Scope{DeploymentID: deploymentID, TenantID: expectedTenant, ActorID: metadata.ActorID, RequestID: metadata.RequestID}, nil
}

func deploymentScope(ctx context.Context, deploymentID string) (platformpostgres.Scope, error) {
	if ctx == nil || !validUUID(deploymentID) {
		return platformpostgres.Scope{}, ErrInvalidScope
	}
	metadata, _ := ctx.Value(requestScopeKey{}).(RequestScope)
	if metadata.TenantID != "" || (metadata.ActorID != "" && !validUUID(metadata.ActorID)) || (metadata.RequestID != "" && !validUUID(metadata.RequestID)) {
		return platformpostgres.Scope{}, ErrInvalidScope
	}
	return platformpostgres.Scope{DeploymentID: deploymentID, ActorID: metadata.ActorID, RequestID: metadata.RequestID}, nil
}

func mapError(err error) error {
	if err == nil || errors.Is(err, ErrInvalidScope) || errors.Is(err, ErrInvalidConfig) ||
		errors.Is(err, ErrLeaseLost) || errors.Is(err, ErrCorruptRecord) {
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
