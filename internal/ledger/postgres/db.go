package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/kosmazlabs/smsforge/internal/ledger"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

var (
	ErrInvalidConfig = errors.New("ledger postgres: invalid configuration")
	ErrInvalidScope  = errors.New("ledger postgres: invalid request scope")
	ErrUnavailable   = errors.New("ledger postgres: unavailable")
)

type Row interface {
	Scan(...any) error
}

type DBTX interface {
	QueryRow(context.Context, string, ...any) Row
}

type TenantTransactor interface {
	WithinTenantTx(context.Context, platformpostgres.Scope, func(DBTX) error) error
}

type PoolTransactor struct {
	Pool *platformpostgres.Pool
}

func (adapter PoolTransactor) WithinTenantTx(
	ctx context.Context,
	scope platformpostgres.Scope,
	callback func(DBTX) error,
) error {
	if adapter.Pool == nil || callback == nil {
		return ErrUnavailable
	}
	return adapter.Pool.WithinTenantTx(ctx, scope, func(tx pgx.Tx) error {
		return callback(pgxDB{tx: tx})
	})
}

type pgxDB struct{ tx pgx.Tx }

func (database pgxDB) QueryRow(ctx context.Context, query string, arguments ...any) Row {
	return database.tx.QueryRow(ctx, query, arguments...)
}

func classify(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ledger.ErrInvalidInput) || errors.Is(err, ledger.ErrInsufficientFunds) ||
		errors.Is(err, ledger.ErrIdempotencyConflict) || errors.Is(err, ledger.ErrHoldClosed) ||
		errors.Is(err, ledger.ErrUnbalanced) || errors.Is(err, ErrUnavailable) {
		return err
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if errors.Is(err, platformpostgres.ErrInvalidScope) || errors.Is(err, ErrInvalidScope) {
		return ErrInvalidScope
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ledger.ErrInvalidInput
	}
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) {
		switch postgresError.Code {
		case "P0001":
			return ledger.ErrInsufficientFunds
		case "23505":
			return ledger.ErrIdempotencyConflict
		case "55000":
			return ledger.ErrHoldClosed
		case "22023", "22008", "23503", "23514":
			return ledger.ErrInvalidInput
		case "42501":
			return ErrInvalidScope
		}
	}
	return ErrUnavailable
}
