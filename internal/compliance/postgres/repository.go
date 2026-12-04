package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

var (
	ErrInvalidInput = errors.New("compliance postgres: invalid input")
	ErrNotFound     = errors.New("compliance postgres: not found")
	ErrConflict     = errors.New("compliance postgres: conflict")
	ErrForbidden    = errors.New("compliance postgres: forbidden")
	ErrInvalidState = errors.New("compliance postgres: invalid state")
	ErrRetryable    = errors.New("compliance postgres: retryable transaction")
	ErrUnavailable  = errors.New("compliance postgres: unavailable")
)

type Row interface{ Scan(...any) error }
type DBTX interface {
	QueryRow(context.Context, string, ...any) Row
}
type TenantTransactor interface {
	WithinTenantTx(context.Context, platformpostgres.Scope, func(DBTX) error) error
	WithinSerializableTenantTx(context.Context, platformpostgres.Scope, func(DBTX) error) error
}

type PoolTransactor struct{ Pool *platformpostgres.Pool }

func (adapter PoolTransactor) WithinTenantTx(ctx context.Context, scope platformpostgres.Scope, fn func(DBTX) error) error {
	if adapter.Pool == nil || fn == nil {
		return ErrUnavailable
	}
	return adapter.Pool.WithinTenantTx(ctx, scope, func(tx pgx.Tx) error { return fn(pgxDB{tx}) })
}

func (adapter PoolTransactor) WithinSerializableTenantTx(ctx context.Context, scope platformpostgres.Scope, fn func(DBTX) error) error {
	if adapter.Pool == nil || fn == nil {
		return ErrUnavailable
	}
	return adapter.Pool.WithinSerializableTenantTx(ctx, scope, func(tx pgx.Tx) error { return fn(pgxDB{tx}) })
}

type pgxDB struct{ pgx.Tx }

func (database pgxDB) QueryRow(ctx context.Context, query string, args ...any) Row {
	return database.Tx.QueryRow(ctx, query, args...)
}

type Repository struct{ transactions TenantTransactor }

func New(pool *platformpostgres.Pool) (*Repository, error) {
	return NewWithTransactor(PoolTransactor{Pool: pool})
}

func NewWithTransactor(transactions TenantTransactor) (*Repository, error) {
	if transactions == nil {
		return nil, ErrInvalidInput
	}
	return &Repository{transactions: transactions}, nil
}

type Consent struct {
	ID                string    `json:"id"`
	BrandID           string    `json:"brand_id"`
	ConsentType       string    `json:"consent_type"`
	Status            string    `json:"status"`
	ConsentOccurredAt time.Time `json:"consent_occurred_at"`
	ObservedAt        time.Time `json:"observed_at"`
	CacheExpiresAt    time.Time `json:"cache_expires_at"`
	Source            string    `json:"source"`
	Stale             bool      `json:"stale"`
}

type ApplyRET struct {
	BrandID        string
	RecipientToken [32]byte
	OccurredAt     time.Time
	ConsentID      string
	JobID          string
	EventID        string
	SuppressionID  string
	OutboxID       string
}

type RETResult struct {
	ID                      string    `json:"id"`
	BrandID                 string    `json:"brand_id"`
	Status                  string    `json:"status"`
	Source                  string    `json:"source"`
	OccurredAt              time.Time `json:"occurred_at"`
	CommittedAt             time.Time `json:"committed_at"`
	CancelledRecipientCount int       `json:"cancelled_recipient_count"`
	Replayed                bool      `json:"replayed"`
}

func (repository *Repository) GetConsent(
	ctx context.Context,
	scope platformpostgres.Scope,
	brandID string,
	recipientToken [32]byte,
) (Consent, error) {
	if repository == nil || !validScope(scope) || !validUUID(brandID) || zeroToken(recipientToken) {
		return Consent{}, ErrInvalidInput
	}
	var result Consent
	err := repository.call(ctx, scope, false,
		`SELECT compliance.control_get_consent($1,$2,$3,$4,$5,$6)`,
		[]any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, brandID, recipientToken[:]},
		&result)
	return result, err
}

func (repository *Repository) ApplyRET(ctx context.Context, scope platformpostgres.Scope, input ApplyRET) (RETResult, error) {
	if repository == nil || !validScope(scope) || !validUUID(input.BrandID) || zeroToken(input.RecipientToken) ||
		input.OccurredAt.IsZero() || !validUUID(input.ConsentID) || !validUUID(input.JobID) ||
		!validUUID(input.EventID) || !validUUID(input.SuppressionID) || !validUUID(input.OutboxID) {
		return RETResult{}, ErrInvalidInput
	}
	var result RETResult
	err := repository.call(ctx, scope, true,
		`SELECT compliance.control_apply_ret($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		[]any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID,
			input.BrandID, input.RecipientToken[:], input.OccurredAt.UTC(), input.ConsentID,
			input.JobID, input.EventID, input.SuppressionID, input.OutboxID}, &result)
	return result, err
}

func (repository *Repository) call(
	ctx context.Context,
	scope platformpostgres.Scope,
	serializable bool,
	query string,
	args []any,
	target any,
) error {
	var raw []byte
	fn := repository.transactions.WithinTenantTx
	if serializable {
		fn = repository.transactions.WithinSerializableTenantTx
	}
	err := fn(ctx, scope, func(database DBTX) error {
		return database.QueryRow(ctx, query, args...).Scan(&raw)
	})
	if err != nil {
		return classify(err)
	}
	if len(raw) == 0 || len(raw) > 64<<10 || json.Unmarshal(raw, target) != nil {
		return ErrUnavailable
	}
	return nil
}

func classify(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "P0002":
			return ErrNotFound
		case "22023":
			return ErrInvalidInput
		case "23505":
			return ErrConflict
		case "23514", "55000":
			return ErrInvalidState
		case "42501":
			return ErrForbidden
		case "40001", "40P01":
			return ErrRetryable
		}
	}
	if errors.Is(err, platformpostgres.ErrInvalidScope) {
		return ErrForbidden
	}
	return ErrUnavailable
}

func validScope(scope platformpostgres.Scope) bool {
	return validUUID(scope.DeploymentID) && validUUID(scope.TenantID) &&
		validUUID(scope.ActorID) && validUUID(scope.RequestID)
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

func zeroToken(value [32]byte) bool {
	var zero [32]byte
	return value == zero
}
