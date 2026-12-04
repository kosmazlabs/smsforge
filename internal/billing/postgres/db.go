// Package postgres exposes the bounded Phase 5 billing control-plane repository.
package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	DefaultPageSize = 50
	MaxPageSize     = 200
)

var (
	ErrInvalidInput  = errors.New("billing postgres: invalid input")
	ErrInvalidCursor = errors.New("billing postgres: invalid cursor")
	ErrNotFound      = errors.New("billing postgres: not found")
	ErrConflict      = errors.New("billing postgres: conflict")
	ErrForbidden     = errors.New("billing postgres: forbidden")
	ErrInvalidState  = errors.New("billing postgres: invalid state")
	ErrReference     = errors.New("billing postgres: invalid reference")
	ErrRetryable     = errors.New("billing postgres: retryable transaction")
	ErrUnavailable   = errors.New("billing postgres: unavailable")
)

type Row interface{ Scan(...any) error }

type DBTX interface {
	QueryRow(context.Context, string, ...any) Row
}

type TenantTransactor interface {
	WithinTenantTx(context.Context, platformpg.Scope, func(DBTX) error) error
	WithinSerializableTenantTx(context.Context, platformpg.Scope, func(DBTX) error) error
}

type PoolTransactor struct{ Pool *platformpg.Pool }

func (adapter PoolTransactor) WithinTenantTx(ctx context.Context, scope platformpg.Scope, fn func(DBTX) error) error {
	if adapter.Pool == nil || fn == nil {
		return ErrUnavailable
	}
	return adapter.Pool.WithinTenantTx(ctx, scope, func(tx pgx.Tx) error { return fn(pgxDB{tx}) })
}

func (adapter PoolTransactor) WithinSerializableTenantTx(ctx context.Context, scope platformpg.Scope, fn func(DBTX) error) error {
	if adapter.Pool == nil || fn == nil {
		return ErrUnavailable
	}
	return adapter.Pool.WithinSerializableTenantTx(ctx, scope, func(tx pgx.Tx) error { return fn(pgxDB{tx}) })
}

type pgxDB struct{ pgx.Tx }

func (database pgxDB) QueryRow(ctx context.Context, query string, args ...any) Row {
	return database.Tx.QueryRow(ctx, query, args...)
}

type PageRequest struct {
	Limit  int
	Cursor string
}

type cursorValue struct {
	Kind     string    `json:"kind"`
	TenantID string    `json:"tenant_id"`
	At       time.Time `json:"at"`
	ID       string    `json:"id"`
}

type cursorCodec struct{ key []byte }

func (codec cursorCodec) parse(page PageRequest, kind, tenantID string) (int, *cursorValue, error) {
	limit := page.Limit
	if limit == 0 {
		limit = DefaultPageSize
	}
	if limit < 1 || limit > MaxPageSize {
		return 0, nil, ErrInvalidInput
	}
	if page.Cursor == "" {
		return limit, nil, nil
	}
	value, err := codec.decode(page.Cursor)
	if err != nil || value.Kind != kind || value.TenantID != tenantID {
		return 0, nil, ErrInvalidCursor
	}
	return limit, &value, nil
}

func (codec cursorCodec) encode(kind, tenantID string, at time.Time, id string) string {
	payload, _ := json.Marshal(cursorValue{Kind: kind, TenantID: tenantID, At: at.UTC(), ID: id})
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, codec.key)
	_, _ = mac.Write([]byte(encoded))
	return encoded + "." + hex.EncodeToString(mac.Sum(nil))
}

func (codec cursorCodec) decode(raw string) (cursorValue, error) {
	if len(raw) < 65 || len(raw) > 768 {
		return cursorValue{}, ErrInvalidCursor
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 2 || len(parts[1]) != 64 {
		return cursorValue{}, ErrInvalidCursor
	}
	signature, err := hex.DecodeString(parts[1])
	if err != nil {
		return cursorValue{}, ErrInvalidCursor
	}
	mac := hmac.New(sha256.New, codec.key)
	_, _ = mac.Write([]byte(parts[0]))
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return cursorValue{}, ErrInvalidCursor
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(payload) > 512 {
		return cursorValue{}, ErrInvalidCursor
	}
	var value cursorValue
	if json.Unmarshal(payload, &value) != nil || value.At.IsZero() ||
		!validUUID(value.ID) || !validUUID(value.TenantID) || len(value.Kind) < 3 || len(value.Kind) > 40 {
		return cursorValue{}, ErrInvalidCursor
	}
	return value, nil
}

func classify(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var databaseError *pgconn.PgError
	if errors.As(err, &databaseError) {
		switch databaseError.Code {
		case "P0002":
			return ErrNotFound
		case "22023":
			return ErrInvalidInput
		case "23505":
			return ErrConflict
		case "23503":
			return ErrReference
		case "23514", "55000":
			return ErrInvalidState
		case "42501":
			return ErrForbidden
		case "40001", "40P01":
			return ErrRetryable
		}
	}
	if errors.Is(err, platformpg.ErrInvalidScope) {
		return ErrForbidden
	}
	return ErrUnavailable
}

func validScope(scope platformpg.Scope) bool {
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
