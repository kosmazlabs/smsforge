// Package postgres exposes bounded, tenant-scoped PostgreSQL reporting and
// export RPCs. PostgreSQL remains the source of truth for financial reports.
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
	ErrInvalidInput  = errors.New("reporting postgres: invalid input")
	ErrInvalidCursor = errors.New("reporting postgres: invalid cursor")
	ErrNotFound      = errors.New("reporting postgres: not found")
	ErrConflict      = errors.New("reporting postgres: conflict")
	ErrForbidden     = errors.New("reporting postgres: forbidden")
	ErrRetryable     = errors.New("reporting postgres: retryable transaction")
	ErrUnavailable   = errors.New("reporting postgres: unavailable")
)

type Row interface{ Scan(...any) error }
type DBTX interface {
	QueryRow(context.Context, string, ...any) Row
}
type TenantTransactor interface {
	WithinTenantTx(context.Context, platformpg.Scope, func(DBTX) error) error
	WithinSerializableTenantTx(context.Context, platformpg.Scope, func(DBTX) error) error
}

type poolTransactor struct{ pool *platformpg.Pool }
type pgxDB struct{ pgx.Tx }

func (database pgxDB) QueryRow(ctx context.Context, query string, args ...any) Row {
	return database.Tx.QueryRow(ctx, query, args...)
}
func (adapter poolTransactor) WithinTenantTx(ctx context.Context, scope platformpg.Scope, fn func(DBTX) error) error {
	if adapter.pool == nil || fn == nil {
		return ErrUnavailable
	}
	return adapter.pool.WithinTenantTx(ctx, scope, func(tx pgx.Tx) error { return fn(pgxDB{tx}) })
}
func (adapter poolTransactor) WithinSerializableTenantTx(ctx context.Context, scope platformpg.Scope, fn func(DBTX) error) error {
	if adapter.pool == nil || fn == nil {
		return ErrUnavailable
	}
	return adapter.pool.WithinSerializableTenantTx(ctx, scope, func(tx pgx.Tx) error { return fn(pgxDB{tx}) })
}

type Repository struct {
	transactions TenantTransactor
	cursorKey    []byte
}

func New(pool *platformpg.Pool, cursorKey []byte) (*Repository, error) {
	return NewWithTransactor(poolTransactor{pool: pool}, cursorKey)
}

func NewWithTransactor(transactions TenantTransactor, cursorKey []byte) (*Repository, error) {
	if transactions == nil || len(cursorKey) < 32 {
		return nil, ErrInvalidInput
	}
	return &Repository{transactions: transactions, cursorKey: append([]byte(nil), cursorKey...)}, nil
}

type PageRequest struct {
	Limit  int
	Cursor string
}
type ExportPage struct {
	Items      []json.RawMessage `json:"items"`
	NextCursor string            `json:"next_cursor,omitempty"`
}
type ExportInput struct {
	ID, ReportCode, Format, IdempotencyKey, Reason string
	Filters                                        json.RawMessage
	At                                             time.Time
}

func (repository *Repository) Report(ctx context.Context, scope platformpg.Scope, code string, from, until time.Time) (json.RawMessage, error) {
	if !oneOf(code, "delivery", "latency", "cost", "compliance") || from.IsZero() || !until.After(from) || until.Sub(from) > 366*24*time.Hour {
		return nil, ErrInvalidInput
	}
	return repository.query(ctx, scope, false, `SELECT reporting.control_report($1,$2,$3,$4,$5,$6,$7)`,
		scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, code, from, until)
}

func (repository *Repository) Enqueue(ctx context.Context, scope platformpg.Scope, input ExportInput) (json.RawMessage, error) {
	input.IdempotencyKey, input.Reason = strings.TrimSpace(input.IdempotencyKey), strings.TrimSpace(input.Reason)
	if !validUUID(input.ID) || !oneOf(input.ReportCode, "delivery", "latency", "cost", "compliance") ||
		!oneOf(input.Format, "csv", "xlsx", "pdf", "parquet") || !validJSONObject(input.Filters, 16<<10) ||
		len(input.IdempotencyKey) < 1 || len(input.IdempotencyKey) > 120 || !safeReason(input.Reason) || input.At.IsZero() {
		return nil, ErrInvalidInput
	}
	return repository.query(ctx, scope, true, `SELECT reporting.control_enqueue_export($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, input.ID, input.ReportCode,
		input.Format, input.Filters, input.IdempotencyKey, input.Reason, input.At)
}

func (repository *Repository) Exports(ctx context.Context, scope platformpg.Scope, page PageRequest, status, reportCode string) (ExportPage, error) {
	if status != "" && !oneOf(status, "pending", "running", "completed", "failed", "cancelled") {
		return ExportPage{}, ErrInvalidInput
	}
	if reportCode != "" && !oneOf(reportCode, "delivery", "latency", "cost", "compliance") {
		return ExportPage{}, ErrInvalidInput
	}
	limit, cursorAt, cursorID, err := repository.parseCursor(page, scope.TenantID)
	if err != nil {
		return ExportPage{}, err
	}
	raw, err := repository.query(ctx, scope, false, `SELECT reporting.control_list_exports($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, cursorAt, cursorID, limit+1, nullable(status), nullable(reportCode))
	if err != nil {
		return ExportPage{}, err
	}
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil {
		return ExportPage{}, ErrUnavailable
	}
	result := ExportPage{Items: items}
	if len(result.Items) > limit {
		result.Items = result.Items[:limit]
		var marker struct {
			ID          string    `json:"id"`
			RequestedAt time.Time `json:"requested_at"`
		}
		if json.Unmarshal(result.Items[len(result.Items)-1], &marker) != nil || !validUUID(marker.ID) || marker.RequestedAt.IsZero() {
			return ExportPage{}, ErrUnavailable
		}
		result.NextCursor = repository.encodeCursor(scope.TenantID, marker.RequestedAt, marker.ID)
	}
	return result, nil
}

func (repository *Repository) Export(ctx context.Context, scope platformpg.Scope, id string) (json.RawMessage, error) {
	if !validUUID(id) {
		return nil, ErrInvalidInput
	}
	return repository.query(ctx, scope, false, `SELECT reporting.control_get_export($1,$2,$3,$4,$5)`,
		scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, id)
}

func (repository *Repository) query(ctx context.Context, scope platformpg.Scope, mutation bool, query string, arguments ...any) (json.RawMessage, error) {
	if repository == nil || ctx == nil || !validScope(scope) {
		return nil, ErrInvalidInput
	}
	attempts := 1
	if mutation {
		attempts = 3
	}
	for attempt := 0; attempt < attempts; attempt++ {
		var payload []byte
		callback := func(database DBTX) error { return database.QueryRow(ctx, query, arguments...).Scan(&payload) }
		var err error
		if mutation {
			err = repository.transactions.WithinSerializableTenantTx(ctx, scope, callback)
		} else {
			err = repository.transactions.WithinTenantTx(ctx, scope, callback)
		}
		classified := classify(err)
		if errors.Is(classified, ErrRetryable) && attempt+1 < attempts {
			continue
		}
		if classified != nil {
			return nil, classified
		}
		if len(payload) == 0 || len(payload) > 2<<20 || !json.Valid(payload) {
			return nil, ErrUnavailable
		}
		return append(json.RawMessage(nil), payload...), nil
	}
	return nil, ErrRetryable
}

func (repository *Repository) parseCursor(page PageRequest, tenantID string) (int, any, any, error) {
	limit := page.Limit
	if limit == 0 {
		limit = DefaultPageSize
	}
	if limit < 1 || limit > MaxPageSize {
		return 0, nil, nil, ErrInvalidInput
	}
	if page.Cursor == "" {
		return limit, nil, nil, nil
	}
	if len(page.Cursor) < 65 || len(page.Cursor) > 768 {
		return 0, nil, nil, ErrInvalidCursor
	}
	parts := strings.Split(page.Cursor, ".")
	if len(parts) != 2 || len(parts[1]) != 64 {
		return 0, nil, nil, ErrInvalidCursor
	}
	signature, err := hex.DecodeString(parts[1])
	if err != nil {
		return 0, nil, nil, ErrInvalidCursor
	}
	mac := hmac.New(sha256.New, repository.cursorKey)
	_, _ = mac.Write([]byte(parts[0]))
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return 0, nil, nil, ErrInvalidCursor
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(payload) > 512 {
		return 0, nil, nil, ErrInvalidCursor
	}
	var value struct {
		TenantID string    `json:"tenant_id"`
		At       time.Time `json:"at"`
		ID       string    `json:"id"`
	}
	if json.Unmarshal(payload, &value) != nil || value.TenantID != tenantID || value.At.IsZero() || !validUUID(value.ID) {
		return 0, nil, nil, ErrInvalidCursor
	}
	return limit, value.At, value.ID, nil
}

func (repository *Repository) encodeCursor(tenantID string, at time.Time, id string) string {
	payload, _ := json.Marshal(struct {
		TenantID string    `json:"tenant_id"`
		At       time.Time `json:"at"`
		ID       string    `json:"id"`
	}{tenantID, at.UTC(), id})
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, repository.cursorKey)
	_, _ = mac.Write([]byte(encoded))
	return encoded + "." + hex.EncodeToString(mac.Sum(nil))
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
	return validUUID(scope.DeploymentID) && validUUID(scope.TenantID) && validUUID(scope.ActorID) && validUUID(scope.RequestID)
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
func oneOf(value string, allowed ...string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}
func safeReason(value string) bool {
	if len(value) < 2 || len(value) > 63 || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for _, character := range value {
		if !((character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '_') {
			return false
		}
	}
	return true
}
func validJSONObject(raw json.RawMessage, maximum int) bool {
	if len(raw) < 2 || len(raw) > maximum || !json.Valid(raw) {
		return false
	}
	var value map[string]json.RawMessage
	return json.Unmarshal(raw, &value) == nil
}
func nullable(value string) any {
	if value == "" {
		return nil
	}
	return value
}
