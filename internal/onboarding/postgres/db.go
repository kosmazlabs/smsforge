package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	DefaultPageSize = 50
	MaxPageSize     = 200
)

var (
	ErrInvalidInput  = errors.New("onboarding postgres: invalid input")
	ErrInvalidCursor = errors.New("onboarding postgres: invalid cursor")
	ErrNotFound      = errors.New("onboarding postgres: not found")
	ErrConflict      = errors.New("onboarding postgres: conflict")
	ErrForbidden     = errors.New("onboarding postgres: forbidden")
	ErrInvalidState  = errors.New("onboarding postgres: invalid state")
	ErrReference     = errors.New("onboarding postgres: invalid reference")
	ErrRetryable     = errors.New("onboarding postgres: retryable transaction")
	ErrUnavailable   = errors.New("onboarding postgres: unavailable")
)

type Row interface {
	Scan(...any) error
}

type Rows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}

type DBTX interface {
	Exec(context.Context, string, ...any) (int64, error)
	Query(context.Context, string, ...any) (Rows, error)
	QueryRow(context.Context, string, ...any) Row
}

type TenantTransactor interface {
	WithinTenantTx(context.Context, platformpostgres.Scope, func(DBTX) error) error
	WithinSerializableTenantTx(context.Context, platformpostgres.Scope, func(DBTX) error) error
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

func (adapter PoolTransactor) WithinSerializableTenantTx(
	ctx context.Context,
	scope platformpostgres.Scope,
	callback func(DBTX) error,
) error {
	if adapter.Pool == nil || callback == nil {
		return ErrUnavailable
	}
	return adapter.Pool.WithinSerializableTenantTx(ctx, scope, func(tx pgx.Tx) error {
		return callback(pgxDB{tx: tx})
	})
}

type pgxDB struct {
	tx pgx.Tx
}

func (database pgxDB) Exec(ctx context.Context, sql string, arguments ...any) (int64, error) {
	tag, err := database.tx.Exec(ctx, sql, arguments...)
	return tag.RowsAffected(), err
}

func (database pgxDB) Query(ctx context.Context, sql string, arguments ...any) (Rows, error) {
	return database.tx.Query(ctx, sql, arguments...)
}

func (database pgxDB) QueryRow(ctx context.Context, sql string, arguments ...any) Row {
	return database.tx.QueryRow(ctx, sql, arguments...)
}

type Repository struct {
	transactions TenantTransactor
	cursors      cursorCodec
}

func New(pool *platformpostgres.Pool, cursorKey []byte) (*Repository, error) {
	return NewWithTransactor(PoolTransactor{Pool: pool}, cursorKey)
}

func NewWithTransactor(transactions TenantTransactor, cursorKey []byte) (*Repository, error) {
	if transactions == nil || len(cursorKey) < 32 {
		return nil, ErrInvalidInput
	}
	return &Repository{
		transactions: transactions,
		cursors:      cursorCodec{key: append([]byte(nil), cursorKey...)},
	}, nil
}

type PageRequest struct {
	Limit  int
	Cursor string
}

type cursorValue struct {
	At time.Time `json:"at"`
	ID string    `json:"id"`
}

type cursorCodec struct {
	key []byte
}

func (codec cursorCodec) parsePage(page PageRequest) (int, *cursorValue, error) {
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
	if err != nil {
		return 0, nil, err
	}
	return limit, &value, nil
}

func (codec cursorCodec) encode(at time.Time, id string) string {
	payload, _ := json.Marshal(cursorValue{At: at.UTC(), ID: id})
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, codec.key)
	_, _ = mac.Write([]byte(encoded))
	return encoded + "." + hex.EncodeToString(mac.Sum(nil))
}

func (codec cursorCodec) decode(raw string) (cursorValue, error) {
	if len(raw) < 65 || len(raw) > 512 {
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
	if err != nil || len(payload) > 256 {
		return cursorValue{}, ErrInvalidCursor
	}
	var value cursorValue
	if err := json.Unmarshal(payload, &value); err != nil ||
		value.At.IsZero() || !validUUID(value.ID) {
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
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) {
		switch postgresError.Code {
		case "23505":
			return ErrConflict
		case "40001", "40P01":
			return ErrRetryable
		case "42501":
			return ErrForbidden
		case "23514":
			return ErrInvalidState
		case "23503":
			return ErrReference
		}
	}
	if errors.Is(err, platformpostgres.ErrInvalidScope) {
		return ErrForbidden
	}
	return ErrUnavailable
}

var reasonCodePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{1,62}$`)

var allowedServices = map[string]struct{}{
	"sms": {}, "otp": {}, "api": {}, "smpp": {}, "reseller": {},
}

var allowedDocumentTypes = map[string]struct{}{
	"trade_registry": {}, "tax_certificate": {}, "signature_circular": {},
	"authority_document": {}, "kep_evidence": {}, "contract": {}, "other": {},
}

func validServices(services []string) bool {
	if len(services) < 1 || len(services) > len(allowedServices) {
		return false
	}
	seen := make(map[string]struct{}, len(services))
	for _, service := range services {
		if _, ok := allowedServices[service]; !ok || len(service) > 16 {
			return false
		}
		if _, duplicate := seen[service]; duplicate {
			return false
		}
		seen[service] = struct{}{}
	}
	return true
}

func nonzeroHash(value [32]byte) bool {
	var zero [32]byte
	return value != zero
}

func validDNSName(value string) bool {
	if len(value) < 3 || len(value) > 253 || strings.HasPrefix(value, ".") ||
		strings.HasSuffix(value, ".") {
		return false
	}
	labels := strings.Split(value, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) < 1 || len(label) > 63 ||
			!asciiAlphaNumeric(label[0]) || !asciiAlphaNumeric(label[len(label)-1]) {
			return false
		}
		for index := range label {
			character := label[index]
			if !asciiAlphaNumeric(character) && character != '-' {
				return false
			}
		}
	}
	return true
}

func asciiAlphaNumeric(character byte) bool {
	return (character >= 'a' && character <= 'z') ||
		(character >= '0' && character <= '9')
}

func validReadScope(scope platformpostgres.Scope) bool {
	return validUUID(scope.DeploymentID) && validUUID(scope.TenantID) &&
		(scope.ActorID == "" || validUUID(scope.ActorID)) &&
		(scope.RequestID == "" || validUUID(scope.RequestID))
}

func validActorScope(scope platformpostgres.Scope) bool {
	return validReadScope(scope) && validUUID(scope.ActorID) && validUUID(scope.RequestID)
}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' ||
		value[18] != '-' || value[23] != '-' {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !((character >= '0' && character <= '9') ||
			(character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return value[14] >= '1' && value[14] <= '8' &&
		strings.ContainsRune("89ab", rune(value[19]))
}
