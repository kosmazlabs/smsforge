// Package postgres provides the durable Phase 2 HTTP idempotency boundary.
package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/kosmazlabs/smsforge/internal/controlapi/phase2"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	defaultTTL             = 24 * time.Hour
	defaultMaxEntries      = 100_000
	defaultFinalizeTimeout = 5 * time.Second
	maxResponseBytes       = 1 << 20
)

var errDatabase = errors.New("phase2 idempotency postgres: database unavailable")

type Config struct {
	TTL             time.Duration
	MaxEntries      int
	FinalizeTimeout time.Duration
}

type Row interface {
	Scan(...any) error
}

type DBTX interface {
	QueryRow(context.Context, string, ...any) Row
}

type TenantTransactor interface {
	WithinTenantTx(context.Context, platformpostgres.Scope, func(DBTX) error) error
}

type poolTransactor struct {
	pool *platformpostgres.Pool
}

func (adapter poolTransactor) WithinTenantTx(
	ctx context.Context,
	scope platformpostgres.Scope,
	callback func(DBTX) error,
) error {
	if adapter.pool == nil || callback == nil {
		return errDatabase
	}
	return adapter.pool.WithinTenantTx(ctx, scope, func(transaction pgx.Tx) error {
		return callback(pgxDatabase{transaction: transaction})
	})
}

type pgxDatabase struct {
	transaction pgx.Tx
}

func (database pgxDatabase) QueryRow(ctx context.Context, query string, arguments ...any) Row {
	return database.transaction.QueryRow(ctx, query, arguments...)
}

type Store struct {
	transactions    TenantTransactor
	ttlSeconds      int
	maxEntries      int
	finalizeTimeout time.Duration
}

func New(pool *platformpostgres.Pool, config Config) (*Store, error) {
	if pool == nil {
		return nil, phase2.ErrInvalidConfig
	}
	return NewWithTransactor(poolTransactor{pool: pool}, config)
}

func NewWithTransactor(transactions TenantTransactor, config Config) (*Store, error) {
	if config.TTL == 0 {
		config.TTL = defaultTTL
	}
	if config.MaxEntries == 0 {
		config.MaxEntries = defaultMaxEntries
	}
	if config.FinalizeTimeout == 0 {
		config.FinalizeTimeout = defaultFinalizeTimeout
	}
	if transactions == nil || config.TTL < time.Minute || config.TTL > 7*24*time.Hour ||
		config.TTL%time.Second != 0 || config.MaxEntries < 1 || config.MaxEntries > 1_000_000 ||
		config.FinalizeTimeout < 100*time.Millisecond || config.FinalizeTimeout > 30*time.Second {
		return nil, phase2.ErrInvalidConfig
	}
	return &Store{
		transactions: transactions, ttlSeconds: int(config.TTL / time.Second),
		maxEntries: config.MaxEntries, finalizeTimeout: config.FinalizeTimeout,
	}, nil
}

func (*Store) Durable() bool { return true }

func (store *Store) Execute(
	ctx context.Context,
	request phase2.IdempotencyRequest,
	operation func() (phase2.StoredResponse, error),
) (response phase2.StoredResponse, replayed bool, err error) {
	if store == nil || store.transactions == nil || ctx == nil || operation == nil ||
		!validRequest(request) {
		return phase2.StoredResponse{}, false, phase2.ErrInvalidRequest
	}

	decision, stored, claimErr := store.claim(ctx, request)
	if claimErr != nil {
		return phase2.StoredResponse{}, false, phase2.ErrIdempotencyCapacity
	}
	switch decision {
	case "replay":
		response, decodeErr := decodeStoredResponse(stored)
		if decodeErr != nil {
			return phase2.StoredResponse{}, false, phase2.ErrIdempotencyCapacity
		}
		return response, true, nil
	case "conflict":
		return phase2.StoredResponse{}, false, phase2.ErrIdempotencyConflict
	case "in_flight", "capacity":
		return phase2.StoredResponse{}, false, phase2.ErrIdempotencyCapacity
	case "claimed":
	default:
		return phase2.StoredResponse{}, false, phase2.ErrIdempotencyCapacity
	}

	defer func() {
		if recovered := recover(); recovered != nil {
			store.tryMarkUnknown(ctx, request)
			panic(recovered)
		}
	}()

	response, err = operation()
	if err != nil {
		store.tryMarkUnknown(ctx, request)
		return phase2.StoredResponse{}, false, err
	}
	headerPayload, validationErr := encodeStoredResponse(response)
	if validationErr != nil {
		store.tryMarkUnknown(ctx, request)
		return phase2.StoredResponse{}, false, phase2.ErrIdempotencyCapacity
	}
	if completeErr := store.complete(ctx, request, response, headerPayload); completeErr != nil {
		store.tryMarkUnknown(ctx, request)
		return phase2.StoredResponse{}, false, phase2.ErrIdempotencyCapacity
	}
	return cloneResponse(response), false, nil
}

type storedDatabaseResponse struct {
	status  *int32
	headers []byte
	body    []byte
}

func (store *Store) claim(
	ctx context.Context,
	request phase2.IdempotencyRequest,
) (string, storedDatabaseResponse, error) {
	var decision string
	var stored storedDatabaseResponse
	err := store.transactions.WithinTenantTx(ctx, scope(request), func(database DBTX) error {
		return database.QueryRow(ctx, `
			SELECT decision, stored_status, stored_headers, stored_body
			FROM platform.http_idempotency_claim(
				$1::uuid, $2::uuid, $3::uuid, $4::text, $5::text,
				$6::bytea, $7::integer, $8::integer
			)
		`, request.DeploymentID, request.TenantID, request.ActorID,
			request.Operation, request.Key, request.RequestHash[:],
			store.ttlSeconds, store.maxEntries,
		).Scan(&decision, &stored.status, &stored.headers, &stored.body)
	})
	if err != nil {
		return "", storedDatabaseResponse{}, errDatabase
	}
	return decision, stored, nil
}

func (store *Store) complete(
	ctx context.Context,
	request phase2.IdempotencyRequest,
	response phase2.StoredResponse,
	headerPayload []byte,
) error {
	finalizeContext, cancel := store.finalizeContext(ctx)
	defer cancel()
	var completed bool
	err := store.transactions.WithinTenantTx(finalizeContext, scope(request), func(database DBTX) error {
		return database.QueryRow(finalizeContext, `
			SELECT platform.http_idempotency_complete(
				$1::uuid, $2::uuid, $3::uuid, $4::text, $5::text,
				$6::bytea, $7::integer, $8::jsonb, $9::bytea, $10::integer
			)
		`, request.DeploymentID, request.TenantID, request.ActorID,
			request.Operation, request.Key, request.RequestHash[:], response.Status,
			headerPayload, response.Body, store.ttlSeconds,
		).Scan(&completed)
	})
	if err != nil || !completed {
		return errDatabase
	}
	return nil
}

func (store *Store) tryMarkUnknown(ctx context.Context, request phase2.IdempotencyRequest) {
	finalizeContext, cancel := store.finalizeContext(ctx)
	defer cancel()
	var transitioned bool
	_ = store.transactions.WithinTenantTx(finalizeContext, scope(request), func(database DBTX) error {
		return database.QueryRow(finalizeContext, `
			SELECT platform.http_idempotency_mark_unknown(
				$1::uuid, $2::uuid, $3::uuid, $4::text, $5::text, $6::bytea
			)
		`, request.DeploymentID, request.TenantID, request.ActorID,
			request.Operation, request.Key, request.RequestHash[:],
		).Scan(&transitioned)
	})
}

func (store *Store) finalizeContext(ctx context.Context) (context.Context, context.CancelFunc) {
	base := context.Background()
	if ctx != nil {
		base = context.WithoutCancel(ctx)
	}
	return context.WithTimeout(base, store.finalizeTimeout)
}

func scope(request phase2.IdempotencyRequest) platformpostgres.Scope {
	return platformpostgres.Scope{
		DeploymentID: request.DeploymentID,
		TenantID:     request.TenantID,
		ActorID:      request.ActorID,
	}
}

func encodeStoredResponse(response phase2.StoredResponse) ([]byte, error) {
	if response.Status < http.StatusOK || response.Status > 299 ||
		len(response.Body) > maxResponseBytes ||
		((response.Status == http.StatusNoContent || response.Status == http.StatusResetContent) &&
			len(response.Body) != 0) {
		return nil, phase2.ErrInvalidRequest
	}
	headers := make(map[string]string, 1)
	for name, values := range response.Header {
		if !strings.EqualFold(name, "Content-Type") || len(values) != 1 ||
			!validHeaderValue(values[0]) {
			return nil, phase2.ErrInvalidRequest
		}
		if _, exists := headers["content-type"]; exists {
			return nil, phase2.ErrInvalidRequest
		}
		headers["content-type"] = values[0]
	}
	payload, err := json.Marshal(headers)
	if err != nil || len(payload) > 4096 {
		return nil, phase2.ErrInvalidRequest
	}
	return payload, nil
}

func decodeStoredResponse(stored storedDatabaseResponse) (phase2.StoredResponse, error) {
	if stored.status == nil || *stored.status < http.StatusOK || *stored.status > 299 ||
		stored.headers == nil || stored.body == nil || len(stored.body) > maxResponseBytes ||
		((*stored.status == http.StatusNoContent || *stored.status == http.StatusResetContent) &&
			len(stored.body) != 0) {
		return phase2.StoredResponse{}, phase2.ErrInvalidRequest
	}
	var values map[string]string
	if err := json.Unmarshal(stored.headers, &values); err != nil || len(values) > 1 {
		return phase2.StoredResponse{}, phase2.ErrInvalidRequest
	}
	headers := make(http.Header, len(values))
	for name, value := range values {
		if name != "content-type" || !validHeaderValue(value) {
			return phase2.StoredResponse{}, phase2.ErrInvalidRequest
		}
		headers.Set("Content-Type", value)
	}
	return phase2.StoredResponse{
		Status: int(*stored.status), Header: headers, Body: append([]byte(nil), stored.body...),
	}, nil
}

func validHeaderValue(value string) bool {
	if len(value) < 1 || len(value) > 128 || strings.TrimSpace(value) != value {
		return false
	}
	for index := 0; index < len(value); index++ {
		if value[index] < 0x20 || value[index] == 0x7f {
			return false
		}
	}
	return true
}

func cloneResponse(response phase2.StoredResponse) phase2.StoredResponse {
	return phase2.StoredResponse{
		Status: response.Status, Header: response.Header.Clone(),
		Body: append([]byte(nil), response.Body...),
	}
}

func validRequest(request phase2.IdempotencyRequest) bool {
	return validUUID(request.DeploymentID) && validUUID(request.TenantID) &&
		validUUID(request.ActorID) && validOperation(request.Operation) &&
		validKey(request.Key)
}

func validOperation(value string) bool {
	if len(value) < 3 || len(value) > 128 || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for index := 1; index < len(value); index++ {
		character := value[index]
		if (character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("_.:-", rune(character)) {
			continue
		}
		return false
	}
	return true
}

func validKey(value string) bool {
	if len(value) < 16 || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("._:-", character) {
			continue
		}
		return false
	}
	return true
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
