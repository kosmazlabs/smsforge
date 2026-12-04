// Package postgres implements the read-only public message query surface on
// top of transaction-local tenant/deployment context and FORCE RLS.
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

	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	DefaultPageSize = 50
	MaxPageSize     = 200
)

var (
	ErrInvalidInput  = errors.New("message query postgres: invalid input")
	ErrInvalidCursor = errors.New("message query postgres: invalid cursor")
	ErrNotFound      = errors.New("message query postgres: not found")
	ErrUnavailable   = errors.New("message query postgres: unavailable")
)

type Rows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}

type Row interface{ Scan(...any) error }

type DBTX interface {
	Query(context.Context, string, ...any) (Rows, error)
	QueryRow(context.Context, string, ...any) Row
}

type TenantTransactor interface {
	WithinTenantTx(context.Context, platformpostgres.Scope, func(DBTX) error) error
}

type poolTransactor struct{ pool *platformpostgres.Pool }

func (adapter poolTransactor) WithinTenantTx(
	ctx context.Context,
	scope platformpostgres.Scope,
	callback func(DBTX) error,
) error {
	if adapter.pool == nil || callback == nil {
		return ErrUnavailable
	}
	return adapter.pool.WithinTenantTx(ctx, scope, func(tx pgx.Tx) error {
		return callback(pgxDB{tx: tx})
	})
}

type pgxDB struct{ tx pgx.Tx }

func (database pgxDB) Query(ctx context.Context, query string, arguments ...any) (Rows, error) {
	return database.tx.Query(ctx, query, arguments...)
}

func (database pgxDB) QueryRow(ctx context.Context, query string, arguments ...any) Row {
	return database.tx.QueryRow(ctx, query, arguments...)
}

type Repository struct {
	transactions TenantTransactor
	cursors      cursorCodec
}

func New(pool *platformpostgres.Pool, cursorKey []byte) (*Repository, error) {
	return NewWithTransactor(poolTransactor{pool: pool}, cursorKey)
}

func NewWithTransactor(transactions TenantTransactor, cursorKey []byte) (*Repository, error) {
	if transactions == nil || len(cursorKey) < 32 {
		return nil, ErrInvalidInput
	}
	return &Repository{transactions: transactions, cursors: cursorCodec{key: append([]byte(nil), cursorKey...)}}, nil
}

type PageRequest struct {
	Limit  int
	Cursor string
	State  string
}

type Money struct {
	AmountMinor string `json:"amount_minor"`
	Currency    string `json:"currency"`
}

type Message struct {
	ID           string     `json:"id"`
	BatchID      *string    `json:"batch_id,omitempty"`
	HeaderID     *string    `json:"header_id,omitempty"`
	BrandID      *string    `json:"brand_id,omitempty"`
	MessageClass string     `json:"message_class"`
	Encoding     *string    `json:"encoding,omitempty"`
	EncodedUnits *int       `json:"encoded_units,omitempty"`
	Segments     *int       `json:"segments,omitempty"`
	State        string     `json:"state"`
	StateVersion int64      `json:"state_version"`
	RouteID      *string    `json:"route_id,omitempty"`
	ProviderID   *string    `json:"provider_id,omitempty"`
	Quote        *Money     `json:"quote,omitempty"`
	ScheduledAt  *time.Time `json:"scheduled_at,omitempty"`
	AcceptedAt   time.Time  `json:"accepted_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	TerminalAt   *time.Time `json:"terminal_at,omitempty"`
}

type MessagePage struct {
	Items      []Message `json:"items"`
	NextCursor string    `json:"next_cursor,omitempty"`
}

type Event struct {
	ID                 string     `json:"id"`
	MessageID          string     `json:"message_id"`
	FromState          *string    `json:"from_state,omitempty"`
	ToState            string     `json:"to_state"`
	StateVersion       int64      `json:"state_version"`
	ReasonCode         *string    `json:"reason_code,omitempty"`
	EventID            *string    `json:"event_id,omitempty"`
	ProviderOccurredAt *time.Time `json:"provider_occurred_at,omitempty"`
	OccurredAt         time.Time  `json:"occurred_at"`
}

type EventPage struct {
	Items      []Event `json:"items"`
	NextCursor string  `json:"next_cursor,omitempty"`
}

type BatchRecipient struct {
	Index      int       `json:"index"`
	Status     string    `json:"status"`
	MessageID  *string   `json:"message_id,omitempty"`
	ReasonCode *string   `json:"reason_code,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

type Batch struct {
	ID              string           `json:"id"`
	Endpoint        string           `json:"endpoint"`
	BrandID         string           `json:"brand_id"`
	HeaderID        string           `json:"header_id"`
	MessageClass    string           `json:"message_class"`
	DuplicatePolicy string           `json:"duplicate_policy"`
	TotalCount      int              `json:"total_count"`
	AcceptedCount   int              `json:"accepted_count"`
	RejectedCount   int              `json:"rejected_count"`
	TotalSegments   int64            `json:"total_segments"`
	Quote           Money            `json:"quote"`
	State           string           `json:"state"`
	CreatedAt       time.Time        `json:"created_at"`
	Recipients      []BatchRecipient `json:"recipients"`
}

func (repository *Repository) ListMessages(
	ctx context.Context,
	scope platformpostgres.Scope,
	page PageRequest,
) (MessagePage, error) {
	if repository == nil || !validScope(scope) || !validStateFilter(page.State) {
		return MessagePage{}, ErrInvalidInput
	}
	limit, cursor, err := repository.cursors.parse(page)
	if err != nil {
		return MessagePage{}, err
	}
	result := MessagePage{Items: make([]Message, 0, limit)}
	err = repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		query := `SELECT id, batch_id, sender_header_id, brand_id, message_class,
			encoding, encoded_units, segments, state, state_version,
			route_id, provider_id, quoted_amount_minor, quoted_currency, scheduled_at,
			accepted_at, updated_at, terminal_at
			FROM messaging.messages WHERE tenant_id = $1`
		arguments := []any{scope.TenantID}
		if page.State != "" {
			arguments = append(arguments, page.State)
			query += ` AND state = $2`
		}
		if cursor != nil {
			arguments = append(arguments, cursor.At, cursor.ID)
			query += ` AND (accepted_at, id) < ($` + integer(len(arguments)-1) + `, $` + integer(len(arguments)) + `)`
		}
		arguments = append(arguments, limit+1)
		query += ` ORDER BY accepted_at DESC, id DESC LIMIT $` + integer(len(arguments))
		rows, queryErr := database.Query(ctx, query, arguments...)
		if queryErr != nil {
			return queryErr
		}
		defer rows.Close()
		for rows.Next() {
			item, scanErr := scanMessage(rows)
			if scanErr != nil {
				return scanErr
			}
			result.Items = append(result.Items, item)
		}
		return rows.Err()
	})
	if err != nil {
		return MessagePage{}, classify(err)
	}
	if len(result.Items) > limit {
		result.Items = result.Items[:limit]
		last := result.Items[len(result.Items)-1]
		result.NextCursor = repository.cursors.encode(last.AcceptedAt, last.ID)
	}
	return result, nil
}

func (repository *Repository) GetMessage(
	ctx context.Context,
	scope platformpostgres.Scope,
	id string,
) (Message, error) {
	if repository == nil || !validScope(scope) || !validUUID(id) {
		return Message{}, ErrInvalidInput
	}
	var result Message
	err := repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		var scanErr error
		result, scanErr = scanMessage(database.QueryRow(ctx, `SELECT id, batch_id, sender_header_id,
			brand_id, message_class, encoding, encoded_units, segments, state, state_version,
			route_id, provider_id, quoted_amount_minor, quoted_currency,
			scheduled_at, accepted_at, updated_at, terminal_at
			FROM messaging.messages WHERE tenant_id = $1 AND id = $2`, scope.TenantID, id))
		return scanErr
	})
	if err != nil {
		return Message{}, classify(err)
	}
	return result, nil
}

func (repository *Repository) ListEvents(
	ctx context.Context,
	scope platformpostgres.Scope,
	messageID string,
	page PageRequest,
) (EventPage, error) {
	if repository == nil || !validScope(scope) || !validUUID(messageID) || page.State != "" {
		return EventPage{}, ErrInvalidInput
	}
	limit, cursor, err := repository.cursors.parse(page)
	if err != nil {
		return EventPage{}, err
	}
	result := EventPage{Items: make([]Event, 0, limit)}
	err = repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		query := `SELECT id, message_id, from_state, to_state, state_version, reason_code,
			event_id, provider_occurred_at, occurred_at FROM messaging.message_status_history
			WHERE tenant_id = $1 AND message_id = $2`
		arguments := []any{scope.TenantID, messageID}
		if cursor != nil {
			query += ` AND (occurred_at, id) < ($3, $4)`
			arguments = append(arguments, cursor.At, cursor.ID)
		}
		arguments = append(arguments, limit+1)
		query += ` ORDER BY occurred_at DESC, id DESC LIMIT $` + integer(len(arguments))
		rows, queryErr := database.Query(ctx, query, arguments...)
		if queryErr != nil {
			return queryErr
		}
		defer rows.Close()
		for rows.Next() {
			var item Event
			if scanErr := rows.Scan(&item.ID, &item.MessageID, &item.FromState, &item.ToState,
				&item.StateVersion, &item.ReasonCode, &item.EventID, &item.ProviderOccurredAt,
				&item.OccurredAt); scanErr != nil {
				return scanErr
			}
			result.Items = append(result.Items, item)
		}
		return rows.Err()
	})
	if err != nil {
		return EventPage{}, classify(err)
	}
	if len(result.Items) > limit {
		result.Items = result.Items[:limit]
		last := result.Items[len(result.Items)-1]
		result.NextCursor = repository.cursors.encode(last.OccurredAt, last.ID)
	}
	return result, nil
}

func (repository *Repository) GetBatch(
	ctx context.Context,
	scope platformpostgres.Scope,
	id string,
) (Batch, error) {
	if repository == nil || !validScope(scope) || !validUUID(id) {
		return Batch{}, ErrInvalidInput
	}
	var result Batch
	err := repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		var amount int64
		if scanErr := database.QueryRow(ctx, `SELECT id, endpoint, brand_id, sender_header_id,
			message_class, duplicate_policy, total_count, accepted_count, rejected_count,
			total_segments, quoted_amount_minor, quoted_currency, state, created_at
			FROM messaging.batches WHERE tenant_id = $1 AND id = $2`, scope.TenantID, id).Scan(
			&result.ID, &result.Endpoint, &result.BrandID, &result.HeaderID, &result.MessageClass,
			&result.DuplicatePolicy, &result.TotalCount, &result.AcceptedCount,
			&result.RejectedCount, &result.TotalSegments, &amount, &result.Quote.Currency,
			&result.State, &result.CreatedAt,
		); scanErr != nil {
			return scanErr
		}
		result.Quote.AmountMinor = integer64(amount)
		result.Recipients = make([]BatchRecipient, 0, result.TotalCount)
		rows, queryErr := database.Query(ctx, `SELECT position, outcome, message_id,
			reason_code, created_at FROM messaging.recipients
			WHERE tenant_id = $1 AND batch_id = $2 ORDER BY position ASC LIMIT 1001`, scope.TenantID, id)
		if queryErr != nil {
			return queryErr
		}
		defer rows.Close()
		for rows.Next() {
			var item BatchRecipient
			if scanErr := rows.Scan(&item.Index, &item.Status, &item.MessageID,
				&item.ReasonCode, &item.CreatedAt); scanErr != nil {
				return scanErr
			}
			result.Recipients = append(result.Recipients, item)
		}
		if rows.Err() != nil || len(result.Recipients) != result.TotalCount || len(result.Recipients) > 1000 {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return Batch{}, classify(err)
	}
	return result, nil
}

type scanner interface{ Scan(...any) error }

func scanMessage(row scanner) (Message, error) {
	var result Message
	var amount *int64
	var currency *string
	if err := row.Scan(&result.ID, &result.BatchID, &result.HeaderID, &result.BrandID,
		&result.MessageClass, &result.Encoding, &result.EncodedUnits, &result.Segments,
		&result.State, &result.StateVersion, &result.RouteID,
		&result.ProviderID, &amount, &currency, &result.ScheduledAt, &result.AcceptedAt,
		&result.UpdatedAt, &result.TerminalAt); err != nil {
		return Message{}, err
	}
	if (amount == nil) != (currency == nil) {
		return Message{}, ErrUnavailable
	}
	if amount != nil {
		result.Quote = &Money{AmountMinor: integer64(*amount), Currency: *currency}
	}
	return result, nil
}

type cursorValue struct {
	At time.Time `json:"at"`
	ID string    `json:"id"`
}

type cursorCodec struct{ key []byte }

func (codec cursorCodec) parse(page PageRequest) (int, *cursorValue, error) {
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
	if len(page.Cursor) < 65 || len(page.Cursor) > 512 {
		return 0, nil, ErrInvalidCursor
	}
	parts := strings.Split(page.Cursor, ".")
	if len(parts) != 2 || len(parts[1]) != 64 {
		return 0, nil, ErrInvalidCursor
	}
	signature, err := hex.DecodeString(parts[1])
	if err != nil {
		return 0, nil, ErrInvalidCursor
	}
	mac := hmac.New(sha256.New, codec.key)
	_, _ = mac.Write([]byte(parts[0]))
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return 0, nil, ErrInvalidCursor
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(payload) > 256 {
		return 0, nil, ErrInvalidCursor
	}
	var value cursorValue
	if json.Unmarshal(payload, &value) != nil || value.At.IsZero() || !validUUID(value.ID) {
		return 0, nil, ErrInvalidCursor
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

func classify(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if errors.Is(err, ErrInvalidInput) || errors.Is(err, ErrInvalidCursor) || errors.Is(err, ErrNotFound) {
		return err
	}
	return ErrUnavailable
}

func validScope(scope platformpostgres.Scope) bool {
	return validUUID(scope.DeploymentID) && validUUID(scope.TenantID) &&
		validUUID(scope.ActorID) && validUUID(scope.RequestID)
}

func validStateFilter(value string) bool {
	if value == "" {
		return true
	}
	for _, allowed := range []string{"ACCEPTED", "VALIDATED", "INVALID", "CLEARED", "BLOCKED",
		"QUOTED", "NO_ROUTE", "FUNDED", "INSUFFICIENT_BALANCE", "DISPATCH_READY",
		"CANCELLED", "REVOKED", "SUBMITTING", "RETRY_PENDING", "FAILED",
		"ACCEPTED_BY_PROVIDER", "DELIVERED", "UNDELIVERED", "EXPIRED",
		"REJECTED_BY_PROVIDER", "DLR_TIMEOUT"} {
		if value == allowed {
			return true
		}
	}
	return false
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

func integer(value int) string { return integer64(int64(value)) }

func integer64(value int64) string {
	if value == 0 {
		return "0"
	}
	negative := value < 0
	if negative {
		value = -value
	}
	var raw [20]byte
	position := len(raw)
	for value > 0 {
		position--
		raw[position] = byte('0' + value%10)
		value /= 10
	}
	if negative {
		position--
		raw[position] = '-'
	}
	return string(raw[position:])
}
