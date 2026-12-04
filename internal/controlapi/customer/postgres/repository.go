// Package postgres implements customer workspace persistence using only the
// bounded customer-control RPCs installed by the separately reviewed database
// migration. The runtime role receives no direct table grants.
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

	"github.com/kosmazlabs/smsforge/internal/controlapi/customer"
	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

type Repository struct {
	pool         *platformpg.Pool
	deploymentID string
	cursors      cursorCodec
}

func New(pool *platformpg.Pool, deploymentID string, cursorKey []byte) (*Repository, error) {
	if pool == nil || !validUUID(deploymentID) || len(cursorKey) < 32 {
		return nil, customer.ErrInvalidConfig
	}
	return &Repository{
		pool: pool, deploymentID: deploymentID,
		cursors: cursorCodec{key: append([]byte(nil), cursorKey...)},
	}, nil
}

func (repository *Repository) Inbound(
	ctx context.Context,
	scope platformpg.Scope,
	page customer.PageRequest,
) (json.RawMessage, error) {
	return repository.page(ctx, scope, page, "inbound", "received_at", `
		SELECT messaging.control_customer_inbound_v1($1,$2,$3,$4,$5,$6,$7)
	`)
}

func (repository *Repository) AuditEvidence(
	ctx context.Context,
	scope platformpg.Scope,
	page customer.PageRequest,
) (json.RawMessage, error) {
	return repository.page(ctx, scope, page, "audit_evidence", "generated_at", `
		SELECT audit.control_customer_evidence_v1($1,$2,$3,$4,$5,$6,$7)
	`)
}

func (repository *Repository) ESignSessions(
	ctx context.Context,
	scope platformpg.Scope,
	page customer.PageRequest,
) (json.RawMessage, error) {
	return repository.page(ctx, scope, page, "esign_sessions", "verified_at", `
		SELECT iam.control_customer_esign_sessions_v1($1,$2,$3,$4,$5,$6,$7)
	`)
}

func (repository *Repository) Team(
	ctx context.Context,
	scope platformpg.Scope,
	page customer.PageRequest,
) (json.RawMessage, error) {
	return repository.page(ctx, scope, page, "team", "created_at", `
		SELECT iam.control_customer_team_v1($1,$2,$3,$4,$5,$6,$7)
	`)
}

func (repository *Repository) Company(ctx context.Context, scope platformpg.Scope) (json.RawMessage, error) {
	return repository.projection(ctx, scope, "company", `
		SELECT platform.control_customer_company_v1($1,$2,$3,$4)
	`)
}

func (repository *Repository) OTPConfig(ctx context.Context, scope platformpg.Scope) (json.RawMessage, error) {
	return repository.projection(ctx, scope, "otp_config", `
		SELECT messaging.control_customer_otp_policy_v1($1,$2,$3,$4)
	`)
}

func (repository *Repository) OTPMetrics(ctx context.Context, scope platformpg.Scope) (json.RawMessage, error) {
	return repository.projection(ctx, scope, "otp_metrics", `
		SELECT messaging.control_customer_otp_metrics_v1($1,$2,$3,$4)
	`)
}

func (repository *Repository) Integrations(ctx context.Context, scope platformpg.Scope) (json.RawMessage, error) {
	return repository.projection(ctx, scope, "integrations", `
		SELECT platform.control_customer_integrations_v1($1,$2,$3,$4)
	`)
}

func (repository *Repository) UpdateCompany(
	ctx context.Context,
	mutation customer.Mutation,
	input customer.CompanyUpdate,
) (json.RawMessage, error) {
	if !repository.validMutation(ctx, mutation) || input.ExpectedUpdatedAt.IsZero() ||
		len(input.Timezone) < 3 || len(input.Timezone) > 64 || !validClock(input.QuietStart) ||
		!validClock(input.QuietEnd) || input.QuietStart == input.QuietEnd ||
		(input.Locale != "tr-TR" && input.Locale != "en-US") {
		return nil, customer.ErrInvalidRequest
	}
	return repository.mutation(ctx, mutation, "company", `
		SELECT platform.control_customer_company_update_v1(
			$1,$2,$3,$4,$5,$6,$7,$8,$9::time,$10::time,$11,$12
		)
	`, input.ExpectedUpdatedAt.UTC(), input.Timezone, input.QuietStart, input.QuietEnd,
		input.DefaultTransliteration, input.Locale)
}

func (repository *Repository) UpdateOTPConfig(
	ctx context.Context,
	mutation customer.Mutation,
	input customer.OTPConfigUpdate,
) (json.RawMessage, error) {
	if !repository.validMutation(ctx, mutation) || input.ExpectedVersion < 1 ||
		(input.CodeLength != 6 && input.CodeLength != 8) || input.TTLSeconds < 60 ||
		input.TTLSeconds > 900 || input.MaxAttempts < 1 || input.MaxAttempts > 10 ||
		input.PerRecipientMinute < 1 || input.PerRecipientMinute > 10 ||
		input.PerRecipientHour < input.PerRecipientMinute || input.PerRecipientHour > 100 ||
		input.PerRecipientDay < input.PerRecipientHour || input.PerRecipientDay > 500 ||
		!input.ServerClassificationRequired {
		return nil, customer.ErrInvalidRequest
	}
	return repository.mutation(ctx, mutation, "otp_config", `
		SELECT messaging.control_customer_otp_policy_update_v1(
			$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14
		)
	`, input.ExpectedVersion, input.CodeLength, input.TTLSeconds,
		input.MaxAttempts, input.PerRecipientMinute, input.PerRecipientHour,
		input.PerRecipientDay, input.ServerClassificationRequired)
}

func (repository *Repository) page(
	ctx context.Context,
	scope platformpg.Scope,
	page customer.PageRequest,
	resource string,
	markerField string,
	query string,
) (json.RawMessage, error) {
	if !repository.validScope(ctx, scope) {
		return nil, customer.ErrInvalidRequest
	}
	limit, marker, err := repository.cursors.parse(resource, scope.TenantID, page)
	if err != nil {
		return nil, err
	}
	var cursorAt, cursorID any
	if marker != nil {
		cursorAt, cursorID = marker.At.UTC(), marker.ID
	}
	var raw []byte
	err = repository.pool.WithinTenantTx(ctx, scope, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, query, scope.DeploymentID, scope.TenantID,
			scope.ActorID, scope.RequestID, cursorAt, cursorID, limit+1).Scan(&raw)
	})
	if err != nil {
		return nil, classify(err)
	}
	defer clear(raw)
	var items []json.RawMessage
	if len(raw) < 2 || len(raw) > 2<<20 || json.Unmarshal(raw, &items) != nil || len(items) > limit+1 {
		return nil, customer.ErrUnavailable
	}
	for _, item := range items {
		if !validProjection(resource, item) {
			return nil, customer.ErrUnavailable
		}
	}
	result := pageEnvelope{Items: items}
	if len(result.Items) > limit {
		result.Items = result.Items[:limit]
		markerAt, markerID, ok := projectionMarker(result.Items[len(result.Items)-1], markerField)
		if !ok {
			return nil, customer.ErrUnavailable
		}
		result.NextCursor = repository.cursors.encode(resource, scope.TenantID, markerAt, markerID)
	}
	payload, err := json.Marshal(result)
	if err != nil || len(payload) > 2<<20 {
		return nil, customer.ErrUnavailable
	}
	return payload, nil
}

func (repository *Repository) projection(
	ctx context.Context,
	scope platformpg.Scope,
	resource string,
	query string,
) (json.RawMessage, error) {
	if !repository.validScope(ctx, scope) {
		return nil, customer.ErrInvalidRequest
	}
	var payload []byte
	err := repository.pool.WithinTenantTx(ctx, scope, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, query, scope.DeploymentID, scope.TenantID,
			scope.ActorID, scope.RequestID).Scan(&payload)
	})
	if err != nil {
		return nil, classify(err)
	}
	defer clear(payload)
	if !validProjection(resource, payload) {
		return nil, customer.ErrUnavailable
	}
	return append(json.RawMessage(nil), payload...), nil
}

func (repository *Repository) mutation(
	ctx context.Context,
	mutation customer.Mutation,
	resource string,
	query string,
	arguments ...any,
) (json.RawMessage, error) {
	base := []any{
		mutation.Scope.DeploymentID, mutation.Scope.TenantID,
		mutation.Scope.ActorID, mutation.Scope.RequestID,
		mutation.IdempotencyKey, mutation.RequestHash[:],
	}
	for attempt := 0; attempt < 3; attempt++ {
		var payload []byte
		err := repository.pool.WithinSerializableTenantTx(ctx, mutation.Scope, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, query, append(base, arguments...)...).Scan(&payload)
		})
		classified := classify(err)
		if errors.Is(classified, errRetryable) && attempt+1 < 3 {
			clear(payload)
			continue
		}
		if classified != nil {
			clear(payload)
			return nil, classified
		}
		defer clear(payload)
		if !validProjection(resource, payload) {
			return nil, customer.ErrUnavailable
		}
		return append(json.RawMessage(nil), payload...), nil
	}
	return nil, customer.ErrUnavailable
}

func (repository *Repository) validScope(ctx context.Context, scope platformpg.Scope) bool {
	return repository != nil && repository.pool != nil && ctx != nil &&
		scope.DeploymentID == repository.deploymentID && validUUID(scope.DeploymentID) &&
		validUUID(scope.TenantID) && validUUID(scope.ActorID) && validUUID(scope.RequestID)
}

func (repository *Repository) validMutation(ctx context.Context, mutation customer.Mutation) bool {
	return repository.validScope(ctx, mutation.Scope) &&
		len(mutation.IdempotencyKey) >= 16 && len(mutation.IdempotencyKey) <= 128
}

type pageEnvelope struct {
	Items      []json.RawMessage `json:"items"`
	NextCursor string            `json:"next_cursor,omitempty"`
}

type cursorValue struct {
	Version  int       `json:"version"`
	Resource string    `json:"resource"`
	TenantID string    `json:"tenant_id"`
	At       time.Time `json:"at"`
	ID       string    `json:"id"`
}

type cursorCodec struct{ key []byte }

func (codec cursorCodec) parse(resource, tenantID string, page customer.PageRequest) (int, *cursorValue, error) {
	limit := page.Limit
	if limit == 0 {
		limit = customer.DefaultPageSize
	}
	if limit < 1 || limit > customer.MaxPageSize {
		return 0, nil, customer.ErrInvalidRequest
	}
	if page.Cursor == "" {
		return limit, nil, nil
	}
	value, err := codec.decode(page.Cursor)
	if err != nil || value.Resource != resource || value.TenantID != tenantID {
		return 0, nil, customer.ErrInvalidCursor
	}
	return limit, &value, nil
}

func (codec cursorCodec) encode(resource, tenantID string, at time.Time, id string) string {
	payload, _ := json.Marshal(cursorValue{
		Version: 1, Resource: resource, TenantID: tenantID, At: at.UTC(), ID: id,
	})
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, codec.key)
	_, _ = mac.Write([]byte(encoded))
	return encoded + "." + hex.EncodeToString(mac.Sum(nil))
}

func (codec cursorCodec) decode(raw string) (cursorValue, error) {
	if len(raw) < 65 || len(raw) > 768 {
		return cursorValue{}, customer.ErrInvalidCursor
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 2 || len(parts[1]) != 64 {
		return cursorValue{}, customer.ErrInvalidCursor
	}
	signature, err := hex.DecodeString(parts[1])
	if err != nil {
		return cursorValue{}, customer.ErrInvalidCursor
	}
	mac := hmac.New(sha256.New, codec.key)
	_, _ = mac.Write([]byte(parts[0]))
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return cursorValue{}, customer.ErrInvalidCursor
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(payload) > 512 {
		return cursorValue{}, customer.ErrInvalidCursor
	}
	var value cursorValue
	if json.Unmarshal(payload, &value) != nil || value.Version != 1 ||
		!validResource(value.Resource) || !validUUID(value.TenantID) ||
		value.At.IsZero() || !validUUID(value.ID) {
		return cursorValue{}, customer.ErrInvalidCursor
	}
	return value, nil
}

func validProjection(resource string, payload []byte) bool {
	if len(payload) < 2 || len(payload) > 2<<20 || !json.Valid(payload) {
		return false
	}
	var value any
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.UseNumber()
	if decoder.Decode(&value) != nil {
		return false
	}
	allowed, ok := projectionKeys[resource]
	if !ok {
		return false
	}
	if resource == "integrations" {
		return validIntegrationProjection(value)
	}
	return exactShape(value, allowed)
}

func validIntegrationProjection(value any) bool {
	object, ok := value.(map[string]any)
	if !ok || len(object) != 1 {
		return false
	}
	items, ok := object["items"].([]any)
	if !ok || len(items) > 200 {
		return false
	}
	allowed := keySet("kind", "name", "status", "scope", "last_verified_at", "updated_at")
	for _, item := range items {
		if !exactShape(item, allowed) {
			return false
		}
	}
	return true
}

func exactShape(value any, allowed map[string]struct{}) bool {
	object, ok := value.(map[string]any)
	if !ok || len(object) == 0 || len(object) > len(allowed) {
		return false
	}
	for key := range object {
		if _, exists := allowed[key]; !exists {
			return false
		}
	}
	return true
}

var projectionKeys = map[string]map[string]struct{}{
	"inbound": keySet("id", "provider_id", "short_code", "action", "received_at", "created_at"),
	"audit_evidence": keySet(
		"id", "evidence_id", "sequence", "event_type", "aggregate_type", "aggregate_id",
		"event_occurred_at", "generated_at", "payload_sha256", "previous_sha256", "chain_sha256",
		"retention_until", "legal_hold",
	),
	"esign_sessions": keySet("id", "method", "purpose", "status", "verified_at", "expires_at", "revoked_at"),
	"team": keySet(
		"id", "member_subject_id", "role_code", "role_name", "status",
		"valid_from", "valid_until", "created_at", "updated_at",
	),
	"company": keySet(
		"tenant_id", "tenant_code", "tenant_type", "legal_name", "trade_name", "status",
		"jurisdiction_profile", "timezone", "quiet_start", "quiet_end",
		"default_transliteration", "locale", "updated_at",
	),
	"otp_config": keySet(
		"version", "code_length", "ttl_seconds", "max_attempts", "per_recipient_minute",
		"per_recipient_hour", "per_recipient_day", "server_classification_required", "updated_at",
	),
	"otp_metrics": keySet(
		"window_start", "window_end", "submitted", "delivered", "failed",
		"delivery_rate_basis_points", "challenge_store_ready", "send_verify_available",
	),
	"integrations": keySet("items"),
}

func keySet(values ...string) map[string]struct{} {
	result := make(map[string]struct{}, len(values))
	for _, value := range values {
		result[value] = struct{}{}
	}
	return result
}

func projectionMarker(payload []byte, markerField string) (time.Time, string, bool) {
	var value map[string]json.RawMessage
	if json.Unmarshal(payload, &value) != nil {
		return time.Time{}, "", false
	}
	var id string
	var at time.Time
	if json.Unmarshal(value["id"], &id) != nil || json.Unmarshal(value[markerField], &at) != nil ||
		!validUUID(id) || at.IsZero() {
		return time.Time{}, "", false
	}
	return at.UTC(), id, true
}

var errRetryable = errors.New("customer postgres: retryable")

func classify(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return customer.ErrNotFound
	}
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) {
		switch postgresError.Code {
		case "P0002":
			return customer.ErrNotFound
		case "22023":
			return customer.ErrInvalidRequest
		case "42501":
			return customer.ErrForbidden
		case "23505", "23P01":
			return customer.ErrConflict
		case "40001", "40P01":
			return errRetryable
		}
	}
	return customer.ErrUnavailable
}

func validResource(value string) bool {
	_, ok := projectionKeys[value]
	return ok && value != "company" && value != "otp_config" && value != "otp_metrics" && value != "integrations"
}

func validClock(value string) bool {
	if len(value) != 5 || value[2] != ':' {
		return false
	}
	return value[:2] >= "00" && value[:2] <= "23" && value[3:] >= "00" && value[3:] <= "59"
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

var _ customer.Repository = (*Repository)(nil)
