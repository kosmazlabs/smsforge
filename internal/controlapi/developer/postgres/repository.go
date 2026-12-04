// Package postgres implements the Developer Center persistence boundary using
// only the bounded SECURITY DEFINER RPCs installed by migration 051.
package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/kosmazlabs/smsforge/internal/auth/apikey"
	"github.com/kosmazlabs/smsforge/internal/controlapi/developer"
	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

type Repository struct {
	pool         *platformpg.Pool
	deploymentID string
}

func New(pool *platformpg.Pool, deploymentID string) (*Repository, error) {
	if pool == nil || !validUUID(deploymentID) {
		return nil, developer.ErrInvalidConfig
	}
	return &Repository{pool: pool, deploymentID: deploymentID}, nil
}

func (repository *Repository) APIKeys(ctx context.Context, scope platformpg.Scope) (json.RawMessage, error) {
	return repository.projection(ctx, scope, `
		SELECT iam.control_developer_api_keys($1,$2,$3,$4)
	`)
}

func (repository *Repository) Catalog(ctx context.Context, scope platformpg.Scope) (json.RawMessage, error) {
	return repository.projection(ctx, scope, `
		SELECT iam.control_developer_catalog($1,$2,$3,$4)
	`)
}

func (repository *Repository) SMPPSystems(ctx context.Context, scope platformpg.Scope) (json.RawMessage, error) {
	return repository.projection(ctx, scope, `
		SELECT iam.control_developer_smpp_systems($1,$2,$3,$4)
	`)
}

func (repository *Repository) Webhooks(ctx context.Context, scope platformpg.Scope) (json.RawMessage, error) {
	return repository.projection(ctx, scope, `
		SELECT messaging.control_developer_webhooks($1,$2,$3,$4)
	`)
}

func (repository *Repository) projection(
	ctx context.Context,
	scope platformpg.Scope,
	query string,
) (json.RawMessage, error) {
	if !repository.validScope(ctx, scope) {
		return nil, developer.ErrInvalidRequest
	}
	var payload []byte
	err := repository.pool.WithinTenantTx(ctx, scope, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, query,
			scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID,
		).Scan(&payload)
	})
	if err != nil || len(payload) < 2 || len(payload) > 1<<20 || !json.Valid(payload) {
		clear(payload)
		return nil, mapError(err)
	}
	return json.RawMessage(payload), nil
}

func (repository *Repository) RevokeAPIKey(
	ctx context.Context,
	mutation developer.Mutation,
	id string,
	revokedAt time.Time,
) error {
	if !repository.validMutation(ctx, mutation) || !validUUID(id) || revokedAt.IsZero() {
		return developer.ErrInvalidRequest
	}
	return repository.decision(ctx, mutation, false, `
		SELECT iam.control_developer_api_key_revoke_v1(
			$1,$2,$3,$4,$5,$6,$7,$8
		)
	`, id, revokedAt.UTC())
}

func (repository *Repository) CreateSMPP(
	ctx context.Context,
	mutation developer.Mutation,
	input developer.SMPPCreateInput,
	password []byte,
) error {
	if !repository.validMutation(ctx, mutation) || !validSMPP(input) ||
		len(password) < 12 || len(password) > 72 {
		return developer.ErrInvalidRequest
	}
	cidrs := make([]string, len(input.IPAllowlist))
	for index, prefix := range input.IPAllowlist {
		cidrs[index] = prefix.Masked().String()
	}
	passwordCopy := append([]byte(nil), password...)
	defer clear(passwordCopy)
	return repository.decision(ctx, mutation, true, `
		SELECT iam.control_developer_smpp_create_v1(
			$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,
			$12::cidr[],$13,$14,$15,$16,$17,$18
		)
	`, input.ID, input.ServiceAccountID, input.SystemID, passwordCopy,
		input.BrandID, cidrs, append([]string(nil), input.AllowedClasses...),
		input.MaxTPS, input.MaxBinds, input.WindowSize, input.ExpiresAt.UTC(),
		append([]string(nil), input.SenderHeaderIDs...))
}

func (repository *Repository) RotateSMPP(
	ctx context.Context,
	mutation developer.Mutation,
	id string,
	password []byte,
) error {
	if !repository.validMutation(ctx, mutation) || !validUUID(id) ||
		len(password) < 12 || len(password) > 72 {
		return developer.ErrInvalidRequest
	}
	passwordCopy := append([]byte(nil), password...)
	defer clear(passwordCopy)
	return repository.decision(ctx, mutation, true, `
		SELECT iam.control_developer_smpp_rotate_v1(
			$1,$2,$3,$4,$5,$6,$7,$8
		)
	`, id, passwordCopy)
}

func (repository *Repository) DisableWebhook(
	ctx context.Context,
	mutation developer.Mutation,
	id string,
	reasonCode string,
) error {
	if !repository.validMutation(ctx, mutation) || !validUUID(id) || !validReason(reasonCode) {
		return developer.ErrInvalidRequest
	}
	return repository.decision(ctx, mutation, false, `
		SELECT messaging.control_developer_webhook_disable_v1(
			$1,$2,$3,$4,$5,$6,$7,$8
		)
	`, id, reasonCode)
}

func (repository *Repository) decision(
	ctx context.Context,
	mutation developer.Mutation,
	revealOnce bool,
	query string,
	arguments ...any,
) error {
	var decision string
	err := repository.pool.WithinTenantTx(ctx, mutation.Scope, func(tx pgx.Tx) error {
		base := []any{
			mutation.Scope.DeploymentID, mutation.Scope.TenantID,
			mutation.Scope.ActorID, mutation.Scope.RequestID,
			mutation.IdempotencyKey, mutation.RequestHash[:],
		}
		return tx.QueryRow(ctx, query, append(base, arguments...)...).Scan(&decision)
	})
	if err != nil {
		return mapError(err)
	}
	switch decision {
	case "created":
		return nil
	case "replay":
		if revealOnce {
			return developer.ErrSecretAlreadyRevealed
		}
		return nil
	case "conflict":
		return developer.ErrConflict
	default:
		return developer.ErrUnavailable
	}
}

func (repository *Repository) validScope(ctx context.Context, scope platformpg.Scope) bool {
	return repository != nil && repository.pool != nil && ctx != nil &&
		scope.DeploymentID == repository.deploymentID && validUUID(scope.DeploymentID) &&
		validUUID(scope.TenantID) && validUUID(scope.ActorID) && validUUID(scope.RequestID)
}

func (repository *Repository) validMutation(ctx context.Context, mutation developer.Mutation) bool {
	return repository.validScope(ctx, mutation.Scope) &&
		len(mutation.IdempotencyKey) >= 16 && len(mutation.IdempotencyKey) <= 128
}

// APIKeyIssuanceStore adapts the reveal-once API-key manager to the atomic 051
// issuance RPC. Read/authentication remains owned by internal/auth/postgres.
type APIKeyIssuanceStore struct{ repository *Repository }

func NewAPIKeyIssuanceStore(repository *Repository) (*APIKeyIssuanceStore, error) {
	if repository == nil || repository.pool == nil {
		return nil, developer.ErrInvalidConfig
	}
	return &APIKeyIssuanceStore{repository: repository}, nil
}

func (store *APIKeyIssuanceStore) Create(ctx context.Context, record apikey.Record) error {
	mutation, ok := developer.MutationFromContext(ctx)
	if !ok || store == nil || store.repository == nil ||
		record.TenantID != mutation.Scope.TenantID || !validAPIKeyRecord(record) {
		return apikey.ErrInvalidInput
	}
	cidrs := make([]string, len(record.IPAllowlist))
	for index, prefix := range record.IPAllowlist {
		cidrs[index] = prefix.Masked().String()
	}
	digest := append([]byte(nil), record.Digest...)
	defer clear(digest)
	var decision string
	err := store.repository.pool.WithinTenantTx(ctx, mutation.Scope, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT iam.control_developer_api_key_create_v1(
				$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15
			)
		`, mutation.Scope.DeploymentID, mutation.Scope.TenantID,
			mutation.Scope.ActorID, mutation.Scope.RequestID,
			mutation.IdempotencyKey, mutation.RequestHash[:], record.ID,
			record.PrincipalID, record.VisiblePrefix, digest, record.HMACKeyVersion,
			append([]string(nil), record.Scopes...), cidrs,
			record.ExpiresAt.UTC(), record.CreatedAt.UTC()).Scan(&decision)
	})
	if err != nil {
		return apikey.ErrUnavailable
	}
	switch decision {
	case "created":
		return nil
	case "replay":
		return apikey.ErrAlreadyRevealed
	case "conflict":
		return apikey.ErrIdempotencyConflict
	default:
		return apikey.ErrUnavailable
	}
}

func (*APIKeyIssuanceStore) FindByVisiblePrefix(context.Context, string) (apikey.Record, error) {
	return apikey.Record{}, apikey.ErrUnavailable
}
func (*APIKeyIssuanceStore) MarkLastUsed(context.Context, string, time.Time, netip.Addr) error {
	return apikey.ErrUnavailable
}
func (*APIKeyIssuanceStore) Revoke(context.Context, string, time.Time) error {
	return apikey.ErrUnavailable
}

func validAPIKeyRecord(record apikey.Record) bool {
	if !validUUID(record.ID) || !validUUID(record.TenantID) || !validUUID(record.PrincipalID) ||
		len(record.VisiblePrefix) < 8 || len(record.VisiblePrefix) > 32 ||
		len(record.Digest) != 32 || record.HMACKeyVersion < 1 ||
		len(record.Scopes) < 1 || len(record.Scopes) > 2 || record.ExpiresAt == nil ||
		record.ExpiresAt.IsZero() || record.CreatedAt.IsZero() ||
		record.SendAuthorizationExpiresAt != nil || record.SendAuthorizationSessionID != "" ||
		len(record.IPAllowlist) < 1 || len(record.IPAllowlist) > 64 {
		return false
	}
	seen := map[string]struct{}{}
	for _, scope := range record.Scopes {
		if scope != "tenant.read" && scope != "message.read" {
			return false
		}
		if _, duplicate := seen[scope]; duplicate {
			return false
		}
		seen[scope] = struct{}{}
	}
	for _, prefix := range record.IPAllowlist {
		if !prefix.IsValid() || prefix.Bits() == 0 {
			return false
		}
	}
	return true
}

func validSMPP(input developer.SMPPCreateInput) bool {
	if !validUUID(input.ID) || !validUUID(input.ServiceAccountID) || !validUUID(input.BrandID) ||
		len(input.SystemID) < 3 || len(input.SystemID) > 16 || len(input.IPAllowlist) < 1 ||
		len(input.IPAllowlist) > 32 || len(input.AllowedClasses) < 1 || len(input.AllowedClasses) > 3 ||
		len(input.SenderHeaderIDs) < 1 || len(input.SenderHeaderIDs) > 32 || input.ExpiresAt.IsZero() {
		return false
	}
	for _, prefix := range input.IPAllowlist {
		if !prefix.IsValid() || prefix.Bits() == 0 {
			return false
		}
	}
	for _, id := range input.SenderHeaderIDs {
		if !validUUID(id) {
			return false
		}
	}
	return true
}

func mapError(err error) error {
	if err == nil {
		return developer.ErrUnavailable
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return developer.ErrNotFound
	}
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) && postgresError.Code == "P0002" {
		return developer.ErrNotFound
	}
	return developer.ErrUnavailable
}

func validReason(value string) bool {
	if len(value) < 2 || len(value) > 63 || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for _, character := range value[1:] {
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '_' {
			return false
		}
	}
	return true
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

var _ developer.Repository = (*Repository)(nil)
var _ apikey.Repository = (*APIKeyIssuanceStore)(nil)
