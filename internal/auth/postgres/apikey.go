package postgres

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/kosmazlabs/smsforge/internal/auth/apikey"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

type APIKeyRepository struct {
	runner       scopedRunner
	deploymentID string
}

func NewAPIKeyRepository(pool *platformpostgres.Pool, deploymentID string) (*APIKeyRepository, error) {
	runner, err := newRunner(pool, deploymentID)
	if err != nil {
		return nil, err
	}
	return newAPIKeyRepository(runner, deploymentID)
}

func newAPIKeyRepository(runner scopedRunner, deploymentID string) (*APIKeyRepository, error) {
	if runner == nil || !validUUID(deploymentID) {
		return nil, ErrInvalidConfig
	}
	return &APIKeyRepository{runner: runner, deploymentID: deploymentID}, nil
}

func (repository *APIKeyRepository) Create(ctx context.Context, record apikey.Record) error {
	if err := validateAPIKeyRecord(record); err != nil {
		return err
	}
	scope, err := transactionScope(ctx, repository.deploymentID, "", true)
	if err != nil {
		return err
	}
	cidrs := make([]string, len(record.IPAllowlist))
	for index, prefix := range record.IPAllowlist {
		cidrs[index] = prefix.Masked().String()
	}
	digest := append([]byte(nil), record.Digest...)
	defer clear(digest)
	var sendAuthorizationSessionID *string
	if record.SendAuthorizationSessionID != "" {
		copy := record.SendAuthorizationSessionID
		sendAuthorizationSessionID = &copy
	}
	return mapStoreError(repository.runner.WithinDeployment(ctx, scope, func(tx transaction) error {
		var created bool
		err := tx.QueryRow(ctx, `
			SELECT iam.control_api_key_create_v2(
				$1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12
			)
		`, record.ID, record.TenantID, record.PrincipalID, record.VisiblePrefix,
			digest, record.HMACKeyVersion, append([]string(nil), record.Scopes...), cidrs,
			sendAuthorizationSessionID, record.SendAuthorizationExpiresAt,
			record.ExpiresAt, record.CreatedAt.UTC()).Scan(&created)
		if err != nil {
			return err
		}
		if !created {
			return ErrUnavailable
		}
		return nil
	}))
}

func (repository *APIKeyRepository) FindByVisiblePrefix(
	ctx context.Context,
	visiblePrefix string,
) (apikey.Record, error) {
	scope, err := transactionScope(ctx, repository.deploymentID, "", false)
	if err != nil {
		return apikey.Record{}, err
	}
	var record apikey.Record
	var cidrs []string
	var sendAuthorizationSessionID *string
	err = repository.runner.WithinDeployment(ctx, scope, func(tx transaction) error {
		return tx.QueryRow(ctx, `
			SELECT id, tenant_id, service_account_id, visible_prefix, secret_hash,
			       hash_key_version, scopes, ip_allowlist, authorized_by_esign_session_id,
			       created_at, expires_at,
			       send_authorization_expires_at, revoked_at
			  FROM iam.control_api_key_find_v2($1)
		`, visiblePrefix).Scan(
			&record.ID, &record.TenantID, &record.PrincipalID, &record.VisiblePrefix,
			&record.Digest, &record.HMACKeyVersion, &record.Scopes, &cidrs,
			&sendAuthorizationSessionID, &record.CreatedAt, &record.ExpiresAt,
			&record.SendAuthorizationExpiresAt,
			&record.RevokedAt,
		)
	})
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, ErrNotFound) {
		return apikey.Record{}, apikey.ErrNotFound
	}
	if err != nil {
		return apikey.Record{}, mapStoreError(err)
	}
	if sendAuthorizationSessionID != nil {
		record.SendAuthorizationSessionID = *sendAuthorizationSessionID
	}
	record.IPAllowlist = make([]netip.Prefix, len(cidrs))
	for index, encoded := range cidrs {
		prefix, parseErr := netip.ParsePrefix(encoded)
		if parseErr != nil {
			clear(record.Digest)
			return apikey.Record{}, ErrUnavailable
		}
		record.IPAllowlist[index] = prefix.Masked()
	}
	if err := validateAPIKeyRecord(record); err != nil || record.VisiblePrefix != visiblePrefix {
		clear(record.Digest)
		return apikey.Record{}, ErrUnavailable
	}
	return record, nil
}

func (repository *APIKeyRepository) MarkLastUsed(
	ctx context.Context,
	id string,
	usedAt time.Time,
	remoteAddress netip.Addr,
) error {
	if !validUUID(id) || usedAt.IsZero() || !remoteAddress.IsValid() {
		return ErrInvalidScope
	}
	scope, err := transactionScope(ctx, repository.deploymentID, "", false)
	if err != nil {
		return err
	}
	return mapStoreError(repository.runner.WithinDeployment(ctx, scope, func(tx transaction) error {
		var updated bool
		if err := tx.QueryRow(ctx, `
			SELECT iam.control_api_key_mark_last_used_v2($1, $2, $3::inet)
		`, id, usedAt.UTC(), remoteAddress.Unmap().String()).Scan(&updated); err != nil {
			return err
		}
		if !updated {
			return apikey.ErrNotFound
		}
		return nil
	}))
}

func (repository *APIKeyRepository) Revoke(ctx context.Context, id string, revokedAt time.Time) error {
	if !validUUID(id) || revokedAt.IsZero() {
		return ErrInvalidScope
	}
	scope, err := transactionScope(ctx, repository.deploymentID, "", true)
	if err != nil {
		return err
	}
	return mapStoreError(repository.runner.WithinDeployment(ctx, scope, func(tx transaction) error {
		var revoked bool
		if err := tx.QueryRow(ctx, `
			SELECT iam.control_api_key_revoke($1, $2)
		`, id, revokedAt.UTC()).Scan(&revoked); err != nil {
			return err
		}
		if !revoked {
			return apikey.ErrNotFound
		}
		return nil
	}))
}

func validateAPIKeyRecord(record apikey.Record) error {
	if !validUUID(record.ID) || !validUUID(record.TenantID) || !validUUID(record.PrincipalID) ||
		len(record.VisiblePrefix) < 8 || len(record.VisiblePrefix) > 32 ||
		len(record.Digest) != 32 || record.HMACKeyVersion < 1 ||
		len(record.Scopes) < 1 || record.CreatedAt.IsZero() {
		return ErrInvalidScope
	}
	for _, prefix := range record.IPAllowlist {
		if !prefix.IsValid() {
			return ErrInvalidScope
		}
	}
	if (record.SendAuthorizationExpiresAt == nil) != (record.SendAuthorizationSessionID == "") ||
		(record.SendAuthorizationSessionID != "" && !validUUID(record.SendAuthorizationSessionID)) {
		return ErrInvalidScope
	}
	return nil
}

var _ apikey.Repository = (*APIKeyRepository)(nil)
