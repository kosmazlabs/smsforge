package bootstrap

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/kosmazlabs/smsforge/internal/auth/apikey"
	authruntime "github.com/kosmazlabs/smsforge/internal/auth/runtime"
)

const (
	DefaultAPIKeyTTL   = 30 * 24 * time.Hour
	maxSendAuthSession = 7*time.Hour + 55*time.Minute
)

var (
	// DefaultLocalAPIKeyCIDRs allows loopback and standard RFC 1918 local/Docker
	// Quickstart bridge addresses without violating the DB's zero-masklen ban.
	DefaultLocalAPIKeyCIDRs = []string{
		"127.0.0.1/32",
		"::1/128",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
	}
	ErrLocalOnlyOperation = errors.New("api key cli: --send CLI issuance is restricted to APP_ENV=local")
)

type CreateAPIKeyOptions struct {
	AppEnv           string
	DeploymentID     string
	TenantID         string
	ServiceAccountID string
	ActorUserID      string
	APISecret        string
	IncludeSendScope bool
	IPAllowlist      []string
	TTL              time.Duration
}

type CreateAPIKeyResult struct {
	KeyID            string    `json:"key_id"`
	TenantID         string    `json:"tenant_id"`
	ServiceAccountID string    `json:"service_account_id"`
	VisiblePrefix    string    `json:"visible_prefix"`
	Scopes           []string  `json:"scopes"`
	ExpiresAt        time.Time `json:"expires_at"`
	APIKey           string    `json:"api_key"`
}

func (o *CreateAPIKeyOptions) Validate() ([]string, []netip.Prefix, error) {
	if o == nil {
		return nil, nil, ErrInvalidInput
	}
	o.AppEnv = strings.ToLower(strings.TrimSpace(o.AppEnv))
	o.DeploymentID = strings.TrimSpace(o.DeploymentID)
	o.TenantID = strings.TrimSpace(o.TenantID)
	o.ServiceAccountID = strings.TrimSpace(o.ServiceAccountID)
	o.ActorUserID = strings.TrimSpace(o.ActorUserID)
	if _, err := uuid.Parse(o.DeploymentID); err != nil {
		return nil, nil, fmt.Errorf("%w: deployment_id must be a valid UUID", ErrInvalidInput)
	}
	if _, err := uuid.Parse(o.TenantID); err != nil {
		return nil, nil, fmt.Errorf("%w: tenant_id must be a valid UUID", ErrInvalidInput)
	}
	if _, err := uuid.Parse(o.ServiceAccountID); err != nil {
		return nil, nil, fmt.Errorf("%w: service_account_id must be a valid UUID", ErrInvalidInput)
	}
	if o.ActorUserID != "" {
		if _, err := uuid.Parse(o.ActorUserID); err != nil {
			return nil, nil, fmt.Errorf("%w: actor_user_id must be a valid UUID", ErrInvalidInput)
		}
	}
	if o.AppEnv != "local" {
		return nil, nil, ErrLocalOnlyOperation
	}
	if len(o.APISecret) < 16 {
		return nil, nil, fmt.Errorf("%w: API_SECRET must be at least 16 characters", ErrInvalidInput)
	}
	if o.TTL <= 0 {
		o.TTL = DefaultAPIKeyTTL
	}
	if o.TTL > 89*24*time.Hour {
		return nil, nil, fmt.Errorf("%w: ttl must not exceed 89 days", ErrInvalidInput)
	}
	rawCIDRs := o.IPAllowlist
	if len(rawCIDRs) == 0 {
		rawCIDRs = DefaultLocalAPIKeyCIDRs
	}
	prefixes := make([]netip.Prefix, 0, len(rawCIDRs))
	for _, entry := range rawCIDRs {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(trimmed)
		if err != nil || prefix.Bits() == 0 {
			return nil, nil, fmt.Errorf("%w: invalid CIDR %q", ErrInvalidInput, trimmed)
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	if len(prefixes) == 0 || len(prefixes) > 64 {
		return nil, nil, fmt.Errorf("%w: ip_allowlist must contain 1..64 CIDRs", ErrInvalidInput)
	}
	scopes := []string{"tenant.read", "message.read"}
	if o.IncludeSendScope {
		scopes = append(scopes, "message.send")
	}
	return scopes, prefixes, nil
}

type fixedClock time.Time

func (c fixedClock) Now() time.Time { return time.Time(c) }

type txAPIKeyRepo struct {
	tx               pgx.Tx
	deploymentID     string
	actorUserID      string
	includeSendScope bool
	lastErr          error
}

func (r *txAPIKeyRepo) Create(ctx context.Context, record apikey.Record) error {
	cidrs := make([]string, 0, len(record.IPAllowlist))
	for _, p := range record.IPAllowlist {
		cidrs = append(cidrs, p.String())
	}
	if record.ExpiresAt == nil {
		return ErrInvalidInput
	}
	var esignSessionID *string
	var sendAuthExpiresAt *time.Time
	if r.includeSendScope {
		if record.SendAuthorizationSessionID == "" || record.SendAuthorizationExpiresAt == nil {
			return ErrInvalidInput
		}
		sid := record.SendAuthorizationSessionID
		esignSessionID = &sid
		sendAuthExpiresAt = record.SendAuthorizationExpiresAt

		randBytes := func() []byte {
			buf := make([]byte, 32)
			_, _ = rand.Read(buf)
			return buf
		}
		authTok := randBytes()
		certFP := sha256.Sum256([]byte("quickstart-local-esign-cert\x00" + sid))
		issuerTok := sha256.Sum256([]byte("quickstart-local-esign-issuer\x00" + sid))
		serialTok := sha256.Sum256([]byte("quickstart-local-esign-serial\x00" + sid))
		tsaHash := sha256.Sum256([]byte("quickstart-local-esign-tsa\x00" + sid))
		ipTok := sha256.Sum256([]byte("quickstart-local-esign-ip\x00" + sid))
		devTok := sha256.Sum256([]byte("quickstart-local-esign-dev\x00" + sid))

		// Insert a local-only e-sign send-authorization session whose
		// payload_scope_hash matches private.api_key_send_scope_hash_v1 exactly
		// and honors esign_sessions_window (<= 8 hours from verified_at).
		verifiedAt := record.CreatedAt.Add(-time.Second)
		if _, err := r.tx.Exec(ctx, `
			INSERT INTO iam.esign_sessions (
				id, deployment_id, tenant_id, user_id, auth_session_token, method,
				purpose, payload_scope_hash, certificate_fingerprint, issuer_token,
				serial_token, ocsp_status, tsa_hash, ip_binding_token,
				device_binding_token, verified_at, expires_at, created_at
			) VALUES (
				$1::uuid, $2::uuid, $3::uuid, $4::uuid, $5, 'nes',
				'api_key_send_authorization',
				private.api_key_send_scope_hash_v1(
					$2::uuid, $3::uuid, $4::uuid, $6::uuid, $7::uuid,
					$8::text[], $9::cidr[], $10::timestamptz, $11::timestamptz
				),
				$12, $13, $14, 'good', $15, $16, $17,
				$18::timestamptz, $10::timestamptz, $18::timestamptz
			)
		`,
			sid, r.deploymentID, record.TenantID, r.actorUserID, authTok,
			record.ID, record.PrincipalID, record.Scopes, cidrs,
			*sendAuthExpiresAt, *record.ExpiresAt,
			certFP[:], issuerTok[:], serialTok[:], tsaHash[:], ipTok[:], devTok[:],
			verifiedAt,
		); err != nil {
			r.lastErr = fmt.Errorf("create local esign session: %w", err)
			return r.lastErr
		}
	}

	if _, err := r.tx.Exec(ctx, `
		INSERT INTO iam.api_keys (
			id, tenant_id, service_account_id, visible_prefix, secret_hash,
			hash_algorithm, hash_key_version, scopes, ip_allowlist,
			authorized_by_esign_session_id, send_authorization_expires_at,
			expires_at, created_by, created_at
		) VALUES (
			$1::uuid, $2::uuid, $3::uuid, $4, $5,
			'hmac-sha256', $6, $7::text[], $8::cidr[],
			$9::uuid, $10::timestamptz,
			$11::timestamptz, $12::uuid, $13::timestamptz
		)
	`,
		record.ID, record.TenantID, record.PrincipalID, record.VisiblePrefix, record.Digest,
		record.HMACKeyVersion, record.Scopes, cidrs,
		esignSessionID, sendAuthExpiresAt,
		*record.ExpiresAt, r.actorUserID, record.CreatedAt,
	); err != nil {
		r.lastErr = fmt.Errorf("insert api key: %w", err)
		return r.lastErr
	}
	return nil
}

func (r *txAPIKeyRepo) FindByVisiblePrefix(context.Context, string) (apikey.Record, error) {
	return apikey.Record{}, apikey.ErrNotFound
}

func (r *txAPIKeyRepo) MarkLastUsed(context.Context, string, time.Time, netip.Addr) error {
	return nil
}

func (r *txAPIKeyRepo) Revoke(context.Context, string, time.Time) error {
	return nil
}

// CreateLocalAPIKey issues a scoped Quickstart API key (optionally with
// message.send authorization) for local development/testing via smsforge-cli.
func CreateLocalAPIKey(ctx context.Context, conn *pgx.Conn, opts CreateAPIKeyOptions) (CreateAPIKeyResult, error) {
	if ctx == nil || conn == nil {
		return CreateAPIKeyResult{}, ErrInvalidInput
	}
	scopes, prefixes, err := opts.Validate()
	if err != nil {
		return CreateAPIKeyResult{}, err
	}
	keyMaterial, err := authruntime.NewLocalKeyMaterial(opts.APISecret, false)
	if err != nil {
		return CreateAPIKeyResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return CreateAPIKeyResult{}, fmt.Errorf("%w: %v", ErrStoreFailed, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	actorUserID := opts.ActorUserID
	if actorUserID == "" {
		err := tx.QueryRow(ctx, `
			SELECT m.user_id::text
			FROM iam.memberships m
			JOIN iam.roles r ON r.id = m.role_id
			WHERE m.tenant_id = $1::uuid
			  AND m.status = 'active'
			  AND r.code IN ('tenant_owner', 'tenant_admin')
			ORDER BY m.created_at ASC
			LIMIT 1
		`, opts.TenantID).Scan(&actorUserID)
		if errors.Is(err, pgx.ErrNoRows) {
			return CreateAPIKeyResult{}, fmt.Errorf("%w: no active tenant_owner/tenant_admin found for tenant %s (run bootstrap-admin first)", ErrStoreFailed, opts.TenantID)
		}
		if err != nil {
			return CreateAPIKeyResult{}, fmt.Errorf("%w: %v", ErrStoreFailed, err)
		}
	}

	var saActive bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM iam.service_accounts sa
			JOIN platform.tenants t ON t.id = sa.tenant_id AND t.deployment_id = $1::uuid AND t.status = 'active'
			WHERE sa.id = $2::uuid AND sa.tenant_id = $3::uuid AND sa.status = 'active'
		)
	`, opts.DeploymentID, opts.ServiceAccountID, opts.TenantID).Scan(&saActive); err != nil {
		return CreateAPIKeyResult{}, fmt.Errorf("%w: %v", ErrStoreFailed, err)
	}
	if !saActive {
		return CreateAPIKeyResult{}, fmt.Errorf("%w: active service account %s not found for tenant %s", ErrStoreFailed, opts.ServiceAccountID, opts.TenantID)
	}

	repo := &txAPIKeyRepo{
		tx:               tx,
		deploymentID:     opts.DeploymentID,
		actorUserID:      actorUserID,
		includeSendScope: opts.IncludeSendScope,
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	manager, err := apikey.New(apikey.Config{
		Keys:          keyMaterial,
		Repository:    repo,
		Clock:         fixedClock(now),
		AllowedScopes: []string{"tenant.read", "message.read", "message.send"},
		SendScopes:    []string{"message.send"},
	})
	if err != nil {
		return CreateAPIKeyResult{}, fmt.Errorf("%w: %v", ErrStoreFailed, err)
	}

	expiresAt := now.Add(opts.TTL).Truncate(time.Microsecond)
	keyID := uuid.NewString()
	createIn := apikey.CreateInput{
		ID:          keyID,
		TenantID:    opts.TenantID,
		PrincipalID: opts.ServiceAccountID,
		Scopes:      scopes,
		IPAllowlist: prefixes,
		ExpiresAt:   &expiresAt,
	}
	if opts.IncludeSendScope {
		sendTTL := maxSendAuthSession
		if opts.TTL < sendTTL {
			sendTTL = opts.TTL
		}
		sendExp := now.Add(sendTTL).Truncate(time.Microsecond)
		createIn.SendAuthorizationExpiresAt = &sendExp
		createIn.SendAuthorizationSessionID = uuid.NewString()
	}

	created, err := manager.Create(ctx, createIn)
	if err != nil {
		if repo.lastErr != nil {
			return CreateAPIKeyResult{}, fmt.Errorf("%w: %v", ErrStoreFailed, repo.lastErr)
		}
		return CreateAPIKeyResult{}, fmt.Errorf("%w: %v", ErrStoreFailed, err)
	}
	plaintext, err := created.Secret.Reveal()
	if err != nil {
		return CreateAPIKeyResult{}, fmt.Errorf("%w: %v", ErrStoreFailed, err)
	}

	meta, _ := json.Marshal(map[string]any{
		"visible_prefix": created.VisiblePrefix,
		"scopes":         scopes,
		"local_cli":      true,
	})
	if _, err := tx.Exec(ctx, `
		INSERT INTO audit.events (
			deployment_id, tenant_id, actor_type, actor_id, event_type,
			target_type, target_id, reason_code, metadata
		) VALUES (
			$1::uuid, $2::uuid, 'user', $3::uuid, 'auth.cli_api_key_created',
			'api_key', $4::uuid, 'quickstart_local_api_key', $5::jsonb
		)
	`, opts.DeploymentID, opts.TenantID, actorUserID, keyID, string(meta)); err != nil {
		return CreateAPIKeyResult{}, fmt.Errorf("%w: %v", ErrStoreFailed, err)
	}

	if err := tx.Commit(ctx); err != nil {
		return CreateAPIKeyResult{}, fmt.Errorf("%w: %v", ErrStoreFailed, err)
	}

	return CreateAPIKeyResult{
		KeyID:            keyID,
		TenantID:         opts.TenantID,
		ServiceAccountID: opts.ServiceAccountID,
		VisiblePrefix:    created.VisiblePrefix,
		Scopes:           scopes,
		ExpiresAt:        expiresAt,
		APIKey:           plaintext,
	}, nil
}
