// Package bootstrap implements audited, one-time, idempotent platform
// administrator provisioning. Re-running against an already-bootstrapped
// deployment never overwrites existing credentials, roles, or security state.
package bootstrap

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const (
	DefaultRoleCode       = "platform_owner"
	DefaultTenantRoleCode = "tenant_owner"
	DefaultLocale         = "en-US"
	DefaultReasonCode     = "initial_admin_bootstrap"
	MinPasswordLength     = 16
	maxAuthResponseBytes  = 64 * 1024
)

var (
	ErrInvalidInput         = errors.New("admin bootstrap: invalid input")
	ErrAlreadyBootstrapped  = errors.New("admin bootstrap: platform administrator already exists for deployment")
	ErrDeploymentNotFound   = errors.New("admin bootstrap: active deployment not found")
	ErrRoleNotFound         = errors.New("admin bootstrap: active platform role not found")
	ErrAuthProvisionFailed  = errors.New("admin bootstrap: auth user provisioning failed")
	ErrStoreFailed          = errors.New("admin bootstrap: database provisioning failed")
	reasonCodePattern       = regexp.MustCompile(`^[a-z][a-z0-9_]{1,62}$`)
	localePattern           = regexp.MustCompile(`^[a-z]{2}(?:-[A-Z]{2})?$`)
	allowedPlatformRoleCode = map[string]struct{}{
		"platform_owner": {},
		"platform_admin": {},
	}
	allowedTenantRoleCode = map[string]struct{}{
		"tenant_owner": {},
		"tenant_admin": {},
	}
)

// Options configures a single bootstrap-admin execution.
type Options struct {
	DeploymentID          string
	Email                 string
	Password              string
	RoleCode              string
	TenantID              string
	TenantRoleCode        string
	Locale                string
	ReasonCode            string
	RequirePasswordChange bool
	FailIfExists          bool
}

// Result reports the non-secret outcome of a bootstrap operation.
type Result struct {
	Status                 string `json:"status"`
	DeploymentID           string `json:"deployment_id"`
	UserID                 string `json:"user_id,omitempty"`
	RoleCode               string `json:"role_code"`
	TenantID               string `json:"tenant_id,omitempty"`
	TenantRoleCode         string `json:"tenant_role_code,omitempty"`
	PasswordChangeRequired bool   `json:"password_change_required"`
	AuditRecorded          bool   `json:"audit_recorded"`
}

// AuthAdminClient creates a confirmed user in the backing Auth service (GoTrue).
type AuthAdminClient interface {
	CreateUser(ctx context.Context, email, password string) (userID string, err error)
}

// Store persists the IAM profile, platform membership, security gate, and audit record.
type Store interface {
	HasActivePlatformAdmin(ctx context.Context, deploymentID string) (bool, error)
	LookupActivePlatformRole(ctx context.Context, deploymentID, roleCode string) (roleID string, err error)
	CommitPlatformAdmin(ctx context.Context, record CommitRecord) error
}

// CommitRecord is written atomically after the Auth user is created.
type CommitRecord struct {
	DeploymentID          string
	UserID                string
	RoleID                string
	RoleCode              string
	TenantID              string
	TenantRoleCode        string
	Locale                string
	ReasonCode            string
	RequirePasswordChange bool
}

// Validate normalizes and enforces all input invariants before any network or DB call.
func (o *Options) Validate() error {
	if o == nil {
		return ErrInvalidInput
	}
	o.DeploymentID = strings.TrimSpace(o.DeploymentID)
	if _, err := uuid.Parse(o.DeploymentID); err != nil {
		return fmt.Errorf("%w: deployment_id must be a valid UUID", ErrInvalidInput)
	}
	o.Email = strings.ToLower(strings.TrimSpace(o.Email))
	addr, err := mail.ParseAddress(o.Email)
	if err != nil || addr.Address != o.Email || !strings.Contains(o.Email, "@") {
		return fmt.Errorf("%w: email must be a valid address", ErrInvalidInput)
	}
	if len(o.Password) < MinPasswordLength {
		return fmt.Errorf("%w: password must be at least %d characters", ErrInvalidInput, MinPasswordLength)
	}
	if strings.TrimSpace(o.RoleCode) == "" {
		o.RoleCode = DefaultRoleCode
	} else {
		o.RoleCode = strings.ToLower(strings.TrimSpace(o.RoleCode))
	}
	if _, ok := allowedPlatformRoleCode[o.RoleCode]; !ok {
		return fmt.Errorf("%w: role_code must be platform_owner or platform_admin", ErrInvalidInput)
	}
	o.TenantID = strings.TrimSpace(o.TenantID)
	if o.TenantID != "" {
		if _, err := uuid.Parse(o.TenantID); err != nil {
			return fmt.Errorf("%w: tenant_id must be a valid UUID", ErrInvalidInput)
		}
		if strings.TrimSpace(o.TenantRoleCode) == "" {
			o.TenantRoleCode = DefaultTenantRoleCode
		} else {
			o.TenantRoleCode = strings.ToLower(strings.TrimSpace(o.TenantRoleCode))
		}
		if _, ok := allowedTenantRoleCode[o.TenantRoleCode]; !ok {
			return fmt.Errorf("%w: tenant_role_code must be tenant_owner or tenant_admin", ErrInvalidInput)
		}
	} else {
		o.TenantRoleCode = ""
	}
	if strings.TrimSpace(o.Locale) == "" {
		o.Locale = DefaultLocale
	} else {
		o.Locale = strings.TrimSpace(o.Locale)
	}
	if !localePattern.MatchString(o.Locale) {
		return fmt.Errorf("%w: invalid locale format", ErrInvalidInput)
	}
	if strings.TrimSpace(o.ReasonCode) == "" {
		o.ReasonCode = DefaultReasonCode
	} else {
		o.ReasonCode = strings.ToLower(strings.TrimSpace(o.ReasonCode))
	}
	if !reasonCodePattern.MatchString(o.ReasonCode) {
		return fmt.Errorf("%w: invalid reason_code format", ErrInvalidInput)
	}
	return nil
}

// GeneratePassword returns a cryptographically random 24-character password.
func GeneratePassword() (string, error) {
	raw := make([]byte, 18)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return "Sf!" + base64.RawURLEncoding.EncodeToString(raw), nil
}

// Execute performs an audited, idempotent one-time platform admin bootstrap.
func Execute(ctx context.Context, authClient AuthAdminClient, store Store, opts Options) (Result, error) {
	if ctx == nil || authClient == nil || store == nil {
		return Result{}, ErrInvalidInput
	}
	if err := opts.Validate(); err != nil {
		return Result{}, err
	}

	exists, err := store.HasActivePlatformAdmin(ctx, opts.DeploymentID)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrStoreFailed, err)
	}
	if exists {
		res := Result{
			Status:                 "already_bootstrapped",
			DeploymentID:           opts.DeploymentID,
			RoleCode:               opts.RoleCode,
			PasswordChangeRequired: opts.RequirePasswordChange,
			AuditRecorded:          false,
		}
		if opts.FailIfExists {
			return res, ErrAlreadyBootstrapped
		}
		return res, nil
	}

	roleID, err := store.LookupActivePlatformRole(ctx, opts.DeploymentID, opts.RoleCode)
	if err != nil {
		return Result{}, err
	}

	userID, err := authClient.CreateUser(ctx, opts.Email, opts.Password)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrAuthProvisionFailed, err)
	}
	if _, err := uuid.Parse(userID); err != nil {
		return Result{}, fmt.Errorf("%w: auth service returned non-UUID user id", ErrAuthProvisionFailed)
	}

	if err := store.CommitPlatformAdmin(ctx, CommitRecord{
		DeploymentID:          opts.DeploymentID,
		UserID:                userID,
		RoleID:                roleID,
		RoleCode:              opts.RoleCode,
		TenantID:              opts.TenantID,
		TenantRoleCode:        opts.TenantRoleCode,
		Locale:                opts.Locale,
		ReasonCode:            opts.ReasonCode,
		RequirePasswordChange: opts.RequirePasswordChange,
	}); err != nil {
		if errors.Is(err, ErrAlreadyBootstrapped) {
			res := Result{
				Status:                 "already_bootstrapped",
				DeploymentID:           opts.DeploymentID,
				RoleCode:               opts.RoleCode,
				PasswordChangeRequired: opts.RequirePasswordChange,
				AuditRecorded:          false,
			}
			if opts.FailIfExists {
				return res, ErrAlreadyBootstrapped
			}
			return res, nil
		}
		return Result{}, fmt.Errorf("%w: %v", ErrStoreFailed, err)
	}

	return Result{
		Status:                 "bootstrapped",
		DeploymentID:           opts.DeploymentID,
		UserID:                 userID,
		RoleCode:               opts.RoleCode,
		TenantID:               opts.TenantID,
		TenantRoleCode:         opts.TenantRoleCode,
		PasswordChangeRequired: opts.RequirePasswordChange,
		AuditRecorded:          true,
	}, nil
}

// GoTrueAdminClient calls the GoTrue /admin/users endpoint with a service_role JWT.
type GoTrueAdminClient struct {
	BaseURL    string
	AdminToken string
	HTTPClient *http.Client
}

// CreateUser creates a confirmed email/password account without logging credentials.
func (c *GoTrueAdminClient) CreateUser(ctx context.Context, email, password string) (string, error) {
	if c == nil || strings.TrimSpace(c.BaseURL) == "" || strings.TrimSpace(c.AdminToken) == "" {
		return "", ErrInvalidInput
	}
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	payload, err := json.Marshal(map[string]any{
		"email":         email,
		"password":      password,
		"email_confirm": true,
	})
	if err != nil {
		return "", err
	}
	endpoint := strings.TrimRight(strings.TrimSpace(c.BaseURL), "/") + "/admin/users"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(c.AdminToken))

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAuthResponseBytes+1))
	if err != nil {
		return "", err
	}
	if len(body) > maxAuthResponseBytes {
		return "", errors.New("auth admin response exceeded size limit")
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("auth admin endpoint returned status %d", resp.StatusCode)
	}
	var parsed struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || strings.TrimSpace(parsed.ID) == "" {
		return "", errors.New("auth admin response missing user id")
	}
	return strings.TrimSpace(parsed.ID), nil
}

// PostgresStore executes privileged admin bootstrap queries via a migration/admin connection.
type PostgresStore struct {
	Conn *pgx.Conn
}

func (s *PostgresStore) HasActivePlatformAdmin(ctx context.Context, deploymentID string) (bool, error) {
	if s == nil || s.Conn == nil {
		return false, ErrInvalidInput
	}
	var exists bool
	err := s.Conn.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM iam.platform_memberships pm
			JOIN iam.roles r ON r.id = pm.role_id
			WHERE pm.deployment_id = $1::uuid
			  AND pm.status = 'active'
			  AND r.scope = 'platform'
			  AND r.code IN ('platform_owner', 'platform_admin')
			  AND (pm.valid_until IS NULL OR pm.valid_until > statement_timestamp())
		)
	`, deploymentID).Scan(&exists)
	return exists, err
}

func (s *PostgresStore) LookupActivePlatformRole(ctx context.Context, deploymentID, roleCode string) (string, error) {
	if s == nil || s.Conn == nil {
		return "", ErrInvalidInput
	}
	var activeDeployment bool
	if err := s.Conn.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM platform.deployments WHERE id = $1::uuid AND status = 'active'
		)
	`, deploymentID).Scan(&activeDeployment); err != nil {
		return "", err
	}
	if !activeDeployment {
		return "", ErrDeploymentNotFound
	}
	var roleID string
	err := s.Conn.QueryRow(ctx, `
		SELECT id::text
		FROM iam.roles
		WHERE tenant_id IS NULL
		  AND scope = 'platform'
		  AND code = $1
		  AND status = 'active'
		LIMIT 1
	`, roleCode).Scan(&roleID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrRoleNotFound
	}
	return roleID, err
}

func (s *PostgresStore) CommitPlatformAdmin(ctx context.Context, rec CommitRecord) error {
	if s == nil || s.Conn == nil {
		return ErrInvalidInput
	}
	tx, err := s.Conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Serialize concurrent bootstrap attempts per deployment via transactional advisory lock.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('smsforge_bootstrap_admin'), hashtext($1))`, rec.DeploymentID); err != nil {
		return err
	}

	var exists bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM iam.platform_memberships pm
			JOIN iam.roles r ON r.id = pm.role_id
			WHERE pm.deployment_id = $1::uuid
			  AND pm.status = 'active'
			  AND r.scope = 'platform'
			  AND r.code IN ('platform_owner', 'platform_admin')
			  AND (pm.valid_until IS NULL OR pm.valid_until > statement_timestamp())
		)
	`, rec.DeploymentID).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return ErrAlreadyBootstrapped
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO iam.profiles (id, locale, status)
		VALUES ($1::uuid, $2, 'active')
		ON CONFLICT (id) DO NOTHING
	`, rec.UserID, rec.Locale); err != nil {
		return err
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO iam.platform_memberships (
			deployment_id, user_id, role_id, status, valid_from, reason_code
		)
		VALUES ($1::uuid, $2::uuid, $3::uuid, 'active', statement_timestamp() - interval '1 second', $4)
	`, rec.DeploymentID, rec.UserID, rec.RoleID, rec.ReasonCode); err != nil {
		return err
	}

	if rec.TenantID != "" {
		tenantRoleCode := rec.TenantRoleCode
		if tenantRoleCode == "" {
			tenantRoleCode = DefaultTenantRoleCode
		}
		var tenantExists bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM platform.tenants
				WHERE id = $1::uuid AND deployment_id = $2::uuid AND status = 'active'
			)
		`, rec.TenantID, rec.DeploymentID).Scan(&tenantExists); err != nil {
			return err
		}
		if !tenantExists {
			return fmt.Errorf("active tenant %s not found in deployment %s", rec.TenantID, rec.DeploymentID)
		}
		var tenantRoleID string
		if err := tx.QueryRow(ctx, `
			SELECT id::text FROM iam.roles
			WHERE tenant_id IS NULL AND scope = 'tenant' AND code = $1 AND status = 'active'
			LIMIT 1
		`, tenantRoleCode).Scan(&tenantRoleID); err != nil {
			return fmt.Errorf("active tenant role %s not found: %w", tenantRoleCode, err)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO iam.memberships (
				user_id, tenant_id, role_id, status, valid_from, invited_by, modified_by
			)
			VALUES ($1::uuid, $2::uuid, $3::uuid, 'active', statement_timestamp() - interval '1 second', $1::uuid, $1::uuid)
		`, rec.UserID, rec.TenantID, tenantRoleID); err != nil {
			return err
		}
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO iam.subject_security_state (user_id, password_change_required)
		VALUES ($1::uuid, $2)
		ON CONFLICT (user_id) DO NOTHING
	`, rec.UserID, rec.RequirePasswordChange); err != nil {
		return err
	}

	metadata, err := json.Marshal(map[string]any{
		"role_code":                rec.RoleCode,
		"password_change_required": rec.RequirePasswordChange,
	})
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO audit.events (
			deployment_id, tenant_id, actor_type, event_type,
			target_type, target_id, reason_code, metadata
		)
		VALUES (
			$1::uuid, NULL, 'system', 'auth.admin_bootstrapped',
			'auth_user', $2::uuid, $3, $4::jsonb
		)
	`, rec.DeploymentID, rec.UserID, rec.ReasonCode, string(metadata)); err != nil {
		return err
	}

	return tx.Commit(ctx)
}
