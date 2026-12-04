// Package postgres owns the production PostgreSQL connection and transaction
// boundary. Tenant and deployment context is always transaction-local so a
// pooled connection cannot retain authorization state between requests.
package postgres

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrInvalidConfig      = errors.New("invalid PostgreSQL configuration")
	ErrUnavailable        = errors.New("PostgreSQL unavailable")
	ErrInvalidScope       = errors.New("invalid PostgreSQL transaction scope")
	ErrUnsafeDatabaseRole = errors.New("unsafe PostgreSQL runtime role")
)

const (
	defaultConnectTimeout = 5 * time.Second
	defaultStatementLimit = 15 * time.Second
	defaultMaxConnections = 20
	standbyReadinessRole  = "svc_standby_readiness"
)

var runtimeRoles = map[string]struct{}{
	"svc_control_api":          {},
	"svc_ingest":               {},
	"svc_compliance":           {},
	"svc_billing":              {},
	"svc_routing":              {},
	"svc_scheduler":            {},
	"svc_dlr":                  {},
	"svc_archive":              {},
	"svc_audit_writer":         {},
	"svc_media_gateway":        {},
	"svc_media_object_gateway": {},
	standbyReadinessRole:       {},
}

const standardRoleSafetyQuery = `
	SELECT EXISTS (
		SELECT 1
		FROM pg_catalog.pg_roles AS login_role
		JOIN pg_catalog.pg_roles AS required_role ON required_role.rolname = $1
		WHERE login_role.rolname = $2
		  AND session_user = current_user
		  AND session_user = $2
		  AND current_user = $2
		  AND login_role.rolcanlogin
		  AND login_role.rolinherit
		  AND NOT login_role.rolsuper
		  AND NOT login_role.rolcreatedb
		  AND NOT login_role.rolcreaterole
		  AND NOT login_role.rolreplication
		  AND NOT login_role.rolbypassrls
		  AND NOT required_role.rolcanlogin
		  AND NOT required_role.rolinherit
		  AND NOT required_role.rolsuper
		  AND NOT required_role.rolcreatedb
		  AND NOT required_role.rolcreaterole
		  AND NOT required_role.rolreplication
		  AND NOT required_role.rolbypassrls
		  AND 1 = (
			SELECT count(*)
			FROM pg_catalog.pg_auth_members AS direct_membership
			WHERE direct_membership.member = login_role.oid
			  AND direct_membership.roleid = required_role.oid
			  AND NOT direct_membership.admin_option
			  AND direct_membership.inherit_option
			  AND direct_membership.set_option
		  )
		  AND 1 = (
			SELECT count(*)
			FROM pg_catalog.pg_auth_members AS all_memberships
			WHERE all_memberships.member = login_role.oid
		  )
		  AND NOT EXISTS (
			SELECT 1
			FROM pg_catalog.pg_auth_members AS inherited_membership
			WHERE inherited_membership.member = required_role.oid
		)
	)
`

// The passive provider is a readiness probe, not a dormant data-plane worker.
// Its login must inherit exactly one direct group membership, the dedicated
// NOLOGIN readiness role, and the connection must already be read-only. This
// makes a reused primary/svc_routing credential fail before readiness can pass.
const standbyRoleSafetyQuery = `
	SELECT EXISTS (
		SELECT 1
		FROM pg_catalog.pg_roles AS login_role
		JOIN pg_catalog.pg_roles AS readiness_role ON readiness_role.rolname = $1
		WHERE login_role.rolname = $2
		  AND session_user = current_user
		  AND session_user = $2
		  AND current_user = $2
		  AND login_role.rolcanlogin
		  AND login_role.rolinherit
		  AND NOT login_role.rolsuper
		  AND NOT login_role.rolcreatedb
		  AND NOT login_role.rolcreaterole
		  AND NOT login_role.rolreplication
		  AND NOT login_role.rolbypassrls
		  AND NOT readiness_role.rolcanlogin
		  AND NOT readiness_role.rolinherit
		  AND NOT readiness_role.rolsuper
		  AND NOT readiness_role.rolcreatedb
		  AND NOT readiness_role.rolcreaterole
		  AND NOT readiness_role.rolreplication
		  AND NOT readiness_role.rolbypassrls
		  AND pg_catalog.current_setting('transaction_read_only') = 'on'
		  AND 1 = (
			SELECT count(*)
			FROM pg_catalog.pg_auth_members AS direct_membership
			WHERE direct_membership.member = login_role.oid
			  AND direct_membership.roleid = readiness_role.oid
			  AND NOT direct_membership.admin_option
			  AND direct_membership.inherit_option
			  AND direct_membership.set_option
		  )
		  AND 1 = (
			SELECT count(*)
			FROM pg_catalog.pg_auth_members AS all_memberships
			WHERE all_memberships.member = login_role.oid
		  )
		  AND NOT EXISTS (
			SELECT 1
			FROM pg_catalog.pg_auth_members AS inherited_membership
			WHERE inherited_membership.member = readiness_role.oid
		  )
	)
`

type Config struct {
	ConnectionString string
	ApplicationName  string
	DeploymentID     string
	RequiredRole     string
	Production       bool
	ReadOnly         bool
	MinConnections   int32
	MaxConnections   int32
	ConnectTimeout   time.Duration
	StatementTimeout time.Duration
}

type Pool struct {
	inner        *pgxpool.Pool
	deploymentID string
}

func Open(ctx context.Context, config Config) (*Pool, error) {
	if ctx == nil {
		return nil, ErrInvalidConfig
	}
	poolConfig, err := buildConfig(config)
	if err != nil {
		return nil, err
	}
	inner, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return nil, ErrUnavailable
	}
	if err := inner.Ping(ctx); err != nil {
		inner.Close()
		return nil, ErrUnavailable
	}
	return &Pool{inner: inner, deploymentID: config.DeploymentID}, nil
}

func buildConfig(config Config) (*pgxpool.Config, error) {
	applyDefaults(&config)
	if err := validateConfig(config); err != nil {
		return nil, err
	}
	parsed, err := pgxpool.ParseConfig(config.ConnectionString)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	standby := config.RequiredRole == standbyReadinessRole
	if unsafeRuntimeRoleStartupParams(parsed.ConnConfig.RuntimeParams) ||
		(standby && !config.ReadOnly) {
		return nil, ErrInvalidConfig
	}
	if config.Production && (parsed.ConnConfig.TLSConfig == nil ||
		parsed.ConnConfig.TLSConfig.InsecureSkipVerify ||
		parsed.ConnConfig.TLSConfig.ServerName == "") {
		return nil, ErrInvalidConfig
	}

	parsed.MinConns = config.MinConnections
	parsed.MaxConns = config.MaxConnections
	parsed.ConnConfig.ConnectTimeout = config.ConnectTimeout
	parsed.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeCacheStatement
	parsed.ConnConfig.RuntimeParams["application_name"] = config.ApplicationName
	parsed.ConnConfig.RuntimeParams["statement_timeout"] = durationMilliseconds(config.StatementTimeout)
	parsed.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"] = durationMilliseconds(config.StatementTimeout)
	parsed.ConnConfig.RuntimeParams["lock_timeout"] = durationMilliseconds(minDuration(config.StatementTimeout/3, 5*time.Second))
	if config.ReadOnly {
		// This is a process/session default, not a database privilege boundary.
		// Callers must still use an independently constrained login/role.
		parsed.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
	}

	roleSafetyQuery := standardRoleSafetyQuery
	roleSafetyArgs := []any{config.RequiredRole, parsed.ConnConfig.User}
	if standby {
		roleSafetyQuery = standbyRoleSafetyQuery
	}
	parsed.AfterConnect = func(ctx context.Context, connection *pgx.Conn) error {
		var safe bool
		err := connection.QueryRow(ctx, roleSafetyQuery, roleSafetyArgs...).Scan(&safe)
		if err != nil || !safe {
			return ErrUnsafeDatabaseRole
		}
		return nil
	}
	return parsed, nil
}

func unsafeRuntimeRoleStartupParams(runtimeParams map[string]string) bool {
	for key := range runtimeParams {
		switch strings.ToLower(key) {
		case "options", "role", "session_authorization":
			return true
		}
	}
	return false
}

func applyDefaults(config *Config) {
	if config.ConnectTimeout == 0 {
		config.ConnectTimeout = defaultConnectTimeout
	}
	if config.StatementTimeout == 0 {
		config.StatementTimeout = defaultStatementLimit
	}
	if config.MaxConnections == 0 {
		config.MaxConnections = defaultMaxConnections
	}
}

func validateConfig(config Config) error {
	if len(config.ConnectionString) < 1 || len(config.ConnectionString) > 8192 ||
		len(config.ApplicationName) < 1 || len(config.ApplicationName) > 63 ||
		strings.ContainsAny(config.ApplicationName, "\x00\r\n") ||
		!validUUID(config.DeploymentID) {
		return ErrInvalidConfig
	}
	if _, ok := runtimeRoles[config.RequiredRole]; !ok {
		return ErrInvalidConfig
	}
	if config.MinConnections < 0 || config.MaxConnections < 1 ||
		config.MinConnections > config.MaxConnections || config.MaxConnections > 500 {
		return ErrInvalidConfig
	}
	if config.ConnectTimeout <= 0 || config.ConnectTimeout > 30*time.Second ||
		config.StatementTimeout <= 0 || config.StatementTimeout > 5*time.Minute {
		return ErrInvalidConfig
	}
	parsed, err := url.Parse(config.ConnectionString)
	if err != nil || (parsed.Scheme != "postgres" && parsed.Scheme != "postgresql") ||
		parsed.Hostname() == "" || parsed.User == nil || parsed.User.Username() == "" {
		return ErrInvalidConfig
	}
	if config.Production {
		host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
		if parsed.Query().Get("sslmode") != "verify-full" || host == "localhost" ||
			host == "127.0.0.1" || host == "::1" || strings.HasSuffix(host, ".localhost") {
			return ErrInvalidConfig
		}
	}
	return nil
}

type Scope struct {
	DeploymentID string
	TenantID     string
	ActorID      string
	RequestID    string
}

func (p *Pool) WithinTenantTx(ctx context.Context, scope Scope, callback func(pgx.Tx) error) error {
	return p.withinScope(ctx, scope, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, true, callback)
}

func (p *Pool) WithinSerializableTenantTx(ctx context.Context, scope Scope, callback func(pgx.Tx) error) error {
	return p.withinScope(ctx, scope, pgx.TxOptions{IsoLevel: pgx.Serializable}, true, callback)
}

func (p *Pool) WithinDeploymentTx(ctx context.Context, scope Scope, callback func(pgx.Tx) error) error {
	return p.withinScope(ctx, scope, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, false, callback)
}

func (p *Pool) withinScope(ctx context.Context, scope Scope, options pgx.TxOptions, tenantRequired bool, callback func(pgx.Tx) error) error {
	if p == nil || p.inner == nil || ctx == nil || callback == nil ||
		scope.DeploymentID != p.deploymentID || !validScope(scope, tenantRequired) {
		return ErrInvalidScope
	}
	transaction, err := p.inner.BeginTx(ctx, options)
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = transaction.Rollback(context.Background()) }()

	if _, err := transaction.Exec(ctx, `
		SELECT
			set_config('app.deployment_id', $1, true),
			set_config('app.tenant_id', $2, true),
			set_config('app.actor_id', $3, true),
			set_config('app.request_id', $4, true)
	`, scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID); err != nil {
		return ErrUnavailable
	}
	if err := callback(transaction); err != nil {
		return err
	}
	if err := transaction.Commit(ctx); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (p *Pool) Ping(ctx context.Context) error {
	if p == nil || p.inner == nil || ctx == nil {
		return ErrUnavailable
	}
	if err := p.inner.Ping(ctx); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (p *Pool) Close() {
	if p != nil && p.inner != nil {
		p.inner.Close()
	}
}

func validScope(scope Scope, tenantRequired bool) bool {
	if !validUUID(scope.DeploymentID) || (tenantRequired && !validUUID(scope.TenantID)) ||
		(!tenantRequired && scope.TenantID != "") {
		return false
	}
	return (scope.ActorID == "" || validUUID(scope.ActorID)) &&
		(scope.RequestID == "" || validUUID(scope.RequestID))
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

func durationMilliseconds(value time.Duration) string {
	return strconv.FormatInt(value.Milliseconds(), 10)
}

func minDuration(left, right time.Duration) time.Duration {
	if left < right {
		return left
	}
	return right
}
