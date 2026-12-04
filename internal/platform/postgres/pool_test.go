package postgres

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const testDeploymentID = "30000000-0000-4000-8000-000000000001"

func TestBuildConfigPinsExtendedProtocolTimeoutsAndRoleCheck(t *testing.T) {
	t.Parallel()
	parsed, err := buildConfig(Config{
		ConnectionString: "postgres://runtime:local-password@postgres:5432/sms?sslmode=disable",
		ApplicationName:  "control-api",
		DeploymentID:     testDeploymentID,
		RequiredRole:     "svc_control_api",
	})
	if err != nil {
		t.Fatal(err)
	}
	if parsed.ConnConfig.DefaultQueryExecMode.String() != "cache statement" ||
		parsed.ConnConfig.RuntimeParams["application_name"] != "control-api" ||
		parsed.ConnConfig.RuntimeParams["statement_timeout"] != "15000" ||
		parsed.AfterConnect == nil {
		t.Fatalf("unsafe or incomplete pool config: %#v", parsed.ConnConfig.RuntimeParams)
	}
}

func TestBuildConfigPinsWarmStandbySessionsReadOnly(t *testing.T) {
	t.Parallel()
	parsed, err := buildConfig(Config{
		ConnectionString: "postgres://runtime:local-password@postgres:5432/sms?sslmode=disable",
		ApplicationName:  "provider-gateway",
		DeploymentID:     testDeploymentID,
		RequiredRole:     standbyReadinessRole,
		ReadOnly:         true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if parsed.ConnConfig.RuntimeParams["default_transaction_read_only"] != "on" {
		t.Fatalf("standby pool is not read-only by default: %#v", parsed.ConnConfig.RuntimeParams)
	}

	primary, err := buildConfig(Config{
		ConnectionString: "postgres://runtime:local-password@postgres:5432/sms?sslmode=disable",
		ApplicationName:  "provider-gateway",
		DeploymentID:     testDeploymentID,
		RequiredRole:     "svc_routing",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, present := primary.ConnConfig.RuntimeParams["default_transaction_read_only"]; present {
		t.Fatal("primary pool unexpectedly inherited the standby read-only setting")
	}
}

func TestRuntimeRolesUseExclusiveFailClosedConnectionAudit(t *testing.T) {
	t.Parallel()
	parsed, err := buildConfig(Config{
		ConnectionString: "postgres://standby:local-password@postgres:5432/sms?sslmode=disable",
		ApplicationName:  "provider-gateway",
		DeploymentID:     testDeploymentID,
		RequiredRole:     standbyReadinessRole,
		ReadOnly:         true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if parsed.AfterConnect == nil {
		t.Fatal("standby pool lacks the connection role audit")
	}
	for _, required := range []string{
		"session_user = current_user",
		"session_user = $2",
		"current_user = $2",
		"login_role.rolname = $2",
		"all_memberships.member = login_role.oid",
		"NOT login_role.rolbypassrls",
		"NOT login_role.rolsuper",
	} {
		for name, query := range map[string]string{
			"standard": standardRoleSafetyQuery,
			"standby":  standbyRoleSafetyQuery,
		} {
			if !strings.Contains(query, required) {
				t.Fatalf("%s connection audit omits %q", name, required)
			}
		}
	}
	for _, required := range []string{
		"required_role.rolname = $1",
		"NOT required_role.rolcanlogin",
		"NOT required_role.rolinherit",
		"NOT required_role.rolsuper",
		"direct_membership.roleid = required_role.oid",
		"NOT direct_membership.admin_option",
		"direct_membership.inherit_option",
		"direct_membership.set_option",
		"inherited_membership.member = required_role.oid",
	} {
		if !strings.Contains(standardRoleSafetyQuery, required) {
			t.Fatalf("standard connection audit omits %q", required)
		}
	}
	if !strings.Contains(
		standbyRoleSafetyQuery, "pg_catalog.current_setting('transaction_read_only') = 'on'",
	) {
		t.Fatal("standby connection audit omits the read-only invariant")
	}
	if strings.Contains(standardRoleSafetyQuery, "transaction_read_only") {
		t.Fatal("primary role audit unexpectedly inherited standby-only policy")
	}
	for name, query := range map[string]string{
		"standard": standardRoleSafetyQuery,
		"standby":  standbyRoleSafetyQuery,
	} {
		for _, unqualified := range []string{
			"FROM pg_roles", "JOIN pg_roles", "FROM pg_auth_members",
		} {
			if strings.Contains(query, unqualified) {
				t.Fatalf("%s connection audit contains unqualified %q", name, unqualified)
			}
		}
	}
}

func TestRuntimePoolsRejectRoleSwitchStartupParameters(t *testing.T) {
	base := "postgres://sms_local_standby_readiness:local-password@postgres:5432/sms?sslmode=disable"
	attacks := []string{
		base + "&options=-c%20role%3Dsms_local_standby_readiness",
		base + "&options=-c%20statement_timeout%3D1000",
		base + "&%6fptions=-c%20session_authorization%3Dpostgres",
		base + "&role=sms_local_standby_readiness",
		base + "&session_authorization=postgres",
		base + "&OPTIONS=-c%20role%3Dsms_local_standby_readiness",
		"postgres://sms_local_routing:local-password@postgres:5432/sms?sslmode=disable&options=-c%20role%3Dsms_local_standby_readiness",
	}
	for _, runtime := range []struct {
		name         string
		requiredRole string
		readOnly     bool
	}{
		{name: "standard", requiredRole: "svc_routing"},
		{name: "standby", requiredRole: standbyReadinessRole, readOnly: true},
	} {
		for _, connectionString := range attacks {
			_, err := buildConfig(Config{
				ConnectionString: connectionString,
				ApplicationName:  "provider-gateway",
				DeploymentID:     testDeploymentID,
				RequiredRole:     runtime.requiredRole,
				ReadOnly:         runtime.readOnly,
			})
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("%s role-switch startup parameter accepted: %v", runtime.name, err)
			}
		}
	}
}

func TestAllRuntimePoolsRejectPGOptions(t *testing.T) {
	t.Setenv("PGOPTIONS", "-c role=sms_local_standby_readiness")
	base := Config{
		ConnectionString: "postgres://sms_local_standby_readiness:local-password@postgres:5432/sms?sslmode=disable",
		ApplicationName:  "provider-gateway",
		DeploymentID:     testDeploymentID,
	}
	for _, runtime := range []struct {
		name         string
		requiredRole string
		readOnly     bool
	}{
		{name: "standard", requiredRole: "svc_routing"},
		{name: "standby", requiredRole: standbyReadinessRole, readOnly: true},
	} {
		candidate := base
		candidate.RequiredRole = runtime.requiredRole
		candidate.ReadOnly = runtime.readOnly
		if _, err := buildConfig(candidate); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("%s inherited PGOPTIONS role switch: %v", runtime.name, err)
		}
	}
}

func TestStandbyRequiresReadOnlyConfig(t *testing.T) {
	_, err := buildConfig(Config{
		ConnectionString: "postgres://sms_local_standby_readiness:local-password@postgres:5432/sms?sslmode=disable",
		ApplicationName:  "provider-gateway",
		DeploymentID:     testDeploymentID,
		RequiredRole:     standbyReadinessRole,
	})
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("standby accepted without read-only configuration: %v", err)
	}
}

func TestStandardRoleConfusionAgainstDisposablePostgres(t *testing.T) {
	adminURL := os.Getenv("SMS_RUNTIME_ROLE_CONFUSION_ADMIN_URL")
	if adminURL == "" {
		adminURL = os.Getenv("SMS_STANDBY_ROLE_CONFUSION_ADMIN_URL")
	}
	if adminURL == "" {
		t.Skip("SMS_RUNTIME_ROLE_CONFUSION_ADMIN_URL is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	admin, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(context.Background())

	const (
		safeLogin       = "sms_test_control_api"
		privilegedLogin = "sms_test_standard_privileged"
		testPassword    = "standard-role-confusion-test-only"
	)
	_, err = admin.Exec(ctx, `
		CREATE ROLE svc_control_api
			NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
			NOREPLICATION NOBYPASSRLS;
		CREATE ROLE sms_test_control_api
			LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
			NOREPLICATION NOBYPASSRLS PASSWORD 'standard-role-confusion-test-only';
		GRANT svc_control_api TO sms_test_control_api
			WITH ADMIN FALSE, INHERIT TRUE, SET TRUE;
		CREATE ROLE sms_test_standard_extra
			NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
			NOREPLICATION NOBYPASSRLS;
		CREATE ROLE sms_test_standard_nested
			NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
			NOREPLICATION NOBYPASSRLS;
		CREATE ROLE sms_test_standard_privileged
			LOGIN SUPERUSER PASSWORD 'standard-role-confusion-test-only';
		GRANT sms_test_control_api TO sms_test_standard_privileged;
	`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = admin.Exec(context.Background(), `
			ALTER ROLE sms_test_standard_privileged RESET role;
			DROP ROLE IF EXISTS sms_test_standard_privileged;
			DROP ROLE IF EXISTS sms_test_control_api;
			DROP ROLE IF EXISTS svc_control_api;
			DROP ROLE IF EXISTS sms_test_standard_extra;
			DROP ROLE IF EXISTS sms_test_standard_nested;
		`)
	}()

	privilegedURL := postgresTestRoleURL(t, adminURL, privilegedLogin, testPassword)
	maliciousURL, err := url.Parse(privilegedURL)
	if err != nil {
		t.Fatal(err)
	}
	query := maliciousURL.Query()
	query.Set("options", "-c role="+safeLogin)
	maliciousURL.RawQuery = query.Encode()

	raw, err := pgx.Connect(ctx, privilegedURL)
	if err != nil {
		t.Fatalf("exploit precondition connection failed: %v", err)
	}
	if _, err := raw.Exec(ctx, "SET ROLE "+safeLogin); err != nil {
		t.Fatal(err)
	}
	var sessionRole, currentRole string
	if err := raw.QueryRow(ctx, "SELECT session_user,current_user").Scan(
		&sessionRole, &currentRole,
	); err != nil {
		t.Fatal(err)
	}
	if sessionRole != privilegedLogin || currentRole != safeLogin {
		t.Fatalf("exploit precondition changed: session=%q current=%q", sessionRole, currentRole)
	}
	var accepted bool
	if err := raw.QueryRow(
		ctx, standardRoleSafetyQuery, "svc_control_api", privilegedLogin,
	).Scan(&accepted); err != nil {
		t.Fatal(err)
	}
	if accepted {
		t.Fatal("standard audit accepted a switched role with privileged session authority")
	}
	if _, err := raw.Exec(ctx, "RESET ROLE"); err != nil {
		t.Fatal(err)
	}
	if err := raw.QueryRow(ctx, "SELECT current_user").Scan(&currentRole); err != nil {
		t.Fatal(err)
	}
	if currentRole != privilegedLogin {
		t.Fatalf("RESET ROLE did not recover privileged authority: %q", currentRole)
	}
	if err := raw.Close(ctx); err != nil {
		t.Fatal(err)
	}

	attackConfig := Config{
		ConnectionString: maliciousURL.String(),
		ApplicationName:  "control-api",
		DeploymentID:     testDeploymentID,
		RequiredRole:     "svc_control_api",
		MaxConnections:   1,
	}
	if _, err := Open(ctx, attackConfig); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("standard pool accepted privileged role-switch DSN: %v", err)
	}

	attackConfig.ConnectionString = privilegedURL
	if pool, err := Open(ctx, attackConfig); err == nil {
		pool.Close()
		t.Fatal("standard pool accepted content-reused privileged credential")
	}

	safeConfig := attackConfig
	safeConfig.ConnectionString = postgresTestRoleURL(t, adminURL, safeLogin, testPassword)
	safePool, err := Open(ctx, safeConfig)
	if err != nil {
		t.Fatalf("exact standard login rejected: %v", err)
	}
	safePool.Close()

	exerciseRuntimeMembershipAttacks(t, ctx, admin, safeConfig, []runtimeMembershipAttack{
		{
			name:   "extra direct membership",
			apply:  "GRANT sms_test_standard_extra TO sms_test_control_api WITH ADMIN FALSE, INHERIT TRUE, SET TRUE",
			repair: "REVOKE sms_test_standard_extra FROM sms_test_control_api",
		},
		{
			name:   "nested required-role membership",
			apply:  "GRANT sms_test_standard_nested TO svc_control_api WITH ADMIN FALSE, INHERIT TRUE, SET TRUE",
			repair: "REVOKE sms_test_standard_nested FROM svc_control_api",
		},
		{
			name:   "admin option enabled",
			apply:  "GRANT svc_control_api TO sms_test_control_api WITH ADMIN TRUE",
			repair: "GRANT svc_control_api TO sms_test_control_api WITH ADMIN FALSE, INHERIT TRUE, SET TRUE",
		},
		{
			name:   "inherit option disabled",
			apply:  "GRANT svc_control_api TO sms_test_control_api WITH INHERIT FALSE",
			repair: "GRANT svc_control_api TO sms_test_control_api WITH ADMIN FALSE, INHERIT TRUE, SET TRUE",
		},
		{
			name:   "set option disabled",
			apply:  "GRANT svc_control_api TO sms_test_control_api WITH SET FALSE",
			repair: "GRANT svc_control_api TO sms_test_control_api WITH ADMIN FALSE, INHERIT TRUE, SET TRUE",
		},
	})
	exerciseServerDefaultRoleSwitchAttack(
		t, ctx, admin, attackConfig, privilegedURL, privilegedLogin, safeLogin,
		"ALTER ROLE sms_test_standard_privileged SET role = 'sms_test_control_api'",
		"ALTER ROLE sms_test_standard_privileged RESET role",
	)
}

func TestStandbyRoleConfusionAgainstDisposablePostgres(t *testing.T) {
	adminURL := os.Getenv("SMS_STANDBY_ROLE_CONFUSION_ADMIN_URL")
	if adminURL == "" {
		t.Skip("SMS_STANDBY_ROLE_CONFUSION_ADMIN_URL is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	admin, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(context.Background())

	const (
		safeLogin       = "sms_test_standby_readiness"
		privilegedLogin = "sms_test_standby_privileged"
		testPassword    = "standby-role-confusion-test-only"
	)
	_, err = admin.Exec(ctx, `
		CREATE ROLE svc_standby_readiness
			NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
			NOREPLICATION NOBYPASSRLS;
		CREATE ROLE sms_test_standby_readiness
			LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
			NOREPLICATION NOBYPASSRLS PASSWORD 'standby-role-confusion-test-only';
		GRANT svc_standby_readiness TO sms_test_standby_readiness
			WITH ADMIN FALSE, INHERIT TRUE, SET TRUE;
		CREATE ROLE sms_test_standby_extra
			NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
			NOREPLICATION NOBYPASSRLS;
		CREATE ROLE sms_test_standby_nested
			NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
			NOREPLICATION NOBYPASSRLS;
		ALTER ROLE sms_test_standby_readiness
			SET default_transaction_read_only = on;
		CREATE ROLE sms_test_standby_privileged
			LOGIN SUPERUSER PASSWORD 'standby-role-confusion-test-only';
		GRANT sms_test_standby_readiness TO sms_test_standby_privileged;
	`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = admin.Exec(context.Background(), `
			ALTER ROLE sms_test_standby_privileged RESET role;
			DROP ROLE IF EXISTS sms_test_standby_privileged;
			DROP ROLE IF EXISTS sms_test_standby_readiness;
			DROP ROLE IF EXISTS svc_standby_readiness;
			DROP ROLE IF EXISTS sms_test_standby_extra;
			DROP ROLE IF EXISTS sms_test_standby_nested;
		`)
	}()

	privilegedURL := postgresTestRoleURL(t, adminURL, privilegedLogin, testPassword)
	maliciousURL, err := url.Parse(privilegedURL)
	if err != nil {
		t.Fatal(err)
	}
	query := maliciousURL.Query()
	query.Set("options", "-c role="+safeLogin+" -c default_transaction_read_only=on")
	maliciousURL.RawQuery = query.Encode()

	raw, err := pgx.Connect(ctx, privilegedURL)
	if err != nil {
		t.Fatalf("exploit precondition connection failed: %v", err)
	}
	if _, err := raw.Exec(ctx, `
		SET default_transaction_read_only=on;
		SET ROLE sms_test_standby_readiness;
	`); err != nil {
		t.Fatal(err)
	}
	var sessionRole, currentRole, readOnly string
	if err := raw.QueryRow(ctx, `
		SELECT session_user,current_user,current_setting('transaction_read_only')
	`).Scan(&sessionRole, &currentRole, &readOnly); err != nil {
		t.Fatal(err)
	}
	if sessionRole != privilegedLogin || currentRole != safeLogin || readOnly != "on" {
		t.Fatalf("exploit precondition changed: session=%q current=%q read_only=%q", sessionRole, currentRole, readOnly)
	}
	t.Logf("old bypass precondition: session=%s current=%s read_only=%s", sessionRole, currentRole, readOnly)
	var accepted bool
	if err := raw.QueryRow(
		ctx, standbyRoleSafetyQuery, standbyReadinessRole, privilegedLogin,
	).Scan(&accepted); err != nil {
		t.Fatal(err)
	}
	if accepted {
		t.Fatal("standby audit accepted a switched role with privileged session authority")
	}
	t.Log("new standby audit verdict: accepted=false")
	if _, err := raw.Exec(ctx, "RESET ROLE"); err != nil {
		t.Fatal(err)
	}
	if err := raw.QueryRow(ctx, "SELECT current_user").Scan(&currentRole); err != nil {
		t.Fatal(err)
	}
	if currentRole != privilegedLogin {
		t.Fatalf("RESET ROLE did not recover privileged authority: %q", currentRole)
	}
	t.Logf("RESET ROLE recovered current_user=%s", currentRole)
	if err := raw.Close(ctx); err != nil {
		t.Fatal(err)
	}

	attackConfig := Config{
		ConnectionString: maliciousURL.String(),
		ApplicationName:  "provider-gateway",
		DeploymentID:     testDeploymentID,
		RequiredRole:     standbyReadinessRole,
		ReadOnly:         true,
		MaxConnections:   1,
	}
	if _, err := Open(ctx, attackConfig); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("standby pool accepted privileged role-switch DSN: %v", err)
	}
	t.Log("privileged role-switch DSN rejected before connection")

	attackConfig.ConnectionString = privilegedURL
	if pool, err := Open(ctx, attackConfig); err == nil {
		pool.Close()
		t.Fatal("standby pool accepted content-reused privileged credential")
	}
	t.Log("content-reused privileged credential rejected by AfterConnect")

	safeConfig := attackConfig
	safeConfig.ConnectionString = postgresTestRoleURL(t, adminURL, safeLogin, testPassword)
	safePool, err := Open(ctx, safeConfig)
	if err != nil {
		t.Fatalf("exact standby login rejected: %v", err)
	}
	safePool.Close()
	t.Log("exact standby login accepted")

	exerciseRuntimeMembershipAttacks(t, ctx, admin, safeConfig, []runtimeMembershipAttack{
		{
			name:   "extra direct membership",
			apply:  "GRANT sms_test_standby_extra TO sms_test_standby_readiness WITH ADMIN FALSE, INHERIT TRUE, SET TRUE",
			repair: "REVOKE sms_test_standby_extra FROM sms_test_standby_readiness",
		},
		{
			name:   "nested required-role membership",
			apply:  "GRANT sms_test_standby_nested TO svc_standby_readiness WITH ADMIN FALSE, INHERIT TRUE, SET TRUE",
			repair: "REVOKE sms_test_standby_nested FROM svc_standby_readiness",
		},
		{
			name:   "admin option enabled",
			apply:  "GRANT svc_standby_readiness TO sms_test_standby_readiness WITH ADMIN TRUE",
			repair: "GRANT svc_standby_readiness TO sms_test_standby_readiness WITH ADMIN FALSE, INHERIT TRUE, SET TRUE",
		},
		{
			name:   "inherit option disabled",
			apply:  "GRANT svc_standby_readiness TO sms_test_standby_readiness WITH INHERIT FALSE",
			repair: "GRANT svc_standby_readiness TO sms_test_standby_readiness WITH ADMIN FALSE, INHERIT TRUE, SET TRUE",
		},
		{
			name:   "set option disabled",
			apply:  "GRANT svc_standby_readiness TO sms_test_standby_readiness WITH SET FALSE",
			repair: "GRANT svc_standby_readiness TO sms_test_standby_readiness WITH ADMIN FALSE, INHERIT TRUE, SET TRUE",
		},
	})
	exerciseServerDefaultRoleSwitchAttack(
		t, ctx, admin, attackConfig, privilegedURL, privilegedLogin, safeLogin,
		"ALTER ROLE sms_test_standby_privileged SET role = 'sms_test_standby_readiness'",
		"ALTER ROLE sms_test_standby_privileged RESET role",
	)
}

type runtimeMembershipAttack struct {
	name   string
	apply  string
	repair string
}

func exerciseRuntimeMembershipAttacks(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	config Config,
	attacks []runtimeMembershipAttack,
) {
	t.Helper()
	for _, attack := range attacks {
		if _, err := admin.Exec(ctx, attack.apply); err != nil {
			t.Fatalf("%s setup failed: %v", attack.name, err)
		}
		if pool, err := Open(ctx, config); err == nil {
			pool.Close()
			t.Fatalf("runtime pool accepted %s", attack.name)
		}
		if _, err := admin.Exec(ctx, attack.repair); err != nil {
			t.Fatalf("%s repair failed: %v", attack.name, err)
		}
		pool, err := Open(ctx, config)
		if err != nil {
			t.Fatalf("runtime pool remained unusable after repairing %s: %v", attack.name, err)
		}
		pool.Close()
	}
}

func exerciseServerDefaultRoleSwitchAttack(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	config Config,
	privilegedURL string,
	privilegedLogin string,
	safeLogin string,
	apply string,
	reset string,
) {
	t.Helper()
	if _, err := admin.Exec(ctx, apply); err != nil {
		t.Fatalf("server-default role-switch setup failed: %v", err)
	}
	resetNeeded := true
	defer func() {
		if resetNeeded {
			_, _ = admin.Exec(context.Background(), reset)
		}
	}()

	raw, err := pgx.Connect(ctx, privilegedURL)
	if err != nil {
		t.Fatalf("server-default role-switch precondition failed: %v", err)
	}
	var sessionRole, currentRole string
	if err := raw.QueryRow(ctx, "SELECT session_user,current_user").Scan(
		&sessionRole, &currentRole,
	); err != nil {
		_ = raw.Close(context.Background())
		t.Fatal(err)
	}
	if err := raw.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if sessionRole != privilegedLogin || currentRole != safeLogin {
		t.Fatalf(
			"server-default role-switch precondition changed: session=%q current=%q",
			sessionRole, currentRole,
		)
	}
	if pool, err := Open(ctx, config); err == nil {
		pool.Close()
		t.Fatal("runtime pool accepted a server-default role switch")
	}
	if _, err := admin.Exec(ctx, reset); err != nil {
		t.Fatalf("server-default role-switch reset failed: %v", err)
	}
	resetNeeded = false
}

func postgresTestRoleURL(t *testing.T, rawURL, username, password string) string {
	t.Helper()
	parsed, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	parsed.User = url.UserPassword(username, password)
	query := parsed.Query()
	query.Set("sslmode", "disable")
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func TestProductionRequiresVerifyFullTLSAndRuntimeRole(t *testing.T) {
	t.Parallel()
	tests := []Config{
		{
			ConnectionString: "postgres://runtime:secret@postgres.data.svc:5432/sms?sslmode=disable",
			ApplicationName:  "message-api", DeploymentID: testDeploymentID,
			RequiredRole: "svc_ingest", Production: true,
		},
		{
			ConnectionString: "postgres://runtime:secret@postgres.data.svc:5432/sms?sslmode=verify-full",
			ApplicationName:  "message-api", DeploymentID: testDeploymentID,
			RequiredRole: "owner_messaging", Production: true,
		},
		{
			ConnectionString: "postgres://runtime:secret@localhost:5432/sms?sslmode=verify-full",
			ApplicationName:  "message-api", DeploymentID: testDeploymentID,
			RequiredRole: "svc_ingest", Production: true,
		},
	}
	for index, config := range tests {
		if _, err := buildConfig(config); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("case %d: expected invalid config, got %v", index, err)
		}
	}

	valid := Config{
		ConnectionString: "postgres://runtime:secret@postgres.data.svc:5432/sms?sslmode=verify-full",
		ApplicationName:  "message-api", DeploymentID: testDeploymentID,
		RequiredRole: "svc_ingest", Production: true,
	}
	if _, err := buildConfig(valid); err != nil {
		t.Fatalf("valid production config rejected: %v", err)
	}
}

func TestMediaRuntimeRolesAreApprovedButOwnerRoleIsNot(t *testing.T) {
	t.Parallel()
	base := Config{
		ConnectionString: "postgres://runtime:local-password@postgres:5432/sms?sslmode=disable",
		ApplicationName:  "media-gateway",
		DeploymentID:     testDeploymentID,
		RequiredRole:     "svc_media_gateway",
	}
	if _, err := buildConfig(base); err != nil {
		t.Fatalf("media gateway runtime role rejected: %v", err)
	}
	base.ApplicationName = "media-object-gateway"
	base.RequiredRole = "svc_media_object_gateway"
	if _, err := buildConfig(base); err != nil {
		t.Fatalf("media object gateway runtime role rejected: %v", err)
	}
	base.RequiredRole = "owner_media"
	if _, err := buildConfig(base); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("media owner role accepted as a runtime role: %v", err)
	}
	base.RequiredRole = standbyReadinessRole
	base.ReadOnly = true
	if _, err := buildConfig(base); err != nil {
		t.Fatalf("standby readiness runtime role rejected: %v", err)
	}
}

func TestScopeValidationRejectsCrossDeploymentAndMalformedIdentifiers(t *testing.T) {
	t.Parallel()
	valid := Scope{
		DeploymentID: testDeploymentID,
		TenantID:     "40000000-0000-4000-8000-00000000000a",
		ActorID:      "60000000-0000-4000-8000-00000000000a",
		RequestID:    "70000000-0000-4000-8000-00000000000a",
	}
	if !validScope(valid, true) {
		t.Fatal("valid tenant scope rejected")
	}
	for _, mutate := range []func(*Scope){
		func(scope *Scope) { scope.DeploymentID = "deployment-a" },
		func(scope *Scope) { scope.TenantID = strings.ToUpper(scope.TenantID) },
		func(scope *Scope) { scope.ActorID = "attacker' OR true --" },
		func(scope *Scope) { scope.RequestID = "00000000-0000-0000-0000-000000000000" },
	} {
		candidate := valid
		mutate(&candidate)
		if validScope(candidate, true) {
			t.Fatalf("invalid scope accepted: %#v", candidate)
		}
	}
	valid.TenantID = ""
	if !validScope(valid, false) {
		t.Fatal("valid deployment scope rejected")
	}
}

func TestConfigErrorsDoNotContainConnectionString(t *testing.T) {
	t.Parallel()
	const secret = "do-not-leak-database-password"
	_, err := buildConfig(Config{
		ConnectionString: "postgres://runtime:" + secret + "@postgres:5432/%zz",
		ApplicationName:  "control-api", DeploymentID: testDeploymentID,
		RequiredRole: "svc_control_api", ConnectTimeout: time.Second,
	})
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("configuration error leaked a credential: %v", err)
	}
}
