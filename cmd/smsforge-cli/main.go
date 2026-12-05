package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/kosmazlabs/smsforge/internal/auth/bootstrap"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		printUsage()
		return 2
	}
	switch args[0] {
	case "bootstrap-admin":
		return runBootstrapAdmin(args[1:])
	case "create-api-key":
		return runCreateAPIKey(args[1:])
	case "-h", "--help", "help":
		printUsage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", args[0])
		printUsage()
		return 2
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "Usage: smsforge-cli <command> [flags]")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Commands:")
	fmt.Fprintln(os.Stderr, "  bootstrap-admin   Idempotently create the initial audited platform administrator")
	fmt.Fprintln(os.Stderr, "  create-api-key    Issue a local Quickstart API key (prints reveal-once key)")
}

func runBootstrapAdmin(args []string) int {
	fs := flag.NewFlagSet("bootstrap-admin", flag.ContinueOnError)
	authURL := fs.String("auth-url", os.Getenv("GOTRUE_URL"), "GoTrue base URL (or GOTRUE_URL)")
	authToken := fs.String("auth-admin-token", os.Getenv("GOTRUE_ADMIN_TOKEN"), "GoTrue service_role JWT (or GOTRUE_ADMIN_TOKEN)")
	dbURL := fs.String("database-url", os.Getenv("DATABASE_URL"), "Admin PostgreSQL DSN (or DATABASE_URL)")
	deploymentID := fs.String("deployment-id", os.Getenv("DEPLOYMENT_ID"), "Deployment UUID (or DEPLOYMENT_ID)")
	tenantID := fs.String("tenant-id", os.Getenv("BOOTSTRAP_TENANT_ID"), "Optional tenant UUID to attach initial admin as tenant_owner (or BOOTSTRAP_TENANT_ID)")
	tenantRoleCode := fs.String("tenant-role-code", bootstrap.DefaultTenantRoleCode, "Tenant role code when --tenant-id is set: tenant_owner or tenant_admin")
	email := fs.String("email", os.Getenv("BOOTSTRAP_ADMIN_EMAIL"), "Initial admin email (or BOOTSTRAP_ADMIN_EMAIL)")
	password := fs.String("password", os.Getenv("BOOTSTRAP_ADMIN_PASSWORD"), "Initial admin password >= 16 chars (or BOOTSTRAP_ADMIN_PASSWORD)")
	generatePassword := fs.Bool("generate-password", false, "Generate a strong one-time password and print it once on stderr")
	roleCode := fs.String("role-code", bootstrap.DefaultRoleCode, "Platform role code: platform_owner or platform_admin")
	locale := fs.String("locale", bootstrap.DefaultLocale, "Initial profile locale (e.g., en-US or tr-TR)")
	requireChange := fs.Bool("require-password-change", true, "Require password renewal on first sign-in")
	failIfExists := fs.Bool("fail-if-exists", false, "Return exit code 2 if an active platform admin already exists")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	pwd := *password
	generated := false
	if *generatePassword && strings.TrimSpace(pwd) == "" {
		var err error
		pwd, err = bootstrap.GeneratePassword()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: failed to generate secure password\n")
			return 1
		}
		generated = true
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	conn, err := pgx.Connect(ctx, strings.TrimSpace(*dbURL))
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: database connection failed: %v\n", err)
		return 1
	}
	defer conn.Close(context.Background())

	res, err := bootstrap.Execute(
		ctx,
		&bootstrap.GoTrueAdminClient{BaseURL: *authURL, AdminToken: *authToken},
		&bootstrap.PostgresStore{Conn: conn},
		bootstrap.Options{
			DeploymentID:          *deploymentID,
			Email:                 *email,
			Password:              pwd,
			RoleCode:              *roleCode,
			TenantID:              *tenantID,
			TenantRoleCode:        *tenantRoleCode,
			Locale:                *locale,
			RequirePasswordChange: *requireChange,
			FailIfExists:          *failIfExists,
		},
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		if err == bootstrap.ErrAlreadyBootstrapped {
			return 2
		}
		return 1
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(res)
	if generated && res.Status == "bootstrapped" {
		fmt.Fprintf(os.Stderr, "one-time initial password (change immediately on first sign-in): %s\n", pwd)
	}
	return 0
}

func runCreateAPIKey(args []string) int {
	fs := flag.NewFlagSet("create-api-key", flag.ContinueOnError)
	appEnv := fs.String("app-env", os.Getenv("APP_ENV"), "Application environment (must be local)")
	dbURL := fs.String("database-url", os.Getenv("DATABASE_URL"), "Admin PostgreSQL DSN (or DATABASE_URL)")
	deploymentID := fs.String("deployment-id", os.Getenv("DEPLOYMENT_ID"), "Deployment UUID (or DEPLOYMENT_ID)")
	tenantID := fs.String("tenant-id", os.Getenv("BOOTSTRAP_TENANT_ID"), "Tenant UUID (or BOOTSTRAP_TENANT_ID)")
	serviceAccountID := fs.String("service-account-id", os.Getenv("DEMO_SERVICE_ACCOUNT_ID"), "Service account UUID (or DEMO_SERVICE_ACCOUNT_ID)")
	actorUserID := fs.String("actor-user-id", "", "Optional tenant owner user UUID (defaults to bootstrapped tenant owner)")
	apiSecret := fs.String("api-secret", os.Getenv("API_SECRET"), "Local API_SECRET used for API key HMAC derivation")
	includeSend := fs.Bool("send", false, "Grant message.send scope (local Quickstart only)")
	ipAllowlist := fs.String("ip-allowlist", "", "Comma-separated CIDR allowlist (defaults to local loopback + RFC1918 Quickstart networks)")
	jsonOut := fs.Bool("json", false, "Print full JSON metadata instead of raw API key")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	var cidrs []string
	if strings.TrimSpace(*ipAllowlist) != "" {
		cidrs = strings.Split(*ipAllowlist, ",")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	conn, err := pgx.Connect(ctx, strings.TrimSpace(*dbURL))
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: database connection failed: %v\n", err)
		return 1
	}
	defer conn.Close(context.Background())

	res, err := bootstrap.CreateLocalAPIKey(ctx, conn, bootstrap.CreateAPIKeyOptions{
		AppEnv:           *appEnv,
		DeploymentID:     *deploymentID,
		TenantID:         *tenantID,
		ServiceAccountID: *serviceAccountID,
		ActorUserID:      *actorUserID,
		APISecret:        *apiSecret,
		IncludeSendScope: *includeSend,
		IPAllowlist:      cidrs,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return 0
	}
	fmt.Fprintln(os.Stdout, res.APIKey)
	return 0
}
