// Package config loads and validates the shared process configuration.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/service"
)

const (
	EnvironmentLocal             = "local"
	EnvironmentCI                = "ci"
	EnvironmentStaging           = "staging"
	EnvironmentProductionPrimary = "production-primary"
	EnvironmentProductionDR      = "production-dr"
	EnvironmentRestore           = "restore"

	SiteRolePrimary     = "primary"
	SiteRoleWarmStandby = "warm_standby"
	SiteRoleRestore     = "restore"

	// Four active media components each have a two-second bounded close. The
	// remaining margin covers HTTP and telemetry shutdown bookkeeping.
	mediaGatewayMinimumShutdownTimeout = 10 * time.Second
)

// WorkerModes is the closed set of pipeline-worker responsibilities.
var WorkerModes = []string{
	"outbox",
	"compliance",
	"quote",
	"billing",
	"routing",
	"webhook",
	"archive",
	"report",
	"scheduler",
}

var workerModeSet = func() map[string]struct{} {
	set := make(map[string]struct{}, len(WorkerModes))
	for _, mode := range WorkerModes {
		set[mode] = struct{}{}
	}
	return set
}()

// Secrets groups values that must never be included in logs, health responses,
// metrics, or validation error messages.
type Secrets struct {
	APISecret string
}

func (Secrets) String() string   { return "[redacted]" }
func (Secrets) GoString() string { return "[redacted]" }

// Config is the shared, typed startup configuration for every binary.
type Config struct {
	Service                       service.Descriptor
	Environment                   string
	AppVersion                    string
	HTTPAddress                   string
	DeploymentID                  string
	SiteID                        string
	SiteRole                      string
	JurisdictionProfile           string
	PublicBaseURL                 string
	APIBaseURL                    string
	CORSAllowedOrigins            []string
	DeploymentEpochSource         string
	RealSendEnabled               bool
	ProviderMode                  string
	IYSMode                       string
	KEPMode                       string
	ESignMode                     string
	PaymentMode                   string
	InvoiceMode                   string
	RegistryMode                  string
	ProviderCredentialRef         string
	IYSCredentialRef              string
	KEPCredentialRef              string
	ESignCredentialRef            string
	PaymentCredentialRef          string
	InvoiceCredentialRef          string
	RegistryCredentialRef         string
	DatabaseURL                   string
	RedisURL                      string
	RedpandaBrokers               []string
	RedpandaTLSEnabled            bool
	ClickHouseDSN                 string
	S3Endpoint                    string
	S3Region                      string
	S3Buckets                     []string
	KMSKeyID                      string
	EnvelopeEncryption            bool
	SupabaseInternalURL           string
	SupabasePublicURL             string
	SupabaseAnonKey               string
	JWKSURL                       string
	CookieDomain                  string
	CookieSecure                  bool
	AllowedRedirectURIs           []string
	EgressAllowedHosts            []string
	CanaryDestinations            []string
	GlobalKillSwitch              bool
	ProviderKillSwitch            bool
	MaxUploadBytes                int64
	APIRateLimitPerMinute         int64
	OTPRateLimitPerHour           int64
	TelemetryEndpoint             string
	TelemetryTraceSampleRatio     float64
	TelemetryMetricExportInterval time.Duration
	BackupEndpoint                string
	RunningImageDigest            string
	ExpectedImageDigest           string
	ExpectedMigrationVersion      string
	ExpectedRLSMigrationChecksum  string
	WorkerMode                    string
	ShutdownTimeout               time.Duration
	Secrets                       Secrets
}

// SendGate carries request-time facts that cannot safely be inferred from
// process configuration. Callers must derive every fact from authoritative
// server-side state immediately before creating an external side effect.
type SendGate struct {
	Destination             string
	EpochCurrent            bool
	TenantActive            bool
	TenantSendEnabled       bool
	RouteApproved           bool
	SenderApproved          bool
	ESignAndComplianceValid bool
}

// RuntimeIntegrity is populated from the authoritative database after the
// connection is established and before readiness is enabled.
type RuntimeIntegrity struct {
	AppliedMigrationVersion string
	RLSMigrationChecksum    string
}

// ValidateRuntimeIntegrity keeps a process non-ready when the database schema
// or its security-critical RLS manifest differs from the deployed release.
func (config Config) ValidateRuntimeIntegrity(actual RuntimeIntegrity) error {
	if !config.requiresRuntimeIntegrity() {
		return nil
	}
	var violations Violations
	if actual.AppliedMigrationVersion != config.ExpectedMigrationVersion {
		violations.add("APPLIED_MIGRATION_VERSION", "must match EXPECTED_MIGRATION_VERSION")
	}
	if actual.RLSMigrationChecksum != config.ExpectedRLSMigrationChecksum ||
		!isSHA256Digest(actual.RLSMigrationChecksum) {
		violations.add("RLS_MIGRATION_CHECKSUM", "must match EXPECTED_RLS_MIGRATION_CHECKSUM")
	}
	if len(violations) != 0 {
		return violations
	}
	return nil
}

// AllowsRealSend is the final process-level fence. REAL_SEND_ENABLED is only
// one input; warm standby, emergency switches, stale epochs, inactive tenants,
// unapproved routes/senders and invalid legal authorization all fail closed.
func (config Config) AllowsRealSend(gate SendGate) bool {
	allowedEnvironment := config.Environment == EnvironmentProductionPrimary ||
		config.Environment == EnvironmentStaging
	if !config.RealSendEnabled || !allowedEnvironment ||
		config.SiteRole != SiteRolePrimary || config.GlobalKillSwitch || config.ProviderKillSwitch ||
		isFakeMode(config.ProviderMode) || !gate.EpochCurrent || !gate.TenantActive || !gate.TenantSendEnabled ||
		!gate.RouteApproved || !gate.SenderApproved || !gate.ESignAndComplianceValid {
		return false
	}
	if config.Environment == EnvironmentStaging && len(config.CanaryDestinations) == 0 {
		return false
	}
	if len(config.CanaryDestinations) == 0 {
		return true
	}
	for _, destination := range config.CanaryDestinations {
		if destination == gate.Destination {
			return true
		}
	}
	return false
}

// LookupEnv matches os.LookupEnv and makes loading deterministic in tests.
type LookupEnv func(string) (string, bool)

// Load reads process environment and then applies all startup validation.
func Load(descriptor service.Descriptor) (Config, error) {
	return LoadFrom(descriptor, os.LookupEnv)
}

// LoadFrom loads configuration from lookup without mutating global state.
func LoadFrom(descriptor service.Descriptor, lookup LookupEnv) (Config, error) {
	if lookup == nil {
		return Config{}, fmt.Errorf("configuration lookup is nil")
	}

	environment := get(lookup, "APP_ENV", EnvironmentLocal)
	defaultTraceSampleRatio := 1.0
	if environment == EnvironmentStaging || environment == EnvironmentProductionPrimary ||
		environment == EnvironmentProductionDR || environment == EnvironmentRestore {
		defaultTraceSampleRatio = 0.1
	}
	if descriptor == service.MediaGateway {
		return loadMediaGatewayFrom(descriptor, environment, defaultTraceSampleRatio, lookup)
	}
	databaseURLDefault := "postgres://postgres:postgres@localhost:5432/postgres"
	if descriptor == service.IntegrationGateway {
		databaseURLDefault = ""
	}
	config := Config{
		Service:                       descriptor,
		Environment:                   environment,
		AppVersion:                    get(lookup, "APP_VERSION", "dev"),
		HTTPAddress:                   get(lookup, "HTTP_ADDR", descriptor.DefaultHTTPAddress),
		DeploymentID:                  get(lookup, "DEPLOYMENT_ID", "local-development"),
		SiteID:                        get(lookup, "SITE_ID", "local-site"),
		SiteRole:                      get(lookup, "SITE_ROLE", SiteRolePrimary),
		JurisdictionProfile:           get(lookup, "JURISDICTION_PROFILE", "INTL"),
		PublicBaseURL:                 get(lookup, "PUBLIC_BASE_URL", "http://localhost:5173"),
		APIBaseURL:                    get(lookup, "API_BASE_URL", "http://localhost:8080"),
		CORSAllowedOrigins:            splitCSV(get(lookup, "CORS_ALLOWED_ORIGINS", "http://localhost:5173")),
		DeploymentEpochSource:         get(lookup, "DEPLOYMENT_EPOCH_SOURCE", "local-static"),
		ProviderMode:                  get(lookup, "PROVIDER_MODE", "mock"),
		IYSMode:                       get(lookup, "IYS_MODE", "fake"),
		KEPMode:                       get(lookup, "KEP_MODE", "fake"),
		ESignMode:                     get(lookup, "ESIGN_MODE", "fake"),
		PaymentMode:                   get(lookup, "PAYMENT_MODE", "fake"),
		InvoiceMode:                   get(lookup, "INVOICE_MODE", "fake"),
		RegistryMode:                  get(lookup, "REGISTRY_MODE", "fake"),
		ProviderCredentialRef:         get(lookup, "PROVIDER_CREDENTIAL_REF", ""),
		IYSCredentialRef:              get(lookup, "IYS_CREDENTIAL_REF", ""),
		KEPCredentialRef:              get(lookup, "KEP_CREDENTIAL_REF", ""),
		ESignCredentialRef:            get(lookup, "ESIGN_CREDENTIAL_REF", ""),
		PaymentCredentialRef:          get(lookup, "PAYMENT_CREDENTIAL_REF", ""),
		InvoiceCredentialRef:          get(lookup, "INVOICE_CREDENTIAL_REF", ""),
		RegistryCredentialRef:         get(lookup, "REGISTRY_CREDENTIAL_REF", ""),
		DatabaseURL:                   get(lookup, "DATABASE_URL", databaseURLDefault),
		RedisURL:                      get(lookup, "REDIS_URL", "redis://localhost:6379/0"),
		RedpandaBrokers:               splitCSV(get(lookup, "REDPANDA_BROKERS", "localhost:9092")),
		ClickHouseDSN:                 get(lookup, "CLICKHOUSE_DSN", "http://localhost:8123"),
		S3Endpoint:                    get(lookup, "S3_ENDPOINT", "http://localhost:9000"),
		S3Region:                      get(lookup, "S3_REGION", "local"),
		S3Buckets:                     splitCSV(get(lookup, "S3_BUCKETS", "sms-local")),
		KMSKeyID:                      get(lookup, "KMS_KEY_ID", "local-development-key"),
		SupabaseInternalURL:           get(lookup, "SUPABASE_INTERNAL_URL", "http://localhost:54321"),
		SupabasePublicURL:             get(lookup, "SUPABASE_PUBLIC_URL", "http://localhost:54321"),
		SupabaseAnonKey:               get(lookup, "SUPABASE_ANON_KEY", "local-publishable-key"),
		JWKSURL:                       get(lookup, "JWKS_URL", "http://localhost:54321/auth/v1/.well-known/jwks.json"),
		CookieDomain:                  get(lookup, "COOKIE_DOMAIN", "localhost"),
		AllowedRedirectURIs:           splitCSV(get(lookup, "ALLOWED_REDIRECT_URIS", "http://localhost:5173/auth/callback")),
		EgressAllowedHosts:            splitCSV(get(lookup, "EGRESS_ALLOWED_HOSTS", "localhost")),
		CanaryDestinations:            splitCSV(get(lookup, "CANARY_DESTINATIONS", "")),
		GlobalKillSwitch:              true,
		ProviderKillSwitch:            true,
		MaxUploadBytes:                100 * 1024 * 1024,
		APIRateLimitPerMinute:         600,
		OTPRateLimitPerHour:           10,
		TelemetryEndpoint:             get(lookup, "OTEL_EXPORTER_OTLP_ENDPOINT", ""),
		TelemetryTraceSampleRatio:     defaultTraceSampleRatio,
		TelemetryMetricExportInterval: 15 * time.Second,
		BackupEndpoint:                get(lookup, "BACKUP_ENDPOINT", ""),
		RunningImageDigest:            get(lookup, "RUNNING_IMAGE_DIGEST", ""),
		ExpectedImageDigest:           get(lookup, "EXPECTED_IMAGE_DIGEST", ""),
		ExpectedMigrationVersion:      get(lookup, "EXPECTED_MIGRATION_VERSION", ""),
		ExpectedRLSMigrationChecksum:  get(lookup, "EXPECTED_RLS_MIGRATION_CHECKSUM", ""),
		WorkerMode:                    strings.ToLower(strings.TrimSpace(get(lookup, "WORKER_MODE", ""))),
		ShutdownTimeout:               15 * time.Second,
		Secrets: Secrets{
			APISecret: get(lookup, "API_SECRET", "change-me-local-api-secret"),
		},
	}

	var loadErrors Violations
	booleanFields := []struct {
		name   string
		target *bool
	}{
		{"REAL_SEND_ENABLED", &config.RealSendEnabled},
		{"ENVELOPE_ENCRYPTION_ENABLED", &config.EnvelopeEncryption},
		{"REDPANDA_TLS_ENABLED", &config.RedpandaTLSEnabled},
		{"COOKIE_SECURE", &config.CookieSecure},
		{"GLOBAL_KILL_SWITCH", &config.GlobalKillSwitch},
		{"PROVIDER_KILL_SWITCH", &config.ProviderKillSwitch},
	}
	for _, field := range booleanFields {
		if raw, ok := lookup(field.name); ok && strings.TrimSpace(raw) != "" {
			value, err := strconv.ParseBool(strings.TrimSpace(raw))
			if err != nil {
				loadErrors.add(field.name, "must be a boolean")
			} else {
				*field.target = value
			}
		}
	}
	positiveIntegerFields := []struct {
		name   string
		target *int64
	}{
		{"MAX_UPLOAD_BYTES", &config.MaxUploadBytes},
		{"API_RATE_LIMIT_PER_MINUTE", &config.APIRateLimitPerMinute},
		{"OTP_RATE_LIMIT_PER_HOUR", &config.OTPRateLimitPerHour},
	}
	for _, field := range positiveIntegerFields {
		if raw, ok := lookup(field.name); ok && strings.TrimSpace(raw) != "" {
			value, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
			if err != nil || value <= 0 {
				loadErrors.add(field.name, "must be a positive integer")
			} else {
				*field.target = value
			}
		}
	}
	if raw, ok := lookup("SHUTDOWN_TIMEOUT"); ok && strings.TrimSpace(raw) != "" {
		value, err := time.ParseDuration(strings.TrimSpace(raw))
		if err != nil || value <= 0 {
			loadErrors.add("SHUTDOWN_TIMEOUT", "must be a positive duration")
		} else {
			config.ShutdownTimeout = value
		}
	}
	if raw, ok := lookup("OTEL_TRACES_SAMPLER_ARG"); ok && strings.TrimSpace(raw) != "" {
		value, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
		if err != nil || value < 0 || value > 1 {
			loadErrors.add("OTEL_TRACES_SAMPLER_ARG", "must be a number between 0 and 1")
		} else {
			config.TelemetryTraceSampleRatio = value
		}
	}
	if raw, ok := lookup("OTEL_METRIC_EXPORT_INTERVAL"); ok && strings.TrimSpace(raw) != "" {
		milliseconds, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || milliseconds < 1000 || milliseconds > int64((5*time.Minute)/time.Millisecond) {
			loadErrors.add("OTEL_METRIC_EXPORT_INTERVAL", "must be milliseconds between 1000 and 300000")
		} else {
			config.TelemetryMetricExportInterval = time.Duration(milliseconds) * time.Millisecond
		}
	}

	if err := config.Validate(); err != nil {
		if violations, ok := err.(Violations); ok {
			loadErrors = append(loadErrors, violations...)
		} else {
			return Config{}, err
		}
	}
	if len(loadErrors) != 0 {
		return Config{}, loadErrors
	}
	return config, nil
}

// loadMediaGatewayFrom is intentionally narrower than the shared platform
// loader. The media process must not acquire unrelated provider, IYS, KEP,
// payment, object-store, browser-session, or API-signing configuration. A
// passive site also does not acquire an epoch client or broker identity.
func loadMediaGatewayFrom(
	descriptor service.Descriptor,
	environment string,
	defaultTraceSampleRatio float64,
	lookup LookupEnv,
) (Config, error) {
	siteRole := get(lookup, "SITE_ROLE", SiteRolePrimary)
	activePrimary := siteRole == SiteRolePrimary &&
		environment != EnvironmentProductionDR && environment != EnvironmentRestore
	databaseURLDefault := "postgres://postgres:postgres@localhost:5432/postgres"
	config := Config{
		Service:                       descriptor,
		Environment:                   environment,
		AppVersion:                    get(lookup, "APP_VERSION", "dev"),
		HTTPAddress:                   get(lookup, "HTTP_ADDR", descriptor.DefaultHTTPAddress),
		DeploymentID:                  get(lookup, "DEPLOYMENT_ID", "local-development"),
		SiteID:                        get(lookup, "SITE_ID", "local-site"),
		SiteRole:                      siteRole,
		JurisdictionProfile:           get(lookup, "JURISDICTION_PROFILE", "INTL"),
		DatabaseURL:                   get(lookup, "DATABASE_URL", databaseURLDefault),
		GlobalKillSwitch:              true,
		ProviderKillSwitch:            true,
		MaxUploadBytes:                100 * 1024 * 1024,
		APIRateLimitPerMinute:         600,
		OTPRateLimitPerHour:           10,
		TelemetryEndpoint:             get(lookup, "OTEL_EXPORTER_OTLP_ENDPOINT", ""),
		TelemetryTraceSampleRatio:     defaultTraceSampleRatio,
		TelemetryMetricExportInterval: 15 * time.Second,
		RunningImageDigest:            get(lookup, "RUNNING_IMAGE_DIGEST", ""),
		ExpectedImageDigest:           get(lookup, "EXPECTED_IMAGE_DIGEST", ""),
		ExpectedMigrationVersion:      get(lookup, "EXPECTED_MIGRATION_VERSION", ""),
		ExpectedRLSMigrationChecksum:  get(lookup, "EXPECTED_RLS_MIGRATION_CHECKSUM", ""),
		ShutdownTimeout:               15 * time.Second,
	}

	// Only an active primary may possess an epoch source and broker identity.
	// DR and restore remain integrity-only even if DMD is enabled in site-level
	// configuration; the media builder never resolves that configuration there.
	if activePrimary {
		config.DeploymentEpochSource = get(lookup, "DEPLOYMENT_EPOCH_SOURCE", "local-static")
		config.RedpandaBrokers = splitCSV(get(lookup, "REDPANDA_BROKERS", "localhost:9092"))
	}

	var loadErrors Violations
	if activePrimary {
		parseOptionalBool(&loadErrors, lookup, "REDPANDA_TLS_ENABLED", &config.RedpandaTLSEnabled)
	}
	if raw, ok := lookup("SHUTDOWN_TIMEOUT"); ok && strings.TrimSpace(raw) != "" {
		value, err := time.ParseDuration(strings.TrimSpace(raw))
		if err != nil || value < mediaGatewayMinimumShutdownTimeout {
			loadErrors.add("SHUTDOWN_TIMEOUT", "must be at least 10s for media-gateway")
		} else {
			config.ShutdownTimeout = value
		}
	}
	if raw, ok := lookup("OTEL_TRACES_SAMPLER_ARG"); ok && strings.TrimSpace(raw) != "" {
		value, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
		if err != nil || value < 0 || value > 1 {
			loadErrors.add("OTEL_TRACES_SAMPLER_ARG", "must be a number between 0 and 1")
		} else {
			config.TelemetryTraceSampleRatio = value
		}
	}
	if raw, ok := lookup("OTEL_METRIC_EXPORT_INTERVAL"); ok && strings.TrimSpace(raw) != "" {
		milliseconds, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || milliseconds < 1000 || milliseconds > int64((5*time.Minute)/time.Millisecond) {
			loadErrors.add("OTEL_METRIC_EXPORT_INTERVAL", "must be milliseconds between 1000 and 300000")
		} else {
			config.TelemetryMetricExportInterval = time.Duration(milliseconds) * time.Millisecond
		}
	}

	if err := config.Validate(); err != nil {
		if violations, ok := err.(Violations); ok {
			loadErrors = append(loadErrors, violations...)
		} else {
			return Config{}, err
		}
	}
	if len(loadErrors) != 0 {
		return Config{}, loadErrors
	}
	return config, nil
}

func parseOptionalBool(violations *Violations, lookup LookupEnv, name string, target *bool) {
	raw, ok := lookup(name)
	if !ok || strings.TrimSpace(raw) == "" {
		return
	}
	value, err := strconv.ParseBool(strings.TrimSpace(raw))
	if err != nil {
		violations.add(name, "must be a boolean")
		return
	}
	*target = value
}

func get(lookup LookupEnv, key, defaultValue string) string {
	if value, ok := lookup(key); ok && strings.TrimSpace(value) != "" {
		return strings.TrimSpace(value)
	}
	return defaultValue
}

func splitCSV(value string) []string {
	parts := strings.Split(value, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		if normalized := strings.TrimSpace(part); normalized != "" {
			result = append(result, normalized)
		}
	}
	return result
}
