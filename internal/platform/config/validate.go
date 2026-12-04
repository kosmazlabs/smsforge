package config

import (
	"fmt"
	"math"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/service"
)

var validEnvironments = map[string]struct{}{
	EnvironmentLocal:             {},
	EnvironmentCI:                {},
	EnvironmentStaging:           {},
	EnvironmentProductionPrimary: {},
	EnvironmentProductionDR:      {},
	EnvironmentRestore:           {},
}

var validSiteRoles = map[string]struct{}{
	SiteRolePrimary:     {},
	SiteRoleWarmStandby: {},
	SiteRoleRestore:     {},
}

// Violation contains a field-safe validation error and never carries a value.
type Violation struct {
	Field   string
	Message string
}

// Violations aggregates startup failures so operators can repair configuration
// in one pass without leaking the rejected values.
type Violations []Violation

func (v Violations) Error() string {
	if len(v) == 0 {
		return ""
	}
	copyOf := append(Violations(nil), v...)
	sort.SliceStable(copyOf, func(i, j int) bool {
		if copyOf[i].Field == copyOf[j].Field {
			return copyOf[i].Message < copyOf[j].Message
		}
		return copyOf[i].Field < copyOf[j].Field
	})
	parts := make([]string, 0, len(copyOf))
	for _, violation := range copyOf {
		parts = append(parts, violation.Field+" "+violation.Message)
	}
	return "invalid configuration: " + strings.Join(parts, "; ")
}

func (v *Violations) add(field, message string) {
	*v = append(*v, Violation{Field: field, Message: message})
}

// Validate enforces environment-independent invariants and production
// fail-fast gates before any listener is opened.
func (c Config) Validate() error {
	var violations Violations

	if err := c.Service.Validate(); err != nil {
		violations.add("SERVICE", "is not in the deployable service inventory")
	}
	if _, ok := validEnvironments[c.Environment]; !ok {
		violations.add("APP_ENV", "is not supported")
	}
	if _, ok := validSiteRoles[c.SiteRole]; !ok {
		violations.add("SITE_ROLE", "must be primary, warm_standby, or restore")
	}
	if c.JurisdictionProfile != "INTL" && c.JurisdictionProfile != "TR" {
		violations.add("JURISDICTION_PROFILE", "must be INTL or TR")
	}
	validateHTTPAddress(&violations, c.HTTPAddress)
	if c.MaxUploadBytes <= 0 || c.MaxUploadBytes > 1024*1024*1024 {
		violations.add("MAX_UPLOAD_BYTES", "must be between 1 byte and 1 GiB")
	}
	if c.APIRateLimitPerMinute <= 0 || c.APIRateLimitPerMinute > 1_000_000 {
		violations.add("API_RATE_LIMIT_PER_MINUTE", "must be between 1 and 1000000")
	}
	if c.OTPRateLimitPerHour <= 0 || c.OTPRateLimitPerHour > 10_000 {
		violations.add("OTP_RATE_LIMIT_PER_HOUR", "must be between 1 and 10000")
	}
	if math.IsNaN(c.TelemetryTraceSampleRatio) || math.IsInf(c.TelemetryTraceSampleRatio, 0) ||
		c.TelemetryTraceSampleRatio < 0 || c.TelemetryTraceSampleRatio > 1 {
		violations.add("OTEL_TRACES_SAMPLER_ARG", "must be between 0 and 1")
	}
	if c.TelemetryMetricExportInterval < time.Second || c.TelemetryMetricExportInterval > 5*time.Minute {
		violations.add("OTEL_METRIC_EXPORT_INTERVAL", "must be between 1s and 5m")
	}
	validateTelemetryEndpoint(&violations, c.TelemetryEndpoint, c.requiresRuntimeIntegrity())

	if c.Service.RequiresWorkerMode {
		if _, ok := workerModeSet[c.WorkerMode]; !ok {
			violations.add("WORKER_MODE", "is required and must be an allowed pipeline mode")
		}
	} else if c.WorkerMode != "" {
		violations.add("WORKER_MODE", "is only valid for pipeline-worker")
	}

	switch c.Environment {
	case EnvironmentProductionPrimary:
		if c.SiteRole != SiteRolePrimary {
			violations.add("SITE_ROLE", "must be primary in production-primary")
		}
	case EnvironmentProductionDR:
		if c.SiteRole != SiteRoleWarmStandby {
			violations.add("SITE_ROLE", "must be warm_standby in production-dr")
		}
		if c.RealSendEnabled {
			violations.add("REAL_SEND_ENABLED", "must be false in production-dr")
		}
	case EnvironmentRestore:
		if c.SiteRole != SiteRoleRestore {
			violations.add("SITE_ROLE", "must be restore in restore environment")
		}
		if c.RealSendEnabled {
			violations.add("REAL_SEND_ENABLED", "must be false in restore environment")
		}
	}

	if c.Service == service.MediaGateway {
		if c.RealSendEnabled {
			violations.add("REAL_SEND_ENABLED", "must remain false; media effects use the fenced media boundary")
		}
	} else if c.RealSendEnabled {
		if c.SiteRole != SiteRolePrimary {
			violations.add("REAL_SEND_ENABLED", "requires SITE_ROLE=primary")
		}
		if c.Environment != EnvironmentStaging && c.Environment != EnvironmentProductionPrimary {
			violations.add("REAL_SEND_ENABLED", "is permitted only in staging or production-primary")
		}
		if strings.TrimSpace(c.DeploymentEpochSource) == "" || isUnsafeEndpoint(c.DeploymentEpochSource) {
			violations.add("DEPLOYMENT_EPOCH_SOURCE", "must identify a non-local fencing source when real send is enabled")
		}
		if isFakeMode(c.ProviderMode) {
			violations.add("PROVIDER_MODE", "must be a real adapter when real send is enabled")
		}
	}
	if !c.requiresDatabase() && strings.TrimSpace(c.DatabaseURL) != "" {
		violations.add("DATABASE_URL", "must be empty for a service without database access")
	}

	if c.Service == service.MediaGateway {
		validateMediaGateway(&violations, c)
	} else if c.isProduction() {
		if c.isPassiveProviderStandby() {
			validatePassiveProviderStandby(&violations, c)
		} else {
			validateProduction(&violations, c)
		}
	}

	if len(violations) != 0 {
		return violations
	}
	return nil
}

func (c Config) isProduction() bool {
	return c.Environment == EnvironmentProductionPrimary || c.Environment == EnvironmentProductionDR
}

func (c Config) requiresRuntimeIntegrity() bool {
	return c.isProduction() || (c.Service == service.MediaGateway && !c.AllowsLocalFixtures())
}

func (c Config) isPassiveProviderStandby() bool {
	return c.Environment == EnvironmentProductionDR && c.SiteRole == SiteRoleWarmStandby &&
		c.Service == service.ProviderGateway
}

func (c Config) requiresDatabase() bool {
	return c.Service != service.IntegrationGateway
}

// IsProduction reports whether startup requires production-only integrity and
// dependency gates. It does not imply that real external sending is enabled.
func (c Config) IsProduction() bool {
	return c.isProduction()
}

// AllowsLocalFixtures is the only supported gate for synthetic adapters and
// local key material. Staging and restore are deliberately excluded.
func (c Config) AllowsLocalFixtures() bool {
	return c.Environment == EnvironmentLocal || c.Environment == EnvironmentCI
}

func validateHTTPAddress(violations *Violations, address string) {
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		violations.add("HTTP_ADDR", "must be a host:port listen address")
		return
	}
	value, err := strconv.Atoi(port)
	if err != nil || value < 1 || value > 65535 {
		violations.add("HTTP_ADDR", "must contain a port between 1 and 65535")
	}
}

// validateMediaGateway enforces a deliberately small process contract. It
// rejects unrelated integration material even when Config is assembled
// directly rather than through the narrow loader.
func validateMediaGateway(violations *Violations, c Config) {
	for _, field := range []struct {
		name  string
		value string
	}{
		{"PUBLIC_BASE_URL", c.PublicBaseURL},
		{"API_BASE_URL", c.APIBaseURL},
		{"PROVIDER_MODE", c.ProviderMode},
		{"IYS_MODE", c.IYSMode},
		{"KEP_MODE", c.KEPMode},
		{"ESIGN_MODE", c.ESignMode},
		{"PAYMENT_MODE", c.PaymentMode},
		{"INVOICE_MODE", c.InvoiceMode},
		{"REGISTRY_MODE", c.RegistryMode},
		{"PROVIDER_CREDENTIAL_REF", c.ProviderCredentialRef},
		{"IYS_CREDENTIAL_REF", c.IYSCredentialRef},
		{"KEP_CREDENTIAL_REF", c.KEPCredentialRef},
		{"ESIGN_CREDENTIAL_REF", c.ESignCredentialRef},
		{"PAYMENT_CREDENTIAL_REF", c.PaymentCredentialRef},
		{"INVOICE_CREDENTIAL_REF", c.InvoiceCredentialRef},
		{"REGISTRY_CREDENTIAL_REF", c.RegistryCredentialRef},
		{"REDIS_URL", c.RedisURL},
		{"CLICKHOUSE_DSN", c.ClickHouseDSN},
		{"S3_ENDPOINT", c.S3Endpoint},
		{"S3_REGION", c.S3Region},
		{"KMS_KEY_ID", c.KMSKeyID},
		{"SUPABASE_INTERNAL_URL", c.SupabaseInternalURL},
		{"SUPABASE_PUBLIC_URL", c.SupabasePublicURL},
		{"SUPABASE_ANON_KEY", c.SupabaseAnonKey},
		{"JWKS_URL", c.JWKSURL},
		{"COOKIE_DOMAIN", c.CookieDomain},
		{"BACKUP_ENDPOINT", c.BackupEndpoint},
		{"API_SECRET", c.Secrets.APISecret},
	} {
		if strings.TrimSpace(field.value) != "" {
			violations.add(field.name, "must be empty for media-gateway")
		}
	}
	for _, field := range []struct {
		name   string
		values []string
	}{
		{"CORS_ALLOWED_ORIGINS", c.CORSAllowedOrigins},
		{"S3_BUCKETS", c.S3Buckets},
		{"ALLOWED_REDIRECT_URIS", c.AllowedRedirectURIs},
		{"EGRESS_ALLOWED_HOSTS", c.EgressAllowedHosts},
		{"CANARY_DESTINATIONS", c.CanaryDestinations},
	} {
		if len(field.values) != 0 {
			violations.add(field.name, "must be empty for media-gateway")
		}
	}
	if c.EnvelopeEncryption {
		violations.add("ENVELOPE_ENCRYPTION_ENABLED", "must be false for media-gateway")
	}
	if c.CookieSecure {
		violations.add("COOKIE_SECURE", "must be false for media-gateway")
	}
	if c.ShutdownTimeout < mediaGatewayMinimumShutdownTimeout {
		violations.add("SHUTDOWN_TIMEOUT", "must be at least 10s for media-gateway")
	}

	if c.AllowsLocalFixtures() {
		return
	}
	if !isCanonicalUUID(c.DeploymentID) {
		violations.add("DEPLOYMENT_ID", "must be a canonical UUID")
	}
	if isPlaceholder(c.AppVersion) || strings.EqualFold(strings.TrimSpace(c.AppVersion), "dev") {
		violations.add("APP_VERSION", "must identify an immutable release")
	}
	if isPlaceholder(c.SiteID) {
		violations.add("SITE_ID", "must be set to a non-placeholder value")
	}
	if strings.TrimSpace(c.DatabaseURL) == "" {
		violations.add("DATABASE_URL", "is required for media integrity")
	} else {
		validateURLSchemes(violations, "DATABASE_URL", c.DatabaseURL, "postgres", "postgresql")
		validateDatabaseTLS(violations, c.DatabaseURL)
		if databaseUsesDefaultCredential(c.DatabaseURL) {
			violations.add("DATABASE_URL", "must not use a default credential")
		}
	}
	if strings.TrimSpace(c.TelemetryEndpoint) == "" {
		violations.add("OTEL_EXPORTER_OTLP_ENDPOINT", "is required for media operational readiness")
	} else if isUnsafeEndpoint(c.TelemetryEndpoint) {
		violations.add("OTEL_EXPORTER_OTLP_ENDPOINT", "must not use localhost or an example endpoint")
	}
	if !isSHA256Digest(c.ExpectedImageDigest) {
		violations.add("EXPECTED_IMAGE_DIGEST", "must be an immutable sha256 digest")
	}
	if !isSHA256Digest(c.RunningImageDigest) || c.RunningImageDigest != c.ExpectedImageDigest {
		violations.add("RUNNING_IMAGE_DIGEST", "must match EXPECTED_IMAGE_DIGEST")
	}
	if !isMigrationVersion(c.ExpectedMigrationVersion) {
		violations.add("EXPECTED_MIGRATION_VERSION", "must be a 14 digit migration version")
	}
	if !isSHA256Digest(c.ExpectedRLSMigrationChecksum) {
		violations.add("EXPECTED_RLS_MIGRATION_CHECKSUM", "must be an immutable sha256 digest")
	}

	switch c.SiteRole {
	case SiteRolePrimary:
		if isPlaceholder(c.DeploymentEpochSource) || isUnsafeEndpoint(c.DeploymentEpochSource) {
			violations.add("DEPLOYMENT_EPOCH_SOURCE", "must identify a non-local fencing source")
		} else {
			validateURLSchemes(violations, "DEPLOYMENT_EPOCH_SOURCE", c.DeploymentEpochSource, "https")
			parsed, err := url.Parse(c.DeploymentEpochSource)
			if err != nil || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
				violations.add("DEPLOYMENT_EPOCH_SOURCE", "must be a credential-free HTTPS endpoint")
			}
		}
		validateBrokerList(violations, c.RedpandaBrokers)
		if !c.RedpandaTLSEnabled {
			violations.add("REDPANDA_TLS_ENABLED", "must be true for an active media primary")
		}
	case SiteRoleWarmStandby, SiteRoleRestore:
		if strings.TrimSpace(c.DeploymentEpochSource) != "" {
			violations.add("DEPLOYMENT_EPOCH_SOURCE", "must be empty for an inert media site")
		}
		if len(c.RedpandaBrokers) != 0 {
			violations.add("REDPANDA_BROKERS", "must be empty for an inert media site")
		}
		if c.RedpandaTLSEnabled {
			violations.add("REDPANDA_TLS_ENABLED", "must be false for an inert media site")
		}
	}
}

func validateProduction(violations *Violations, c Config) {
	if !isCanonicalUUID(c.DeploymentID) {
		violations.add("DEPLOYMENT_ID", "must be a canonical UUID")
	}
	if isPlaceholder(c.AppVersion) || strings.EqualFold(strings.TrimSpace(c.AppVersion), "dev") {
		violations.add("APP_VERSION", "must identify an immutable release")
	}
	if isPlaceholder(c.SiteID) {
		violations.add("SITE_ID", "must be set to a non-placeholder value")
	}
	if isPlaceholder(c.DeploymentEpochSource) || isUnsafeEndpoint(c.DeploymentEpochSource) {
		violations.add("DEPLOYMENT_EPOCH_SOURCE", "must identify a non-local fencing source")
	}
	validateURLSchemes(violations, "DEPLOYMENT_EPOCH_SOURCE", c.DeploymentEpochSource, "https")

	validatePublicHTTPS(violations, "PUBLIC_BASE_URL", c.PublicBaseURL)
	validatePublicHTTPS(violations, "API_BASE_URL", c.APIBaseURL)
	validateCORS(violations, c.CORSAllowedOrigins)
	validateExactHTTPSURIs(violations, "ALLOWED_REDIRECT_URIS", c.AllowedRedirectURIs)
	validateCookiePolicy(violations, c.CookieDomain, c.CookieSecure)
	validateEgressAllowlist(violations, c.EgressAllowedHosts)
	validateCanaryDestinations(violations, c.CanaryDestinations)

	adapters := []struct {
		field string
		mode  string
	}{
		{"PROVIDER_MODE", c.ProviderMode},
		{"IYS_MODE", c.IYSMode},
		{"KEP_MODE", c.KEPMode},
		{"ESIGN_MODE", c.ESignMode},
		{"PAYMENT_MODE", c.PaymentMode},
		{"INVOICE_MODE", c.InvoiceMode},
		{"REGISTRY_MODE", c.RegistryMode},
	}
	for _, adapter := range adapters {
		if isFakeMode(adapter.mode) {
			violations.add(adapter.field, "must select a real production adapter")
		}
	}
	for _, credential := range []struct {
		field string
		value string
	}{
		{"PROVIDER_CREDENTIAL_REF", c.ProviderCredentialRef},
		{"IYS_CREDENTIAL_REF", c.IYSCredentialRef},
		{"KEP_CREDENTIAL_REF", c.KEPCredentialRef},
		{"ESIGN_CREDENTIAL_REF", c.ESignCredentialRef},
		{"PAYMENT_CREDENTIAL_REF", c.PaymentCredentialRef},
		{"INVOICE_CREDENTIAL_REF", c.InvoiceCredentialRef},
		{"REGISTRY_CREDENTIAL_REF", c.RegistryCredentialRef},
	} {
		if !isApprovedSecretReference(credential.value) {
			violations.add(credential.field, "must be an approved Vault or KMS reference")
		}
	}

	for _, endpoint := range []struct {
		field    string
		value    string
		required bool
	}{
		{"DATABASE_URL", c.DatabaseURL, c.requiresDatabase()},
		{"JWKS_URL", c.JWKSURL, true},
		{"OTEL_EXPORTER_OTLP_ENDPOINT", c.TelemetryEndpoint, true},
		{"BACKUP_ENDPOINT", c.BackupEndpoint, true},
	} {
		if strings.TrimSpace(endpoint.value) == "" {
			if endpoint.required {
				violations.add(endpoint.field, "is required in production")
			}
			continue
		}
		if isUnsafeEndpoint(endpoint.value) {
			violations.add(endpoint.field, "must not use localhost or an example endpoint")
		}
	}

	if c.requiresDatabase() {
		validateURLSchemes(violations, "DATABASE_URL", c.DatabaseURL, "postgres", "postgresql")
		validateDatabaseTLS(violations, c.DatabaseURL)
	}
	validateURLSchemes(violations, "OTEL_EXPORTER_OTLP_ENDPOINT", c.TelemetryEndpoint, "https")
	validateURLSchemes(violations, "REDIS_URL", c.RedisURL, "rediss")
	validateBrokerList(violations, c.RedpandaBrokers)
	if !c.RedpandaTLSEnabled {
		violations.add("REDPANDA_TLS_ENABLED", "must be true in production")
	}
	validateURLSchemes(violations, "CLICKHOUSE_DSN", c.ClickHouseDSN, "https")
	validateURLSchemes(violations, "S3_ENDPOINT", c.S3Endpoint, "https")
	validateURLSchemes(violations, "SUPABASE_INTERNAL_URL", c.SupabaseInternalURL, "https")
	validatePublicHTTPS(violations, "SUPABASE_PUBLIC_URL", c.SupabasePublicURL)
	validatePublicHTTPS(violations, "JWKS_URL", c.JWKSURL)
	if isPlaceholder(c.S3Region) {
		violations.add("S3_REGION", "must be set to a non-placeholder region")
	}
	validateBucketNames(violations, c.S3Buckets)
	if !isApprovedKeyReference(c.KMSKeyID) {
		violations.add("KMS_KEY_ID", "must be an approved Vault or KMS key reference")
	}
	if !c.EnvelopeEncryption {
		violations.add("ENVELOPE_ENCRYPTION_ENABLED", "must be true in production")
	}
	if !strings.HasPrefix(c.SupabaseAnonKey, "sb_publishable_") || len(c.SupabaseAnonKey) < 32 || isDefaultSecret(c.SupabaseAnonKey) {
		violations.add("SUPABASE_ANON_KEY", "must be a non-default publishable key")
	}
	if !isSHA256Digest(c.ExpectedImageDigest) {
		violations.add("EXPECTED_IMAGE_DIGEST", "must be an immutable sha256 digest")
	}
	if !isSHA256Digest(c.RunningImageDigest) || c.RunningImageDigest != c.ExpectedImageDigest {
		violations.add("RUNNING_IMAGE_DIGEST", "must match EXPECTED_IMAGE_DIGEST")
	}
	if !isMigrationVersion(c.ExpectedMigrationVersion) {
		violations.add("EXPECTED_MIGRATION_VERSION", "must be a 14 digit migration version")
	}
	if !isSHA256Digest(c.ExpectedRLSMigrationChecksum) {
		violations.add("EXPECTED_RLS_MIGRATION_CHECKSUM", "must be an immutable sha256 digest")
	}

	if c.requiresDatabase() && databaseUsesDefaultCredential(c.DatabaseURL) {
		violations.add("DATABASE_URL", "must not use a default credential")
	}
	for _, secret := range []struct {
		field string
		value string
	}{
		{"API_SECRET", c.Secrets.APISecret},
	} {
		if isDefaultSecret(secret.value) || !isApprovedSecretReference(secret.value) {
			violations.add(secret.field, "must be supplied by an approved Vault or KMS reference")
		}
	}
}

func validatePassiveProviderStandby(violations *Violations, c Config) {
	if !isCanonicalUUID(c.DeploymentID) {
		violations.add("DEPLOYMENT_ID", "must be a canonical UUID")
	}
	if isPlaceholder(c.AppVersion) || strings.EqualFold(strings.TrimSpace(c.AppVersion), "dev") {
		violations.add("APP_VERSION", "must identify an immutable release")
	}
	if isPlaceholder(c.SiteID) {
		violations.add("SITE_ID", "must be set to a non-placeholder value")
	}
	if c.ProviderMode != "disabled" {
		violations.add("PROVIDER_MODE", "must be disabled for the passive warm standby")
	}
	if !c.GlobalKillSwitch {
		violations.add("GLOBAL_KILL_SWITCH", "must be true for the passive warm standby")
	}
	if !c.ProviderKillSwitch {
		violations.add("PROVIDER_KILL_SWITCH", "must be true for the passive warm standby")
	}
	for _, credential := range []struct {
		field string
		value string
	}{
		{"PROVIDER_CREDENTIAL_REF", c.ProviderCredentialRef},
		{"IYS_CREDENTIAL_REF", c.IYSCredentialRef},
		{"KEP_CREDENTIAL_REF", c.KEPCredentialRef},
		{"ESIGN_CREDENTIAL_REF", c.ESignCredentialRef},
		{"PAYMENT_CREDENTIAL_REF", c.PaymentCredentialRef},
		{"INVOICE_CREDENTIAL_REF", c.InvoiceCredentialRef},
		{"REGISTRY_CREDENTIAL_REF", c.RegistryCredentialRef},
	} {
		if strings.TrimSpace(credential.value) != "" {
			violations.add(credential.field, "must be empty for the passive warm standby")
		}
	}
	if strings.TrimSpace(c.DatabaseURL) == "" {
		violations.add("DATABASE_URL", "is required for standby integrity readiness")
	} else {
		validateURLSchemes(violations, "DATABASE_URL", c.DatabaseURL, "postgres", "postgresql")
		validateDatabaseTLS(violations, c.DatabaseURL)
		if databaseUsesDefaultCredential(c.DatabaseURL) {
			violations.add("DATABASE_URL", "must not use a default credential")
		}
	}
	if strings.TrimSpace(c.TelemetryEndpoint) == "" {
		violations.add("OTEL_EXPORTER_OTLP_ENDPOINT", "is required for standby operational readiness")
	}
	if !isSHA256Digest(c.ExpectedImageDigest) {
		violations.add("EXPECTED_IMAGE_DIGEST", "must be an immutable sha256 digest")
	}
	if !isSHA256Digest(c.RunningImageDigest) || c.RunningImageDigest != c.ExpectedImageDigest {
		violations.add("RUNNING_IMAGE_DIGEST", "must match EXPECTED_IMAGE_DIGEST")
	}
	if !isMigrationVersion(c.ExpectedMigrationVersion) {
		violations.add("EXPECTED_MIGRATION_VERSION", "must be a 14 digit migration version")
	}
	if !isSHA256Digest(c.ExpectedRLSMigrationChecksum) {
		violations.add("EXPECTED_RLS_MIGRATION_CHECKSUM", "must be an immutable sha256 digest")
	}
}

func validateTelemetryEndpoint(violations *Violations, value string, production bool) {
	if value == "" {
		return
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" ||
		parsed.Fragment != "" || parsed.Opaque != "" || parsed.ForceQuery ||
		(parsed.Path != "" && parsed.Path != "/") ||
		(parsed.Scheme != "http" && parsed.Scheme != "https") ||
		(production && parsed.Scheme != "https") {
		violations.add("OTEL_EXPORTER_OTLP_ENDPOINT", "must be a credential-free OTLP/HTTP base URL; production requires HTTPS")
	}
}

func validateURLSchemes(violations *Violations, field, value string, schemes ...string) {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || parsed.Hostname() == "" || parsed.Fragment != "" ||
		isUnsafeHostname(parsed.Hostname()) || !isExactDNSName(parsed.Hostname()) {
		violations.add(field, "must be an absolute non-local endpoint")
		return
	}
	for _, scheme := range schemes {
		if strings.EqualFold(parsed.Scheme, scheme) {
			return
		}
	}
	violations.add(field, "must use an approved encrypted scheme")
}

func validateDatabaseTLS(violations *Violations, value string) {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || parsed.Query().Get("sslmode") != "verify-full" {
		violations.add("DATABASE_URL", "must use sslmode=verify-full in production")
	}
}

func validateBrokerList(violations *Violations, brokers []string) {
	if len(brokers) == 0 {
		violations.add("REDPANDA_BROKERS", "must contain at least one broker")
		return
	}
	seen := make(map[string]struct{}, len(brokers))
	for _, broker := range brokers {
		host, port, err := net.SplitHostPort(strings.TrimSpace(broker))
		parsedPort, portErr := strconv.Atoi(port)
		if err != nil || portErr != nil || parsedPort < 1 || parsedPort > 65535 ||
			strings.Contains(host, "*") || isUnsafeHostname(host) || !isExactDNSName(host) {
			violations.add("REDPANDA_BROKERS", "must contain exact non-local host:port entries")
			continue
		}
		normalized := strings.ToLower(net.JoinHostPort(host, port))
		if _, duplicate := seen[normalized]; duplicate {
			violations.add("REDPANDA_BROKERS", "must not contain duplicates")
		}
		seen[normalized] = struct{}{}
	}
}

func validateBucketNames(violations *Violations, buckets []string) {
	if len(buckets) == 0 {
		violations.add("S3_BUCKETS", "must contain at least one bucket")
		return
	}
	seen := make(map[string]struct{}, len(buckets))
	for _, bucket := range buckets {
		valid := len(bucket) >= 3 && len(bucket) <= 63 && bucket[0] != '-' && bucket[len(bucket)-1] != '-'
		for _, character := range bucket {
			if !((character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '-' || character == '.') {
				valid = false
				break
			}
		}
		if !valid || strings.Contains(bucket, "..") || strings.Contains(bucket, "*") ||
			net.ParseIP(bucket) != nil {
			violations.add("S3_BUCKETS", "must contain exact DNS-compatible bucket names")
			continue
		}
		if _, duplicate := seen[bucket]; duplicate {
			violations.add("S3_BUCKETS", "must not contain duplicates")
		}
		seen[bucket] = struct{}{}
	}
}

func validateCookiePolicy(violations *Violations, domain string, secure bool) {
	if !secure {
		violations.add("COOKIE_SECURE", "must be true in production")
	}
	normalized := strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if normalized == "" || strings.HasPrefix(normalized, ".") || strings.ContainsAny(normalized, "*:/") ||
		isUnsafeHostname(normalized) || net.ParseIP(normalized) != nil || !isExactDNSName(normalized) {
		violations.add("COOKIE_DOMAIN", "must be an exact non-local DNS name")
	}
}

func validateExactHTTPSURIs(violations *Violations, field string, values []string) {
	if len(values) == 0 {
		violations.add(field, "must contain at least one exact HTTPS URI")
		return
	}
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		parsed, err := url.Parse(value)
		if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil ||
			strings.Contains(value, "*") || isUnsafeHostname(parsed.Hostname()) ||
			!isExactDNSName(parsed.Hostname()) {
			violations.add(field, "must contain exact non-local HTTPS URIs")
			continue
		}
		if _, duplicate := seen[value]; duplicate {
			violations.add(field, "must not contain duplicates")
		}
		seen[value] = struct{}{}
	}
}

func validateEgressAllowlist(violations *Violations, hosts []string) {
	if len(hosts) == 0 {
		violations.add("EGRESS_ALLOWED_HOSTS", "must contain at least one exact host")
		return
	}
	seen := make(map[string]struct{}, len(hosts))
	for _, host := range hosts {
		normalized := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		if normalized == "" || strings.ContainsAny(normalized, "*:/") || isUnsafeHostname(normalized) ||
			net.ParseIP(normalized) != nil || !isExactDNSName(normalized) {
			violations.add("EGRESS_ALLOWED_HOSTS", "must contain exact public DNS hosts without wildcards")
			continue
		}
		if _, duplicate := seen[normalized]; duplicate {
			violations.add("EGRESS_ALLOWED_HOSTS", "must not contain duplicates")
		}
		seen[normalized] = struct{}{}
	}
}

func validateCanaryDestinations(violations *Violations, destinations []string) {
	seen := make(map[string]struct{}, len(destinations))
	for _, destination := range destinations {
		if len(destination) < 8 || len(destination) > 16 || destination[0] != '+' || destination[1] == '0' {
			violations.add("CANARY_DESTINATIONS", "must contain exact E.164 destinations")
			continue
		}
		valid := true
		for _, character := range destination[1:] {
			if character < '0' || character > '9' {
				valid = false
				break
			}
		}
		if !valid {
			violations.add("CANARY_DESTINATIONS", "must contain exact E.164 destinations")
			continue
		}
		if _, duplicate := seen[destination]; duplicate {
			violations.add("CANARY_DESTINATIONS", "must not contain duplicates")
		}
		seen[destination] = struct{}{}
	}
}

func isApprovedSecretReference(value string) bool {
	normalized := strings.TrimSpace(value)
	if len(normalized) > 2048 || strings.ContainsAny(normalized, "\x00\r\n*?") {
		return false
	}
	parsed, err := url.Parse(normalized)
	if err != nil || (parsed.Scheme != "vault" && parsed.Scheme != "kms") ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		(parsed.Host == "" && (parsed.Path == "" || parsed.Path == "/")) ||
		strings.Contains(parsed.Path, "..") {
		return false
	}
	return true
}

func isApprovedKeyReference(value string) bool {
	normalized := strings.ToLower(strings.TrimSpace(value))
	return isApprovedSecretReference(normalized) || strings.HasPrefix(normalized, "arn:aws:kms:") || strings.HasPrefix(normalized, "projects/")
}

func isSHA256Digest(value string) bool {
	normalized := strings.TrimSpace(value)
	if len(normalized) != len("sha256:")+64 || !strings.HasPrefix(normalized, "sha256:") {
		return false
	}
	for _, character := range normalized[len("sha256:"):] {
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return true
}

func isMigrationVersion(value string) bool {
	if len(value) != 14 {
		return false
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func isCanonicalUUID(value string) bool {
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

func validatePublicHTTPS(violations *Violations, field, value string) {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil {
		violations.add(field, "must be an absolute HTTPS URL without credentials")
		return
	}
	if isUnsafeHostname(parsed.Hostname()) || !isExactDNSName(parsed.Hostname()) {
		violations.add(field, "must not use localhost or an example hostname")
	}
}

func validateCORS(violations *Violations, origins []string) {
	if len(origins) == 0 {
		violations.add("CORS_ALLOWED_ORIGINS", "must contain at least one exact HTTPS origin")
		return
	}
	for _, origin := range origins {
		if strings.Contains(origin, "*") {
			violations.add("CORS_ALLOWED_ORIGINS", "must not contain a wildcard")
			continue
		}
		parsed, err := url.Parse(origin)
		if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
			violations.add("CORS_ALLOWED_ORIGINS", "must contain exact HTTPS origins only")
			continue
		}
		if isUnsafeHostname(parsed.Hostname()) || !isExactDNSName(parsed.Hostname()) {
			violations.add("CORS_ALLOWED_ORIGINS", "must not contain localhost or an example hostname")
		}
	}
}

func isFakeMode(mode string) bool {
	normalized := strings.ToLower(strings.TrimSpace(mode))
	return normalized == "" || normalized == "local" || strings.Contains(normalized, "stub") || strings.Contains(normalized, "fake") || strings.Contains(normalized, "mock")
}

func isDefaultSecret(value string) bool {
	normalized := strings.ToLower(strings.TrimSpace(value))
	if normalized == "" {
		return true
	}
	compact := strings.NewReplacer("-", "", "_", "", " ", "").Replace(normalized)
	known := []string{"changeme", "default", "secret", "password", "insecure", "development", "example", "supabasedemo"}
	for _, marker := range known {
		if compact == marker || strings.HasPrefix(compact, marker) {
			return true
		}
	}
	return false
}

func databaseUsesDefaultCredential(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil || parsed.User == nil {
		return false
	}
	password, ok := parsed.User.Password()
	if !ok {
		return false
	}
	return isDefaultSecret(password) || strings.EqualFold(parsed.User.Username(), password)
}

func isUnsafeEndpoint(value string) bool {
	normalized := strings.TrimSpace(value)
	if normalized == "" || isPlaceholder(normalized) {
		return true
	}
	if parsed, err := url.Parse(normalized); err == nil && parsed.Hostname() != "" {
		return isUnsafeHostname(parsed.Hostname())
	}
	lower := strings.ToLower(normalized)
	return strings.Contains(lower, "localhost") || strings.Contains(lower, "127.0.0.1") || strings.Contains(lower, "example")
}

func isUnsafeHostname(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "0.0.0.0" || host == "::" || host == "::1" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
		return true
	}
	return host == "example.com" || host == "example.org" || host == "example.net" || strings.HasSuffix(host, ".example")
}

func isExactDNSName(host string) bool {
	normalized := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if normalized == "" || len(normalized) > 253 || strings.Contains(normalized, "..") {
		return false
	}
	for _, label := range strings.Split(normalized, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if !((character >= 'a' && character <= 'z') ||
				(character >= '0' && character <= '9') || character == '-') {
				return false
			}
		}
	}
	return true
}

func isPlaceholder(value string) bool {
	normalized := strings.ToLower(strings.TrimSpace(value))
	return normalized == "" || normalized == "local" || strings.HasPrefix(normalized, "local-") || strings.Contains(normalized, "change-me") || strings.Contains(normalized, "changeme") || strings.Contains(normalized, "example")
}

// IsWorkerMode reports whether mode belongs to the planned closed allowlist.
func IsWorkerMode(mode string) bool {
	_, ok := workerModeSet[strings.ToLower(strings.TrimSpace(mode))]
	return ok
}

// WorkerModeHelp returns a stable operator-facing list.
func WorkerModeHelp() string {
	return fmt.Sprintf("%s", strings.Join(WorkerModes, ","))
}
