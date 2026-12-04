package config

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/service"
)

func TestLocalDefaultsAreSafeAndValid(t *testing.T) {
	t.Parallel()

	loaded, err := LoadFrom(service.ControlAPI, emptyLookup)
	if err != nil {
		t.Fatalf("LoadFrom() error = %v", err)
	}
	if loaded.Environment != EnvironmentLocal {
		t.Fatalf("Environment = %q, want %q", loaded.Environment, EnvironmentLocal)
	}
	if loaded.RealSendEnabled {
		t.Fatal("local default unexpectedly enables real sending")
	}
	if loaded.ProviderMode != "mock" {
		t.Fatalf("ProviderMode = %q, want mock", loaded.ProviderMode)
	}
	if loaded.ShutdownTimeout != 15*time.Second {
		t.Fatalf("ShutdownTimeout = %s, want 15s", loaded.ShutdownTimeout)
	}
	if loaded.TelemetryEndpoint != "" || loaded.TelemetryTraceSampleRatio != 1 ||
		loaded.TelemetryMetricExportInterval != 15*time.Second {
		t.Fatalf("unsafe local telemetry defaults: endpoint=%q ratio=%v interval=%s",
			loaded.TelemetryEndpoint, loaded.TelemetryTraceSampleRatio, loaded.TelemetryMetricExportInterval)
	}
}

func TestIntegrationGatewayHasNoDatabaseCredentialContract(t *testing.T) {
	t.Parallel()

	loaded, err := LoadFrom(service.IntegrationGateway, emptyLookup)
	if err != nil {
		t.Fatalf("LoadFrom() error = %v", err)
	}
	if loaded.DatabaseURL != "" {
		t.Fatalf("DatabaseURL = %q, want empty", loaded.DatabaseURL)
	}

	candidate := validProductionConfig(service.IntegrationGateway)
	candidate.DatabaseURL = "postgres://sms_app:unique-value@postgres-primary.data.svc.cluster.local:5432/sms?sslmode=verify-full"
	assertViolationContains(t, candidate.Validate(), "DATABASE_URL")
}

func TestTelemetryPolicyParsingAndEnvironmentDefaults(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		environment string
		ratio       float64
	}{
		{EnvironmentLocal, 1},
		{EnvironmentCI, 1},
		{EnvironmentStaging, 0.1},
	} {
		loaded, err := LoadFrom(service.ControlAPI, mapLookup(map[string]string{"APP_ENV": test.environment}))
		if err != nil {
			t.Fatalf("environment %s: %v", test.environment, err)
		}
		if loaded.TelemetryTraceSampleRatio != test.ratio || loaded.TelemetryMetricExportInterval != 15*time.Second {
			t.Fatalf("environment %s telemetry ratio=%v interval=%s", test.environment,
				loaded.TelemetryTraceSampleRatio, loaded.TelemetryMetricExportInterval)
		}
	}

	loaded, err := LoadFrom(service.ControlAPI, mapLookup(map[string]string{
		"OTEL_EXPORTER_OTLP_ENDPOINT": "http://otel-collector:4318",
		"OTEL_TRACES_SAMPLER_ARG":     "0.25",
		"OTEL_METRIC_EXPORT_INTERVAL": "1250",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if loaded.TelemetryTraceSampleRatio != 0.25 || loaded.TelemetryMetricExportInterval != 1250*time.Millisecond {
		t.Fatalf("parsed telemetry ratio=%v interval=%s", loaded.TelemetryTraceSampleRatio,
			loaded.TelemetryMetricExportInterval)
	}

	for _, invalid := range []map[string]string{
		{"OTEL_TRACES_SAMPLER_ARG": "NaN"},
		{"OTEL_TRACES_SAMPLER_ARG": "1.1"},
		{"OTEL_METRIC_EXPORT_INTERVAL": "999"},
		{"OTEL_METRIC_EXPORT_INTERVAL": "300001"},
		{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://user:secret@otel-collector:4318"},
		{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://otel-collector:4318/v1/traces"},
	} {
		if _, err := LoadFrom(service.ControlAPI, mapLookup(invalid)); err == nil {
			t.Fatalf("invalid telemetry policy accepted: %v", invalid)
		}
	}
}

func TestAllowsLocalFixturesExcludesEveryNonLocalEnvironment(t *testing.T) {
	t.Parallel()
	for _, environment := range []string{EnvironmentLocal, EnvironmentCI} {
		if !(Config{Environment: environment}).AllowsLocalFixtures() {
			t.Fatalf("local fixture environment %q was rejected", environment)
		}
	}
	for _, environment := range []string{EnvironmentStaging, EnvironmentProductionPrimary, EnvironmentProductionDR, EnvironmentRestore} {
		if (Config{Environment: environment}).AllowsLocalFixtures() {
			t.Fatalf("non-local environment %q accepted local fixtures", environment)
		}
	}
}

func TestProductionConfigAcceptedForEveryService(t *testing.T) {
	t.Parallel()

	for _, descriptor := range service.All() {
		descriptor := descriptor
		t.Run(descriptor.Name, func(t *testing.T) {
			t.Parallel()
			candidate := validProductionConfig(descriptor)
			if err := candidate.Validate(); err != nil {
				t.Fatalf("Validate() error = %v", err)
			}
		})
	}
}

func TestProductionRejectsEveryFakeAdapter(t *testing.T) {
	t.Parallel()

	tests := []struct {
		field  string
		mutate func(*Config)
	}{
		{"PROVIDER_MODE", func(c *Config) { c.ProviderMode = "mock" }},
		{"IYS_MODE", func(c *Config) { c.IYSMode = "FakeIYS" }},
		{"KEP_MODE", func(c *Config) { c.KEPMode = "fake" }},
		{"ESIGN_MODE", func(c *Config) { c.ESignMode = "local_stub" }},
		{"PAYMENT_MODE", func(c *Config) { c.PaymentMode = "fake-pos" }},
		{"INVOICE_MODE", func(c *Config) { c.InvoiceMode = "mock_invoice" }},
		{"REGISTRY_MODE", func(c *Config) { c.RegistryMode = "local" }},
	}

	for _, test := range tests {
		test := test
		t.Run(test.field, func(t *testing.T) {
			t.Parallel()
			candidate := validProductionConfig(service.ControlAPI)
			test.mutate(&candidate)
			assertViolationContains(t, candidate.Validate(), test.field)
		})
	}
}

func TestProductionRequiresVaultOrKMSForEveryIntegrationCredential(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		field  string
		mutate func(*Config)
	}{
		{"PROVIDER_CREDENTIAL_REF", func(c *Config) { c.ProviderCredentialRef = "inline-provider-secret" }},
		{"IYS_CREDENTIAL_REF", func(c *Config) { c.IYSCredentialRef = "inline-iys-secret" }},
		{"KEP_CREDENTIAL_REF", func(c *Config) { c.KEPCredentialRef = "inline-kep-secret" }},
		{"ESIGN_CREDENTIAL_REF", func(c *Config) { c.ESignCredentialRef = "inline-esign-secret" }},
		{"PAYMENT_CREDENTIAL_REF", func(c *Config) { c.PaymentCredentialRef = "inline-payment-secret" }},
		{"INVOICE_CREDENTIAL_REF", func(c *Config) { c.InvoiceCredentialRef = "inline-invoice-secret" }},
		{"REGISTRY_CREDENTIAL_REF", func(c *Config) { c.RegistryCredentialRef = "inline-registry-secret" }},
	} {
		t.Run(test.field, func(t *testing.T) {
			candidate := validProductionConfig(service.ControlAPI)
			test.mutate(&candidate)
			assertViolationContains(t, candidate.Validate(), test.field)
		})
	}
}

func TestProductionRejectsLocalhostWildcardAndDefaultSecrets(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		field  string
		mutate func(*Config)
	}{
		{
			name:  "localhost public URL",
			field: "PUBLIC_BASE_URL",
			mutate: func(c *Config) {
				c.PublicBaseURL = "https://localhost"
			},
		},
		{
			name:  "loopback database",
			field: "DATABASE_URL",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://sms_app:unique-value@127.0.0.1:5432/sms"
			},
		},
		{
			name:  "wildcard CORS",
			field: "CORS_ALLOWED_ORIGINS",
			mutate: func(c *Config) {
				c.CORSAllowedOrigins = []string{"https://*.messaging.invalid"}
			},
		},
		{
			name:  "default API secret",
			field: "API_SECRET",
			mutate: func(c *Config) {
				c.Secrets.APISecret = "change-me"
			},
		},
		{
			name:  "default database credential",
			field: "DATABASE_URL",
			mutate: func(c *Config) {
				c.DatabaseURL = "postgres://postgres:postgres@postgres-primary.data.svc.cluster.local:5432/sms"
			},
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			candidate := validProductionConfig(service.ControlAPI)
			test.mutate(&candidate)
			assertViolationContains(t, candidate.Validate(), test.field)
		})
	}
}

func TestProductionRejectsUnsafeDependencyAndReleaseConfiguration(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		field  string
		mutate func(*Config)
	}{
		{"non UUID deployment", "DEPLOYMENT_ID", func(c *Config) { c.DeploymentID = "production-a" }},
		{"development version", "APP_VERSION", func(c *Config) { c.AppVersion = "dev" }},
		{"plaintext epoch source", "DEPLOYMENT_EPOCH_SOURCE", func(c *Config) { c.DeploymentEpochSource = "http://fencing.control.svc.cluster.local/v1/epoch" }},
		{"malformed public DNS", "PUBLIC_BASE_URL", func(c *Config) { c.PublicBaseURL = "https://bad_name.messaging.tld" }},
		{"database TLS downgrade", "DATABASE_URL", func(c *Config) {
			c.DatabaseURL = "postgres://sms_app:unique-value@postgres-primary.data.svc.cluster.local:5432/sms?sslmode=require"
		}},
		{"plaintext Redis", "REDIS_URL", func(c *Config) { c.RedisURL = "redis://redis.data.svc.cluster.local:6379" }},
		{"local Redpanda", "REDPANDA_BROKERS", func(c *Config) { c.RedpandaBrokers = []string{"127.0.0.1:9092"} }},
		{"Redpanda TLS disabled", "REDPANDA_TLS_ENABLED", func(c *Config) { c.RedpandaTLSEnabled = false }},
		{"plaintext ClickHouse", "CLICKHOUSE_DSN", func(c *Config) { c.ClickHouseDSN = "http://clickhouse.data.svc.cluster.local:8123" }},
		{"native ClickHouse scheme", "CLICKHOUSE_DSN", func(c *Config) { c.ClickHouseDSN = "clickhouses://clickhouse.data.svc.cluster.local:9440/sms" }},
		{"plaintext S3", "S3_ENDPOINT", func(c *Config) { c.S3Endpoint = "http://object.storage.svc.cluster.local" }},
		{"placeholder S3 region", "S3_REGION", func(c *Config) { c.S3Region = "local" }},
		{"wildcard bucket", "S3_BUCKETS", func(c *Config) { c.S3Buckets = []string{"sms-*"} }},
		{"raw KMS key", "KMS_KEY_ID", func(c *Config) { c.KMSKeyID = "key-123" }},
		{"envelope encryption disabled", "ENVELOPE_ENCRYPTION_ENABLED", func(c *Config) { c.EnvelopeEncryption = false }},
		{"plaintext internal Supabase", "SUPABASE_INTERNAL_URL", func(c *Config) { c.SupabaseInternalURL = "http://auth.data.svc.cluster.local" }},
		{"plaintext public Supabase", "SUPABASE_PUBLIC_URL", func(c *Config) { c.SupabasePublicURL = "http://auth.messaging.tld" }},
		{"plaintext JWKS", "JWKS_URL", func(c *Config) { c.JWKSURL = "http://auth.data.svc.cluster.local/auth/v1/.well-known/jwks.json" }},
		{"plaintext OTLP", "OTEL_EXPORTER_OTLP_ENDPOINT", func(c *Config) { c.TelemetryEndpoint = "http://otel.observability.svc.cluster.local:4318" }},
		{"signal-specific OTLP path", "OTEL_EXPORTER_OTLP_ENDPOINT", func(c *Config) { c.TelemetryEndpoint = "https://otel.observability.svc.cluster.local:4318/v1/traces" }},
		{"legacy anon key", "SUPABASE_ANON_KEY", func(c *Config) { c.SupabaseAnonKey = "legacy-anon-value" }},
		{"insecure cookie", "COOKIE_SECURE", func(c *Config) { c.CookieSecure = false }},
		{"wildcard cookie", "COOKIE_DOMAIN", func(c *Config) { c.CookieDomain = "*.messaging.tld" }},
		{"wildcard redirect", "ALLOWED_REDIRECT_URIS", func(c *Config) { c.AllowedRedirectURIs = []string{"https://*.messaging.tld/callback"} }},
		{"wildcard egress", "EGRESS_ALLOWED_HOSTS", func(c *Config) { c.EgressAllowedHosts = []string{"*.operator.tld"} }},
		{"non E164 canary", "CANARY_DESTINATIONS", func(c *Config) { c.CanaryDestinations = []string{"05551112233"} }},
		{"raw API secret", "API_SECRET", func(c *Config) { c.Secrets.APISecret = "a-strong-but-inline-secret-value" }},
		{"empty Vault API ref", "API_SECRET", func(c *Config) { c.Secrets.APISecret = "vault://" }},
		{"invalid expected image digest", "EXPECTED_IMAGE_DIGEST", func(c *Config) { c.ExpectedImageDigest = "sha256:abc" }},
		{"running image mismatch", "RUNNING_IMAGE_DIGEST", func(c *Config) {
			c.RunningImageDigest = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
		}},
		{"invalid migration version", "EXPECTED_MIGRATION_VERSION", func(c *Config) { c.ExpectedMigrationVersion = "latest" }},
		{"invalid RLS checksum", "EXPECTED_RLS_MIGRATION_CHECKSUM", func(c *Config) { c.ExpectedRLSMigrationChecksum = "sha256:abc" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			candidate := validProductionConfig(service.ControlAPI)
			test.mutate(&candidate)
			assertViolationContains(t, candidate.Validate(), test.field)
		})
	}
}

func TestOperationalLimitsAreBoundedInEveryEnvironment(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		field  string
		mutate func(*Config)
	}{
		{"MAX_UPLOAD_BYTES", func(c *Config) { c.MaxUploadBytes = 0 }},
		{"MAX_UPLOAD_BYTES", func(c *Config) { c.MaxUploadBytes = 1024*1024*1024 + 1 }},
		{"API_RATE_LIMIT_PER_MINUTE", func(c *Config) { c.APIRateLimitPerMinute = 0 }},
		{"OTP_RATE_LIMIT_PER_HOUR", func(c *Config) { c.OTPRateLimitPerHour = 10_001 }},
	} {
		candidate, err := LoadFrom(service.ControlAPI, emptyLookup)
		if err != nil {
			t.Fatal(err)
		}
		test.mutate(&candidate)
		assertViolationContains(t, candidate.Validate(), test.field)
	}
}

func TestRuntimeIntegrityMustMatchReleaseExpectations(t *testing.T) {
	t.Parallel()
	candidate := validProductionConfig(service.ControlAPI)
	valid := RuntimeIntegrity{
		AppliedMigrationVersion: candidate.ExpectedMigrationVersion,
		RLSMigrationChecksum:    candidate.ExpectedRLSMigrationChecksum,
	}
	if err := candidate.ValidateRuntimeIntegrity(valid); err != nil {
		t.Fatalf("matching runtime integrity rejected: %v", err)
	}
	wrongMigration := valid
	wrongMigration.AppliedMigrationVersion = "20260823002100"
	assertViolationContains(t, candidate.ValidateRuntimeIntegrity(wrongMigration), "APPLIED_MIGRATION_VERSION")
	wrongRLS := valid
	wrongRLS.RLSMigrationChecksum = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	assertViolationContains(t, candidate.ValidateRuntimeIntegrity(wrongRLS), "RLS_MIGRATION_CHECKSUM")
	local, err := LoadFrom(service.ControlAPI, emptyLookup)
	if err != nil {
		t.Fatal(err)
	}
	if err := local.ValidateRuntimeIntegrity(RuntimeIntegrity{}); err != nil {
		t.Fatalf("local runtime integrity unexpectedly required: %v", err)
	}
}

func TestSiteRoleAndRealSendFencing(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		configure func(*Config)
		wantError bool
	}{
		{
			name: "production primary role mismatch",
			configure: func(c *Config) {
				c.SiteRole = SiteRoleWarmStandby
			},
			wantError: true,
		},
		{
			name: "production DR role mismatch",
			configure: func(c *Config) {
				c.Environment = EnvironmentProductionDR
				c.SiteRole = SiteRolePrimary
			},
			wantError: true,
		},
		{
			name: "warm standby cannot send",
			configure: func(c *Config) {
				c.Environment = EnvironmentProductionDR
				c.SiteRole = SiteRoleWarmStandby
				c.RealSendEnabled = true
			},
			wantError: true,
		},
		{
			name: "restore cannot send",
			configure: func(c *Config) {
				c.Environment = EnvironmentRestore
				c.SiteRole = SiteRoleRestore
				c.RealSendEnabled = true
			},
			wantError: true,
		},
		{
			name: "local cannot send",
			configure: func(c *Config) {
				c.Environment = EnvironmentLocal
				c.SiteRole = SiteRolePrimary
				c.RealSendEnabled = true
			},
			wantError: true,
		},
		{
			name: "staging primary may use fenced real adapter",
			configure: func(c *Config) {
				c.Environment = EnvironmentStaging
				c.SiteRole = SiteRolePrimary
				c.RealSendEnabled = true
			},
		},
		{
			name: "production primary may remain disabled",
			configure: func(c *Config) {
				c.RealSendEnabled = false
			},
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			candidate := validProductionConfig(service.ControlAPI)
			test.configure(&candidate)
			err := candidate.Validate()
			if test.wantError && err == nil {
				t.Fatal("Validate() error = nil, want rejection")
			}
			if !test.wantError && err != nil {
				t.Fatalf("Validate() error = %v", err)
			}
		})
	}
}

func TestPassiveProviderStandbyAcceptsOnlyBoundedIntegrityConfiguration(t *testing.T) {
	t.Parallel()
	candidate := validProductionConfig(service.ProviderGateway)
	candidate.Environment = EnvironmentProductionDR
	candidate.SiteRole = SiteRoleWarmStandby
	candidate.SiteID = "tr-dr-1"
	candidate.RealSendEnabled = false
	candidate.ProviderMode = "disabled"
	candidate.GlobalKillSwitch = true
	candidate.ProviderKillSwitch = true
	candidate.ProviderCredentialRef = ""
	candidate.IYSCredentialRef = ""
	candidate.KEPCredentialRef = ""
	candidate.ESignCredentialRef = ""
	candidate.PaymentCredentialRef = ""
	candidate.InvoiceCredentialRef = ""
	candidate.RegistryCredentialRef = ""
	if err := candidate.Validate(); err != nil {
		t.Fatalf("bounded passive standby rejected: %v", err)
	}

	mutations := []struct {
		field  string
		mutate func(*Config)
	}{
		{"PROVIDER_MODE", func(c *Config) { c.ProviderMode = "telnyx_rest" }},
		{"GLOBAL_KILL_SWITCH", func(c *Config) { c.GlobalKillSwitch = false }},
		{"PROVIDER_KILL_SWITCH", func(c *Config) { c.ProviderKillSwitch = false }},
		{"PROVIDER_CREDENTIAL_REF", func(c *Config) { c.ProviderCredentialRef = "vault://secret/provider" }},
		{"DATABASE_URL", func(c *Config) { c.DatabaseURL = "" }},
		{"OTEL_EXPORTER_OTLP_ENDPOINT", func(c *Config) { c.TelemetryEndpoint = "" }},
	}
	for _, test := range mutations {
		test := test
		t.Run(test.field, func(t *testing.T) {
			mutated := candidate
			test.mutate(&mutated)
			assertViolationContains(t, mutated.Validate(), test.field)
		})
	}

	nonProvider := candidate
	nonProvider.Service = service.ControlAPI
	if err := nonProvider.Validate(); err == nil {
		t.Fatal("control API unexpectedly received the provider-only standby relaxation")
	}
}

func TestAllowsRealSendRequiresEveryAuthoritativeGate(t *testing.T) {
	t.Parallel()
	config := validProductionConfig(service.ProviderGateway)
	gate := SendGate{
		Destination: "+905551112233", EpochCurrent: true, TenantActive: true,
		TenantSendEnabled: true,
		RouteApproved:     true, SenderApproved: true, ESignAndComplianceValid: true,
	}
	if !config.AllowsRealSend(gate) {
		t.Fatal("complete primary send gate was rejected")
	}
	mutations := []func(*Config, *SendGate){
		func(config *Config, _ *SendGate) { config.RealSendEnabled = false },
		func(config *Config, _ *SendGate) { config.SiteRole = SiteRoleWarmStandby },
		func(config *Config, _ *SendGate) { config.Environment = EnvironmentProductionDR },
		func(config *Config, _ *SendGate) { config.GlobalKillSwitch = true },
		func(config *Config, _ *SendGate) { config.ProviderKillSwitch = true },
		func(config *Config, _ *SendGate) { config.ProviderMode = "mock" },
		func(_ *Config, gate *SendGate) { gate.EpochCurrent = false },
		func(_ *Config, gate *SendGate) { gate.TenantActive = false },
		func(_ *Config, gate *SendGate) { gate.TenantSendEnabled = false },
		func(_ *Config, gate *SendGate) { gate.RouteApproved = false },
		func(_ *Config, gate *SendGate) { gate.SenderApproved = false },
		func(_ *Config, gate *SendGate) { gate.ESignAndComplianceValid = false },
		func(_ *Config, gate *SendGate) { gate.Destination = "+905559999999" },
	}
	for index, mutate := range mutations {
		candidate := config
		request := gate
		mutate(&candidate, &request)
		if candidate.AllowsRealSend(request) {
			t.Fatalf("gate mutation %d unexpectedly allowed real send", index)
		}
	}
	config.CanaryDestinations = nil
	gate.Destination = "+905559999999"
	if !config.AllowsRealSend(gate) {
		t.Fatal("post-canary approved send was rejected")
	}
	config.Environment = EnvironmentStaging
	if config.AllowsRealSend(gate) {
		t.Fatal("staging without canary allowlist permitted real send")
	}
	config.CanaryDestinations = []string{gate.Destination}
	if !config.AllowsRealSend(gate) {
		t.Fatal("staging canary destination was rejected")
	}
}

func TestWorkerModeAllowlist(t *testing.T) {
	t.Parallel()

	want := []string{"outbox", "compliance", "quote", "billing", "routing", "webhook", "archive", "report", "scheduler"}
	if !reflect.DeepEqual(WorkerModes, want) {
		t.Fatalf("WorkerModes = %#v, want %#v", WorkerModes, want)
	}
	for _, mode := range want {
		if !IsWorkerMode(mode) {
			t.Errorf("IsWorkerMode(%q) = false", mode)
		}
		candidate := validProductionConfig(service.PipelineWorker)
		candidate.WorkerMode = mode
		if err := candidate.Validate(); err != nil {
			t.Errorf("Validate() mode %q error = %v", mode, err)
		}
	}

	missing := validProductionConfig(service.PipelineWorker)
	missing.WorkerMode = ""
	assertViolationContains(t, missing.Validate(), "WORKER_MODE")

	unknown := validProductionConfig(service.PipelineWorker)
	unknown.WorkerMode = "arbitrary"
	assertViolationContains(t, unknown.Validate(), "WORKER_MODE")

	nonWorker := validProductionConfig(service.ControlAPI)
	nonWorker.WorkerMode = "outbox"
	assertViolationContains(t, nonWorker.Validate(), "WORKER_MODE")
}

func TestMediaGatewayProductionPrimaryAcceptsOnlyItsRuntimeContract(t *testing.T) {
	t.Parallel()

	candidate := validMediaGatewayProductionConfig()
	if err := candidate.Validate(); err != nil {
		t.Fatalf("narrow media primary rejected: %v", err)
	}

	for _, test := range []struct {
		field  string
		mutate func(*Config)
	}{
		{"PROVIDER_MODE", func(c *Config) { c.ProviderMode = "telnyx_smpp" }},
		{"IYS_MODE", func(c *Config) { c.IYSMode = "iys_production" }},
		{"KEP_MODE", func(c *Config) { c.KEPMode = "kep_production" }},
		{"ESIGN_MODE", func(c *Config) { c.ESignMode = "cades_signer" }},
		{"PAYMENT_MODE", func(c *Config) { c.PaymentMode = "pos_3d_secure" }},
		{"INVOICE_MODE", func(c *Config) { c.InvoiceMode = "efatura_production" }},
		{"REGISTRY_MODE", func(c *Config) { c.RegistryMode = "mersis_production" }},
		{"PROVIDER_CREDENTIAL_REF", func(c *Config) { c.ProviderCredentialRef = "vault://secret/provider" }},
		{"IYS_CREDENTIAL_REF", func(c *Config) { c.IYSCredentialRef = "vault://secret/iys" }},
		{"KEP_CREDENTIAL_REF", func(c *Config) { c.KEPCredentialRef = "vault://secret/kep" }},
		{"ESIGN_CREDENTIAL_REF", func(c *Config) { c.ESignCredentialRef = "vault://secret/esign" }},
		{"PAYMENT_CREDENTIAL_REF", func(c *Config) { c.PaymentCredentialRef = "vault://secret/payment" }},
		{"INVOICE_CREDENTIAL_REF", func(c *Config) { c.InvoiceCredentialRef = "vault://secret/invoice" }},
		{"REGISTRY_CREDENTIAL_REF", func(c *Config) { c.RegistryCredentialRef = "vault://secret/registry" }},
		{"API_SECRET", func(c *Config) { c.Secrets.APISecret = "vault://secret/api" }},
		{"EGRESS_ALLOWED_HOSTS", func(c *Config) { c.EgressAllowedHosts = []string{"operator.tld"} }},
		{"REDIS_URL", func(c *Config) { c.RedisURL = "rediss://redis.data.svc.cluster.local:6379" }},
		{"SUPABASE_ANON_KEY", func(c *Config) { c.SupabaseAnonKey = "sb_publishable_not-for-media" }},
		{"ENVELOPE_ENCRYPTION_ENABLED", func(c *Config) { c.EnvelopeEncryption = true }},
	} {
		test := test
		t.Run(test.field, func(t *testing.T) {
			t.Parallel()
			mutated := candidate
			test.mutate(&mutated)
			assertViolationContains(t, mutated.Validate(), test.field)
		})
	}
}

func TestMediaGatewayPassiveSitesAreIntegrityOnly(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name        string
		environment string
		role        string
	}{
		{"warm standby", EnvironmentProductionDR, SiteRoleWarmStandby},
		{"restore", EnvironmentRestore, SiteRoleRestore},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			candidate := validMediaGatewayProductionConfig()
			candidate.Environment = test.environment
			candidate.SiteRole = test.role
			candidate.SiteID = "tr-" + strings.ReplaceAll(test.role, "_", "-") + "-1"
			candidate.DeploymentEpochSource = ""
			candidate.RedpandaBrokers = nil
			candidate.RedpandaTLSEnabled = false
			if err := candidate.Validate(); err != nil {
				t.Fatalf("integrity-only media site rejected: %v", err)
			}

			for _, mutation := range []struct {
				field  string
				mutate func(*Config)
			}{
				{"DEPLOYMENT_EPOCH_SOURCE", func(c *Config) {
					c.DeploymentEpochSource = "https://fencing.control.svc.cluster.local/v1/epoch"
				}},
				{"REDPANDA_BROKERS", func(c *Config) {
					c.RedpandaBrokers = []string{"redpanda.data.svc.cluster.local:9093"}
				}},
				{"REDPANDA_TLS_ENABLED", func(c *Config) { c.RedpandaTLSEnabled = true }},
			} {
				mutated := candidate
				mutation.mutate(&mutated)
				assertViolationContains(t, mutated.Validate(), mutation.field)
			}

			actual := RuntimeIntegrity{
				AppliedMigrationVersion: candidate.ExpectedMigrationVersion,
				RLSMigrationChecksum:    candidate.ExpectedRLSMigrationChecksum,
			}
			if err := candidate.ValidateRuntimeIntegrity(actual); err != nil {
				t.Fatalf("matching passive integrity rejected: %v", err)
			}
			actual.AppliedMigrationVersion = "20260823002100"
			assertViolationContains(t, candidate.ValidateRuntimeIntegrity(actual), "APPLIED_MIGRATION_VERSION")
		})
	}
}

func TestMediaGatewayPrimaryRequiresFencedPersistenceInputs(t *testing.T) {
	t.Parallel()

	candidate := validMediaGatewayProductionConfig()
	for _, test := range []struct {
		field  string
		mutate func(*Config)
	}{
		{"DATABASE_URL", func(c *Config) { c.DatabaseURL = "" }},
		{"DEPLOYMENT_EPOCH_SOURCE", func(c *Config) { c.DeploymentEpochSource = "" }},
		{"REDPANDA_BROKERS", func(c *Config) { c.RedpandaBrokers = nil }},
		{"REDPANDA_TLS_ENABLED", func(c *Config) { c.RedpandaTLSEnabled = false }},
		{"OTEL_EXPORTER_OTLP_ENDPOINT", func(c *Config) { c.TelemetryEndpoint = "" }},
		{"EXPECTED_IMAGE_DIGEST", func(c *Config) { c.ExpectedImageDigest = "" }},
		{"EXPECTED_MIGRATION_VERSION", func(c *Config) { c.ExpectedMigrationVersion = "" }},
		{"EXPECTED_RLS_MIGRATION_CHECKSUM", func(c *Config) { c.ExpectedRLSMigrationChecksum = "" }},
		{"SHUTDOWN_TIMEOUT", func(c *Config) {
			c.ShutdownTimeout = mediaGatewayMinimumShutdownTimeout - time.Millisecond
		}},
	} {
		test := test
		t.Run(test.field, func(t *testing.T) {
			t.Parallel()
			mutated := candidate
			test.mutate(&mutated)
			assertViolationContains(t, mutated.Validate(), test.field)
		})
	}
}

func TestLoadMediaGatewayRequiresCompleteShutdownBudget(t *testing.T) {
	t.Parallel()

	values := validMediaGatewayEnvironment(EnvironmentProductionPrimary, SiteRolePrimary)
	values["SHUTDOWN_TIMEOUT"] = "9s"
	if _, err := LoadFrom(service.MediaGateway, mapLookup(values)); err == nil ||
		!strings.Contains(err.Error(), "SHUTDOWN_TIMEOUT") {
		t.Fatalf("short media shutdown budget error = %v", err)
	}

	values["SHUTDOWN_TIMEOUT"] = "10s"
	loaded, err := LoadFrom(service.MediaGateway, mapLookup(values))
	if err != nil {
		t.Fatalf("minimum media shutdown budget rejected: %v", err)
	}
	if loaded.ShutdownTimeout != mediaGatewayMinimumShutdownTimeout {
		t.Fatalf("ShutdownTimeout = %s", loaded.ShutdownTimeout)
	}
}

func TestLoadMediaGatewayReadsOnlyRoleScopedEnvironment(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name        string
		environment string
		role        string
		primary     bool
	}{
		{"primary", EnvironmentProductionPrimary, SiteRolePrimary, true},
		{"warm standby", EnvironmentProductionDR, SiteRoleWarmStandby, false},
		{"restore", EnvironmentRestore, SiteRoleRestore, false},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			values := validMediaGatewayEnvironment(test.environment, test.role)
			for _, key := range mediaGatewayForbiddenEnvironmentKeys() {
				values[key] = "must-not-be-read"
			}
			if !test.primary {
				values["DEPLOYMENT_EPOCH_SOURCE"] = "must-not-be-read"
				values["REDPANDA_BROKERS"] = "must-not-be-read"
				values["REDPANDA_TLS_ENABLED"] = "must-not-be-read"
			}

			reads := make(map[string]int)
			lookup := func(key string) (string, bool) {
				reads[key]++
				value, ok := values[key]
				return value, ok
			}
			loaded, err := LoadFrom(service.MediaGateway, lookup)
			if err != nil {
				t.Fatalf("LoadFrom() error = %v", err)
			}
			for _, key := range mediaGatewayForbiddenEnvironmentKeys() {
				if reads[key] != 0 {
					t.Fatalf("unrelated environment key %s was read %d time(s)", key, reads[key])
				}
			}
			if loaded.RealSendEnabled || loaded.ProviderMode != "" || loaded.Secrets.APISecret != "" {
				t.Fatalf("unrelated media configuration acquired: real_send=%v provider=%q secret=%v",
					loaded.RealSendEnabled, loaded.ProviderMode, loaded.Secrets)
			}
			if test.primary {
				if len(loaded.RedpandaBrokers) == 0 || !loaded.RedpandaTLSEnabled ||
					loaded.DeploymentEpochSource == "" {
					t.Fatal("primary fencing/persistence inputs were not loaded")
				}
			} else {
				for _, key := range []string{"DEPLOYMENT_EPOCH_SOURCE", "REDPANDA_BROKERS", "REDPANDA_TLS_ENABLED"} {
					if reads[key] != 0 {
						t.Fatalf("passive site read active-only key %s", key)
					}
				}
				if loaded.DeploymentEpochSource != "" || len(loaded.RedpandaBrokers) != 0 ||
					loaded.RedpandaTLSEnabled {
					t.Fatal("passive site acquired active-side identity")
				}
			}
		})
	}
}

func TestLoadMediaGatewayInertEnvironmentNeverReadsActiveKeysOnRoleMismatch(t *testing.T) {
	t.Parallel()

	values := validMediaGatewayEnvironment(EnvironmentProductionDR, SiteRolePrimary)
	values["DEPLOYMENT_EPOCH_SOURCE"] = "must-not-be-read"
	values["REDPANDA_BROKERS"] = "must-not-be-read"
	values["REDPANDA_TLS_ENABLED"] = "must-not-be-read"
	reads := make(map[string]int)
	lookup := func(key string) (string, bool) {
		reads[key]++
		value, ok := values[key]
		return value, ok
	}
	if _, err := LoadFrom(service.MediaGateway, lookup); err == nil {
		t.Fatal("production-dr primary role mismatch was accepted")
	}
	for _, key := range []string{"DEPLOYMENT_EPOCH_SOURCE", "REDPANDA_BROKERS", "REDPANDA_TLS_ENABLED"} {
		if reads[key] != 0 {
			t.Fatalf("invalid inert site read active-only key %s", key)
		}
	}
}

func TestLoadErrorsNeverEchoSensitiveValues(t *testing.T) {
	t.Parallel()

	const rejectedSecret = "change-me-DO-NOT-LEAK-8472"
	lookup := mapLookup(map[string]string{
		"APP_ENV":           EnvironmentProductionPrimary,
		"API_SECRET":        rejectedSecret,
		"REAL_SEND_ENABLED": "not-a-bool-DO-NOT-LEAK",
	})
	_, err := LoadFrom(service.ControlAPI, lookup)
	if err == nil {
		t.Fatal("LoadFrom() error = nil, want rejection")
	}
	for _, sensitive := range []string{rejectedSecret, "not-a-bool-DO-NOT-LEAK"} {
		if strings.Contains(err.Error(), sensitive) {
			t.Fatalf("error leaked sensitive input %q: %v", sensitive, err)
		}
	}
}

func TestSecretsFormattingIsRedacted(t *testing.T) {
	t.Parallel()

	secrets := Secrets{
		APISecret: "api-private-value",
	}
	if got := fmt.Sprintf("%v", secrets); got != "[redacted]" {
		t.Fatalf("String output = %q, want redaction", got)
	}
	if got := fmt.Sprintf("%#v", secrets); got != "[redacted]" {
		t.Fatalf("GoString output = %q, want redaction", got)
	}
}

func validProductionConfig(descriptor service.Descriptor) Config {
	if descriptor == service.MediaGateway {
		return validMediaGatewayProductionConfig()
	}
	workerMode := ""
	if descriptor.RequiresWorkerMode {
		workerMode = "outbox"
	}
	databaseURL := "postgres://sms_app:unique-production-value@postgres-primary.data.svc.cluster.local:5432/sms?sslmode=verify-full"
	if descriptor == service.IntegrationGateway {
		databaseURL = ""
	}
	return Config{
		Service:                       descriptor,
		Environment:                   EnvironmentProductionPrimary,
		AppVersion:                    "2026.08.24",
		HTTPAddress:                   descriptor.DefaultHTTPAddress,
		DeploymentID:                  "9ae4581a-df84-4c61-8ed4-562e4d9c45ec",
		SiteID:                        "tr-primary-1",
		SiteRole:                      SiteRolePrimary,
		JurisdictionProfile:           "TR",
		PublicBaseURL:                 "https://panel.messaging.tld",
		APIBaseURL:                    "https://api.messaging.tld",
		CORSAllowedOrigins:            []string{"https://panel.messaging.tld"},
		DeploymentEpochSource:         "https://fencing.control.svc.cluster.local/v1/epoch",
		RealSendEnabled:               true,
		ProviderMode:                  "telnyx_smpp",
		IYSMode:                       "iys_production",
		KEPMode:                       "kep_production",
		ESignMode:                     "cades_signer",
		PaymentMode:                   "pos_3d_secure",
		InvoiceMode:                   "efatura_production",
		RegistryMode:                  "mersis_production",
		ProviderCredentialRef:         "vault://secret/integrations/provider",
		IYSCredentialRef:              "vault://secret/integrations/iys",
		KEPCredentialRef:              "vault://secret/integrations/kep",
		ESignCredentialRef:            "vault://secret/integrations/esign",
		PaymentCredentialRef:          "vault://secret/integrations/payment",
		InvoiceCredentialRef:          "vault://secret/integrations/invoice",
		RegistryCredentialRef:         "vault://secret/integrations/registry",
		DatabaseURL:                   databaseURL,
		RedisURL:                      "rediss://redis.data.svc.cluster.local:6379/0",
		RedpandaBrokers:               []string{"redpanda-0.data.svc.cluster.local:9093", "redpanda-1.data.svc.cluster.local:9093"},
		RedpandaTLSEnabled:            true,
		ClickHouseDSN:                 "https://clickhouse.data.svc.cluster.local:8443/sms",
		S3Endpoint:                    "https://object.storage.svc.cluster.local",
		S3Region:                      "tr-primary-1",
		S3Buckets:                     []string{"sms-production-primary"},
		KMSKeyID:                      "vault://transit/keys/sms-production",
		EnvelopeEncryption:            true,
		SupabaseInternalURL:           "https://auth.data.svc.cluster.local",
		SupabasePublicURL:             "https://auth.messaging.tld",
		SupabaseAnonKey:               "sb_publishable_0123456789abcdefghijklmnop",
		JWKSURL:                       "https://auth.data.svc.cluster.local/auth/v1/.well-known/jwks.json",
		CookieDomain:                  "messaging.tld",
		CookieSecure:                  true,
		AllowedRedirectURIs:           []string{"https://panel.messaging.tld/auth/callback"},
		EgressAllowedHosts:            []string{"smpp.operator.tld", "api.iys.tld", "kep.provider.tld"},
		CanaryDestinations:            []string{"+905551112233"},
		GlobalKillSwitch:              false,
		ProviderKillSwitch:            false,
		MaxUploadBytes:                100 * 1024 * 1024,
		APIRateLimitPerMinute:         600,
		OTPRateLimitPerHour:           10,
		TelemetryEndpoint:             "https://otel-collector.observability.svc.cluster.local:4318",
		TelemetryTraceSampleRatio:     0.1,
		TelemetryMetricExportInterval: 15 * time.Second,
		BackupEndpoint:                "s3://sms-backups-primary",
		RunningImageDigest:            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		ExpectedImageDigest:           "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		ExpectedMigrationVersion:      "20260823002200",
		ExpectedRLSMigrationChecksum:  "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		WorkerMode:                    workerMode,
		ShutdownTimeout:               15 * time.Second,
		Secrets: Secrets{
			APISecret: "vault://secret/platform/api-signing",
		},
	}
}

func validMediaGatewayProductionConfig() Config {
	return Config{
		Service:                       service.MediaGateway,
		Environment:                   EnvironmentProductionPrimary,
		AppVersion:                    "2026.08.26",
		HTTPAddress:                   service.MediaGateway.DefaultHTTPAddress,
		DeploymentID:                  "9ae4581a-df84-4c61-8ed4-562e4d9c45ec",
		SiteID:                        "tr-primary-1",
		SiteRole:                      SiteRolePrimary,
		JurisdictionProfile:           "TR",
		DeploymentEpochSource:         "https://fencing.control.svc.cluster.local/v1/epoch",
		DatabaseURL:                   "postgres://media_integrity:unique-media-value@postgres-primary.data.svc.cluster.local:5432/sms?sslmode=verify-full",
		RedpandaBrokers:               []string{"redpanda-0.data.svc.cluster.local:9093"},
		RedpandaTLSEnabled:            true,
		GlobalKillSwitch:              true,
		ProviderKillSwitch:            true,
		MaxUploadBytes:                100 * 1024 * 1024,
		APIRateLimitPerMinute:         600,
		OTPRateLimitPerHour:           10,
		TelemetryEndpoint:             "https://otel-collector.observability.svc.cluster.local:4318",
		TelemetryTraceSampleRatio:     0.1,
		TelemetryMetricExportInterval: 15 * time.Second,
		RunningImageDigest:            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		ExpectedImageDigest:           "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		ExpectedMigrationVersion:      "20260823002200",
		ExpectedRLSMigrationChecksum:  "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		ShutdownTimeout:               15 * time.Second,
	}
}

func validMediaGatewayEnvironment(environment, role string) map[string]string {
	values := map[string]string{
		"APP_ENV":                         environment,
		"APP_VERSION":                     "2026.08.26",
		"DEPLOYMENT_ID":                   "9ae4581a-df84-4c61-8ed4-562e4d9c45ec",
		"SITE_ID":                         "tr-media-1",
		"SITE_ROLE":                       role,
		"JURISDICTION_PROFILE":            "TR",
		"DATABASE_URL":                    "postgres://media_integrity:unique-media-value@postgres-primary.data.svc.cluster.local:5432/sms?sslmode=verify-full",
		"OTEL_EXPORTER_OTLP_ENDPOINT":     "https://otel-collector.observability.svc.cluster.local:4318",
		"RUNNING_IMAGE_DIGEST":            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"EXPECTED_IMAGE_DIGEST":           "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"EXPECTED_MIGRATION_VERSION":      "20260823002200",
		"EXPECTED_RLS_MIGRATION_CHECKSUM": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
	}
	if role == SiteRolePrimary {
		values["DEPLOYMENT_EPOCH_SOURCE"] = "https://fencing.control.svc.cluster.local/v1/epoch"
		values["REDPANDA_BROKERS"] = "redpanda-0.data.svc.cluster.local:9093"
		values["REDPANDA_TLS_ENABLED"] = "true"
	}
	return values
}

func mediaGatewayForbiddenEnvironmentKeys() []string {
	return []string{
		"REAL_SEND_ENABLED",
		"PROVIDER_MODE", "IYS_MODE", "KEP_MODE", "ESIGN_MODE", "PAYMENT_MODE", "INVOICE_MODE", "REGISTRY_MODE",
		"PROVIDER_CREDENTIAL_REF", "IYS_CREDENTIAL_REF", "KEP_CREDENTIAL_REF", "ESIGN_CREDENTIAL_REF",
		"PAYMENT_CREDENTIAL_REF", "INVOICE_CREDENTIAL_REF", "REGISTRY_CREDENTIAL_REF",
		"REDIS_URL", "CLICKHOUSE_DSN", "S3_ENDPOINT", "S3_REGION", "S3_BUCKETS", "KMS_KEY_ID",
		"SUPABASE_INTERNAL_URL", "SUPABASE_PUBLIC_URL", "SUPABASE_ANON_KEY", "JWKS_URL",
		"PUBLIC_BASE_URL", "API_BASE_URL", "CORS_ALLOWED_ORIGINS", "COOKIE_DOMAIN", "COOKIE_SECURE",
		"ALLOWED_REDIRECT_URIS", "EGRESS_ALLOWED_HOSTS", "CANARY_DESTINATIONS", "BACKUP_ENDPOINT",
		"ENVELOPE_ENCRYPTION_ENABLED", "GLOBAL_KILL_SWITCH", "PROVIDER_KILL_SWITCH", "API_SECRET",
	}
}

func assertViolationContains(t *testing.T, err error, field string) {
	t.Helper()
	if err == nil {
		t.Fatalf("Validate() error = nil, want field %s rejection", field)
	}
	if !strings.Contains(err.Error(), field) {
		t.Fatalf("Validate() error = %v, want field %s", err, field)
	}
}

func emptyLookup(string) (string, bool) { return "", false }

func mapLookup(values map[string]string) LookupEnv {
	return func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	}
}
