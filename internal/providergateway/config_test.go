package providergateway

import (
	"errors"
	"testing"

	"github.com/kosmazlabs/smsforge/internal/platform/config"
)

func TestRuntimeConfigRequiresExplicitMockScenarioAndClosesBrokerScope(t *testing.T) {
	loaded := config.Config{Environment: config.EnvironmentLocal, ProviderMode: ModeMock}
	if _, err := LoadRuntimeConfig(loaded, mapLookup(nil)); !errors.Is(err, ErrInvalidRuntimeConfig) {
		t.Fatalf("missing scenario: %v", err)
	}
	configured, err := LoadRuntimeConfig(loaded, mapLookup(map[string]string{
		"PROVIDER_MOCK_SCENARIO": "immediate_delivered",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if configured.Mode != ModeMock || configured.ProviderID != "mock" || configured.MockEpoch != 1 {
		t.Fatalf("unexpected config: %#v", configured)
	}
	topics := ApprovedTopics()
	if len(topics) != 2 || topics[0] != DispatchTopic || topics[1] != OTPTopic {
		t.Fatalf("topics = %#v", topics)
	}
	topics[0] = "attacker.topic"
	if ApprovedTopics()[0] != DispatchTopic || ConsumerGroup != "provider-gateway-dispatch-v1" {
		t.Fatal("topic/group boundary was mutable")
	}
}

func TestRuntimeConfigAcceptsOnlyClosedProviderModes(t *testing.T) {
	tests := []struct {
		name   string
		mode   string
		values map[string]string
		valid  bool
	}{
		{"telnyx rest", ModeTelnyxREST, map[string]string{
			"TELNYX_MESSAGING_PROFILE_ID": "a0000000-0000-4000-8000-000000000010",
		}, true},
		{"telnyx smpp", ModeTelnyxSMPP, map[string]string{
			"PROVIDER_SMPP_ENDPOINT": "127.0.0.1:2775", "PROVIDER_SMPP_TLS": "false",
		}, true},
		{"generic smpp", ModeGenericSMPP, map[string]string{
			"PROVIDER_ID": "operator-a", "PROVIDER_SMPP_ENDPOINT": "127.0.0.1:2776", "PROVIDER_SMPP_TLS": "false",
		}, true},
		{"unknown", "request_selected_provider", nil, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			loaded := config.Config{
				Environment: config.EnvironmentLocal, ProviderMode: test.mode,
				ProviderCredentialRef: "vault://secret/providers/selected",
			}
			_, err := LoadRuntimeConfig(loaded, mapLookup(test.values))
			if (err == nil) != test.valid {
				t.Fatalf("valid=%v err=%v", test.valid, err)
			}
		})
	}
}

func TestProductionStandbyRuntimeDoesNotReadProviderConfiguration(t *testing.T) {
	loaded := config.Config{
		Environment: config.EnvironmentProductionDR,
		SiteRole:    config.SiteRoleWarmStandby,
	}
	lookups := 0
	runtime, err := LoadRuntimeConfig(loaded, func(string) (string, bool) {
		lookups++
		return "attacker-controlled-provider-value", true
	})
	if err != nil {
		t.Fatal(err)
	}
	if runtime.Mode != ModeDisabled || runtime.ProviderID != "" || runtime.ProviderCredentialRef != "" ||
		len(runtime.SupportedCountries) != 0 || lookups != 0 {
		t.Fatalf("passive runtime=%#v lookups=%d", runtime, lookups)
	}
}

func TestProductionRuntimeRequiresExplicitActorExactEgressAndTLS(t *testing.T) {
	loaded := config.Config{
		Environment: config.EnvironmentProductionPrimary, ProviderMode: ModeGenericSMPP,
		ProviderCredentialRef: "vault://secret/providers/operator-a",
		EgressAllowedHosts:    []string{"smpp.operator.example"},
	}
	valid := map[string]string{
		"PROVIDER_GATEWAY_ACTOR_ID":   "f0000000-0000-4000-8000-000000000002",
		"PROVIDER_CALLBACK_TENANT_ID": "a0000000-0000-4000-8000-000000000004",
		"PROVIDER_ID":                 "operator-a",
		"PROVIDER_SMPP_ENDPOINT":      "smpp.operator.example:2775",
		"PROVIDER_SMPP_TLS":           "true",
	}
	if _, err := LoadRuntimeConfig(loaded, mapLookup(valid)); err != nil {
		t.Fatalf("valid production config: %v", err)
	}
	for _, field := range []string{"PROVIDER_GATEWAY_ACTOR_ID", "PROVIDER_SMPP_TLS"} {
		candidate := cloneMap(valid)
		delete(candidate, field)
		if field == "PROVIDER_SMPP_TLS" {
			candidate[field] = "false"
		}
		if _, err := LoadRuntimeConfig(loaded, mapLookup(candidate)); !errors.Is(err, ErrInvalidRuntimeConfig) {
			t.Fatalf("%s was not required: %v", field, err)
		}
	}
	wrongHost := cloneMap(valid)
	wrongHost["PROVIDER_SMPP_ENDPOINT"] = "other.operator.example:2775"
	if _, err := LoadRuntimeConfig(loaded, mapLookup(wrongHost)); !errors.Is(err, ErrInvalidRuntimeConfig) {
		t.Fatalf("non-allowlisted endpoint accepted: %v", err)
	}
}

func TestRuntimeConfigRequiresExplicitMaintenanceTenantOnActivePrimary(t *testing.T) {
	loaded := config.Config{
		Environment:  config.EnvironmentLocal,
		SiteRole:     config.SiteRolePrimary,
		ProviderMode: ModeMock,
	}
	base := map[string]string{"PROVIDER_MOCK_SCENARIO": "immediate_delivered"}
	if _, err := LoadRuntimeConfig(loaded, mapLookup(base)); !errors.Is(err, ErrInvalidRuntimeConfig) {
		t.Fatalf("missing maintenance tenant: %v", err)
	}

	malformed := cloneMap(base)
	malformed["PROVIDER_MAINTENANCE_TENANT_ID"] = "not-a-uuid"
	if _, err := LoadRuntimeConfig(loaded, mapLookup(malformed)); !errors.Is(err, ErrInvalidRuntimeConfig) {
		t.Fatalf("malformed maintenance tenant: %v", err)
	}

	configured := cloneMap(base)
	configured["PROVIDER_MAINTENANCE_TENANT_ID"] = testTenant
	runtime, err := LoadRuntimeConfig(loaded, mapLookup(configured))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.MaintenanceTenantID != testTenant || !maintenanceActive(loaded, runtime) {
		t.Fatalf("maintenance binding was not active: %#v", runtime)
	}

	mismatch := cloneMap(configured)
	mismatch["PROVIDER_CALLBACK_TENANT_ID"] = "a0000000-0000-4000-8000-000000000099"
	if _, err := LoadRuntimeConfig(loaded, mapLookup(mismatch)); !errors.Is(err, ErrInvalidRuntimeConfig) {
		t.Fatalf("callback/maintenance tenant mismatch: %v", err)
	}
	mismatch["PROVIDER_CALLBACK_TENANT_ID"] = testTenant
	if _, err := LoadRuntimeConfig(loaded, mapLookup(mismatch)); err != nil {
		t.Fatalf("matching callback/maintenance tenant: %v", err)
	}
}

func TestMaintenanceActiveIsPrimaryOnlyAndIndependentOfSendSwitches(t *testing.T) {
	runtime := RuntimeConfig{MaintenanceTenantID: testTenant}
	primary := config.Config{
		Environment:        config.EnvironmentProductionPrimary,
		SiteRole:           config.SiteRolePrimary,
		GlobalKillSwitch:   true,
		ProviderKillSwitch: true,
		RealSendEnabled:    false,
	}
	if !maintenanceActive(primary, runtime) {
		t.Fatal("send switches incorrectly disabled maintenance")
	}
	for _, loaded := range []config.Config{
		{Environment: config.EnvironmentLocal, SiteRole: config.SiteRoleWarmStandby},
		{Environment: config.EnvironmentProductionDR, SiteRole: config.SiteRoleWarmStandby},
		{Environment: config.EnvironmentRestore, SiteRole: config.SiteRoleRestore},
	} {
		if maintenanceActive(loaded, runtime) {
			t.Fatalf("passive site activated maintenance: %#v", loaded)
		}
	}
}

func mapLookup(values map[string]string) config.LookupEnv {
	return func(name string) (string, bool) {
		value, ok := values[name]
		return value, ok
	}
}

func cloneMap(input map[string]string) map[string]string {
	result := make(map[string]string, len(input))
	for key, value := range input {
		result[key] = value
	}
	return result
}
