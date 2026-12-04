package providergateway

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/kosmazlabs/smsforge/internal/platform/config"
)

func TestBuilderValidatesDatabaseBeforeOpeningProductionSecurityMaterial(t *testing.T) {
	reference := "vault://secret/providers/sentinel-production-ref"
	missingDirectory := t.TempDir() + "/not-mounted"
	loaded := config.Config{
		Environment: config.EnvironmentProductionPrimary, SiteRole: config.SiteRolePrimary,
		ProviderMode: ModeTelnyxREST, ProviderCredentialRef: reference,
		DeploymentID: "a0000000-0000-4000-8000-000000000001", SiteID: "tr-primary-1",
		EgressAllowedHosts: []string{"api.telnyx.com"}, RealSendEnabled: true,
	}
	startup := builder(Ports{}, mapLookup(map[string]string{
		"PROVIDER_GATEWAY_ACTOR_ID":   "a0000000-0000-4000-8000-000000000002",
		"PROVIDER_CALLBACK_TENANT_ID": "a0000000-0000-4000-8000-000000000004",
		"TELNYX_MESSAGING_PROFILE_ID": "a0000000-0000-4000-8000-000000000003",
		"PROVIDER_SECRET_DIRECTORY":   missingDirectory,
	}))
	_, err := startup(context.Background(), loaded, nil)
	if !errors.Is(err, ErrDependencyConstruction) || errors.Is(err, ErrCredentialBackendUnavailable) {
		t.Fatalf("startup error = %v", err)
	}
	if strings.Contains(err.Error(), reference) || strings.Contains(err.Error(), missingDirectory) {
		t.Fatalf("startup error leaked configuration: %v", err)
	}
}

func TestWarmStandbyDoesNotOpenMissingProviderSecurityMaterial(t *testing.T) {
	reference := "vault://secret/providers/standby-sentinel"
	missingDirectory := t.TempDir() + "/not-mounted"
	loaded := config.Config{
		Environment: config.EnvironmentProductionDR, SiteRole: config.SiteRoleWarmStandby,
		ProviderMode: ModeTelnyxREST, ProviderCredentialRef: reference,
		DeploymentID: "a0000000-0000-4000-8000-000000000001", SiteID: "tr-dr-1",
		EgressAllowedHosts: []string{"api.telnyx.com"},
	}
	startup := builder(Ports{}, mapLookup(map[string]string{
		"PROVIDER_GATEWAY_ACTOR_ID":   "a0000000-0000-4000-8000-000000000002",
		"PROVIDER_CALLBACK_TENANT_ID": "a0000000-0000-4000-8000-000000000004",
		"TELNYX_MESSAGING_PROFILE_ID": "a0000000-0000-4000-8000-000000000003",
		"PROVIDER_SECRET_DIRECTORY":   missingDirectory,
	}))
	_, err := startup(context.Background(), loaded, nil)
	if !errors.Is(err, ErrDependencyConstruction) || errors.Is(err, ErrCredentialBackendUnavailable) {
		t.Fatalf("standby startup error = %v", err)
	}
	if strings.Contains(err.Error(), reference) || strings.Contains(err.Error(), missingDirectory) {
		t.Fatalf("standby startup error leaked configuration: %v", err)
	}
}

func TestDispatchActiveHonorsWarmStandbyAndAllRealSendSwitches(t *testing.T) {
	tests := []struct {
		name    string
		loaded  config.Config
		runtime RuntimeConfig
		active  bool
	}{
		{"local explicit mock", config.Config{Environment: config.EnvironmentLocal, SiteRole: config.SiteRolePrimary}, RuntimeConfig{Mode: ModeMock}, true},
		{"mock warm standby", config.Config{Environment: config.EnvironmentLocal, SiteRole: config.SiteRoleWarmStandby}, RuntimeConfig{Mode: ModeMock}, false},
		{"production active", config.Config{Environment: config.EnvironmentProductionPrimary, SiteRole: config.SiteRolePrimary, RealSendEnabled: true}, RuntimeConfig{Mode: ModeTelnyxREST}, true},
		{"global kill", config.Config{Environment: config.EnvironmentProductionPrimary, SiteRole: config.SiteRolePrimary, RealSendEnabled: true, GlobalKillSwitch: true}, RuntimeConfig{Mode: ModeTelnyxREST}, false},
		{"provider kill", config.Config{Environment: config.EnvironmentProductionPrimary, SiteRole: config.SiteRolePrimary, RealSendEnabled: true, ProviderKillSwitch: true}, RuntimeConfig{Mode: ModeTelnyxREST}, false},
		{"send disabled", config.Config{Environment: config.EnvironmentProductionPrimary, SiteRole: config.SiteRolePrimary}, RuntimeConfig{Mode: ModeTelnyxREST}, false},
		{"production DR", config.Config{Environment: config.EnvironmentProductionDR, SiteRole: config.SiteRoleWarmStandby}, RuntimeConfig{Mode: ModeTelnyxREST}, false},
		{"restore", config.Config{Environment: config.EnvironmentRestore, SiteRole: config.SiteRoleRestore}, RuntimeConfig{Mode: ModeTelnyxREST}, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := dispatchActive(test.loaded, test.runtime); got != test.active {
				t.Fatalf("active=%v want=%v", got, test.active)
			}
		})
	}
	if primaryDatabaseRole != "svc_routing" {
		t.Fatalf("primary database role drifted to %q", primaryDatabaseRole)
	}
	if standbyDatabaseRole != "svc_standby_readiness" {
		t.Fatalf("standby database role drifted to %q", standbyDatabaseRole)
	}
}

func TestDatabasePoolConfigUsesSessionReadOnlyOnlyForPassiveProductionSites(t *testing.T) {
	standby := databasePoolConfig(config.Config{
		Environment: config.EnvironmentProductionDR,
		SiteRole:    config.SiteRoleWarmStandby,
	})
	if !standby.ReadOnly || standby.RequiredRole != standbyDatabaseRole {
		t.Fatalf("standby database config = %#v", standby)
	}
	primary := databasePoolConfig(config.Config{
		Environment: config.EnvironmentProductionPrimary,
		SiteRole:    config.SiteRolePrimary,
	})
	if primary.ReadOnly || primary.RequiredRole != primaryDatabaseRole {
		t.Fatalf("primary database config = %#v", primary)
	}
}

func TestInactiveProductionReadinessRevalidatesRuntimeIntegrityAfterStartup(t *testing.T) {
	expected := config.RuntimeIntegrity{
		AppliedMigrationVersion: "20260823003200",
		RLSMigrationChecksum:    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}
	source := &mutableIntegritySource{current: expected}
	database := &fakeInactiveDatabase{}
	loaded := config.Config{
		Environment:                  config.EnvironmentProductionDR,
		SiteRole:                     config.SiteRoleWarmStandby,
		DeploymentID:                 "a0000000-0000-4000-8000-000000000001",
		ExpectedMigrationVersion:     expected.AppliedMigrationVersion,
		ExpectedRLSMigrationChecksum: expected.RLSMigrationChecksum,
	}
	dependencies := inactiveDependencies(
		source,
		database,
		providerRuntime{},
		nil,
		nil,
		false,
		loaded,
	)
	if err := dependencies.Ready(context.Background()); err != nil {
		t.Fatalf("matching runtime integrity was not ready: %v", err)
	}
	source.current.AppliedMigrationVersion = "20260823003300"
	if err := dependencies.Ready(context.Background()); !errors.Is(err, ErrReadiness) {
		t.Fatalf("runtime integrity drift readiness error = %v", err)
	}
	if source.calls != 2 || database.pings != 2 {
		t.Fatalf("readiness calls: integrity=%d ping=%d", source.calls, database.pings)
	}
}

type mutableIntegritySource struct {
	current config.RuntimeIntegrity
	err     error
	calls   int
}

func (source *mutableIntegritySource) Current(context.Context) (config.RuntimeIntegrity, error) {
	source.calls++
	return source.current, source.err
}

type fakeInactiveDatabase struct {
	pings int
}

func (database *fakeInactiveDatabase) Ping(context.Context) error {
	database.pings++
	return nil
}

func (*fakeInactiveDatabase) Close() {}
