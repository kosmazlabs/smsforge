package providergateway

import (
	"context"
	"crypto/x509"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
)

func TestLocalNetworkFixtureConfigActivatesOnlyPrimaryDLRGenericSMPP(t *testing.T) {
	for _, environment := range []string{config.EnvironmentLocal, config.EnvironmentCI} {
		t.Run(environment, func(t *testing.T) {
			loaded, values := localSMPPFixtureConfig(environment)
			runtime, err := LoadRuntimeConfig(loaded, mapLookup(values))
			if err != nil {
				t.Fatal(err)
			}
			if runtime.Mode != ModeGenericSMPP || !runtime.LocalNetworkFixture ||
				runtime.LocalFixtureEpoch != 7 || !runtime.SupportsDLR || runtime.SupportsMO {
				t.Fatalf("runtime = %#v", runtime)
			}
			if !dispatchActive(loaded, runtime) {
				t.Fatal("local fixture dispatch was not active")
			}
			if maintenanceActive(loaded, runtime) {
				t.Fatal("local fixture activated reconciliation maintenance")
			}
		})
	}
}

func TestLocalNetworkFixtureConfigRejectsUnsafeShapesBeforeDependencies(t *testing.T) {
	baseLoaded, baseValues := localSMPPFixtureConfig(config.EnvironmentLocal)
	tests := []struct {
		name   string
		mutate func(*config.Config, map[string]string)
	}{
		{"missing epoch", func(_ *config.Config, values map[string]string) {
			delete(values, "PROVIDER_LOCAL_FIXTURE_EPOCH")
		}},
		{"zero epoch", func(_ *config.Config, values map[string]string) {
			values["PROVIDER_LOCAL_FIXTURE_EPOCH"] = "0"
		}},
		{"non canonical epoch", func(_ *config.Config, values map[string]string) {
			values["PROVIDER_LOCAL_FIXTURE_EPOCH"] = "07"
		}},
		{"spaced epoch", func(_ *config.Config, values map[string]string) {
			values["PROVIDER_LOCAL_FIXTURE_EPOCH"] = " 7"
		}},
		{"signed epoch", func(_ *config.Config, values map[string]string) {
			values["PROVIDER_LOCAL_FIXTURE_EPOCH"] = "+7"
		}},
		{"overflow epoch", func(_ *config.Config, values map[string]string) {
			values["PROVIDER_LOCAL_FIXTURE_EPOCH"] = "18446744073709551616"
		}},
		{"epoch without opt in", func(_ *config.Config, values map[string]string) {
			values["PROVIDER_LOCAL_NETWORK_FIXTURE"] = "false"
		}},
		{"invalid opt in boolean", func(_ *config.Config, values map[string]string) {
			values["PROVIDER_LOCAL_NETWORK_FIXTURE"] = "enabled"
		}},
		{"real send enabled", func(loaded *config.Config, _ map[string]string) {
			loaded.RealSendEnabled = true
		}},
		{"staging", func(loaded *config.Config, _ map[string]string) {
			loaded.Environment = config.EnvironmentStaging
		}},
		{"production primary", func(loaded *config.Config, _ map[string]string) {
			loaded.Environment = config.EnvironmentProductionPrimary
		}},
		{"telnyx rest", func(loaded *config.Config, _ map[string]string) {
			loaded.ProviderMode = ModeTelnyxREST
		}},
		{"telnyx smpp", func(loaded *config.Config, _ map[string]string) {
			loaded.ProviderMode = ModeTelnyxSMPP
		}},
		{"mock", func(loaded *config.Config, _ map[string]string) {
			loaded.ProviderMode = ModeMock
		}},
		{"disabled", func(loaded *config.Config, _ map[string]string) {
			loaded.ProviderMode = ModeDisabled
		}},
		{"dlr disabled", func(_ *config.Config, values map[string]string) {
			values["PROVIDER_SUPPORTS_DLR"] = "false"
		}},
		{"mo enabled", func(_ *config.Config, values map[string]string) {
			values["PROVIDER_SUPPORTS_MO"] = "true"
		}},
		{"tls enabled", func(_ *config.Config, values map[string]string) {
			values["PROVIDER_SMPP_TLS"] = "true"
		}},
		{"server name configured", func(_ *config.Config, values map[string]string) {
			values["PROVIDER_SMPP_SERVER_NAME"] = "localhost"
		}},
		{"non loopback endpoint", func(_ *config.Config, values map[string]string) {
			values["PROVIDER_SMPP_ENDPOINT"] = "192.0.2.1:2776"
		}},
		{"non canonical port", func(_ *config.Config, values map[string]string) {
			values["PROVIDER_SMPP_ENDPOINT"] = "127.0.0.1:02776"
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			loaded := baseLoaded
			values := cloneMap(baseValues)
			test.mutate(&loaded, values)
			if _, err := LoadRuntimeConfig(loaded, mapLookup(values)); !errors.Is(err, ErrInvalidRuntimeConfig) {
				t.Fatalf("error = %v", err)
			}
		})
	}

	startupValues := cloneMap(baseValues)
	delete(startupValues, "PROVIDER_LOCAL_FIXTURE_EPOCH")
	baseLoaded.DatabaseURL = "postgres://must-not-be-opened.invalid/sentinel"
	_, err := builder(Ports{}, mapLookup(startupValues))(context.Background(), baseLoaded, nil)
	if !errors.Is(err, ErrInvalidRuntimeConfig) {
		t.Fatalf("builder did not reject fixture config before dependencies: %v", err)
	}
}

func TestPassiveLocalFixtureSiteDoesNotReadConfigurationOrActivate(t *testing.T) {
	for _, role := range []string{config.SiteRoleWarmStandby, config.SiteRoleRestore} {
		t.Run(role, func(t *testing.T) {
			loaded := config.Config{
				Environment:  config.EnvironmentLocal,
				SiteRole:     role,
				ProviderMode: ModeGenericSMPP,
			}
			lookups := 0
			runtime, err := LoadRuntimeConfig(loaded, func(string) (string, bool) {
				lookups++
				return "attacker-controlled", true
			})
			if err != nil {
				t.Fatal(err)
			}
			if lookups != 0 || runtime.Mode != ModeDisabled || runtime.LocalNetworkFixture ||
				dispatchActive(loaded, runtime) || smppReceiveActive(loaded, runtime) ||
				maintenanceActive(loaded, runtime) {
				t.Fatalf("runtime=%#v lookups=%d", runtime, lookups)
			}
		})
	}
}

func TestLocalNetworkFixtureDispatchHonorsBothKillSwitches(t *testing.T) {
	loaded, values := localSMPPFixtureConfig(config.EnvironmentLocal)
	runtime, err := LoadRuntimeConfig(loaded, mapLookup(values))
	if err != nil {
		t.Fatal(err)
	}
	if !dispatchActive(loaded, runtime) {
		t.Fatal("baseline fixture was inactive")
	}
	loaded.GlobalKillSwitch = true
	if dispatchActive(loaded, runtime) {
		t.Fatal("global kill switch did not stop fixture dispatch")
	}
	loaded.GlobalKillSwitch = false
	loaded.ProviderKillSwitch = true
	if dispatchActive(loaded, runtime) {
		t.Fatal("provider kill switch did not stop fixture dispatch")
	}
}

func TestPrepareExternalPortsInstallsFreshExactLocalFixtureAuthority(t *testing.T) {
	loaded, values := localSMPPFixtureConfig(config.EnvironmentLocal)
	runtime, err := LoadRuntimeConfig(loaded, mapLookup(values))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 8, 28, 12, 0, 0, 0, time.FixedZone("fixture", 3*60*60))
	clock := &advancingLocalFixtureClock{now: start, step: time.Second}
	credentials := &recordingCredentials{values: map[CredentialField][]byte{
		CredentialSMPPSystemID: []byte("dlg-local"),
		CredentialSMPPPassword: []byte("secret7"),
	}}
	prepared, err := prepareExternalPorts(context.Background(), loaded, runtime, Ports{
		Credentials:  credentials,
		SMPPPayloads: smppPayloads{},
		SMPPParts:    smppParts{},
		SMPPInbound:  smppInbound{},
		Clock:        clock,
	}, mapLookup(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := prepared.close(); err != nil {
			t.Errorf("close: %v", err)
		}
	}()
	if prepared.ports.Authority == nil {
		t.Fatal("local fixture authority was not installed")
	}
	if prepared.ports.RootCAs != nil {
		t.Fatal("plaintext local fixture unexpectedly carried root CAs")
	}
	created, err := buildProvider(context.Background(), loaded, runtime, prepared.ports)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := created.adapter.(*provider.FencedAdapter); !ok {
		_ = created.close()
		t.Fatalf("local Generic SMPP adapter was not fenced: %T", created.adapter)
	}
	if err := created.close(); err != nil {
		t.Fatal(err)
	}

	first, err := prepared.ports.Authority.Current(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	second, err := prepared.ports.Authority.Current(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for index, snapshot := range []fencing.Snapshot{first, second} {
		if snapshot.DeploymentID != loaded.DeploymentID || snapshot.ActiveSiteID != loaded.SiteID ||
			snapshot.Epoch != runtime.LocalFixtureEpoch || snapshot.Stage != fencing.StageAsyncEnabled ||
			snapshot.ValidUntil.Sub(snapshot.ObservedAt) != localFixtureFencingSnapshotTTL {
			t.Fatalf("snapshot[%d] = %#v", index, snapshot)
		}
	}
	if !second.ObservedAt.After(first.ObservedAt) || first.ObservedAt.Location() != time.UTC ||
		second.ObservedAt.Location() != time.UTC {
		t.Fatalf("snapshots were not freshly UTC clocked: first=%#v second=%#v", first, second)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := prepared.ports.Authority.Current(cancelled); !errors.Is(err, errLocalFixtureFencingAuthority) {
		t.Fatalf("cancelled Current error = %v", err)
	}
	if clock.Calls() != 2 {
		t.Fatalf("clock calls = %d, want 2", clock.Calls())
	}
}

func TestLocalFixtureAuthorityRejectsInvalidConstructionAndTime(t *testing.T) {
	loaded, values := localSMPPFixtureConfig(config.EnvironmentLocal)
	runtime, err := LoadRuntimeConfig(loaded, mapLookup(values))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		loaded  config.Config
		runtime RuntimeConfig
		now     func() time.Time
	}{
		{"missing deployment", func() config.Config {
			value := loaded
			value.DeploymentID = ""
			return value
		}(), runtime, time.Now},
		{"missing site", func() config.Config {
			value := loaded
			value.SiteID = ""
			return value
		}(), runtime, time.Now},
		{"not opted in", loaded, func() RuntimeConfig {
			value := runtime
			value.LocalNetworkFixture = false
			return value
		}(), time.Now},
		{"nil clock", loaded, runtime, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := newLocalFixtureFencingAuthority(test.loaded, test.runtime, test.now); !errors.Is(err, errLocalFixtureFencingAuthority) {
				t.Fatalf("error = %v", err)
			}
		})
	}
	authority, err := newLocalFixtureFencingAuthority(loaded, runtime, func() time.Time { return time.Time{} })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authority.Current(context.Background()); !errors.Is(err, errLocalFixtureFencingAuthority) {
		t.Fatalf("zero clock error = %v", err)
	}
	if _, err := authority.Current(nil); !errors.Is(err, errLocalFixtureFencingAuthority) {
		t.Fatalf("nil context error = %v", err)
	}
	_, err = prepareExternalPorts(context.Background(), loaded, runtime, Ports{
		Credentials: &recordingCredentials{},
		RootCAs:     x509.NewCertPool(),
	}, mapLookup(nil))
	if !errors.Is(err, ErrProviderRootCAs) {
		t.Fatalf("plaintext fixture accepted root CAs: %v", err)
	}
}

func TestNonFixtureExternalPortsKeepDefaultHTTPSAuthorityRequirement(t *testing.T) {
	loaded := config.Config{
		Environment:           config.EnvironmentLocal,
		SiteRole:              config.SiteRolePrimary,
		DeploymentID:          "a0000000-0000-4000-8000-000000000001",
		SiteID:                "local-primary",
		DeploymentEpochSource: "local-static",
	}
	runtime := RuntimeConfig{
		Mode:                  ModeGenericSMPP,
		ProviderCredentialRef: "vault://secret/providers/dialogic-local-account-a",
	}
	_, err := prepareExternalPorts(context.Background(), loaded, runtime, Ports{
		Credentials: &recordingCredentials{},
		RootCAs:     x509.NewCertPool(),
	}, mapLookup(nil))
	if !errors.Is(err, ErrDefaultFencingAuthority) || errors.Is(err, errLocalFixtureFencingAuthority) {
		t.Fatalf("default authority boundary changed: %v", err)
	}
}

func TestApprovedSecretReferenceMatchesDurableStorageBoundary(t *testing.T) {
	validMaximum := "vault://" + strings.Repeat("a", 504)
	for _, reference := range []string{
		"vault://secret/providers/dialogic-local-account-a",
		"kms://abc",
		validMaximum,
	} {
		if !approvedSecretReference(reference) {
			t.Fatalf("valid reference rejected: length=%d", len(reference))
		}
	}
	for _, reference := range []string{
		"",
		"vault://ab",
		"secret://abc",
		"vault://secret?version=1",
		"vault://secret#fragment",
		"vault://secret/%2f",
		"vault://secret/ü",
		"vault://secret/../other",
		"vault://" + strings.Repeat("a", 505),
	} {
		if approvedSecretReference(reference) {
			t.Fatalf("unsafe reference accepted: %q", reference)
		}
	}
}

func localSMPPFixtureConfig(environment string) (config.Config, map[string]string) {
	return config.Config{
			Environment:           environment,
			SiteRole:              config.SiteRolePrimary,
			ProviderMode:          ModeGenericSMPP,
			ProviderCredentialRef: "vault://secret/providers/dialogic-local-account-a",
			DeploymentID:          "a0000000-0000-4000-8000-000000000001",
			SiteID:                "local-primary",
		}, map[string]string{
			"PROVIDER_ID":                    "dialogic:local-account-a",
			"PROVIDER_SMPP_ENDPOINT":         "127.0.0.1:2776",
			"PROVIDER_SMPP_TLS":              "false",
			"PROVIDER_SUPPORTS_MO":           "false",
			"PROVIDER_LOCAL_NETWORK_FIXTURE": "true",
			"PROVIDER_LOCAL_FIXTURE_EPOCH":   "7",
		}
}

type advancingLocalFixtureClock struct {
	mu    sync.Mutex
	now   time.Time
	step  time.Duration
	calls int
}

func (clock *advancingLocalFixtureClock) Now() time.Time {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	current := clock.now
	clock.now = clock.now.Add(clock.step)
	clock.calls++
	return current
}

func (clock *advancingLocalFixtureClock) Calls() int {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	return clock.calls
}
