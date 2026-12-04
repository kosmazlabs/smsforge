package pipelineworker

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
	customerwebhook "github.com/kosmazlabs/smsforge/internal/webhook"
)

func TestWebhookProductionComposesTransportAndAuthorityButNotSecrets(t *testing.T) {
	t.Parallel()
	loaded := productionWebhookTestConfig()
	runtime, err := loadWebhookRuntime(loaded, webhookLookup(map[string]string{
		"WEBHOOK_WORKER_ACTOR_ID": testWebhookActor,
	}))
	if err != nil {
		t.Fatal(err)
	}
	clock := fixedWebhookClock{now: time.Date(2026, 8, 24, 18, 0, 0, 0, time.UTC)}
	graph, err := buildWebhookSecurity(loaded, runtime, WebhookPorts{
		Secrets: staticWebhookSecrets{}, Clock: clock, Jitter: staticWebhookJitter{},
	}, webhookLookup(nil))
	if err != nil {
		t.Fatalf("default production security graph: %v", err)
	}
	if graph.secrets == nil || graph.sender == nil || graph.authority == nil || graph.guard == nil {
		t.Fatalf("incomplete graph = %#v", graph)
	}
	if err := graph.close(); err != nil {
		t.Fatal(err)
	}
	if err := graph.close(); err != nil {
		t.Fatalf("second close = %v", err)
	}

	if graph, err := buildWebhookSecurity(loaded, runtime, WebhookPorts{
		Clock: clock, Jitter: staticWebhookJitter{},
	}, webhookLookup(nil)); !errors.Is(err, ErrWebhookSecurityPorts) {
		if graph.close != nil {
			_ = graph.close()
		}
		t.Fatalf("missing production secret resolver error = %v", err)
	}
}

func TestWebhookProductionComposesCanonicalProjectedSecretsAndOwnsClose(t *testing.T) {
	t.Parallel()
	loaded := productionWebhookTestConfig()
	runtime, err := loadWebhookRuntime(loaded, webhookLookup(map[string]string{
		"WEBHOOK_WORKER_ACTOR_ID":  testWebhookActor,
		"WEBHOOK_SECRET_DIRECTORY": defaultWebhookSecretDirectory,
	}))
	if err != nil {
		t.Fatal(err)
	}
	clock := fixedWebhookClock{now: time.Date(2026, 8, 24, 18, 30, 0, 0, time.UTC)}
	owned := &ownedProjectedWebhookSecrets{}
	factoryCalls := 0
	graph, err := buildWebhookSecurityWithSecretFactory(
		loaded,
		runtime,
		WebhookPorts{
			Transport: rejectingWebhookTransport{},
			Authority: staticWebhookAuthority{loaded: loaded, clock: clock, epoch: 7},
			Clock:     clock,
			Jitter:    staticWebhookJitter{},
		},
		webhookLookup(nil),
		func(directory string) (ownedWebhookSecretResolver, error) {
			factoryCalls++
			if directory != defaultWebhookSecretDirectory {
				t.Fatalf("secret directory = %q", directory)
			}
			return owned, nil
		},
	)
	if err != nil || graph.secrets != owned || factoryCalls != 1 {
		t.Fatalf("graph=%#v calls=%d err=%v", graph, factoryCalls, err)
	}
	if err := graph.close(); err != nil {
		t.Fatal(err)
	}
	if err := graph.close(); err != nil {
		t.Fatalf("second close = %v", err)
	}
	if owned.closeCalls != 1 {
		t.Fatalf("owned resolver close calls = %d", owned.closeCalls)
	}
}

func TestWebhookProductionProjectedSecretPreflightFailsClosed(t *testing.T) {
	t.Parallel()
	loaded := productionWebhookTestConfig()
	if _, err := loadWebhookRuntime(loaded, webhookLookup(map[string]string{
		"WEBHOOK_WORKER_ACTOR_ID":  testWebhookActor,
		"WEBHOOK_SECRET_DIRECTORY": "/tmp/not-the-canonical-webhook-projection",
	})); !errors.Is(err, ErrWebhookSecurityPorts) {
		t.Fatalf("noncanonical directory error = %v", err)
	}

	runtime, err := loadWebhookRuntime(loaded, webhookLookup(map[string]string{
		"WEBHOOK_WORKER_ACTOR_ID": testWebhookActor,
	}))
	if err != nil {
		t.Fatal(err)
	}
	factoryCalls := 0
	if graph, err := buildWebhookSecurityWithSecretFactory(
		loaded, runtime, WebhookPorts{}, webhookLookup(nil),
		func(string) (ownedWebhookSecretResolver, error) {
			factoryCalls++
			return &ownedProjectedWebhookSecrets{}, nil
		},
	); !errors.Is(err, ErrWebhookSecurityPorts) {
		if graph.close != nil {
			_ = graph.close()
		}
		t.Fatalf("implicit directory error = %v", err)
	}
	if factoryCalls != 0 {
		t.Fatalf("implicit directory reached resolver factory: %d", factoryCalls)
	}

	runtime, err = loadWebhookRuntime(loaded, webhookLookup(map[string]string{
		"WEBHOOK_WORKER_ACTOR_ID":  testWebhookActor,
		"WEBHOOK_SECRET_DIRECTORY": defaultWebhookSecretDirectory,
	}))
	if err != nil {
		t.Fatal(err)
	}
	ownedPreflightFailure := &ownedProjectedWebhookSecrets{}
	if graph, err := buildWebhookSecurityWithSecretFactory(
		loaded, runtime, WebhookPorts{}, webhookLookup(nil),
		func(string) (ownedWebhookSecretResolver, error) {
			return ownedPreflightFailure, customerwebhook.ErrSecretUnavailable
		},
	); !errors.Is(err, ErrWebhookSecurityPorts) {
		if graph.close != nil {
			_ = graph.close()
		}
		t.Fatalf("resolver preflight error = %v", err)
	}
	if ownedPreflightFailure.closeCalls != 1 {
		t.Fatalf("failed resolver preflight close calls = %d", ownedPreflightFailure.closeCalls)
	}

	owned := &ownedProjectedWebhookSecrets{}
	loaded.EgressAllowedHosts = nil
	failureClock := fixedWebhookClock{now: time.Date(2026, 8, 24, 18, 45, 0, 0, time.UTC)}
	if graph, err := buildWebhookSecurityWithSecretFactory(
		loaded,
		runtime,
		WebhookPorts{
			Authority: staticWebhookAuthority{loaded: loaded, clock: failureClock, epoch: 7},
			Clock:     failureClock,
			Jitter:    staticWebhookJitter{},
		},
		webhookLookup(nil),
		func(string) (ownedWebhookSecretResolver, error) { return owned, nil },
	); !errors.Is(err, ErrWebhookSecurityPorts) {
		if graph.close != nil {
			_ = graph.close()
		}
		t.Fatalf("downstream preflight error = %v", err)
	}
	if owned.closeCalls != 1 {
		t.Fatalf("failed graph resolver close calls = %d", owned.closeCalls)
	}
}

func TestWebhookProductionTransportIsHardened(t *testing.T) {
	t.Parallel()
	transport, err := newProductionWebhookTransport(
		[]string{"callbacks.example.test"}, 2*time.Second,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer transport.CloseIdleConnections()
	if transport.Proxy != nil || transport.DialContext == nil || !transport.ForceAttemptHTTP2 ||
		!transport.DisableCompression || transport.TLSClientConfig == nil ||
		transport.TLSClientConfig.MinVersion < tls.VersionTLS12 ||
		transport.TLSClientConfig.RootCAs == nil || transport.TLSClientConfig.ServerName != "" ||
		transport.MaxResponseHeaderBytes != 32<<10 {
		t.Fatalf("unsafe production transport = %#v", transport)
	}
}

func TestWebhookProductionAddressSelectionRejectsRebindingTargets(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{
		"0.0.0.0", "127.0.0.1", "10.0.0.1", "100.64.0.1", "169.254.169.254",
		"192.0.2.1", "198.18.0.1", "224.0.0.1", "::1", "fc00::1", "fe80::1", "2001:db8::1",
	} {
		if publicWebhookAddress(netip.MustParseAddr(raw)) {
			t.Fatalf("unsafe address accepted: %s", raw)
		}
	}
	public := netip.MustParseAddr("8.8.8.8")
	if !publicWebhookAddress(public) {
		t.Fatalf("public address rejected: %s", public)
	}
	selected := selectPublicWebhookAddress([]netip.Addr{
		netip.MustParseAddr("169.254.169.254"), public,
	})
	if selected != public {
		t.Fatalf("selected = %s, want %s", selected, public)
	}
}

func TestWebhookRestrictedDialerRejectsHostPortAndPrivateResolutionBeforeDial(t *testing.T) {
	t.Parallel()
	lookups := 0
	lookup := func(context.Context, string, string) ([]netip.Addr, error) {
		lookups++
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	dial := restrictedWebhookDialer(
		map[string]struct{}{"callbacks.example.test": {}}, time.Second, lookup,
	)
	if _, err := dial(context.Background(), "tcp", "unlisted.example.test:443"); !errors.Is(err, ErrWebhookSecurityPorts) {
		t.Fatalf("unlisted host error = %v", err)
	}
	if _, err := dial(context.Background(), "tcp", "callbacks.example.test:80"); !errors.Is(err, ErrWebhookSecurityPorts) {
		t.Fatalf("plaintext port error = %v", err)
	}
	if lookups != 0 {
		t.Fatalf("denied target reached DNS: %d", lookups)
	}
	if _, err := dial(context.Background(), "tcp", "callbacks.example.test:443"); !errors.Is(err, ErrWebhookSecurityPorts) {
		t.Fatalf("private resolution error = %v", err)
	}
	if lookups != 1 {
		t.Fatalf("lookup count = %d", lookups)
	}
}

func TestWebhookSecurityRejectsTypedNilPorts(t *testing.T) {
	t.Parallel()
	loaded := productionWebhookTestConfig()
	runtime, err := loadWebhookRuntime(loaded, webhookLookup(map[string]string{
		"WEBHOOK_WORKER_ACTOR_ID": testWebhookActor,
	}))
	if err != nil {
		t.Fatal(err)
	}
	clock := fixedWebhookClock{now: time.Date(2026, 8, 24, 18, 0, 0, 0, time.UTC)}
	base := WebhookPorts{
		Secrets: staticWebhookSecrets{}, Transport: rejectingWebhookTransport{},
		Authority: staticWebhookAuthority{loaded: loaded, clock: clock, epoch: 7},
		Clock:     clock, Jitter: staticWebhookJitter{},
	}
	for name, mutate := range map[string]func(*WebhookPorts){
		"secrets": func(ports *WebhookPorts) {
			var value *typedNilWebhookSecrets
			ports.Secrets = value
		},
		"transport": func(ports *WebhookPorts) {
			var value *http.Transport
			ports.Transport = value
		},
		"authority": func(ports *WebhookPorts) {
			var value *typedNilWebhookAuthority
			ports.Authority = value
		},
		"clock": func(ports *WebhookPorts) {
			var value *typedNilWebhookClock
			ports.Clock = value
		},
		"jitter": func(ports *WebhookPorts) {
			var value *typedNilWebhookJitter
			ports.Jitter = value
		},
	} {
		t.Run(name, func(t *testing.T) {
			ports := base
			mutate(&ports)
			if graph, err := buildWebhookSecurity(loaded, runtime, ports, webhookLookup(nil)); !errors.Is(err, ErrWebhookSecurityPorts) {
				if graph.close != nil {
					_ = graph.close()
				}
				t.Fatalf("typed nil error = %v", err)
			}
		})
	}
}

func TestWebhookInactiveSitesReturnBeforeLookupOrIO(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name        string
		environment string
		siteRole    string
	}{
		{name: "warm standby", environment: config.EnvironmentProductionDR, siteRole: config.SiteRoleWarmStandby},
		{name: "restore", environment: config.EnvironmentRestore, siteRole: config.SiteRoleRestore},
	} {
		t.Run(test.name, func(t *testing.T) {
			loaded := webhookTestConfig(test.environment)
			loaded.SiteRole = test.siteRole
			lookups := 0
			_, err := buildWebhook(context.Background(), loaded, WebhookPorts{}, func(string) (string, bool) {
				lookups++
				return "", false
			})
			if !errors.Is(err, ErrInactiveSite) || lookups != 0 {
				t.Fatalf("error=%v lookups=%d", err, lookups)
			}
		})
	}
}

func productionWebhookTestConfig() config.Config {
	loaded := webhookTestConfig(config.EnvironmentProductionPrimary)
	loaded.DeploymentEpochSource = "https://epoch.example.test/v1/current"
	loaded.EgressAllowedHosts = []string{"callbacks.example.test", "epoch.example.test"}
	return loaded
}

type typedNilWebhookSecrets struct{}

func (*typedNilWebhookSecrets) Resolve(context.Context, string, time.Time) (customerwebhook.Secret, error) {
	return customerwebhook.Secret{}, customerwebhook.ErrSecretUnavailable
}

type typedNilWebhookAuthority struct{}

func (*typedNilWebhookAuthority) Current(context.Context) (fencing.Snapshot, error) {
	return fencing.Snapshot{}, fencing.ErrAuthorityUnavailable
}

type typedNilWebhookClock struct{}

func (*typedNilWebhookClock) Now() time.Time { return time.Time{} }

type typedNilWebhookJitter struct{}

func (*typedNilWebhookJitter) Uint64n(uint64) uint64 { return 0 }

type ownedProjectedWebhookSecrets struct {
	closeCalls int
}

func (*ownedProjectedWebhookSecrets) Resolve(
	context.Context,
	string,
	time.Time,
) (customerwebhook.Secret, error) {
	return customerwebhook.Secret{}, customerwebhook.ErrSecretUnavailable
}

func (secrets *ownedProjectedWebhookSecrets) Close() error {
	secrets.closeCalls++
	return nil
}
