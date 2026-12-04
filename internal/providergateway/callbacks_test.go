package providergateway

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/provideringest"
)

const callbackTenant = "20000000-0000-4000-8000-000000000001"

type fixedCallbackAuth struct {
	principal provideringest.Principal
	calls     int
}

func (auth *fixedCallbackAuth) Authenticate(context.Context, provideringest.CallbackKind, http.Header, []byte, time.Time) (provideringest.Principal, error) {
	auth.calls++
	return auth.principal, nil
}

func TestCallbackAuthenticatorRequiresExplicitLocalFixtureAndNeverMixesInjectedAuth(t *testing.T) {
	loaded := config.Config{Environment: config.EnvironmentLocal}
	runtime := RuntimeConfig{ProviderID: "mock"}
	key := "fixture-callback-key-000000000001"
	authenticator, err := callbackAuthenticator(context.Background(), loaded, runtime, nil, nil, mapLookup(map[string]string{callbackFixtureKeyEnvironment: key}))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := authenticator.(provideringest.FixtureAuthenticator); !ok {
		t.Fatalf("auth=%T", authenticator)
	}
	for name, values := range map[string]map[string]string{
		"missing": {},
		"short":   {callbackFixtureKeyEnvironment: "short"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := callbackAuthenticator(context.Background(), loaded, runtime, nil, nil, mapLookup(values)); !errors.Is(err, ErrCallbackAuthentication) {
				t.Fatalf("err=%v", err)
			}
		})
	}
	injected := &fixedCallbackAuth{principal: provideringest.Principal{TenantID: callbackTenant, ProviderID: "mock"}}
	if _, err := callbackAuthenticator(context.Background(), loaded, runtime, injected, nil, mapLookup(map[string]string{callbackFixtureKeyEnvironment: key})); !errors.Is(err, ErrCallbackAuthentication) {
		t.Fatalf("mixed auth err=%v", err)
	}
}

func TestProductionCallbackAuthRejectsFixtureTenantHeadersBeforeTrustedPort(t *testing.T) {
	inner := &fixedCallbackAuth{principal: provideringest.Principal{TenantID: callbackTenant, ProviderID: "telnyx"}}
	loaded := config.Config{Environment: config.EnvironmentProductionPrimary}
	runtime := RuntimeConfig{ProviderID: "telnyx"}
	selected, err := callbackAuthenticator(context.Background(), loaded, runtime, inner, nil, mapLookup(nil))
	if err != nil {
		t.Fatal(err)
	}
	headers := make(http.Header)
	headers.Set("X-Provider-Fixture-Tenant", "20000000-0000-4000-8000-000000000002")
	if _, err := selected.Authenticate(context.Background(), provideringest.CallbackDelivery, headers, []byte("{\"tenant_id\":\"20000000-0000-4000-8000-000000000002\"}"), time.Now().UTC()); !errors.Is(err, provideringest.ErrUnauthorized) || inner.calls != 0 {
		t.Fatalf("fixture header err=%v calls=%d", err, inner.calls)
	}
	headers.Del("X-Provider-Fixture-Tenant")
	principal, err := selected.Authenticate(context.Background(), provideringest.CallbackDelivery, headers, []byte("{\"tenant_id\":\"attacker\"}"), time.Now().UTC())
	if err != nil || principal.TenantID != callbackTenant || inner.calls != 1 {
		t.Fatalf("principal=%#v err=%v calls=%d", principal, err, inner.calls)
	}
	if _, err := callbackAuthenticator(context.Background(), loaded, runtime, nil, nil, mapLookup(nil)); !errors.Is(err, ErrCallbackAuthentication) {
		t.Fatalf("missing port err=%v", err)
	}
	if _, err := callbackAuthenticator(context.Background(), loaded, runtime, inner, nil, mapLookup(map[string]string{callbackFixtureKeyEnvironment: "fixture-callback-key-000000000001"})); !errors.Is(err, ErrCallbackAuthentication) {
		t.Fatalf("production fixture err=%v", err)
	}
}

func TestCallbacksActiveOnlyForSupportedPrimaryRuntime(t *testing.T) {
	runtime := RuntimeConfig{Mode: ModeTelnyxREST, SupportsDLR: true}
	if !callbacksActive(config.Config{Environment: config.EnvironmentProductionPrimary, SiteRole: config.SiteRolePrimary}, runtime) {
		t.Fatal("primary callback unexpectedly inactive")
	}
	if callbacksActive(config.Config{Environment: config.EnvironmentProductionDR, SiteRole: config.SiteRoleWarmStandby}, runtime) {
		t.Fatal("standby callback active")
	}
	if callbacksActive(config.Config{Environment: config.EnvironmentLocal, SiteRole: config.SiteRolePrimary}, RuntimeConfig{}) {
		t.Fatal("unsupported callback active")
	}
}
