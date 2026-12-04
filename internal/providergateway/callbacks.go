package providergateway

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/config"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
	"github.com/kosmazlabs/smsforge/internal/provideringest"
)

var ErrCallbackAuthentication = errors.New("provider gateway: callback authentication unavailable")

const callbackFixtureKeyEnvironment = "PROVIDER_CALLBACK_FIXTURE_KEY"

type callbackRuntime struct {
	handler http.Handler
	service *provideringest.Service
}

func buildCallbackRuntime(
	ctx context.Context,
	loaded config.Config,
	runtime RuntimeConfig,
	ports Ports,
	lookup config.LookupEnv,
	pool *platformpostgres.Pool,
	adapterRuntime providerRuntime,
	clock systemClockPort,
) (callbackRuntime, error) {
	if !callbacksActive(loaded, runtime) {
		return callbackRuntime{}, nil
	}
	if ctx == nil || ctx.Err() != nil || lookup == nil || pool == nil || adapterRuntime.adapter == nil || clock == nil {
		return callbackRuntime{}, ErrCallbackAuthentication
	}
	authenticator, err := callbackAuthenticator(ctx, loaded, runtime, ports.CallbackAuth, adapterRuntime.credentials, lookup)
	if err != nil {
		return callbackRuntime{}, err
	}
	repository, err := provideringest.NewPostgresRepository(pool, loaded.DeploymentID)
	if err != nil {
		return callbackRuntime{}, ErrCallbackAuthentication
	}
	service, err := provideringest.NewService(
		loaded.DeploymentID, runtime.ProviderID, adapterRuntime.adapter, repository, clock,
	)
	if err != nil {
		return callbackRuntime{}, ErrCallbackAuthentication
	}
	decoder := provideringest.CallbackDecoder(provideringest.CanonicalCallbackDecoder{})
	if !localFixtureEnvironment(loaded.Environment) && runtime.Mode == ModeTelnyxREST {
		decoder, err = newTelnyxCallbackDecoder(loaded.DeploymentID, runtime, adapterRuntime.credentials, repository)
		if err != nil {
			return callbackRuntime{}, ErrCallbackAuthentication
		}
	}
	handler, err := provideringest.NewHandlerWithDecoder(service, authenticator, decoder, runtime.ActorID, clock)
	if err != nil {
		return callbackRuntime{}, ErrCallbackAuthentication
	}
	return callbackRuntime{handler: handler, service: service}, nil
}

type systemClockPort interface{ Now() time.Time }

func callbacksActive(loaded config.Config, runtime RuntimeConfig) bool {
	if !runtime.SupportsDLR && !runtime.SupportsMO {
		return false
	}
	if runtime.Mode != ModeTelnyxREST && !(runtime.Mode == ModeMock && localFixtureEnvironment(loaded.Environment)) {
		return false
	}
	if loaded.SiteRole != config.SiteRolePrimary {
		return false
	}
	switch loaded.Environment {
	case config.EnvironmentLocal, config.EnvironmentCI, config.EnvironmentStaging,
		config.EnvironmentProductionPrimary:
		return true
	default:
		return false
	}
}

func callbackAuthenticator(
	ctx context.Context,
	loaded config.Config,
	runtime RuntimeConfig,
	injected provideringest.CallbackAuthenticator,
	credentials CredentialBackend,
	lookup config.LookupEnv,
) (provideringest.CallbackAuthenticator, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrCallbackAuthentication
	}
	fixtureKey, fixtureConfigured := lookup(callbackFixtureKeyEnvironment)
	fixtureKey = strings.TrimSpace(fixtureKey)
	if localFixtureEnvironment(loaded.Environment) {
		if injected != nil || !fixtureConfigured || !validCallbackFixtureKey(fixtureKey) {
			return nil, ErrCallbackAuthentication
		}
		return provideringest.FixtureAuthenticator{
			Environment: loaded.Environment, ProviderID: runtime.ProviderID, Key: fixtureKey,
		}, nil
	}
	if fixtureConfigured {
		return nil, ErrCallbackAuthentication
	}
	selected := injected
	if selected == nil {
		if runtime.Mode != ModeTelnyxREST || credentials == nil {
			return nil, ErrCallbackAuthentication
		}
		secrets, err := newAdapterSecretProvider(runtime.ProviderCredentialRef, credentials)
		if err != nil || preflightCredentials(ctx, secrets, string(CredentialTelnyxPublicKey)) != nil {
			return nil, ErrCallbackAuthentication
		}
		selected, err = newTelnyxCallbackAuthenticator(runtime, credentials)
		if err != nil {
			return nil, ErrCallbackAuthentication
		}
	}
	return productionCallbackAuthenticator{providerID: runtime.ProviderID, inner: selected}, nil
}

func validCallbackFixtureKey(value string) bool {
	if len(value) < 32 || len(value) > 128 || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if character < 0x21 || character == 0x7f {
			return false
		}
	}
	return true
}

type productionCallbackAuthenticator struct {
	providerID string
	inner      provideringest.CallbackAuthenticator
}

func (authenticator productionCallbackAuthenticator) Authenticate(
	ctx context.Context,
	kind provideringest.CallbackKind,
	headers http.Header,
	body []byte,
	now time.Time,
) (provideringest.Principal, error) {
	if authenticator.inner == nil || headers.Get("X-Provider-Fixture-Tenant") != "" ||
		headers.Get("X-Provider-Fixture-Key") != "" {
		return provideringest.Principal{}, provideringest.ErrUnauthorized
	}
	principal, err := authenticator.inner.Authenticate(ctx, kind, headers, body, now)
	if err != nil || principal.ProviderID != authenticator.providerID || !validUUID(principal.TenantID) {
		return provideringest.Principal{}, provideringest.ErrUnauthorized
	}
	return principal, nil
}

var _ provideringest.CallbackAuthenticator = productionCallbackAuthenticator{}
