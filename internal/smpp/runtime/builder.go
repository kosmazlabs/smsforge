// Package runtime composes the deployable SMPP server. It shares the exact
// message acceptance service used by REST and keeps every external policy edge
// explicit and fail-closed outside local/CI.
package runtime

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"reflect"
	"strings"
	"sync"

	"github.com/kosmazlabs/smsforge/internal/messageapi"
	messagepostgres "github.com/kosmazlabs/smsforge/internal/messageapi/postgres"
	"github.com/kosmazlabs/smsforge/internal/messaging/localfixture"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
	"github.com/kosmazlabs/smsforge/internal/platform/app"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
	"github.com/kosmazlabs/smsforge/internal/providergateway"
	"github.com/kosmazlabs/smsforge/internal/smpp"
	smpppostgres "github.com/kosmazlabs/smsforge/internal/smpp/postgres"
)

var (
	ErrDependency            = errors.New("SMPP runtime dependency construction failed")
	ErrExternalSecurityPorts = errors.New("authoritative send-gate-or-brand-authority, consent, quote, balance and protection ports are required")
)

type Ports struct {
	SendGate        worker.SendGatePort
	BrandAuthority  messagepostgres.BrandAuthority
	Consent         worker.ConsentPort
	Quotes          worker.QuotePort
	Balance         worker.BalancePort
	Protection      worker.ProtectionPort
	InboundPayloads smpp.InboundPayloadResolver
}

// Builder returns the production app.Builder. Passing empty Ports is useful in
// local/CI only; staging, restore, standby and production reject that graph
// before opening a database or listener.
func Builder(ports Ports) app.Builder {
	return func(ctx context.Context, loaded config.Config, logger *slog.Logger) (app.Dependencies, error) {
		if ctx == nil {
			return app.Dependencies{}, ErrDependency
		}
		listenerConfig, err := smpp.LoadConfig(loaded, os.LookupEnv)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		resolved, ownedProviderCredentials, err := resolvePorts(ctx, loaded, ports)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		ownedCredentialsPending := ownedProviderCredentials != nil
		defer func() {
			if ownedCredentialsPending {
				_ = ownedProviderCredentials.Close()
			}
		}()
		pool, err := platformpostgres.Open(ctx, platformpostgres.Config{
			ConnectionString: loaded.DatabaseURL,
			ApplicationName:  "sms-smpp-server",
			DeploymentID:     loaded.DeploymentID,
			RequiredRole:     "svc_ingest",
			Production:       loaded.IsProduction(),
		})
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		complete := false
		defer func() {
			if !complete {
				pool.Close()
			}
		}()

		integrity, err := platformpostgres.NewRuntimeIntegritySource(pool)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		repository, err := smpppostgres.NewRepository(pool, loaded.DeploymentID)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		sendGate := resolved.SendGate
		if sendGate == nil {
			sendGate, err = messagepostgres.NewSendGate(pool, messagepostgres.SendGateConfig{
				DeploymentID: loaded.DeploymentID,
				Brands:       resolved.BrandAuthority,
			})
			if err != nil {
				return app.Dependencies{}, errors.Join(ErrDependency, err)
			}
		}
		application, err := messageapi.NewApplication(messageapi.Dependencies{
			Pool: pool, DeploymentID: loaded.DeploymentID,
			SendGate: sendGate, Consent: resolved.Consent, Quotes: resolved.Quotes,
			Balance: resolved.Balance, Protection: resolved.Protection,
			PolicyVersion: "smpp-submit-v1", QuoteTTL: listenerConfig.OperationTimeout,
			JurisdictionProfile: loaded.JurisdictionProfile,
		})
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		server, err := smpp.NewServerWithInboundResolver(listenerConfig, repository, application.Submitter, resolved.InboundPayloads, logger)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		if err := server.Prepare(ctx); err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		complete = true
		ownedCredentialsPending = false
		var closeOnce sync.Once
		return app.Dependencies{
			RuntimeIntegrity: integrity,
			Workload:         server,
			Ready: func(readyContext context.Context) error {
				if readyContext == nil || readyContext.Err() != nil {
					return ErrDependency
				}
				if err := pool.Ping(readyContext); err != nil {
					return err
				}
				return server.Ready(readyContext)
			},
			Close: func(closeContext context.Context) error {
				var closeErr error
				closeOnce.Do(func() {
					closeErr = server.Close(closeContext)
					pool.Close()
					if ownedProviderCredentials != nil {
						closeErr = errors.Join(closeErr, ownedProviderCredentials.Close())
					}
				})
				return closeErr
			},
		}, nil
	}
}

func resolvePorts(ctx context.Context, loaded config.Config, ports Ports) (Ports, *providergateway.DirectoryCredentialBackend, error) {
	if ctx == nil || ctx.Err() != nil {
		return Ports{}, nil, ErrExternalSecurityPorts
	}
	ports = normalizeInterfacePorts(ports)
	local := loaded.AllowsLocalFixtures()
	hasSendGate := ports.SendGate != nil
	hasBrandAuthority := ports.BrandAuthority != nil
	if hasSendGate && hasBrandAuthority {
		return Ports{}, nil, ErrExternalSecurityPorts
	}
	if !local && hasSendGate == hasBrandAuthority {
		return Ports{}, nil, ErrExternalSecurityPorts
	}
	var owned *providergateway.DirectoryCredentialBackend
	if !local && ports.Protection == nil {
		directory := "/var/run/secrets/sms-platform/provider"
		if configured, exists := os.LookupEnv("PROVIDER_SECRET_DIRECTORY"); exists {
			directory = strings.TrimSpace(configured)
		}
		var err error
		owned, err = providergateway.NewDirectoryCredentialBackend(directory, loaded.ProviderCredentialRef)
		if err != nil {
			return Ports{}, nil, ErrExternalSecurityPorts
		}
		ports.Protection, err = providergateway.NewRoutingPayloadProtection(
			ctx, loaded.DeploymentID, loaded.ProviderCredentialRef, owned,
		)
		if err != nil {
			_ = owned.Close()
			return Ports{}, nil, ErrExternalSecurityPorts
		}
	}
	completeGate := ports.SendGate != nil || ports.BrandAuthority != nil
	complete := completeGate && ports.Consent != nil && ports.Quotes != nil && ports.Balance != nil && ports.Protection != nil && ports.InboundPayloads != nil
	if complete {
		return ports, owned, nil
	}
	if !local {
		if owned != nil {
			_ = owned.Close()
		}
		return Ports{}, nil, ErrExternalSecurityPorts
	}
	fixturePorts, err := localfixture.New(loaded.DeploymentID, loaded.Secrets.APISecret)
	if err != nil {
		return Ports{}, nil, errors.Join(ErrExternalSecurityPorts, err)
	}
	if ports.SendGate == nil && ports.BrandAuthority == nil {
		ports.SendGate = fixturePorts.SendGate
	}
	if ports.Consent == nil {
		ports.Consent = fixturePorts.Consent
	}
	if ports.Quotes == nil {
		ports.Quotes = fixturePorts.Quotes
	}
	if ports.Balance == nil {
		ports.Balance = fixturePorts.Balance
	}
	if ports.Protection == nil {
		ports.Protection = fixturePorts.Protection
	}
	if ports.InboundPayloads == nil {
		ports.InboundPayloads, err = smpp.NewFixtureInboundPayloadResolver(loaded.Environment)
		if err != nil {
			return Ports{}, nil, errors.Join(ErrExternalSecurityPorts, err)
		}
	}
	return ports, owned, nil
}

func normalizeInterfacePorts(ports Ports) Ports {
	if !nonNilInterface(ports.SendGate) {
		ports.SendGate = nil
	}
	if !nonNilInterface(ports.BrandAuthority) {
		ports.BrandAuthority = nil
	}
	if !nonNilInterface(ports.Consent) {
		ports.Consent = nil
	}
	if !nonNilInterface(ports.Quotes) {
		ports.Quotes = nil
	}
	if !nonNilInterface(ports.Balance) {
		ports.Balance = nil
	}
	if !nonNilInterface(ports.Protection) {
		ports.Protection = nil
	}
	if !nonNilInterface(ports.InboundPayloads) {
		ports.InboundPayloads = nil
	}
	return ports
}

func nonNilInterface(value any) bool {
	if value == nil {
		return false
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return !reflected.IsNil()
	default:
		return true
	}
}
