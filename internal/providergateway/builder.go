package providergateway

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
	messagingpostgres "github.com/kosmazlabs/smsforge/internal/messaging/postgres"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
	"github.com/kosmazlabs/smsforge/internal/platform/app"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
	"github.com/kosmazlabs/smsforge/internal/platform/redpanda"
)

const (
	primaryDatabaseRole = "svc_routing"
	standbyDatabaseRole = "svc_standby_readiness"
	readinessTimeout    = 6 * time.Second
	handlerTimeout      = 45 * time.Second
	commitTimeout       = 5 * time.Second
)

var (
	ErrDependencyConstruction = errors.New("provider gateway: dependency construction failed")
	ErrReadiness              = errors.New("provider gateway: dependency unavailable")
	ErrShutdown               = errors.New("provider gateway: dependency shutdown failed")
)

// Builder returns the app.MainWithBuilder composition root. Local/CI can run
// with empty Ports only when PROVIDER_MODE=mock and an explicit mock scenario
// is configured. Real providers fail closed on every missing security port.
func Builder(ports Ports) app.Builder {
	return builder(ports, os.LookupEnv)
}

func builder(ports Ports, lookup config.LookupEnv) app.Builder {
	return func(ctx context.Context, loaded config.Config, _ *slog.Logger) (app.Dependencies, error) {
		if ctx == nil || lookup == nil {
			return app.Dependencies{}, ErrDependencyConstruction
		}
		runtimeConfig, err := LoadRuntimeConfig(loaded, lookup)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependencyConstruction, err)
		}

		clock := ports.Clock
		if clock == nil {
			clock = systemClock{}
		}
		ids := ports.IDs
		if ids == nil {
			ids = cryptoIDs{}
		}

		pool, err := platformpostgres.Open(ctx, databasePoolConfig(loaded))
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependencyConstruction, err)
		}
		poolOpen := true
		closePoolOnError := func() {
			if poolOpen {
				pool.Close()
				poolOpen = false
			}
		}
		integrity, err := platformpostgres.NewRuntimeIntegritySource(pool)
		if err != nil {
			closePoolOnError()
			return app.Dependencies{}, errors.Join(ErrDependencyConstruction, err)
		}

		dispatchEnabled := dispatchActive(loaded, runtimeConfig)
		callbackEnabled := callbacksActive(loaded, runtimeConfig)
		receiveEnabled := smppReceiveActive(loaded, runtimeConfig)
		maintenanceEnabled := maintenanceActive(loaded, runtimeConfig)
		if !dispatchEnabled && !callbackEnabled && !receiveEnabled && !maintenanceEnabled {
			poolOpen = false
			return inactiveDependencies(integrity, pool, providerRuntime{}, nil, nil, false, loaded), nil
		}

		external, err := prepareExternalPorts(ctx, loaded, runtimeConfig, ports, lookup)
		if err != nil {
			closePoolOnError()
			return app.Dependencies{}, errors.Join(ErrDependencyConstruction, err)
		}
		externalOpen := true
		closeExternalOnError := func() {
			if externalOpen && external.close != nil {
				_ = external.close()
				externalOpen = false
			}
		}
		runtimePorts, err := attachDatabasePorts(loaded, runtimeConfig, pool, external.ports)
		if err != nil {
			closeExternalOnError()
			closePoolOnError()
			return app.Dependencies{}, errors.Join(ErrDependencyConstruction, err)
		}
		providerGraph, err := buildProvider(ctx, loaded, runtimeConfig, runtimePorts)
		if err != nil {
			closeExternalOnError()
			closePoolOnError()
			return app.Dependencies{}, errors.Join(ErrDependencyConstruction, err)
		}
		providerOpen := true
		closeProviderOnError := func() {
			if providerOpen && providerGraph.close != nil {
				_ = providerGraph.close()
				providerOpen = false
			}
		}
		if outcomeErr := requireProviderOutcomeQuerier(maintenanceEnabled, providerGraph); outcomeErr != nil {
			closeProviderOnError()
			closeExternalOnError()
			closePoolOnError()
			return app.Dependencies{}, errors.Join(ErrDependencyConstruction, outcomeErr)
		}
		if bridge, ok := runtimePorts.SMPPInbound.(*smppInboundBridge); ok {
			if err := bridge.Bind(providerGraph.adapter); err != nil {
				closeProviderOnError()
				closeExternalOnError()
				closePoolOnError()
				return app.Dependencies{}, errors.Join(ErrDependencyConstruction, err)
			}
		}
		var repository *messagingpostgres.ProviderRepository
		if dispatchEnabled || maintenanceEnabled {
			repository, err = messagingpostgres.NewProviderRepository(pool, loaded.DeploymentID)
			if err != nil {
				closeProviderOnError()
				closeExternalOnError()
				closePoolOnError()
				return app.Dependencies{}, errors.Join(ErrDependencyConstruction, err)
			}
		}

		var maintenanceWorker *reconciliationMaintenance
		if maintenanceEnabled {
			authority := selectMaintenanceAuthority(
				loaded.DeploymentID, loaded.SiteID, runtimeConfig, runtimePorts.Authority, clock,
			)
			if !maintenancePortAvailable(authority) {
				closeProviderOnError()
				closeExternalOnError()
				closePoolOnError()
				return app.Dependencies{}, errors.Join(ErrDependencyConstruction, ErrFencingAuthority)
			}
			epoch, epochErr := selectMaintenanceEpoch(ctx, runtimeConfig, authority)
			if epochErr != nil {
				closeProviderOnError()
				closeExternalOnError()
				closePoolOnError()
				return app.Dependencies{}, errors.Join(ErrDependencyConstruction, epochErr)
			}
			settlementRepository, settlementFenceErr := newFencedReconciliationRepository(
				repository, authority, loaded.DeploymentID, loaded.SiteID, epoch, clock,
			)
			if settlementFenceErr != nil {
				closeProviderOnError()
				closeExternalOnError()
				closePoolOnError()
				return app.Dependencies{}, errors.Join(ErrDependencyConstruction, settlementFenceErr)
			}
			reconciler, reconcileErr := worker.NewReconciler(
				loaded.DeploymentID, providerGraph.outcomes, settlementRepository, ids, clock,
			)
			if reconcileErr != nil {
				closeProviderOnError()
				closeExternalOnError()
				closePoolOnError()
				return app.Dependencies{}, errors.Join(ErrDependencyConstruction, reconcileErr)
			}
			maintenanceWorker, err = newReconciliationMaintenance(maintenanceConfig{
				DeploymentID: loaded.DeploymentID,
				SiteID:       loaded.SiteID,
				TenantID:     runtimeConfig.MaintenanceTenantID,
				ProviderID:   runtimeConfig.ProviderID,
				ActorID:      runtimeConfig.ActorID,
				Epoch:        epoch,
				Authority:    authority,
				Reconciler:   reconciler,
				IDs:          ids,
				Clock:        clock,
			})
			if err != nil {
				closeProviderOnError()
				closeExternalOnError()
				closePoolOnError()
				return app.Dependencies{}, errors.Join(ErrDependencyConstruction, err)
			}
		}

		callbackGraph, err := buildCallbackRuntime(
			ctx, loaded, runtimeConfig, runtimePorts, lookup, pool, providerGraph, clock,
		)
		if err != nil {
			closeProviderOnError()
			closeExternalOnError()
			closePoolOnError()
			return app.Dependencies{}, errors.Join(ErrDependencyConstruction, err)
		}

		if !dispatchEnabled {
			poolOpen, providerOpen, externalOpen = false, false, false
			if maintenanceWorker == nil {
				return inactiveDependencies(
					integrity, pool, providerGraph, callbackGraph.handler, external.close,
					receiveEnabled, loaded,
				), nil
			}
			return maintenanceDependencies(
				integrity, pool, providerGraph, callbackGraph.handler, external.close,
				maintenanceWorker, loaded.DeploymentID,
			), nil
		}

		dispatcher, err := worker.NewDispatcher(loaded.DeploymentID, providerGraph.adapter, repository, ids, clock)
		if err != nil {
			closeProviderOnError()
			closeExternalOnError()
			closePoolOnError()
			return app.Dependencies{}, errors.Join(ErrDependencyConstruction, err)
		}
		deadLetters, err := messagingpostgres.NewInboxRepository(pool, loaded.DeploymentID)
		if err != nil {
			closeProviderOnError()
			closeExternalOnError()
			closePoolOnError()
			return app.Dependencies{}, errors.Join(ErrDependencyConstruction, err)
		}
		dispatcherPort := dispatchPort(dispatcher)
		if mockDeliveryBridgeActive(loaded, runtimeConfig) {
			dispatcherPort, err = newMockDeliveryBridge(
				loaded, runtimeConfig, providerGraph.mock, dispatcherPort, callbackGraph.service,
			)
			if err != nil {
				closeProviderOnError()
				closeExternalOnError()
				closePoolOnError()
				return app.Dependencies{}, errors.Join(ErrDependencyConstruction, err)
			}
		}
		handler, err := NewDispatchHandler(
			loaded.DeploymentID, runtimeConfig.ProviderID, runtimeConfig.ActorID,
			dispatcherPort, deadLetters, clock,
		)
		if err != nil {
			closeProviderOnError()
			closeExternalOnError()
			closePoolOnError()
			return app.Dependencies{}, errors.Join(ErrDependencyConstruction, err)
		}

		brokerConfig, err := redpanda.LoadRuntimeConfig(
			loaded.Environment, loaded.RedpandaBrokers, loaded.RedpandaTLSEnabled, redpanda.LookupEnv(lookup),
		)
		if err != nil {
			closeProviderOnError()
			closeExternalOnError()
			closePoolOnError()
			return app.Dependencies{}, errors.Join(ErrDependencyConstruction, err)
		}
		brokerConfig.Client.ClientID = ConsumerID
		brokerConfig.Client.AllowedTopics = ApprovedTopics()
		if err := brokerConfig.Client.Validate(); err != nil {
			closeProviderOnError()
			closeExternalOnError()
			closePoolOnError()
			return app.Dependencies{}, errors.Join(ErrDependencyConstruction, err)
		}

		var brokerSecrets *redpanda.DirectorySecretProvider
		if brokerConfig.Client.Transport == redpanda.TransportTLS {
			brokerSecrets, err = redpanda.NewDirectorySecretProvider(brokerConfig.SecretDirectory)
			if err != nil {
				closeProviderOnError()
				closeExternalOnError()
				closePoolOnError()
				return app.Dependencies{}, errors.Join(ErrDependencyConstruction, err)
			}
		}
		closeBrokerSecretsOnError := func() {
			if brokerSecrets != nil {
				_ = brokerSecrets.Close()
				brokerSecrets = nil
			}
		}
		consumer, err := redpanda.NewConsumer(ctx, redpanda.ConsumerConfig{
			Client: brokerConfig.Client, GroupID: ConsumerGroup, Topics: ApprovedTopics(),
			MaxPollRecords: 1, HandlerTimeout: handlerTimeout, CommitTimeout: commitTimeout,
		}, brokerSecrets, handler)
		if err != nil {
			closeBrokerSecretsOnError()
			closeProviderOnError()
			closeExternalOnError()
			closePoolOnError()
			return app.Dependencies{}, errors.Join(ErrDependencyConstruction, err)
		}

		var workload app.Workload = consumer
		if maintenanceWorker != nil {
			workload = &providerParallelWorkload{workloads: []app.Workload{consumer, maintenanceWorker}}
		}
		poolOpen, providerOpen, externalOpen = false, false, false
		var closeOnce sync.Once
		var closeErr error
		return app.Dependencies{
			RuntimeIntegrity: integrity,
			Handler:          callbackGraph.handler,
			Workload:         workload,
			Ready: func(readyContext context.Context) error {
				return activeReadiness(
					readyContext, loaded.DeploymentID, pool, consumer, providerGraph.adapter, maintenanceWorker,
				)
			},
			Close: func(closeContext context.Context) error {
				closeOnce.Do(func() {
					var failed bool
					if consumer.Close() != nil {
						failed = true
					}
					if providerGraph.close != nil && providerGraph.close() != nil {
						failed = true
					}
					if external.close != nil && external.close() != nil {
						failed = true
					}
					if brokerSecrets != nil && brokerSecrets.Close() != nil {
						failed = true
					}
					pool.Close()
					if closeContext == nil || closeContext.Err() != nil || failed {
						closeErr = ErrShutdown
					}
				})
				return closeErr
			},
		}, nil
	}
}

func databasePoolConfig(loaded config.Config) platformpostgres.Config {
	requiredRole := primaryDatabaseRole
	readOnly := passiveProductionSite(loaded)
	if readOnly {
		requiredRole = standbyDatabaseRole
	}
	return platformpostgres.Config{
		ConnectionString: loaded.DatabaseURL,
		ApplicationName:  ConsumerID,
		DeploymentID:     loaded.DeploymentID,
		RequiredRole:     requiredRole,
		Production:       loaded.IsProduction(),
		ReadOnly:         readOnly,
		MinConnections:   1,
		MaxConnections:   20,
		ConnectTimeout:   5 * time.Second,
		StatementTimeout: 15 * time.Second,
	}
}

func dispatchActive(loaded config.Config, runtime RuntimeConfig) bool {
	if loaded.SiteRole != config.SiteRolePrimary {
		return false
	}
	if runtime.Mode == ModeMock {
		return localFixtureEnvironment(loaded.Environment)
	}
	if exactLocalNetworkFixture(loaded, runtime) {
		return !loaded.GlobalKillSwitch && !loaded.ProviderKillSwitch
	}
	return loaded.RealSendEnabled && !loaded.GlobalKillSwitch && !loaded.ProviderKillSwitch &&
		(loaded.Environment == config.EnvironmentStaging || loaded.Environment == config.EnvironmentProductionPrimary)
}

func smppReceiveActive(loaded config.Config, runtime RuntimeConfig) bool {
	if loaded.SiteRole != config.SiteRolePrimary || (!runtime.SupportsDLR && !runtime.SupportsMO) ||
		(runtime.Mode != ModeTelnyxSMPP && runtime.Mode != ModeGenericSMPP) {
		return false
	}
	switch loaded.Environment {
	case config.EnvironmentLocal, config.EnvironmentCI, config.EnvironmentStaging, config.EnvironmentProductionPrimary:
		return true
	default:
		return false
	}
}

func inactiveDependencies(
	integrity app.RuntimeIntegritySource,
	pool inactiveDatabase,
	providerGraph providerRuntime,
	callbackHandler http.Handler,
	externalClose func() error,
	probeProvider bool,
	loaded config.Config,
) app.Dependencies {
	var closeOnce sync.Once
	var closeErr error
	return app.Dependencies{
		RuntimeIntegrity: integrity,
		Handler:          callbackHandler,
		Workload: app.WorkloadFunc(func(ctx context.Context) error {
			if ctx == nil {
				return ErrDependencyConstruction
			}
			<-ctx.Done()
			return ctx.Err()
		}),
		Ready: func(ctx context.Context) error {
			if ctx == nil || ctx.Err() != nil {
				return ErrReadiness
			}
			readyContext, cancel := context.WithTimeout(ctx, readinessTimeout)
			defer cancel()
			if pool.Ping(readyContext) != nil {
				return ErrReadiness
			}
			if loaded.IsProduction() {
				if integrity == nil {
					return ErrReadiness
				}
				actual, err := integrity.Current(readyContext)
				if err != nil || loaded.ValidateRuntimeIntegrity(actual) != nil {
					return ErrReadiness
				}
			}
			if probeProvider && providerReadiness(readyContext, loaded.DeploymentID, providerGraph.adapter) != nil {
				return ErrReadiness
			}
			return nil
		},
		Close: func(ctx context.Context) error {
			closeOnce.Do(func() {
				var failed bool
				if providerGraph.close != nil && providerGraph.close() != nil {
					failed = true
				}
				if externalClose != nil && externalClose() != nil {
					failed = true
				}
				pool.Close()
				if ctx == nil || ctx.Err() != nil || failed {
					closeErr = ErrShutdown
				}
			})
			return closeErr
		},
	}
}

type inactiveDatabase interface {
	Ping(context.Context) error
	Close()
}

func maintenanceDependencies(
	integrity app.RuntimeIntegritySource,
	pool *platformpostgres.Pool,
	providerGraph providerRuntime,
	callbackHandler http.Handler,
	externalClose func() error,
	maintenance *reconciliationMaintenance,
	deploymentID string,
) app.Dependencies {
	var closeOnce sync.Once
	var closeErr error
	return app.Dependencies{
		RuntimeIntegrity: integrity,
		Handler:          callbackHandler,
		Workload:         maintenance,
		Ready: func(ctx context.Context) error {
			return activeReadiness(ctx, deploymentID, pool, nil, providerGraph.adapter, maintenance)
		},
		Close: func(ctx context.Context) error {
			closeOnce.Do(func() {
				var failed bool
				if providerGraph.close != nil && providerGraph.close() != nil {
					failed = true
				}
				if externalClose != nil && externalClose() != nil {
					failed = true
				}
				pool.Close()
				if ctx == nil || ctx.Err() != nil || failed {
					closeErr = ErrShutdown
				}
			})
			return closeErr
		},
	}
}

type readinessProbe func(context.Context) error

func activeReadiness(
	ctx context.Context,
	deploymentID string,
	pool *platformpostgres.Pool,
	consumer *redpanda.Consumer,
	adapter provider.ProviderAdapter,
	maintenance *reconciliationMaintenance,
) error {
	if ctx == nil || pool == nil || adapter == nil || !validUUID(deploymentID) ||
		(consumer == nil && maintenance == nil) {
		return ErrReadiness
	}
	readyContext, cancel := context.WithTimeout(ctx, readinessTimeout)
	defer cancel()
	probes := []readinessProbe{
		pool.Ping,
		func(operationContext context.Context) error {
			return providerReadiness(operationContext, deploymentID, adapter)
		},
	}
	if consumer != nil {
		probes = append(probes, consumer.Ping)
	}
	if maintenance != nil {
		probes = append(probes, maintenance.Ready)
	}
	results := make(chan error, len(probes))
	for _, probe := range probes {
		go func(current readinessProbe) { results <- current(readyContext) }(probe)
	}
	for range probes {
		select {
		case err := <-results:
			if err != nil {
				return ErrReadiness
			}
		case <-readyContext.Done():
			return ErrReadiness
		}
	}
	return nil
}

func providerReadiness(ctx context.Context, deploymentID string, adapter provider.ProviderAdapter) error {
	if ctx == nil || ctx.Err() != nil || adapter == nil || !validUUID(deploymentID) {
		return ErrReadiness
	}
	health, err := adapter.Health(ctx, provider.HealthRequest{Meta: core.RequestMeta{
		TenantID: deploymentID, AggregateID: "provider-readiness",
		RequestHash: core.HashCanonical("provider-gateway-readiness", deploymentID),
	}})
	if err != nil || (health.Status != provider.HealthHealthy && health.Status != provider.HealthDegraded) ||
		health.AvailableTPS == 0 || health.CircuitState == provider.CircuitOpen {
		return ErrReadiness
	}
	return nil
}
