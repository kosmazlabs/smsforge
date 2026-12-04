package pipelineworker

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	campaignscheduler "github.com/kosmazlabs/smsforge/internal/campaign/scheduler"
	schedulerpostgres "github.com/kosmazlabs/smsforge/internal/campaign/scheduler/postgres"
	"github.com/kosmazlabs/smsforge/internal/platform/app"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
	"github.com/kosmazlabs/smsforge/internal/platform/service"
)

const localSchedulerActor = "f3000000-0000-4000-8000-000000000001"

type SchedulerPorts struct {
	EpochAuthority fencing.Authority
	Clock          campaignscheduler.Clock
	IDs            campaignscheduler.IDPort
}

type schedulerRuntime struct {
	actorID        string
	authority      fencing.Authority
	clock          campaignscheduler.Clock
	ids            campaignscheduler.IDPort
	closeAuthority func()
}

func buildScheduler(
	ctx context.Context,
	loaded config.Config,
	ports SchedulerPorts,
	lookup config.LookupEnv,
) (app.Dependencies, error) {
	if err := validateSchedulerWorker(loaded); err != nil {
		return app.Dependencies{}, err
	}
	runtime, err := loadSchedulerRuntime(loaded, ports, lookup)
	if err != nil {
		return app.Dependencies{}, err
	}
	runtimeTransferred := false
	defer func() {
		if !runtimeTransferred && runtime.closeAuthority != nil {
			runtime.closeAuthority()
		}
	}()
	pool, err := platformpostgres.Open(ctx, platformpostgres.Config{
		ConnectionString: loaded.DatabaseURL, ApplicationName: "pipeline-worker-scheduler",
		DeploymentID: loaded.DeploymentID, RequiredRole: "svc_scheduler",
		Production: loaded.IsProduction(), MinConnections: 1, MaxConnections: 6,
		ConnectTimeout: 5 * time.Second, StatementTimeout: 20 * time.Second,
	})
	if err != nil {
		return app.Dependencies{}, err
	}
	closeOnError := func() { pool.Close() }
	integrity, err := platformpostgres.NewRuntimeIntegritySource(pool)
	if err != nil {
		closeOnError()
		return app.Dependencies{}, err
	}
	repository, err := schedulerpostgres.New(pool, loaded.DeploymentID)
	if err != nil {
		closeOnError()
		return app.Dependencies{}, err
	}
	guard, err := fencing.NewGuard(runtime.authority, fencing.Options{
		Now: runtime.clock.Now, MaxSnapshotAge: 5 * time.Second, AllowedSkew: time.Second,
	})
	if err != nil {
		closeOnError()
		return app.Dependencies{}, err
	}
	worker, err := campaignscheduler.New(campaignscheduler.Config{
		DeploymentID: loaded.DeploymentID, SiteID: loaded.SiteID, ActorID: runtime.actorID,
		Repository: repository, Authority: runtime.authority, Guard: guard,
		IDs: runtime.ids, Clock: runtime.clock, Limit: 25, PollInterval: 500 * time.Millisecond,
	})
	if err != nil {
		closeOnError()
		return app.Dependencies{}, err
	}
	var closeOnce sync.Once
	dependencies := app.Dependencies{
		RuntimeIntegrity: integrity, Workload: worker,
		Ready: func(readyContext context.Context) error {
			if dependenciesReady(readyContext, pool) != nil || worker.Ready(readyContext) != nil {
				return ErrReadiness
			}
			return nil
		},
		Close: func(context.Context) error {
			closeOnce.Do(func() {
				pool.Close()
				if runtime.closeAuthority != nil {
					runtime.closeAuthority()
				}
			})
			return nil
		},
	}
	runtimeTransferred = true
	return dependencies, nil
}

func validateSchedulerWorker(loaded config.Config) error {
	if loaded.Service != service.PipelineWorker || loaded.WorkerMode != "scheduler" {
		return ErrUnsupportedMode
	}
	if loaded.SiteRole != config.SiteRolePrimary || loaded.Environment == config.EnvironmentProductionDR ||
		loaded.Environment == config.EnvironmentRestore {
		return ErrInactiveSite
	}
	return nil
}

func loadSchedulerRuntime(
	loaded config.Config,
	ports SchedulerPorts,
	lookup config.LookupEnv,
) (schedulerRuntime, error) {
	if lookup == nil {
		return schedulerRuntime{}, ErrStageConfiguration
	}
	local := loaded.AllowsLocalFixtures()
	if !validRuntimeUUID(loaded.SiteID) {
		return schedulerRuntime{}, ErrStageSecurityPorts
	}
	actorID, actorSet := lookup("CAMPAIGN_SCHEDULER_ACTOR_ID")
	actorID = strings.TrimSpace(actorID)
	if !actorSet && local {
		actorID = localSchedulerActor
	}
	if !validRuntimeUUID(actorID) || (!local && (!actorSet || actorID == localSchedulerActor)) {
		return schedulerRuntime{}, ErrStageSecurityPorts
	}
	clock := ports.Clock
	if clock != nil && !nonNilRuntimePort(clock) {
		return schedulerRuntime{}, ErrStageSecurityPorts
	}
	if clock == nil {
		clock = systemClock{}
	}
	ids := ports.IDs
	if ids != nil && !nonNilRuntimePort(ids) {
		return schedulerRuntime{}, ErrStageSecurityPorts
	}
	if ids == nil {
		ids = cryptoIDs{}
	}
	authority := ports.EpochAuthority
	if authority != nil && !nonNilRuntimePort(authority) {
		return schedulerRuntime{}, ErrStageSecurityPorts
	}
	closeAuthority := func() {}
	if authority == nil {
		if !local {
			var err error
			authority, closeAuthority, err = newDefaultEpochAuthority(loaded)
			if err != nil {
				return schedulerRuntime{}, ErrStageSecurityPorts
			}
		} else {
			raw, exists := lookup("PIPELINE_LOCAL_DEPLOYMENT_EPOCH")
			epoch, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 63)
			if !exists || err != nil || epoch < 1 {
				return schedulerRuntime{}, ErrStageSecurityPorts
			}
			authority = localEpochAuthority{
				deploymentID: loaded.DeploymentID, siteID: loaded.SiteID, epoch: epoch, clock: clock,
			}
		}
	}
	if authority == nil || clock == nil || ids == nil {
		closeAuthority()
		return schedulerRuntime{}, errors.New("scheduler runtime unavailable")
	}
	return schedulerRuntime{
		actorID: actorID, authority: authority, clock: clock, ids: ids,
		closeAuthority: closeAuthority,
	}, nil
}
