package pipelineworker

import (
	"context"
	"crypto/sha256"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kosmazlabs/smsforge/internal/archive"
	archivepostgres "github.com/kosmazlabs/smsforge/internal/archive/postgres"
	"github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/platform/app"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
	"github.com/kosmazlabs/smsforge/internal/platform/service"
	"github.com/kosmazlabs/smsforge/internal/reporting"
	reportingpostgres "github.com/kosmazlabs/smsforge/internal/reporting/postgres"
)

var (
	ErrReportArchiveSecurityPorts = errors.New("pipeline worker: report/archive security ports unavailable")
	ErrReportArchiveConfig        = errors.New("pipeline worker: invalid report/archive configuration")
)

const archiveDatabaseRole = "svc_archive"

// ReportArchivePorts is the external side-effect injection boundary. The stock
// report composition owns a bounded HTTP ClickHouse adapter from CLICKHOUSE_DSN.
// FakeClickHouse is accepted only when a unit/test caller injects it explicitly.
type ReportArchivePorts struct {
	ClickHouse     reporting.ClickHouseSink
	Artifacts      reporting.ArtifactStore
	DeliveryTokens reporting.DeliveryTokenIssuer
	Parquet        reporting.ParquetFormatRenderer
	ArchiveSealer  archive.ManifestSealer
	WORM           archive.WORMStore
	EpochAuthority fencing.Authority
	Readiness      readinessPort
	Clock          interface{ Now() time.Time }
}

func buildReportArchive(
	ctx context.Context,
	loaded config.Config,
	ports ReportArchivePorts,
	lookup config.LookupEnv,
) (app.Dependencies, error) {
	if err := validateReportArchiveWorker(loaded); err != nil {
		return app.Dependencies{}, err
	}
	if lookup == nil {
		return app.Dependencies{}, ErrReportArchiveConfig
	}
	localFixture := loaded.AllowsLocalFixtures()
	clock := ports.Clock
	if clock == nil {
		clock = systemClock{}
	}
	actorID, actorSet := lookup("PIPELINE_WORKER_ACTOR_ID")
	actorID = strings.TrimSpace(actorID)
	if !actorSet && localFixture {
		actorID = localPipelineActor
	}
	if !validRuntimeUUID(actorID) || (!localFixture && (!actorSet || actorID == localPipelineActor)) {
		return app.Dependencies{}, ErrReportArchiveSecurityPorts
	}

	var ownedStore *localS3Artifacts
	var ownedToken *reporting.LocalTokenIssuer
	var ownedSealer *archive.LocalManifestSealer
	var ownedClickHouse *reporting.HTTPClickHouse
	closeOwned := func() {
		if ownedToken != nil {
			ownedToken.Close()
		}
		if ownedSealer != nil {
			ownedSealer.Close()
		}
		if ownedStore != nil {
			ownedStore.Close()
		}
		if ownedClickHouse != nil {
			ownedClickHouse.Close()
		}
	}

	if loaded.WorkerMode == "report" {
		if ports.Parquet == nil {
			ports.Parquet = reporting.NewParquetRenderer()
		}
		var clickHouseErr error
		ports.ClickHouse, ownedClickHouse, clickHouseErr = configureReportClickHouse(
			loaded, ports.ClickHouse, clock.Now,
		)
		if clickHouseErr != nil {
			closeOwned()
			return app.Dependencies{}, clickHouseErr
		}
		if !localFixture && (ports.Artifacts == nil ||
			ports.DeliveryTokens == nil || ports.Readiness == nil) {
			closeOwned()
			return app.Dependencies{}, ErrReportArchiveSecurityPorts
		}
		if localFixture {
			var err error
			if ports.Artifacts == nil {
				ownedStore, err = newLocalS3Artifacts(loaded, lookup, clock.Now)
				if err != nil {
					closeOwned()
					return app.Dependencies{}, ErrReportArchiveSecurityPorts
				}
				ports.Artifacts = ownedStore
			}
			if ports.DeliveryTokens == nil {
				key := localFixtureKey(loaded.DeploymentID, "report-delivery")
				ownedToken, err = reporting.NewLocalTokenIssuer(
					integrations.Environment(loaded.Environment), key[:],
				)
				if err != nil {
					closeOwned()
					return app.Dependencies{}, ErrReportArchiveSecurityPorts
				}
				ports.DeliveryTokens = ownedToken
			}
		}
	} else {
		if !localFixture && (ports.ArchiveSealer == nil || ports.WORM == nil ||
			ports.EpochAuthority == nil || ports.Readiness == nil) {
			return app.Dependencies{}, ErrReportArchiveSecurityPorts
		}
		if localFixture {
			var err error
			if ports.WORM == nil {
				ownedStore, err = newLocalS3Artifacts(loaded, lookup, clock.Now)
				if err != nil {
					return app.Dependencies{}, ErrReportArchiveSecurityPorts
				}
				ports.WORM = ownedStore
			}
			if ports.ArchiveSealer == nil {
				key := localFixtureKey(loaded.DeploymentID, "archive-manifest")
				ownedSealer, err = archive.NewLocalManifestSealer(key[:])
				if err != nil {
					closeOwned()
					return app.Dependencies{}, ErrReportArchiveSecurityPorts
				}
				ports.ArchiveSealer = ownedSealer
			}
			if ports.EpochAuthority == nil {
				epochText, exists := lookup("PIPELINE_LOCAL_DEPLOYMENT_EPOCH")
				epoch, parseErr := strconv.ParseUint(strings.TrimSpace(epochText), 10, 63)
				if !exists || parseErr != nil || epoch < 1 {
					closeOwned()
					return app.Dependencies{}, ErrReportArchiveSecurityPorts
				}
				ports.EpochAuthority = localEpochAuthority{
					deploymentID: loaded.DeploymentID, siteID: loaded.SiteID,
					epoch: epoch, clock: clock,
				}
			}
		}
	}

	pool, err := platformpostgres.Open(ctx, platformpostgres.Config{
		ConnectionString: loaded.DatabaseURL, ApplicationName: "pipeline-worker-" + loaded.WorkerMode,
		DeploymentID: loaded.DeploymentID, RequiredRole: archiveDatabaseRole,
		Production: loaded.IsProduction(), MinConnections: 1, MaxConnections: 8,
		ConnectTimeout: 5 * time.Second, StatementTimeout: 3 * time.Minute,
	})
	if err != nil {
		closeOwned()
		return app.Dependencies{}, err
	}
	closeOnError := func() {
		pool.Close()
		closeOwned()
	}
	integrity, err := platformpostgres.NewRuntimeIntegritySource(pool)
	if err != nil {
		closeOnError()
		return app.Dependencies{}, err
	}

	var workload app.Workload
	var readyPorts []readinessPort
	readyPorts = append(readyPorts, pool)
	if loaded.WorkerMode == "report" {
		repository, repositoryErr := reportingpostgres.NewWorkerRepository(pool, loaded.DeploymentID)
		if repositoryErr != nil {
			closeOnError()
			return app.Dependencies{}, repositoryErr
		}
		worker, workerErr := reporting.NewReportWorker(reporting.ReportWorkerOptions{
			DeploymentID: loaded.DeploymentID, WorkerID: "report-" + loaded.DeploymentID,
			ActorID: actorID, Lease: 2 * time.Minute,
			ActiveDelay: 25 * time.Millisecond, IdleDelay: 500 * time.Millisecond,
			ErrorDelay: time.Second, Repository: repository, ClickHouse: ports.ClickHouse,
			Artifacts: ports.Artifacts, Tokens: ports.DeliveryTokens,
			Renderer: reporting.NewStandardRenderer(ports.Parquet), Clock: clock,
		})
		if workerErr != nil {
			closeOnError()
			return app.Dependencies{}, workerErr
		}
		workload = worker
		readyPorts = append(readyPorts, ports.Artifacts, ports.DeliveryTokens)
		if clickhouseReady, ok := ports.ClickHouse.(readinessPort); ok {
			readyPorts = append(readyPorts, clickhouseReady)
		}
	} else {
		repository, repositoryErr := archivepostgres.New(pool, loaded.DeploymentID)
		if repositoryErr != nil {
			closeOnError()
			return app.Dependencies{}, repositoryErr
		}
		guard, guardErr := fencing.NewGuard(ports.EpochAuthority, fencing.Options{Now: clock.Now})
		if guardErr != nil {
			closeOnError()
			return app.Dependencies{}, ErrReportArchiveSecurityPorts
		}
		snapshot, authorityErr := ports.EpochAuthority.Current(ctx)
		if authorityErr != nil || snapshot.Epoch == 0 || guard.Check(ctx, fencing.Claim{
			DeploymentID: loaded.DeploymentID, SiteID: loaded.SiteID,
			Epoch: snapshot.Epoch, MinimumStage: fencing.StageAsyncEnabled,
		}) != nil {
			closeOnError()
			return app.Dependencies{}, ErrReportArchiveSecurityPorts
		}
		worker, workerErr := archive.NewWorker(archive.Options{
			DeploymentID: loaded.DeploymentID, SiteID: loaded.SiteID,
			DeploymentEpoch: snapshot.Epoch, WorkerID: "archive-" + loaded.DeploymentID,
			ActorID: actorID, Lease: 2 * time.Minute,
			ActiveDelay: 25 * time.Millisecond, IdleDelay: 250 * time.Millisecond,
			ErrorDelay: time.Second, LocalFixture: localFixture,
			Repository: repository, Sealer: ports.ArchiveSealer, Store: ports.WORM,
			EpochGuard: guard, Clock: clock,
		})
		if workerErr != nil {
			closeOnError()
			return app.Dependencies{}, workerErr
		}
		workload = worker
		readyPorts = append(readyPorts, ports.ArchiveSealer, ports.WORM,
			&archiveEpochReadiness{guard: guard, loaded: loaded, epoch: snapshot.Epoch})
	}
	if ports.Readiness != nil {
		readyPorts = append(readyPorts, ports.Readiness)
	}

	var closeOnce sync.Once
	return app.Dependencies{
		RuntimeIntegrity: integrity,
		Workload:         workload,
		Ready: func(readyContext context.Context) error {
			if dependenciesReady(readyContext, readyPorts...) != nil {
				return ErrReadiness
			}
			return nil
		},
		Close: func(context.Context) error {
			closeOnce.Do(closeOnError)
			return nil
		},
	}, nil
}

func validateReportArchiveWorker(loaded config.Config) error {
	if loaded.Service != service.PipelineWorker ||
		(loaded.WorkerMode != "report" && loaded.WorkerMode != "archive") {
		return ErrUnsupportedMode
	}
	if loaded.SiteRole != config.SiteRolePrimary ||
		loaded.Environment == config.EnvironmentProductionDR ||
		loaded.Environment == config.EnvironmentRestore {
		return ErrInactiveSite
	}
	return nil
}

func configureReportClickHouse(
	loaded config.Config,
	existing reporting.ClickHouseSink,
	clock func() time.Time,
) (reporting.ClickHouseSink, *reporting.HTTPClickHouse, error) {
	if clock == nil {
		return nil, nil, ErrReportArchiveConfig
	}
	if existing != nil {
		if !loaded.AllowsLocalFixtures() {
			if _, fake := existing.(*reporting.FakeClickHouse); fake {
				return nil, nil, ErrReportArchiveSecurityPorts
			}
		}
		return existing, nil, nil
	}
	client, err := reporting.NewHTTPClickHouse(reporting.HTTPClickHouseConfig{
		DSN: loaded.ClickHouseDSN, AllowPlaintextHTTP: loaded.AllowsLocalFixtures(), Clock: clock,
	})
	if err != nil {
		return nil, nil, ErrReportArchiveConfig
	}
	return client, client, nil
}

type archiveEpochReadiness struct {
	guard  *fencing.Guard
	loaded config.Config
	epoch  uint64
}

func (readiness *archiveEpochReadiness) Ping(ctx context.Context) error {
	if readiness == nil || readiness.guard == nil || readiness.epoch == 0 || ctx == nil {
		return ErrReportArchiveSecurityPorts
	}
	if err := readiness.guard.Check(ctx, fencing.Claim{
		DeploymentID: readiness.loaded.DeploymentID, SiteID: readiness.loaded.SiteID,
		Epoch: readiness.epoch, MinimumStage: fencing.StageAsyncEnabled,
	}); err != nil {
		return ErrReportArchiveSecurityPorts
	}
	return nil
}

func localFixtureKey(deploymentID, purpose string) [sha256.Size]byte {
	return sha256.Sum256([]byte("sms-local-fixture\n" + deploymentID + "\n" + purpose))
}
