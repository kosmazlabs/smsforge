// Package pipelineworker composes the deployable pipeline-worker modes. Modes
// without a complete dependency graph fail closed instead of running a
// misleading health-only process.
package pipelineworker

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	messageoutbox "github.com/kosmazlabs/smsforge/internal/messaging/outbox"
	messagingpostgres "github.com/kosmazlabs/smsforge/internal/messaging/postgres"
	"github.com/kosmazlabs/smsforge/internal/platform/app"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
	"github.com/kosmazlabs/smsforge/internal/platform/redpanda"
	"github.com/kosmazlabs/smsforge/internal/platform/service"
)

var (
	ErrUnsupportedMode      = errors.New("pipeline worker mode is not composed")
	ErrInactiveSite         = errors.New("outbox worker is disabled for inactive site role")
	ErrOutboxWorkerIdentity = errors.New("outbox worker identity is invalid")
	ErrReadiness            = errors.New("outbox dependency is not ready")
)

const (
	serviceDatabaseRole = "svc_routing"
	readinessTimeout    = 6 * time.Second
)

const outboxWorkerInstanceIDEnvironment = "OUTBOX_WORKER_INSTANCE_ID"

// Build dispatches only to explicitly composed modes. Compliance is the
// plan-defined mode that owns malware/document checks; no storage-specific
// ad-hoc worker mode is introduced.
func Build(ctx context.Context, loaded config.Config, _ *slog.Logger) (app.Dependencies, error) {
	return BuilderWithProductionPorts(
		StoragePorts{}, StagePorts{}, WebhookPorts{}, SchedulerPorts{}, ReportArchivePorts{},
	)(ctx, loaded, nil)
}

func Builder(storage StoragePorts) app.Builder {
	return BuilderWithRuntimePorts(storage, StagePorts{}, WebhookPorts{}, SchedulerPorts{})
}

// BuilderWithPorts is the production composition seam. External fencing is a
// mandatory injected authority for routing; local/CI may opt into the explicit
// static epoch fixture parsed by loadStageRuntime.
func BuilderWithPorts(storage StoragePorts, stages StagePorts) app.Builder {
	return BuilderWithRuntimePorts(storage, stages, WebhookPorts{}, SchedulerPorts{})
}

// BuilderWithAllPorts preserves the existing storage/stage seam and adds the
// explicit security ports needed by WORKER_MODE=webhook.
func BuilderWithAllPorts(storage StoragePorts, stages StagePorts, webhooks WebhookPorts) app.Builder {
	return BuilderWithRuntimePorts(storage, stages, webhooks, SchedulerPorts{})
}

// BuilderWithRuntimePorts is the complete worker composition seam. The
// scheduler authority is deliberately explicit outside local/CI.
func BuilderWithRuntimePorts(
	storage StoragePorts,
	stages StagePorts,
	webhooks WebhookPorts,
	schedulers SchedulerPorts,
) app.Builder {
	return BuilderWithProductionPorts(storage, stages, webhooks, schedulers, ReportArchivePorts{})
}

// BuilderWithProductionPorts is the complete composition seam. Report mode owns
// the bounded HTTP ClickHouse adapter configured by CLICKHOUSE_DSN; its other
// external side effects and every archive side effect deliberately have no
// staging/production defaults. The command's empty port set therefore still
// fails closed outside local/CI.
func BuilderWithProductionPorts(
	storage StoragePorts,
	stages StagePorts,
	webhooks WebhookPorts,
	schedulers SchedulerPorts,
	reportArchive ReportArchivePorts,
) app.Builder {
	return func(ctx context.Context, loaded config.Config, logger *slog.Logger) (app.Dependencies, error) {
		switch loaded.WorkerMode {
		case "outbox":
			return buildOutbox(ctx, loaded, logger)
		case "compliance":
			if loaded.AllowsLocalFixtures() && strings.EqualFold(strings.TrimSpace(os.Getenv("COMPLIANCE_STORAGE_SCAN_ENABLED")), "false") {
				return buildStage(ctx, loaded, stages, config.LookupEnv(os.LookupEnv))
			}
			storageDependencies, err := buildStorageCompliance(ctx, loaded, storage)
			if err != nil {
				return app.Dependencies{}, err
			}
			stageDependencies, err := buildStage(ctx, loaded, stages, config.LookupEnv(os.LookupEnv))
			if err != nil {
				if storageDependencies.Close != nil {
					_ = storageDependencies.Close(context.Background())
				}
				return app.Dependencies{}, err
			}
			return mergeComplianceDependencies(storageDependencies, stageDependencies), nil
		case "quote", "billing", "routing":
			return buildStage(ctx, loaded, stages, config.LookupEnv(os.LookupEnv))
		case "webhook":
			return buildWebhook(ctx, loaded, webhooks, config.LookupEnv(os.LookupEnv))
		case "scheduler":
			return buildScheduler(ctx, loaded, schedulers, config.LookupEnv(os.LookupEnv))
		case "report", "archive":
			return buildReportArchive(ctx, loaded, reportArchive, config.LookupEnv(os.LookupEnv))
		default:
			return app.Dependencies{}, ErrUnsupportedMode
		}
	}
}

func buildOutbox(ctx context.Context, loaded config.Config, _ *slog.Logger) (app.Dependencies, error) {
	if err := validateOutboxWorker(loaded); err != nil {
		return app.Dependencies{}, err
	}
	workerRuntime, err := loadOutboxWorkerRuntime(loaded, config.LookupEnv(os.LookupEnv), cryptoIDs{})
	if err != nil {
		return app.Dependencies{}, err
	}
	runtimeConfig, err := redpanda.LoadRuntimeConfig(
		loaded.Environment, loaded.RedpandaBrokers, loaded.RedpandaTLSEnabled, os.LookupEnv,
	)
	if err != nil {
		return app.Dependencies{}, err
	}

	var secrets *redpanda.DirectorySecretProvider
	if runtimeConfig.Client.Transport == redpanda.TransportTLS {
		secrets, err = redpanda.NewDirectorySecretProvider(runtimeConfig.SecretDirectory)
		if err != nil {
			return app.Dependencies{}, err
		}
	}
	broker, err := redpanda.NewClient(ctx, runtimeConfig.Client, secrets)
	if err != nil {
		if secrets != nil {
			_ = secrets.Close()
		}
		return app.Dependencies{}, err
	}

	pool, err := platformpostgres.Open(ctx, platformpostgres.Config{
		ConnectionString: loaded.DatabaseURL,
		ApplicationName:  "pipeline-worker-outbox",
		DeploymentID:     loaded.DeploymentID,
		RequiredRole:     serviceDatabaseRole,
		Production:       loaded.IsProduction(),
		MinConnections:   1,
		MaxConnections:   10,
		ConnectTimeout:   5 * time.Second,
		StatementTimeout: 15 * time.Second,
	})
	if err != nil {
		_ = broker.Close()
		if secrets != nil {
			_ = secrets.Close()
		}
		return app.Dependencies{}, err
	}
	closeOnError := func() {
		_ = broker.Close()
		pool.Close()
		if secrets != nil {
			_ = secrets.Close()
		}
	}

	integrity, err := platformpostgres.NewRuntimeIntegritySource(pool)
	if err != nil {
		closeOnError()
		return app.Dependencies{}, err
	}
	repository, err := messagingpostgres.NewOutboxRepository(pool, loaded.DeploymentID)
	if err != nil {
		closeOnError()
		return app.Dependencies{}, err
	}
	publisher, err := redpanda.NewPublisher(broker)
	if err != nil {
		closeOnError()
		return app.Dependencies{}, err
	}
	relay, err := messageoutbox.NewRelay(repository, publisher, cryptoIDs{}, retryBackoff{
		base: time.Second, maximum: time.Hour,
	}, messageoutbox.Options{
		WorkerID:       workerRuntime.workerID(),
		Lease:          30 * time.Second,
		Limit:          100,
		MaxAttempts:    20,
		ActiveDelay:    25 * time.Millisecond,
		IdleDelay:      500 * time.Millisecond,
		ErrorBase:      250 * time.Millisecond,
		ErrorMax:       15 * time.Second,
		PollJitter:     100 * time.Millisecond,
		CleanupTimeout: 2 * time.Second,
	})
	if err != nil {
		closeOnError()
		return app.Dependencies{}, err
	}

	var closeOnce sync.Once
	return app.Dependencies{
		RuntimeIntegrity: integrity,
		Workload:         relay,
		Ready: func(ctx context.Context) error {
			return dependenciesReady(ctx, pool, broker)
		},
		Close: func(context.Context) error {
			var closeErr error
			closeOnce.Do(func() {
				closeErr = broker.Close()
				pool.Close()
				if secrets != nil {
					closeErr = errors.Join(closeErr, secrets.Close())
				}
			})
			return closeErr
		},
	}, nil
}

func validateOutboxWorker(loaded config.Config) error {
	if loaded.Service != service.PipelineWorker || loaded.WorkerMode != "outbox" {
		return ErrUnsupportedMode
	}
	if loaded.SiteRole != config.SiteRolePrimary || loaded.Environment == config.EnvironmentProductionDR ||
		loaded.Environment == config.EnvironmentRestore {
		return ErrInactiveSite
	}
	return nil
}

type outboxWorkerRuntime struct {
	instanceID string
}

func (runtime outboxWorkerRuntime) workerID() string {
	return "outbox:" + runtime.instanceID
}

type outboxWorkerIDSource interface {
	NewID() (string, error)
}

func loadOutboxWorkerRuntime(
	loaded config.Config,
	lookup config.LookupEnv,
	ids outboxWorkerIDSource,
) (outboxWorkerRuntime, error) {
	if lookup == nil {
		return outboxWorkerRuntime{}, ErrOutboxWorkerIdentity
	}
	instanceID, explicitlySet := lookup(outboxWorkerInstanceIDEnvironment)
	instanceID = strings.TrimSpace(instanceID)
	if explicitlySet {
		if !validRuntimeUUID(instanceID) {
			return outboxWorkerRuntime{}, ErrOutboxWorkerIdentity
		}
		return outboxWorkerRuntime{instanceID: instanceID}, nil
	}
	if !loaded.AllowsLocalFixtures() || ids == nil {
		return outboxWorkerRuntime{}, ErrOutboxWorkerIdentity
	}
	generated, err := ids.NewID()
	if err != nil {
		return outboxWorkerRuntime{}, errors.Join(ErrOutboxWorkerIdentity, err)
	}
	generated = strings.TrimSpace(generated)
	if !validRuntimeUUID(generated) {
		return outboxWorkerRuntime{}, ErrOutboxWorkerIdentity
	}
	return outboxWorkerRuntime{instanceID: generated}, nil
}

type readinessPort interface{ Ping(context.Context) error }

func dependenciesReady(ctx context.Context, dependencies ...readinessPort) error {
	if ctx == nil || len(dependencies) == 0 {
		return ErrReadiness
	}
	if ctx.Err() != nil {
		return ErrReadiness
	}
	readinessContext, cancel := context.WithTimeout(ctx, readinessTimeout)
	defer cancel()
	results := make(chan error, len(dependencies))
	for _, dependency := range dependencies {
		if dependency == nil {
			return ErrReadiness
		}
		go func(port readinessPort) { results <- port.Ping(readinessContext) }(dependency)
	}
	for range dependencies {
		select {
		case err := <-results:
			if err != nil {
				return ErrReadiness
			}
		case <-readinessContext.Done():
			return ErrReadiness
		}
	}
	return nil
}

type cryptoIDs struct{}

func (cryptoIDs) NewID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	value[6] = (value[6] & 0x0f) | 0x40
	value[8] = (value[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		value[0:4], value[4:6], value[6:8], value[8:10], value[10:16]), nil
}

type retryBackoff struct {
	base    time.Duration
	maximum time.Duration
}

func (backoff retryBackoff) Delay(attempt int) time.Duration {
	if attempt < 1 || backoff.base <= 0 || backoff.maximum < backoff.base {
		return backoff.base
	}
	shift := attempt - 1
	if shift > 20 {
		return backoff.maximum
	}
	delay := backoff.base << shift
	if delay <= 0 || delay > backoff.maximum {
		return backoff.maximum
	}
	return delay
}

var _ app.Builder = Build
