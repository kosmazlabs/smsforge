package pipelineworker

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	providerport "github.com/kosmazlabs/smsforge/internal/integrations/provider"
	messagingpipeline "github.com/kosmazlabs/smsforge/internal/messaging/pipeline"
	messagingpostgres "github.com/kosmazlabs/smsforge/internal/messaging/postgres"
	"github.com/kosmazlabs/smsforge/internal/platform/app"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
	"github.com/kosmazlabs/smsforge/internal/platform/redpanda"
	"github.com/kosmazlabs/smsforge/internal/platform/service"
	"github.com/kosmazlabs/smsforge/internal/providergateway"
	"github.com/kosmazlabs/smsforge/internal/webhook"
)

const (
	stageHandlerTimeout = 30 * time.Second
	stageCommitTimeout  = 5 * time.Second
	localPipelineActor  = "f1000000-0000-4000-8000-000000000001"
	localProviderID     = "f2000000-0000-4000-8000-000000000001"
)

var (
	ErrStageSecurityPorts = errors.New("pipeline worker: stage security ports unavailable")
	ErrStageConfiguration = errors.New("pipeline worker: invalid stage configuration")
)

type StagePorts struct {
	EpochAuthority   fencing.Authority
	Clock            messagingpipeline.Clock
	ProviderPayloads messagingpipeline.ProviderPayloadWriter
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now().UTC() }

type stageRuntime struct {
	actorID        string
	providerID     string
	quoteTTL       time.Duration
	epoch          fencing.Authority
	closeAuthority func()
}

func buildStage(
	ctx context.Context,
	loaded config.Config,
	ports StagePorts,
	lookup config.LookupEnv,
) (app.Dependencies, error) {
	if err := validateStageWorker(loaded); err != nil {
		return app.Dependencies{}, err
	}
	runtime, err := loadStageRuntime(loaded, ports, lookup)
	if err != nil {
		return app.Dependencies{}, err
	}
	runtimeTransferred := false
	defer func() {
		if !runtimeTransferred && runtime.closeAuthority != nil {
			runtime.closeAuthority()
		}
	}()
	brokerRuntime, err := redpanda.LoadRuntimeConfig(
		loaded.Environment, loaded.RedpandaBrokers, loaded.RedpandaTLSEnabled, redpanda.LookupEnv(lookup),
	)
	if err != nil {
		return app.Dependencies{}, err
	}
	topic := stageTopic(loaded.WorkerMode)
	consumerID := "pipeline-" + loaded.WorkerMode
	brokerRuntime.Client.ClientID = consumerID
	brokerRuntime.Client.AllowedTopics = []string{topic}
	if brokerRuntime.Client.Validate() != nil {
		return app.Dependencies{}, ErrStageConfiguration
	}

	var secrets *redpanda.DirectorySecretProvider
	if brokerRuntime.Client.Transport == redpanda.TransportTLS {
		secrets, err = redpanda.NewDirectorySecretProvider(brokerRuntime.SecretDirectory)
		if err != nil {
			return app.Dependencies{}, err
		}
	}
	closeSecretsOnError := func() {
		if secrets != nil {
			_ = secrets.Close()
			secrets = nil
		}
	}

	pool, err := platformpostgres.Open(ctx, platformpostgres.Config{
		ConnectionString: loaded.DatabaseURL, ApplicationName: consumerID,
		DeploymentID: loaded.DeploymentID, RequiredRole: stageDatabaseRole(loaded.WorkerMode),
		Production: loaded.IsProduction(), MinConnections: 1, MaxConnections: 12,
		ConnectTimeout: 5 * time.Second, StatementTimeout: 20 * time.Second,
	})
	if err != nil {
		closeSecretsOnError()
		return app.Dependencies{}, err
	}
	closeOnError := func() {
		pool.Close()
		closeSecretsOnError()
	}
	integrity, err := platformpostgres.NewRuntimeIntegritySource(pool)
	if err != nil {
		closeOnError()
		return app.Dependencies{}, err
	}
	repository, err := messagingpostgres.NewPipelineRepository(pool, loaded.DeploymentID)
	if err != nil {
		closeOnError()
		return app.Dependencies{}, err
	}
	providerPayloads := ports.ProviderPayloads
	var ownedProviderCredentials *providergateway.DirectoryCredentialBackend
	closeProviderCredentials := func() {
		if ownedProviderCredentials != nil {
			_ = ownedProviderCredentials.Close()
			ownedProviderCredentials = nil
		}
	}
	requireProviderPayload := loaded.WorkerMode == messagingpipeline.StageRouting &&
		strings.ToLower(strings.TrimSpace(loaded.ProviderMode)) != providergateway.ModeMock
	if requireProviderPayload && providerPayloads == nil {
		directory := "/var/run/secrets/sms-platform/provider"
		if configured, exists := lookup("PROVIDER_SECRET_DIRECTORY"); exists {
			directory = strings.TrimSpace(configured)
		}
		ownedProviderCredentials, err = providergateway.NewDirectoryCredentialBackend(directory, loaded.ProviderCredentialRef)
		if err != nil {
			closeOnError()
			return app.Dependencies{}, ErrStageSecurityPorts
		}
		sourceRepository, repositoryErr := messagingpostgres.NewProtectedPayloadRepository(pool, loaded.DeploymentID)
		if repositoryErr != nil {
			closeProviderCredentials()
			closeOnError()
			return app.Dependencies{}, ErrStageSecurityPorts
		}
		concatMode := providerport.ConcatMode(strings.ToLower(strings.TrimSpace(valueOrDefault(
			lookup, "PROVIDER_SMPP_CONCAT_MODE", string(providerport.ConcatUDH),
		))))
		providerPayloads, err = providergateway.NewRoutingPayloadWriter(ctx, providergateway.RoutingPayloadWriterConfig{
			Mode: strings.ToLower(strings.TrimSpace(loaded.ProviderMode)), DeploymentID: loaded.DeploymentID,
			ProviderID: runtime.providerID, KeyRef: loaded.ProviderCredentialRef, ConcatMode: concatMode,
		}, sourceRepository, ownedProviderCredentials)
		if err != nil {
			closeProviderCredentials()
			closeOnError()
			return app.Dependencies{}, ErrStageSecurityPorts
		}
	}
	clock := ports.Clock
	if clock == nil {
		clock = systemClock{}
	}
	var complianceEvaluator messagingpipeline.ComplianceDecisionEvaluator
	if loaded.WorkerMode == messagingpipeline.StageCompliance {
		complianceEvaluator = repository
	}
	handler, err := messagingpipeline.New(messagingpipeline.Config{
		DeploymentID: loaded.DeploymentID, SiteID: loaded.SiteID, Stage: loaded.WorkerMode,
		ActorID: runtime.actorID, ProviderID: runtime.providerID, QuoteTTL: runtime.quoteTTL,
		Repository: repository, ComplianceEvaluator: complianceEvaluator,
		EpochAuthority: runtime.epoch, Clock: clock,
		ProviderPayloads: providerPayloads, RequireProviderPayload: requireProviderPayload,
	})
	if err != nil {
		closeProviderCredentials()
		closeOnError()
		return app.Dependencies{}, err
	}
	consumer, err := redpanda.NewConsumer(ctx, redpanda.ConsumerConfig{
		Client: brokerRuntime.Client, GroupID: consumerID + ".v1", Topics: []string{topic},
		MaxPollRecords: 1, HandlerTimeout: stageHandlerTimeout, CommitTimeout: stageCommitTimeout,
	}, secrets, handler)
	if err != nil {
		closeProviderCredentials()
		closeOnError()
		return app.Dependencies{}, err
	}

	workload := &retryingConsumer{consumer: consumer, backoff: retryBackoff{
		base: 250 * time.Millisecond, maximum: 10 * time.Second,
	}}
	var closeOnce sync.Once
	var closeErr error
	dependencies := app.Dependencies{
		RuntimeIntegrity: integrity,
		Workload:         workload,
		Ready: func(readyContext context.Context) error {
			if dependenciesReady(readyContext, pool, consumer) != nil {
				return ErrReadiness
			}
			if loaded.WorkerMode == messagingpipeline.StageRouting {
				if _, epochErr := runtime.epoch.Current(readyContext); epochErr != nil {
					return ErrReadiness
				}
			}
			return nil
		},
		Close: func(closeContext context.Context) error {
			closeOnce.Do(func() {
				closeErr = consumer.Close()
				pool.Close()
				closeProviderCredentials()
				if secrets != nil {
					closeErr = errors.Join(closeErr, secrets.Close())
				}
				if runtime.closeAuthority != nil {
					runtime.closeAuthority()
				}
				if closeContext == nil || closeContext.Err() != nil {
					closeErr = errors.Join(closeErr, ErrReadiness)
				}
			})
			return closeErr
		},
	}
	runtimeTransferred = true
	return dependencies, nil
}

func validateStageWorker(loaded config.Config) error {
	if loaded.Service != service.PipelineWorker ||
		(loaded.WorkerMode != messagingpipeline.StageCompliance &&
			loaded.WorkerMode != messagingpipeline.StageQuote &&
			loaded.WorkerMode != messagingpipeline.StageBilling &&
			loaded.WorkerMode != messagingpipeline.StageRouting) {
		return ErrUnsupportedMode
	}
	if loaded.SiteRole != config.SiteRolePrimary || loaded.Environment == config.EnvironmentProductionDR ||
		loaded.Environment == config.EnvironmentRestore {
		return ErrInactiveSite
	}
	return nil
}

func loadStageRuntime(
	loaded config.Config,
	ports StagePorts,
	lookup config.LookupEnv,
) (stageRuntime, error) {
	if lookup == nil {
		return stageRuntime{}, ErrStageConfiguration
	}
	local := loaded.Environment == config.EnvironmentLocal || loaded.Environment == config.EnvironmentCI
	actorID, actorSet := lookup("PIPELINE_WORKER_ACTOR_ID")
	actorID = strings.TrimSpace(actorID)
	if !actorSet && local {
		actorID = localPipelineActor
	}
	providerID, providerSet := lookup("PIPELINE_PROVIDER_ID")
	providerID = strings.TrimSpace(providerID)
	if !providerSet && local {
		providerID = localProviderID
	}
	quoteTTL := 15 * time.Minute
	if value, exists := lookup("PIPELINE_QUOTE_TTL"); exists {
		parsed, err := time.ParseDuration(strings.TrimSpace(value))
		if err != nil {
			return stageRuntime{}, ErrStageConfiguration
		}
		quoteTTL = parsed
	}
	if loaded.IsProduction() && (!actorSet ||
		((loaded.WorkerMode == messagingpipeline.StageQuote ||
			loaded.WorkerMode == messagingpipeline.StageRouting) && !providerSet)) {
		return stageRuntime{}, ErrStageSecurityPorts
	}
	if !validRuntimeUUID(actorID) || quoteTTL < time.Minute || quoteTTL > 24*time.Hour {
		return stageRuntime{}, ErrStageConfiguration
	}
	if (loaded.WorkerMode == messagingpipeline.StageQuote ||
		loaded.WorkerMode == messagingpipeline.StageRouting) && !validRuntimeUUID(providerID) {
		return stageRuntime{}, ErrStageConfiguration
	}
	if loaded.IsProduction() && (!actorSet || actorID == localPipelineActor ||
		((loaded.WorkerMode == messagingpipeline.StageQuote || loaded.WorkerMode == messagingpipeline.StageRouting) &&
			(!providerSet || providerID == localProviderID))) {
		return stageRuntime{}, ErrStageSecurityPorts
	}
	if ports.Clock != nil && !nonNilRuntimePort(ports.Clock) {
		return stageRuntime{}, ErrStageSecurityPorts
	}
	if ports.ProviderPayloads != nil && !nonNilRuntimePort(ports.ProviderPayloads) {
		return stageRuntime{}, ErrStageSecurityPorts
	}
	epoch := ports.EpochAuthority
	if epoch != nil && !nonNilRuntimePort(epoch) {
		return stageRuntime{}, ErrStageSecurityPorts
	}
	closeAuthority := func() {}
	if loaded.WorkerMode == messagingpipeline.StageRouting && epoch == nil {
		if !local {
			authority, closeTransport, authorityErr := newDefaultEpochAuthority(loaded)
			if authorityErr != nil {
				return stageRuntime{}, ErrStageSecurityPorts
			}
			epoch = authority
			closeAuthority = closeTransport
		} else {
			value, exists := lookup("PIPELINE_LOCAL_DEPLOYMENT_EPOCH")
			parsed, parseErr := strconv.ParseUint(strings.TrimSpace(value), 10, 63)
			if !exists || parseErr != nil || parsed < 1 {
				return stageRuntime{}, ErrStageSecurityPorts
			}
			epoch = localEpochAuthority{
				deploymentID: loaded.DeploymentID, siteID: loaded.SiteID,
				epoch: parsed, clock: ports.Clock,
			}
		}
	}
	return stageRuntime{
		actorID: actorID, providerID: providerID, quoteTTL: quoteTTL,
		epoch: epoch, closeAuthority: closeAuthority,
	}, nil
}

type localEpochAuthority struct {
	deploymentID string
	siteID       string
	epoch        uint64
	clock        messagingpipeline.Clock
}

func (authority localEpochAuthority) Current(context.Context) (fencing.Snapshot, error) {
	now := time.Now().UTC()
	if authority.clock != nil {
		now = authority.clock.Now().UTC()
	}
	if now.IsZero() || authority.epoch == 0 {
		return fencing.Snapshot{}, fencing.ErrAuthorityUnavailable
	}
	return fencing.Snapshot{
		DeploymentID: authority.deploymentID, ActiveSiteID: authority.siteID,
		Epoch: authority.epoch, Stage: fencing.StageAsyncEnabled,
		ObservedAt: now, ValidUntil: now.Add(10 * time.Second),
	}, nil
}

type runOnceConsumer interface {
	RunOnce(context.Context) (int, error)
}

type retryingConsumer struct {
	consumer runOnceConsumer
	backoff  retryBackoff
}

func (worker *retryingConsumer) Run(ctx context.Context) error {
	if worker == nil || worker.consumer == nil || ctx == nil {
		return ErrStageConfiguration
	}
	attempt := 0
	for {
		_, err := worker.consumer.RunOnce(ctx)
		if err == nil {
			attempt = 0
			continue
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, messagingpipeline.ErrPoisonEvent) || errors.Is(err, redpanda.ErrInvalidMessage) ||
			errors.Is(err, redpanda.ErrInvalidConfig) || errors.Is(err, redpanda.ErrUnauthorized) ||
			errors.Is(err, webhook.ErrInvalidDeliveryEvent) {
			return err
		}
		attempt++
		delay := worker.backoff.Delay(attempt)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func stageTopic(stage string) string {
	switch stage {
	case messagingpipeline.StageCompliance:
		return messagingpipeline.TopicAccepted
	case messagingpipeline.StageQuote:
		return messagingpipeline.TopicCleared
	case messagingpipeline.StageBilling:
		return messagingpipeline.TopicQuoted
	case messagingpipeline.StageRouting:
		return messagingpipeline.TopicFunded
	default:
		return ""
	}
}

func valueOrDefault(lookup config.LookupEnv, key, fallback string) string {
	if value, ok := lookup(key); ok {
		return value
	}
	return fallback
}

func stageDatabaseRole(stage string) string {
	if stage == messagingpipeline.StageCompliance {
		return "svc_compliance"
	}
	if stage == messagingpipeline.StageBilling {
		return "svc_billing"
	}
	return "svc_routing"
}

func validRuntimeUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return value[14] >= '1' && value[14] <= '8' && strings.ContainsRune("89ab", rune(value[19]))
}

func mergeComplianceDependencies(storage, stage app.Dependencies) app.Dependencies {
	return app.Dependencies{
		RuntimeIntegrity: stage.RuntimeIntegrity,
		Workload:         &parallelWorkload{workloads: []app.Workload{storage.Workload, stage.Workload}},
		Ready: func(ctx context.Context) error {
			if storage.Ready == nil || stage.Ready == nil {
				return ErrReadiness
			}
			return dependenciesReady(ctx, readinessFunc(storage.Ready), readinessFunc(stage.Ready))
		},
		Close: func(ctx context.Context) error {
			var first, second error
			if stage.Close != nil {
				first = stage.Close(ctx)
			}
			if storage.Close != nil {
				second = storage.Close(ctx)
			}
			return errors.Join(first, second)
		},
	}
}

type readinessFunc func(context.Context) error

func (function readinessFunc) Ping(ctx context.Context) error { return function(ctx) }

type parallelWorkload struct{ workloads []app.Workload }

func (group *parallelWorkload) Run(ctx context.Context) error {
	if group == nil || len(group.workloads) < 1 || ctx == nil {
		return ErrStageConfiguration
	}
	runContext, cancel := context.WithCancel(ctx)
	defer cancel()
	errorsChannel := make(chan error, len(group.workloads))
	for _, workload := range group.workloads {
		if workload == nil {
			return ErrStageConfiguration
		}
		go func(current app.Workload) { errorsChannel <- current.Run(runContext) }(workload)
	}
	first := <-errorsChannel
	cancel()
	for index := 1; index < len(group.workloads); index++ {
		other := <-errorsChannel
		if other != nil && !errors.Is(other, context.Canceled) && !errors.Is(other, context.DeadlineExceeded) {
			first = errors.Join(first, other)
		}
	}
	return first
}

var _ app.Workload = (*retryingConsumer)(nil)
var _ app.Workload = (*parallelWorkload)(nil)
