package pipelineworker

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/messaging/pipeline"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/platform/redpanda"
	"github.com/kosmazlabs/smsforge/internal/platform/service"
)

const (
	testPipelineActor    = "f3000000-0000-4000-8000-000000000001"
	testPipelineProvider = "f4000000-0000-4000-8000-000000000001"
)

func TestStageRuntimeFailsClosedAndLocalEpochIsExplicit(t *testing.T) {
	t.Parallel()
	base := config.Config{
		Service: service.PipelineWorker, WorkerMode: pipeline.StageRouting,
		Environment: config.EnvironmentLocal, SiteRole: config.SiteRolePrimary,
		DeploymentID: "10000000-0000-4000-8000-000000000001",
		SiteID:       "20000000-0000-4000-8000-000000000001",
	}
	values := map[string]string{"PIPELINE_LOCAL_DEPLOYMENT_EPOCH": "7"}
	lookup := func(name string) (string, bool) { value, ok := values[name]; return value, ok }
	runtime, err := loadStageRuntime(base, StagePorts{}, lookup)
	if err != nil || runtime.actorID != localPipelineActor || runtime.providerID != localProviderID || runtime.epoch == nil {
		t.Fatalf("runtime=%#v err=%v", runtime, err)
	}
	delete(values, "PIPELINE_LOCAL_DEPLOYMENT_EPOCH")
	if _, err := loadStageRuntime(base, StagePorts{}, lookup); !errors.Is(err, ErrStageSecurityPorts) {
		t.Fatalf("missing local epoch error = %v", err)
	}

	base.Environment = config.EnvironmentProductionPrimary
	values["PIPELINE_LOCAL_DEPLOYMENT_EPOCH"] = "7"
	if _, err := loadStageRuntime(base, StagePorts{}, lookup); !errors.Is(err, ErrStageSecurityPorts) {
		t.Fatalf("production defaults error = %v", err)
	}

	values["PIPELINE_WORKER_ACTOR_ID"] = testPipelineActor
	values["PIPELINE_PROVIDER_ID"] = testPipelineProvider
	base.DeploymentEpochSource = "https://epoch.example.test/v1/current"
	base.EgressAllowedHosts = []string{"epoch.example.test"}
	runtime, err = loadStageRuntime(base, StagePorts{}, lookup)
	if err != nil || runtime.epoch == nil {
		t.Fatalf("production authority runtime=%#v err=%v", runtime, err)
	}
	base.DeploymentEpochSource = "http://epoch.example.test/v1/current"
	if _, err := loadStageRuntime(base, StagePorts{}, lookup); !errors.Is(err, ErrStageSecurityPorts) {
		t.Fatalf("plaintext authority error = %v", err)
	}
}

func TestStageRoleAndTopicAreClosed(t *testing.T) {
	t.Parallel()
	tests := []struct {
		stage string
		topic string
		role  string
	}{
		{pipeline.StageCompliance, pipeline.TopicAccepted, "svc_compliance"},
		{pipeline.StageQuote, pipeline.TopicCleared, "svc_routing"},
		{pipeline.StageBilling, pipeline.TopicQuoted, "svc_billing"},
		{pipeline.StageRouting, pipeline.TopicFunded, "svc_routing"},
	}
	for _, test := range tests {
		if stageTopic(test.stage) != test.topic || stageDatabaseRole(test.stage) != test.role {
			t.Errorf("stage %s topic=%s role=%s", test.stage, stageTopic(test.stage), stageDatabaseRole(test.stage))
		}
	}
	invalid := config.Config{Service: service.PipelineWorker, WorkerMode: "unknown",
		Environment: config.EnvironmentLocal, SiteRole: config.SiteRolePrimary}
	if !errors.Is(validateStageWorker(invalid), ErrUnsupportedMode) {
		t.Fatal("unsupported stage accepted")
	}
}

type scriptedConsumer struct {
	mu    sync.Mutex
	errs  []error
	calls int
}

func (consumer *scriptedConsumer) RunOnce(ctx context.Context) (int, error) {
	consumer.mu.Lock()
	consumer.calls++
	if len(consumer.errs) > 0 {
		err := consumer.errs[0]
		consumer.errs = consumer.errs[1:]
		consumer.mu.Unlock()
		return 0, err
	}
	consumer.mu.Unlock()
	<-ctx.Done()
	return 0, ctx.Err()
}

func TestRetryingConsumerRetriesDependenciesButStopsOnPoison(t *testing.T) {
	t.Parallel()
	retry := &scriptedConsumer{errs: []error{errors.Join(redpanda.ErrHandlerFailed, pipeline.ErrRetryable)}}
	worker := &retryingConsumer{consumer: retry, backoff: retryBackoff{base: time.Millisecond, maximum: time.Millisecond}}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := worker.Run(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("retry worker error = %v", err)
	}
	retry.mu.Lock()
	calls := retry.calls
	retry.mu.Unlock()
	if calls < 2 {
		t.Fatalf("retry calls = %d", calls)
	}

	poison := &scriptedConsumer{errs: []error{errors.Join(redpanda.ErrHandlerFailed, pipeline.ErrPoisonEvent)}}
	poisonWorker := &retryingConsumer{consumer: poison, backoff: retryBackoff{base: time.Millisecond, maximum: time.Millisecond}}
	if err := poisonWorker.Run(context.Background()); !errors.Is(err, pipeline.ErrPoisonEvent) {
		t.Fatalf("poison error = %v", err)
	}
}
