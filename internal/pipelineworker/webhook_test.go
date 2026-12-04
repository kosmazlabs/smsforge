package pipelineworker

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
	"github.com/kosmazlabs/smsforge/internal/platform/service"
	customerwebhook "github.com/kosmazlabs/smsforge/internal/webhook"
)

const (
	testWebhookDeployment = "10000000-0000-4000-8000-000000000001"
	testWebhookSite       = "20000000-0000-4000-8000-000000000001"
	testWebhookActor      = "f3000000-0000-4000-8000-000000000002"
)

func TestWebhookRuntimeRejectsProductionFixturesAndImplicitActor(t *testing.T) {
	t.Parallel()
	loaded := webhookTestConfig(config.EnvironmentProductionPrimary)

	if _, err := loadWebhookRuntime(loaded, webhookLookup(nil)); !errors.Is(err, ErrWebhookConfiguration) {
		t.Fatalf("implicit actor error = %v", err)
	}
	values := map[string]string{"WEBHOOK_WORKER_ACTOR_ID": testWebhookActor}
	runtime, err := loadWebhookRuntime(loaded, webhookLookup(values))
	if err != nil || runtime.actorID != testWebhookActor || runtime.allowLocalHTTP {
		t.Fatalf("runtime=%#v err=%v", runtime, err)
	}
	values["WEBHOOK_ALLOW_LOCAL_HTTP_FIXTURE"] = "false"
	if _, err := loadWebhookRuntime(loaded, webhookLookup(values)); !errors.Is(err, ErrWebhookSecurityPorts) {
		t.Fatalf("production fixture presence error = %v", err)
	}
	values["WEBHOOK_ALLOW_LOCAL_HTTP_FIXTURE"] = "true"
	if _, err := loadWebhookRuntime(loaded, webhookLookup(values)); !errors.Is(err, ErrWebhookSecurityPorts) {
		t.Fatalf("production local HTTP error = %v", err)
	}
}

func TestWebhookProductionSecretResolverRemainsExplicit(t *testing.T) {
	t.Parallel()
	loaded := webhookTestConfig(config.EnvironmentProductionPrimary)
	runtime, err := loadWebhookRuntime(loaded, webhookLookup(map[string]string{
		"WEBHOOK_WORKER_ACTOR_ID": testWebhookActor,
	}))
	if err != nil {
		t.Fatal(err)
	}
	clock := fixedWebhookClock{now: time.Date(2026, 8, 24, 16, 0, 0, 0, time.UTC)}
	complete := WebhookPorts{
		Secrets: staticWebhookSecrets{}, Transport: rejectingWebhookTransport{},
		Authority: staticWebhookAuthority{loaded: loaded, clock: clock, epoch: 7},
		Clock:     clock, Jitter: staticWebhookJitter{},
	}
	for name, mutate := range map[string]func(*WebhookPorts){
		"secrets": func(ports *WebhookPorts) { ports.Secrets = nil },
	} {
		t.Run(name, func(t *testing.T) {
			ports := complete
			mutate(&ports)
			if graph, err := buildWebhookSecurity(loaded, runtime, ports, webhookLookup(nil)); !errors.Is(err, ErrWebhookSecurityPorts) {
				if graph.close != nil {
					_ = graph.close()
				}
				t.Fatalf("error = %v", err)
			}
		})
	}
	graph, err := buildWebhookSecurity(loaded, runtime, complete, webhookLookup(nil))
	if err != nil {
		t.Fatal(err)
	}
	if graph.secrets == nil || graph.sender == nil || graph.guard == nil || graph.authority == nil {
		t.Fatalf("incomplete graph = %#v", graph)
	}
	if err := graph.close(); err != nil {
		t.Fatal(err)
	}
}

func TestWebhookLocalSecurityRequiresEveryExplicitFixture(t *testing.T) {
	t.Parallel()
	loaded := webhookTestConfig(config.EnvironmentLocal)
	base := map[string]string{
		"WEBHOOK_SECRET_DIRECTORY":         t.TempDir(),
		"WEBHOOK_ALLOW_LOCAL_HTTP_FIXTURE": "true",
		"WEBHOOK_LOCAL_DEPLOYMENT_EPOCH":   "9",
	}
	clock := fixedWebhookClock{now: time.Date(2026, 8, 24, 17, 0, 0, 0, time.UTC)}
	for _, missing := range []string{
		"WEBHOOK_SECRET_DIRECTORY", "WEBHOOK_ALLOW_LOCAL_HTTP_FIXTURE", "WEBHOOK_LOCAL_DEPLOYMENT_EPOCH",
	} {
		values := cloneWebhookValues(base)
		delete(values, missing)
		runtime, runtimeErr := loadWebhookRuntime(loaded, webhookLookup(values))
		if runtimeErr != nil {
			if missing == "WEBHOOK_SECRET_DIRECTORY" {
				continue
			}
			t.Fatalf("missing %s runtime error = %v", missing, runtimeErr)
		}
		if graph, err := buildWebhookSecurity(loaded, runtime, WebhookPorts{Clock: clock, Jitter: staticWebhookJitter{}}, webhookLookup(values)); !errors.Is(err, ErrWebhookSecurityPorts) {
			if graph.close != nil {
				_ = graph.close()
			}
			t.Fatalf("missing %s error = %v", missing, err)
		}
	}
	runtime, err := loadWebhookRuntime(loaded, webhookLookup(base))
	if err != nil {
		t.Fatal(err)
	}
	graph, err := buildWebhookSecurity(loaded, runtime, WebhookPorts{Clock: clock, Jitter: staticWebhookJitter{}}, webhookLookup(base))
	if err != nil {
		t.Fatal(err)
	}
	claim := fencing.Claim{DeploymentID: loaded.DeploymentID, SiteID: loaded.SiteID, Epoch: 9, MinimumStage: fencing.StageAsyncEnabled}
	if err := graph.guard.Check(context.Background(), claim); err != nil {
		t.Fatalf("local fence = %v", err)
	}
	if err := graph.close(); err != nil {
		t.Fatal(err)
	}
}

func TestWebhookBuildFailsBeforeDependenciesWhenProductionPortsMissing(t *testing.T) {
	t.Parallel()
	loaded := webhookTestConfig(config.EnvironmentProductionPrimary)
	_, err := buildWebhook(context.Background(), loaded, WebhookPorts{}, webhookLookup(map[string]string{
		"WEBHOOK_WORKER_ACTOR_ID": testWebhookActor,
	}))
	if !errors.Is(err, ErrWebhookSecurityPorts) {
		t.Fatalf("error = %v", err)
	}
}

func TestWebhookJitterIsConcurrentAndBounded(t *testing.T) {
	t.Parallel()
	jitter, err := newWebhookJitter()
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan uint64, 128)
	for index := 0; index < cap(results); index++ {
		go func() { results <- jitter.Uint64n(11) }()
	}
	for index := 0; index < cap(results); index++ {
		if value := <-results; value >= 11 {
			t.Fatalf("value = %d", value)
		}
	}
}

func webhookTestConfig(environment string) config.Config {
	return config.Config{
		Service: service.PipelineWorker, WorkerMode: "webhook", Environment: environment,
		SiteRole: config.SiteRolePrimary, DeploymentID: testWebhookDeployment, SiteID: testWebhookSite,
		EgressAllowedHosts: []string{"callbacks.example.test"},
	}
}

func webhookLookup(values map[string]string) config.LookupEnv {
	return func(name string) (string, bool) {
		value, ok := values[name]
		return value, ok
	}
}

func cloneWebhookValues(values map[string]string) map[string]string {
	clone := make(map[string]string, len(values))
	for key, value := range values {
		clone[key] = value
	}
	return clone
}

type fixedWebhookClock struct{ now time.Time }

func (clock fixedWebhookClock) Now() time.Time { return clock.now }

type staticWebhookAuthority struct {
	loaded config.Config
	clock  customerwebhook.Clock
	epoch  uint64
}

func (authority staticWebhookAuthority) Current(context.Context) (fencing.Snapshot, error) {
	now := authority.clock.Now().UTC()
	return fencing.Snapshot{
		DeploymentID: authority.loaded.DeploymentID, ActiveSiteID: authority.loaded.SiteID,
		Epoch: authority.epoch, Stage: fencing.StageAsyncEnabled, ObservedAt: now,
		ValidUntil: now.Add(10 * time.Second),
	}, nil
}

type staticWebhookSecrets struct{}

func (staticWebhookSecrets) Resolve(context.Context, string, time.Time) (customerwebhook.Secret, error) {
	return customerwebhook.Secret{}, customerwebhook.ErrSecretUnavailable
}

type rejectingWebhookTransport struct{}

func (rejectingWebhookTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("network forbidden in composition test")
}

type staticWebhookJitter struct{}

func (staticWebhookJitter) Uint64n(uint64) uint64 { return 0 }
