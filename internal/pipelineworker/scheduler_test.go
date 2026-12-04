package pipelineworker

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
	"github.com/kosmazlabs/smsforge/internal/platform/service"
)

const (
	pipelineSchedulerDeployment = "10000000-0000-4000-8000-000000000001"
	pipelineSchedulerSite       = "20000000-0000-4000-8000-000000000001"
	pipelineSchedulerActor      = "30000000-0000-4000-8000-000000000001"
)

type pipelineSchedulerClock struct{ at time.Time }

func (clock pipelineSchedulerClock) Now() time.Time { return clock.at }

type pipelineSchedulerAuthority struct{ snapshot fencing.Snapshot }

func (authority pipelineSchedulerAuthority) Current(context.Context) (fencing.Snapshot, error) {
	return authority.snapshot, nil
}

func TestSchedulerModeAndInactiveSitesFailClosed(t *testing.T) {
	t.Parallel()
	base := config.Config{
		Service: service.PipelineWorker, WorkerMode: "scheduler",
		Environment: config.EnvironmentProductionPrimary, SiteRole: config.SiteRolePrimary,
	}
	if err := validateSchedulerWorker(base); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		mutate func(*config.Config)
		want   error
	}{
		{func(candidate *config.Config) { candidate.WorkerMode = "routing" }, ErrUnsupportedMode},
		{func(candidate *config.Config) { candidate.Service = service.MessageAPI }, ErrUnsupportedMode},
		{func(candidate *config.Config) { candidate.SiteRole = config.SiteRoleWarmStandby }, ErrInactiveSite},
		{func(candidate *config.Config) {
			candidate.Environment = config.EnvironmentProductionDR
			candidate.SiteRole = config.SiteRolePrimary
		}, ErrInactiveSite},
		{func(candidate *config.Config) {
			candidate.Environment = config.EnvironmentRestore
			candidate.SiteRole = config.SiteRolePrimary
		}, ErrInactiveSite},
	}
	for index, test := range tests {
		candidate := base
		test.mutate(&candidate)
		if err := validateSchedulerWorker(candidate); !errors.Is(err, test.want) {
			t.Errorf("case %d error=%v want=%v", index, err, test.want)
		}
	}
}

func TestSchedulerRuntimeLocalFixtureIsExplicitAndUUIDBound(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	loaded := config.Config{
		Environment: config.EnvironmentLocal, DeploymentID: pipelineSchedulerDeployment,
		SiteID: pipelineSchedulerSite,
	}
	values := map[string]string{"PIPELINE_LOCAL_DEPLOYMENT_EPOCH": "7"}
	lookup := func(name string) (string, bool) { value, ok := values[name]; return value, ok }
	runtime, err := loadSchedulerRuntime(
		loaded, SchedulerPorts{Clock: pipelineSchedulerClock{at: now}}, lookup,
	)
	if err != nil || runtime.actorID != localSchedulerActor || runtime.authority == nil {
		t.Fatalf("local runtime=%#v err=%v", runtime, err)
	}
	snapshot, err := runtime.authority.Current(context.Background())
	if err != nil || snapshot.DeploymentID != pipelineSchedulerDeployment ||
		snapshot.ActiveSiteID != pipelineSchedulerSite || snapshot.Epoch != 7 ||
		snapshot.Stage != fencing.StageAsyncEnabled {
		t.Fatalf("local authority snapshot=%#v err=%v", snapshot, err)
	}
	loaded.SiteID = "local-site"
	if _, err := loadSchedulerRuntime(loaded, SchedulerPorts{}, lookup); !errors.Is(err, ErrStageSecurityPorts) {
		t.Fatalf("non-UUID site accepted: %v", err)
	}
}

func TestSchedulerRuntimeProductionComposesOrAcceptsAuthorityAndRequiresActor(t *testing.T) {
	t.Parallel()
	loaded := config.Config{
		Environment:           config.EnvironmentProductionPrimary,
		DeploymentID:          pipelineSchedulerDeployment,
		SiteID:                pipelineSchedulerSite,
		DeploymentEpochSource: "https://epoch.scheduler.test/v1/current",
		EgressAllowedHosts:    []string{"epoch.scheduler.test"},
	}
	values := map[string]string{"CAMPAIGN_SCHEDULER_ACTOR_ID": pipelineSchedulerActor}
	lookup := func(name string) (string, bool) { value, ok := values[name]; return value, ok }
	runtime, err := loadSchedulerRuntime(loaded, SchedulerPorts{}, lookup)
	if err != nil || runtime.authority == nil || runtime.closeAuthority == nil {
		t.Fatalf("stock production runtime=%#v err=%v", runtime, err)
	}
	runtime.closeAuthority()
	now := time.Now().UTC()
	authority := pipelineSchedulerAuthority{snapshot: fencing.Snapshot{
		DeploymentID: pipelineSchedulerDeployment, ActiveSiteID: pipelineSchedulerSite,
		Epoch: 7, Stage: fencing.StageAsyncEnabled,
		ObservedAt: now.Add(-time.Second), ValidUntil: now.Add(time.Second),
	}}
	runtime, err = loadSchedulerRuntime(loaded, SchedulerPorts{EpochAuthority: authority}, lookup)
	if err != nil || runtime.actorID != pipelineSchedulerActor {
		t.Fatalf("injected production runtime=%#v err=%v", runtime, err)
	}
	delete(values, "CAMPAIGN_SCHEDULER_ACTOR_ID")
	if _, err := loadSchedulerRuntime(loaded, SchedulerPorts{EpochAuthority: authority}, lookup); !errors.Is(err, ErrStageSecurityPorts) {
		t.Fatalf("production accepted missing actor: %v", err)
	}
}
