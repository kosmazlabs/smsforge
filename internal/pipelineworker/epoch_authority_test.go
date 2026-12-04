package pipelineworker

import (
	"context"
	"errors"
	"testing"
	"time"

	messagingpipeline "github.com/kosmazlabs/smsforge/internal/messaging/pipeline"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
	"github.com/kosmazlabs/smsforge/internal/platform/service"
)

func TestDefaultEpochAuthorityRequiresExactAllowlistedHTTPSOrigin(t *testing.T) {
	t.Parallel()
	valid := config.Config{
		Environment:           config.EnvironmentProductionPrimary,
		DeploymentEpochSource: "https://epoch.control.internal:8443/v1/current",
		EgressAllowedHosts:    []string{"epoch.control.internal"},
	}
	authority, closeAuthority, err := newDefaultEpochAuthority(valid)
	if err != nil || authority == nil || closeAuthority == nil {
		t.Fatalf("valid authority=%#v close=%v err=%v", authority, closeAuthority != nil, err)
	}
	closeAuthority()
	closeAuthority()

	tests := []struct {
		name   string
		mutate func(*config.Config)
	}{
		{"local fixture", func(candidate *config.Config) {
			candidate.Environment = config.EnvironmentLocal
		}},
		{"surrounding whitespace", func(candidate *config.Config) {
			candidate.DeploymentEpochSource = " " + candidate.DeploymentEpochSource
		}},
		{"plaintext", func(candidate *config.Config) {
			candidate.DeploymentEpochSource = "http://epoch.control.internal/v1/current"
		}},
		{"root path", func(candidate *config.Config) {
			candidate.DeploymentEpochSource = "https://epoch.control.internal/"
		}},
		{"userinfo", func(candidate *config.Config) {
			candidate.DeploymentEpochSource = "https://user:secret@epoch.control.internal/v1/current"
		}},
		{"query", func(candidate *config.Config) {
			candidate.DeploymentEpochSource = "https://epoch.control.internal/v1/current?site=primary"
		}},
		{"fragment", func(candidate *config.Config) {
			candidate.DeploymentEpochSource = "https://epoch.control.internal/v1/current#primary"
		}},
		{"localhost", func(candidate *config.Config) {
			candidate.DeploymentEpochSource = "https://localhost/v1/current"
			candidate.EgressAllowedHosts = []string{"localhost"}
		}},
		{"ip literal", func(candidate *config.Config) {
			candidate.DeploymentEpochSource = "https://10.0.0.1/v1/current"
			candidate.EgressAllowedHosts = []string{"10.0.0.1"}
		}},
		{"missing allowlist", func(candidate *config.Config) {
			candidate.EgressAllowedHosts = nil
		}},
		{"different allowlist", func(candidate *config.Config) {
			candidate.EgressAllowedHosts = []string{"other.control.internal"}
		}},
		{"wildcard allowlist", func(candidate *config.Config) {
			candidate.EgressAllowedHosts = []string{"*.control.internal"}
		}},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			candidate := valid
			candidate.EgressAllowedHosts = append([]string(nil), valid.EgressAllowedHosts...)
			test.mutate(&candidate)
			got, closeGot, gotErr := newDefaultEpochAuthority(candidate)
			if !errors.Is(gotErr, ErrStageSecurityPorts) || got != nil || closeGot != nil ||
				gotErr.Error() != ErrStageSecurityPorts.Error() {
				t.Fatalf("authority=%#v close=%v err=%v", got, closeGot != nil, gotErr)
			}
		})
	}
}

type typedNilRuntimeAuthority struct{}

func (*typedNilRuntimeAuthority) Current(context.Context) (fencing.Snapshot, error) {
	panic("typed-nil authority must not be called")
}

type typedNilRuntimeClock struct{}

func (*typedNilRuntimeClock) Now() time.Time {
	panic("typed-nil clock must not be called")
}

type typedNilRuntimeIDs struct{}

func (*typedNilRuntimeIDs) NewID() (string, error) {
	panic("typed-nil IDs must not be called")
}

type typedNilProviderPayloads struct{}

func (*typedNilProviderPayloads) Prepare(
	context.Context,
	messagingpipeline.ProviderPayloadRequest,
) (messagingpipeline.ProviderPayloadMaterial, error) {
	panic("typed-nil provider payload writer must not be called")
}

func TestPipelineRuntimePortsRejectTypedNilInterfaces(t *testing.T) {
	t.Parallel()
	schedulerLoaded := config.Config{
		Environment:  config.EnvironmentLocal,
		DeploymentID: pipelineSchedulerDeployment, SiteID: pipelineSchedulerSite,
	}
	schedulerLookup := func(name string) (string, bool) {
		if name == "PIPELINE_LOCAL_DEPLOYMENT_EPOCH" {
			return "7", true
		}
		return "", false
	}
	schedulerCases := []SchedulerPorts{
		{EpochAuthority: (*typedNilRuntimeAuthority)(nil)},
		{Clock: (*typedNilRuntimeClock)(nil)},
		{IDs: (*typedNilRuntimeIDs)(nil)},
	}
	for index, ports := range schedulerCases {
		if _, err := loadSchedulerRuntime(schedulerLoaded, ports, schedulerLookup); !errors.Is(err, ErrStageSecurityPorts) {
			t.Errorf("scheduler case %d error=%v", index, err)
		}
	}

	stageLoaded := config.Config{
		Service: service.PipelineWorker, WorkerMode: messagingpipeline.StageRouting,
		Environment: config.EnvironmentLocal, SiteRole: config.SiteRolePrimary,
		DeploymentID: pipelineSchedulerDeployment, SiteID: pipelineSchedulerSite,
	}
	stageLookup := func(name string) (string, bool) {
		if name == "PIPELINE_LOCAL_DEPLOYMENT_EPOCH" {
			return "7", true
		}
		return "", false
	}
	stageCases := []StagePorts{
		{EpochAuthority: (*typedNilRuntimeAuthority)(nil)},
		{Clock: (*typedNilRuntimeClock)(nil)},
		{ProviderPayloads: (*typedNilProviderPayloads)(nil)},
	}
	for index, ports := range stageCases {
		if _, err := loadStageRuntime(stageLoaded, ports, stageLookup); !errors.Is(err, ErrStageSecurityPorts) {
			t.Errorf("stage case %d error=%v", index, err)
		}
	}
}
