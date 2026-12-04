package pipelineworker

import (
	"errors"
	"testing"

	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/platform/service"
)

func TestStorageWorkerModeAndSiteRoleFailClosed(t *testing.T) {
	t.Parallel()
	base := config.Config{
		Service: service.PipelineWorker, WorkerMode: "compliance",
		Environment: config.EnvironmentProductionPrimary, SiteRole: config.SiteRolePrimary,
	}
	if err := validateStorageWorker(base); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		mutate func(*config.Config)
		want   error
	}{
		{func(candidate *config.Config) { candidate.WorkerMode = "outbox" }, ErrUnsupportedMode},
		{func(candidate *config.Config) { candidate.Service = service.MessageAPI }, ErrUnsupportedMode},
		{func(candidate *config.Config) { candidate.SiteRole = config.SiteRoleWarmStandby }, ErrInactiveSite},
		{func(candidate *config.Config) {
			candidate.Environment = config.EnvironmentProductionDR
			candidate.SiteRole = config.SiteRolePrimary
		}, ErrInactiveSite},
	}
	for index, test := range tests {
		candidate := base
		test.mutate(&candidate)
		if err := validateStorageWorker(candidate); !errors.Is(err, test.want) {
			t.Errorf("case %d error = %v, want %v", index, err, test.want)
		}
	}
}

func TestLocalStoragePortsRequireAllSecretBackedInputs(t *testing.T) {
	t.Parallel()
	loaded := config.Config{
		Environment: config.EnvironmentLocal,
		S3Endpoint:  "http://object-store:9000", S3Region: "local",
		MaxUploadBytes: 64 << 20,
	}
	values := map[string]string{
		"S3_ACCESS_KEY_ID":     "local-access",
		"S3_SECRET_ACCESS_KEY": "local-secret-at-least-16-bytes",
		"CLAMAV_ADDRESS":       "clamav:3310",
	}
	lookup := func(name string) (string, bool) { value, ok := values[name]; return value, ok }
	client, scanner, ready, err := localStoragePorts(loaded, lookup)
	if err != nil {
		t.Fatal(err)
	}
	if client == nil || scanner == nil || ready == nil {
		t.Fatal("local storage ports are incomplete")
	}
	client.Close()

	delete(values, "CLAMAV_ADDRESS")
	if _, _, _, err := localStoragePorts(loaded, lookup); !errors.Is(err, ErrStorageSecurityPorts) {
		t.Fatalf("missing ClamAV error = %v", err)
	}
	loaded.Environment = config.EnvironmentProductionPrimary
	if _, _, _, err := localStoragePorts(loaded, lookup); !errors.Is(err, ErrStorageSecurityPorts) {
		t.Fatalf("production local-port error = %v", err)
	}
}
