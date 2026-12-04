package runtime

import (
	"context"
	"errors"
	"testing"

	"github.com/kosmazlabs/smsforge/internal/platform/config"
)

func TestProductionRejectsMissingExplicitPortsBeforeRuntimeConstruction(t *testing.T) {
	t.Parallel()
	_, err := Builder(Ports{})(context.Background(), config.Config{
		Environment: config.EnvironmentProductionPrimary,
	}, nil)
	if !errors.Is(err, ErrExternalSecurityPorts) {
		t.Fatalf("production accepted missing send gate: %v", err)
	}
}
