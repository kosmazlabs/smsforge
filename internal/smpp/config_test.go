package smpp

import (
	"errors"
	"testing"

	platformconfig "github.com/kosmazlabs/smsforge/internal/platform/config"
)

func TestLoadConfigRequiresExplicitLocalPlaintext(t *testing.T) {
	t.Parallel()
	base := platformconfig.Config{Environment: platformconfig.EnvironmentCI, DeploymentID: testDeployment}
	if _, err := LoadConfig(base, mapLookup(nil)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("implicit plaintext was accepted: %v", err)
	}
	config, err := LoadConfig(base, mapLookup(map[string]string{
		"SMPP_ALLOW_PLAINTEXT": "true",
		"SMPP_ADDR":            "127.0.0.1:2775",
		"SMPP_MAX_PDU_BYTES":   "8192",
		"SMPP_MAX_CONNECTIONS": "40",
	}))
	if err != nil || !config.AllowPlaintext || config.MaxPDUBytes != 8192 || config.MaxConnections != 40 {
		t.Fatalf("config=%#v err=%v", config, err)
	}
}

func TestLoadConfigRejectsProductionPlaintextAndMalformedBounds(t *testing.T) {
	t.Parallel()
	production := platformconfig.Config{Environment: platformconfig.EnvironmentProductionPrimary, DeploymentID: testDeployment}
	if _, err := LoadConfig(production, mapLookup(map[string]string{"SMPP_ALLOW_PLAINTEXT": "true"})); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("production plaintext error=%v", err)
	}
	ci := platformconfig.Config{Environment: platformconfig.EnvironmentCI, DeploymentID: testDeployment}
	if _, err := LoadConfig(ci, mapLookup(map[string]string{
		"SMPP_ALLOW_PLAINTEXT": "true", "SMPP_MAX_CONNECTIONS": "unbounded",
	})); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("malformed integer error=%v", err)
	}
}

func mapLookup(values map[string]string) platformconfig.LookupEnv {
	return func(key string) (string, bool) {
		value, found := values[key]
		return value, found
	}
}
