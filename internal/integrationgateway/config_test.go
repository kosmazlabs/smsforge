package integrationgateway

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/integrations/esign"
	"github.com/kosmazlabs/smsforge/internal/integrations/invoice"
	"github.com/kosmazlabs/smsforge/internal/integrations/iys"
	"github.com/kosmazlabs/smsforge/internal/integrations/kep"
	"github.com/kosmazlabs/smsforge/internal/integrations/payment"
	"github.com/kosmazlabs/smsforge/internal/integrations/registry"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
)

func TestLoadRuntimeConfigDeterministicDefaults(t *testing.T) {
	t.Parallel()

	runtime, err := LoadRuntimeConfig(emptyLookup)
	if err != nil {
		t.Fatalf("LoadRuntimeConfig() error = %v", err)
	}
	if runtime.RequestTimeout != defaultRequestTimeout || runtime.ReadinessTimeout != defaultReadinessTimeout ||
		runtime.MaximumBodyBytes != defaultMaximumBodyBytes || runtime.MaximumInFlight != defaultMaximumInFlight ||
		runtime.FixtureTime.Format(time.RFC3339) != defaultFixtureTime {
		t.Fatalf("unexpected defaults: %#v", runtime)
	}
	want := map[Integration]string{
		IntegrationIYS: iys.ScenarioONAY, IntegrationKEP: kep.ScenarioSuccess,
		IntegrationESign: esign.ScenarioValid, IntegrationPayment: payment.Scenario3DSSuccess,
		IntegrationInvoice: invoice.ScenarioIssue, IntegrationRegistry: registry.ScenarioCompanyMatch,
	}
	for integration, scenario := range want {
		if runtime.Scenarios[integration] != scenario {
			t.Fatalf("scenario[%s] = %q, want %q", integration, runtime.Scenarios[integration], scenario)
		}
	}
}

func TestLoadRuntimeConfigOverridesAndBounds(t *testing.T) {
	t.Parallel()

	lookup := mapLookup(map[string]string{
		"INTEGRATION_REQUEST_TIMEOUT":   "250ms",
		"INTEGRATION_READINESS_TIMEOUT": "500ms",
		"INTEGRATION_MAX_BODY_BYTES":    "4096",
		"INTEGRATION_MAX_IN_FLIGHT":     "7",
		"INTEGRATION_FIXTURE_TIME":      "2026-08-24T10:11:12.123Z",
		"IYS_FAKE_SCENARIO":             iys.ScenarioTimeoutAfterCommit,
	})
	runtime, err := LoadRuntimeConfig(lookup)
	if err != nil {
		t.Fatalf("LoadRuntimeConfig() error = %v", err)
	}
	if runtime.RequestTimeout != 250*time.Millisecond || runtime.ReadinessTimeout != 500*time.Millisecond ||
		runtime.MaximumBodyBytes != 4096 || runtime.MaximumInFlight != 7 ||
		runtime.Scenarios[IntegrationIYS] != iys.ScenarioTimeoutAfterCommit {
		t.Fatalf("overrides not applied: %#v", runtime)
	}
}

func TestLoadRuntimeConfigRejectsUnsafeValues(t *testing.T) {
	t.Parallel()

	cases := []map[string]string{
		{"INTEGRATION_REQUEST_TIMEOUT": "11s"},
		{"INTEGRATION_READINESS_TIMEOUT": "1ms"},
		{"INTEGRATION_MAX_BODY_BYTES": "1048577"},
		{"INTEGRATION_MAX_IN_FLIGHT": "0"},
		{"INTEGRATION_FIXTURE_TIME": "tomorrow"},
		{"IYS_FAKE_SCENARIO": "secret\nvalue"},
	}
	for index, values := range cases {
		if _, err := LoadRuntimeConfig(mapLookup(values)); err == nil {
			t.Fatalf("case %d unexpectedly accepted", index)
		}
	}
	if _, err := LoadRuntimeConfig(nil); err == nil {
		t.Fatal("nil lookup unexpectedly accepted")
	}
}

func TestUnknownRegisteredScenarioFailsComposition(t *testing.T) {
	t.Parallel()

	_, err := builder(Ports{}, mapLookup(map[string]string{"IYS_FAKE_SCENARIO": "not_registered"}))(
		context.Background(), localGatewayConfig(), nil)
	if !errors.Is(err, ErrInvalidRuntimeConfig) {
		t.Fatalf("builder() error = %v", err)
	}
}

func emptyLookup(string) (string, bool) { return "", false }

func mapLookup(values map[string]string) config.LookupEnv {
	return func(name string) (string, bool) {
		value, exists := values[name]
		return value, exists
	}
}
