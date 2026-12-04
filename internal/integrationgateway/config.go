// Package integrationgateway composes the internal integration HTTP gateway.
// Adapter selection is a startup-only concern; requests can never select a
// provider, endpoint, credential reference, or fixture scenario.
package integrationgateway

import (
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/kosmazlabs/smsforge/internal/integrations/esign"
	"github.com/kosmazlabs/smsforge/internal/integrations/invoice"
	"github.com/kosmazlabs/smsforge/internal/integrations/iys"
	"github.com/kosmazlabs/smsforge/internal/integrations/kep"
	"github.com/kosmazlabs/smsforge/internal/integrations/payment"
	"github.com/kosmazlabs/smsforge/internal/integrations/registry"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
)

const (
	defaultRequestTimeout   = 5 * time.Second
	defaultReadinessTimeout = 3 * time.Second
	defaultMaximumBodyBytes = int64(64 * 1024)
	defaultMaximumInFlight  = 64
	maximumResponseBytes    = 512 * 1024
	defaultFixtureTime      = "2026-01-01T00:00:00Z"
)

var ErrInvalidRuntimeConfig = errors.New("integration gateway: invalid runtime configuration")

// RuntimeConfig contains only bounded, non-secret gateway settings. Fixture
// scenarios are immutable after startup and are never taken from request data.
type RuntimeConfig struct {
	RequestTimeout   time.Duration
	ReadinessTimeout time.Duration
	MaximumBodyBytes int64
	MaximumInFlight  int
	FixtureTime      time.Time
	Scenarios        map[Integration]string
}

// LoadRuntimeConfig loads gateway-only settings from a deterministic lookup.
// Safe success fixtures are registered by default for local/CI, so the command
// is useful without external services while production remains separately
// fenced by the platform config and Builder.
func LoadRuntimeConfig(lookup config.LookupEnv) (RuntimeConfig, error) {
	if lookup == nil {
		return RuntimeConfig{}, ErrInvalidRuntimeConfig
	}
	requestTimeout, err := durationValue(lookup, "INTEGRATION_REQUEST_TIMEOUT", defaultRequestTimeout, 50*time.Millisecond, 10*time.Second)
	if err != nil {
		return RuntimeConfig{}, err
	}
	readinessTimeout, err := durationValue(lookup, "INTEGRATION_READINESS_TIMEOUT", defaultReadinessTimeout, 50*time.Millisecond, 10*time.Second)
	if err != nil {
		return RuntimeConfig{}, err
	}
	maximumBodyBytes, err := integerValue(lookup, "INTEGRATION_MAX_BODY_BYTES", defaultMaximumBodyBytes, 1024, 1024*1024)
	if err != nil {
		return RuntimeConfig{}, err
	}
	maximumInFlight, err := integerValue(lookup, "INTEGRATION_MAX_IN_FLIGHT", defaultMaximumInFlight, 1, 1024)
	if err != nil {
		return RuntimeConfig{}, err
	}
	fixtureTime, err := time.Parse(time.RFC3339Nano, value(lookup, "INTEGRATION_FIXTURE_TIME", defaultFixtureTime))
	if err != nil {
		return RuntimeConfig{}, ErrInvalidRuntimeConfig
	}

	result := RuntimeConfig{
		RequestTimeout: requestTimeout, ReadinessTimeout: readinessTimeout,
		MaximumBodyBytes: maximumBodyBytes, MaximumInFlight: int(maximumInFlight), FixtureTime: fixtureTime.UTC(),
		Scenarios: map[Integration]string{
			IntegrationIYS:      value(lookup, "IYS_FAKE_SCENARIO", iys.ScenarioONAY),
			IntegrationKEP:      value(lookup, "KEP_FAKE_SCENARIO", kep.ScenarioSuccess),
			IntegrationESign:    value(lookup, "ESIGN_FAKE_SCENARIO", esign.ScenarioValid),
			IntegrationPayment:  value(lookup, "PAYMENT_FAKE_SCENARIO", payment.Scenario3DSSuccess),
			IntegrationInvoice:  value(lookup, "INVOICE_FAKE_SCENARIO", invoice.ScenarioIssue),
			IntegrationRegistry: value(lookup, "REGISTRY_FAKE_SCENARIO", registry.ScenarioCompanyMatch),
		},
	}
	for _, scenario := range result.Scenarios {
		if !safeToken(scenario, 96) {
			return RuntimeConfig{}, ErrInvalidRuntimeConfig
		}
	}
	return result, nil
}

func durationValue(lookup config.LookupEnv, name string, fallback, minimum, maximum time.Duration) (time.Duration, error) {
	raw := value(lookup, name, "")
	if raw == "" {
		return fallback, nil
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil || parsed < minimum || parsed > maximum {
		return 0, ErrInvalidRuntimeConfig
	}
	return parsed, nil
}

func integerValue(lookup config.LookupEnv, name string, fallback, minimum, maximum int64) (int64, error) {
	raw := value(lookup, name, "")
	if raw == "" {
		return fallback, nil
	}
	parsed, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || parsed < minimum || parsed > maximum {
		return 0, ErrInvalidRuntimeConfig
	}
	return parsed, nil
}

func value(lookup config.LookupEnv, name, fallback string) string {
	if raw, ok := lookup(name); ok && strings.TrimSpace(raw) != "" {
		return strings.TrimSpace(raw)
	}
	return fallback
}

func fakeMode(mode string) bool {
	normalized := strings.ToLower(strings.TrimSpace(mode))
	return normalized == "" || normalized == "local" || strings.Contains(normalized, "stub") ||
		strings.Contains(normalized, "fake") || strings.Contains(normalized, "mock")
}

func safeToken(token string, maximum int) bool {
	if token == "" || len(token) > maximum || strings.TrimSpace(token) != token {
		return false
	}
	for _, character := range token {
		if character < 0x21 || character == 0x7f {
			return false
		}
	}
	return true
}
