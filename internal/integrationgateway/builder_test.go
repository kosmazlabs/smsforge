package integrationgateway

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/config"
)

func TestLocalBuilderCreatesReadyDeterministicGateway(t *testing.T) {
	dependencies, err := builder(Ports{}, emptyLookup)(context.Background(), localGatewayConfig(), nil)
	if err != nil {
		t.Fatalf("builder() error = %v", err)
	}
	if dependencies.Handler == nil || dependencies.Ready == nil || dependencies.Close == nil {
		t.Fatalf("incomplete dependencies: %#v", dependencies)
	}
	if err := dependencies.Ready(context.Background()); err != nil {
		t.Fatalf("Ready() error = %v", err)
	}
	if err := dependencies.Close(context.Background()); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := dependencies.Ready(context.Background()); !errors.Is(err, ErrReadiness) {
		t.Fatalf("Ready() after close = %v", err)
	}
}

func TestFakeModesFailClosedOutsideLocalAndCI(t *testing.T) {
	for _, environment := range []string{config.EnvironmentStaging, config.EnvironmentProductionPrimary, config.EnvironmentProductionDR, config.EnvironmentRestore} {
		loaded := localGatewayConfig()
		loaded.Environment = environment
		_, err := builder(Ports{}, emptyLookup)(context.Background(), loaded, nil)
		if !errors.Is(err, ErrFakeIntegrationForbidden) {
			t.Fatalf("environment %s error = %v", environment, err)
		}
	}
}

func TestProductionWithoutLiveClientsFailsWithSafeTypedError(t *testing.T) {
	loaded := liveGatewayConfig()
	_, err := builder(Ports{}, emptyLookup)(context.Background(), loaded, nil)
	if !errors.Is(err, ErrLiveClientUnavailable) {
		t.Fatalf("builder() error = %v", err)
	}
	for _, forbidden := range []string{"vault://", "provider.test", "credential-value"} {
		if strings.Contains(err.Error(), forbidden) {
			t.Fatalf("startup error leaked %q: %v", forbidden, err)
		}
	}
}

func TestLiveCompositionRequiresExactHTTPSBindingAndSecurityBackends(t *testing.T) {
	loaded := liveGatewayConfig()
	ports := completeLivePorts(t, loaded)

	badBinding := cloneBindings(ports.LiveBindings)
	badBinding[IntegrationIYS] = LiveBinding{Mode: loaded.IYSMode, Endpoint: "https://unexpected.provider.test/v1"}
	ports.LiveBindings = badBinding
	_, err := builder(ports, emptyLookup)(context.Background(), loaded, nil)
	if !errors.Is(err, ErrEgressPolicyRejected) {
		t.Fatalf("unexpected egress error = %v", err)
	}

	ports = completeLivePorts(t, loaded)
	ports.CredentialBackend = nil
	_, err = builder(ports, emptyLookup)(context.Background(), loaded, nil)
	if !errors.Is(err, ErrCredentialBackendUnavailable) {
		t.Fatalf("missing credential backend error = %v", err)
	}

	ports = completeLivePorts(t, loaded)
	ports.KMSBackend = nil
	_, err = builder(ports, emptyLookup)(context.Background(), loaded, nil)
	if !errors.Is(err, ErrKMSBackendUnavailable) {
		t.Fatalf("missing KMS backend error = %v", err)
	}

	ports = completeLivePorts(t, loaded)
	ports.Authorizer = nil
	_, err = builder(ports, emptyLookup)(context.Background(), loaded, nil)
	if !errors.Is(err, ErrAuthorizationUnavailable) {
		t.Fatalf("missing authorizer error = %v", err)
	}

	ports = completeLivePorts(t, loaded)
	ports.Close = nil
	_, err = builder(ports, emptyLookup)(context.Background(), loaded, nil)
	if !errors.Is(err, ErrLiveClientUnavailable) {
		t.Fatalf("missing close error = %v", err)
	}
}

func TestLiveProbeErrorsAreRedactedAndBounded(t *testing.T) {
	loaded := liveGatewayConfig()
	ports := completeLivePorts(t, loaded)
	secret := "TOP-SECRET-CREDENTIAL"
	ports.CredentialBackend = &credentialProbe{err: errors.New(secret + " at vault://private/path")}
	_, err := builder(ports, emptyLookup)(context.Background(), loaded, nil)
	if !errors.Is(err, ErrCredentialBackendUnavailable) {
		t.Fatalf("credential probe error = %v", err)
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "vault://private/path") {
		t.Fatalf("credential probe error leaked secret/reference: %v", err)
	}
}

func TestCompleteLiveCompositionReadinessAndCloseOnce(t *testing.T) {
	loaded := liveGatewayConfig()
	ports := completeLivePorts(t, loaded)
	health := ports.Health.(*healthProbe)
	var closes atomic.Int32
	ports.Close = func(context.Context) error {
		closes.Add(1)
		return nil
	}
	dependencies, err := builder(ports, emptyLookup)(context.Background(), loaded, nil)
	if err != nil {
		t.Fatalf("builder() error = %v", err)
	}
	if err := dependencies.Ready(context.Background()); err != nil {
		t.Fatalf("Ready() error = %v", err)
	}
	if health.calls.Load() != int32(len(AllIntegrations())) {
		t.Fatalf("health calls = %d", health.calls.Load())
	}
	if err := dependencies.Close(context.Background()); err != nil {
		t.Fatalf("first Close() error = %v", err)
	}
	if err := dependencies.Close(context.Background()); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
	if closes.Load() != 1 {
		t.Fatalf("close calls = %d, want 1", closes.Load())
	}
}

func TestExactTLSEndpointValidation(t *testing.T) {
	t.Parallel()

	allowed := []string{"api.provider.test"}
	if err := validateEndpoint("https://api.provider.test/v1", allowed); err != nil {
		t.Fatalf("exact HTTPS endpoint rejected: %v", err)
	}
	for _, endpoint := range []string{
		"http://api.provider.test/v1",
		"https://user@api.provider.test/v1",
		"https://api.provider.test/v1?redirect=evil.test",
		"https://api.provider.test./v1",
		"https://other.provider.test/v1",
	} {
		if err := validateEndpoint(endpoint, allowed); !errors.Is(err, ErrEgressPolicyRejected) {
			t.Fatalf("endpoint %q error = %v", endpoint, err)
		}
	}
}

func TestReadinessTimeoutIsBounded(t *testing.T) {
	release := make(chan struct{})
	health := blockingHealth{release: release}
	runtime := &gatewayRuntime{state: &runtimeState{}, live: AllIntegrations(), health: health, readinessTimeout: 50 * time.Millisecond}
	started := time.Now()
	err := runtime.Ready(context.Background())
	close(release)
	if !errors.Is(err, ErrReadiness) || time.Since(started) > 500*time.Millisecond {
		t.Fatalf("Ready() = %v in %s", err, time.Since(started))
	}
}

func localGatewayConfig() config.Config {
	return config.Config{
		Environment: config.EnvironmentLocal,
		IYSMode:     "fake", KEPMode: "fake", ESignMode: "fake",
		PaymentMode: "fake", InvoiceMode: "fake", RegistryMode: "fake",
	}
}

func liveGatewayConfig() config.Config {
	return config.Config{
		Environment: config.EnvironmentProductionPrimary,
		IYSMode:     "iys_production", KEPMode: "kep_production", ESignMode: "cades_signer",
		PaymentMode: "pos_3d_secure", InvoiceMode: "efatura_production", RegistryMode: "mersis_production",
		IYSCredentialRef:      "vault://secret/integrations/iys",
		KEPCredentialRef:      "vault://secret/integrations/kep",
		ESignCredentialRef:    "vault://secret/integrations/esign",
		PaymentCredentialRef:  "vault://secret/integrations/payment",
		InvoiceCredentialRef:  "vault://secret/integrations/invoice",
		RegistryCredentialRef: "vault://secret/integrations/registry",
		KMSKeyID:              "vault://transit/keys/integration-gateway", EnvelopeEncryption: true,
		EgressAllowedHosts: []string{"iys.provider.test", "kep.provider.test", "esign.provider.test",
			"payment.provider.test", "invoice.provider.test", "registry.provider.test"},
	}
}

func completeLivePorts(t *testing.T, loaded config.Config) Ports {
	t.Helper()
	runtime, err := LoadRuntimeConfig(emptyLookup)
	if err != nil {
		t.Fatalf("runtime config: %v", err)
	}
	graph, err := buildAdapterGraph(context.Background(), localGatewayConfig(), runtime, Ports{})
	if err != nil {
		t.Fatalf("fake graph: %v", err)
	}
	bindings := map[Integration]LiveBinding{
		IntegrationIYS:      {Mode: loaded.IYSMode, Endpoint: "https://iys.provider.test/v1"},
		IntegrationKEP:      {Mode: loaded.KEPMode, Endpoint: "https://kep.provider.test/v1"},
		IntegrationESign:    {Mode: loaded.ESignMode, Endpoint: "https://esign.provider.test/v1"},
		IntegrationPayment:  {Mode: loaded.PaymentMode, Endpoint: "https://payment.provider.test/v1"},
		IntegrationInvoice:  {Mode: loaded.InvoiceMode, Endpoint: "https://invoice.provider.test/v1"},
		IntegrationRegistry: {Mode: loaded.RegistryMode, Endpoint: "https://registry.provider.test/v1"},
	}
	return Ports{
		RuntimeIntegrity: staticIntegrity{}, IYS: graph.adapters.iys, KEP: graph.adapters.kep,
		ESign: graph.adapters.esign, Payment: graph.adapters.payment, Invoice: graph.adapters.invoice,
		Registry: graph.adapters.registry, LiveBindings: bindings,
		CredentialBackend: &credentialProbe{}, KMSBackend: &kmsProbe{},
		Authorizer: allowAuthorizer{}, Health: &healthProbe{}, Close: func(context.Context) error { return nil },
	}
}

func cloneBindings(source map[Integration]LiveBinding) map[Integration]LiveBinding {
	result := make(map[Integration]LiveBinding, len(source))
	for key, value := range source {
		result[key] = value
	}
	return result
}

type credentialProbe struct {
	err   error
	calls atomic.Int32
}

func (probe *credentialProbe) ProbeCredential(context.Context, string) error {
	probe.calls.Add(1)
	return probe.err
}

type kmsProbe struct {
	err   error
	calls atomic.Int32
}

func (probe *kmsProbe) ProbeKey(context.Context, string) error {
	probe.calls.Add(1)
	return probe.err
}

type allowAuthorizer struct{}

func (allowAuthorizer) Authorize(context.Context, string, []byte) error { return nil }

type healthProbe struct {
	err   error
	calls atomic.Int32
}

type blockingHealth struct{ release <-chan struct{} }

func (health blockingHealth) Check(context.Context, Integration) error {
	<-health.release
	return nil
}

func (probe *healthProbe) Check(context.Context, Integration) error {
	probe.calls.Add(1)
	return probe.err
}

type staticIntegrity struct{}

func (staticIntegrity) Current(context.Context) (config.RuntimeIntegrity, error) {
	return config.RuntimeIntegrity{}, nil
}
