package integrationgateway

import (
	"context"
	"errors"
	"log/slog"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/esign"
	"github.com/kosmazlabs/smsforge/internal/integrations/invoice"
	"github.com/kosmazlabs/smsforge/internal/integrations/iys"
	"github.com/kosmazlabs/smsforge/internal/integrations/kep"
	"github.com/kosmazlabs/smsforge/internal/integrations/payment"
	"github.com/kosmazlabs/smsforge/internal/integrations/registry"
	"github.com/kosmazlabs/smsforge/internal/platform/app"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
)

var (
	ErrDependencyConstruction       = errors.New("integration gateway: dependency construction failed")
	ErrFakeIntegrationForbidden     = errors.New("integration gateway: fake integration forbidden")
	ErrLiveClientUnavailable        = errors.New("integration gateway: live client unavailable")
	ErrCredentialBackendUnavailable = errors.New("integration gateway: credential backend unavailable")
	ErrKMSBackendUnavailable        = errors.New("integration gateway: KMS backend unavailable")
	ErrEgressPolicyRejected         = errors.New("integration gateway: egress policy rejected")
	ErrAuthorizationUnavailable     = errors.New("integration gateway: tenant authorization unavailable")
	ErrReadiness                    = errors.New("integration gateway: dependency unavailable")
	ErrShutdown                     = errors.New("integration gateway: dependency shutdown failed")
)

type adapterGraph struct {
	adapters      adapterSet
	fakeScenarios map[Integration]string
	live          []Integration
}

// Builder creates the app composition root. Empty Ports are sufficient only
// for local/CI fakes. A production command with empty Ports returns a typed,
// PII-safe error before opening its HTTP listener.
func Builder(ports Ports) app.Builder {
	return builder(ports, os.LookupEnv)
}

func builder(ports Ports, lookup config.LookupEnv) app.Builder {
	return func(ctx context.Context, loaded config.Config, _ *slog.Logger) (app.Dependencies, error) {
		if ctx == nil || lookup == nil {
			return app.Dependencies{}, ErrDependencyConstruction
		}
		runtimeConfig, err := LoadRuntimeConfig(lookup)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependencyConstruction, ErrInvalidRuntimeConfig)
		}
		graph, err := buildAdapterGraph(ctx, loaded, runtimeConfig, ports)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependencyConstruction, err)
		}
		state := &runtimeState{}
		handler, err := NewHandler(HandlerConfig{
			Adapters: graph.adapters, RequestTimeout: runtimeConfig.RequestTimeout,
			MaximumBodyBytes: runtimeConfig.MaximumBodyBytes, MaximumInFlight: runtimeConfig.MaximumInFlight,
			FakeScenarios: graph.fakeScenarios, LiveIntegrations: integrationSet(graph.live),
			Authorizer: ports.Authorizer, State: state,
		})
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependencyConstruction, err)
		}
		runtime := &gatewayRuntime{
			state: state, live: append([]Integration(nil), graph.live...), health: ports.Health,
			readinessTimeout: runtimeConfig.ReadinessTimeout, close: ports.Close,
		}
		return app.Dependencies{
			RuntimeIntegrity: ports.RuntimeIntegrity,
			Handler:          handler,
			Ready:            runtime.Ready,
			Close:            runtime.Close,
		}, nil
	}
}

func buildAdapterGraph(ctx context.Context, loaded config.Config, runtime RuntimeConfig, ports Ports) (adapterGraph, error) {
	if ctx == nil || runtime.FixtureTime.IsZero() {
		return adapterGraph{}, ErrDependencyConstruction
	}
	graph := adapterGraph{fakeScenarios: make(map[Integration]string)}
	modes := map[Integration]string{
		IntegrationIYS: loaded.IYSMode, IntegrationKEP: loaded.KEPMode, IntegrationESign: loaded.ESignMode,
		IntegrationPayment: loaded.PaymentMode, IntegrationInvoice: loaded.InvoiceMode, IntegrationRegistry: loaded.RegistryMode,
	}
	for _, integration := range AllIntegrations() {
		mode := strings.TrimSpace(modes[integration])
		if fakeMode(mode) {
			if loaded.IsProduction() || core.ValidateFakeEnvironment(core.Environment(loaded.Environment)) != nil {
				return adapterGraph{}, ErrFakeIntegrationForbidden
			}
			if err := addFake(&graph, integration, runtime, loaded.Environment); err != nil {
				return adapterGraph{}, err
			}
			continue
		}
		if err := addLive(&graph, integration, mode, loaded, ports); err != nil {
			return adapterGraph{}, err
		}
	}
	if len(graph.live) == 0 {
		return graph, nil
	}
	if ports.Authorizer == nil {
		return adapterGraph{}, ErrAuthorizationUnavailable
	}
	if ports.CredentialBackend == nil {
		return adapterGraph{}, ErrCredentialBackendUnavailable
	}
	if ports.KMSBackend == nil || !approvedReference(loaded.KMSKeyID) || (loaded.IsProduction() && !loaded.EnvelopeEncryption) {
		return adapterGraph{}, ErrKMSBackendUnavailable
	}
	if ports.Health == nil || ports.Close == nil || (loaded.IsProduction() && ports.RuntimeIntegrity == nil) {
		return adapterGraph{}, ErrLiveClientUnavailable
	}
	if preflightCredentials(ctx, runtime.ReadinessTimeout, loaded, ports.CredentialBackend, graph.live) != nil {
		return adapterGraph{}, ErrCredentialBackendUnavailable
	}
	if boundedCall(ctx, runtime.ReadinessTimeout, func(callContext context.Context) error {
		return ports.KMSBackend.ProbeKey(callContext, loaded.KMSKeyID)
	}) != nil {
		return adapterGraph{}, ErrKMSBackendUnavailable
	}
	return graph, nil
}

func preflightCredentials(
	parent context.Context,
	timeout time.Duration,
	loaded config.Config,
	backend CredentialBackend,
	live []Integration,
) error {
	if parent == nil || backend == nil || timeout <= 0 || len(live) == 0 {
		return ErrCredentialBackendUnavailable
	}
	references := make([]string, len(live))
	for index, integration := range live {
		references[index] = credentialReference(loaded, integration)
		if !approvedReference(references[index]) {
			return ErrCredentialBackendUnavailable
		}
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	results := make(chan error, len(references))
	for _, current := range references {
		reference := current
		go func() {
			results <- boundedCall(ctx, timeout, func(callContext context.Context) error {
				return backend.ProbeCredential(callContext, reference)
			})
		}()
	}
	for range references {
		select {
		case err := <-results:
			if err != nil {
				return ErrCredentialBackendUnavailable
			}
		case <-ctx.Done():
			return ErrCredentialBackendUnavailable
		}
	}
	return nil
}

func addFake(graph *adapterGraph, integration Integration, runtime RuntimeConfig, environment string) error {
	if graph == nil {
		return ErrDependencyConstruction
	}
	scenario := runtime.Scenarios[integration]
	configFor := func(name string) core.ScenarioConfig {
		return core.ScenarioConfig{
			Environment: core.Environment(environment), ScenarioID: scenario,
			Clock: core.NewManualClock(runtime.FixtureTime),
			IDs:   core.NewCounterIDSource("integration-gateway:" + name + ":" + scenario),
		}
	}
	var err error
	switch integration {
	case IntegrationIYS:
		var fake *iys.FakeIYS
		fake, err = iys.NewFakeIYS(configFor("iys"))
		if err == nil {
			graph.adapters.iys = newTenantIsolatedIYS(fake)
		}
	case IntegrationKEP:
		graph.adapters.kep, err = kep.NewFakeKEP(configFor("kep"))
	case IntegrationESign:
		graph.adapters.esign, err = esign.NewFakeESign(configFor("esign"))
	case IntegrationPayment:
		graph.adapters.payment, err = payment.NewFakePayment(configFor("payment"))
	case IntegrationInvoice:
		graph.adapters.invoice, err = invoice.NewFakeInvoice(configFor("invoice"))
	case IntegrationRegistry:
		graph.adapters.registry, err = registry.NewFakeRegistry(configFor("registry"))
	default:
		return ErrDependencyConstruction
	}
	if err != nil {
		if errors.Is(err, core.ErrFakeAdapterForbidden) {
			return ErrFakeIntegrationForbidden
		}
		return ErrInvalidRuntimeConfig
	}
	graph.fakeScenarios[integration] = scenario
	return nil
}

func addLive(graph *adapterGraph, integration Integration, mode string, loaded config.Config, ports Ports) error {
	if graph == nil || !adapterAvailable(ports, integration) {
		return ErrLiveClientUnavailable
	}
	binding, exists := ports.LiveBindings[integration]
	if !exists || !strings.EqualFold(strings.TrimSpace(binding.Mode), strings.TrimSpace(mode)) ||
		validateEndpoint(binding.Endpoint, loaded.EgressAllowedHosts) != nil {
		return ErrEgressPolicyRejected
	}
	switch integration {
	case IntegrationIYS:
		graph.adapters.iys = ports.IYS
	case IntegrationKEP:
		graph.adapters.kep = ports.KEP
	case IntegrationESign:
		graph.adapters.esign = ports.ESign
	case IntegrationPayment:
		graph.adapters.payment = ports.Payment
	case IntegrationInvoice:
		graph.adapters.invoice = ports.Invoice
	case IntegrationRegistry:
		graph.adapters.registry = ports.Registry
	default:
		return ErrLiveClientUnavailable
	}
	graph.live = append(graph.live, integration)
	return nil
}

func adapterAvailable(ports Ports, integration Integration) bool {
	switch integration {
	case IntegrationIYS:
		return nonNil(ports.IYS)
	case IntegrationKEP:
		return nonNil(ports.KEP)
	case IntegrationESign:
		return nonNil(ports.ESign)
	case IntegrationPayment:
		return nonNil(ports.Payment)
	case IntegrationInvoice:
		return nonNil(ports.Invoice)
	case IntegrationRegistry:
		return nonNil(ports.Registry)
	default:
		return false
	}
}

func nonNil(value any) bool {
	if value == nil {
		return false
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return !reflected.IsNil()
	default:
		return true
	}
}

func validateEndpoint(endpoint string, allowedHosts []string) error {
	if len(endpoint) < 1 || len(endpoint) > 2048 || strings.TrimSpace(endpoint) != endpoint || strings.ContainsAny(endpoint, "\x00\r\n*?") {
		return ErrEgressPolicyRejected
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Hostname() == "" ||
		parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Opaque != "" || strings.HasSuffix(parsed.Hostname(), ".") {
		return ErrEgressPolicyRejected
	}
	host := strings.ToLower(parsed.Hostname())
	for _, allowed := range allowedHosts {
		candidate := strings.ToLower(strings.TrimSpace(allowed))
		if candidate == host && !strings.ContainsAny(candidate, "*?/") {
			return nil
		}
	}
	return ErrEgressPolicyRejected
}

func approvedReference(reference string) bool {
	if len(reference) < 1 || len(reference) > 2048 || strings.TrimSpace(reference) != reference ||
		strings.ContainsAny(reference, "\x00\r\n*?") {
		return false
	}
	parsed, err := url.Parse(reference)
	return err == nil && (parsed.Scheme == "vault" || parsed.Scheme == "kms") && parsed.User == nil &&
		parsed.RawQuery == "" && parsed.Fragment == "" &&
		(parsed.Host != "" || (parsed.Path != "" && parsed.Path != "/")) && !strings.Contains(parsed.Path, "..")
}

func credentialReference(loaded config.Config, integration Integration) string {
	switch integration {
	case IntegrationIYS:
		return loaded.IYSCredentialRef
	case IntegrationKEP:
		return loaded.KEPCredentialRef
	case IntegrationESign:
		return loaded.ESignCredentialRef
	case IntegrationPayment:
		return loaded.PaymentCredentialRef
	case IntegrationInvoice:
		return loaded.InvoiceCredentialRef
	case IntegrationRegistry:
		return loaded.RegistryCredentialRef
	default:
		return ""
	}
}

func boundedCall(parent context.Context, timeout time.Duration, operation func(context.Context) error) error {
	if parent == nil || operation == nil || timeout <= 0 {
		return ErrReadiness
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		defer func() {
			if recover() != nil {
				result <- ErrReadiness
			}
		}()
		result <- operation(ctx)
	}()
	select {
	case err := <-result:
		return err
	case <-ctx.Done():
		return ErrReadiness
	}
}

func integrationSet(integrations []Integration) map[Integration]bool {
	result := make(map[Integration]bool, len(integrations))
	for _, integration := range integrations {
		result[integration] = true
	}
	return result
}

type runtimeState struct{ closed atomic.Bool }

type gatewayRuntime struct {
	state            *runtimeState
	live             []Integration
	health           LiveHealth
	readinessTimeout time.Duration
	close            func(context.Context) error
	closeOnce        sync.Once
	closeErr         error
}

func (runtime *gatewayRuntime) Ready(ctx context.Context) error {
	if runtime == nil || runtime.state == nil || runtime.state.closed.Load() || ctx == nil || ctx.Err() != nil {
		return ErrReadiness
	}
	if len(runtime.live) == 0 {
		return nil
	}
	if runtime.health == nil {
		return ErrReadiness
	}
	readyContext, cancel := context.WithTimeout(ctx, runtime.readinessTimeout)
	defer cancel()
	results := make(chan error, len(runtime.live))
	for _, integration := range runtime.live {
		current := integration
		go func() {
			results <- boundedCall(readyContext, runtime.readinessTimeout, func(callContext context.Context) error {
				return runtime.health.Check(callContext, current)
			})
		}()
	}
	for range runtime.live {
		select {
		case err := <-results:
			if err != nil {
				return ErrReadiness
			}
		case <-readyContext.Done():
			return ErrReadiness
		}
	}
	return nil
}

func (runtime *gatewayRuntime) Close(ctx context.Context) error {
	if runtime == nil || runtime.state == nil {
		return ErrShutdown
	}
	runtime.closeOnce.Do(func() {
		runtime.state.closed.Store(true)
		if ctx == nil || ctx.Err() != nil {
			runtime.closeErr = ErrShutdown
			return
		}
		if runtime.close != nil && runtime.close(ctx) != nil {
			runtime.closeErr = ErrShutdown
		}
	})
	return runtime.closeErr
}
