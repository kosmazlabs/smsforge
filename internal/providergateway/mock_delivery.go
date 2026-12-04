package providergateway

import (
	"context"
	"errors"

	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/provideringest"
)

var ErrMockDeliveryBridge = errors.New("provider gateway: mock delivery bridge unavailable")

const mockDeliveryAcceptedDecision = "ACCEPTED"

type mockDeliveryFixtureSource interface {
	BuildImmediateDeliveryFixture(provider.ImmediateDeliveryFixtureRequest) (provider.RawDelivery, error)
}

type mockDeliveryFixture struct {
	tenantID   string
	providerID string
	attemptID  string
	callback   provideringest.DeliveryCallback
}

// mockDeliveryBridge synchronously applies the local immediate-delivery fixture
// after the submit decision is durable and before the broker handler can return.
// The fixture is derived only from durable dispatch identity, so an exact
// completed replay remains stable after a process restart without resubmitting.
type mockDeliveryBridge struct {
	dispatcher   dispatchPort
	fixtures     mockDeliveryFixtureSource
	service      *provideringest.Service
	deploymentID string
	actorID      string
	providerID   string
}

func mockDeliveryBridgeActive(loaded config.Config, runtime RuntimeConfig) bool {
	return localFixtureEnvironment(loaded.Environment) &&
		loaded.SiteRole == config.SiteRolePrimary &&
		runtime.Mode == ModeMock &&
		runtime.SupportsDLR &&
		runtime.MockScenario == provider.ScenarioImmediateDelivered
}

func newMockDeliveryBridge(
	loaded config.Config,
	runtime RuntimeConfig,
	mock *provider.MockProvider,
	dispatcher dispatchPort,
	service *provideringest.Service,
) (*mockDeliveryBridge, error) {
	if !mockDeliveryBridgeActive(loaded, runtime) || mock == nil || dispatcher == nil || service == nil ||
		!validUUID(loaded.DeploymentID) || !validUUID(runtime.ActorID) || !safeIdentifier(runtime.ProviderID, 128) {
		return nil, ErrMockDeliveryBridge
	}
	return &mockDeliveryBridge{
		dispatcher: dispatcher, fixtures: mock, service: service,
		deploymentID: loaded.DeploymentID, actorID: runtime.ActorID, providerID: runtime.ProviderID,
	}, nil
}

func (bridge *mockDeliveryBridge) Dispatch(ctx context.Context, event worker.DispatchEvent) (worker.DispatchResult, error) {
	if bridge == nil || bridge.dispatcher == nil || bridge.fixtures == nil || bridge.service == nil ||
		ctx == nil || ctx.Err() != nil || !validUUID(event.TenantID) || !validUUID(event.AttemptID) ||
		!validUUID(event.CorrelationID) || event.ReadyAt.IsZero() ||
		event.DeploymentID != bridge.deploymentID || event.ProviderID != bridge.providerID {
		return worker.DispatchResult{}, ErrMockDeliveryBridge
	}

	result, err := bridge.dispatcher.Dispatch(ctx, event)
	if err != nil {
		return result, err
	}
	if result.AttemptID != event.AttemptID {
		return result, ErrMockDeliveryBridge
	}

	var fixture mockDeliveryFixture
	switch result.Outcome {
	case mockDeliveryAcceptedDecision:
		if !result.Applied {
			return result, ErrMockDeliveryBridge
		}
	case string(worker.CompletedReplay):
		if result.Applied {
			return result, ErrMockDeliveryBridge
		}
	default:
		return result, nil
	}
	fixture, err = bridge.fixtureForEvent(event, result.Outcome == mockDeliveryAcceptedDecision)
	if err != nil {
		return result, ErrMockDeliveryBridge
	}

	scoped, err := provideringest.WithRequestScope(ctx, provideringest.RequestScope{
		TenantID: fixture.tenantID, ActorID: bridge.actorID, RequestID: event.CorrelationID,
	})
	if err != nil {
		return result, ErrMockDeliveryBridge
	}
	applied, err := bridge.service.ApplyDelivery(scoped, provideringest.Principal{
		TenantID: fixture.tenantID, ProviderID: fixture.providerID,
	}, fixture.callback)
	if err != nil || (applied.Outcome != provideringest.OutcomeApplied && applied.Outcome != provideringest.OutcomeReplay) {
		return result, ErrMockDeliveryBridge
	}
	return result, nil
}

func (bridge *mockDeliveryBridge) fixtureForEvent(
	event worker.DispatchEvent,
	recordCallback bool,
) (mockDeliveryFixture, error) {
	raw, err := bridge.fixtures.BuildImmediateDeliveryFixture(provider.ImmediateDeliveryFixtureRequest{
		TenantID: event.TenantID, AttemptID: event.AttemptID, ReadyAt: event.ReadyAt,
		RecordCallback: recordCallback,
	})
	if err != nil {
		return mockDeliveryFixture{}, ErrMockDeliveryBridge
	}
	fixture := mockDeliveryFixture{
		tenantID: raw.Meta.TenantID, providerID: raw.ProviderID, attemptID: raw.Meta.AggregateID,
		callback: provideringest.DeliveryCallback{
			ProviderEventID: raw.EventID, ProviderMessageIDRaw: raw.ProviderMessageIDRaw,
			RawStatus: raw.RawStatus, ProviderOccurredAt: raw.ProviderOccurredAt,
			ReceivedAt: raw.ReceivedAt, EvidenceRef: raw.EvidenceRef,
		},
	}
	if !bridge.validFixture(event, fixture) {
		return mockDeliveryFixture{}, ErrMockDeliveryBridge
	}
	return fixture, nil
}

func (bridge *mockDeliveryBridge) validFixture(event worker.DispatchEvent, fixture mockDeliveryFixture) bool {
	return fixture.tenantID == event.TenantID && fixture.providerID == bridge.providerID &&
		fixture.providerID == event.ProviderID && fixture.attemptID == event.AttemptID &&
		fixture.callback.RawStatus == "DELIVRD"
}

var _ dispatchPort = (*mockDeliveryBridge)(nil)
