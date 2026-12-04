package providergateway

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/provideringest"
)

const mockDeliveryOtherTenant = "a0000000-0000-4000-8000-000000000008"

type mockDeliveryRepository struct {
	mu       sync.Mutex
	outcomes []string
	errs     []error
	commands []provideringest.DeliveryCommand
}

func (repository *mockDeliveryRepository) ApplyDelivery(
	_ context.Context,
	command provideringest.DeliveryCommand,
) (provideringest.ApplyResult, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	index := len(repository.commands)
	repository.commands = append(repository.commands, command)
	if index < len(repository.errs) && repository.errs[index] != nil {
		return provideringest.ApplyResult{}, repository.errs[index]
	}
	outcome := ""
	if index < len(repository.outcomes) {
		outcome = repository.outcomes[index]
	}
	if outcome == "" {
		if index == 0 {
			outcome = provideringest.OutcomeApplied
		} else {
			outcome = provideringest.OutcomeReplay
		}
	}
	return provideringest.ApplyResult{Outcome: outcome, ResourceID: command.EventID}, nil
}

func (*mockDeliveryRepository) ApplyInbound(
	context.Context,
	provideringest.InboundCommand,
) (provideringest.ApplyResult, error) {
	return provideringest.ApplyResult{}, errors.New("unexpected inbound callback")
}

func (repository *mockDeliveryRepository) snapshot() []provideringest.DeliveryCommand {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	return append([]provideringest.DeliveryCommand(nil), repository.commands...)
}

type scriptedMockDeliveryDispatcher struct {
	mu      sync.Mutex
	results []worker.DispatchResult
	errs    []error
	before  func(int, worker.DispatchEvent) error
	calls   int
}

func (dispatcher *scriptedMockDeliveryDispatcher) Dispatch(
	_ context.Context,
	event worker.DispatchEvent,
) (worker.DispatchResult, error) {
	dispatcher.mu.Lock()
	index := dispatcher.calls
	dispatcher.calls++
	var result worker.DispatchResult
	if index < len(dispatcher.results) {
		result = dispatcher.results[index]
	}
	var scriptedErr error
	if index < len(dispatcher.errs) {
		scriptedErr = dispatcher.errs[index]
	}
	before := dispatcher.before
	dispatcher.mu.Unlock()
	if before != nil {
		if err := before(index, event); err != nil {
			return result, err
		}
	}
	return result, scriptedErr
}

func (dispatcher *scriptedMockDeliveryDispatcher) callCount() int {
	dispatcher.mu.Lock()
	defer dispatcher.mu.Unlock()
	return dispatcher.calls
}

type mockDeliveryFixtureOverride struct {
	mu      sync.Mutex
	fixture provider.RawDelivery
	err     error
	calls   int
}

func (source *mockDeliveryFixtureOverride) BuildImmediateDeliveryFixture(provider.ImmediateDeliveryFixtureRequest) (provider.RawDelivery, error) {
	source.mu.Lock()
	defer source.mu.Unlock()
	source.calls++
	return source.fixture, source.err
}

func (source *mockDeliveryFixtureOverride) callCount() int {
	source.mu.Lock()
	defer source.mu.Unlock()
	return source.calls
}

func TestMockDeliveryBridgeReconstructsStableReplayAfterProcessRestartWithoutSubmit(t *testing.T) {
	firstMock, firstClock := newMockDeliveryTestProvider(t, core.EnvironmentLocal)
	repository := &mockDeliveryRepository{
		outcomes: []string{provideringest.OutcomeApplied, provideringest.OutcomeReplay},
	}
	firstService := newMockDeliveryTestService(t, firstMock, repository, firstClock)
	firstDispatcher := &scriptedMockDeliveryDispatcher{
		results: []worker.DispatchResult{{AttemptID: testAttempt, Outcome: mockDeliveryAcceptedDecision, Applied: true}},
		before: func(_ int, event worker.DispatchEvent) error {
			return submitMockDeliveryAttempt(firstMock, event)
		},
	}
	firstBridge := newValidMockDeliveryBridge(t, firstMock, firstDispatcher, firstService, config.EnvironmentLocal)

	event := mockDeliveryEvent()
	first, err := firstBridge.Dispatch(context.Background(), event)
	if err != nil || first.Outcome != mockDeliveryAcceptedDecision {
		t.Fatalf("first=%+v err=%v", first, err)
	}

	replayMock, replayClock := newMockDeliveryTestProvider(t, core.EnvironmentLocal)
	replayService := newMockDeliveryTestService(t, replayMock, repository, replayClock)
	replayDispatcher := &scriptedMockDeliveryDispatcher{
		results: []worker.DispatchResult{{
			AttemptID: testAttempt, Outcome: string(worker.CompletedReplay),
		}},
	}
	replayBridge := newValidMockDeliveryBridge(t, replayMock, replayDispatcher, replayService, config.EnvironmentLocal)
	second, err := replayBridge.Dispatch(context.Background(), event)
	if err != nil || second.Outcome != string(worker.CompletedReplay) {
		t.Fatalf("second=%+v err=%v", second, err)
	}

	commands := repository.snapshot()
	if len(commands) != 2 || commands[0] != commands[1] {
		t.Fatalf("delivery commands are not stable across restart: %#v", commands)
	}
	if commands[0].TenantID != testTenant || commands[0].ProviderID != "mock" ||
		commands[0].CanonicalStatus != "DELIVERED" || commands[0].ProviderEventID == "" ||
		commands[0].ProviderMessageIDNormalized == "" {
		t.Fatalf("delivery command=%+v", commands[0])
	}

	firstRecords := firstMock.Records()
	replayRecords := replayMock.Records()
	if len(firstRecords) != 2 || firstRecords[0].Outcome != string(provider.SubmitAccepted) ||
		firstRecords[0].CallbackCount != 1 {
		t.Fatalf("first records=%+v", firstRecords)
	}
	if len(replayRecords) != 1 || replayRecords[0].Outcome != "normalized" {
		t.Fatalf("replay records=%+v", replayRecords)
	}
	for _, record := range replayRecords {
		if record.Outcome == string(provider.SubmitAccepted) || record.Outcome == "replayed" {
			t.Fatalf("restart replay submitted to provider: %+v", replayRecords)
		}
	}
	if firstDispatcher.callCount() != 1 || replayDispatcher.callCount() != 1 {
		t.Fatalf("dispatches first=%d replay=%d", firstDispatcher.callCount(), replayDispatcher.callCount())
	}
}

func TestMockDeliveryBridgeRetriesDeterministicFixtureAfterApplicationFailure(t *testing.T) {
	mock, clock := newMockDeliveryTestProvider(t, core.EnvironmentLocal)
	repository := &mockDeliveryRepository{
		errs:     []error{errors.New("database unavailable"), nil},
		outcomes: []string{"", provideringest.OutcomeApplied},
	}
	service := newMockDeliveryTestService(t, mock, repository, clock)
	dispatcher := &scriptedMockDeliveryDispatcher{
		results: []worker.DispatchResult{
			{AttemptID: testAttempt, Outcome: mockDeliveryAcceptedDecision, Applied: true},
			{AttemptID: testAttempt, Outcome: string(worker.CompletedReplay)},
		},
		before: func(index int, event worker.DispatchEvent) error {
			if index == 0 {
				return submitMockDeliveryAttempt(mock, event)
			}
			return nil
		},
	}
	bridge := newValidMockDeliveryBridge(t, mock, dispatcher, service, config.EnvironmentLocal)

	if _, err := bridge.Dispatch(context.Background(), mockDeliveryEvent()); !errors.Is(err, ErrMockDeliveryBridge) {
		t.Fatalf("first err=%v", err)
	}
	if _, err := bridge.Dispatch(context.Background(), mockDeliveryEvent()); err != nil {
		t.Fatalf("deterministic replay err=%v", err)
	}
	commands := repository.snapshot()
	records := mock.Records()
	if len(commands) != 2 || commands[0] != commands[1] || len(records) != 3 ||
		records[0].CallbackCount != 1 {
		t.Fatalf("commands=%#v records=%#v", commands, records)
	}
}

func TestMockDeliveryBridgeCreatesNoFixtureWithoutExactAppliedAcceptedDecision(t *testing.T) {
	tests := []struct {
		name    string
		result  worker.DispatchResult
		wantErr bool
	}{
		{name: "rejected", result: worker.DispatchResult{AttemptID: testAttempt, Outcome: "REJECTED", Applied: true}},
		{name: "not applied", result: worker.DispatchResult{AttemptID: testAttempt, Outcome: "not_applied"}},
		{name: "in flight", result: worker.DispatchResult{AttemptID: testAttempt, Outcome: string(worker.InFlightUnknown), Applied: true}},
		{name: "accepted flag mismatch", result: worker.DispatchResult{AttemptID: testAttempt, Outcome: mockDeliveryAcceptedDecision}, wantErr: true},
		{name: "completed replay flag mismatch", result: worker.DispatchResult{AttemptID: testAttempt, Outcome: string(worker.CompletedReplay), Applied: true}, wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mock, clock := newMockDeliveryTestProvider(t, core.EnvironmentLocal)
			repository := &mockDeliveryRepository{}
			service := newMockDeliveryTestService(t, mock, repository, clock)
			dispatcher := &scriptedMockDeliveryDispatcher{results: []worker.DispatchResult{test.result}}
			bridge := newValidMockDeliveryBridge(t, mock, dispatcher, service, config.EnvironmentLocal)

			_, err := bridge.Dispatch(context.Background(), mockDeliveryEvent())
			if (err != nil) != test.wantErr {
				t.Fatalf("err=%v wantErr=%t", err, test.wantErr)
			}
			if len(mock.Records()) != 0 || len(repository.snapshot()) != 0 {
				t.Fatalf("fixture/application occurred: records=%#v commands=%#v", mock.Records(), repository.snapshot())
			}
		})
	}
}

func TestMockDeliveryBridgeFailsClosedWhenAcceptedEffectIsMissing(t *testing.T) {
	mock, clock := newMockDeliveryTestProvider(t, core.EnvironmentLocal)
	repository := &mockDeliveryRepository{}
	service := newMockDeliveryTestService(t, mock, repository, clock)
	dispatcher := &scriptedMockDeliveryDispatcher{results: []worker.DispatchResult{{AttemptID: testAttempt, Outcome: mockDeliveryAcceptedDecision, Applied: true}}}
	bridge := newValidMockDeliveryBridge(t, mock, dispatcher, service, config.EnvironmentLocal)

	if _, err := bridge.Dispatch(context.Background(), mockDeliveryEvent()); !errors.Is(err, ErrMockDeliveryBridge) {
		t.Fatalf("err=%v", err)
	}
	if len(repository.snapshot()) != 0 || len(mock.Records()) != 0 {
		t.Fatalf("commands=%#v records=%#v", repository.snapshot(), mock.Records())
	}
}

func TestMockDeliveryBridgeRejectsFixtureTenantProviderAndAttemptMismatch(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*provider.RawDelivery)
	}{
		{name: "tenant", mutate: func(raw *provider.RawDelivery) { raw.Meta.TenantID = mockDeliveryOtherTenant }},
		{name: "provider", mutate: func(raw *provider.RawDelivery) { raw.ProviderID = "other" }},
		{name: "attempt", mutate: func(raw *provider.RawDelivery) { raw.Meta.AggregateID = testEvent }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mock, clock := newMockDeliveryTestProvider(t, core.EnvironmentLocal)
			repository := &mockDeliveryRepository{}
			service := newMockDeliveryTestService(t, mock, repository, clock)
			dispatcher := &scriptedMockDeliveryDispatcher{results: []worker.DispatchResult{{
				AttemptID: testAttempt, Outcome: mockDeliveryAcceptedDecision, Applied: true,
			}}}
			bridge := newValidMockDeliveryBridge(t, mock, dispatcher, service, config.EnvironmentLocal)
			raw := validMockDeliveryRaw()
			test.mutate(&raw)
			source := &mockDeliveryFixtureOverride{fixture: raw}
			bridge.fixtures = source

			if _, err := bridge.Dispatch(context.Background(), mockDeliveryEvent()); !errors.Is(err, ErrMockDeliveryBridge) {
				t.Fatalf("err=%v", err)
			}
			if source.callCount() != 1 || len(repository.snapshot()) != 0 {
				t.Fatalf("fixture calls=%d commands=%#v", source.callCount(), repository.snapshot())
			}
		})
	}
}

func TestMockDeliveryBridgeRejectsEmptyAndErroredAcceptedFixtures(t *testing.T) {
	tests := []struct {
		name    string
		fixture provider.RawDelivery
		err     error
	}{
		{name: "empty"},
		{name: "error", err: errors.New("fixture unavailable")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mock, clock := newMockDeliveryTestProvider(t, core.EnvironmentLocal)
			repository := &mockDeliveryRepository{}
			service := newMockDeliveryTestService(t, mock, repository, clock)
			dispatcher := &scriptedMockDeliveryDispatcher{results: []worker.DispatchResult{{
				AttemptID: testAttempt, Outcome: mockDeliveryAcceptedDecision, Applied: true,
			}}}
			bridge := newValidMockDeliveryBridge(t, mock, dispatcher, service, config.EnvironmentLocal)
			source := &mockDeliveryFixtureOverride{fixture: test.fixture, err: test.err}
			bridge.fixtures = source

			if _, err := bridge.Dispatch(context.Background(), mockDeliveryEvent()); !errors.Is(err, ErrMockDeliveryBridge) {
				t.Fatalf("err=%v", err)
			}
			if source.callCount() != 1 || len(repository.snapshot()) != 0 {
				t.Fatalf("fixture calls=%d commands=%#v", source.callCount(), repository.snapshot())
			}
		})
	}
}

func TestMockDeliveryBridgeOnlyAcceptsAppliedOrReplayIngestOutcomes(t *testing.T) {
	tests := []struct {
		name    string
		outcome string
		err     error
	}{
		{name: "unmatched", outcome: provideringest.OutcomeUnmatched},
		{name: "stale", outcome: provideringest.OutcomeStale},
		{name: "invalid outcome", outcome: "invalid"},
		{name: "application error", err: errors.New("application unavailable")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mock, clock := newMockDeliveryTestProvider(t, core.EnvironmentLocal)
			repository := &mockDeliveryRepository{outcomes: []string{test.outcome}, errs: []error{test.err}}
			service := newMockDeliveryTestService(t, mock, repository, clock)
			dispatcher := &scriptedMockDeliveryDispatcher{
				results: []worker.DispatchResult{{
					AttemptID: testAttempt, Outcome: mockDeliveryAcceptedDecision, Applied: true,
				}},
				before: func(_ int, event worker.DispatchEvent) error {
					return submitMockDeliveryAttempt(mock, event)
				},
			}
			bridge := newValidMockDeliveryBridge(t, mock, dispatcher, service, config.EnvironmentLocal)

			if _, err := bridge.Dispatch(context.Background(), mockDeliveryEvent()); !errors.Is(err, ErrMockDeliveryBridge) {
				t.Fatalf("err=%v", err)
			}
			if len(repository.snapshot()) != 1 {
				t.Fatalf("commands=%#v", repository.snapshot())
			}
		})
	}
}

func TestMockDeliveryBridgeApplicationFailurePreventsHandlerAcknowledgement(t *testing.T) {
	mock, clock := newMockDeliveryTestProvider(t, core.EnvironmentLocal)
	repository := &mockDeliveryRepository{outcomes: []string{provideringest.OutcomeUnmatched}}
	service := newMockDeliveryTestService(t, mock, repository, clock)
	dispatcher := &scriptedMockDeliveryDispatcher{
		results: []worker.DispatchResult{{
			AttemptID: testAttempt, Outcome: mockDeliveryAcceptedDecision, Applied: true,
		}},
		before: func(_ int, event worker.DispatchEvent) error {
			return submitMockDeliveryAttempt(mock, event)
		},
	}
	bridge := newValidMockDeliveryBridge(t, mock, dispatcher, service, config.EnvironmentLocal)
	handler, err := NewDispatchHandler(
		testDeployment, "mock", testActor, bridge, &captureDeadLetters{}, fixedClock{handlerNow},
	)
	if err != nil {
		t.Fatal(err)
	}

	err = handler.HandleMessage(context.Background(), dispatchMessage(t, DispatchTopic, envelope("transactional", "mock")))
	if !errors.Is(err, ErrDispatchUnavailable) || len(repository.snapshot()) != 1 {
		t.Fatalf("handler err=%v commands=%#v", err, repository.snapshot())
	}
}

func TestMockDeliveryBridgeConstructionIsStrictlyLocalCIPrimaryImmediateDLR(t *testing.T) {
	mock, clock := newMockDeliveryTestProvider(t, core.EnvironmentLocal)
	repository := &mockDeliveryRepository{}
	service := newMockDeliveryTestService(t, mock, repository, clock)
	dispatcher := &scriptedMockDeliveryDispatcher{}
	validLoaded := config.Config{
		Environment:  config.EnvironmentLocal,
		SiteRole:     config.SiteRolePrimary,
		DeploymentID: testDeployment,
	}
	validRuntime := RuntimeConfig{
		Mode: ModeMock, ProviderID: "mock", ActorID: testActor,
		MockScenario: provider.ScenarioImmediateDelivered, SupportsDLR: true,
	}

	tests := []struct {
		name    string
		loaded  config.Config
		runtime RuntimeConfig
		want    bool
	}{
		{name: "local primary", loaded: validLoaded, runtime: validRuntime, want: true},
		{name: "ci primary", loaded: config.Config{Environment: config.EnvironmentCI, SiteRole: config.SiteRolePrimary, DeploymentID: testDeployment}, runtime: validRuntime, want: true},
		{name: "staging", loaded: config.Config{Environment: config.EnvironmentStaging, SiteRole: config.SiteRolePrimary, DeploymentID: testDeployment}, runtime: validRuntime},
		{name: "production", loaded: config.Config{Environment: config.EnvironmentProductionPrimary, SiteRole: config.SiteRolePrimary, DeploymentID: testDeployment}, runtime: validRuntime},
		{name: "production standby", loaded: config.Config{Environment: config.EnvironmentProductionDR, SiteRole: config.SiteRoleWarmStandby, DeploymentID: testDeployment}, runtime: validRuntime},
		{name: "local warm standby", loaded: config.Config{Environment: config.EnvironmentLocal, SiteRole: config.SiteRoleWarmStandby, DeploymentID: testDeployment}, runtime: validRuntime},
		{name: "restore", loaded: config.Config{Environment: config.EnvironmentRestore, SiteRole: config.SiteRoleRestore, DeploymentID: testDeployment}, runtime: validRuntime},
		{name: "real provider mode", loaded: validLoaded, runtime: func() RuntimeConfig { value := validRuntime; value.Mode = ModeTelnyxREST; return value }()},
		{name: "dlr unsupported", loaded: validLoaded, runtime: func() RuntimeConfig { value := validRuntime; value.SupportsDLR = false; return value }()},
		{name: "different scenario", loaded: validLoaded, runtime: func() RuntimeConfig {
			value := validRuntime
			value.MockScenario = provider.ScenarioDelayedDLR
			return value
		}()},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			bridge, err := newMockDeliveryBridge(test.loaded, test.runtime, mock, dispatcher, service)
			if test.want {
				if err != nil || bridge == nil || !mockDeliveryBridgeActive(test.loaded, test.runtime) ||
					!callbacksActive(test.loaded, test.runtime) {
					t.Fatalf("bridge=%T active=%t callbacks=%t err=%v", bridge,
						mockDeliveryBridgeActive(test.loaded, test.runtime), callbacksActive(test.loaded, test.runtime), err)
				}
				return
			}
			if !errors.Is(err, ErrMockDeliveryBridge) || bridge != nil || mockDeliveryBridgeActive(test.loaded, test.runtime) {
				t.Fatalf("bridge=%T active=%t err=%v", bridge, mockDeliveryBridgeActive(test.loaded, test.runtime), err)
			}
		})
	}

	if bridge, err := newMockDeliveryBridge(validLoaded, validRuntime, nil, dispatcher, service); bridge != nil ||
		!errors.Is(err, ErrMockDeliveryBridge) {
		t.Fatalf("nil mock bridge=%T err=%v", bridge, err)
	}
}

func TestMockDeliveryBridgeRejectsEventAndDurableResultScopeMismatch(t *testing.T) {
	tests := []struct {
		name      string
		event     worker.DispatchEvent
		result    worker.DispatchResult
		wantCalls int
	}{
		{name: "deployment", event: func() worker.DispatchEvent {
			value := mockDeliveryEvent()
			value.DeploymentID = testEvent
			return value
		}(), result: worker.DispatchResult{AttemptID: testAttempt}, wantCalls: 0},
		{name: "tenant", event: func() worker.DispatchEvent { value := mockDeliveryEvent(); value.TenantID = "invalid"; return value }(), result: worker.DispatchResult{AttemptID: testAttempt}, wantCalls: 0},
		{name: "provider", event: func() worker.DispatchEvent { value := mockDeliveryEvent(); value.ProviderID = "other"; return value }(), result: worker.DispatchResult{AttemptID: testAttempt}, wantCalls: 0},
		{name: "attempt", event: func() worker.DispatchEvent { value := mockDeliveryEvent(); value.AttemptID = "invalid"; return value }(), result: worker.DispatchResult{AttemptID: testAttempt}, wantCalls: 0},
		{name: "correlation", event: func() worker.DispatchEvent {
			value := mockDeliveryEvent()
			value.CorrelationID = "invalid"
			return value
		}(), result: worker.DispatchResult{AttemptID: testAttempt}, wantCalls: 0},
		{name: "result attempt", event: mockDeliveryEvent(), result: worker.DispatchResult{AttemptID: testEvent, Outcome: mockDeliveryAcceptedDecision, Applied: true}, wantCalls: 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mock, clock := newMockDeliveryTestProvider(t, core.EnvironmentLocal)
			repository := &mockDeliveryRepository{}
			service := newMockDeliveryTestService(t, mock, repository, clock)
			dispatcher := &scriptedMockDeliveryDispatcher{results: []worker.DispatchResult{test.result}}
			bridge := newValidMockDeliveryBridge(t, mock, dispatcher, service, config.EnvironmentLocal)

			if _, err := bridge.Dispatch(context.Background(), test.event); !errors.Is(err, ErrMockDeliveryBridge) {
				t.Fatalf("err=%v", err)
			}
			if dispatcher.callCount() != test.wantCalls || len(repository.snapshot()) != 0 {
				t.Fatalf("dispatches=%d commands=%#v", dispatcher.callCount(), repository.snapshot())
			}
		})
	}
}

type mockDeliveryClaimRepository struct {
	decision    worker.ClaimDecision
	corruptHash bool
}

func (repository *mockDeliveryClaimRepository) ClaimAttempt(
	_ context.Context,
	event worker.DispatchEvent,
) (worker.ClaimResult, error) {
	hash := worker.DispatchClaimHash(event)
	if repository.corruptHash {
		hash[0] ^= 0xff
	}
	return worker.ClaimResult{
		Decision: repository.decision, ClaimHash: hash,
	}, nil
}

func (*mockDeliveryClaimRepository) StoreOutcome(
	context.Context,
	worker.OutcomeCommand,
) (string, error) {
	return "", errors.New("unexpected dispatch outcome store")
}

type mockDeliveryIDs struct{}

func (mockDeliveryIDs) NewID() (string, error) {
	return testEvent, nil
}

func TestMockDeliveryBridgePreservesCompletedReplayClaimHashAndConflictGuards(t *testing.T) {
	tests := []struct {
		name        string
		decision    worker.ClaimDecision
		corruptHash bool
		wantErr     error
		wantOutcome string
	}{
		{name: "completed replay corrupt hash", decision: worker.CompletedReplay, corruptHash: true, wantErr: worker.ErrUnavailable},
		{name: "conflicting replay", decision: worker.ConflictingReplay, wantErr: worker.ErrDispatchConflict, wantOutcome: string(worker.ConflictingReplay)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mock, clock := newMockDeliveryTestProvider(t, core.EnvironmentLocal)
			repository := &mockDeliveryRepository{}
			service := newMockDeliveryTestService(t, mock, repository, clock)
			claimRepository := &mockDeliveryClaimRepository{decision: test.decision, corruptHash: test.corruptHash}
			dispatcher, err := worker.NewDispatcher(
				testDeployment, mock, claimRepository, mockDeliveryIDs{}, fixedClock{handlerNow},
			)
			if err != nil {
				t.Fatal(err)
			}
			bridge := newValidMockDeliveryBridge(t, mock, dispatcher, service, config.EnvironmentLocal)

			result, err := bridge.Dispatch(context.Background(), mockDeliveryEvent())
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("result=%+v err=%v want=%v", result, err, test.wantErr)
			}
			if result.Outcome != test.wantOutcome {
				t.Fatalf("outcome=%q want=%q", result.Outcome, test.wantOutcome)
			}
			if len(mock.Records()) != 0 || len(repository.snapshot()) != 0 {
				t.Fatalf("provider records=%#v delivery commands=%#v", mock.Records(), repository.snapshot())
			}
		})
	}
}

func newMockDeliveryTestProvider(
	t *testing.T,
	environment core.Environment,
) (*provider.MockProvider, *core.ManualClock) {
	t.Helper()
	clock := core.NewManualClock(handlerNow)
	mock, err := provider.NewMockProvider(provider.MockConfig{
		Scenario: core.ScenarioConfig{
			Environment: environment, ScenarioID: provider.ScenarioImmediateDelivered,
			Clock: clock, IDs: core.NewCounterIDSource("mock-delivery-bridge-test"),
		},
		CurrentDeploymentEpoch: 1,
		Capabilities:           provider.Capabilities{SupportsDLR: true},
		CredentialState:        provider.CredentialValid,
	})
	if err != nil {
		t.Fatal(err)
	}
	return mock, clock
}

func newMockDeliveryTestService(
	t *testing.T,
	mock *provider.MockProvider,
	repository provideringest.Repository,
	clock provideringest.Clock,
) *provideringest.Service {
	t.Helper()
	service, err := provideringest.NewService(testDeployment, "mock", mock, repository, clock)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func newValidMockDeliveryBridge(
	t *testing.T,
	mock *provider.MockProvider,
	dispatcher dispatchPort,
	service *provideringest.Service,
	environment string,
) *mockDeliveryBridge {
	t.Helper()
	bridge, err := newMockDeliveryBridge(
		config.Config{Environment: environment, SiteRole: config.SiteRolePrimary, DeploymentID: testDeployment},
		RuntimeConfig{
			Mode: ModeMock, ProviderID: "mock", ActorID: testActor,
			MockScenario: provider.ScenarioImmediateDelivered, SupportsDLR: true,
		},
		mock, dispatcher, service,
	)
	if err != nil {
		t.Fatal(err)
	}
	return bridge
}

func mockDeliveryEvent() worker.DispatchEvent {
	requestHash := sha256.Sum256([]byte("mock-delivery-request"))
	return worker.DispatchEvent{
		EventID: testEvent, DeploymentID: testDeployment, TenantID: testTenant,
		MessageID: testMessage, AttemptID: testAttempt, AttemptNumber: 1,
		RouteID: "route-mock", ProviderID: "mock", MessageClass: "transactional",
		DuplicatePolicy: string(provider.PreferNoDuplicate), RequestHash: requestHash,
		DeploymentEpoch: 1, CorrelationID: testCorrelation, ReadyAt: handlerNow,
	}
}

func submitMockDeliveryAttempt(mock *provider.MockProvider, event worker.DispatchEvent) error {
	_, err := mock.Submit(context.Background(), provider.DispatchAttempt{
		Meta: core.RequestMeta{
			TenantID: event.TenantID, AggregateID: event.MessageID,
			IdempotencyKey: event.AttemptID,
			RequestHash:    core.HashCanonical(event.DeploymentID, event.TenantID, event.AttemptID),
		},
		DeploymentID: event.DeploymentID, DeploymentEpoch: 1,
		MessageID: event.MessageID, AttemptID: event.AttemptID,
		RouteID: "route-mock", ProviderID: event.ProviderID,
		DuplicatePolicy: provider.PreferNoDuplicate,
	})
	return err
}

func validMockDeliveryRaw() provider.RawDelivery {
	return provider.RawDelivery{
		Meta: core.RequestMeta{
			TenantID: testTenant, AggregateID: testAttempt,
			RequestHash: core.HashCanonical(testAttempt, "DELIVRD"),
		},
		EventID: "dlr_fixture_stable", ProviderID: "mock",
		ProviderMessageIDRaw: "12345", RawStatus: "DELIVRD",
		ProviderOccurredAt: handlerNow.Add(time.Second),
		ReceivedAt:         handlerNow.Add(time.Second),
		EvidenceRef:        "evidence://mock/stable-fixture",
	}
}

func validMockDeliveryCallback(eventID string) provideringest.DeliveryCallback {
	return provideringest.DeliveryCallback{
		ProviderEventID: eventID, ProviderMessageIDRaw: "12345", RawStatus: "DELIVRD",
		ProviderOccurredAt: handlerNow.Add(time.Second), ReceivedAt: handlerNow.Add(time.Second),
		EvidenceRef: "evidence://mock/stable-fixture",
	}
}
