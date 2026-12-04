package worker

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	providerport "github.com/kosmazlabs/smsforge/internal/integrations/provider"
	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
)

type dispatcherAuthority struct{ snapshot fencing.Snapshot }

func (authority dispatcherAuthority) Current(context.Context) (fencing.Snapshot, error) {
	return authority.snapshot, nil
}

type dispatcherProvider struct {
	mu         sync.Mutex
	submitFunc func(context.Context, providerport.DispatchAttempt) (providerport.SubmitResult, error)
	submits    int
	last       providerport.DispatchAttempt
}

func (provider *dispatcherProvider) Quote(context.Context, providerport.QuoteRequest) (providerport.QuoteResult, error) {
	return providerport.QuoteResult{}, nil
}
func (provider *dispatcherProvider) Submit(ctx context.Context, attempt providerport.DispatchAttempt) (providerport.SubmitResult, error) {
	provider.mu.Lock()
	provider.submits++
	provider.last = attempt
	submit := provider.submitFunc
	provider.mu.Unlock()
	if submit == nil {
		return providerport.SubmitResult{Outcome: providerport.SubmitAccepted, ProviderMessageIDRaw: "42", ProviderMessageIDNormalized: "42"}, nil
	}
	return submit(ctx, attempt)
}
func (provider *dispatcherProvider) Health(context.Context, providerport.HealthRequest) (providerport.Health, error) {
	return providerport.Health{}, nil
}
func (provider *dispatcherProvider) Capabilities(context.Context, providerport.CapabilitiesRequest) (providerport.Capabilities, error) {
	return providerport.Capabilities{}, nil
}
func (provider *dispatcherProvider) ParseDeliveryReport(context.Context, providerport.RawDelivery) (providerport.NormalizedDelivery, error) {
	return providerport.NormalizedDelivery{}, nil
}
func (provider *dispatcherProvider) ParseInbound(context.Context, providerport.RawInbound) (providerport.NormalizedInbound, error) {
	return providerport.NormalizedInbound{}, nil
}
func (provider *dispatcherProvider) submitCount() int {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	return provider.submits
}

type dispatcherRepository struct {
	mu          sync.Mutex
	work        DispatchRecord
	decisions   []ClaimDecision
	claimHook   func()
	storeResult string
	sequence    []string
	events      []DispatchEvent
	outcomes    []OutcomeCommand
	storeCtxErr error
	corruptHash bool
}

func (repository *dispatcherRepository) ClaimAttempt(_ context.Context, event DispatchEvent) (ClaimResult, error) {
	repository.mu.Lock()
	repository.sequence = append(repository.sequence, "claim")
	repository.events = append(repository.events, event)
	decision := Claimed
	if len(repository.decisions) > 0 {
		decision = repository.decisions[0]
		if len(repository.decisions) > 1 {
			repository.decisions = repository.decisions[1:]
		}
	}
	hook := repository.claimHook
	result := ClaimResult{Decision: decision, Work: repository.work, ClaimHash: DispatchClaimHash(event)}
	if repository.corruptHash {
		result.ClaimHash[0] ^= 0xff
	}
	repository.mu.Unlock()
	if hook != nil {
		hook()
	}
	return result, nil
}

func (repository *dispatcherRepository) StoreOutcome(ctx context.Context, command OutcomeCommand) (string, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.sequence = append(repository.sequence, "store")
	repository.outcomes = append(repository.outcomes, command)
	repository.storeCtxErr = ctx.Err()
	return repository.storeResult, nil
}

func dispatchWork() DispatchRecord {
	destination := sha256.Sum256([]byte("destination-token"))
	request := sha256.Sum256([]byte("provider-request"))
	return DispatchRecord{
		TenantID:                serviceTenant,
		MessageID:               "a2000000-0000-4000-8000-000000000001",
		MessageClass:            "commercial",
		DestinationToken:        destination[:],
		EncryptedDestinationRef: "enc://phase3/destination/ref",
		EncryptedBodyRef:        "enc://phase3/body/ref",
		Encoding:                "gsm7",
		EncodedUnits:            10,
		DuplicatePolicy:         "prefer_no_duplicate",
		RouteID:                 "route-primary",
		ProviderID:              "provider-a",
		RequestHash:             request,
		DeploymentEpoch:         7,
	}
}

func dispatchEvent() DispatchEvent {
	work := dispatchWork()
	return DispatchEvent{
		EventID:         "a2000000-0000-4000-8000-000000000101",
		DeploymentID:    serviceDeployment,
		TenantID:        work.TenantID,
		MessageID:       work.MessageID,
		AttemptID:       "a2000000-0000-4000-8000-000000000011",
		AttemptNumber:   1,
		RouteID:         work.RouteID,
		ProviderID:      work.ProviderID,
		MessageClass:    work.MessageClass,
		DuplicatePolicy: work.DuplicatePolicy,
		RequestHash:     work.RequestHash,
		DeploymentEpoch: work.DeploymentEpoch,
		CorrelationID:   serviceRequest,
		ReadyAt:         serviceTestNow.Add(-time.Second),
	}
}

func newDispatcherRepository() *dispatcherRepository {
	return &dispatcherRepository{work: dispatchWork(), decisions: []ClaimDecision{Claimed}, storeResult: "ACCEPTED"}
}

func TestDispatcherStaleEpochCreatesNoProviderIOAndDurablyCompletesEvent(t *testing.T) {
	t.Parallel()
	now := serviceTestNow
	transport := &dispatcherProvider{}
	guard, err := fencing.NewGuard(dispatcherAuthority{snapshot: fencing.Snapshot{
		DeploymentID: serviceDeployment, ActiveSiteID: "tr-primary-1", Epoch: 8,
		Stage: fencing.StageProviderCanary, ObservedAt: now.Add(-time.Second), ValidUntil: now.Add(time.Second),
	}}, fencing.Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	fenced, err := providerport.NewFencedAdapter(transport, guard, "tr-primary-1")
	if err != nil {
		t.Fatal(err)
	}
	repository := newDispatcherRepository()
	repository.storeResult = "AMBIGUOUS"
	dispatcher, err := NewDispatcher(serviceDeployment, fenced, repository, &sequenceIDs{}, fixedClock{now})
	if err != nil {
		t.Fatal(err)
	}

	result, err := dispatcher.Dispatch(context.Background(), dispatchEvent())
	if err != nil || result.Outcome != "AMBIGUOUS" || transport.submitCount() != 0 {
		t.Fatalf("result=%+v err=%v provider submits=%d", result, err, transport.submitCount())
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if len(repository.sequence) != 2 || repository.sequence[0] != "claim" || repository.sequence[1] != "store" {
		t.Fatalf("durability order=%v", repository.sequence)
	}
	outcome := repository.outcomes[0]
	if outcome.EventID != dispatchEvent().EventID || outcome.AttemptID != dispatchEvent().AttemptID ||
		outcome.Outcome != "unknown" || outcome.CanonicalError == nil || *outcome.CanonicalError != "DEPLOYMENT_EPOCH_REJECTED" ||
		outcome.ReconciliationID == nil || *outcome.ReconciliationID != dispatchEvent().EventID || repository.storeCtxErr != nil {
		t.Fatalf("outcome=%+v storeCtxErr=%v", outcome, repository.storeCtxErr)
	}
}

func TestDispatcherProviderWriteBeforeResponseIsStoredOnceAndReplayDoesNoIO(t *testing.T) {
	t.Parallel()
	transport := &dispatcherProvider{submitFunc: func(context.Context, providerport.DispatchAttempt) (providerport.SubmitResult, error) {
		err := core.NewAdapterError(core.CodeOutcomeUnknown, core.ErrorAmbiguous)
		err.Committed = true
		return providerport.SubmitResult{Outcome: providerport.SubmitUnknown}, err
	}}
	repository := newDispatcherRepository()
	repository.storeResult = "AMBIGUOUS"
	dispatcher, _ := NewDispatcher(serviceDeployment, transport, repository, &sequenceIDs{}, fixedClock{serviceTestNow})

	first, err := dispatcher.Dispatch(context.Background(), dispatchEvent())
	if err != nil || first.Outcome != "AMBIGUOUS" || transport.submitCount() != 1 {
		t.Fatalf("first=%+v err=%v submits=%d", first, err, transport.submitCount())
	}
	repository.mu.Lock()
	var stored OutcomeCommand
	storedCount := len(repository.outcomes)
	if storedCount == 1 {
		stored = repository.outcomes[0]
	}
	repository.decisions = []ClaimDecision{CompletedReplay}
	repository.mu.Unlock()
	if storedCount != 1 || stored.Outcome != string(providerport.SubmitUnknown) ||
		stored.CanonicalError == nil || *stored.CanonicalError != "INTEGRATION_OUTCOME_UNKNOWN" {
		t.Fatalf("stored outcome count=%d outcome=%+v", storedCount, stored)
	}
	second, err := dispatcher.Dispatch(context.Background(), dispatchEvent())
	if err != nil || second.Outcome != string(CompletedReplay) || transport.submitCount() != 1 {
		t.Fatalf("replay=%+v err=%v submits=%d", second, err, transport.submitCount())
	}
}

func TestDispatcherOriginalWorkerCommitsWhenReplayAlreadyMovedAttemptToUnknown(t *testing.T) {
	t.Parallel()
	transport := &dispatcherProvider{}
	repository := newDispatcherRepository()
	// A concurrent broker delivery observed SUBMITTING and atomically moved the
	// durable attempt to AMBIGUOUS while this worker was inside provider I/O.
	repository.storeResult = "not_applied"
	dispatcher, _ := NewDispatcher(serviceDeployment, transport, repository, &sequenceIDs{}, fixedClock{serviceTestNow})

	result, err := dispatcher.Dispatch(context.Background(), dispatchEvent())
	if err != nil || result.Outcome != "not_applied" || result.Applied || transport.submitCount() != 1 {
		t.Fatalf("result=%+v err=%v submits=%d", result, err, transport.submitCount())
	}
}

func TestDispatcherCrashBeforeProviderReplayBecomesUnknownWithoutIO(t *testing.T) {
	t.Parallel()
	transport := &dispatcherProvider{}
	repository := newDispatcherRepository()
	repository.decisions = []ClaimDecision{InFlightUnknown}
	dispatcher, _ := NewDispatcher(serviceDeployment, transport, repository, &sequenceIDs{}, fixedClock{serviceTestNow})
	result, err := dispatcher.Dispatch(context.Background(), dispatchEvent())
	if err != nil || result.Outcome != string(InFlightUnknown) || !result.Applied || transport.submitCount() != 0 {
		t.Fatalf("result=%+v err=%v submits=%d", result, err, transport.submitCount())
	}
	if len(repository.outcomes) != 0 {
		t.Fatal("replay decision unexpectedly wrote a second outcome")
	}
}

func TestDispatcherOutcomeCommitBeforeBrokerCommitIsSideEffectFree(t *testing.T) {
	t.Parallel()
	transport := &dispatcherProvider{}
	repository := newDispatcherRepository()
	repository.decisions = []ClaimDecision{CompletedReplay}
	dispatcher, _ := NewDispatcher(serviceDeployment, transport, repository, &sequenceIDs{}, fixedClock{serviceTestNow})
	result, err := dispatcher.Dispatch(context.Background(), dispatchEvent())
	if err != nil || result.Outcome != string(CompletedReplay) || result.Applied || transport.submitCount() != 0 {
		t.Fatalf("result=%+v err=%v submits=%d", result, err, transport.submitCount())
	}
}

func TestDispatcherConflictingReplayFailsClosed(t *testing.T) {
	t.Parallel()
	transport := &dispatcherProvider{}
	repository := newDispatcherRepository()
	repository.decisions = []ClaimDecision{ConflictingReplay}
	dispatcher, _ := NewDispatcher(serviceDeployment, transport, repository, &sequenceIDs{}, fixedClock{serviceTestNow})
	result, err := dispatcher.Dispatch(context.Background(), dispatchEvent())
	if !errors.Is(err, ErrDispatchConflict) || result.Outcome != string(ConflictingReplay) || transport.submitCount() != 0 {
		t.Fatalf("result=%+v err=%v submits=%d", result, err, transport.submitCount())
	}
}

func TestDispatcherConcurrentReplayReachesProviderExactlyOnce(t *testing.T) {
	t.Parallel()
	transport := &dispatcherProvider{}
	repository := newDispatcherRepository()
	repository.storeResult = "ACCEPTED"
	repository.decisions = []ClaimDecision{Claimed, InFlightUnknown}
	dispatcher, _ := NewDispatcher(serviceDeployment, transport, repository, &sequenceIDs{}, fixedClock{serviceTestNow})

	const workers = 32
	var wait sync.WaitGroup
	errorsSeen := make(chan error, workers)
	for index := 0; index < workers; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_, err := dispatcher.Dispatch(context.Background(), dispatchEvent())
			errorsSeen <- err
		}()
	}
	wait.Wait()
	close(errorsSeen)
	for err := range errorsSeen {
		if err != nil {
			t.Fatalf("concurrent dispatch error: %v", err)
		}
	}
	if transport.submitCount() != 1 {
		t.Fatalf("provider submits=%d, want exactly one", transport.submitCount())
	}
}

func TestDispatcherCancellationAfterClaimIsDurablyAmbiguousWithoutProviderIO(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	transport := &dispatcherProvider{}
	repository := newDispatcherRepository()
	repository.storeResult = "AMBIGUOUS"
	repository.claimHook = cancel
	dispatcher, _ := NewDispatcher(serviceDeployment, transport, repository, &sequenceIDs{}, fixedClock{serviceTestNow})

	_, err := dispatcher.Dispatch(ctx, dispatchEvent())
	if !errors.Is(err, context.Canceled) || transport.submitCount() != 0 {
		t.Fatalf("err=%v provider submits=%d", err, transport.submitCount())
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if len(repository.outcomes) != 1 || repository.outcomes[0].Outcome != "unknown" ||
		repository.outcomes[0].ReconciliationID == nil || repository.storeCtxErr != nil {
		t.Fatalf("outcomes=%+v storeCtxErr=%v", repository.outcomes, repository.storeCtxErr)
	}
}

func TestDispatcherRejectsCorruptClaimHashBeforeProviderIO(t *testing.T) {
	t.Parallel()
	transport := &dispatcherProvider{}
	repository := newDispatcherRepository()
	repository.corruptHash = true
	dispatcher, _ := NewDispatcher(serviceDeployment, transport, repository, &sequenceIDs{}, fixedClock{serviceTestNow})
	_, err := dispatcher.Dispatch(context.Background(), dispatchEvent())
	if !errors.Is(err, ErrUnavailable) || transport.submitCount() != 0 {
		t.Fatalf("err=%v submits=%d", err, transport.submitCount())
	}
}

func TestDispatcherUsesStableEventAndAttemptIdentity(t *testing.T) {
	t.Parallel()
	transport := &dispatcherProvider{}
	repository := newDispatcherRepository()
	dispatcher, _ := NewDispatcher(serviceDeployment, transport, repository, &sequenceIDs{}, fixedClock{serviceTestNow})
	event := dispatchEvent()
	_, err := dispatcher.Dispatch(context.Background(), event)
	if err != nil {
		t.Fatal(err)
	}
	transport.mu.Lock()
	providerAttempt := transport.last
	transport.mu.Unlock()
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if providerAttempt.AttemptID != event.AttemptID || providerAttempt.Meta.IdempotencyKey != event.AttemptID ||
		providerAttempt.Meta.RequestHash != eventHashHex(event) || len(repository.events) != 1 ||
		repository.events[0] != event || len(repository.outcomes) != 1 ||
		repository.outcomes[0].EventID != event.EventID || repository.outcomes[0].AttemptID != event.AttemptID {
		t.Fatalf("provider=%+v events=%+v outcomes=%+v", providerAttempt, repository.events, repository.outcomes)
	}
}

func eventHashHex(event DispatchEvent) string {
	const digits = "0123456789abcdef"
	encoded := make([]byte, len(event.RequestHash)*2)
	for index, value := range event.RequestHash {
		encoded[index*2] = digits[value>>4]
		encoded[index*2+1] = digits[value&0x0f]
	}
	return string(encoded)
}
