package providergateway

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
)

var (
	errMaintenanceIDsExhausted = errors.New("maintenance test IDs exhausted")
	errMaintenanceIteration    = errors.New("maintenance test iteration failed")
)

type maintenanceAuthorityFake struct {
	mu        sync.Mutex
	snapshots []fencing.Snapshot
	err       error
	calls     int
}

func (authority *maintenanceAuthorityFake) Current(ctx context.Context) (fencing.Snapshot, error) {
	if ctx == nil || ctx.Err() != nil {
		return fencing.Snapshot{}, fencing.ErrAuthorityUnavailable
	}
	authority.mu.Lock()
	defer authority.mu.Unlock()
	authority.calls++
	if authority.err != nil {
		return fencing.Snapshot{}, authority.err
	}
	if len(authority.snapshots) == 0 {
		return fencing.Snapshot{}, fencing.ErrAuthorityUnavailable
	}
	index := authority.calls - 1
	if index >= len(authority.snapshots) {
		index = len(authority.snapshots) - 1
	}
	return authority.snapshots[index], nil
}

func (authority *maintenanceAuthorityFake) callCount() int {
	authority.mu.Lock()
	defer authority.mu.Unlock()
	return authority.calls
}

type maintenanceIDsFake struct {
	mu     sync.Mutex
	values []string
	calls  int
}

func (ids *maintenanceIDsFake) NewID() (string, error) {
	ids.mu.Lock()
	defer ids.mu.Unlock()
	ids.calls++
	if len(ids.values) == 0 {
		return fmt.Sprintf("b0000000-0000-4000-8000-%012x", ids.calls), nil
	}
	if ids.calls > len(ids.values) {
		return "", errMaintenanceIDsExhausted
	}
	return ids.values[ids.calls-1], nil
}

func (ids *maintenanceIDsFake) callCount() int {
	ids.mu.Lock()
	defer ids.mu.Unlock()
	return ids.calls
}

type maintenanceStep struct {
	found bool
	err   error
}

type maintenanceCallLog struct {
	mu      sync.Mutex
	entries []string
}

func (log *maintenanceCallLog) add(entry string) {
	if log == nil {
		return
	}
	log.mu.Lock()
	defer log.mu.Unlock()
	log.entries = append(log.entries, entry)
}

func (log *maintenanceCallLog) snapshot() []string {
	log.mu.Lock()
	defer log.mu.Unlock()
	return append([]string(nil), log.entries...)
}

type maintenanceRunnerFake struct {
	mu         sync.Mutex
	steps      []maintenanceStep
	identities []worker.Identity
	providers  []string
	log        *maintenanceCallLog
}

func (runner *maintenanceRunnerFake) ReconcileDue(
	ctx context.Context,
	identity worker.Identity,
	providerID string,
) (worker.ReconciliationResult, bool, error) {
	runner.log.add("run")
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if ctx == nil || ctx.Err() != nil {
		return worker.ReconciliationResult{}, false, ctx.Err()
	}
	index := len(runner.identities)
	runner.identities = append(runner.identities, identity)
	runner.providers = append(runner.providers, providerID)
	if index >= len(runner.steps) {
		return worker.ReconciliationResult{}, false, errMaintenanceIteration
	}
	step := runner.steps[index]
	return worker.ReconciliationResult{}, step.found, step.err
}

func (runner *maintenanceRunnerFake) snapshot() ([]worker.Identity, []string) {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	return append([]worker.Identity(nil), runner.identities...), append([]string(nil), runner.providers...)
}

type maintenanceDueRepositoryFake struct {
	mu          sync.Mutex
	work        worker.ReconciliationWork
	findCalls   int
	settleCalls int
}

func (repository *maintenanceDueRepositoryFake) FindDueReconciliation(
	context.Context,
	worker.Identity,
	string,
) (worker.ReconciliationWork, bool, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.findCalls++
	return repository.work, true, nil
}

func (repository *maintenanceDueRepositoryFake) SettleReconciliation(
	context.Context,
	worker.Identity,
	worker.ReconciliationSettlement,
) (string, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.settleCalls++
	return "applied", nil
}

func (repository *maintenanceDueRepositoryFake) counts() (int, int) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	return repository.findCalls, repository.settleCalls
}

type maintenanceOutcomeQueryFake struct {
	mu      sync.Mutex
	calls   int
	request provider.QueryOutcomeRequest
}

func (query *maintenanceOutcomeQueryFake) QueryOutcome(
	_ context.Context,
	request provider.QueryOutcomeRequest,
) (provider.QueryOutcomeResult, error) {
	query.mu.Lock()
	defer query.mu.Unlock()
	query.calls++
	query.request = request
	return provider.QueryOutcomeResult{
		Status:                      provider.ReconciliationAccepted,
		Authoritative:               true,
		ProviderMessageIDRaw:        "0x2a",
		ProviderMessageIDNormalized: "42",
		ObservedAt:                  handlerNow,
		EvidenceRef:                 "evidence://provider/reconciliation/fenced-settlement",
	}, nil
}

func (query *maintenanceOutcomeQueryFake) snapshot() (int, provider.QueryOutcomeRequest) {
	query.mu.Lock()
	defer query.mu.Unlock()
	return query.calls, query.request
}

type maintenanceScriptedDelay struct {
	mu          sync.Mutex
	durations   []time.Duration
	cancel      context.CancelFunc
	cancelAfter int
	log         *maintenanceCallLog
}

func (delay *maintenanceScriptedDelay) Wait(ctx context.Context, duration time.Duration) error {
	delay.log.add("wait:" + duration.String())
	delay.mu.Lock()
	delay.durations = append(delay.durations, duration)
	shouldCancel := delay.cancelAfter > 0 && len(delay.durations) == delay.cancelAfter
	delay.mu.Unlock()
	if shouldCancel {
		delay.cancel()
		return ctx.Err()
	}
	return nil
}

func (delay *maintenanceScriptedDelay) snapshot() []time.Duration {
	delay.mu.Lock()
	defer delay.mu.Unlock()
	return append([]time.Duration(nil), delay.durations...)
}

type maintenanceBlockingRunner struct {
	entered   chan struct{}
	release   chan struct{}
	enterOnce sync.Once
}

func (runner *maintenanceBlockingRunner) ReconcileDue(
	ctx context.Context,
	_ worker.Identity,
	_ string,
) (worker.ReconciliationResult, bool, error) {
	runner.enterOnce.Do(func() { close(runner.entered) })
	select {
	case <-runner.release:
		return worker.ReconciliationResult{}, true, nil
	case <-ctx.Done():
		return worker.ReconciliationResult{}, false, ctx.Err()
	}
}

type maintenanceBlockingDelay struct {
	entered chan time.Duration
}

func (delay *maintenanceBlockingDelay) Wait(ctx context.Context, duration time.Duration) error {
	select {
	case delay.entered <- duration:
	case <-ctx.Done():
		return ctx.Err()
	}
	<-ctx.Done()
	return ctx.Err()
}

func maintenanceSnapshot(stage fencing.Stage) fencing.Snapshot {
	return fencing.Snapshot{
		DeploymentID: testDeployment,
		ActiveSiteID: "local-primary",
		Epoch:        7,
		Stage:        stage,
		ObservedAt:   handlerNow.Add(-time.Second),
		ValidUntil:   handlerNow.Add(time.Minute),
	}
}

func maintenanceTestConfig(
	authority fencing.Authority,
	runner dueReconciliationRunner,
	ids worker.IDPort,
	delay maintenanceDelay,
) maintenanceConfig {
	return maintenanceConfig{
		DeploymentID: testDeployment,
		SiteID:       "local-primary",
		TenantID:     testTenant,
		ProviderID:   "mock",
		ActorID:      testActor,
		Epoch:        7,
		Authority:    authority,
		Reconciler:   runner,
		IDs:          ids,
		Clock:        fixedClock{handlerNow},
		Delay:        delay,
	}
}

func TestReconciliationMaintenanceUsesFreshProviderCanaryFenceBeforeWorker(t *testing.T) {
	authority := &maintenanceAuthorityFake{snapshots: []fencing.Snapshot{
		maintenanceSnapshot(fencing.StageAPIEnabled),
	}}
	runner := &maintenanceRunnerFake{}
	ids := &maintenanceIDsFake{}
	maintenance, err := newReconciliationMaintenance(
		maintenanceTestConfig(authority, runner, ids, nil),
	)
	if err != nil {
		t.Fatal(err)
	}

	found, err := maintenance.RunOnce(context.Background())
	if found || !errors.Is(err, errReconciliationMaintenance) ||
		!errors.Is(err, fencing.ErrStageInsufficient) {
		t.Fatalf("found=%v err=%v", found, err)
	}
	if got := authority.callCount(); got != 1 {
		t.Fatalf("authority calls=%d, want one fresh guard check", got)
	}
	if identities, _ := runner.snapshot(); len(identities) != 0 {
		t.Fatalf("fenced iteration reached reconciler: %+v", identities)
	}
	if got := ids.callCount(); got != 0 {
		t.Fatalf("fenced iteration generated request identity: calls=%d", got)
	}
}

func TestReconciliationMaintenanceRejectsAuthorityEpochAdvancement(t *testing.T) {
	advanced := maintenanceSnapshot(fencing.StageAsyncEnabled)
	advanced.Epoch = 8
	authority := &maintenanceAuthorityFake{snapshots: []fencing.Snapshot{
		maintenanceSnapshot(fencing.StageAsyncEnabled),
		advanced,
	}}
	runner := &maintenanceRunnerFake{steps: []maintenanceStep{{found: false}}}
	ids := &maintenanceIDsFake{}
	maintenance, err := newReconciliationMaintenance(
		maintenanceTestConfig(authority, runner, ids, nil),
	)
	if err != nil {
		t.Fatal(err)
	}

	if found, runErr := maintenance.RunOnce(context.Background()); runErr != nil || found {
		t.Fatalf("initial iteration found=%v err=%v", found, runErr)
	}
	found, runErr := maintenance.RunOnce(context.Background())
	if found || !errors.Is(runErr, errReconciliationMaintenance) ||
		!errors.Is(runErr, fencing.ErrEpochMismatch) {
		t.Fatalf("advanced iteration found=%v err=%v", found, runErr)
	}
	if got := authority.callCount(); got != 2 {
		t.Fatalf("authority calls=%d", got)
	}
	if identities, _ := runner.snapshot(); len(identities) != 1 {
		t.Fatalf("advanced epoch reached reconciler: %+v", identities)
	}
	if got := ids.callCount(); got != 1 {
		t.Fatalf("advanced epoch generated request identity: calls=%d", got)
	}
}

func TestReconciliationMaintenanceRechecksFenceImmediatelyBeforeSettlement(t *testing.T) {
	advanced := maintenanceSnapshot(fencing.StageAsyncEnabled)
	advanced.Epoch = 8
	authority := &maintenanceAuthorityFake{snapshots: []fencing.Snapshot{
		maintenanceSnapshot(fencing.StageAsyncEnabled),
		advanced,
	}}
	requestHash := sha256.Sum256([]byte("maintenance-fenced-provider-request"))
	underlying := &maintenanceDueRepositoryFake{work: worker.ReconciliationWork{
		CaseID:      "c0000000-0000-4000-8000-000000000001",
		TenantID:    testTenant,
		AttemptID:   testAttempt,
		MessageID:   testMessage,
		ProviderID:  "mock",
		RequestHash: requestHash,
		CheckCount:  1,
	}}
	decorated, err := newFencedReconciliationRepository(
		underlying, authority, testDeployment, "local-primary", 7, fixedClock{handlerNow},
	)
	if err != nil {
		t.Fatal(err)
	}
	query := &maintenanceOutcomeQueryFake{}
	reconciler, err := worker.NewReconciler(
		testDeployment, query, decorated, &maintenanceIDsFake{}, fixedClock{handlerNow},
	)
	if err != nil {
		t.Fatal(err)
	}
	maintenance, err := newReconciliationMaintenance(
		maintenanceTestConfig(authority, reconciler, &maintenanceIDsFake{}, nil),
	)
	if err != nil {
		t.Fatal(err)
	}

	found, runErr := maintenance.RunOnce(context.Background())
	if !found || !errors.Is(runErr, errReconciliationMaintenance) ||
		!errors.Is(runErr, worker.ErrUnavailable) {
		t.Fatalf("found=%v err=%v", found, runErr)
	}
	queryCalls, request := query.snapshot()
	if queryCalls != 1 || request.DeploymentID != testDeployment ||
		request.Meta.TenantID != testTenant || request.AttemptID != testAttempt ||
		request.MessageID != testMessage || request.ProviderID != "mock" {
		t.Fatalf("provider calls=%d request=%+v", queryCalls, request)
	}
	findCalls, settleCalls := underlying.counts()
	if findCalls != 1 || settleCalls != 0 {
		t.Fatalf("repository find=%d settle=%d", findCalls, settleCalls)
	}
	if got := authority.callCount(); got != 2 {
		t.Fatalf("authority calls=%d, want outer guard plus pre-settlement guard", got)
	}
}

func TestReconciliationMaintenanceBindsConfiguredIdentityAndFreshRequestPerIteration(t *testing.T) {
	authority := &maintenanceAuthorityFake{snapshots: []fencing.Snapshot{
		maintenanceSnapshot(fencing.StageProviderCanary),
	}}
	runner := &maintenanceRunnerFake{steps: []maintenanceStep{{found: true}, {found: false}}}
	ids := &maintenanceIDsFake{values: []string{testEvent, testCorrelation}}
	maintenance, err := newReconciliationMaintenance(
		maintenanceTestConfig(authority, runner, ids, nil),
	)
	if err != nil {
		t.Fatal(err)
	}

	for index, wantFound := range []bool{true, false} {
		found, runErr := maintenance.RunOnce(context.Background())
		if runErr != nil || found != wantFound {
			t.Fatalf("iteration %d found=%v err=%v", index, found, runErr)
		}
	}

	identities, providers := runner.snapshot()
	wantIdentities := []worker.Identity{
		{DeploymentID: testDeployment, TenantID: testTenant, PrincipalID: testActor, RequestID: testEvent},
		{DeploymentID: testDeployment, TenantID: testTenant, PrincipalID: testActor, RequestID: testCorrelation},
	}
	if !reflect.DeepEqual(identities, wantIdentities) ||
		!reflect.DeepEqual(providers, []string{"mock", "mock"}) {
		t.Fatalf("identities=%+v providers=%v", identities, providers)
	}
	if identities[0].RequestID == identities[1].RequestID || ids.callCount() != 2 {
		t.Fatalf("request IDs were not fresh: %+v calls=%d", identities, ids.callCount())
	}
	if got := authority.callCount(); got != 2 {
		t.Fatalf("authority calls=%d, want one fresh read per iteration", got)
	}
}

func TestReconciliationMaintenancePollAndBackoffSequence(t *testing.T) {
	steps := []maintenanceStep{
		{err: errMaintenanceIteration},
		{err: errMaintenanceIteration},
		{err: errMaintenanceIteration},
		{err: errMaintenanceIteration},
		{err: errMaintenanceIteration},
		{err: errMaintenanceIteration},
		{err: errMaintenanceIteration},
		{err: errMaintenanceIteration},
		{found: true},
		{err: errMaintenanceIteration},
		{found: false},
		{err: errMaintenanceIteration},
	}
	wantDelays := []time.Duration{
		250 * time.Millisecond,
		500 * time.Millisecond,
		time.Second,
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		10 * time.Second,
		10 * time.Second,
		25 * time.Millisecond,
		250 * time.Millisecond,
		500 * time.Millisecond,
		250 * time.Millisecond,
	}
	log := &maintenanceCallLog{}
	runner := &maintenanceRunnerFake{steps: steps, log: log}
	ctx, cancel := context.WithCancel(context.Background())
	delay := &maintenanceScriptedDelay{
		cancel: cancel, cancelAfter: len(wantDelays), log: log,
	}
	authority := &maintenanceAuthorityFake{snapshots: []fencing.Snapshot{
		maintenanceSnapshot(fencing.StageProviderCanary),
	}}
	maintenance, err := newReconciliationMaintenance(
		maintenanceTestConfig(authority, runner, &maintenanceIDsFake{}, delay),
	)
	if err != nil {
		t.Fatal(err)
	}

	if runErr := maintenance.Run(ctx); !errors.Is(runErr, context.Canceled) {
		t.Fatalf("Run error=%v", runErr)
	}
	if got := delay.snapshot(); !reflect.DeepEqual(got, wantDelays) {
		t.Fatalf("delays=%v want=%v", got, wantDelays)
	}
	wantLog := make([]string, 0, 2*len(wantDelays))
	for _, duration := range wantDelays {
		wantLog = append(wantLog, "run", "wait:"+duration.String())
	}
	if got := log.snapshot(); !reflect.DeepEqual(got, wantLog) {
		t.Fatalf("call order=%v want=%v", got, wantLog)
	}
}

func TestReconciliationMaintenanceCancellationStopsPolling(t *testing.T) {
	runner := &maintenanceRunnerFake{steps: []maintenanceStep{{found: false}}}
	delay := &maintenanceBlockingDelay{entered: make(chan time.Duration, 1)}
	authority := &maintenanceAuthorityFake{snapshots: []fencing.Snapshot{
		maintenanceSnapshot(fencing.StageProviderCanary),
	}}
	maintenance, err := newReconciliationMaintenance(
		maintenanceTestConfig(authority, runner, &maintenanceIDsFake{}, delay),
	)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- maintenance.Run(ctx) }()

	select {
	case got := <-delay.entered:
		if got != maintenanceEmptyPollInterval {
			t.Fatalf("delay=%s", got)
		}
	case <-time.After(time.Second):
		t.Fatal("maintenance did not reach idle delay")
	}
	cancel()
	select {
	case runErr := <-result:
		if !errors.Is(runErr, context.Canceled) {
			t.Fatalf("Run error=%v", runErr)
		}
	case <-time.After(time.Second):
		t.Fatal("maintenance did not stop after cancellation")
	}
	if identities, _ := runner.snapshot(); len(identities) != 1 {
		t.Fatalf("reconciler calls=%d", len(identities))
	}
}

func TestReconciliationMaintenanceReadinessLatchIsThreadSafe(t *testing.T) {
	runner := &maintenanceBlockingRunner{
		entered: make(chan struct{}), release: make(chan struct{}),
	}
	delay := &maintenanceBlockingDelay{entered: make(chan time.Duration, 1)}
	authority := &maintenanceAuthorityFake{snapshots: []fencing.Snapshot{
		maintenanceSnapshot(fencing.StageProviderCanary),
	}}
	maintenance, err := newReconciliationMaintenance(
		maintenanceTestConfig(authority, runner, &maintenanceIDsFake{}, delay),
	)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- maintenance.Run(ctx) }()

	select {
	case <-runner.entered:
	case <-time.After(time.Second):
		t.Fatal("maintenance did not enter reconciliation")
	}
	assertConcurrentMaintenanceReady(t, maintenance, false)
	if secondErr := maintenance.Run(ctx); !errors.Is(secondErr, errReconciliationMaintenance) {
		t.Fatalf("concurrent Run error=%v", secondErr)
	}

	close(runner.release)
	select {
	case got := <-delay.entered:
		if got != maintenanceFoundPollInterval {
			t.Fatalf("delay=%s", got)
		}
	case <-time.After(time.Second):
		t.Fatal("maintenance did not publish ready iteration")
	}
	assertConcurrentMaintenanceReady(t, maintenance, true)

	cancel()
	select {
	case runErr := <-result:
		if !errors.Is(runErr, context.Canceled) {
			t.Fatalf("Run error=%v", runErr)
		}
	case <-time.After(time.Second):
		t.Fatal("maintenance did not stop after cancellation")
	}
	if maintenance.running.Load() || maintenance.ready.Load() || !maintenance.stopped.Load() {
		t.Fatalf("latch state: running=%v ready=%v stopped=%v",
			maintenance.running.Load(), maintenance.ready.Load(), maintenance.stopped.Load())
	}
	if readyErr := maintenance.Ready(context.Background()); !errors.Is(readyErr, errReconciliationMaintenance) {
		t.Fatalf("stopped worker Ready error=%v", readyErr)
	}
}

func assertConcurrentMaintenanceReady(
	t *testing.T,
	maintenance *reconciliationMaintenance,
	wantReady bool,
) {
	t.Helper()
	const callers = 32
	errs := make(chan error, callers)
	var group sync.WaitGroup
	for index := 0; index < callers; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			errs <- maintenance.Ready(context.Background())
		}()
	}
	group.Wait()
	close(errs)
	for err := range errs {
		if wantReady && err != nil {
			t.Fatalf("Ready error=%v", err)
		}
		if !wantReady && !errors.Is(err, errReconciliationMaintenance) {
			t.Fatalf("Ready unexpectedly succeeded: %v", err)
		}
	}
}

func TestLocalMaintenanceAuthorityAndSelection(t *testing.T) {
	local := localMaintenanceAuthority{
		deploymentID: testDeployment,
		siteID:       "local-primary",
		epoch:        11,
		clock:        fixedClock{handlerNow},
	}
	snapshot, err := local.Current(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.DeploymentID != testDeployment || snapshot.ActiveSiteID != "local-primary" ||
		snapshot.Epoch != 11 || snapshot.Stage != fencing.StageAsyncEnabled ||
		!snapshot.ObservedAt.Equal(handlerNow) || !snapshot.ValidUntil.Equal(handlerNow.Add(10*time.Second)) {
		t.Fatalf("snapshot=%+v", snapshot)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := local.Current(canceled); !errors.Is(err, fencing.ErrAuthorityUnavailable) {
		t.Fatalf("canceled Current error=%v", err)
	}

	runtime := RuntimeConfig{Mode: ModeMock, MockEpoch: 11}
	selected := selectMaintenanceAuthority(
		testDeployment, "local-primary", runtime, nil, fixedClock{handlerNow},
	)
	selectedSnapshot, err := selected.Current(context.Background())
	if err != nil || selectedSnapshot != snapshot {
		t.Fatalf("selected snapshot=%+v err=%v", selectedSnapshot, err)
	}
	supplied := &maintenanceAuthorityFake{snapshots: []fencing.Snapshot{snapshot}}
	if got := selectMaintenanceAuthority(
		testDeployment, "local-primary", RuntimeConfig{Mode: ModeTelnyxREST}, supplied, fixedClock{handlerNow},
	); got != supplied {
		t.Fatalf("supplied authority was not preserved: %T", got)
	}
	if got := selectMaintenanceAuthority(
		testDeployment, "local-primary", RuntimeConfig{Mode: ModeTelnyxREST}, nil, fixedClock{handlerNow},
	); got != nil {
		t.Fatalf("real mode synthesized local authority: %T", got)
	}
}
func TestSelectMaintenanceEpochPinsMockAndReadsRealAuthorityOnce(t *testing.T) {
	mockEpoch, err := selectMaintenanceEpoch(
		context.Background(), RuntimeConfig{Mode: ModeMock, MockEpoch: 11}, nil,
	)
	if err != nil || mockEpoch != 11 {
		t.Fatalf("mock epoch=%d err=%v", mockEpoch, err)
	}

	authority := &maintenanceAuthorityFake{snapshots: []fencing.Snapshot{
		maintenanceSnapshot(fencing.StageProviderCanary),
	}}
	realEpoch, err := selectMaintenanceEpoch(
		context.Background(), RuntimeConfig{Mode: ModeTelnyxREST}, authority,
	)
	if err != nil || realEpoch != 7 || authority.callCount() != 1 {
		t.Fatalf("real epoch=%d calls=%d err=%v", realEpoch, authority.callCount(), err)
	}

	zero := maintenanceSnapshot(fencing.StageProviderCanary)
	zero.Epoch = 0
	zeroAuthority := &maintenanceAuthorityFake{snapshots: []fencing.Snapshot{zero}}
	if _, err := selectMaintenanceEpoch(
		context.Background(), RuntimeConfig{Mode: ModeTelnyxREST}, zeroAuthority,
	); !errors.Is(err, errReconciliationMaintenance) ||
		!errors.Is(err, fencing.ErrAuthorityUnavailable) {
		t.Fatalf("zero epoch error=%v", err)
	}
}

type maintenanceDeadlineRunner struct {
	mu       sync.Mutex
	deadline time.Time
	has      bool
	cancel   context.CancelFunc
}

func (runner *maintenanceDeadlineRunner) ReconcileDue(
	ctx context.Context,
	_ worker.Identity,
	_ string,
) (worker.ReconciliationResult, bool, error) {
	deadline, hasDeadline := ctx.Deadline()
	runner.mu.Lock()
	runner.deadline = deadline
	runner.has = hasDeadline
	runner.mu.Unlock()
	runner.cancel()
	return worker.ReconciliationResult{}, false, nil
}

func (runner *maintenanceDeadlineRunner) snapshot() (time.Time, bool) {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	return runner.deadline, runner.has
}

func TestReconciliationMaintenanceBoundsEveryIteration(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	runner := &maintenanceDeadlineRunner{cancel: cancel}
	authority := &maintenanceAuthorityFake{snapshots: []fencing.Snapshot{
		maintenanceSnapshot(fencing.StageProviderCanary),
	}}
	maintenance, err := newReconciliationMaintenance(
		maintenanceTestConfig(authority, runner, &maintenanceIDsFake{}, nil),
	)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if runErr := maintenance.Run(ctx); !errors.Is(runErr, context.Canceled) {
		t.Fatalf("Run error=%v", runErr)
	}
	deadline, hasDeadline := runner.snapshot()
	remaining := deadline.Sub(started)
	if !hasDeadline || remaining < handlerTimeout-time.Second || remaining > handlerTimeout+time.Second {
		t.Fatalf("iteration deadline=%v remaining=%s", hasDeadline, remaining)
	}
}
