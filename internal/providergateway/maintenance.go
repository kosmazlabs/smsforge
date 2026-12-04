package providergateway

import (
	"context"
	"errors"
	"reflect"
	"sync/atomic"
	"time"

	messagingpostgres "github.com/kosmazlabs/smsforge/internal/messaging/postgres"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
	"github.com/kosmazlabs/smsforge/internal/platform/app"
	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
)

const (
	maintenanceFoundPollInterval = 25 * time.Millisecond
	maintenanceEmptyPollInterval = 500 * time.Millisecond
	maintenanceErrorBackoffBase  = 250 * time.Millisecond
	maintenanceErrorBackoffMax   = 10 * time.Second
)

var errReconciliationMaintenance = errors.New("provider gateway: reconciliation maintenance unavailable")

type dueReconciliationRunner interface {
	ReconcileDue(context.Context, worker.Identity, string) (worker.ReconciliationResult, bool, error)
}

type maintenanceDelay interface {
	Wait(context.Context, time.Duration) error
}

type maintenanceConfig struct {
	DeploymentID string
	SiteID       string
	TenantID     string
	ProviderID   string
	ActorID      string
	Epoch        uint64
	Authority    fencing.Authority
	Reconciler   dueReconciliationRunner
	IDs          worker.IDPort
	Clock        worker.Clock
	Delay        maintenanceDelay
}

type reconciliationMaintenance struct {
	config  maintenanceConfig
	guard   *fencing.Guard
	stopped atomic.Bool
	running atomic.Bool
	ready   atomic.Bool
}

func newReconciliationMaintenance(config maintenanceConfig) (*reconciliationMaintenance, error) {
	if !validUUID(config.DeploymentID) || !validUUID(config.TenantID) ||
		!validUUID(config.ActorID) || !safeIdentifier(config.SiteID, 128) ||
		!safeIdentifier(config.ProviderID, 128) || !maintenancePortAvailable(config.Authority) ||
		!maintenancePortAvailable(config.Reconciler) || !maintenancePortAvailable(config.IDs) ||
		!maintenancePortAvailable(config.Clock) || config.Epoch == 0 {
		return nil, errReconciliationMaintenance
	}
	if config.Delay != nil && !maintenancePortAvailable(config.Delay) {
		return nil, errReconciliationMaintenance
	}
	if config.Delay == nil {
		config.Delay = timerMaintenanceDelay{}
	}
	guard, err := fencing.NewGuard(config.Authority, fencing.Options{Now: config.Clock.Now})
	if err != nil {
		return nil, errors.Join(errReconciliationMaintenance, err)
	}
	return &reconciliationMaintenance{config: config, guard: guard}, nil
}

type fencedReconciliationRepository struct {
	due   worker.DueReconciliationRepository
	guard *fencing.Guard
	claim fencing.Claim
}

func newFencedReconciliationRepository(
	next worker.DueReconciliationRepository,
	authority fencing.Authority,
	deploymentID string,
	siteID string,
	epoch uint64,
	clock worker.Clock,
) (*fencedReconciliationRepository, error) {
	if !maintenancePortAvailable(next) ||
		!maintenancePortAvailable(authority) || !maintenancePortAvailable(clock) ||
		!validUUID(deploymentID) || !safeIdentifier(siteID, 128) || epoch == 0 {
		return nil, errReconciliationMaintenance
	}
	guard, err := fencing.NewGuard(authority, fencing.Options{Now: clock.Now})
	if err != nil {
		return nil, errors.Join(errReconciliationMaintenance, err)
	}
	return &fencedReconciliationRepository{
		due:   next,
		guard: guard,
		claim: fencing.Claim{
			DeploymentID: deploymentID,
			SiteID:       siteID,
			Epoch:        epoch,
			MinimumStage: fencing.StageProviderCanary,
		},
	}, nil
}

func (repository *fencedReconciliationRepository) authorize(ctx context.Context) error {
	if repository == nil || repository.guard == nil || ctx == nil || ctx.Err() != nil {
		return errReconciliationMaintenance
	}
	if err := repository.guard.Check(ctx, repository.claim); err != nil {
		return errors.Join(errReconciliationMaintenance, err)
	}
	return nil
}

func (repository *fencedReconciliationRepository) FindDueReconciliation(
	ctx context.Context,
	identity worker.Identity,
	providerID string,
) (worker.ReconciliationWork, bool, error) {
	if repository == nil || !maintenancePortAvailable(repository.due) {
		return worker.ReconciliationWork{}, false, errReconciliationMaintenance
	}
	return repository.due.FindDueReconciliation(ctx, identity, providerID)
}

func (repository *fencedReconciliationRepository) SettleReconciliation(
	ctx context.Context,
	identity worker.Identity,
	settlement worker.ReconciliationSettlement,
) (string, error) {
	if err := repository.authorize(ctx); err != nil {
		return "", err
	}
	return repository.due.SettleReconciliation(ctx, identity, settlement)
}

// Ready proves the current site still holds a fresh provider-canary fence.
// While Run is active, the atomic latch additionally reports whether the last
// bounded maintenance iteration completed without an operational error.
func (maintenance *reconciliationMaintenance) Ready(ctx context.Context) error {
	if maintenance == nil || ctx == nil || ctx.Err() != nil || maintenance.stopped.Load() {
		return errReconciliationMaintenance
	}
	if maintenance.running.Load() && !maintenance.ready.Load() {
		return errReconciliationMaintenance
	}
	if err := maintenance.authorize(ctx); err != nil {
		maintenance.ready.Store(false)
		return err
	}
	maintenance.ready.Store(true)
	return nil
}

func (maintenance *reconciliationMaintenance) authorize(ctx context.Context) error {
	if maintenance == nil || ctx == nil || ctx.Err() != nil {
		return errReconciliationMaintenance
	}
	if err := maintenance.guard.Check(ctx, fencing.Claim{
		DeploymentID: maintenance.config.DeploymentID,
		SiteID:       maintenance.config.SiteID,
		Epoch:        maintenance.config.Epoch,
		MinimumStage: fencing.StageProviderCanary,
	}); err != nil {
		return errors.Join(errReconciliationMaintenance, err)
	}
	return nil
}

// RunOnce checks a fresh fence before generating an audit request identity or
// touching the tenant-scoped repository. One call processes at most one case.
func (maintenance *reconciliationMaintenance) RunOnce(ctx context.Context) (bool, error) {
	if maintenance == nil || ctx == nil || ctx.Err() != nil || maintenance.stopped.Load() {
		return false, errReconciliationMaintenance
	}
	if err := maintenance.authorize(ctx); err != nil {
		maintenance.ready.Store(false)
		return false, err
	}
	requestID, err := maintenance.config.IDs.NewID()
	if err != nil || !validUUID(requestID) {
		maintenance.ready.Store(false)
		return false, errReconciliationMaintenance
	}
	identity := worker.Identity{
		DeploymentID: maintenance.config.DeploymentID,
		TenantID:     maintenance.config.TenantID,
		PrincipalID:  maintenance.config.ActorID,
		RequestID:    requestID,
	}
	scopedContext, err := messagingpostgres.WithRequestScope(ctx, messagingpostgres.RequestScope{
		TenantID:  identity.TenantID,
		ActorID:   identity.PrincipalID,
		RequestID: identity.RequestID,
	})
	if err != nil {
		maintenance.ready.Store(false)
		return false, errReconciliationMaintenance
	}
	_, found, err := maintenance.config.Reconciler.ReconcileDue(
		scopedContext, identity, maintenance.config.ProviderID,
	)
	if err != nil {
		maintenance.ready.Store(false)
		return found, errors.Join(errReconciliationMaintenance, err)
	}
	maintenance.ready.Store(true)
	return found, nil
}

// Run polls immediately, drains quickly while work exists, idles when empty,
// and keeps transient failures in a bounded exponential retry loop.
func (maintenance *reconciliationMaintenance) Run(ctx context.Context) error {
	if maintenance == nil || ctx == nil || maintenance.stopped.Load() ||
		!maintenance.running.CompareAndSwap(false, true) {
		return errReconciliationMaintenance
	}
	defer func() {
		maintenance.ready.Store(false)
		maintenance.running.Store(false)
		maintenance.stopped.Store(true)
	}()

	errorBackoff := maintenanceErrorBackoffBase
	for {
		iterationContext, cancelIteration := context.WithTimeout(ctx, handlerTimeout)
		found, err := maintenance.RunOnce(iterationContext)
		cancelIteration()
		if ctx.Err() != nil {
		}
		delay := maintenanceEmptyPollInterval
		switch {
		case err != nil:
			delay = errorBackoff
			errorBackoff = nextMaintenanceErrorBackoff(errorBackoff)
		case found:
			delay = maintenanceFoundPollInterval
			errorBackoff = maintenanceErrorBackoffBase
		default:
			errorBackoff = maintenanceErrorBackoffBase
		}
		if waitErr := maintenance.config.Delay.Wait(ctx, delay); waitErr != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return errors.Join(errReconciliationMaintenance, waitErr)
		}
	}
}

func nextMaintenanceErrorBackoff(current time.Duration) time.Duration {
	if current < maintenanceErrorBackoffBase {
		return maintenanceErrorBackoffBase
	}
	if current >= maintenanceErrorBackoffMax/2 {
		return maintenanceErrorBackoffMax
	}
	return current * 2
}

type timerMaintenanceDelay struct{}

func (timerMaintenanceDelay) Wait(ctx context.Context, delay time.Duration) error {
	if ctx == nil || delay <= 0 {
		return errReconciliationMaintenance
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type localMaintenanceAuthority struct {
	deploymentID string
	siteID       string
	epoch        uint64
	clock        worker.Clock
}

func (authority localMaintenanceAuthority) Current(ctx context.Context) (fencing.Snapshot, error) {
	if ctx == nil || ctx.Err() != nil || !validUUID(authority.deploymentID) ||
		!safeIdentifier(authority.siteID, 128) || authority.epoch == 0 ||
		!maintenancePortAvailable(authority.clock) {
		return fencing.Snapshot{}, fencing.ErrAuthorityUnavailable
	}
	now := authority.clock.Now().UTC()
	if now.IsZero() {
		return fencing.Snapshot{}, fencing.ErrAuthorityUnavailable
	}
	return fencing.Snapshot{
		DeploymentID: authority.deploymentID,
		ActiveSiteID: authority.siteID,
		Epoch:        authority.epoch,
		Stage:        fencing.StageAsyncEnabled,
		ObservedAt:   now,
		ValidUntil:   now.Add(10 * time.Second),
	}, nil
}

func selectMaintenanceEpoch(
	ctx context.Context,
	runtime RuntimeConfig,
	authority fencing.Authority,
) (uint64, error) {
	if runtime.Mode == ModeMock {
		if runtime.MockEpoch == 0 {
			return 0, errReconciliationMaintenance
		}
		return runtime.MockEpoch, nil
	}
	if ctx == nil || ctx.Err() != nil || !maintenancePortAvailable(authority) {
		return 0, errReconciliationMaintenance
	}
	epochContext, cancel := context.WithTimeout(ctx, readinessTimeout)
	defer cancel()
	snapshot, err := authority.Current(epochContext)
	if err != nil || snapshot.Epoch == 0 {
		return 0, errors.Join(errReconciliationMaintenance, fencing.ErrAuthorityUnavailable)
	}
	return snapshot.Epoch, nil
}

func selectMaintenanceAuthority(
	loadedDeploymentID string,
	loadedSiteID string,
	runtime RuntimeConfig,
	supplied fencing.Authority,
	clock worker.Clock,
) fencing.Authority {
	if maintenancePortAvailable(supplied) {
		return supplied
	}
	if runtime.Mode != ModeMock || !validUUID(loadedDeploymentID) ||
		!safeIdentifier(loadedSiteID, 128) || runtime.MockEpoch == 0 ||
		!maintenancePortAvailable(clock) {
		return nil
	}
	return localMaintenanceAuthority{
		deploymentID: loadedDeploymentID,
		siteID:       loadedSiteID,
		epoch:        runtime.MockEpoch,
		clock:        clock,
	}
}

func maintenancePortAvailable(value any) bool {
	if value == nil {
		return false
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map,
		reflect.Ptr, reflect.Slice:
		return !reflected.IsNil()
	default:
		return true
	}
}

type providerParallelWorkload struct {
	workloads []app.Workload
}

func (group *providerParallelWorkload) Run(ctx context.Context) error {
	if group == nil || len(group.workloads) < 2 || ctx == nil || ctx.Err() != nil {
		return ErrDependencyConstruction
	}
	runContext, cancel := context.WithCancel(ctx)
	defer cancel()
	for _, workload := range group.workloads {
		if !maintenancePortAvailable(workload) {
			return ErrDependencyConstruction
		}
	}
	results := make(chan error, len(group.workloads))
	for _, workload := range group.workloads {
		go func(current app.Workload) {
			results <- current.Run(runContext)
		}(workload)
	}
	first := <-results
	cancel()
	for index := 1; index < len(group.workloads); index++ {
		other := <-results
		if other != nil && !errors.Is(other, context.Canceled) &&
			!errors.Is(other, context.DeadlineExceeded) {
			first = errors.Join(first, other)
		}
	}
	return first
}

var _ app.Workload = (*reconciliationMaintenance)(nil)
var _ app.Workload = (*providerParallelWorkload)(nil)
var _ fencing.Authority = localMaintenanceAuthority{}
var _ worker.DueReconciliationRepository = (*fencedReconciliationRepository)(nil)
