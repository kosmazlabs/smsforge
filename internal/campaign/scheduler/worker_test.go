package scheduler

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
)

const (
	schedulerDeployment = "10000000-0000-4000-8000-000000000001"
	schedulerSite       = "20000000-0000-4000-8000-000000000001"
	schedulerActor      = "30000000-0000-4000-8000-000000000001"
	schedulerTenant     = "40000000-0000-4000-8000-000000000001"
	schedulerCampaign   = "50000000-0000-4000-8000-000000000001"
	schedulerSnapshot   = "60000000-0000-4000-8000-000000000001"
	schedulerSchedule   = "70000000-0000-4000-8000-000000000001"
)

var schedulerNow = time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)

type schedulerTestClock struct{}

func (schedulerTestClock) Now() time.Time { return schedulerNow }

type schedulerTestIDs struct {
	mu   sync.Mutex
	next uint64
}

func (ids *schedulerTestIDs) NewID() (string, error) {
	ids.mu.Lock()
	defer ids.mu.Unlock()
	ids.next++
	return fmt.Sprintf("80000000-0000-4000-8000-%012x", ids.next), nil
}

type schedulerTestAuthority struct {
	mu        sync.Mutex
	snapshots []fencing.Snapshot
	calls     int
}

func (authority *schedulerTestAuthority) Current(context.Context) (fencing.Snapshot, error) {
	authority.mu.Lock()
	defer authority.mu.Unlock()
	if len(authority.snapshots) == 0 {
		return fencing.Snapshot{}, errors.New("authority unavailable")
	}
	index := authority.calls
	if index >= len(authority.snapshots) {
		index = len(authority.snapshots) - 1
	}
	authority.calls++
	return authority.snapshots[index], nil
}

type schedulerTestRepository struct {
	mu    sync.Mutex
	calls int
	claim Claim
	runs  []RunRequest
	err   error
}

func (repository *schedulerTestRepository) ClaimDue(_ context.Context, claim Claim) ([]RunRequest, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.calls++
	repository.claim = claim
	return append([]RunRequest(nil), repository.runs...), repository.err
}

func schedulerAuthoritySnapshot(epoch uint64, site string) fencing.Snapshot {
	return fencing.Snapshot{
		DeploymentID: schedulerDeployment, ActiveSiteID: site, Epoch: epoch,
		Stage: fencing.StageAsyncEnabled, ObservedAt: schedulerNow.Add(-time.Second),
		ValidUntil: schedulerNow.Add(4 * time.Second),
	}
}

func newSchedulerTestWorker(
	t *testing.T,
	authority *schedulerTestAuthority,
	repository *schedulerTestRepository,
) *Worker {
	t.Helper()
	guard, err := fencing.NewGuard(authority, fencing.Options{
		Now: func() time.Time { return schedulerNow }, MaxSnapshotAge: 5 * time.Second,
		AllowedSkew: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	worker, err := New(Config{
		DeploymentID: schedulerDeployment, SiteID: schedulerSite, ActorID: schedulerActor,
		Repository: repository, Authority: authority, Guard: guard,
		IDs: &schedulerTestIDs{}, Clock: schedulerTestClock{}, Limit: 25,
		PollInterval: 25 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	return worker
}

func TestRunOnceFreshFenceBindsExactClaim(t *testing.T) {
	t.Parallel()
	authority := &schedulerTestAuthority{snapshots: []fencing.Snapshot{
		schedulerAuthoritySnapshot(7, schedulerSite),
		schedulerAuthoritySnapshot(7, schedulerSite),
	}}
	repository := &schedulerTestRepository{runs: []RunRequest{{
		EventID: "90000000-0000-4000-8000-000000000001", TenantID: schedulerTenant,
		CampaignID: schedulerCampaign, SnapshotID: schedulerSnapshot, ScheduleID: schedulerSchedule,
		ScheduledAt: schedulerNow.Add(-time.Minute), ClaimedAt: schedulerNow,
		SiteID: schedulerSite, Epoch: 7,
	}}}
	count, err := newSchedulerTestWorker(t, authority, repository).RunOnce(context.Background())
	if err != nil || count != 1 {
		t.Fatalf("run once count=%d err=%v", count, err)
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.calls != 1 || repository.claim.DeploymentID != schedulerDeployment ||
		repository.claim.SiteID != schedulerSite || repository.claim.ActorID != schedulerActor ||
		repository.claim.Epoch != 7 || repository.claim.Limit != 25 ||
		repository.claim.RequestID == "" {
		t.Fatalf("claim was not server bound: calls=%d claim=%#v", repository.calls, repository.claim)
	}
}

func TestRunOnceFailsBeforeDatabaseWhenFreshFenceChanges(t *testing.T) {
	t.Parallel()
	tests := []fencing.Snapshot{
		schedulerAuthoritySnapshot(8, schedulerSite),
		schedulerAuthoritySnapshot(7, "20000000-0000-4000-8000-000000000002"),
	}
	for index, changed := range tests {
		authority := &schedulerTestAuthority{snapshots: []fencing.Snapshot{
			schedulerAuthoritySnapshot(7, schedulerSite), changed,
		}}
		repository := &schedulerTestRepository{}
		_, err := newSchedulerTestWorker(t, authority, repository).RunOnce(context.Background())
		if !errors.Is(err, ErrUnavailable) {
			t.Errorf("case %d error=%v", index, err)
		}
		repository.mu.Lock()
		calls := repository.calls
		repository.mu.Unlock()
		if calls != 0 {
			t.Errorf("case %d reached database %d times", index, calls)
		}
	}
}

func TestRunOnceRejectsUntrustedClaimProjection(t *testing.T) {
	t.Parallel()
	authority := &schedulerTestAuthority{snapshots: []fencing.Snapshot{
		schedulerAuthoritySnapshot(7, schedulerSite),
		schedulerAuthoritySnapshot(7, schedulerSite),
	}}
	repository := &schedulerTestRepository{runs: []RunRequest{{
		EventID: "90000000-0000-4000-8000-000000000001", TenantID: schedulerTenant,
		CampaignID: schedulerCampaign, SnapshotID: schedulerSnapshot,
		SiteID: schedulerSite, Epoch: 6,
	}}}
	if _, err := newSchedulerTestWorker(t, authority, repository).RunOnce(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("mismatched database epoch accepted: %v", err)
	}
}
