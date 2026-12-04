package fencing

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

var testNow = time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)

type sequenceAuthority struct {
	mu        sync.Mutex
	snapshots []Snapshot
	err       error
	index     int
}

func (authority *sequenceAuthority) Current(context.Context) (Snapshot, error) {
	authority.mu.Lock()
	defer authority.mu.Unlock()
	if authority.err != nil {
		return Snapshot{}, authority.err
	}
	index := authority.index
	if index >= len(authority.snapshots) {
		index = len(authority.snapshots) - 1
	}
	authority.index++
	return authority.snapshots[index], nil
}

func validSnapshot() Snapshot {
	return Snapshot{
		DeploymentID: "30000000-0000-4000-8000-000000000001",
		ActiveSiteID: "tr-primary-1",
		Epoch:        7,
		Stage:        StageAsyncEnabled,
		ObservedAt:   testNow.Add(-time.Second),
		ValidUntil:   testNow.Add(4 * time.Second),
	}
}

func validClaim() Claim {
	return Claim{
		DeploymentID: "30000000-0000-4000-8000-000000000001",
		SiteID:       "tr-primary-1",
		Epoch:        7,
		MinimumStage: StageProviderEnabled,
	}
}

func newTestGuard(t *testing.T, snapshots ...Snapshot) *Guard {
	t.Helper()
	guard, err := NewGuard(&sequenceAuthority{snapshots: snapshots}, Options{
		Now:            func() time.Time { return testNow },
		MaxSnapshotAge: 5 * time.Second,
		AllowedSkew:    time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	return guard
}

func TestCheckAllowsOnlyExactFreshAuthorityClaim(t *testing.T) {
	if err := newTestGuard(t, validSnapshot()).Check(context.Background(), validClaim()); err != nil {
		t.Fatalf("valid claim rejected: %v", err)
	}
}

func TestCheckFailsClosedForEveryFenceDimension(t *testing.T) {
	tests := []struct {
		name   string
		change func(*Snapshot, *Claim)
		want   error
	}{
		{"deployment", func(snapshot *Snapshot, _ *Claim) { snapshot.DeploymentID = "other" }, ErrDeploymentMismatch},
		{"site", func(snapshot *Snapshot, _ *Claim) { snapshot.ActiveSiteID = "tr-dr-1" }, ErrSiteMismatch},
		{"epoch", func(snapshot *Snapshot, _ *Claim) { snapshot.Epoch++ }, ErrEpochMismatch},
		{"stage", func(snapshot *Snapshot, _ *Claim) { snapshot.Stage = StageAPIEnabled }, ErrStageInsufficient},
		{"stale", func(snapshot *Snapshot, _ *Claim) { snapshot.ObservedAt = testNow.Add(-6 * time.Second) }, ErrSnapshotStale},
		{"expired", func(snapshot *Snapshot, _ *Claim) { snapshot.ValidUntil = testNow }, ErrSnapshotExpired},
		{"future", func(snapshot *Snapshot, _ *Claim) {
			snapshot.ObservedAt = testNow.Add(2 * time.Second)
			snapshot.ValidUntil = testNow.Add(3 * time.Second)
		}, ErrFutureSnapshot},
		{"unknown snapshot stage", func(snapshot *Snapshot, _ *Claim) { snapshot.Stage = "unbounded" }, ErrInvalidSnapshot},
		{"unknown claim stage", func(_ *Snapshot, claim *Claim) { claim.MinimumStage = "unbounded" }, ErrInvalidClaim},
		{"standby claim", func(_ *Snapshot, claim *Claim) { claim.MinimumStage = StageStandby }, ErrInvalidClaim},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			snapshot := validSnapshot()
			claim := validClaim()
			test.change(&snapshot, &claim)
			err := newTestGuard(t, snapshot).Check(context.Background(), claim)
			if !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
		})
	}
}

func TestCheckRejectsEpochRollbackEvenWhenClaimMatches(t *testing.T) {
	newer := validSnapshot()
	newer.Epoch = 8
	newerClaim := validClaim()
	newerClaim.Epoch = 8
	older := validSnapshot()
	guard := newTestGuard(t, newer, older)
	if err := guard.Check(context.Background(), newerClaim); err != nil {
		t.Fatal(err)
	}
	if err := guard.Check(context.Background(), validClaim()); !errors.Is(err, ErrEpochRollback) {
		t.Fatalf("rollback got %v", err)
	}
}

func TestCheckRejectsAuthorityFailureAndCancelledContext(t *testing.T) {
	guard, err := NewGuard(&sequenceAuthority{err: errors.New("sentinel secret must not be copied")}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := guard.Check(context.Background(), validClaim()); !errors.Is(err, ErrAuthorityUnavailable) {
		t.Fatalf("authority error got %v", err)
	} else if strings.Contains(err.Error(), "sentinel") {
		t.Fatalf("authority detail leaked: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := newTestGuard(t, validSnapshot()).Check(ctx, validClaim()); !errors.Is(err, ErrAuthorityUnavailable) {
		t.Fatalf("cancelled context got %v", err)
	}
}

func TestConcurrentChecksCannotLowerHighestEpoch(t *testing.T) {
	snapshot := validSnapshot()
	guard := newTestGuard(t, snapshot)
	var wait sync.WaitGroup
	for range 64 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if err := guard.Check(context.Background(), validClaim()); err != nil {
				t.Errorf("concurrent check: %v", err)
			}
		}()
	}
	wait.Wait()
}
