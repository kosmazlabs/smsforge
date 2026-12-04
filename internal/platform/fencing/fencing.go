package fencing

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	ErrAuthorityUnavailable = errors.New("deployment epoch authority unavailable")
	ErrInvalidClaim         = errors.New("invalid deployment epoch claim")
	ErrInvalidSnapshot      = errors.New("invalid deployment epoch snapshot")
	ErrSnapshotStale        = errors.New("deployment epoch snapshot is stale")
	ErrSnapshotExpired      = errors.New("deployment epoch snapshot is expired")
	ErrFutureSnapshot       = errors.New("deployment epoch snapshot is from the future")
	ErrDeploymentMismatch   = errors.New("deployment epoch deployment mismatch")
	ErrSiteMismatch         = errors.New("deployment epoch site mismatch")
	ErrEpochMismatch        = errors.New("deployment epoch mismatch")
	ErrEpochRollback        = errors.New("deployment epoch rollback detected")
	ErrStageInsufficient    = errors.New("deployment activation stage is insufficient")
)

// Stage is deliberately ordered. Promotion moves through these stages and may
// never skip directly from standby to unrestricted asynchronous side effects.
type Stage string

const (
	StageStandby          Stage = "standby"
	StageDatabasePromoted Stage = "database_promoted"
	StageAPIEnabled       Stage = "api_enabled"
	StageProviderCanary   Stage = "provider_canary"
	StageProviderEnabled  Stage = "provider_enabled"
	StageAsyncEnabled     Stage = "async_enabled"
)

// Snapshot is the complete, short-lived assertion returned by the independent
// epoch authority. The transport authenticates the authority with TLS; these
// fields bind the response to one deployment and one active site.
type Snapshot struct {
	DeploymentID string    `json:"deployment_id"`
	ActiveSiteID string    `json:"active_site_id"`
	Epoch        uint64    `json:"epoch"`
	Stage        Stage     `json:"stage"`
	ObservedAt   time.Time `json:"observed_at"`
	ValidUntil   time.Time `json:"valid_until"`
}

// Claim is persisted with the work before dispatch. A worker must never replace
// its claim with the latest epoch automatically: a mismatch means the job must
// be released for reconciliation under the new active site.
type Claim struct {
	DeploymentID string
	SiteID       string
	Epoch        uint64
	MinimumStage Stage
}

// Authority returns a fresh assertion. Implementations must not serve a cached
// allow result beyond Snapshot.ValidUntil.
type Authority interface {
	Current(context.Context) (Snapshot, error)
}

type Options struct {
	Now            func() time.Time
	MaxSnapshotAge time.Duration
	AllowedSkew    time.Duration
}

// Guard remembers only the highest authenticated epoch it has observed. It
// never remembers permission to emit an external byte.
type Guard struct {
	authority      Authority
	now            func() time.Time
	maxSnapshotAge time.Duration
	allowedSkew    time.Duration

	mu               sync.Mutex
	highestSeenEpoch uint64
}

func NewGuard(authority Authority, options Options) (*Guard, error) {
	if authority == nil {
		return nil, ErrAuthorityUnavailable
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.MaxSnapshotAge == 0 {
		options.MaxSnapshotAge = 5 * time.Second
	}
	if options.AllowedSkew == 0 {
		options.AllowedSkew = time.Second
	}
	if options.MaxSnapshotAge < time.Second || options.MaxSnapshotAge > 30*time.Second ||
		options.AllowedSkew < 0 || options.AllowedSkew > 5*time.Second {
		return nil, fmt.Errorf("%w: timing policy", ErrInvalidClaim)
	}
	return &Guard{
		authority:      authority,
		now:            options.Now,
		maxSnapshotAge: options.MaxSnapshotAge,
		allowedSkew:    options.AllowedSkew,
	}, nil
}

// Check obtains and evaluates a fresh snapshot. It must be called at the last
// possible point before provider, webhook, scheduler, payment, invoice, or
// another irreversible I/O operation.
func (guard *Guard) Check(ctx context.Context, claim Claim) error {
	if guard == nil || guard.authority == nil {
		return ErrAuthorityUnavailable
	}
	if ctx == nil || claim.DeploymentID == "" || claim.SiteID == "" || claim.Epoch == 0 ||
		stageRank(claim.MinimumStage) < stageRank(StageAPIEnabled) {
		return ErrInvalidClaim
	}
	if err := ctx.Err(); err != nil {
		return ErrAuthorityUnavailable
	}

	snapshot, err := guard.authority.Current(ctx)
	if err != nil {
		return ErrAuthorityUnavailable
	}
	if err := validateSnapshot(snapshot); err != nil {
		return err
	}

	now := guard.now().UTC()
	observedAt := snapshot.ObservedAt.UTC()
	validUntil := snapshot.ValidUntil.UTC()
	if observedAt.After(now.Add(guard.allowedSkew)) {
		return ErrFutureSnapshot
	}
	if !now.Before(validUntil) {
		return ErrSnapshotExpired
	}
	if now.Sub(observedAt) > guard.maxSnapshotAge {
		return ErrSnapshotStale
	}
	if snapshot.DeploymentID != claim.DeploymentID {
		return ErrDeploymentMismatch
	}
	if snapshot.ActiveSiteID != claim.SiteID {
		return ErrSiteMismatch
	}

	guard.mu.Lock()
	if snapshot.Epoch < guard.highestSeenEpoch {
		guard.mu.Unlock()
		return ErrEpochRollback
	}
	if snapshot.Epoch > guard.highestSeenEpoch {
		guard.highestSeenEpoch = snapshot.Epoch
	}
	guard.mu.Unlock()

	if snapshot.Epoch != claim.Epoch {
		return ErrEpochMismatch
	}
	if stageRank(snapshot.Stage) < stageRank(claim.MinimumStage) {
		return ErrStageInsufficient
	}
	return nil
}

func validateSnapshot(snapshot Snapshot) error {
	if snapshot.DeploymentID == "" || snapshot.ActiveSiteID == "" || snapshot.Epoch == 0 ||
		stageRank(snapshot.Stage) < 0 || snapshot.ObservedAt.IsZero() || snapshot.ValidUntil.IsZero() ||
		!snapshot.ValidUntil.After(snapshot.ObservedAt) {
		return ErrInvalidSnapshot
	}
	return nil
}

func stageRank(stage Stage) int {
	switch stage {
	case StageStandby:
		return 0
	case StageDatabasePromoted:
		return 1
	case StageAPIEnabled:
		return 2
	case StageProviderCanary:
		return 3
	case StageProviderEnabled:
		return 4
	case StageAsyncEnabled:
		return 5
	default:
		return -1
	}
}
