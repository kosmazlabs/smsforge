// Package scheduler owns the fenced campaign schedule claim loop. It performs
// no recipient dispatch itself; the only side effect is one atomic database
// transition plus a PII-free campaign run event.
package scheduler

import (
	"context"
	"errors"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
)

var (
	ErrInvalidConfig = errors.New("campaign scheduler: invalid configuration")
	ErrUnavailable   = errors.New("campaign scheduler: unavailable")
)

type Claim struct {
	DeploymentID string
	SiteID       string
	ActorID      string
	RequestID    string
	Epoch        uint64
	Limit        int
}

type RunRequest struct {
	EventID     string    `json:"event_id"`
	TenantID    string    `json:"tenant_id"`
	CampaignID  string    `json:"campaign_id"`
	SnapshotID  string    `json:"snapshot_id"`
	ScheduleID  string    `json:"schedule_id"`
	ScheduledAt time.Time `json:"scheduled_at"`
	ClaimedAt   time.Time `json:"claimed_at"`
	SiteID      string    `json:"site_id"`
	Epoch       uint64    `json:"deployment_epoch"`
}

type Repository interface {
	ClaimDue(context.Context, Claim) ([]RunRequest, error)
}

type IDPort interface{ NewID() (string, error) }
type Clock interface{ Now() time.Time }

type Config struct {
	DeploymentID string
	SiteID       string
	ActorID      string
	Repository   Repository
	Authority    fencing.Authority
	Guard        *fencing.Guard
	IDs          IDPort
	Clock        Clock
	Limit        int
	PollInterval time.Duration
}

type Worker struct {
	config Config
}

func New(config Config) (*Worker, error) {
	if config.DeploymentID == "" || config.SiteID == "" || config.ActorID == "" ||
		config.Repository == nil || config.Authority == nil || config.Guard == nil ||
		config.IDs == nil || config.Clock == nil || config.Limit < 1 || config.Limit > 100 ||
		config.PollInterval < 25*time.Millisecond || config.PollInterval > time.Minute {
		return nil, ErrInvalidConfig
	}
	return &Worker{config: config}, nil
}

// Ready proves that the independent authority currently grants this exact
// primary site the asynchronous stage. No cached readiness result authorizes a
// later claim; RunOnce repeats the guard immediately before the database RPC.
func (worker *Worker) Ready(ctx context.Context) error {
	if worker == nil || ctx == nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	snapshot, err := worker.config.Authority.Current(ctx)
	if err != nil || snapshot.Epoch == 0 {
		return ErrUnavailable
	}
	if err := worker.config.Guard.Check(ctx, fencing.Claim{
		DeploymentID: worker.config.DeploymentID, SiteID: worker.config.SiteID,
		Epoch: snapshot.Epoch, MinimumStage: fencing.StageAsyncEnabled,
	}); err != nil {
		return errors.Join(ErrUnavailable, err)
	}
	return nil
}

func (worker *Worker) RunOnce(ctx context.Context) (int, error) {
	if worker == nil || ctx == nil || ctx.Err() != nil {
		return 0, ErrUnavailable
	}
	snapshot, err := worker.config.Authority.Current(ctx)
	if err != nil || snapshot.Epoch == 0 {
		return 0, ErrUnavailable
	}
	if err := worker.config.Guard.Check(ctx, fencing.Claim{
		DeploymentID: worker.config.DeploymentID, SiteID: worker.config.SiteID,
		Epoch: snapshot.Epoch, MinimumStage: fencing.StageAsyncEnabled,
	}); err != nil {
		return 0, errors.Join(ErrUnavailable, err)
	}
	requestID, err := worker.config.IDs.NewID()
	if err != nil || requestID == "" || worker.config.Clock.Now().UTC().IsZero() {
		return 0, ErrUnavailable
	}
	claimed, err := worker.config.Repository.ClaimDue(ctx, Claim{
		DeploymentID: worker.config.DeploymentID, SiteID: worker.config.SiteID,
		ActorID: worker.config.ActorID, RequestID: requestID,
		Epoch: snapshot.Epoch, Limit: worker.config.Limit,
	})
	if err != nil {
		return 0, errors.Join(ErrUnavailable, err)
	}
	for _, run := range claimed {
		if run.SiteID != worker.config.SiteID || run.Epoch != snapshot.Epoch ||
			run.TenantID == "" || run.CampaignID == "" || run.EventID == "" || run.SnapshotID == "" {
			return 0, ErrUnavailable
		}
	}
	return len(claimed), nil
}

func (worker *Worker) Run(ctx context.Context) error {
	if worker == nil || ctx == nil {
		return ErrInvalidConfig
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			_, err := worker.RunOnce(ctx)
			if err != nil && ctx.Err() == nil {
				return err
			}
			timer.Reset(worker.config.PollInterval)
		}
	}
}
