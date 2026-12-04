package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/kosmazlabs/smsforge/internal/campaign/scheduler"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	postgresDeployment = "10000000-0000-4000-8000-000000000001"
	postgresSite       = "20000000-0000-4000-8000-000000000001"
	postgresActor      = "30000000-0000-4000-8000-000000000001"
	postgresRequest    = "40000000-0000-4000-8000-000000000001"
)

type schedulerRow struct {
	raw []byte
	err error
}

func (item schedulerRow) Scan(destinations ...any) error {
	if item.err != nil {
		return item.err
	}
	if len(destinations) != 1 {
		return errors.New("unexpected scan shape")
	}
	target, ok := destinations[0].(*[]byte)
	if !ok {
		return errors.New("unexpected scan destination")
	}
	*target = append((*target)[:0], item.raw...)
	return nil
}

type schedulerTransaction struct {
	query string
	args  []any
	value schedulerRow
}

func (current *schedulerTransaction) QueryRow(_ context.Context, query string, args ...any) row {
	current.query = query
	current.args = append([]any(nil), args...)
	return current.value
}

type schedulerRunner struct {
	current *schedulerTransaction
	scope   platformpostgres.Scope
	calls   int
}

func (runner *schedulerRunner) WithinDeployment(
	_ context.Context,
	scope platformpostgres.Scope,
	callback func(transaction) error,
) error {
	runner.calls++
	runner.scope = scope
	return callback(runner.current)
}

func TestClaimDueUsesOnlyDeploymentScopedRPC(t *testing.T) {
	t.Parallel()
	transaction := &schedulerTransaction{value: schedulerRow{raw: []byte(`[{
		"event_id":"90000000-0000-4000-8000-000000000001",
		"tenant_id":"50000000-0000-4000-8000-000000000001",
		"campaign_id":"60000000-0000-4000-8000-000000000001",
		"snapshot_id":"70000000-0000-4000-8000-000000000001",
		"schedule_id":"80000000-0000-4000-8000-000000000001",
		"scheduled_at":"2026-08-24T11:59:00Z","claimed_at":"2026-08-24T12:00:00Z",
		"site_id":"20000000-0000-4000-8000-000000000001","deployment_epoch":7
	}]`)}}
	runner := &schedulerRunner{current: transaction}
	repository, err := newWithRunner(runner, postgresDeployment)
	if err != nil {
		t.Fatal(err)
	}
	result, err := repository.ClaimDue(context.Background(), scheduler.Claim{
		DeploymentID: postgresDeployment, SiteID: postgresSite, ActorID: postgresActor,
		RequestID: postgresRequest, Epoch: 7, Limit: 25,
	})
	if err != nil || len(result) != 1 || result[0].Epoch != 7 {
		t.Fatalf("claim result=%#v err=%v", result, err)
	}
	if runner.calls != 1 || runner.scope.DeploymentID != postgresDeployment ||
		runner.scope.ActorID != postgresActor || runner.scope.RequestID != postgresRequest ||
		runner.scope.TenantID != "" || !strings.Contains(transaction.query, "campaign.scheduler_claim_due") {
		t.Fatalf("deployment scope/query mismatch: runner=%#v query=%q", runner, transaction.query)
	}
	if len(transaction.args) != 6 || transaction.args[0] != postgresDeployment ||
		transaction.args[3] != postgresSite || transaction.args[4] != uint64(7) ||
		transaction.args[5] != 25 {
		t.Fatalf("claim arguments changed: %#v", transaction.args)
	}
}

func TestClaimDueRejectsCrossDeploymentAndMalformedProjection(t *testing.T) {
	t.Parallel()
	transaction := &schedulerTransaction{value: schedulerRow{raw: []byte(`not-json`)}}
	runner := &schedulerRunner{current: transaction}
	repository, err := newWithRunner(runner, postgresDeployment)
	if err != nil {
		t.Fatal(err)
	}
	claim := scheduler.Claim{
		DeploymentID: "10000000-0000-4000-8000-000000000002", SiteID: postgresSite,
		ActorID: postgresActor, RequestID: postgresRequest, Epoch: 7, Limit: 25,
	}
	if _, err := repository.ClaimDue(context.Background(), claim); !errors.Is(err, ErrInvalidConfig) || runner.calls != 0 {
		t.Fatalf("cross deployment reached database: err=%v calls=%d", err, runner.calls)
	}
	claim.DeploymentID = postgresDeployment
	if _, err := repository.ClaimDue(context.Background(), claim); !errors.Is(err, ErrUnavailable) || runner.calls != 1 {
		t.Fatalf("malformed projection classification=%v calls=%d", err, runner.calls)
	}
}
