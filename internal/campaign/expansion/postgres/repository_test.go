package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/kosmazlabs/smsforge/internal/campaign/expansion"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	testDeployment = "10000000-0000-4000-8000-000000000001"
	testSite       = "20000000-0000-4000-8000-000000000001"
	testWorker     = "30000000-0000-4000-8000-000000000001"
	testActor      = "40000000-0000-4000-8000-000000000001"
	testRequest    = "50000000-0000-4000-8000-000000000001"
	testJob        = "60000000-0000-4000-8000-000000000001"
	testContact    = "70000000-0000-4000-8000-000000000001"
	testVariant    = "80000000-0000-4000-8000-000000000001"
)

type captureRunner struct {
	scope  platformpostgres.Scope
	query  string
	args   []any
	result string
	calls  int
}

func (runner *captureRunner) WithinDeployment(
	_ context.Context,
	scope platformpostgres.Scope,
	callback func(transaction) error,
) error {
	runner.scope = scope
	runner.calls++
	return callback(captureTransaction{runner: runner})
}

type captureTransaction struct{ runner *captureRunner }

func (tx captureTransaction) QueryRow(_ context.Context, query string, args ...any) row {
	tx.runner.query, tx.runner.args = query, args
	return captureRow{result: tx.runner.result}
}

type captureRow struct{ result string }

func (result captureRow) Scan(destinations ...any) error {
	if len(destinations) != 1 {
		return errors.New("unexpected scan")
	}
	target, ok := destinations[0].(*string)
	if !ok {
		return errors.New("unexpected destination")
	}
	*target = result.result
	return nil
}

func validApply() expansion.Apply {
	token := strings.Repeat("1", 64)
	source := strings.Repeat("2", 64)
	variables := strings.Repeat("3", 64)
	body := strings.Repeat("4", 64)
	quote := strings.Repeat("5", 64)
	item := expansion.Item{
		ID: testJob, ContactID: testContact, VariantID: testVariant,
		RecipientToken: token, SourceHash: source,
		VariablesCiphertext: json.RawMessage(`{"opaque":true}`), VariablesHash: variables,
		RenderedBodyHash: body, QuoteHash: quote,
	}
	item.ItemHash = expansion.ItemEvidenceHash(item.ContactID, item.RecipientToken,
		item.VariantID, item.SourceHash, item.VariablesHash, item.RenderedBodyHash, item.QuoteHash)
	return expansion.Apply{
		Lease: expansion.Lease{DeploymentID: testDeployment, SiteID: testSite,
			WorkerID: testWorker, ActorID: testActor, RequestID: testRequest,
			JobID: testJob, Epoch: 9},
		NextCursor: testContact, ScannedDelta: 1, TotalDelta: 1, EligibleDelta: 1,
		PriceVersion: "price-v1", PriorManifestHash: strings.Repeat("6", 64),
		NextManifestHash: strings.Repeat("7", 64), SourceHash: strings.Repeat("8", 64),
		Items: []expansion.Item{item},
	}
}

func TestApplyUsesDeploymentScopeAndBoundedRPC(t *testing.T) {
	runner := &captureRunner{result: "replay"}
	repository, err := newWithRunner(runner, testDeployment)
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.Apply(context.Background(), validApply()); err != nil {
		t.Fatal(err)
	}
	if runner.calls != 1 || runner.scope.DeploymentID != testDeployment ||
		runner.scope.TenantID != "" || runner.scope.ActorID != testActor ||
		runner.scope.RequestID != testRequest ||
		!strings.Contains(runner.query, "campaign.expander_apply_batch") || len(runner.args) != 20 {
		t.Fatalf("scope/query mismatch: calls=%d scope=%#v query=%q args=%d",
			runner.calls, runner.scope, runner.query, len(runner.args))
	}
}

func TestApplyFailsClosedBeforeRPCForImpossibleCountsOrMissingPrice(t *testing.T) {
	for name, mutate := range map[string]func(*expansion.Apply){
		"total_exceeds_scanned":  func(input *expansion.Apply) { input.TotalDelta = 2 },
		"eligible_without_price": func(input *expansion.Apply) { input.PriceVersion = "" },
	} {
		t.Run(name, func(t *testing.T) {
			runner := &captureRunner{result: "applied"}
			repository, err := newWithRunner(runner, testDeployment)
			if err != nil {
				t.Fatal(err)
			}
			input := validApply()
			mutate(&input)
			if err := repository.Apply(context.Background(), input); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("invalid apply was not rejected: %v", err)
			}
			if runner.calls != 0 {
				t.Fatalf("invalid apply reached RPC: %d", runner.calls)
			}
		})
	}
}
