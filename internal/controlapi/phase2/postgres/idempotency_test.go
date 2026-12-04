package postgres

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/controlapi/phase2"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	testDeployment = "30000000-0000-4000-8000-000000000001"
	testTenant     = "40000000-0000-4000-8000-00000000000a"
	testActor      = "50000000-0000-4000-8000-00000000000a"
)

type scriptedRow struct {
	scan func([]any) error
}

func (row scriptedRow) Scan(destinations ...any) error {
	if row.scan == nil {
		return errors.New("unexpected scan")
	}
	return row.scan(destinations)
}

type queryCall struct {
	query     string
	arguments []any
}

type scriptedTransactions struct {
	mu            sync.Mutex
	rows          []Row
	calls         []queryCall
	scopes        []platformpostgres.Scope
	contextErrors []error
}

func (transactions *scriptedTransactions) WithinTenantTx(
	ctx context.Context,
	scope platformpostgres.Scope,
	callback func(DBTX) error,
) error {
	transactions.mu.Lock()
	transactions.scopes = append(transactions.scopes, scope)
	transactions.contextErrors = append(transactions.contextErrors, ctx.Err())
	transactions.mu.Unlock()
	return callback(scriptedDatabase{transactions: transactions})
}

type scriptedDatabase struct {
	transactions *scriptedTransactions
}

func (database scriptedDatabase) QueryRow(_ context.Context, query string, arguments ...any) Row {
	database.transactions.mu.Lock()
	defer database.transactions.mu.Unlock()
	database.transactions.calls = append(database.transactions.calls, queryCall{
		query: query, arguments: append([]any(nil), arguments...),
	})
	if len(database.transactions.rows) == 0 {
		return scriptedRow{scan: func([]any) error { return errors.New("no scripted row") }}
	}
	row := database.transactions.rows[0]
	database.transactions.rows = database.transactions.rows[1:]
	return row
}

func claimResult(decision string, status *int32, headers, body []byte) Row {
	return scriptedRow{scan: func(destinations []any) error {
		if len(destinations) != 4 {
			return errors.New("invalid claim scan")
		}
		*destinations[0].(*string) = decision
		*destinations[1].(**int32) = status
		*destinations[2].(*[]byte) = append([]byte(nil), headers...)
		*destinations[3].(*[]byte) = append([]byte(nil), body...)
		return nil
	}}
}

func booleanResult(value bool) Row {
	return scriptedRow{scan: func(destinations []any) error {
		if len(destinations) != 1 {
			return errors.New("invalid boolean scan")
		}
		*destinations[0].(*bool) = value
		return nil
	}}
}

func errorResult(err error) Row {
	return scriptedRow{scan: func([]any) error { return err }}
}

func validRequestFixture() phase2.IdempotencyRequest {
	return phase2.IdempotencyRequest{
		DeploymentID: testDeployment,
		TenantID:     testTenant,
		ActorID:      testActor,
		Operation:    "contacts.create",
		Key:          "phase2-test-key-00000001",
		RequestHash:  [32]byte{1, 2, 3},
	}
}

func newTestStore(t *testing.T, transactions *scriptedTransactions) *Store {
	t.Helper()
	store, err := NewWithTransactor(transactions, Config{
		TTL: time.Hour, MaxEntries: 100, FinalizeTimeout: time.Second,
	})
	if err != nil {
		t.Fatalf("NewWithTransactor: %v", err)
	}
	return store
}

func TestExecuteClaimsAndCompletesDurably(t *testing.T) {
	transactions := &scriptedTransactions{rows: []Row{
		claimResult("claimed", nil, nil, nil), booleanResult(true),
	}}
	store := newTestStore(t, transactions)
	original := phase2.StoredResponse{
		Status: http.StatusCreated,
		Header: http.Header{"Content-Type": {"application/json; charset=utf-8"}},
		Body:   []byte("{\"id\":\"one\"}\n"),
	}
	response, replayed, err := store.Execute(context.Background(), validRequestFixture(), func() (phase2.StoredResponse, error) {
		return original, nil
	})
	if err != nil || replayed || response.Status != original.Status ||
		string(response.Body) != string(original.Body) || !store.Durable() {
		t.Fatalf("unexpected result: response=%+v replayed=%v err=%v", response, replayed, err)
	}
	response.Body[0] = 'X'
	if original.Body[0] == 'X' {
		t.Fatal("response was not cloned")
	}
	if len(transactions.calls) != 2 ||
		!strings.Contains(transactions.calls[0].query, "http_idempotency_claim") ||
		!strings.Contains(transactions.calls[1].query, "http_idempotency_complete") {
		t.Fatalf("unexpected SQL sequence: %+v", transactions.calls)
	}
	for _, scope := range transactions.scopes {
		if scope.DeploymentID != testDeployment || scope.TenantID != testTenant ||
			scope.ActorID != testActor || scope.RequestID != "" {
			t.Fatalf("unsafe scope: %+v", scope)
		}
	}
}

func TestExecuteReplaysCanonicalStoredResponseWithoutCallback(t *testing.T) {
	status := int32(http.StatusCreated)
	transactions := &scriptedTransactions{rows: []Row{
		claimResult("replay", &status, []byte(`{"content-type":"application/json"}`), []byte(`{"ok":true}`)),
	}}
	store := newTestStore(t, transactions)
	called := false
	response, replayed, err := store.Execute(context.Background(), validRequestFixture(), func() (phase2.StoredResponse, error) {
		called = true
		return phase2.StoredResponse{}, nil
	})
	if err != nil || !replayed || called || response.Status != http.StatusCreated ||
		response.Header.Get("Content-Type") != "application/json" || string(response.Body) != `{"ok":true}` {
		t.Fatalf("unexpected replay: response=%+v replayed=%v called=%v err=%v", response, replayed, called, err)
	}
}

func TestExecuteMapsClaimDecisionsFailClosed(t *testing.T) {
	tests := []struct {
		decision string
		want     error
	}{
		{decision: "conflict", want: phase2.ErrIdempotencyConflict},
		{decision: "in_flight", want: phase2.ErrIdempotencyCapacity},
		{decision: "capacity", want: phase2.ErrIdempotencyCapacity},
		{decision: "invented", want: phase2.ErrIdempotencyCapacity},
	}
	for _, test := range tests {
		t.Run(test.decision, func(t *testing.T) {
			transactions := &scriptedTransactions{rows: []Row{claimResult(test.decision, nil, nil, nil)}}
			store := newTestStore(t, transactions)
			called := false
			_, _, err := store.Execute(context.Background(), validRequestFixture(), func() (phase2.StoredResponse, error) {
				called = true
				return phase2.StoredResponse{}, nil
			})
			if !errors.Is(err, test.want) || called {
				t.Fatalf("decision=%q err=%v called=%v", test.decision, err, called)
			}
		})
	}
}

func TestExecuteMarksCallbackFailureUnknownUsingUncancelledContext(t *testing.T) {
	transactions := &scriptedTransactions{rows: []Row{
		claimResult("claimed", nil, nil, nil), booleanResult(true),
	}}
	store := newTestStore(t, transactions)
	ctx, cancel := context.WithCancel(context.Background())
	callbackErr := errors.New("mutation outcome unavailable")
	_, _, err := store.Execute(ctx, validRequestFixture(), func() (phase2.StoredResponse, error) {
		cancel()
		return phase2.StoredResponse{}, callbackErr
	})
	if !errors.Is(err, callbackErr) || len(transactions.calls) != 2 ||
		!strings.Contains(transactions.calls[1].query, "mark_unknown") {
		t.Fatalf("callback failure not preserved safely: err=%v calls=%+v", err, transactions.calls)
	}
	if len(transactions.contextErrors) != 2 || transactions.contextErrors[1] != nil {
		t.Fatalf("finalization inherited cancellation: %+v", transactions.contextErrors)
	}
}

func TestExecuteMarksInvalidOrUncommittedResponseUnknown(t *testing.T) {
	t.Run("invalid-response", func(t *testing.T) {
		transactions := &scriptedTransactions{rows: []Row{
			claimResult("claimed", nil, nil, nil), booleanResult(true),
		}}
		store := newTestStore(t, transactions)
		_, _, err := store.Execute(context.Background(), validRequestFixture(), func() (phase2.StoredResponse, error) {
			return phase2.StoredResponse{
				Status: http.StatusCreated, Header: http.Header{"Set-Cookie": {"secret=value"}},
			}, nil
		})
		if !errors.Is(err, phase2.ErrIdempotencyCapacity) || len(transactions.calls) != 2 ||
			!strings.Contains(transactions.calls[1].query, "mark_unknown") {
			t.Fatalf("invalid response did not fail closed: err=%v calls=%+v", err, transactions.calls)
		}
	})

	t.Run("completion-failure", func(t *testing.T) {
		transactions := &scriptedTransactions{rows: []Row{
			claimResult("claimed", nil, nil, nil), errorResult(errors.New("commit uncertain")), booleanResult(true),
		}}
		store := newTestStore(t, transactions)
		_, _, err := store.Execute(context.Background(), validRequestFixture(), func() (phase2.StoredResponse, error) {
			return phase2.StoredResponse{Status: http.StatusNoContent, Header: http.Header{}, Body: []byte{}}, nil
		})
		if !errors.Is(err, phase2.ErrIdempotencyCapacity) || len(transactions.calls) != 3 ||
			!strings.Contains(transactions.calls[2].query, "mark_unknown") {
			t.Fatalf("completion failure did not fail closed: err=%v calls=%+v", err, transactions.calls)
		}
	})
}

func TestExecuteMarksPanicUnknownAndRepanics(t *testing.T) {
	transactions := &scriptedTransactions{rows: []Row{
		claimResult("claimed", nil, nil, nil), booleanResult(true),
	}}
	store := newTestStore(t, transactions)
	defer func() {
		if recover() != "boom" {
			t.Fatal("panic was not preserved")
		}
		if len(transactions.calls) != 2 || !strings.Contains(transactions.calls[1].query, "mark_unknown") {
			t.Fatalf("panic outcome was not marked unknown: %+v", transactions.calls)
		}
	}()
	_, _, _ = store.Execute(context.Background(), validRequestFixture(), func() (phase2.StoredResponse, error) {
		panic("boom")
	})
}

func TestReplayAndConfigurationRejectMalformedState(t *testing.T) {
	status := int32(http.StatusOK)
	transactions := &scriptedTransactions{rows: []Row{
		claimResult("replay", &status, []byte(`{"set-cookie":"secret"}`), []byte(`{}`)),
	}}
	store := newTestStore(t, transactions)
	if _, _, err := store.Execute(context.Background(), validRequestFixture(), func() (phase2.StoredResponse, error) {
		return phase2.StoredResponse{}, nil
	}); !errors.Is(err, phase2.ErrIdempotencyCapacity) {
		t.Fatalf("malformed stored response accepted: %v", err)
	}

	invalidConfigs := []Config{
		{TTL: time.Second},
		{TTL: time.Hour + time.Nanosecond},
		{TTL: 8 * 24 * time.Hour},
		{TTL: time.Hour, MaxEntries: -1},
		{TTL: time.Hour, MaxEntries: 1_000_001},
		{TTL: time.Hour, FinalizeTimeout: 31 * time.Second},
	}
	for _, config := range invalidConfigs {
		if _, err := NewWithTransactor(&scriptedTransactions{}, config); !errors.Is(err, phase2.ErrInvalidConfig) {
			t.Fatalf("invalid config accepted: %+v err=%v", config, err)
		}
	}
	if _, err := NewWithTransactor(nil, Config{}); !errors.Is(err, phase2.ErrInvalidConfig) {
		t.Fatalf("nil transactor accepted: %v", err)
	}
	request := validRequestFixture()
	request.Operation = "Bad.Operation"
	if _, _, err := store.Execute(context.Background(), request, func() (phase2.StoredResponse, error) {
		return phase2.StoredResponse{}, nil
	}); !errors.Is(err, phase2.ErrInvalidRequest) {
		t.Fatalf("invalid operation accepted: %v", err)
	}
}
