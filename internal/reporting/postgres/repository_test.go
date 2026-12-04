package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	testDeploymentID = "10000000-0000-4000-8000-000000000001"
	testTenantA      = "20000000-0000-4000-8000-000000000001"
	testTenantB      = "20000000-0000-4000-8000-000000000002"
	testActorID      = "30000000-0000-4000-8000-000000000001"
	testRequestID    = "40000000-0000-4000-8000-000000000001"
)

var testScope = platformpg.Scope{
	DeploymentID: testDeploymentID,
	TenantID:     testTenantA,
	ActorID:      testActorID,
	RequestID:    testRequestID,
}

type testRow struct{ payload []byte }

func (row testRow) Scan(destinations ...any) error {
	if len(destinations) != 1 {
		return errors.New("unexpected scan arity")
	}
	target, ok := destinations[0].(*[]byte)
	if !ok {
		return errors.New("unexpected scan target")
	}
	*target = append((*target)[:0], row.payload...)
	return nil
}

type testDB struct {
	mu        sync.Mutex
	payload   []byte
	query     string
	arguments []any
}

func (database *testDB) QueryRow(_ context.Context, query string, arguments ...any) Row {
	database.mu.Lock()
	database.query = query
	database.arguments = append([]any(nil), arguments...)
	payload := append([]byte(nil), database.payload...)
	database.mu.Unlock()
	return testRow{payload: payload}
}

type testTransactor struct {
	database      *testDB
	mu            sync.Mutex
	readCalls     int
	serialCalls   int
	readFailures  int
	retryFailures int
	lastScope     platformpg.Scope
}

func (transactions *testTransactor) WithinTenantTx(
	_ context.Context,
	scope platformpg.Scope,
	operation func(DBTX) error,
) error {
	transactions.mu.Lock()
	transactions.readCalls++
	transactions.lastScope = scope
	if transactions.readFailures > 0 {
		transactions.readFailures--
		transactions.mu.Unlock()
		return &pgconn.PgError{Code: "40001", Message: "read retry fixture"}
	}
	transactions.mu.Unlock()
	return operation(transactions.database)
}

func (transactions *testTransactor) WithinSerializableTenantTx(
	_ context.Context,
	scope platformpg.Scope,
	operation func(DBTX) error,
) error {
	transactions.mu.Lock()
	transactions.serialCalls++
	transactions.lastScope = scope
	if transactions.retryFailures > 0 {
		transactions.retryFailures--
		transactions.mu.Unlock()
		return &pgconn.PgError{Code: "40P01", Message: "deadlock retry fixture"}
	}
	transactions.mu.Unlock()
	return operation(transactions.database)
}

func TestExportCursorIsTenantBoundAndFiltersAreBounded(t *testing.T) {
	t.Parallel()
	database := &testDB{payload: []byte(`[
		{"id":"50000000-0000-4000-8000-000000000001","requested_at":"2026-08-24T10:00:00Z"},
		{"id":"50000000-0000-4000-8000-000000000002","requested_at":"2026-08-24T09:00:00Z"}
	]`)}
	transactions := &testTransactor{database: database}
	repository, err := NewWithTransactor(transactions, []byte(strings.Repeat("r", 32)))
	if err != nil {
		t.Fatal(err)
	}
	page, err := repository.Exports(context.Background(), testScope, PageRequest{Limit: 1}, "pending", "cost")
	if err != nil || len(page.Items) != 1 || page.NextCursor == "" {
		t.Fatalf("first page=%#v err=%v", page, err)
	}
	crossTenant := testScope
	crossTenant.TenantID = testTenantB
	_, err = repository.Exports(context.Background(), crossTenant, PageRequest{Limit: 1, Cursor: page.NextCursor}, "", "")
	if !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("cross-tenant cursor error=%v", err)
	}
	_, err = repository.Exports(context.Background(), testScope, PageRequest{Limit: MaxPageSize + 1}, "", "")
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("oversized page error=%v", err)
	}
	transactions.mu.Lock()
	defer transactions.mu.Unlock()
	if transactions.readCalls != 1 || transactions.lastScope != testScope {
		t.Fatalf("rejected cursor/limit reached transaction: calls=%d scope=%#v", transactions.readCalls, transactions.lastScope)
	}
}

func TestExportMutationRetriesButReportReadDoesNot(t *testing.T) {
	t.Parallel()
	database := &testDB{payload: []byte(`{"id":"50000000-0000-4000-8000-000000000001","status":"pending"}`)}
	transactions := &testTransactor{database: database, retryFailures: 2}
	repository, err := NewWithTransactor(transactions, []byte(strings.Repeat("r", 32)))
	if err != nil {
		t.Fatal(err)
	}
	result, err := repository.Enqueue(context.Background(), testScope, ExportInput{
		ID: "50000000-0000-4000-8000-000000000001", ReportCode: "cost", Format: "csv",
		Filters:        json.RawMessage(`{"from":"2026-08-01T00:00:00Z","until":"2026-08-24T00:00:00Z"}`),
		IdempotencyKey: "export-test-key-00000001", Reason: "monthly_export",
		At: time.Date(2026, 8, 24, 10, 0, 0, 0, time.UTC),
	})
	if err != nil || !json.Valid(result) {
		t.Fatalf("enqueue result=%s err=%v", result, err)
	}
	transactions.mu.Lock()
	if transactions.serialCalls != 3 || transactions.lastScope != testScope {
		t.Fatalf("retry/scope mismatch: calls=%d scope=%#v", transactions.serialCalls, transactions.lastScope)
	}
	transactions.mu.Unlock()
	database.mu.Lock()
	if !strings.Contains(database.query, "control_enqueue_export") || len(database.arguments) != 11 {
		t.Fatalf("unexpected RPC: %q args=%d", database.query, len(database.arguments))
	}
	database.mu.Unlock()

	transactions.mu.Lock()
	transactions.readFailures = 1
	transactions.mu.Unlock()
	_, err = repository.Report(context.Background(), testScope, "cost",
		time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 8, 2, 0, 0, 0, 0, time.UTC))
	if !errors.Is(err, ErrRetryable) {
		t.Fatalf("read unexpectedly retried or hid retry signal: %v", err)
	}
	transactions.mu.Lock()
	defer transactions.mu.Unlock()
	if transactions.readCalls != 1 {
		t.Fatalf("read transaction retried %d times", transactions.readCalls)
	}
}

func TestReportWindowAndCodeFailBeforeDatabase(t *testing.T) {
	t.Parallel()
	transactions := &testTransactor{database: &testDB{payload: []byte(`{}`)}}
	repository, err := NewWithTransactor(transactions, []byte(strings.Repeat("r", 32)))
	if err != nil {
		t.Fatal(err)
	}
	from := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, testCase := range []struct {
		code        string
		from, until time.Time
	}{
		{code: "arbitrary_sql", from: from, until: from.Add(time.Hour)},
		{code: "cost", from: from, until: from.Add(367 * 24 * time.Hour)},
	} {
		_, err = repository.Report(context.Background(), testScope, testCase.code, testCase.from, testCase.until)
		if !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("invalid report %#v error=%v", testCase, err)
		}
	}
	transactions.mu.Lock()
	defer transactions.mu.Unlock()
	if transactions.readCalls != 0 || transactions.serialCalls != 0 {
		t.Fatalf("invalid report reached database: read=%d write=%d", transactions.readCalls, transactions.serialCalls)
	}
}
