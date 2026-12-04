package postgres

import (
	"context"
	"crypto/sha256"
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
	retryFailures int
	lastScope     platformpg.Scope
}

func (transactions *testTransactor) WithinTenantTx(
	ctx context.Context,
	scope platformpg.Scope,
	operation func(DBTX) error,
) error {
	transactions.mu.Lock()
	transactions.readCalls++
	transactions.lastScope = scope
	transactions.mu.Unlock()
	return operation(transactions.database)
}

func (transactions *testTransactor) WithinSerializableTenantTx(
	ctx context.Context,
	scope platformpg.Scope,
	operation func(DBTX) error,
) error {
	transactions.mu.Lock()
	transactions.serialCalls++
	transactions.lastScope = scope
	if transactions.retryFailures > 0 {
		transactions.retryFailures--
		transactions.mu.Unlock()
		return &pgconn.PgError{Code: "40001", Message: "serialization retry fixture"}
	}
	transactions.mu.Unlock()
	return operation(transactions.database)
}

func TestLedgerCursorIsBoundToTenantAndLimitIsBounded(t *testing.T) {
	t.Parallel()
	database := &testDB{payload: []byte(`[
		{"id":"50000000-0000-4000-8000-000000000001","occurred_at":"2026-08-24T10:00:00Z"},
		{"id":"50000000-0000-4000-8000-000000000002","occurred_at":"2026-08-24T09:00:00Z"}
	]`)}
	transactions := &testTransactor{database: database}
	repository, err := NewWithTransactor(transactions, []byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	page, err := repository.Ledger(context.Background(), testScope, PageRequest{Limit: 1}, "", nil, nil)
	if err != nil || len(page.Items) != 1 || page.NextCursor == "" {
		t.Fatalf("first page=%#v err=%v", page, err)
	}
	crossTenant := testScope
	crossTenant.TenantID = testTenantB
	_, err = repository.Ledger(context.Background(), crossTenant, PageRequest{Limit: 1, Cursor: page.NextCursor}, "", nil, nil)
	if !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("cross-tenant cursor error=%v", err)
	}
	_, err = repository.Ledger(context.Background(), testScope, PageRequest{Limit: MaxPageSize + 1}, "", nil, nil)
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("oversized page error=%v", err)
	}
	transactions.mu.Lock()
	defer transactions.mu.Unlock()
	if transactions.readCalls != 1 || transactions.lastScope != testScope {
		t.Fatalf("rejected cursor/limit reached transaction: calls=%d scope=%#v", transactions.readCalls, transactions.lastScope)
	}
}

func TestPaymentMutationRetriesSerializationAndNeverPassesPlainToken(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 24, 10, 0, 0, 0, time.UTC)
	database := &testDB{payload: []byte(`{
		"id":"50000000-0000-4000-8000-000000000001",
		"wallet_id":"50000000-0000-4000-8000-000000000002",
		"order_reference":"order-42","amount_minor":12550,"currency":"TRY",
		"status":"initiated","created_at":"2026-08-24T10:00:00Z"
	}`)}
	transactions := &testTransactor{database: database, retryFailures: 2}
	repository, err := NewWithTransactor(transactions, []byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	tokenHash := sha256.Sum256([]byte("tenant-bound-opaque-token"))
	result, err := repository.StartPayment(context.Background(), testScope, StartPayment{
		PaymentID:      "50000000-0000-4000-8000-000000000001",
		WalletID:       "50000000-0000-4000-8000-000000000002",
		OrderReference: "order-42", AmountMinor: 12550, Currency: "TRY",
		PaymentMethodTokenHash: tokenHash, Reason: "wallet_top_up", At: now,
	})
	if err != nil || result.Status != "initiated" {
		t.Fatalf("start result=%#v err=%v", result, err)
	}
	transactions.mu.Lock()
	if transactions.serialCalls != 3 || transactions.lastScope != testScope {
		t.Fatalf("retry/scope mismatch: calls=%d scope=%#v", transactions.serialCalls, transactions.lastScope)
	}
	transactions.mu.Unlock()
	database.mu.Lock()
	defer database.mu.Unlock()
	if !strings.Contains(database.query, "control_start_payment") || len(database.arguments) != 12 {
		t.Fatalf("unexpected RPC call: %q args=%d", database.query, len(database.arguments))
	}
	storedHash, ok := database.arguments[9].([]byte)
	if !ok || string(storedHash) != string(tokenHash[:]) {
		t.Fatalf("repository did not pass only the expected token hash: %#v", database.arguments[9])
	}
}

func TestRetryExhaustionIsExplicitlyRetryable(t *testing.T) {
	t.Parallel()
	database := &testDB{payload: []byte(`{}`)}
	transactions := &testTransactor{database: database, retryFailures: 3}
	repository, err := NewWithTransactor(transactions, []byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	_, err = repository.OpenSettlement(context.Background(), testScope, SettlementOpen{
		SettlementID:   "50000000-0000-4000-8000-000000000001",
		ImportID:       "50000000-0000-4000-8000-000000000002",
		SourceObjectID: "50000000-0000-4000-8000-000000000003", ProviderCode: "mock_provider",
		PeriodStart: time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC),
		PeriodEnd:   time.Date(2026, 8, 2, 0, 0, 0, 0, time.UTC),
		Currency:    "TRY", SourceContentHash: sha256.Sum256([]byte("fixture")),
		IdempotencyKey: "settlement-test-key-000001", Reason: "provider_cdr_import", At: time.Date(2026, 8, 24, 10, 0, 0, 0, time.UTC),
	})
	if !errors.Is(err, ErrRetryable) {
		t.Fatalf("retry exhaustion error=%v", err)
	}
}
