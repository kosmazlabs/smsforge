package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/kosmazlabs/smsforge/internal/ledger"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	deploymentID  = "10000000-0000-4000-8000-000000000001"
	tenantID      = "20000000-0000-4000-8000-000000000001"
	walletID      = "30000000-0000-4000-8000-000000000001"
	transactionID = "40000000-0000-4000-8000-000000000001"
	accountDebit  = "50000000-0000-4000-8000-000000000001"
	accountCredit = "60000000-0000-4000-8000-000000000001"
	holdID        = "70000000-0000-4000-8000-000000000001"
	requestID     = "80000000-0000-4000-8000-000000000001"
	actorID       = "90000000-0000-4000-8000-000000000001"
)

var postgresNow = time.Date(2026, 8, 24, 14, 0, 0, 0, time.UTC)

type fakeRow struct{ scan func(...any) error }

func (row fakeRow) Scan(destinations ...any) error { return row.scan(destinations...) }

type fakeDB struct {
	query func(string, []any) Row
}

func (database fakeDB) QueryRow(_ context.Context, query string, arguments ...any) Row {
	return database.query(query, arguments)
}

type fakeTransactor struct {
	database DBTX
	scope    platformpostgres.Scope
}

func (transaction *fakeTransactor) WithinTenantTx(
	_ context.Context,
	scope platformpostgres.Scope,
	callback func(DBTX) error,
) error {
	transaction.scope = scope
	return callback(transaction.database)
}

func scopedContext(t *testing.T) context.Context {
	t.Helper()
	ctx, err := WithRequestScope(context.Background(), RequestScope{
		ActorID: actorID, RequestID: requestID, Reason: "finance_test",
	})
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

func TestTopUpUsesBoundedRPCAndValidatesSnapshot(t *testing.T) {
	database := fakeDB{query: func(query string, arguments []any) Row {
		switch query {
		case topUpSQL:
			if len(arguments) != 9 || arguments[0] != tenantID || arguments[1] != walletID || arguments[6] != actorID {
				t.Fatalf("unexpected RPC arguments: %#v", arguments)
			}
			return fakeRow{scan: func(destinations ...any) error {
				*destinations[0].(*string), *destinations[1].(*bool) = transactionID, false
				return nil
			}}
		case transactionSQL:
			payload, _ := json.Marshal(map[string]any{
				"id": transactionID, "tenant_id": tenantID, "business_key": "topup-1",
				"reference_id": "payment-1", "currency": "TRY", "occurred_at": postgresNow,
				"postings": []map[string]any{
					{"account_id": accountDebit, "debit_minor": 100, "credit_minor": 0},
					{"account_id": accountCredit, "debit_minor": 0, "credit_minor": 100},
				},
			})
			return fakeRow{scan: func(destinations ...any) error {
				*destinations[0].(*[]byte) = payload
				return nil
			}}
		default:
			t.Fatalf("repository bypassed bounded RPC surface: %q", query)
			return fakeRow{}
		}
	}}
	transactions := &fakeTransactor{database: database}
	repository, err := NewWithTransactor(transactions, deploymentID)
	if err != nil {
		t.Fatal(err)
	}
	result, replayed, err := repository.TopUp(scopedContext(t), tenantID, walletID, "topup-1", "payment-1",
		ledger.Money{Minor: 100, Currency: "TRY"}, postgresNow)
	if err != nil || replayed || result.ID != transactionID || ledger.ValidateTransaction(result) != nil {
		t.Fatalf("result=%+v replayed=%v err=%v", result, replayed, err)
	}
	if transactions.scope.DeploymentID != deploymentID || transactions.scope.TenantID != tenantID ||
		transactions.scope.ActorID != actorID || transactions.scope.RequestID != requestID {
		t.Fatalf("unsafe transaction scope: %+v", transactions.scope)
	}
}

func TestReserveDecodesHashAndRejectsMalformedSnapshot(t *testing.T) {
	database := fakeDB{query: func(query string, arguments []any) Row {
		switch query {
		case reserveSQL:
			if priceHash, ok := arguments[7].([]byte); !ok || len(priceHash) != 32 {
				t.Fatalf("price hash was not decoded: %#v", arguments[7])
			}
			return fakeRow{scan: func(destinations ...any) error {
				*destinations[0].(*string), *destinations[1].(*string), *destinations[2].(*bool) = holdID, "active", false
				return nil
			}}
		case holdSQL:
			payload, _ := json.Marshal(map[string]any{
				"id": holdID, "tenant_id": tenantID, "wallet_id": walletID, "reference_id": "message-1",
				"amount_minor": 10, "currency": "TRY", "price_snapshot_hash": string(make([]byte, 64)),
				"status": "active", "created_at": postgresNow,
			})
			return fakeRow{scan: func(destinations ...any) error {
				*destinations[0].(*[]byte) = payload
				return nil
			}}
		default:
			t.Fatalf("unexpected query: %q", query)
			return fakeRow{}
		}
	}}
	repository, _ := NewWithTransactor(&fakeTransactor{database: database}, deploymentID)
	_, _, err := repository.Reserve(scopedContext(t), ledger.Hold{ID: holdID, TenantID: tenantID, WalletID: walletID,
		ReferenceID: "message-1", Amount: ledger.Money{Minor: 10, Currency: "TRY"},
		PriceSnapshotHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", CreatedAt: postgresNow})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("malformed database snapshot accepted: %v", err)
	}
}

func TestPostgresErrorsAreFailClosed(t *testing.T) {
	cases := []struct {
		code string
		want error
	}{
		{"P0001", ledger.ErrInsufficientFunds},
		{"23505", ledger.ErrIdempotencyConflict},
		{"55000", ledger.ErrHoldClosed},
		{"22023", ledger.ErrInvalidInput},
		{"42501", ErrInvalidScope},
		{"08006", ErrUnavailable},
	}
	for _, test := range cases {
		if err := classify(&pgconn.PgError{Code: test.code}); !errors.Is(err, test.want) {
			t.Errorf("code=%s err=%v want=%v", test.code, err, test.want)
		}
	}
	if _, err := WithRequestScope(context.Background(), RequestScope{ActorID: actorID, RequestID: requestID,
		Reason: "Bad Reason"}); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("invalid reason accepted: %v", err)
	}
}
