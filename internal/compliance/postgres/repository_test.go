package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	complianceDeployment = "10000000-0000-4000-8000-000000000001"
	complianceTenant     = "20000000-0000-4000-8000-000000000001"
	complianceActor      = "30000000-0000-4000-8000-000000000001"
	complianceRequest    = "40000000-0000-4000-8000-000000000001"
	complianceBrand      = "50000000-0000-4000-8000-000000000001"
)

type consentRow struct {
	raw []byte
	err error
}

func (row consentRow) Scan(destinations ...any) error {
	if row.err != nil {
		return row.err
	}
	if len(destinations) != 1 {
		return errors.New("unexpected scan shape")
	}
	destination, ok := destinations[0].(*[]byte)
	if !ok {
		return errors.New("unexpected scan destination")
	}
	*destination = append((*destination)[:0], row.raw...)
	return nil
}

type consentDB struct {
	query string
	args  []any
	row   consentRow
}

func (database *consentDB) QueryRow(_ context.Context, query string, args ...any) Row {
	database.query, database.args = query, append([]any(nil), args...)
	return database.row
}

type consentTransactions struct {
	database     *consentDB
	scope        platformpostgres.Scope
	serializable bool
	err          error
}

func (transactions *consentTransactions) WithinTenantTx(
	_ context.Context,
	scope platformpostgres.Scope,
	fn func(DBTX) error,
) error {
	transactions.scope, transactions.serializable = scope, false
	if transactions.err != nil {
		return transactions.err
	}
	return fn(transactions.database)
}

func (transactions *consentTransactions) WithinSerializableTenantTx(
	_ context.Context,
	scope platformpostgres.Scope,
	fn func(DBTX) error,
) error {
	transactions.scope, transactions.serializable = scope, true
	if transactions.err != nil {
		return transactions.err
	}
	return fn(transactions.database)
}

func TestApplyRETUsesSerializableTokenOnlyRPC(t *testing.T) {
	t.Parallel()
	database := &consentDB{row: consentRow{raw: []byte(`{
		"id":"60000000-0000-4000-8000-000000000003",
		"brand_id":"50000000-0000-4000-8000-000000000001",
		"status":"RET","source":"consent_api",
		"occurred_at":"2026-08-24T10:00:00Z","committed_at":"2026-08-24T10:00:01Z",
		"cancelled_recipient_count":2,"replayed":false
	}`)}}
	transactions := &consentTransactions{database: database}
	repository, err := NewWithTransactor(transactions)
	if err != nil {
		t.Fatal(err)
	}
	token := [32]byte{1, 2, 3}
	scope := consentScope()
	result, err := repository.ApplyRET(context.Background(), scope, ApplyRET{
		BrandID: complianceBrand, RecipientToken: token,
		OccurredAt:    time.Date(2026, 8, 24, 10, 0, 0, 0, time.UTC),
		ConsentID:     "60000000-0000-4000-8000-000000000001",
		JobID:         "60000000-0000-4000-8000-000000000002",
		EventID:       "60000000-0000-4000-8000-000000000003",
		SuppressionID: "60000000-0000-4000-8000-000000000004",
		OutboxID:      "60000000-0000-4000-8000-000000000005",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "RET" || !transactions.serializable || transactions.scope != scope ||
		!strings.Contains(database.query, "compliance.control_apply_ret") || len(database.args) != 12 {
		t.Fatalf("RET did not use the scoped serializable RPC: result=%#v tx=%#v query=%q args=%#v", result, transactions, database.query, database.args)
	}
	if _, ok := database.args[5].([]byte); !ok {
		t.Fatalf("recipient plaintext reached repository args: %#v", database.args[5])
	}
}

func TestConsentRejectsZeroTokenAndClassifiesDeadlock(t *testing.T) {
	t.Parallel()
	transactions := &consentTransactions{database: &consentDB{}}
	repository, err := NewWithTransactor(transactions)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.GetConsent(context.Background(), consentScope(), complianceBrand, [32]byte{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("zero token accepted: %v", err)
	}
	transactions.err = &pgconn.PgError{Code: "40P01"}
	if _, err := repository.GetConsent(context.Background(), consentScope(), complianceBrand, [32]byte{1}); !errors.Is(err, ErrRetryable) {
		t.Fatalf("deadlock classification=%v", err)
	}
}

func consentScope() platformpostgres.Scope {
	return platformpostgres.Scope{
		DeploymentID: complianceDeployment, TenantID: complianceTenant,
		ActorID: complianceActor, RequestID: complianceRequest,
	}
}
