package postgres

import (
	"context"
	"errors"
	"testing"

	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	repositoryDeployment = "10000000-0000-4000-8000-000000000001"
	repositoryTenant     = "20000000-0000-4000-8000-000000000001"
	repositoryActor      = "30000000-0000-4000-8000-000000000001"
	repositoryRequest    = "40000000-0000-4000-8000-000000000001"
)

type captureTransactor struct {
	calls int
	scope platformpostgres.Scope
	db    *captureDB
}

func (transactions *captureTransactor) WithinTenantTx(_ context.Context, scope platformpostgres.Scope, callback func(DBTX) error) error {
	transactions.calls++
	transactions.scope = scope
	return callback(transactions.db)
}

type captureDB struct {
	query string
	args  []any
}

func (database *captureDB) Query(_ context.Context, query string, arguments ...any) (Rows, error) {
	database.query, database.args = query, append([]any(nil), arguments...)
	return emptyRows{}, nil
}
func (*captureDB) QueryRow(context.Context, string, ...any) Row { return errorRow{} }

type emptyRows struct{}

func (emptyRows) Next() bool        { return false }
func (emptyRows) Scan(...any) error { return errors.New("unexpected scan") }
func (emptyRows) Err() error        { return nil }
func (emptyRows) Close()            {}

type errorRow struct{}

func (errorRow) Scan(...any) error { return errors.New("not found") }

func TestListMessagesBindsAuthoritativeScopeAndCapsPage(t *testing.T) {
	t.Parallel()
	database := &captureDB{}
	transactions := &captureTransactor{db: database}
	repository, err := NewWithTransactor(transactions, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	scope := platformpostgres.Scope{
		DeploymentID: repositoryDeployment, TenantID: repositoryTenant,
		ActorID: repositoryActor, RequestID: repositoryRequest,
	}
	page, err := repository.ListMessages(context.Background(), scope, PageRequest{Limit: MaxPageSize})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 0 || transactions.calls != 1 || transactions.scope != scope {
		t.Fatalf("unexpected tenant transaction: page=%#v calls=%d scope=%#v", page, transactions.calls, transactions.scope)
	}
	if len(database.args) != 2 || database.args[0] != repositoryTenant || database.args[1] != MaxPageSize+1 {
		t.Fatalf("tenant or page bound was not parameterized: %#v", database.args)
	}
}

func TestTamperedCursorAndInvalidScopeFailBeforeDatabase(t *testing.T) {
	t.Parallel()
	transactions := &captureTransactor{db: &captureDB{}}
	repository, err := NewWithTransactor(transactions, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	validScope := platformpostgres.Scope{
		DeploymentID: repositoryDeployment, TenantID: repositoryTenant,
		ActorID: repositoryActor, RequestID: repositoryRequest,
	}
	if _, err := repository.ListMessages(context.Background(), validScope, PageRequest{Cursor: "eyJ2IjoxfQ.invalid-signature"}); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("tampered cursor error=%v", err)
	}
	invalidScope := validScope
	invalidScope.TenantID = "20000000-0000-4000-8000-000000000002\r\n"
	if _, err := repository.ListMessages(context.Background(), invalidScope, PageRequest{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid scope error=%v", err)
	}
	if transactions.calls != 0 {
		t.Fatalf("invalid inputs reached database: %d", transactions.calls)
	}
}
