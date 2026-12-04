package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/kosmazlabs/smsforge/internal/onboarding"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	deploymentA = "30000000-0000-4000-8000-000000000001"
	tenantA     = "40000000-0000-4000-8000-00000000000a"
	actorA      = "a4000000-0000-4000-8000-00000000000a"
	requestA    = "a4200000-0000-4000-8000-000000000001"
	appA        = "a4100000-0000-4000-8000-000000000001"
)

type fakeTransactor struct {
	scope platformpostgres.Scope
	db    *fakeDB
}

func (transaction *fakeTransactor) WithinTenantTx(
	_ context.Context,
	scope platformpostgres.Scope,
	callback func(DBTX) error,
) error {
	transaction.scope = scope
	return callback(transaction.db)
}

func (transaction *fakeTransactor) WithinSerializableTenantTx(
	ctx context.Context,
	scope platformpostgres.Scope,
	callback func(DBTX) error,
) error {
	return transaction.WithinTenantTx(ctx, scope, callback)
}

type fakeDB struct {
	query string
	args  []any
	row   Row
}

func (*fakeDB) Exec(context.Context, string, ...any) (int64, error) {
	return 0, errors.New("unexpected exec")
}

func (*fakeDB) Query(context.Context, string, ...any) (Rows, error) {
	return nil, errors.New("unexpected query")
}

func (database *fakeDB) QueryRow(_ context.Context, query string, arguments ...any) Row {
	database.query = query
	database.args = append([]any(nil), arguments...)
	return database.row
}

type scanRow func(...any) error

func (row scanRow) Scan(destinations ...any) error {
	return row(destinations...)
}

func TestCreateApplicationDerivesOwnershipAndActorFromScope(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	database := &fakeDB{row: scanRow(func(values ...any) error {
		*values[0].(*string) = appA
		*values[1].(*string) = "portal"
		*values[2].(*[]string) = []string{"sms"}
		*values[3].(*float64) = 0
		*values[4].(*onboarding.ApplicationStatus) = onboarding.ApplicationDraft
		*values[5].(**time.Time) = nil
		*values[6].(**time.Time) = nil
		*values[7].(*time.Time) = now
		*values[8].(*time.Time) = now
		return nil
	})}
	transaction := &fakeTransactor{db: database}
	repository, err := NewWithTransactor(transaction, []byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	scope := platformpostgres.Scope{
		DeploymentID: deploymentA, TenantID: tenantA,
		ActorID: actorA, RequestID: requestA,
	}
	result, err := repository.CreateApplication(context.Background(), scope, CreateApplication{
		ID: appA, Source: "portal", RequestedServices: []string{"sms"},
		CompanyIdentityToken: [32]byte{1},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.ID != appA || transaction.scope != scope {
		t.Fatalf("scope/result mismatch: scope=%#v result=%#v", transaction.scope, result)
	}
	if len(database.args) != 7 || database.args[1] != deploymentA ||
		database.args[2] != tenantA || database.args[6] != actorA {
		t.Fatalf("ownership was not derived from scope: %#v", database.args)
	}
}

func TestReviewBindsActorAndRequestFromScope(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	database := &fakeDB{row: scanRow(func(values ...any) error {
		*values[0].(*string) = "a4110000-0000-4000-8000-000000000001"
		*values[1].(*string) = appA
		*values[2].(*string) = actorA
		*values[3].(*string) = "start_review"
		*values[4].(*string) = "queue_claimed"
		*values[5].(*string) = "İnceleme başladı"
		*values[6].(*string) = "v1"
		*values[7].(*string) = requestA
		*values[8].(*time.Time) = now
		return nil
	})}
	transaction := &fakeTransactor{db: database}
	reviewer, err := NewReviewerWithTransactor(transaction)
	if err != nil {
		t.Fatal(err)
	}
	scope := platformpostgres.Scope{
		DeploymentID: deploymentA, TenantID: tenantA,
		ActorID: actorA, RequestID: requestA,
	}
	_, err = reviewer.ReviewApplication(context.Background(), scope, ReviewInput{
		ID:       "a4110000-0000-4000-8000-000000000001",
		TargetID: appA, Decision: "start_review", ReasonCode: "queue_claimed",
		ReasonText: "İnceleme başladı", PolicyVersion: "v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if database.args[4] != actorA || database.args[9] != requestA {
		t.Fatalf("review identity came from outside authorized scope: %#v", database.args)
	}
}

func TestCursorRejectsTamperingAndCapsPageSize(t *testing.T) {
	t.Parallel()
	codec := cursorCodec{key: []byte(strings.Repeat("c", 32))}
	cursor := codec.encode(time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC), appA)
	if _, err := codec.decode(cursor); err != nil {
		t.Fatal(err)
	}
	if _, err := codec.decode(cursor[:len(cursor)-1] + "0"); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("tampered cursor accepted: %v", err)
	}
	if _, _, err := codec.parsePage(PageRequest{Limit: MaxPageSize + 1}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("oversized page accepted: %v", err)
	}
}

func TestHighCardinalityAndInvalidDomainInputsAreRejectedBeforeDB(t *testing.T) {
	t.Parallel()
	repository, err := NewWithTransactor(
		&fakeTransactor{db: &fakeDB{}},
		[]byte(strings.Repeat("k", 32)),
	)
	if err != nil {
		t.Fatal(err)
	}
	scope := platformpostgres.Scope{
		DeploymentID: deploymentA, TenantID: tenantA,
		ActorID: actorA, RequestID: requestA,
	}
	invalidApplications := []CreateApplication{
		{ID: appA, Source: "portal", RequestedServices: []string{"sms"}},
		{ID: appA, Source: "portal", RequestedServices: []string{"sms", "sms"}, CompanyIdentityToken: [32]byte{1}},
		{ID: appA, Source: "portal", RequestedServices: []string{"sms", "otp", "api", "smpp", "reseller", "extra"}, CompanyIdentityToken: [32]byte{1}},
	}
	for index, input := range invalidApplications {
		if _, err := repository.CreateApplication(context.Background(), scope, input); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("application case %d reached DB: %v", index, err)
		}
	}
	if _, err := repository.CreateDomain(
		context.Background(), scope,
		"a4120000-0000-4000-8000-000000000001",
		"bad_domain", "dns_txt", [32]byte{1},
	); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid DNS name reached DB: %v", err)
	}
	if _, err := repository.CreateDomain(
		context.Background(), scope,
		"a4120000-0000-4000-8000-000000000001",
		"example.com", "dns_txt", [32]byte{},
	); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("zero challenge reached DB: %v", err)
	}
	if _, err := repository.AddApplicationDocument(
		context.Background(), scope,
		"a4130000-0000-4000-8000-000000000001", appA,
		"a4300000-0000-4000-8000-000000000001", "arbitrary",
	); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid document type reached DB: %v", err)
	}
}

func TestReviewDecisionAndPolicyAreBoundedBeforeDB(t *testing.T) {
	t.Parallel()
	reviewer, err := NewReviewerWithTransactor(&fakeTransactor{db: &fakeDB{}})
	if err != nil {
		t.Fatal(err)
	}
	scope := platformpostgres.Scope{
		DeploymentID: deploymentA, TenantID: tenantA,
		ActorID: actorA, RequestID: requestA,
	}
	base := ReviewInput{
		ID: "a4110000-0000-4000-8000-000000000001", TargetID: appA,
		Decision: "start_review", ReasonCode: "queue_claimed",
		ReasonText: "İnceleme başladı", PolicyVersion: "v1",
	}
	invalid := []ReviewInput{
		func() ReviewInput { value := base; value.Decision = "suspend"; return value }(),
		func() ReviewInput { value := base; value.PolicyVersion = strings.Repeat("x", 129); return value }(),
		func() ReviewInput { value := base; value.PolicyVersion = "v1\nforged"; return value }(),
	}
	for index, input := range invalid {
		if _, err := reviewer.ReviewApplication(context.Background(), scope, input); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("review case %d reached DB: %v", index, err)
		}
	}
}

func TestSerializationAndDeadlockErrorsAreExplicitlyRetryable(t *testing.T) {
	t.Parallel()
	for _, code := range []string{"40001", "40P01"} {
		if err := classify(&pgconn.PgError{Code: code}); !errors.Is(err, ErrRetryable) {
			t.Fatalf("SQLSTATE %s not classified retryable: %v", code, err)
		}
	}
}

func FuzzCursorNeverPanics(f *testing.F) {
	codec := cursorCodec{key: []byte(strings.Repeat("f", 32))}
	f.Add("")
	f.Add("not-a-cursor")
	f.Fuzz(func(t *testing.T, value string) {
		_, _ = codec.decode(value)
	})
}
