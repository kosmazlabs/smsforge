package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	repositoryDeployment = "10000000-0000-4000-8000-000000000001"
	repositoryTenantA    = "20000000-0000-4000-8000-000000000001"
	repositoryTenantB    = "20000000-0000-4000-8000-000000000002"
	repositoryActor      = "30000000-0000-4000-8000-000000000001"
	repositoryRequest    = "40000000-0000-4000-8000-000000000001"
	repositoryEntity     = "50000000-0000-4000-8000-000000000001"
	repositoryParent     = "60000000-0000-4000-8000-000000000001"
)

type repositoryRow struct {
	raw []byte
	err error
}

func (row repositoryRow) Scan(destinations ...any) error {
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

type repositoryDB struct {
	query string
	args  []any
	row   repositoryRow
}

func (database *repositoryDB) QueryRow(_ context.Context, query string, args ...any) Row {
	database.query = query
	database.args = append([]any(nil), args...)
	return database.row
}

type repositoryTransactions struct {
	database     *repositoryDB
	scope        platformpostgres.Scope
	serializable bool
	calls        int
	err          error
}

func (transactions *repositoryTransactions) WithinTenantTx(
	_ context.Context,
	scope platformpostgres.Scope,
	fn func(DBTX) error,
) error {
	transactions.scope, transactions.serializable, transactions.calls = scope, false, transactions.calls+1
	if transactions.err != nil {
		return transactions.err
	}
	return fn(transactions.database)
}

func (transactions *repositoryTransactions) WithinSerializableTenantTx(
	_ context.Context,
	scope platformpostgres.Scope,
	fn func(DBTX) error,
) error {
	transactions.scope, transactions.serializable, transactions.calls = scope, true, transactions.calls+1
	if transactions.err != nil {
		return transactions.err
	}
	return fn(transactions.database)
}

func TestCreateTemplateUsesSerializableTenantRPC(t *testing.T) {
	t.Parallel()
	database := &repositoryDB{row: repositoryRow{raw: []byte(`{
		"id":"50000000-0000-4000-8000-000000000001",
		"brand_id":"60000000-0000-4000-8000-000000000001",
		"name":"Transactional","message_class":"transactional","status":"draft",
		"current_version":0,"created_at":"2026-08-24T10:00:00Z","updated_at":"2026-08-24T10:00:00Z"
	}`)}}
	transactions := &repositoryTransactions{database: database}
	repository, err := NewWithTransactor(transactions, []byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	scope := repositoryScope(repositoryTenantA)
	result, err := repository.CreateTemplate(context.Background(), scope, CreateTemplate{
		ID: repositoryEntity, BrandID: repositoryParent, Name: " Transactional ", MessageClass: "transactional",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.ID != repositoryEntity || !transactions.serializable || transactions.scope != scope ||
		!strings.Contains(database.query, "campaign.control_create_template") {
		t.Fatalf("mutation was not scoped to the serializable RPC: result=%#v tx=%#v query=%q", result, transactions, database.query)
	}
	if len(database.args) != 8 || database.args[0] != repositoryDeployment || database.args[1] != repositoryTenantA ||
		database.args[2] != repositoryActor || database.args[3] != repositoryRequest || database.args[6] != "Transactional" {
		t.Fatalf("server scope/input binding changed: %#v", database.args)
	}
}

func TestCursorIsTenantAndResourceBound(t *testing.T) {
	t.Parallel()
	updated := time.Date(2026, 8, 24, 10, 0, 0, 0, time.UTC)
	items, err := json.Marshal([]Template{
		{ID: repositoryEntity, BrandID: repositoryParent, Name: "One", MessageClass: "commercial", Status: "draft", UpdatedAt: updated},
		{ID: "50000000-0000-4000-8000-000000000002", BrandID: repositoryParent, Name: "Two", MessageClass: "commercial", Status: "draft", UpdatedAt: updated.Add(-time.Minute)},
	})
	if err != nil {
		t.Fatal(err)
	}
	database := &repositoryDB{row: repositoryRow{raw: items}}
	transactions := &repositoryTransactions{database: database}
	repository, err := NewWithTransactor(transactions, []byte(strings.Repeat("c", 32)))
	if err != nil {
		t.Fatal(err)
	}
	page, err := repository.ListTemplates(context.Background(), repositoryScope(repositoryTenantA), PageRequest{Limit: 1})
	if err != nil || len(page.Items) != 1 || page.NextCursor == "" || transactions.serializable {
		t.Fatalf("unexpected first page: %#v err=%v", page, err)
	}
	before := transactions.calls
	_, err = repository.ListTemplates(context.Background(), repositoryScope(repositoryTenantB), PageRequest{Limit: 1, Cursor: page.NextCursor})
	if !errors.Is(err, ErrInvalidCursor) || transactions.calls != before {
		t.Fatalf("cross-tenant cursor reached database: err=%v calls=%d/%d", err, transactions.calls, before)
	}
	_, err = repository.ListCampaigns(context.Background(), repositoryScope(repositoryTenantA), "", PageRequest{Limit: 1, Cursor: page.NextCursor})
	if !errors.Is(err, ErrInvalidCursor) || transactions.calls != before {
		t.Fatalf("cross-resource cursor reached database: err=%v calls=%d/%d", err, transactions.calls, before)
	}
}

func TestPostgresRetryableErrorsRemainTyped(t *testing.T) {
	t.Parallel()
	transactions := &repositoryTransactions{
		database: &repositoryDB{},
		err:      &pgconn.PgError{Code: "40001"},
	}
	repository, err := NewWithTransactor(transactions, []byte(strings.Repeat("r", 32)))
	if err != nil {
		t.Fatal(err)
	}
	_, err = repository.CreateSegment(context.Background(), repositoryScope(repositoryTenantA), repositoryEntity, "Segment", "")
	if !errors.Is(err, ErrRetryable) {
		t.Fatalf("serialization failure classification=%v", err)
	}
}

func TestFinalizeSnapshotUsesSerializableTenantRPCAndRejectsPlaintext(t *testing.T) {
	t.Parallel()
	database := &repositoryDB{row: repositoryRow{raw: []byte(`{
		"id":"50000000-0000-4000-8000-000000000001",
		"campaign_id":"60000000-0000-4000-8000-000000000001",
		"segment_version_id":"70000000-0000-4000-8000-000000000001",
		"template_version_id":"80000000-0000-4000-8000-000000000001",
		"policy_version":"tr-v1","price_version":"local-try-v1",
		"total_count":1,"eligible_count":1,"suppressed_count":0,"invalid_count":0,
		"finalized_at":"2026-08-24T12:00:00Z","created_at":"2026-08-24T12:00:00Z"
	}`)}}
	transactions := &repositoryTransactions{database: database}
	repository, err := NewWithTransactor(transactions, []byte(strings.Repeat("s", 32)))
	if err != nil {
		t.Fatal(err)
	}
	manifest := [32]byte{1}
	input := FinalizeSnapshot{
		ID:                "50000000-0000-4000-8000-000000000001",
		CampaignID:        "60000000-0000-4000-8000-000000000001",
		SegmentVersionID:  "70000000-0000-4000-8000-000000000001",
		TemplateVersionID: "80000000-0000-4000-8000-000000000001",
		PolicyVersion:     "tr-v1", PriceVersion: "local-try-v1", ManifestHash: manifest,
		ExpectedVersion: 3, TotalCount: 1, EligibleCount: 1,
		Items: []FinalizeSnapshotItem{{
			ContactID:           "90000000-0000-4000-8000-000000000001",
			VariantID:           "a0000000-0000-4000-8000-000000000001",
			RecipientToken:      strings.Repeat("a", 64),
			VariablesCiphertext: json.RawMessage(`{"v":1,"ciphertext":"opaque"}`),
			RenderedBodyHash:    strings.Repeat("b", 64), QuoteHash: strings.Repeat("c", 64),
		}},
	}
	result, err := repository.FinalizeSnapshot(context.Background(), repositoryScope(repositoryTenantA), input)
	if err != nil || result.ID != input.ID {
		t.Fatalf("finalize result=%#v err=%v", result, err)
	}
	if !transactions.serializable || transactions.calls != 1 ||
		transactions.scope.TenantID != repositoryTenantA ||
		!strings.Contains(database.query, "campaign.control_finalize_snapshot") ||
		len(database.args) != 17 || database.args[0] != repositoryDeployment ||
		database.args[1] != repositoryTenantA || database.args[4] != input.ID ||
		database.args[8] != int64(3) {
		t.Fatalf("snapshot RPC binding changed: tx=%#v query=%q args=%#v", transactions, database.query, database.args)
	}
	serialized, ok := database.args[16].([]byte)
	if !ok || strings.Contains(string(serialized), "+905") ||
		!strings.Contains(string(serialized), strings.Repeat("a", 64)) {
		t.Fatalf("snapshot item serialization is not token/ciphertext only: %T %s", database.args[16], serialized)
	}
	before := transactions.calls
	input.Items[0].RecipientToken = "+905551112233"
	if _, err := repository.FinalizeSnapshot(context.Background(), repositoryScope(repositoryTenantA), input); !errors.Is(err, ErrInvalidInput) ||
		transactions.calls != before {
		t.Fatalf("plaintext recipient reached RPC: err=%v calls=%d/%d", err, transactions.calls, before)
	}
}

func repositoryScope(tenantID string) platformpostgres.Scope {
	return platformpostgres.Scope{
		DeploymentID: repositoryDeployment, TenantID: tenantID,
		ActorID: repositoryActor, RequestID: repositoryRequest,
	}
}
