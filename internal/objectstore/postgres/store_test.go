package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/kosmazlabs/smsforge/internal/objectstore"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	deploymentA = "30000000-0000-4000-8000-000000000001"
	tenantA     = "40000000-0000-4000-8000-00000000000a"
	tenantB     = "40000000-0000-4000-8000-00000000000b"
	objectA     = "a4300000-0000-4000-8000-000000000001"
	actorA      = "a4000000-0000-4000-8000-00000000000a"
	requestA    = "a4200000-0000-4000-8000-000000000001"
)

type fakeTransactor struct {
	mu       sync.Mutex
	database DBTX
	scopes   []platformpostgres.Scope
	calls    int
}

func (transaction *fakeTransactor) WithinTenantTx(
	_ context.Context,
	scope platformpostgres.Scope,
	callback func(DBTX) error,
) error {
	transaction.mu.Lock()
	transaction.scopes = append(transaction.scopes, scope)
	transaction.calls++
	database := transaction.database
	transaction.mu.Unlock()
	return callback(database)
}

func (transaction *fakeTransactor) snapshot() ([]platformpostgres.Scope, int) {
	transaction.mu.Lock()
	defer transaction.mu.Unlock()
	return append([]platformpostgres.Scope(nil), transaction.scopes...), transaction.calls
}

type fakeDB struct {
	mu         sync.Mutex
	row        Row
	query      string
	queryArgs  []any
	execErr    error
	execRows   int64
	executions []execution
}

type execution struct {
	query string
	args  []any
}

func (database *fakeDB) Exec(
	_ context.Context,
	query string,
	arguments ...any,
) (int64, error) {
	database.mu.Lock()
	defer database.mu.Unlock()
	database.executions = append(database.executions, execution{
		query: query,
		args:  cloneArguments(arguments),
	})
	return database.execRows, database.execErr
}

func (database *fakeDB) QueryRow(
	_ context.Context,
	query string,
	arguments ...any,
) Row {
	database.mu.Lock()
	defer database.mu.Unlock()
	database.query = query
	database.queryArgs = cloneArguments(arguments)
	return database.row
}

func (database *fakeDB) executionSnapshot() []execution {
	database.mu.Lock()
	defer database.mu.Unlock()
	result := make([]execution, len(database.executions))
	for index := range database.executions {
		result[index] = execution{
			query: database.executions[index].query,
			args:  cloneArguments(database.executions[index].args),
		}
	}
	return result
}

func cloneArguments(arguments []any) []any {
	result := append([]any(nil), arguments...)
	for index, argument := range result {
		if bytes, ok := argument.([]byte); ok {
			result[index] = append([]byte(nil), bytes...)
		}
	}
	return result
}

type scanRow func(...any) error

func (row scanRow) Scan(destinations ...any) error {
	return row(destinations...)
}

func TestRepositoryLookupUsesCanonicalTenantBoundEquality(t *testing.T) {
	t.Parallel()
	key, err := objectstore.BuildKey(tenantA, "documents", objectA)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("opaque-object-content"))
	database := &fakeDB{row: scanRow(func(values ...any) error {
		*values[0].(*string) = objectA
		*values[1].(*string) = tenantA
		*values[2].(*string) = "tenant-documents"
		*values[3].(*string) = key
		*values[4].(*string) = "available"
		*values[5].(*string) = "clean"
		*values[6].(*string) = "application/pdf"
		*values[7].(*string) = "application/pdf"
		*values[8].(*int64) = 21
		*values[9].(*[]byte) = append([]byte(nil), hash[:]...)
		return nil
	})}
	transactions := &fakeTransactor{database: database}
	repository, err := NewRepositoryWithTransactor(transactions, deploymentA)
	if err != nil {
		t.Fatal(err)
	}
	result, err := repository.Lookup(context.Background(), tenantA, key)
	if err != nil {
		t.Fatal(err)
	}
	if result.ID != objectA || result.TenantID != tenantA || result.Key != key ||
		result.ContentHash != hash {
		t.Fatalf("unexpected object: %#v", result)
	}
	scopes, calls := transactions.snapshot()
	if calls != 1 || len(scopes) != 1 || scopes[0] != (platformpostgres.Scope{
		DeploymentID: deploymentA,
		TenantID:     tenantA,
	}) {
		t.Fatalf("unexpected transaction scope: %#v", scopes)
	}
	if !strings.Contains(database.query, "deployment_id = $1::uuid") ||
		!strings.Contains(database.query, "tenant_id = $2::uuid") ||
		!strings.Contains(database.query, "id = $3::uuid") ||
		!strings.Contains(database.query, "object_key = $4") ||
		len(database.queryArgs) != 4 || database.queryArgs[0] != deploymentA ||
		database.queryArgs[1] != tenantA || database.queryArgs[2] != objectA ||
		database.queryArgs[3] != key {
		t.Fatalf("lookup escaped bounded predicate: %s %#v", database.query, database.queryArgs)
	}
}

func TestRepositoryRejectsCrossTenantAndMalformedKeysBeforeDatabase(t *testing.T) {
	t.Parallel()
	database := &fakeDB{}
	transactions := &fakeTransactor{database: database}
	repository, _ := NewRepositoryWithTransactor(transactions, deploymentA)
	key, _ := objectstore.BuildKey(tenantB, "documents", objectA)
	for _, input := range []struct {
		tenant string
		key    string
	}{
		{tenantA, key},
		{tenantA, tenantA + "/../" + objectA},
		{"synthetic-tenant", key},
	} {
		if _, err := repository.Lookup(context.Background(), input.tenant, input.key); !errors.Is(err, objectstore.ErrInvalidRequest) {
			t.Fatalf("invalid lookup was accepted: %#v %v", input, err)
		}
	}
	if _, calls := transactions.snapshot(); calls != 0 {
		t.Fatalf("invalid lookup reached database %d times", calls)
	}
}

func TestRepositoryMapsMissingAndMalformedRowsFailClosed(t *testing.T) {
	t.Parallel()
	key, _ := objectstore.BuildKey(tenantA, "documents", objectA)
	missing, _ := NewRepositoryWithTransactor(&fakeTransactor{database: &fakeDB{
		row: scanRow(func(...any) error { return pgx.ErrNoRows }),
	}}, deploymentA)
	if _, err := missing.Lookup(context.Background(), tenantA, key); !errors.Is(err, objectstore.ErrNotFound) {
		t.Fatalf("missing row was not classified: %v", err)
	}

	malformed, _ := NewRepositoryWithTransactor(&fakeTransactor{database: &fakeDB{
		row: scanRow(func(values ...any) error {
			*values[0].(*string) = objectA
			*values[1].(*string) = tenantA
			*values[2].(*string) = "tenant-documents"
			*values[3].(*string) = key
			*values[4].(*string) = "available"
			*values[5].(*string) = "clean"
			*values[6].(*string) = "application/pdf"
			*values[7].(*string) = "application/pdf"
			*values[8].(*int64) = 1
			*values[9].(*[]byte) = []byte{1, 2, 3}
			return nil
		}),
	}}, deploymentA)
	if _, err := malformed.Lookup(context.Background(), tenantA, key); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("malformed database row was trusted: %v", err)
	}
}

func TestEvidenceRecorderBindsActorContextAndPersistsHashOnly(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	database := &fakeDB{execRows: 1}
	transactions := &fakeTransactor{database: database}
	recorder, err := NewEvidenceRecorderWithTransactor(transactions, deploymentA)
	if err != nil {
		t.Fatal(err)
	}
	recorder.now = func() time.Time { return now }
	rawKey, _ := objectstore.BuildKey(tenantA, "documents", objectA)
	evidence := validAllowedEvidence(now, rawKey)
	if err := recorder.Record(context.Background(), evidence); err != nil {
		t.Fatal(err)
	}

	scopes, calls := transactions.snapshot()
	if calls != 1 || len(scopes) != 1 || scopes[0] != (platformpostgres.Scope{
		DeploymentID: deploymentA,
		TenantID:     tenantA,
		ActorID:      actorA,
		RequestID:    requestA,
	}) {
		t.Fatalf("audit scope was not actor-bound: %#v", scopes)
	}
	executions := database.executionSnapshot()
	if len(executions) != 1 {
		t.Fatalf("unexpected audit writes: %#v", executions)
	}
	call := executions[0]
	if strings.Contains(call.query, "object_key") || strings.Contains(call.query, rawKey) ||
		len(call.args) != 11 || call.args[0] != deploymentA || call.args[1] != tenantA ||
		call.args[2] != objectA || call.args[6] != actorA || call.args[10] != requestA {
		t.Fatalf("unsafe audit write: %s %#v", call.query, call.args)
	}
	for _, argument := range call.args {
		if text, ok := argument.(string); ok &&
			(strings.Contains(text, rawKey) || strings.Contains(text, "https://")) {
			t.Fatalf("raw key or URL entered audit arguments: %#v", call.args)
		}
	}
	if digest, ok := call.args[3].([]byte); !ok || len(digest) != sha256.Size ||
		string(digest) != string(evidence.KeyHash[:]) {
		t.Fatalf("key digest was not preserved: %#v", call.args[3])
	}
}

func TestDeniedEvidenceMayOmitObjectButNeverExpiry(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	database := &fakeDB{execRows: 1}
	recorder, _ := NewEvidenceRecorderWithTransactor(
		&fakeTransactor{database: database}, deploymentA,
	)
	recorder.now = func() time.Time { return now }
	record := validAllowedEvidence(now, "unverified-object-key")
	record.ObjectID = ""
	record.Outcome = "denied"
	record.ExpiresAt = time.Time{}
	if err := recorder.Record(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	call := database.executionSnapshot()[0]
	if call.args[2] != nil || call.args[9] != nil {
		t.Fatalf("unverified denial gained object or expiry: %#v", call.args)
	}
}

func TestEvidenceValidationAndWriteFailuresAreFailClosed(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	database := &fakeDB{execRows: 1}
	transactions := &fakeTransactor{database: database}
	recorder, _ := NewEvidenceRecorderWithTransactor(transactions, deploymentA)
	recorder.now = func() time.Time { return now }
	base := validAllowedEvidence(now, "opaque")
	invalid := []objectstore.AccessEvidence{
		func() objectstore.AccessEvidence { value := base; value.TenantID = tenantB + "x"; return value }(),
		func() objectstore.AccessEvidence { value := base; value.ActorID = "synthetic"; return value }(),
		func() objectstore.AccessEvidence { value := base; value.RequestID = ""; return value }(),
		func() objectstore.AccessEvidence { value := base; value.Reason = "bad\nreason"; return value }(),
		func() objectstore.AccessEvidence { value := base; value.Operation = "delete"; return value }(),
		func() objectstore.AccessEvidence { value := base; value.ObjectID = ""; return value }(),
		func() objectstore.AccessEvidence {
			value := base
			value.ExpiresAt = now.Add(16 * time.Minute)
			return value
		}(),
		func() objectstore.AccessEvidence { value := base; value.Outcome = "unknown"; return value }(),
		func() objectstore.AccessEvidence { value := base; value.KeyHash = [32]byte{}; return value }(),
	}
	for index, evidence := range invalid {
		if err := recorder.Record(context.Background(), evidence); !errors.Is(err, objectstore.ErrAuditUnavailable) {
			t.Fatalf("case %d was not fail-closed: %v", index, err)
		}
	}
	if _, calls := transactions.snapshot(); calls != 0 {
		t.Fatalf("invalid evidence reached database %d times", calls)
	}

	database.execRows = 0
	if err := recorder.Record(context.Background(), base); !errors.Is(err, objectstore.ErrAuditUnavailable) {
		t.Fatalf("zero-row audit write was accepted: %v", err)
	}
	database.execRows = 1
	database.execErr = errors.New("synthetic database failure")
	if err := recorder.Record(context.Background(), base); !errors.Is(err, objectstore.ErrAuditUnavailable) {
		t.Fatalf("failed audit write was accepted: %v", err)
	}
}

func TestEvidenceRecorderIsRaceSafeForConcurrentRequests(t *testing.T) {
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	database := &fakeDB{execRows: 1}
	transactions := &fakeTransactor{database: database}
	recorder, _ := NewEvidenceRecorderWithTransactor(transactions, deploymentA)
	recorder.now = func() time.Time { return now }
	evidence := validAllowedEvidence(now, "opaque")

	const callers = 64
	start := make(chan struct{})
	errorsChannel := make(chan error, callers)
	var group sync.WaitGroup
	for range callers {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			errorsChannel <- recorder.Record(context.Background(), evidence)
		}()
	}
	close(start)
	group.Wait()
	close(errorsChannel)
	for err := range errorsChannel {
		if err != nil {
			t.Errorf("concurrent audit failed: %v", err)
		}
	}
	if executions := database.executionSnapshot(); len(executions) != callers {
		t.Fatalf("lost concurrent audit writes: %d", len(executions))
	}
}

func validAllowedEvidence(now time.Time, rawKey string) objectstore.AccessEvidence {
	return objectstore.AccessEvidence{
		TenantID:  tenantA,
		ObjectID:  objectA,
		KeyHash:   sha256.Sum256([]byte(rawKey)),
		Operation: objectstore.OperationDownload,
		ActorType: objectstore.ActorUser,
		ActorID:   actorA,
		Reason:    "document_review",
		RequestID: requestA,
		Outcome:   "allowed",
		ExpiresAt: now.Add(5 * time.Minute),
	}
}
