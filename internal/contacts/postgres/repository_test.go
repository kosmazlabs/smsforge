package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/kosmazlabs/smsforge/internal/contacts"
	"github.com/kosmazlabs/smsforge/internal/objectstore"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	deploymentA = "30000000-0000-4000-8000-000000000001"
	tenantA     = "40000000-0000-4000-8000-00000000000a"
	actorA      = "a4000000-0000-4000-8000-00000000000a"
	requestA    = "a4200000-0000-4000-8000-000000000001"
	contactA    = "a4400000-0000-4000-8000-000000000001"
	jobA        = "a4600000-0000-4000-8000-000000000001"
	sourceA     = "a4900000-0000-4000-8000-000000000001"
)

type fakeTransactor struct {
	scope             platformpostgres.Scope
	database          DBTX
	rolledBack        bool
	committed         bool
	serializableCalls int
}

func (transaction *fakeTransactor) WithinTenantTx(
	_ context.Context,
	scope platformpostgres.Scope,
	callback func(DBTX) error,
) error {
	transaction.scope = scope
	err := callback(transaction.database)
	transaction.rolledBack = err != nil
	transaction.committed = err == nil
	return err
}

func (transaction *fakeTransactor) WithinSerializableTenantTx(
	ctx context.Context,
	scope platformpostgres.Scope,
	callback func(DBTX) error,
) error {
	transaction.serializableCalls++
	return transaction.WithinTenantTx(ctx, scope, callback)
}

type fakeDB struct {
	query       string
	arguments   []any
	row         Row
	rows        []Row
	execFailure error
	executions  []execution
	queries     []execution
	events      []string
}

type execution struct {
	query     string
	arguments []any
}

func (database *fakeDB) Exec(
	_ context.Context,
	query string,
	arguments ...any,
) (int64, error) {
	database.events = append(database.events, queryEvent(query))
	database.executions = append(database.executions, execution{
		query: query, arguments: append([]any(nil), arguments...),
	})
	if strings.Contains(query, "INSERT INTO contacts.contacts") &&
		database.execFailure != nil {
		return 0, database.execFailure
	}
	return 1, nil
}

func (*fakeDB) Query(context.Context, string, ...any) (Rows, error) {
	return nil, errors.New("unexpected query")
}

func (database *fakeDB) QueryRow(
	_ context.Context,
	query string,
	arguments ...any,
) Row {
	database.events = append(database.events, queryEvent(query))
	database.queries = append(database.queries, execution{
		query: query, arguments: append([]any(nil), arguments...),
	})
	database.query = query
	database.arguments = append([]any(nil), arguments...)
	if len(database.rows) > 0 {
		row := database.rows[0]
		database.rows = database.rows[1:]
		return row
	}
	return database.row
}

func queryEvent(query string) string {
	switch {
	case strings.Contains(query, "INSERT INTO contacts.import_jobs"):
		return "create_job"
	case strings.Contains(query, "FROM contacts.import_jobs") && strings.Contains(query, "FOR UPDATE"):
		return "job_lock"
	case strings.Contains(query, "FROM objectstore.objects") && strings.Contains(query, "FOR SHARE"):
		return "source_lock"
	case strings.Contains(query, "SET status = 'running'"):
		return "running"
	case strings.Contains(query, "SELECT EXISTS") && strings.Contains(query, "contacts.contacts"):
		return "dedupe"
	case strings.Contains(query, "INSERT INTO contacts.contacts"):
		return "contact"
	case strings.Contains(query, "SET status = 'completed'"):
		return "completed"
	default:
		return "other"
	}
}

type scanRow func(...any) error

func (row scanRow) Scan(destinations ...any) error {
	return row(destinations...)
}

func TestCreateContactDerivesScopeAndNeverReturnsPII(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	database := &fakeDB{row: scanRow(func(values ...any) error {
		*values[0].(*string) = contactA
		*values[1].(*string) = "api"
		*values[2].(*string) = "active"
		*values[3].(*time.Time) = now
		*values[4].(*time.Time) = now
		return nil
	})}
	transaction := &fakeTransactor{database: database}
	repository, err := NewWithTransactor(transaction, []byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	scope := testScope()
	result, err := repository.CreateContact(context.Background(), scope, ProtectedContact{
		ID:                   contactA,
		MSISDNCiphertext:     json.RawMessage(`{"ciphertext":"opaque"}`),
		MSISDNToken:          [32]byte{1},
		AttributesCiphertext: json.RawMessage(`{}`),
		Source:               "api",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.ID != contactA || transaction.scope != scope ||
		database.arguments[1] != deploymentA ||
		database.arguments[2] != tenantA ||
		database.arguments[9] != actorA {
		t.Fatalf("scope ownership mismatch: result=%#v args=%#v", result, database.arguments)
	}
	encoded, _ := json.Marshal(result)
	if bytes.Contains(encoded, []byte("ciphertext")) ||
		bytes.Contains(encoded, []byte("msisdn")) ||
		bytes.Contains(encoded, []byte("token")) {
		t.Fatalf("PII material entered response: %s", encoded)
	}
}

func TestCrossTenantParentIDsRemainCompositeFKInputs(t *testing.T) {
	t.Parallel()
	database := &fakeDB{}
	transaction := &fakeTransactor{database: database}
	repository, err := NewWithTransactor(transaction, []byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	err = repository.AddListMember(
		context.Background(), testScope(),
		"a4700000-0000-4000-8000-000000000001",
		"a4710000-0000-4000-8000-000000000001",
		contactA,
	)
	if err != nil {
		t.Fatal(err)
	}
	call := database.executions[0]
	if call.arguments[2] != tenantA ||
		!strings.Contains(call.query, "contacts.list_members") {
		t.Fatalf("relation did not retain tenant composite-FK boundary: %#v", call)
	}
}

func TestCreateCustomFieldRejectsMoreThan64ValidationRulesBeforeDatabase(t *testing.T) {
	t.Parallel()
	database := &fakeDB{}
	repository, err := NewWithTransactor(
		&fakeTransactor{database: database},
		[]byte(strings.Repeat("k", 32)),
	)
	if err != nil {
		t.Fatal(err)
	}
	rules := make(map[string]any, 65)
	for index := range 65 {
		rules[fmt.Sprintf("rule_%02d", index)] = true
	}
	encoded, err := json.Marshal(rules)
	if err != nil {
		t.Fatal(err)
	}
	_, err = repository.CreateCustomField(
		context.Background(), testScope(), CustomField{
			ID:       "a4800000-0000-4000-8000-000000000001",
			FieldKey: "customer_tier", DisplayName: "Customer tier",
			DataType: "text", ValidationRules: encoded,
		},
	)
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("65 validation-rule properties were accepted: %v", err)
	}
	if database.query != "" {
		t.Fatalf("invalid custom field reached database: %s", database.query)
	}
}

func TestCreateImportJobSelectsOnlyExactCleanSourceAndMapsAbsenceToReference(t *testing.T) {
	t.Parallel()
	database := &fakeDB{row: importJobRow("uploaded", contacts.Result{})}
	transaction := &fakeTransactor{database: database}
	repository, err := NewWithTransactor(
		transaction, []byte(strings.Repeat("k", 32)),
	)
	if err != nil {
		t.Fatal(err)
	}
	created, err := repository.CreateImportJob(
		context.Background(), testScope(), jobA, sourceA, "csv",
	)
	if err != nil || created.ID != jobA || created.SourceObjectID != sourceA {
		t.Fatalf("create result=%#v err=%v", created, err)
	}
	query := database.queries[0]
	for _, required := range []string{
		"INSERT INTO contacts.import_jobs", "SELECT $1, $2, $3, source.id",
		"source.deployment_id = $2", "source.tenant_id = $3", "source.id = $4",
		"source.object_key = $7", "source.bucket = 'imports-quarantine'",
		"source.category = 'imports'", "source.state = 'available'",
		"source.scan_status = 'clean'", "source.byte_size > 0",
		"octet_length(source.content_sha256) = 32", "source.declared_mime = $8",
		"source.detected_mime = $8", "FROM objectstore.scan_results AS scan",
		"scan.result = 'clean'",
	} {
		if !strings.Contains(query.query, required) {
			t.Fatalf("create query omitted %q: %s", required, query.query)
		}
	}
	canonical, _ := objectstore.BuildKey(tenantA, "imports", sourceA)
	if query.arguments[1] != deploymentA || query.arguments[2] != tenantA ||
		query.arguments[3] != sourceA || query.arguments[6] != canonical ||
		query.arguments[7] != "text/csv" || !transaction.committed {
		t.Fatalf("create source binding mismatch: args=%#v tx=%#v", query.arguments, transaction)
	}

	missingDB := &fakeDB{row: scanRow(func(...any) error { return pgx.ErrNoRows })}
	missingTx := &fakeTransactor{database: missingDB}
	missing, _ := NewWithTransactor(missingTx, []byte(strings.Repeat("k", 32)))
	_, err = missing.CreateImportJob(
		context.Background(), testScope(), jobA, sourceA, "csv",
	)
	if !errors.Is(err, ErrReference) || !missingTx.rolledBack || missingTx.committed {
		t.Fatalf("missing source err=%v tx=%#v", err, missingTx)
	}
}

func TestImportRunLocksValidatesAndCompletesExactBytesInOneSerializableTransaction(t *testing.T) {
	t.Parallel()
	payload := []byte("msisdn\n05551234567\n")
	metadata := importSourceObject(payload, "csv")
	database := importRunDB(metadata, "uploaded", true)
	transaction := &fakeTransactor{database: database}
	runner, err := NewRunnerWithTransactor(
		transaction, staticTokenizer{}, opaqueEncryptor{}, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	file := newTrackingImportFile(payload, metadata)
	result, err := runner.Run(
		context.Background(), testScope(), jobA, file, importMapping(),
		contacts.DuplicateSkip, true,
	)
	if err != nil || result != (contacts.Result{TotalRows: 1, AcceptedRows: 1}) {
		t.Fatalf("result=%#v err=%v", result, err)
	}
	wantEvents := "job_lock,source_lock,running,dedupe,contact,completed"
	if got := strings.Join(database.events, ","); got != wantEvents {
		t.Fatalf("event order=%s want=%s", got, wantEvents)
	}
	if transaction.serializableCalls != 1 || !transaction.committed || transaction.rolledBack ||
		file.metadataCalls != 1 || file.seekCalls != 1 || file.readCalls < 1 {
		t.Fatalf("transaction/file evidence tx=%#v file=%#v", transaction, file)
	}
	if !strings.Contains(database.queries[0].query, "FOR UPDATE") ||
		!strings.Contains(database.queries[1].query, "FOR SHARE OF source") ||
		database.queries[1].arguments[0] != deploymentA ||
		database.queries[1].arguments[1] != tenantA ||
		database.queries[1].arguments[2] != sourceA {
		t.Fatalf("lock binding mismatch: %#v", database.queries)
	}
	var completionSQL string
	for _, execution := range database.executions {
		if strings.Contains(execution.query, "SET status = 'completed'") {
			completionSQL = execution.query
		}
	}
	if count := strings.Count(completionSQL, "completed_at = statement_timestamp()"); count != 1 {
		t.Fatalf("completion SQL must assign completed_at exactly once, count=%d query=%q", count, completionSQL)
	}
}

func TestImportRunRejectsSameLengthShortAndLongByteAttacksWithRollback(t *testing.T) {
	t.Parallel()
	expected := []byte("msisdn\n05551234567\n")
	for _, test := range []struct {
		name    string
		payload []byte
	}{
		{name: "same-length swap", payload: []byte("msisdn\n05551234568\n")},
		{name: "short", payload: expected[:len(expected)-1]},
		{name: "long", payload: append(append([]byte(nil), expected...), '\n')},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			metadata := importSourceObject(expected, "csv")
			database := importRunDB(metadata, "uploaded", true)
			transaction := &fakeTransactor{database: database}
			runner, _ := NewRunnerWithTransactor(
				transaction, staticTokenizer{}, opaqueEncryptor{}, nil,
			)
			_, err := runner.Run(
				context.Background(), testScope(), jobA,
				newTrackingImportFile(test.payload, metadata), importMapping(),
				contacts.DuplicateSkip, true,
			)
			if !errors.Is(err, ErrSourceIntegrity) || !transaction.rolledBack || transaction.committed {
				t.Fatalf("err=%v tx=%#v events=%v", err, transaction, database.events)
			}
			if !containsEvent(database.events, "contact") || containsEvent(database.events, "completed") {
				t.Fatalf("tentative writes were not rolled back before completion: %v", database.events)
			}
		})
	}
}

func TestImportRunRejectsMetadataOrDatabaseSourceMismatchBeforeReading(t *testing.T) {
	t.Parallel()
	payload := []byte("msisdn\n05551234567\n")
	base := importSourceObject(payload, "csv")
	wrongHash := sha256.Sum256([]byte("different"))
	tests := []struct {
		name          string
		mutateFile    func(*objectstore.Object)
		mutateLocked  func(*objectstore.Object)
		category      string
		cleanEvidence bool
		jobFormat     string
	}{
		{name: "file object id", mutateFile: func(value *objectstore.Object) { value.ID = contactA }, cleanEvidence: true, category: "imports", jobFormat: "csv"},
		{name: "file tenant", mutateFile: func(value *objectstore.Object) { value.TenantID = contactA }, cleanEvidence: true, category: "imports", jobFormat: "csv"},
		{name: "file bucket", mutateFile: func(value *objectstore.Object) { value.Bucket = "tenant-documents" }, cleanEvidence: true, category: "imports", jobFormat: "csv"},
		{name: "file key", mutateFile: func(value *objectstore.Object) { value.Key = "attacker/key" }, cleanEvidence: true, category: "imports", jobFormat: "csv"},
		{name: "file state", mutateFile: func(value *objectstore.Object) { value.State = "quarantined" }, cleanEvidence: true, category: "imports", jobFormat: "csv"},
		{name: "file scan", mutateFile: func(value *objectstore.Object) { value.ScanStatus = "pending" }, cleanEvidence: true, category: "imports", jobFormat: "csv"},
		{name: "declared mime", mutateFile: func(value *objectstore.Object) { value.DeclaredMIME = "text/plain" }, cleanEvidence: true, category: "imports", jobFormat: "csv"},
		{name: "detected mime", mutateFile: func(value *objectstore.Object) { value.DetectedMIME = "text/plain" }, cleanEvidence: true, category: "imports", jobFormat: "csv"},
		{name: "size", mutateFile: func(value *objectstore.Object) { value.SizeBytes++ }, cleanEvidence: true, category: "imports", jobFormat: "csv"},
		{name: "zero hash", mutateFile: func(value *objectstore.Object) { value.ContentHash = [32]byte{} }, cleanEvidence: true, category: "imports", jobFormat: "csv"},
		{name: "locked hash", mutateLocked: func(value *objectstore.Object) { value.ContentHash = wrongHash }, cleanEvidence: true, category: "imports", jobFormat: "csv"},
		{name: "category", cleanEvidence: true, category: "documents", jobFormat: "csv"},
		{name: "scan evidence", cleanEvidence: false, category: "imports", jobFormat: "csv"},
		{name: "job format", cleanEvidence: true, category: "imports", jobFormat: "xlsx"},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			fileMetadata, locked := base, base
			if test.mutateFile != nil {
				test.mutateFile(&fileMetadata)
			}
			if test.mutateLocked != nil {
				test.mutateLocked(&locked)
			}
			database := &fakeDB{rows: []Row{
				importJobRowWithFormat("uploaded", contacts.Result{}, test.jobFormat),
				importSourceRow(locked, test.category, test.cleanEvidence),
			}}
			transaction := &fakeTransactor{database: database}
			runner, _ := NewRunnerWithTransactor(
				transaction, staticTokenizer{}, opaqueEncryptor{}, nil,
			)
			file := newTrackingImportFile(payload, fileMetadata)
			_, err := runner.Run(
				context.Background(), testScope(), jobA, file, importMapping(),
				contacts.DuplicateSkip, true,
			)
			if !errors.Is(err, ErrSourceBinding) || !transaction.rolledBack ||
				transaction.committed || file.seekCalls != 0 || file.readCalls != 0 ||
				containsEvent(database.events, "running") {
				t.Fatalf("err=%v tx=%#v file=%#v events=%v", err, transaction, file, database.events)
			}
		})
	}
}

func TestCompletedImportReplayReturnsCountersWithoutTouchingSource(t *testing.T) {
	t.Parallel()
	want := contacts.Result{TotalRows: 9, AcceptedRows: 7, RejectedRows: 2, DuplicateRows: 1}
	database := &fakeDB{rows: []Row{importJobRow("completed", want)}}
	transaction := &fakeTransactor{database: database}
	runner, _ := NewRunnerWithTransactor(
		transaction, staticTokenizer{}, opaqueEncryptor{}, nil,
	)
	file := newTrackingImportFile([]byte("attacker bytes"), objectstore.Object{})
	result, err := runner.Run(
		context.Background(), testScope(), jobA, file,
		contacts.Mapping{MSISDN: -99}, "invalid", true,
	)
	if err != nil || result != want || !transaction.committed || transaction.rolledBack ||
		file.metadataCalls != 0 || file.seekCalls != 0 || file.readCalls != 0 ||
		strings.Join(database.events, ",") != "job_lock" {
		t.Fatalf("result=%#v err=%v tx=%#v file=%#v events=%v", result, err, transaction, file, database.events)
	}
}

func TestImportReadAndCancellationErrorsPreserveCauseAndRollback(t *testing.T) {
	t.Parallel()
	payload := []byte("msisdn\n05551234567\n")
	metadata := importSourceObject(payload, "csv")
	readFailure := errors.New("synthetic source read failure")

	database := importRunDB(metadata, "uploaded", true)
	transaction := &fakeTransactor{database: database}
	runner, _ := NewRunnerWithTransactor(
		transaction, staticTokenizer{}, opaqueEncryptor{}, nil,
	)
	file := newTrackingImportFile(payload, metadata)
	file.failAfter, file.readError = int64(len("msisdn\n0555")), readFailure
	_, err := runner.Run(
		context.Background(), testScope(), jobA, file, importMapping(),
		contacts.DuplicateSkip, true,
	)
	if !errors.Is(err, ErrSourceIntegrity) || !errors.Is(err, readFailure) ||
		!transaction.rolledBack || containsEvent(database.events, "completed") {
		t.Fatalf("read err=%v tx=%#v events=%v", err, transaction, database.events)
	}

	cancelDB := importRunDB(metadata, "uploaded", true)
	cancelTx := &fakeTransactor{database: cancelDB}
	cancelRunner, _ := NewRunnerWithTransactor(
		cancelTx, staticTokenizer{}, opaqueEncryptor{}, nil,
	)
	ctx, cancel := context.WithCancel(context.Background())
	cancelFile := newTrackingImportFile(payload, metadata)
	cancelFile.beforeSeek = cancel
	_, err = cancelRunner.Run(
		ctx, testScope(), jobA, cancelFile,
		importMapping(), contacts.DuplicateSkip, true,
	)
	if !errors.Is(err, context.Canceled) || !cancelTx.rolledBack ||
		!containsEvent(cancelDB.events, "running") ||
		containsEvent(cancelDB.events, "completed") || cancelFile.readCalls != 0 {
		t.Fatalf("cancel err=%v tx=%#v file=%#v events=%v", err, cancelTx, cancelFile, cancelDB.events)
	}
}

func TestFatalStreamingImportReturnsErrorToTransactionForRollback(t *testing.T) {
	t.Parallel()
	payload := []byte("msisdn\n05551234567\n")
	metadata := importSourceObject(payload, "csv")
	database := importRunDB(metadata, "uploaded", true)
	database.execFailure = errors.New("synthetic database failure")
	transaction := &fakeTransactor{database: database}
	runner, err := NewRunnerWithTransactor(
		transaction, staticTokenizer{}, opaqueEncryptor{}, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	_, err = runner.Run(
		context.Background(), testScope(), jobA,
		newTrackingImportFile(payload, metadata), importMapping(),
		contacts.DuplicateSkip, true,
	)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("fatal sink error was not propagated: %v", err)
	}
	if !transaction.rolledBack || transaction.committed {
		t.Fatalf("fatal import did not force rollback: %#v", transaction)
	}
	for _, call := range database.executions {
		if strings.Contains(call.query, "status = 'completed'") {
			t.Fatal("completed counters were attempted after a fatal row write")
		}
	}
}

func TestCursorTamperAndOversizedCiphertextFailBeforeDatabase(t *testing.T) {
	t.Parallel()
	codec := cursorCodec{key: []byte(strings.Repeat("c", 32))}
	cursor := codec.encode(time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC), contactA)
	if _, err := codec.decode(cursor[:len(cursor)-1] + "0"); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("tampered cursor accepted: %v", err)
	}
	repository, _ := NewWithTransactor(
		&fakeTransactor{database: &fakeDB{}},
		[]byte(strings.Repeat("k", 32)),
	)
	_, err := repository.CreateContact(context.Background(), testScope(), ProtectedContact{
		ID: contactA, MSISDNCiphertext: json.RawMessage(`{"x":"` +
			strings.Repeat("a", maxCiphertextBytes) + `"}`),
		MSISDNToken: [32]byte{1}, AttributesCiphertext: json.RawMessage(`{}`),
		Source: "api",
	})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("oversized ciphertext reached database: %v", err)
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

func importJobRow(status string, result contacts.Result) Row {
	return importJobRowWithFormat(status, result, "csv")
}

func importJobRowWithFormat(status string, result contacts.Result, format string) Row {
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	return scanRow(func(values ...any) error {
		*values[0].(*string) = jobA
		*values[1].(*string) = sourceA
		*values[2].(*string) = format
		*values[3].(*string) = status
		*values[4].(*json.RawMessage) = json.RawMessage(`{}`)
		*values[5].(*contacts.DuplicatePolicy) = contacts.DuplicateSkip
		*values[6].(*int64) = result.TotalRows
		*values[7].(*int64) = result.AcceptedRows
		*values[8].(*int64) = result.RejectedRows
		*values[9].(*int64) = result.DuplicateRows
		*values[12].(*time.Time) = now
		*values[13].(*time.Time) = now
		return nil
	})
}

func importSourceObject(payload []byte, format string) objectstore.Object {
	key, _ := objectstore.BuildKey(tenantA, "imports", sourceA)
	mimeType, _ := importMIME(format)
	return objectstore.Object{
		ID: sourceA, TenantID: tenantA, Bucket: "imports-quarantine", Key: key,
		State: "available", ScanStatus: "clean", DeclaredMIME: mimeType,
		DetectedMIME: mimeType, SizeBytes: int64(len(payload)),
		ContentHash: sha256.Sum256(payload),
	}
}

func importSourceRow(source objectstore.Object, category string, cleanEvidence bool) Row {
	return scanRow(func(values ...any) error {
		*values[0].(*string) = source.ID
		*values[1].(*string) = source.TenantID
		*values[2].(*string) = source.Bucket
		*values[3].(*string) = category
		*values[4].(*string) = source.Key
		*values[5].(*string) = source.State
		*values[6].(*string) = source.ScanStatus
		*values[7].(*string) = source.DeclaredMIME
		*values[8].(*string) = source.DetectedMIME
		*values[9].(*int64) = source.SizeBytes
		*values[10].(*[]byte) = append([]byte(nil), source.ContentHash[:]...)
		*values[11].(*bool) = cleanEvidence
		return nil
	})
}

func importRunDB(source objectstore.Object, status string, cleanEvidence bool) *fakeDB {
	return &fakeDB{rows: []Row{
		importJobRow(status, contacts.Result{}),
		importSourceRow(source, "imports", cleanEvidence),
		scanRow(func(values ...any) error {
			*values[0].(*bool) = false
			return nil
		}),
	}}
}

func importMapping() contacts.Mapping {
	return contacts.Mapping{MSISDN: 0, FirstName: -1, LastName: -1}
}

func containsEvent(events []string, expected string) bool {
	for _, event := range events {
		if event == expected {
			return true
		}
	}
	return false
}

type trackingImportFile struct {
	reader        *bytes.Reader
	metadata      objectstore.Object
	metadataCalls int
	seekCalls     int
	readCalls     int
	closeCalls    int
	failAfter     int64
	readError     error
	delivered     int64
	beforeSeek    func()
}

func newTrackingImportFile(payload []byte, metadata objectstore.Object) *trackingImportFile {
	return &trackingImportFile{
		reader:   bytes.NewReader(append([]byte(nil), payload...)),
		metadata: metadata, failAfter: -1,
	}
}

func (file *trackingImportFile) Metadata() objectstore.Object {
	file.metadataCalls++
	return file.metadata
}

func (file *trackingImportFile) Read(target []byte) (int, error) {
	file.readCalls++
	if file.readError != nil && file.failAfter >= 0 {
		remaining := file.failAfter - file.delivered
		if remaining <= 0 {
			return 0, file.readError
		}
		if int64(len(target)) > remaining {
			target = target[:remaining]
		}
	}
	count, err := file.reader.Read(target)
	file.delivered += int64(count)
	if file.readError != nil && file.failAfter >= 0 && file.delivered >= file.failAfter {
		return count, file.readError
	}
	return count, err
}

func (file *trackingImportFile) Seek(offset int64, whence int) (int64, error) {
	file.seekCalls++
	if file.beforeSeek != nil {
		callback := file.beforeSeek
		file.beforeSeek = nil
		callback()
	}
	position, err := file.reader.Seek(offset, whence)
	if err == nil {
		file.delivered = position
	}
	return position, err
}

func (file *trackingImportFile) Close() error {
	file.closeCalls++
	return nil
}

var _ objectstore.ImportFile = (*trackingImportFile)(nil)

type staticTokenizer struct{}

func (staticTokenizer) Token(
	context.Context,
	string,
	string,
) ([32]byte, error) {
	return [32]byte{7}, nil
}

type opaqueEncryptor struct{}

func (opaqueEncryptor) EncryptImportedContact(
	context.Context,
	string,
	contacts.ImportedContact,
) (EncryptedFields, error) {
	return EncryptedFields{
		MSISDNCiphertext:     json.RawMessage(`{"ciphertext":"opaque"}`),
		AttributesCiphertext: json.RawMessage(`{}`),
	}, nil
}

func testScope() platformpostgres.Scope {
	return platformpostgres.Scope{
		DeploymentID: deploymentA, TenantID: tenantA,
		ActorID: actorA, RequestID: requestA,
	}
}
