//go:build importsecuritysmoke

package runtime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/contacts"
	contactspostgres "github.com/kosmazlabs/smsforge/internal/contacts/postgres"
	"github.com/kosmazlabs/smsforge/internal/objectstore"
	"github.com/kosmazlabs/smsforge/internal/objectstore/clamav"
	objectpostgres "github.com/kosmazlabs/smsforge/internal/objectstore/postgres"
	"github.com/kosmazlabs/smsforge/internal/objectstore/s3"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	importSecurityDeploymentID = "30000000-0000-4000-8000-000000000001"
	importSecurityTenantID     = "40000000-0000-4000-8000-00000000000a"
	importSecurityActorID      = "70000000-0000-4000-8000-000000000002"
	importSecurityScanActorID  = "70000000-0000-4000-8000-000000000005"
	importSecurityMaxBytes     = int64(1 << 20)
	maxUploadResponseBytes     = int64(8 << 10)
)

type importSecurityFixture struct {
	objects   *objectpostgres.Repository
	lifecycle *objectstore.Lifecycle
	scanner   *objectstore.ScanWorker
	client    *s3.Client
	source    *objectstore.VerifiedImportSource
	contacts  *contactspostgres.Repository
	runner    *contactspostgres.Runner
	encryptor *importSecurityCountingEncryptor
}

type importSecurityContactStats struct {
	total int
	csv   int
}

type importSecurityCountingEncryptor struct {
	inner contactspostgres.PIIEncryptor
	calls atomic.Int64
}

func (encryptor *importSecurityCountingEncryptor) EncryptImportedContact(
	ctx context.Context,
	tenantID string,
	input contacts.ImportedContact,
) (contactspostgres.EncryptedFields, error) {
	encryptor.calls.Add(1)
	return encryptor.inner.EncryptImportedContact(ctx, tenantID, input)
}

type importSecurityCorruptingFile struct {
	objectstore.ImportFile
	offset      int64
	replacement byte
	position    int64
	mutations   int
}

func (file *importSecurityCorruptingFile) Read(target []byte) (int, error) {
	n, err := file.ImportFile.Read(target)
	if file.mutations == 0 && file.offset >= file.position &&
		file.offset < file.position+int64(n) {
		target[file.offset-file.position] = file.replacement
		file.mutations++
	}
	file.position += int64(n)
	return n, err
}

func (file *importSecurityCorruptingFile) Seek(
	offset int64,
	whence int,
) (int64, error) {
	position, err := file.ImportFile.Seek(offset, whence)
	if err == nil {
		file.position = position
	}
	return position, err
}

func TestLocalImportSecuritySmoke(t *testing.T) {
	if requiredImportSecurityEnvironment(t, "IMPORT_SECURITY_SMOKE_SCOPE") !=
		"isolated_local_fixture" {
		t.Fatal("IMPORT_SECURITY_SMOKE_SCOPE must be isolated_local_fixture")
	}
	t.Log("LOCAL_IMPORT_SECURITY_SCOPE local_fixture_only=true worker_repository_data_plane=true scan_engine_provenance=fixture_label_not_measured scan_signature_provenance=fixture_label_not_measured signature_freshness=not_tested http_auth=not_tested iam=not_tested browser_upload=not_tested production_s3_tls=not_tested failover=not_tested")

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	fixture := newImportSecurityFixture(t, ctx)
	baseline := fixture.contactStats(t, ctx)

	if !t.Run("clean_csv_import", func(t *testing.T) {
		fixture.proveCleanCSVImport(t, ctx, baseline)
	}) {
		t.FailNow()
	}
	afterClean := fixture.contactStats(t, ctx)
	if afterClean.total != baseline.total+2 || afterClean.csv != baseline.csv+2 {
		t.Fatalf("clean import persistence mismatch: total_delta=%d csv_delta=%d",
			afterClean.total-baseline.total, afterClean.csv-baseline.csv)
	}

	if !t.Run("eicar_rejected_before_import", func(t *testing.T) {
		fixture.proveEICARRejected(t, ctx, afterClean)
	}) {
		t.FailNow()
	}
	if !t.Run("same_length_tamper_rejected_before_run", func(t *testing.T) {
		fixture.proveSameLengthTamperRejected(t, ctx, afterClean)
	}) {
		t.FailNow()
	}
	if !t.Run("post_verification_reader_corruption_rolls_back_runner", func(t *testing.T) {
		fixture.proveRunnerCorruptionRollback(t, ctx, afterClean)
	}) {
		t.FailNow()
	}

	t.Log("LOCAL_IMPORT_SECURITY_EVIDENCE clean_csv_import=true minio_sigv4_upload=true clamav_instream=true postgres_scan_evidence=true verified_import_source=true clean_contacts_runner_transaction=true eicar_rejected=true same_length_sha256_tamper_rejected=true tamper_runner_reached=true tamper_runner_transaction_rollback=true tamper_model=synthetic_post_verification_reader_corruption negative_contact_writes=zero")
}

func newImportSecurityFixture(
	t *testing.T,
	ctx context.Context,
) *importSecurityFixture {
	t.Helper()
	controlPool := openImportSecurityPool(
		t,
		ctx,
		requiredImportSecurityEnvironment(t, "IMPORT_SECURITY_CONTROL_DATABASE_URL"),
		"sms-import-security-control",
		"svc_control_api",
	)
	t.Cleanup(controlPool.Close)
	compliancePool := openImportSecurityPool(
		t,
		ctx,
		requiredImportSecurityEnvironment(t, "IMPORT_SECURITY_COMPLIANCE_DATABASE_URL"),
		"sms-import-security-scan",
		"svc_compliance",
	)
	t.Cleanup(compliancePool.Close)

	endpoint := requiredImportSecurityEnvironment(t, "IMPORT_SECURITY_S3_ENDPOINT")
	parsedEndpoint, err := url.Parse(endpoint)
	if err != nil || parsedEndpoint.Scheme != "http" || parsedEndpoint.Hostname() == "" {
		t.Fatal("IMPORT_SECURITY_S3_ENDPOINT must be one local HTTP service endpoint")
	}
	client, err := s3.New(s3.Config{
		Endpoint: endpoint,
		Region:   requiredImportSecurityEnvironment(t, "IMPORT_SECURITY_S3_REGION"),
		AccessKeyID: requiredImportSecurityEnvironment(
			t, "IMPORT_SECURITY_S3_ACCESS_KEY_ID",
		),
		SecretAccessKey: requiredImportSecurityEnvironment(
			t, "IMPORT_SECURITY_S3_SECRET_ACCESS_KEY",
		),
		AllowedHosts:    []string{parsedEndpoint.Hostname()},
		PathStyle:       true,
		Production:      false,
		AllowPrivateIPs: true,
		HTTPTimeout:     20 * time.Second,
	})
	if err != nil {
		t.Fatalf("construct local S3 client: %v", err)
	}
	t.Cleanup(client.Close)

	objects, err := objectpostgres.NewRepository(controlPool, importSecurityDeploymentID)
	if err != nil {
		t.Fatalf("construct object repository: %v", err)
	}
	lifecycle, err := objectstore.NewLifecycle(objects, client, importSecurityMaxBytes)
	if err != nil {
		t.Fatalf("construct object lifecycle: %v", err)
	}
	scanQueue, err := objectpostgres.NewScanRepository(
		compliancePool,
		importSecurityDeploymentID,
		3,
	)
	if err != nil {
		t.Fatalf("construct scan repository: %v", err)
	}
	malwareScanner, err := clamav.New(clamav.Config{
		Network:          clamav.NetworkTCP,
		Address:          requiredImportSecurityEnvironment(t, "IMPORT_SECURITY_CLAMAV_ADDRESS"),
		AllowedAddresses: []string{requiredImportSecurityEnvironment(t, "IMPORT_SECURITY_CLAMAV_ADDRESS")},
		Production:       false,
		AllowPlaintext:   true,
		MaxObjectBytes:   importSecurityMaxBytes,
		OverallTimeout:   time.Minute,
		EngineVersion:    "local-live",
		SignatureVersion: "local-live",
	}, client)
	if err != nil {
		t.Fatalf("construct ClamAV scanner: %v", err)
	}
	scanWorker, err := objectstore.NewScanWorker(
		scanQueue,
		malwareScanner,
		objectstore.ScanWorkerOptions{
			WorkerID:       "import-security-smoke",
			ActorID:        importSecurityScanActorID,
			Lease:          30 * time.Second,
			MaxAttempts:    3,
			ActiveDelay:    10 * time.Millisecond,
			IdleDelay:      20 * time.Millisecond,
			ErrorDelay:     20 * time.Millisecond,
			CleanupTimeout: 3 * time.Second,
		},
	)
	if err != nil {
		t.Fatalf("construct scan worker: %v", err)
	}
	verifiedSource, err := objectstore.NewVerifiedImportSource(
		objects,
		client,
		importSecurityMaxBytes,
	)
	if err != nil {
		t.Fatalf("construct verified import source: %v", err)
	}
	cursorKey := sha256.Sum256([]byte("isolated-local-import-security-cursor-v1"))
	contactRepository, err := contactspostgres.New(controlPool, cursorKey[:])
	if err != nil {
		t.Fatalf("construct contacts repository: %v", err)
	}
	protector, err := newLocalProtector(
		requiredImportSecurityEnvironment(t, "IMPORT_SECURITY_LOCAL_PII_SECRET"),
		false,
	)
	if err != nil {
		t.Fatalf("construct local fixture PII protector: %v", err)
	}
	countingEncryptor := &importSecurityCountingEncryptor{inner: protector}
	importRunner, err := contactspostgres.NewRunner(
		controlPool,
		protector,
		countingEncryptor,
		nil,
	)
	if err != nil {
		t.Fatalf("construct contacts import runner: %v", err)
	}
	return &importSecurityFixture{
		objects: objects, lifecycle: lifecycle, scanner: scanWorker, client: client,
		source: verifiedSource, contacts: contactRepository, runner: importRunner,
		encryptor: countingEncryptor,
	}
}

func openImportSecurityPool(
	t *testing.T,
	ctx context.Context,
	connectionString string,
	applicationName string,
	requiredRole string,
) *platformpostgres.Pool {
	t.Helper()
	pool, err := platformpostgres.Open(ctx, platformpostgres.Config{
		ConnectionString: connectionString,
		ApplicationName:  applicationName,
		DeploymentID:     importSecurityDeploymentID,
		RequiredRole:     requiredRole,
		Production:       false,
		MaxConnections:   4,
		ConnectTimeout:   10 * time.Second,
		StatementTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("open %s least-privilege pool: %v", requiredRole, err)
	}
	return pool
}

func (fixture *importSecurityFixture) proveCleanCSVImport(
	t *testing.T,
	ctx context.Context,
	baseline importSecurityContactStats,
) {
	t.Helper()
	const (
		objectID      = "f8100000-0000-4000-8000-000000000001"
		createRequest = "f8110000-0000-4000-8000-000000000001"
		jobID         = "f8120000-0000-4000-8000-000000000001"
		jobRequest    = "f8130000-0000-4000-8000-000000000001"
		runRequest    = "f8140000-0000-4000-8000-000000000001"
	)
	content := []byte(
		"msisdn,first_name,last_name\n" +
			"05551112233,Ada,Lovelace\n" +
			"05552223344,Grace,Hopper\n",
	)
	stored := fixture.registerUploadAndScan(
		t, ctx, objectID, createRequest, content, "text/csv",
	)
	assertImportSecurityObject(t, stored, objectID, content, "text/csv", "available", "clean")

	job, err := fixture.contacts.CreateImportJob(
		ctx,
		importSecurityScope(jobRequest),
		jobID,
		objectID,
		"csv",
	)
	if err != nil {
		t.Fatalf("create clean import job after scan evidence: %v", err)
	}
	if job.ID != jobID || job.SourceObjectID != objectID || job.Status != "uploaded" {
		t.Fatalf("unexpected clean import job binding: id=%s source=%s state=%s",
			job.ID, job.SourceObjectID, job.Status)
	}
	file, err := fixture.source.OpenVerified(
		ctx,
		importSecurityLifecycleScope(runRequest),
		objectID,
		"csv",
	)
	if err != nil {
		t.Fatalf("open fully verified clean source: %v", err)
	}
	defer file.Close()
	if file.Metadata() != stored {
		t.Fatal("verified source metadata changed after full copy")
	}
	named, ok := file.(interface{ Name() string })
	if !ok {
		t.Fatal("verified source does not expose its anonymous file descriptor name for test proof")
	}
	if _, statErr := os.Stat(named.Name()); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("verified source spool remains addressable by path: %v", statErr)
	}

	result, err := fixture.runner.Run(
		ctx,
		importSecurityScope(runRequest),
		jobID,
		file,
		contacts.Mapping{
			MSISDN: 0, FirstName: 1, LastName: 2, Custom: map[string]int{},
		},
		contacts.DuplicateSkip,
		true,
	)
	if err != nil {
		t.Fatalf("run clean CSV import: %v", err)
	}
	if result.TotalRows != 2 || result.AcceptedRows != 2 ||
		result.RejectedRows != 0 || result.DuplicateRows != 0 {
		t.Fatalf("unexpected clean import counters: %+v", result)
	}
	completed, err := fixture.contacts.GetImportJob(
		ctx,
		importSecurityScope(runRequest),
		jobID,
	)
	if err != nil {
		t.Fatalf("read completed clean import job: %v", err)
	}
	if completed.Status != "completed" || completed.TotalRows != 2 ||
		completed.AcceptedRows != 2 || completed.RejectedRows != 0 ||
		completed.DuplicateRows != 0 || completed.CompletedAt == nil {
		t.Fatalf("clean import job did not commit exact counters: %+v", completed)
	}
	errorsPage, err := fixture.contacts.ListImportErrors(
		ctx,
		importSecurityScope(runRequest),
		jobID,
		contactspostgres.PageRequest{Limit: 10},
	)
	if err != nil || len(errorsPage.Items) != 0 {
		t.Fatalf("clean import persisted row errors: count=%d err=%v", len(errorsPage.Items), err)
	}
	after := fixture.contactStats(t, ctx)
	if after.total != baseline.total+2 || after.csv != baseline.csv+2 {
		t.Fatalf("clean Runner transaction did not persist two CSV contacts: total_delta=%d csv_delta=%d",
			after.total-baseline.total, after.csv-baseline.csv)
	}
	t.Log("LOCAL_IMPORT_SECURITY_CASE clean_csv_import=passed source=anonymous_full_sha256_copy job=completed accepted_rows=2")
}

func (fixture *importSecurityFixture) proveEICARRejected(
	t *testing.T,
	ctx context.Context,
	expectedContacts importSecurityContactStats,
) {
	t.Helper()
	const (
		objectID      = "f8200000-0000-4000-8000-000000000001"
		createRequest = "f8210000-0000-4000-8000-000000000001"
		jobID         = "f8220000-0000-4000-8000-000000000001"
		jobRequest    = "f8230000-0000-4000-8000-000000000001"
	)
	eicar := strings.Join([]string{
		"X5O!P%@AP[4",
		"\\PZX54(P^)7CC)7}$",
		"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
	}, "")
	// The pinned bundled signature matches the harmless standard marker as an
	// exact text/plain artifact. It still enters the imports quarantine, but it
	// must never become an importable CSV source.
	content := []byte(eicar)
	stored := fixture.registerUploadAndScan(
		t, ctx, objectID, createRequest, content, "text/plain",
	)
	assertImportSecurityObject(
		t, stored, objectID, content, "text/plain", "rejected", "infected",
	)

	file, openErr := fixture.source.OpenVerified(
		ctx,
		importSecurityLifecycleScope(jobRequest),
		objectID,
		"csv",
	)
	if file != nil {
		_ = file.Close()
		t.Fatal("EICAR source returned a readable import file")
	}
	if !errors.Is(openErr, objectstore.ErrImportSourceNotReady) {
		t.Fatalf("EICAR source did not fail as not-ready: %v", openErr)
	}
	if _, err := fixture.contacts.CreateImportJob(
		ctx,
		importSecurityScope(jobRequest),
		jobID,
		objectID,
		"csv",
	); !errors.Is(err, contactspostgres.ErrReference) {
		t.Fatalf("EICAR source created an import job: %v", err)
	}
	if _, err := fixture.contacts.GetImportJob(
		ctx,
		importSecurityScope(jobRequest),
		jobID,
	); !errors.Is(err, contactspostgres.ErrNotFound) {
		t.Fatalf("EICAR negative job unexpectedly exists: %v", err)
	}
	if observed := fixture.contactStats(t, ctx); observed != expectedContacts {
		t.Fatalf("EICAR path changed contacts: before=%+v after=%+v",
			expectedContacts, observed)
	}
	t.Log("LOCAL_IMPORT_SECURITY_CASE eicar_rejection=passed object_state=rejected scan_status=infected import_file=none job_writes=zero contact_writes=zero")
}

func (fixture *importSecurityFixture) proveSameLengthTamperRejected(
	t *testing.T,
	ctx context.Context,
	expectedContacts importSecurityContactStats,
) {
	t.Helper()
	const (
		objectID      = "f8300000-0000-4000-8000-000000000001"
		createRequest = "f8310000-0000-4000-8000-000000000001"
		jobID         = "f8320000-0000-4000-8000-000000000001"
		jobRequest    = "f8330000-0000-4000-8000-000000000001"
		runRequest    = "f8340000-0000-4000-8000-000000000001"
	)
	original := []byte(
		"msisdn,first_name,last_name\n" +
			"05553334455,Alan,Turing\n",
	)
	tampered := []byte(
		"msisdn,first_name,last_name\n" +
			"05553334456,Alan,Turing\n",
	)
	if len(original) != len(tampered) {
		t.Fatal("same-length tamper fixture is not the same length")
	}
	stored := fixture.registerUploadAndScan(
		t, ctx, objectID, createRequest, original, "text/csv",
	)
	assertImportSecurityObject(t, stored, objectID, original, "text/csv", "available", "clean")
	job, err := fixture.contacts.CreateImportJob(
		ctx,
		importSecurityScope(jobRequest),
		jobID,
		objectID,
		"csv",
	)
	if err != nil || job.Status != "uploaded" {
		t.Fatalf("create tamper-bound import job: state=%s err=%v", job.Status, err)
	}

	fixture.upload(t, ctx, objectID, tampered, "text/csv")
	file, openErr := fixture.source.OpenVerified(
		ctx,
		importSecurityLifecycleScope(runRequest),
		objectID,
		"csv",
	)
	if file != nil {
		_ = file.Close()
		t.Fatal("same-length tampered source returned an import file")
	}
	if !errors.Is(openErr, objectstore.ErrImportSourceIntegrity) {
		t.Fatalf("same-length SHA-256 tamper did not fail integrity verification: %v", openErr)
	}
	unchanged, err := fixture.contacts.GetImportJob(
		ctx,
		importSecurityScope(runRequest),
		jobID,
	)
	if err != nil {
		t.Fatalf("read tamper-bound job after rejection: %v", err)
	}
	if unchanged.Status != "uploaded" || unchanged.TotalRows != 0 ||
		unchanged.AcceptedRows != 0 || unchanged.RejectedRows != 0 ||
		unchanged.DuplicateRows != 0 || unchanged.StartedAt != nil ||
		unchanged.CompletedAt != nil {
		t.Fatalf("tamper rejection mutated import job: %+v", unchanged)
	}
	errorsPage, err := fixture.contacts.ListImportErrors(
		ctx,
		importSecurityScope(runRequest),
		jobID,
		contactspostgres.PageRequest{Limit: 10},
	)
	if err != nil || len(errorsPage.Items) != 0 {
		t.Fatalf("tamper rejection wrote row errors: count=%d err=%v",
			len(errorsPage.Items), err)
	}
	if observed := fixture.contactStats(t, ctx); observed != expectedContacts {
		t.Fatalf("tamper path changed contacts: before=%+v after=%+v",
			expectedContacts, observed)
	}
	t.Log("LOCAL_IMPORT_SECURITY_CASE same_length_tamper=passed verified_source_error=integrity runner_reached=false runner_transaction=not_tested job_state=uploaded job_counters=zero row_errors=zero contact_writes=zero")
}

func (fixture *importSecurityFixture) proveRunnerCorruptionRollback(
	t *testing.T,
	ctx context.Context,
	expectedContacts importSecurityContactStats,
) {
	t.Helper()
	const (
		objectID       = "f8400000-0000-4000-8000-000000000001"
		createRequest  = "f8410000-0000-4000-8000-000000000001"
		jobID          = "f8420000-0000-4000-8000-000000000001"
		jobRequest     = "f8430000-0000-4000-8000-000000000001"
		runRequest     = "f8440000-0000-4000-8000-000000000001"
		originalMSISDN = "05554445566"
	)
	content := []byte(
		"msisdn,first_name,last_name\n" +
			originalMSISDN + ",Linus,Torvalds\n",
	)
	stored := fixture.registerUploadAndScan(
		t, ctx, objectID, createRequest, content, "text/csv",
	)
	assertImportSecurityObject(t, stored, objectID, content, "text/csv", "available", "clean")
	job, err := fixture.contacts.CreateImportJob(
		ctx,
		importSecurityScope(jobRequest),
		jobID,
		objectID,
		"csv",
	)
	if err != nil || job.Status != "uploaded" {
		t.Fatalf("create Runner-corruption import job: state=%s err=%v", job.Status, err)
	}

	verified, err := fixture.source.OpenVerified(
		ctx,
		importSecurityLifecycleScope(runRequest),
		objectID,
		"csv",
	)
	if err != nil {
		t.Fatalf("open verified source for Runner-corruption proof: %v", err)
	}
	defer verified.Close()
	offset := bytes.Index(content, []byte(originalMSISDN)) + len(originalMSISDN) - 1
	if offset < len(originalMSISDN)-1 {
		t.Fatal("Runner-corruption target byte was not found")
	}
	corrupted := &importSecurityCorruptingFile{
		ImportFile:  verified,
		offset:      int64(offset),
		replacement: '7',
	}
	beforeEncryptions := fixture.encryptor.calls.Load()
	_, runErr := fixture.runner.Run(
		ctx,
		importSecurityScope(runRequest),
		jobID,
		corrupted,
		contacts.Mapping{
			MSISDN: 0, FirstName: 1, LastName: 2, Custom: map[string]int{},
		},
		contacts.DuplicateSkip,
		true,
	)
	if !errors.Is(runErr, contactspostgres.ErrSourceIntegrity) {
		t.Fatalf("Runner did not reject post-verification reader corruption: %v", runErr)
	}
	if corrupted.mutations != 1 {
		t.Fatalf("Runner-corruption mutations=%d want=1", corrupted.mutations)
	}
	if delta := fixture.encryptor.calls.Load() - beforeEncryptions; delta != 1 {
		t.Fatalf("Runner-corruption contact sink calls=%d want=1", delta)
	}

	unchanged, err := fixture.contacts.GetImportJob(
		ctx,
		importSecurityScope(runRequest),
		jobID,
	)
	if err != nil {
		t.Fatalf("read Runner-corruption job after rollback: %v", err)
	}
	if unchanged.Status != "uploaded" || unchanged.TotalRows != 0 ||
		unchanged.AcceptedRows != 0 || unchanged.RejectedRows != 0 ||
		unchanged.DuplicateRows != 0 || unchanged.StartedAt != nil ||
		unchanged.CompletedAt != nil {
		t.Fatalf("Runner-corruption transaction did not roll back job state: %+v", unchanged)
	}
	errorsPage, err := fixture.contacts.ListImportErrors(
		ctx,
		importSecurityScope(runRequest),
		jobID,
		contactspostgres.PageRequest{Limit: 10},
	)
	if err != nil || len(errorsPage.Items) != 0 {
		t.Fatalf("Runner-corruption rollback retained row errors: count=%d err=%v",
			len(errorsPage.Items), err)
	}
	if observed := fixture.contactStats(t, ctx); observed != expectedContacts {
		t.Fatalf("Runner-corruption rollback changed contacts: before=%+v after=%+v",
			expectedContacts, observed)
	}
	t.Log("LOCAL_IMPORT_SECURITY_CASE runner_corruption=passed model=synthetic_post_verification_reader_corruption runner_reached=true contact_sink_calls=1 source_integrity_error=true transaction_rollback=true job_state=uploaded job_counters=zero row_errors=zero contact_writes=zero")
}

func (fixture *importSecurityFixture) registerUploadAndScan(
	t *testing.T,
	ctx context.Context,
	objectID string,
	requestID string,
	content []byte,
	declaredMIME string,
) objectstore.Object {
	t.Helper()
	digest := sha256.Sum256(content)
	created, err := fixture.lifecycle.Create(
		ctx,
		importSecurityLifecycleScope(requestID),
		objectstore.CreateUpload{
			ID:           objectID,
			Bucket:       "imports-quarantine",
			Category:     "imports",
			DeclaredMIME: declaredMIME,
			SizeBytes:    int64(len(content)),
			ContentHash:  digest,
		},
	)
	if err != nil {
		t.Fatalf("register upload metadata: %v", err)
	}
	expectedKey, err := objectstore.BuildKey(
		importSecurityTenantID,
		"imports",
		objectID,
	)
	if err != nil || created.Key != expectedKey {
		t.Fatalf("registered object key is not canonical: key=%s err=%v", created.Key, err)
	}
	fixture.upload(t, ctx, objectID, content, declaredMIME)
	quarantined, err := fixture.lifecycle.Complete(
		ctx,
		importSecurityLifecycleScope(requestID),
		objectID,
	)
	if err != nil {
		t.Fatalf("complete signed upload inspection: %v", err)
	}
	if quarantined.State != "quarantined" || quarantined.ScanStatus != "pending" {
		t.Fatalf("upload did not enter quarantine: state=%s scan=%s",
			quarantined.State, quarantined.ScanStatus)
	}
	for attempt := 0; attempt < 20; attempt++ {
		processed, scanErr := fixture.scanner.RunOnce(ctx)
		if scanErr != nil {
			t.Fatalf("run real PostgreSQL/ClamAV scan worker: processed=%t err=%v",
				processed, scanErr)
		}
		stored, readErr := fixture.objects.GetUpload(
			ctx,
			importSecurityLifecycleScope(requestID),
			objectID,
		)
		if readErr != nil {
			t.Fatalf("read object after scan worker pass: %v", readErr)
		}
		if stored.ScanStatus != "pending" {
			return stored
		}
		if !processed {
			t.Fatal("target object remained pending with an empty scan queue")
		}
	}
	t.Fatal("target object was not scanned within the bounded queue drain")
	return objectstore.Object{}
}

func (fixture *importSecurityFixture) upload(
	t *testing.T,
	ctx context.Context,
	objectID string,
	content []byte,
	contentType string,
) {
	t.Helper()
	digest := sha256.Sum256(content)
	signed, err := fixture.client.Presign(ctx, s3.Request{
		TenantID:       importSecurityTenantID,
		Category:       "imports",
		ObjectID:       objectID,
		Bucket:         "imports-quarantine",
		Operation:      s3.UploadObject,
		ExpiresAt:      time.Now().UTC().Truncate(time.Second).Add(5 * time.Minute),
		ContentLength:  int64(len(content)),
		ContentType:    contentType,
		ChecksumSHA256: hex.EncodeToString(digest[:]),
	})
	if err != nil {
		t.Fatalf("presign canonical fixture upload: %v", err)
	}
	request, err := http.NewRequestWithContext(
		ctx,
		signed.Method,
		signed.URL,
		bytes.NewReader(content),
	)
	if err != nil {
		t.Fatalf("construct signed fixture upload: %v", err)
	}
	request.Header = signed.Headers.Clone()
	request.ContentLength = int64(len(content))
	response, err := fixture.client.HTTPClient().Do(request)
	if err != nil {
		t.Fatal("execute signed fixture upload: storage transport unavailable")
	}
	copied, copyErr := io.CopyN(io.Discard, response.Body, maxUploadResponseBytes+1)
	closeErr := response.Body.Close()
	if copyErr != nil && !errors.Is(copyErr, io.EOF) {
		t.Fatalf("read bounded upload response: %v", copyErr)
	}
	if closeErr != nil || copied > maxUploadResponseBytes ||
		response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		t.Fatalf("signed fixture upload failed safely: status=%d bytes=%d close_err=%v",
			response.StatusCode, copied, closeErr)
	}
}

func (fixture *importSecurityFixture) contactStats(
	t *testing.T,
	ctx context.Context,
) importSecurityContactStats {
	t.Helper()
	result := importSecurityContactStats{}
	cursor := ""
	for page := 0; page < 20; page++ {
		contactsPage, err := fixture.contacts.ListContacts(
			ctx,
			importSecurityScope("f8400000-0000-4000-8000-000000000001"),
			contactspostgres.PageRequest{Limit: 200, Cursor: cursor},
		)
		if err != nil {
			t.Fatalf("list tenant contacts for bounded smoke assertion: %v", err)
		}
		result.total += len(contactsPage.Items)
		for _, item := range contactsPage.Items {
			if item.Source == "csv" {
				result.csv++
			}
		}
		if contactsPage.NextCursor == "" {
			return result
		}
		cursor = contactsPage.NextCursor
	}
	t.Fatal("tenant contact assertion exceeded bounded pagination")
	return importSecurityContactStats{}
}

func assertImportSecurityObject(
	t *testing.T,
	object objectstore.Object,
	objectID string,
	content []byte,
	mimeType string,
	state string,
	scanStatus string,
) {
	t.Helper()
	expectedKey, err := objectstore.BuildKey(
		importSecurityTenantID,
		"imports",
		objectID,
	)
	digest := sha256.Sum256(content)
	parsed, parseErr := objectstore.ParseKey(object.Key)
	if err != nil || parseErr != nil || parsed.TenantID != importSecurityTenantID ||
		parsed.Category != "imports" || parsed.ObjectID != objectID ||
		object.ID != objectID || object.TenantID != importSecurityTenantID ||
		object.Bucket != "imports-quarantine" || object.Key != expectedKey ||
		object.State != state || object.ScanStatus != scanStatus ||
		object.DeclaredMIME != mimeType || object.DetectedMIME != mimeType ||
		object.SizeBytes != int64(len(content)) || object.SizeBytes < 1 ||
		object.ContentHash != digest {
		t.Fatalf("stored import object evidence mismatch: object=%+v key_err=%v parse_err=%v",
			object, err, parseErr)
	}
}

func importSecurityLifecycleScope(requestID string) objectstore.LifecycleScope {
	return objectstore.LifecycleScope{
		DeploymentID: importSecurityDeploymentID,
		TenantID:     importSecurityTenantID,
		ActorID:      importSecurityActorID,
		RequestID:    requestID,
	}
}

func importSecurityScope(requestID string) platformpostgres.Scope {
	return platformpostgres.Scope{
		DeploymentID: importSecurityDeploymentID,
		TenantID:     importSecurityTenantID,
		ActorID:      importSecurityActorID,
		RequestID:    requestID,
	}
}

func requiredImportSecurityEnvironment(t *testing.T, name string) string {
	t.Helper()
	value, ok := os.LookupEnv(name)
	if !ok || value == "" || strings.TrimSpace(value) != value ||
		strings.ContainsAny(value, "\x00\r\n") {
		t.Fatalf("%s is missing or malformed", name)
	}
	return value
}
