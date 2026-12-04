package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5/pgconn"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/archive"
	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	archiveTestDeployment = "30000000-0000-4000-8000-000000000001"
	archiveTestTenant     = "40000000-0000-4000-8000-00000000000a"
	archiveTestActor      = "95000000-0000-4000-8000-00000000000a"
	archiveTestRequest    = "a4700000-0000-4000-8000-000000000001"
	archiveTestJob        = "a4700000-0000-4000-8000-000000000100"
	archiveTestLease      = "a4700000-0000-4000-8000-000000000110"
)

var archiveTestTime = time.Date(2026, 8, 24, 11, 0, 0, 0, time.UTC)

type archiveTestRow struct{ scan func(...any) error }

func (row archiveTestRow) Scan(destinations ...any) error { return row.scan(destinations...) }

type archiveTestDB struct {
	mu        sync.Mutex
	query     string
	arguments []any
	row       archiveTestRow
}

func (database *archiveTestDB) QueryRow(
	_ context.Context, query string, arguments ...any,
) Row {
	database.mu.Lock()
	database.query = query
	database.arguments = append([]any(nil), arguments...)
	row := database.row
	database.mu.Unlock()
	return row
}

type archiveTestTransactor struct {
	mu              sync.Mutex
	database        *archiveTestDB
	deploymentCalls int
	tenantCalls     int
	lastScope       platformpg.Scope
}

func (transactions *archiveTestTransactor) WithinDeploymentTx(
	_ context.Context, scope platformpg.Scope, callback func(DBTX) error,
) error {
	transactions.mu.Lock()
	transactions.deploymentCalls++
	transactions.lastScope = scope
	transactions.mu.Unlock()
	return callback(transactions.database)
}

func (transactions *archiveTestTransactor) WithinTenantTx(
	_ context.Context, scope platformpg.Scope, callback func(DBTX) error,
) error {
	transactions.mu.Lock()
	transactions.tenantCalls++
	transactions.lastScope = scope
	transactions.mu.Unlock()
	return callback(transactions.database)
}

func TestClaimUsesDeploymentContextAndReturnsAuthoritativeTenant(t *testing.T) {
	t.Parallel()
	payloadHash := sha256.Sum256([]byte("payload"))
	database := &archiveTestDB{row: archiveTestRow{scan: func(destinations ...any) error {
		if len(destinations) != 14 {
			return errors.New("unexpected claim arity")
		}
		*destinations[0].(*string) = archiveTestTenant
		*destinations[1].(*string) = archiveTestJob
		*destinations[2].(*string) = archiveTestLease
		*destinations[3].(*string) = "compliance.consent_recorded"
		*destinations[4].(*string) = "consent"
		target := "a4700000-0000-4000-8000-000000000101"
		*destinations[5].(**string) = &target
		*destinations[6].(*time.Time) = archiveTestTime.Add(-time.Minute)
		*destinations[7].(*time.Time) = archiveTestTime
		*destinations[8].(*[]byte) = append([]byte(nil), payloadHash[:]...)
		*destinations[9].(*[]byte) = []byte(`{"decision":"RET"}`)
		*destinations[10].(*int64) = 7
		*destinations[11].(*int64) = 1
		*destinations[12].(*[]byte) = nil
		*destinations[13].(*int) = 1
		return nil
	}}}
	transactions := &archiveTestTransactor{database: database}
	repository, err := NewWithTransactor(transactions, archiveTestDeployment)
	if err != nil {
		t.Fatal(err)
	}
	claim, ok, err := repository.Claim(
		context.Background(), "archive-worker-1", archiveTestActor,
		archiveTestRequest, time.Minute, 7, archiveTestTime,
	)
	if err != nil || !ok || claim.TenantID != archiveTestTenant || claim.DeploymentEpoch != 7 {
		t.Fatalf("claim=%#v ok=%v err=%v", claim, ok, err)
	}
	transactions.mu.Lock()
	defer transactions.mu.Unlock()
	wantScope := platformpg.Scope{
		DeploymentID: archiveTestDeployment, ActorID: archiveTestActor,
		RequestID: archiveTestRequest,
	}
	if transactions.deploymentCalls != 1 || transactions.tenantCalls != 0 ||
		transactions.lastScope != wantScope {
		t.Fatalf("claim context leaked tenant: calls=%d/%d scope=%#v",
			transactions.deploymentCalls, transactions.tenantCalls, transactions.lastScope)
	}
	database.mu.Lock()
	defer database.mu.Unlock()
	if !strings.Contains(database.query, "worker_claim_archive_v1") || len(database.arguments) != 6 {
		t.Fatalf("unexpected claim RPC: %q args=%d", database.query, len(database.arguments))
	}
}

func TestArtifactRegistrationUsesExactTenantScopeAndRejectsInvalidActor(t *testing.T) {
	t.Parallel()
	objectID := "a4700000-0000-4000-8000-000000000130"
	database := &archiveTestDB{row: archiveTestRow{scan: func(destinations ...any) error {
		if len(destinations) != 2 {
			return errors.New("unexpected artifact arity")
		}
		*destinations[0].(*string) = objectID
		*destinations[1].(*bool) = false
		return nil
	}}}
	transactions := &archiveTestTransactor{database: database}
	repository, err := NewWithTransactor(transactions, archiveTestDeployment)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("object"))
	artifact := archive.ArtifactRegistration{
		TenantID: archiveTestTenant, ObjectID: objectID,
		Bucket: "audit-evidence", Category: "audit-manifest", ContentType: "application/json",
		SizeBytes: 64, ContentHash: hash, RetentionUntil: archiveTestTime.AddDate(3, 0, 1),
		LegalHold: true, EncryptionMetadata: json.RawMessage(`{"mode":"kms"}`),
		ActorID: archiveTestActor, RequestID: archiveTestRequest, At: archiveTestTime,
	}
	if _, err := repository.RegisterArtifact(context.Background(), artifact); err != nil {
		t.Fatal(err)
	}
	transactions.mu.Lock()
	want := platformpg.Scope{
		DeploymentID: archiveTestDeployment, TenantID: archiveTestTenant,
		ActorID: archiveTestActor, RequestID: archiveTestRequest,
	}
	if transactions.tenantCalls != 1 || transactions.lastScope != want {
		t.Fatalf("artifact scope=%#v calls=%d", transactions.lastScope, transactions.tenantCalls)
	}
	transactions.mu.Unlock()

	artifact.ActorID = "spoofed"
	if _, err := repository.RegisterArtifact(context.Background(), artifact); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid actor error=%v", err)
	}
	transactions.mu.Lock()
	defer transactions.mu.Unlock()
	if transactions.tenantCalls != 1 {
		t.Fatalf("invalid actor reached database: %d calls", transactions.tenantCalls)
	}
}

func TestArtifactRegistrationMapsIdentityConflictToDomainSentinel(t *testing.T) {
	t.Parallel()
	database := &archiveTestDB{row: archiveTestRow{scan: func(...any) error {
		return &pgconn.PgError{Code: "23505"}
	}}}
	repository, err := NewWithTransactor(
		&archiveTestTransactor{database: database}, archiveTestDeployment,
	)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("conflicting-object"))
	_, err = repository.RegisterArtifact(context.Background(), archive.ArtifactRegistration{
		TenantID: archiveTestTenant, ObjectID: "a4700000-0000-4000-8000-000000000130",
		Bucket: "audit-evidence", Category: "audit-manifest", ContentType: "application/json",
		SizeBytes: 64, ContentHash: hash, RetentionUntil: archiveTestTime.AddDate(3, 0, 1),
		LegalHold: true, EncryptionMetadata: json.RawMessage(`{"mode":"kms"}`),
		ActorID: archiveTestActor, RequestID: archiveTestRequest, At: archiveTestTime,
	})
	if !errors.Is(err, archive.ErrArtifactConflict) || !errors.Is(err, ErrConflict) {
		t.Fatalf("artifact conflict classification = %v", err)
	}
}
func TestCompletionErrorClassificationIsExactAndFailClosed(t *testing.T) {
	t.Parallel()
	messageCases := []struct {
		name, code, message string
		want                error
	}{
		{"invalid_completion", "22023", "invalid archive completion", archive.ErrCompletionInvalid},
		{"chain_hash", "23514", "archive chain hash mismatch", archive.ErrChainHashMismatch},
		{"worm_proof", "23514", "WORM object proof mismatch", archive.ErrWORMProofMismatch},
		{"invalid_event", "22023", "invalid archive event", archive.ErrArchiveEventInvalid},
		{"event_mismatch", "23514", "archive event mismatch", archive.ErrArchiveEventMismatch},
		{"completion_conflict", "23505", "archive completion conflict", archive.ErrCompletionConflict},
	}
	for _, testCase := range messageCases {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			err := classifyCompletion(&pgconn.PgError{Code: testCase.code, Message: testCase.message})
			if !errors.Is(err, testCase.want) {
				t.Fatalf("classification = %v, want %v", err, testCase.want)
			}
		})
	}

	constraintCases := []struct{ name, code string }{
		{"evidence_manifests_pkey", "23505"},
		{"evidence_manifests_tenant_fk", "23503"},
		{"evidence_manifests_object_same_tenant_fk", "23503"},
		{"evidence_manifests_tenant_id_uidx", "23505"},
		{"evidence_manifests_evidence_uidx", "23505"},
		{"evidence_manifests_sequence_uidx", "23505"},
		{"evidence_manifests_id_nonempty", "23514"},
		{"evidence_manifests_sequence_positive", "23514"},
		{"evidence_manifests_event_format", "23514"},
		{"evidence_manifests_aggregate_type", "23514"},
		{"evidence_manifests_hash_lengths", "23514"},
		{"evidence_manifests_first_link", "23514"},
		{"evidence_manifests_sla", "23514"},
		{"evidence_manifests_retention", "23514"},
	}
	for _, testCase := range constraintCases {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			err := classifyCompletion(&pgconn.PgError{
				Code: testCase.code, ConstraintName: testCase.name,
			})
			if !errors.Is(err, archive.ErrManifestConstraint) {
				t.Fatalf("constraint classification = %v", err)
			}
		})
	}

	domainSentinels := []error{
		archive.ErrCompletionInvalid, archive.ErrChainHashMismatch,
		archive.ErrWORMProofMismatch, archive.ErrArchiveEventInvalid,
		archive.ErrArchiveEventMismatch, archive.ErrManifestConstraint,
		archive.ErrCompletionConflict,
	}
	unknownCases := []struct {
		name string
		err  error
		base error
	}{
		{"unknown_message", &pgconn.PgError{Code: "23514", Message: "different failure"}, ErrInvalidInput},
		{"unknown_constraint", &pgconn.PgError{
			Code: "23514", ConstraintName: "different_constraint",
		}, ErrInvalidInput},
		{"retryable", &pgconn.PgError{Code: "40001", Message: "serialization"}, ErrRetryable},
		{"unknown_driver_error", errors.New("driver unavailable"), ErrUnavailable},
	}
	for _, testCase := range unknownCases {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			err := classifyCompletion(testCase.err)
			if !errors.Is(err, testCase.base) {
				t.Fatalf("fallback classification = %v, want %v", err, testCase.base)
			}
			for _, sentinel := range domainSentinels {
				if errors.Is(err, sentinel) {
					t.Fatalf("unknown error mapped to permanent sentinel %v", sentinel)
				}
			}
		})
	}
}
func TestCompletionPreflightAndDiagnosticAreSafe(t *testing.T) {
	t.Parallel()
	transactions := &archiveTestTransactor{database: &archiveTestDB{}}
	repository, err := NewWithTransactor(transactions, archiveTestDeployment)
	if err != nil {
		t.Fatal(err)
	}
	_, err = repository.Complete(context.Background(), archive.Completion{})
	if !errors.Is(err, archive.ErrCompletionInvalid) || !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("preflight classification = %v", err)
	}
	transactions.mu.Lock()
	tenantCalls := transactions.tenantCalls
	transactions.mu.Unlock()
	if tenantCalls != 0 {
		t.Fatalf("invalid completion reached database: %d", tenantCalls)
	}

	sqlState, constraint, ok := completionDatabaseDiagnostic(&pgconn.PgError{
		Code: "23514", ConstraintName: "evidence_manifests_sla",
		Message: "sensitive message", Detail: "sensitive detail",
	})
	if !ok || sqlState != "23514" || constraint != "evidence_manifests_sla" {
		t.Fatalf("allowlisted diagnostic = %q, %q, %v", sqlState, constraint, ok)
	}
	sqlState, constraint, ok = completionDatabaseDiagnostic(&pgconn.PgError{
		Code: "23514", ConstraintName: "untrusted_constraint",
		Message: "sensitive message", Detail: "sensitive detail",
	})
	if !ok || sqlState != "23514" || constraint != "" {
		t.Fatalf("unknown diagnostic = %q, %q, %v", sqlState, constraint, ok)
	}
	if _, _, ok = completionDatabaseDiagnostic(&pgconn.PgError{
		Code: "23\n14", ConstraintName: "evidence_manifests_sla",
	}); ok {
		t.Fatal("unsafe SQLSTATE reached operator diagnostic")
	}
	if _, _, ok = completionDatabaseDiagnostic(errors.New("driver unavailable")); ok {
		t.Fatal("non-PostgreSQL error reached operator diagnostic")
	}
}
func TestCompleteQueryHasOneFunctionClosingParenthesis(t *testing.T) {
	t.Parallel()
	database := &archiveTestDB{row: archiveTestRow{scan: func(destinations ...any) error {
		if len(destinations) != 1 {
			return errors.New("unexpected completion arity")
		}
		*destinations[0].(*bool) = false
		return nil
	}}}
	repository, err := NewWithTransactor(
		&archiveTestTransactor{database: database}, archiveTestDeployment,
	)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("completion"))
	_, err = repository.Complete(context.Background(), archive.Completion{
		TenantID: archiveTestTenant, JobID: archiveTestJob, LeaseToken: archiveTestLease,
		ManifestID: "a4700000-0000-4000-8000-000000000120",
		EvidenceID: "audit:" + archiveTestJob, Sequence: 1, ChainHash: hash,
		ObjectID:   "a4700000-0000-4000-8000-000000000130",
		ObjectHash: hash, VersionTokenHash: hash,
		RetentionUntil: archiveTestTime.AddDate(3, 0, 1), LegalHold: true,
		WorkerID: "archive-worker-1", ActorID: archiveTestActor,
		RequestID: archiveTestRequest, OutboxID: "a4700000-0000-4000-8000-000000000140",
		OutboxPayload: []byte(`{"schema_version":1}`), At: archiveTestTime,
	})
	if err != nil {
		t.Fatal(err)
	}
	database.mu.Lock()
	query, arguments := database.query, len(database.arguments)
	database.mu.Unlock()
	normalized := strings.Join(strings.Fields(query), " ")
	if arguments != 19 ||
		!strings.HasSuffix(normalized, "$17::uuid,$18::bytea,$19)") {
		t.Fatalf("unexpected completion SQL shape: args=%d query=%q", arguments, normalized)
	}
}
