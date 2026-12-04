package archive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
)

const (
	archiveDeployment = "30000000-0000-4000-8000-000000000001"
	archiveTenant     = "40000000-0000-4000-8000-00000000000a"
	archiveJob        = "a4700000-0000-4000-8000-000000000100"
	archiveLease      = "a4700000-0000-4000-8000-000000000110"
	archiveActor      = "95000000-0000-4000-8000-00000000000a"
)

var archiveWorkerTime = time.Date(2026, 8, 24, 11, 0, 0, 0, time.UTC)

type archiveClock struct{ at time.Time }

func (clock archiveClock) Now() time.Time { return clock.at }

type archiveAuthority struct {
	epoch uint64
	clock archiveClock
}

func (authority archiveAuthority) Current(context.Context) (fencing.Snapshot, error) {
	now := authority.clock.Now()
	return fencing.Snapshot{
		DeploymentID: archiveDeployment, ActiveSiteID: "site-primary",
		Epoch: authority.epoch, Stage: fencing.StageAsyncEnabled,
		ObservedAt: now, ValidUntil: now.Add(10 * time.Second),
	}, nil
}

type memoryArchiveRepository struct {
	mu                sync.Mutex
	claim             Claim
	registered        bool
	artifact          *ArtifactRegistration
	registrationError error
	completion        *Completion
	completionError   error
	failure           string
}

func (repository *memoryArchiveRepository) Claim(
	context.Context, string, string, string, time.Duration, uint64, time.Time,
) (Claim, bool, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	return repository.claim, true, nil
}

func (repository *memoryArchiveRepository) RegisterArtifact(
	_ context.Context, artifact ArtifactRegistration,
) (bool, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.registered = artifact.Bucket == "audit-evidence" && artifact.LegalHold
	copyValue := artifact
	copyValue.EncryptionMetadata = append(json.RawMessage(nil), artifact.EncryptionMetadata...)
	repository.artifact = &copyValue
	return false, repository.registrationError
}

func (repository *memoryArchiveRepository) Complete(
	_ context.Context, completion Completion,
) (bool, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	copyValue := completion
	copyValue.OutboxPayload = append([]byte(nil), completion.OutboxPayload...)
	repository.completion = &copyValue
	return false, repository.completionError
}

func (repository *memoryArchiveRepository) Fail(
	_ context.Context, _ Claim, code, _, _ string, _ time.Time,
) (bool, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.failure = code
	return false, nil
}

type inspectingSealer struct{ kms bool }

func (sealer inspectingSealer) Seal(
	_ context.Context, _, _ string, plaintext []byte,
) (SealedManifest, error) {
	return SealedManifest{
		Body:               append([]byte(nil), plaintext...),
		EncryptionMetadata: json.RawMessage(`{"mode":"test-kms"}`),
		KMSProtected:       sealer.kms,
	}, nil
}

func (inspectingSealer) Ping(context.Context) error { return nil }

type memoryWORMStore struct {
	mu       sync.Mutex
	puts     int
	body     []byte
	artifact *WORMArtifact
	kms      bool
}

func (store *memoryWORMStore) PutWORM(
	_ context.Context, artifact WORMArtifact,
) (WORMProof, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.puts++
	store.body = append([]byte(nil), artifact.Body...)
	copyValue := artifact
	copyValue.Body = append([]byte(nil), artifact.Body...)
	copyValue.EncryptionMetadata = append(json.RawMessage(nil), artifact.EncryptionMetadata...)
	store.artifact = &copyValue
	version := sha256.Sum256([]byte("immutable-version-1"))
	return WORMProof{
		ObjectID: artifact.ObjectID, ContentHash: artifact.ContentHash,
		SizeBytes: int64(len(artifact.Body)), ContentType: artifact.ContentType,
		RetentionUntil: artifact.RetentionUntil, LegalHold: artifact.LegalHold,
		ObjectLockMode: "COMPLIANCE", VersionTokenHash: version,
		EncryptionMetadata: append(json.RawMessage(nil), artifact.EncryptionMetadata...),
		KMSProtected:       store.kms,
	}, nil
}

func (*memoryWORMStore) Ping(context.Context) error { return nil }

func baseArchiveClaim(epoch uint64, attempt int) Claim {
	metadata := json.RawMessage(`{"decision":"RET","phone":"must-not-enter-manifest"}`)
	return Claim{
		TenantID: archiveTenant, JobID: archiveJob, LeaseToken: archiveLease,
		WorkerID: "archive-worker-test", EventType: "compliance.consent_recorded",
		TargetType: "consent", TargetID: "a4700000-0000-4000-8000-000000000101",
		EventOccurredAt: archiveWorkerTime.Add(-2 * time.Minute),
		RequestedAt:     archiveWorkerTime.Add(-time.Minute),
		PayloadHash:     sha256.Sum256([]byte("canonical-audit-payload")),
		Metadata:        metadata, DeploymentEpoch: epoch, Sequence: 1, Attempt: attempt,
	}
}

func newArchiveTestWorker(
	t *testing.T,
	repository Repository,
	sealer ManifestSealer,
	store WORMStore,
	local bool,
	authority fencing.Authority,
	epoch uint64,
	atValues ...time.Time,
) *Worker {
	t.Helper()
	at := archiveWorkerTime
	if len(atValues) == 1 {
		at = atValues[0]
	} else if len(atValues) != 0 {
		t.Fatal("archive test worker accepts at most one clock value")
	}
	clock := archiveClock{at}
	guard, err := fencing.NewGuard(authority, fencing.Options{Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	worker, err := NewWorker(Options{
		DeploymentID: archiveDeployment, SiteID: "site-primary", DeploymentEpoch: epoch,
		WorkerID: "archive-worker-test", ActorID: archiveActor, Lease: time.Minute,
		ActiveDelay: time.Millisecond, IdleDelay: time.Millisecond, ErrorDelay: time.Millisecond,
		LocalFixture: local, Repository: repository, Sealer: sealer, Store: store,
		EpochGuard: guard, Clock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return worker
}

func TestArchiveWorkerBuildsCanonicalChainAndWORMProof(t *testing.T) {
	t.Parallel()
	repository := &memoryArchiveRepository{claim: baseArchiveClaim(7, 1)}
	store := &memoryWORMStore{kms: true}
	authority := archiveAuthority{epoch: 7, clock: archiveClock{archiveWorkerTime}}
	worker := newArchiveTestWorker(t, repository, inspectingSealer{kms: true}, store, false, authority, 7)
	processed, err := worker.RunOnce(context.Background())
	if err != nil || !processed {
		t.Fatalf("RunOnce = %v, %v", processed, err)
	}
	repository.mu.Lock()
	completion := repository.completion
	registered := repository.registered
	repository.mu.Unlock()
	if !registered || completion == nil || completion.Sequence != 1 ||
		completion.ChainHash != calculateChainHash(repository.claim) {
		t.Fatalf("archive completion mismatch: %#v", completion)
	}
	store.mu.Lock()
	body := append([]byte(nil), store.body...)
	store.mu.Unlock()
	if bytes.Contains(body, []byte("must-not-enter-manifest")) ||
		!bytes.Contains(body, []byte("metadata_sha256")) {
		t.Fatalf("manifest leaked raw metadata or omitted its digest: %s", body)
	}
	var event map[string]any
	if json.Unmarshal(completion.OutboxPayload, &event) != nil ||
		event["event_type"] != "audit.evidence_archived" || event["tenant_id"] != archiveTenant {
		t.Fatalf("archive event mismatch: %s", completion.OutboxPayload)
	}
}

func TestArchiveWorkerRejectsStaleEpochBeforeWORM(t *testing.T) {
	t.Parallel()
	repository := &memoryArchiveRepository{claim: baseArchiveClaim(7, 10)}
	store := &memoryWORMStore{kms: true}
	authority := archiveAuthority{epoch: 8, clock: archiveClock{archiveWorkerTime}}
	worker := newArchiveTestWorker(t, repository, inspectingSealer{kms: true}, store, false, authority, 7)
	processed, err := worker.RunOnce(context.Background())
	if !processed || err != nil {
		t.Fatalf("terminal fenced RunOnce = %v, %v", processed, err)
	}
	store.mu.Lock()
	puts := store.puts
	store.mu.Unlock()
	repository.mu.Lock()
	failure := repository.failure
	repository.mu.Unlock()
	if puts != 0 || failure != "epoch_fence_rejected" {
		t.Fatalf("WORM/failure = %d/%q", puts, failure)
	}
}

func TestArchiveWorkerRequiresKMSOutsideLocalFixture(t *testing.T) {
	t.Parallel()
	repository := &memoryArchiveRepository{claim: baseArchiveClaim(7, 1)}
	store := &memoryWORMStore{kms: false}
	authority := archiveAuthority{epoch: 7, clock: archiveClock{archiveWorkerTime}}
	worker := newArchiveTestWorker(t, repository, inspectingSealer{kms: false}, store, false, authority, 7)
	processed, err := worker.RunOnce(context.Background())
	if !processed || !errors.Is(err, ErrDependency) {
		t.Fatalf("non-KMS RunOnce = %v, %v", processed, err)
	}
	store.mu.Lock()
	puts := store.puts
	store.mu.Unlock()
	if puts != 0 {
		t.Fatalf("non-KMS manifest reached WORM: %d puts", puts)
	}
}

func TestArchiveWorkerRetryUsesStableRequestedAtArtifactTimestamp(t *testing.T) {
	t.Parallel()
	requestedAt := archiveWorkerTime.Add(644775 * time.Microsecond)
	claim := baseArchiveClaim(7, 1)
	claim.RequestedAt = requestedAt

	firstRepository := &memoryArchiveRepository{claim: claim}
	firstStore := &memoryWORMStore{kms: true}
	firstClock := requestedAt.Add(500*time.Microsecond + 777*time.Nanosecond)
	firstAuthority := archiveAuthority{epoch: 7, clock: archiveClock{firstClock}}
	first := newArchiveTestWorker(
		t, firstRepository, inspectingSealer{kms: true}, firstStore, false,
		firstAuthority, 7, firstClock,
	)
	processed, err := first.RunOnce(context.Background())
	if err != nil || !processed {
		t.Fatalf("first RunOnce = %v, %v", processed, err)
	}

	retryClaim := claim
	retryClaim.Attempt = 2
	retryRepository := &memoryArchiveRepository{claim: retryClaim}
	retryStore := &memoryWORMStore{kms: true}
	retryClock := requestedAt.Add(2*time.Minute + 999*time.Nanosecond)
	retryAuthority := archiveAuthority{epoch: 7, clock: archiveClock{retryClock}}
	retry := newArchiveTestWorker(
		t, retryRepository, inspectingSealer{kms: true}, retryStore, false,
		retryAuthority, 7, retryClock,
	)
	processed, err = retry.RunOnce(context.Background())
	if err != nil || !processed {
		t.Fatalf("retry RunOnce = %v, %v", processed, err)
	}

	firstRepository.mu.Lock()
	firstCompletion, firstArtifact := firstRepository.completion, firstRepository.artifact
	firstRepository.mu.Unlock()
	retryRepository.mu.Lock()
	retryCompletion, retryArtifact := retryRepository.completion, retryRepository.artifact
	retryRepository.mu.Unlock()
	firstStore.mu.Lock()
	firstWORM := firstStore.artifact
	firstStore.mu.Unlock()
	retryStore.mu.Lock()
	retryWORM := retryStore.artifact
	retryStore.mu.Unlock()
	if firstCompletion == nil || retryCompletion == nil || firstArtifact == nil || retryArtifact == nil ||
		firstWORM == nil || retryWORM == nil {
		t.Fatal("archive retry did not reach durable artifact completion")
	}
	if firstCompletion.At != archiveCompletionTime(firstClock) ||
		retryCompletion.At != archiveCompletionTime(retryClock) ||
		firstCompletion.At.Before(claim.RequestedAt) {
		t.Fatalf("completion timestamps = %s / %s, requested = %s",
			firstCompletion.At, retryCompletion.At, claim.RequestedAt)
	}
	if firstArtifact.At != archiveCompletionTime(firstClock) ||
		retryArtifact.At != archiveCompletionTime(retryClock) ||
		firstArtifact.At.Nanosecond()%int(time.Microsecond) != 0 {
		t.Fatalf("registration timestamps = %s / %s", firstArtifact.At, retryArtifact.At)
	}
	if !bytes.Equal(firstWORM.Body, retryWORM.Body) ||
		firstWORM.ContentHash != retryWORM.ContentHash ||
		firstWORM.RetentionUntil != retryWORM.RetentionUntil {
		t.Fatal("retry changed deterministic WORM body, hash, or retention")
	}
	expectedRetention := time.Date(2029, 8, 25, 11, 0, 1, 0, time.UTC)
	if firstWORM.RetentionUntil != expectedRetention || firstWORM.RetentionUntil.Nanosecond() != 0 ||
		firstWORM.RetentionUntil.Before(requestedAt.AddDate(3, 0, 0)) {
		t.Fatalf("invalid Object Lock retention: %s", firstWORM.RetentionUntil)
	}
}

func TestArchiveWorkerUsesCurrentCompletionTimeAndFailsRejectedLease(t *testing.T) {
	t.Parallel()
	claim := baseArchiveClaim(7, 10)
	repository := &memoryArchiveRepository{claim: claim, completionError: ErrDependency}
	store := &memoryWORMStore{kms: true}
	completionClock := claim.RequestedAt.Add(10*time.Minute + 321*time.Microsecond + 999*time.Nanosecond)
	authority := archiveAuthority{epoch: 7, clock: archiveClock{completionClock}}
	worker := newArchiveTestWorker(
		t, repository, inspectingSealer{kms: true}, store, false, authority, 7, completionClock,
	)
	processed, err := worker.RunOnce(context.Background())
	if err != nil || !processed {
		t.Fatalf("rejected completion RunOnce = %v, %v", processed, err)
	}
	repository.mu.Lock()
	completion, failure := repository.completion, repository.failure
	repository.mu.Unlock()
	if completion == nil || completion.At != archiveCompletionTime(completionClock) ||
		completion.At.Before(claim.RequestedAt) || failure != "archive_completion_unavailable" {
		t.Fatalf("completion/failure = %#v / %q", completion, failure)
	}
}

func TestArchiveWorkerFailsArtifactIdentityConflictWithoutRetry(t *testing.T) {
	t.Parallel()
	repository := &memoryArchiveRepository{
		claim: baseArchiveClaim(7, 1), registrationError: ErrArtifactConflict,
	}
	store := &memoryWORMStore{kms: true}
	authority := archiveAuthority{epoch: 7, clock: archiveClock{archiveWorkerTime}}
	worker := newArchiveTestWorker(t, repository, inspectingSealer{kms: true}, store, false, authority, 7)
	processed, err := worker.RunOnce(context.Background())
	if err != nil || !processed {
		t.Fatalf("conflict RunOnce = %v, %v", processed, err)
	}
	repository.mu.Lock()
	failure, completion := repository.failure, repository.completion
	repository.mu.Unlock()
	if failure != "artifact_registration_conflict" || completion != nil {
		t.Fatalf("conflict failure/completion = %q / %#v", failure, completion)
	}
}
func TestArchiveWorkerTerminatesAllowlistedCompletionFailures(t *testing.T) {
	t.Parallel()
	testCases := []struct {
		name, code string
		err        error
	}{
		{"invalid", "archive_completion_invalid", ErrCompletionInvalid},
		{"chain", "archive_chain_hash_mismatch", ErrChainHashMismatch},
		{"worm", "archive_worm_proof_mismatch", ErrWORMProofMismatch},
		{"event_invalid", "archive_event_invalid", ErrArchiveEventInvalid},
		{"event_mismatch", "archive_event_mismatch", ErrArchiveEventMismatch},
		{"manifest", "archive_manifest_constraint", ErrManifestConstraint},
		{"conflict", "archive_completion_conflict", ErrCompletionConflict},
	}
	for _, testCase := range testCases {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			repository := &memoryArchiveRepository{
				claim: baseArchiveClaim(7, 1), completionError: testCase.err,
			}
			store := &memoryWORMStore{kms: true}
			authority := archiveAuthority{epoch: 7, clock: archiveClock{archiveWorkerTime}}
			worker := newArchiveTestWorker(
				t, repository, inspectingSealer{kms: true}, store, false, authority, 7,
			)
			processed, err := worker.RunOnce(context.Background())
			if err != nil || !processed {
				t.Fatalf("RunOnce = %v, %v", processed, err)
			}
			repository.mu.Lock()
			failure, completion := repository.failure, repository.completion
			repository.mu.Unlock()
			if failure != testCase.code || completion == nil {
				t.Fatalf("completion/failure = %#v / %q", completion, failure)
			}
		})
	}

	repository := &memoryArchiveRepository{
		claim: baseArchiveClaim(7, 1), completionError: ErrDependency,
	}
	store := &memoryWORMStore{kms: true}
	authority := archiveAuthority{epoch: 7, clock: archiveClock{archiveWorkerTime}}
	worker := newArchiveTestWorker(
		t, repository, inspectingSealer{kms: true}, store, false, authority, 7,
	)
	processed, err := worker.RunOnce(context.Background())
	repository.mu.Lock()
	failure := repository.failure
	repository.mu.Unlock()
	if !processed || !errors.Is(err, ErrDependency) || failure != "" {
		t.Fatalf("unknown completion = %v, %v, failure=%q", processed, err, failure)
	}
}
