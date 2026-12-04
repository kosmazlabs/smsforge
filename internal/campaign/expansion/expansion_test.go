package expansion

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"

	domain "github.com/kosmazlabs/smsforge/internal/campaign"
	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
)

const (
	millionRecipients = 1_000_000
	testDeployment    = "30000000-0000-4000-8000-000000000001"
	testTenant        = "40000000-0000-4000-8000-00000000000a"
	testSite          = "50000000-0000-4000-8000-000000000001"
	testActor         = "60000000-0000-4000-8000-000000000001"
	testWorker        = "70000000-0000-4000-8000-000000000001"
)

type fixedClock struct{ now time.Time }

func (clock fixedClock) Now() time.Time { return clock.now }

type sequenceIDs struct {
	mu    sync.Mutex
	value uint64
}

func (ids *sequenceIDs) NewID() (string, error) {
	ids.mu.Lock()
	defer ids.mu.Unlock()
	ids.value++
	return fmt.Sprintf("80000000-0000-4000-8000-%012d", ids.value), nil
}

type fixedAuthority struct{ now time.Time }

func (authority fixedAuthority) Current(context.Context) (fencing.Snapshot, error) {
	return fencing.Snapshot{DeploymentID: testDeployment, ActiveSiteID: testSite,
		Epoch: 7, Stage: fencing.StageAsyncEnabled, ObservedAt: authority.now,
		ValidUntil: authority.now.Add(20 * time.Second)}, nil
}

type millionRepository struct {
	job                  Job
	finalized            bool
	finalHash            string
	applyCalls           int
	failAfterFirstCommit bool
}

func newMillionRepository(now time.Time) *millionRepository {
	rule, _ := json.Marshal(domain.Rule{Op: domain.OpPrefix, Field: "contact_id", Value: "contact-"})
	return &millionRepository{job: Job{
		ID: "90000000-0000-4000-8000-000000000001", DeploymentID: testDeployment,
		TenantID: testTenant, CampaignID: "91000000-0000-4000-8000-000000000001",
		SnapshotID:        "92000000-0000-4000-8000-000000000001",
		SegmentVersionID:  "93000000-0000-4000-8000-000000000001",
		TemplateVersionID: "94000000-0000-4000-8000-000000000001",
		PolicyVersion:     "policy-v1", MessageClass: "commercial", RuleAST: rule,
		MaterialHash: hashParts("material"), RollingManifestHash: EmptyManifestHash,
		Variants: []Variant{{ID: "95000000-0000-4000-8000-000000000001", Weight: 1,
			BodyCiphertext: json.RawMessage(`{"opaque":true}`)}},
	}}
}

func (repository *millionRepository) Claim(_ context.Context, claim Claim) (Job, bool, error) {
	if repository.finalized {
		return Job{}, false, nil
	}
	repository.job.LeaseOwner = claim.WorkerID
	repository.job.LeaseEpoch = claim.Epoch
	repository.job.LeaseUntil = time.Now().Add(claim.Lease)
	return repository.job, true, nil
}

func (repository *millionRepository) LoadBatch(_ context.Context, _ Lease, _ string, limit int) (Batch, error) {
	remaining := millionRecipients - int(repository.job.ScannedCount)
	if remaining <= 0 {
		return Batch{Exhausted: true}, nil
	}
	if remaining < limit {
		limit = remaining
	}
	contacts := make([]Contact, limit)
	for index := range contacts {
		ordinal := repository.job.ScannedCount + int64(index) + 1
		id := fmt.Sprintf("contact-%012d", ordinal)
		token := sha256.Sum256([]byte(id))
		contacts[index] = Contact{ID: id, MSISDNToken: hex.EncodeToString(token[:]),
			SourceHash: hashParts("source", id), CreatedAt: time.Unix(0, 0).UTC()}
	}
	return Batch{Contacts: contacts, Exhausted: int64(limit) == int64(remaining),
		SourceHash: BatchEvidenceHash(contacts)}, nil
}

func (repository *millionRepository) Apply(_ context.Context, apply Apply) error {
	if apply.ExpectedScanned != repository.job.ScannedCount || apply.ExpectedCursor != repository.job.CursorContactID ||
		apply.PriorManifestHash != repository.job.RollingManifestHash ||
		apply.TotalDelta != int64(len(apply.Items)) || apply.EligibleDelta != int64(len(apply.Items)) {
		return ErrLeaseLost
	}
	repository.applyCalls++
	repository.job.ScannedCount += apply.ScannedDelta
	repository.job.TotalCount += apply.TotalDelta
	repository.job.EligibleCount += apply.EligibleDelta
	repository.job.SuppressedCount += apply.SuppressedDelta
	repository.job.InvalidCount += apply.InvalidDelta
	repository.job.CursorContactID = apply.NextCursor
	repository.job.RollingManifestHash = apply.NextManifestHash
	repository.job.PriceVersion = apply.PriceVersion
	if repository.failAfterFirstCommit && repository.applyCalls == 1 {
		return errors.New("synthetic ambiguous response after commit")
	}
	return nil
}

func (repository *millionRepository) Finalize(_ context.Context, finalize Finalize) error {
	if repository.job.ScannedCount != millionRecipients || repository.job.EligibleCount != millionRecipients ||
		finalize.ManifestHash != FinalManifest(repository.job.MaterialHash, repository.job.RollingManifestHash,
			repository.job.PriceVersion, repository.job.TotalCount, repository.job.EligibleCount,
			repository.job.SuppressedCount, repository.job.InvalidCount) {
		return ErrUnavailable
	}
	repository.finalized, repository.finalHash = true, finalize.ManifestHash
	return nil
}

type syntheticMaterializer struct{}

func (syntheticMaterializer) Materialize(_ context.Context, job Job, contact Contact, _ domain.Rule) (Materialized, error) {
	variablesHash := CanonicalVariablesHash(map[string]string{"kind": "synthetic"})
	bodyHash := hashParts("body", contact.ID)
	quoteHash := hashParts("quote", contact.ID)
	item := Item{ID: DeterministicItemID(job.ID, contact.ID), ContactID: contact.ID,
		VariantID: job.Variants[0].ID, RecipientToken: contact.MSISDNToken,
		VariablesCiphertext: json.RawMessage(`{"opaque":true}`), VariablesHash: variablesHash,
		RenderedBodyHash: bodyHash, QuoteHash: quoteHash, SourceHash: contact.SourceHash}
	item.ItemHash = ItemEvidenceHash(item.ContactID, item.RecipientToken, item.VariantID, item.SourceHash,
		item.VariablesHash, item.RenderedBodyHash, item.QuoteHash)
	return Materialized{Disposition: DispositionEligible, Item: item, PriceVersion: "price-v1"}, nil
}

func newMillionWorker(t *testing.T, repository *millionRepository, now time.Time) *Worker {
	t.Helper()
	authority := fixedAuthority{now: now}
	guard, err := fencing.NewGuard(authority, fencing.Options{Now: func() time.Time { return now },
		MaxSnapshotAge: 30 * time.Second, AllowedSkew: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	worker, err := New(Config{DeploymentID: testDeployment, SiteID: testSite, ActorID: testActor,
		WorkerID: testWorker, Repository: repository, Materializer: syntheticMaterializer{},
		Authority: authority, Guard: guard, IDs: &sequenceIDs{}, Clock: fixedClock{now},
		BatchSize: 1000, Lease: time.Minute, PollInterval: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return worker
}

func TestOneMillionRecipientsUsesBoundedRetainedHeap(t *testing.T) {
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	repository := newMillionRepository(now)
	worker := newMillionWorker(t, repository, now)
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	for !repository.finalized {
		if _, err := worker.RunOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	if repository.job.TotalCount != millionRecipients || repository.job.EligibleCount != millionRecipients ||
		repository.applyCalls != millionRecipients/1000 || repository.finalHash == "" {
		t.Fatalf("million-recipient acceptance failed: job=%#v applies=%d", repository.job, repository.applyCalls)
	}
	const retainedBudget = 16 << 20
	if after.HeapAlloc > before.HeapAlloc+retainedBudget {
		t.Fatalf("retained heap grew beyond bounded batch budget: before=%d after=%d budget=%d",
			before.HeapAlloc, after.HeapAlloc, retainedBudget)
	}
}

func TestCrashAfterCommittedBatchResumesWithoutDuplicateCounts(t *testing.T) {
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	repository := newMillionRepository(now)
	repository.failAfterFirstCommit = true
	worker := newMillionWorker(t, repository, now)
	if _, err := worker.RunOnce(context.Background()); err == nil {
		t.Fatal("ambiguous committed response was not surfaced")
	}
	for !repository.finalized {
		if _, err := worker.RunOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if repository.job.TotalCount != millionRecipients || repository.job.EligibleCount != millionRecipients {
		t.Fatalf("crash replay duplicated counts: %#v", repository.job)
	}
}

func TestClaimedJobRejectsUnknownOrMalformedMessageClass(t *testing.T) {
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	for _, messageClass := range []string{"unknown", "commercial ", "TRANSACTIONAL", ""} {
		t.Run(messageClass, func(t *testing.T) {
			repository := newMillionRepository(now)
			repository.job.MessageClass = messageClass
			worker := newMillionWorker(t, repository, now)
			if _, err := worker.RunOnce(context.Background()); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("message class %q was not rejected: %v", messageClass, err)
			}
			if repository.applyCalls != 0 || repository.job.ScannedCount != 0 {
				t.Fatalf("invalid job was processed: %#v", repository.job)
			}
		})
	}
}
