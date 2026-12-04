package reconciliation

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

var testTime = time.Date(2026, 8, 24, 15, 0, 0, 0, time.UTC)

func TestT48SegmentDifferenceRequiresManualReviewAndReplayIsStable(t *testing.T) {
	fake, err := NewFakeIngest(core.EnvironmentTest)
	if err != nil {
		t.Fatal(err)
	}
	cdr, truth := fixture()
	cdr.ReportedSegments = 3
	first, err := fake.Ingest(context.Background(), cdr, truth)
	if err != nil || first.Difference.Reason != ReasonSegmentMismatch ||
		first.Difference.Disposition != DispositionManualReview || first.Difference.SegmentDelta != 1 || first.Replayed {
		t.Fatalf("first=%+v err=%v", first, err)
	}
	second, err := fake.Ingest(context.Background(), cdr, truth)
	if err != nil || !second.Replayed || second.Difference != first.Difference {
		t.Fatalf("second=%+v err=%v", second, err)
	}
	cdr.ReportedSegments = 4
	if _, err := fake.Ingest(context.Background(), cdr, truth); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("changed duplicate accepted: %v", err)
	}
	cdr.ReportedSegments = 3
	truth.QuotedSegments = 4
	if _, err := fake.Ingest(context.Background(), cdr, truth); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("changed platform truth accepted on replay: %v", err)
	}
}

func TestMatchedRecordAndTenantScope(t *testing.T) {
	fake, _ := NewFakeIngest(core.EnvironmentLocal)
	cdr, truth := fixture()
	result, err := fake.Ingest(context.Background(), cdr, truth)
	if err != nil || result.Difference.Disposition != DispositionMatched || result.Difference.Reason != ReasonMatched {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	truth.TenantID = "tenant-b"
	if _, err := fake.Ingest(context.Background(), cdr, truth); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("cross-tenant truth accepted: %v", err)
	}
}

func TestProductionFakeIsRejected(t *testing.T) {
	if _, err := NewFakeIngest(core.EnvironmentProductionPrimary); err == nil {
		t.Fatal("production fake accepted")
	}
}

func fixture() (ProviderCDR, AttemptTruth) {
	cdr := ProviderCDR{TenantID: "tenant-a", ImportID: "import-1", RecordID: "record-1", AttemptID: "attempt-1",
		ExternalMessageID: "provider-message-1", ReportedSegments: 2, BilledMinor: 8, Currency: "TRY",
		OccurredAt: testTime, RawHash: sha256.Sum256([]byte("provider-row"))}
	truth := AttemptTruth{TenantID: "tenant-a", AttemptID: "attempt-1", ExternalMessageID: "provider-message-1",
		QuotedSegments: 2, ExpectedProviderCost: 8, Currency: "TRY", PriceQuoteID: "quote-1",
		LedgerTransactionID: "ledger-1"}
	return cdr, truth
}
