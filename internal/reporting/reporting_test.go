package reporting

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

var reportTime = time.Date(2026, 8, 24, 16, 0, 0, 0, time.UTC)

func TestClickHouseInsertIsTenantScopedAndIdempotent(t *testing.T) {
	fake, err := NewFakeClickHouse(core.EnvironmentTest, func() time.Time { return reportTime })
	if err != nil {
		t.Fatal(err)
	}
	row := ProjectionRow{TenantID: "tenant-a", Key: "attempt-1", OccurredAt: reportTime,
		Values: map[string]string{"segment_count": "2"}}
	batch, err := NewInsertBatch("tenant-a", "delivery_facts", 1, "insert-1", []ProjectionRow{row})
	if err != nil {
		t.Fatal(err)
	}
	first, err := fake.Insert(context.Background(), batch)
	if err != nil || first.Replayed || first.RowCount != 1 {
		t.Fatalf("first=%+v err=%v", first, err)
	}
	second, err := fake.Insert(context.Background(), batch)
	if err != nil || !second.Replayed || second.BatchHash != first.BatchHash {
		t.Fatalf("second=%+v err=%v", second, err)
	}
	changed, _ := NewInsertBatch("tenant-a", "delivery_facts", 1, "insert-1", []ProjectionRow{{
		TenantID: "tenant-a", Key: "attempt-2", OccurredAt: reportTime, Values: map[string]string{"segment_count": "3"}}})
	if _, err := fake.Insert(context.Background(), changed); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("changed replay accepted: %v", err)
	}
	rows, err := fake.Query(context.Background(), Query{TenantID: "tenant-a", Projection: "delivery_facts",
		From: reportTime.Add(-time.Minute), Until: reportTime.Add(time.Minute), Limit: 10})
	if err != nil || len(rows) != 1 || rows[0].TenantID != "tenant-a" {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
	if _, err := NewInsertBatch("tenant-a", "delivery_facts", 1, "cross-tenant", []ProjectionRow{{
		TenantID: "tenant-b", Key: "attempt-2", OccurredAt: reportTime, Values: map[string]string{"segment_count": "3"}}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("cross-tenant row accepted: %v", err)
	}
}

func TestExportStateRequiresObjectReferenceNotRawURL(t *testing.T) {
	job, err := NewExportJob("export-1", "tenant-a", FormatParquet, sha256.Sum256([]byte("filter")), reportTime)
	if err != nil {
		t.Fatal(err)
	}
	running, err := job.Claim(reportTime.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	objectHash, tokenHash := sha256.Sum256([]byte("object")), sha256.Sum256([]byte("delivery-token"))
	if _, err := running.Complete("https://object.invalid/signed", objectHash, tokenHash, reportTime.Add(2*time.Second)); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("raw URL accepted: %v", err)
	}
	completed, err := running.Complete("40000000-0000-4000-8000-000000000001", objectHash, tokenHash,
		reportTime.Add(2*time.Second))
	if err != nil || completed.State != ExportCompleted || completed.ObjectID == "" {
		t.Fatalf("completed=%+v err=%v", completed, err)
	}
	if _, err := completed.Fail("late_failure", reportTime.Add(3*time.Second)); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("terminal job changed: %v", err)
	}
}

func TestReportingFakeIsRejectedInProduction(t *testing.T) {
	if _, err := NewFakeClickHouse(core.EnvironmentProductionPrimary, time.Now); err == nil {
		t.Fatal("production fake accepted")
	}
}
