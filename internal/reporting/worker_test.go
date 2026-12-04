package reporting

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/integrations"
)

const (
	reportTenant     = "40000000-0000-4000-8000-00000000000a"
	reportJob        = "a4700000-0000-4000-8000-000000000010"
	reportDeployment = "30000000-0000-4000-8000-000000000001"
	reportActor      = "95000000-0000-4000-8000-00000000000a"
)

var reportWorkerTime = time.Date(2026, 8, 24, 10, 30, 0, 0, time.UTC)

type fixedReportClock struct{ at time.Time }

func (clock fixedReportClock) Now() time.Time { return clock.at }

type memoryReportRepository struct {
	mu           sync.Mutex
	claim        WorkerClaim
	snapshotRows json.RawMessage
	completion   *ExportCompletion
	failureCode  string
	registered   bool
	projected    bool
}

func (repository *memoryReportRepository) Claim(
	context.Context, string, string, string, time.Duration, time.Time,
) (WorkerClaim, bool, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	return repository.claim, true, nil
}

func (repository *memoryReportRepository) Snapshot(
	context.Context, WorkerClaim, string, string, time.Time,
) (Snapshot, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	return Snapshot{
		Rows: append(json.RawMessage(nil), repository.snapshotRows...),
		Hash: sha256.Sum256(repository.snapshotRows),
		From: reportWorkerTime.Add(-time.Hour), Until: reportWorkerTime,
		ReportCode: repository.claim.ReportCode,
	}, nil
}

func (repository *memoryReportRepository) RecordProjection(
	_ context.Context, _ WorkerClaim, receipt ProjectionReceipt, _, _ string,
) (bool, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.projected = receipt.BatchHash != ([sha256.Size]byte{})
	return false, nil
}

func (repository *memoryReportRepository) RegisterArtifact(
	_ context.Context, artifact ArtifactRegistration,
) (bool, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.registered = artifact.TenantID == reportTenant && artifact.Bucket == "exports"
	return false, nil
}

func (repository *memoryReportRepository) Complete(
	_ context.Context, completion ExportCompletion,
) (bool, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	copyValue := completion
	copyValue.OutboxPayload = append([]byte(nil), completion.OutboxPayload...)
	repository.completion = &copyValue
	return false, nil
}

func (repository *memoryReportRepository) Fail(
	_ context.Context, _ WorkerClaim, code, _, _ string, _ time.Time,
) (bool, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.failureCode = code
	return false, nil
}

type memoryReportArtifacts struct {
	mu   sync.Mutex
	puts int
}

func (store *memoryReportArtifacts) Put(
	_ context.Context, artifact GeneratedArtifact,
) (StoredArtifact, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.puts++
	return StoredArtifact{
		ObjectID: artifact.ObjectID, ContentHash: artifact.ContentHash,
		SizeBytes: int64(len(artifact.Body)), ContentType: artifact.ContentType,
		EncryptionMetadata: json.RawMessage(`{"mode":"test"}`),
	}, nil
}

func (*memoryReportArtifacts) Ping(context.Context) error { return nil }

type memoryTokenIssuer struct{}

func (memoryTokenIssuer) Issue(
	context.Context, string, string, string, time.Time,
) (SignedDeliveryToken, error) {
	value := []byte("bounded-delivery-token-value-000001")
	return SignedDeliveryToken{Value: value, Hash: sha256.Sum256(value)}, nil
}

func (memoryTokenIssuer) Ping(context.Context) error { return nil }

func TestReportWorkerCompletesSourceSnapshotProjectionArtifactAndEvent(t *testing.T) {
	t.Parallel()
	repository := &memoryReportRepository{
		claim: WorkerClaim{
			TenantID: reportTenant, JobID: reportJob, ReportCode: "cost", Format: "csv",
			Filters: json.RawMessage(`{"from":"fixture"}`), RequestedAt: reportWorkerTime.Add(-time.Minute),
			Attempt: 1,
		},
		snapshotRows: json.RawMessage(`[{"currency":"TRY","event_type":"usage","transaction_count":2,"amount_minor":25}]`),
	}
	artifacts := &memoryReportArtifacts{}
	clickhouse, err := NewFakeClickHouse(integrations.EnvironmentTest, func() time.Time { return reportWorkerTime })
	if err != nil {
		t.Fatal(err)
	}
	worker, err := NewReportWorker(ReportWorkerOptions{
		DeploymentID: reportDeployment, WorkerID: "report-worker-test", ActorID: reportActor,
		Lease: time.Minute, ActiveDelay: time.Millisecond, IdleDelay: time.Millisecond,
		ErrorDelay: time.Millisecond, Repository: repository, ClickHouse: clickhouse,
		Artifacts: artifacts, Tokens: memoryTokenIssuer{},
		Renderer: NewStandardRenderer(NewParquetRenderer()), Clock: fixedReportClock{reportWorkerTime},
	})
	if err != nil {
		t.Fatal(err)
	}
	processed, err := worker.RunOnce(context.Background())
	if err != nil || !processed {
		t.Fatalf("RunOnce = %v, %v", processed, err)
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if !repository.projected || !repository.registered || repository.completion == nil ||
		repository.failureCode != "" {
		t.Fatalf("settlement mismatch: %#v", repository)
	}
	var event map[string]any
	if json.Unmarshal(repository.completion.OutboxPayload, &event) != nil ||
		event["tenant_id"] != reportTenant || event["event_type"] != "reporting.export_completed" {
		t.Fatalf("PII-free event mismatch: %s", repository.completion.OutboxPayload)
	}
}

func TestReportWorkerSupportsEmptyResultAndRejectsPIIColumn(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name        string
		rows        json.RawMessage
		wantFailure string
		wantPuts    int
	}{
		{"empty", json.RawMessage(`[]`), "", 1},
		{"pii-column", json.RawMessage(`[{"phone":"905551234567"}]`), "snapshot_policy_rejected", 0},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			repository := &memoryReportRepository{
				claim: WorkerClaim{
					TenantID: reportTenant, JobID: reportJob, ReportCode: "cost", Format: "parquet",
					Filters: json.RawMessage(`{}`), RequestedAt: reportWorkerTime, Attempt: 1,
				}, snapshotRows: test.rows,
			}
			artifacts := &memoryReportArtifacts{}
			clickhouse, _ := NewFakeClickHouse(integrations.EnvironmentTest, func() time.Time { return reportWorkerTime })
			worker, err := NewReportWorker(ReportWorkerOptions{
				DeploymentID: reportDeployment, WorkerID: "report-worker-test", ActorID: reportActor,
				Lease: time.Minute, ActiveDelay: time.Millisecond, IdleDelay: time.Millisecond,
				ErrorDelay: time.Millisecond, Repository: repository, ClickHouse: clickhouse,
				Artifacts: artifacts, Tokens: memoryTokenIssuer{},
				Renderer: NewStandardRenderer(NewParquetRenderer()), Clock: fixedReportClock{reportWorkerTime},
			})
			if err != nil {
				t.Fatal(err)
			}
			if processed, runErr := worker.RunOnce(context.Background()); runErr != nil || !processed {
				t.Fatalf("RunOnce = %v, %v", processed, runErr)
			}
			repository.mu.Lock()
			failure := repository.failureCode
			repository.mu.Unlock()
			artifacts.mu.Lock()
			puts := artifacts.puts
			artifacts.mu.Unlock()
			if failure != test.wantFailure || puts != test.wantPuts {
				t.Fatalf("failure/puts = %q/%d, want %q/%d", failure, puts, test.wantFailure, test.wantPuts)
			}
		})
	}
}
