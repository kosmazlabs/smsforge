package reporting

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	maxSnapshotBytes = 8 << 20
	maxSnapshotRows  = 10_000
)

var (
	ErrWorkerConfiguration = errors.New("reporting: invalid worker configuration")
	ErrWorkerDependency    = errors.New("reporting: worker dependency unavailable")
	ErrSnapshotPolicy      = errors.New("reporting: snapshot violates export policy")
	ErrFormatUnavailable   = errors.New("reporting: requested format renderer unavailable")
)

type WorkerClaim struct {
	TenantID, JobID, ReportCode, Format string
	Filters                             json.RawMessage
	RequestedAt                         time.Time
	Attempt                             int
}

type Snapshot struct {
	Rows       json.RawMessage
	Hash       [sha256.Size]byte
	From       time.Time
	Until      time.Time
	Replayed   bool
	ReportCode string
}

type ProjectionReceipt struct {
	ID, InsertID string
	BatchHash    [sha256.Size]byte
	RowCount     int
	ProjectedAt  time.Time
}

type GeneratedArtifact struct {
	ObjectID           string
	TenantID           string
	Bucket             string
	Category           string
	ContentType        string
	Body               []byte
	ContentHash        [sha256.Size]byte
	EncryptionMetadata json.RawMessage
	RetentionUntil     time.Time
	LegalHold          bool
}

type StoredArtifact struct {
	ObjectID           string
	ContentHash        [sha256.Size]byte
	SizeBytes          int64
	ContentType        string
	EncryptionMetadata json.RawMessage
	RetentionUntil     time.Time
	LegalHold          bool
	VersionTokenHash   [sha256.Size]byte
}

type SignedDeliveryToken struct {
	Value []byte
	Hash  [sha256.Size]byte
}

type ExportCompletion struct {
	TenantID, JobID, ObjectID string
	ContentHash               [sha256.Size]byte
	DeliveryTokenHash         [sha256.Size]byte
	ProjectionHash            [sha256.Size]byte
	OutboxID                  string
	OutboxPayload             []byte
	ActorID, RequestID        string
	At                        time.Time
}

type ArtifactRegistration struct {
	TenantID, ObjectID, Bucket, Category, ContentType string
	SizeBytes                                         int64
	ContentHash                                       [sha256.Size]byte
	RetentionUntil                                    time.Time
	LegalHold                                         bool
	EncryptionMetadata                                json.RawMessage
	ActorID, RequestID                                string
	At                                                time.Time
}

type WorkerRepository interface {
	Claim(context.Context, string, string, string, time.Duration, time.Time) (WorkerClaim, bool, error)
	Snapshot(context.Context, WorkerClaim, string, string, time.Time) (Snapshot, error)
	RecordProjection(context.Context, WorkerClaim, ProjectionReceipt, string, string) (bool, error)
	RegisterArtifact(context.Context, ArtifactRegistration) (bool, error)
	Complete(context.Context, ExportCompletion) (bool, error)
	Fail(context.Context, WorkerClaim, string, string, string, time.Time) (bool, error)
}

type ArtifactStore interface {
	Put(context.Context, GeneratedArtifact) (StoredArtifact, error)
	Ping(context.Context) error
}

type DeliveryTokenIssuer interface {
	Issue(context.Context, string, string, string, time.Time) (SignedDeliveryToken, error)
	Ping(context.Context) error
}

type Renderer interface {
	Render(ExportFormat, []map[string]string) ([]byte, string, error)
}

type WorkerClock interface{ Now() time.Time }

type ReportWorkerOptions struct {
	DeploymentID string
	WorkerID     string
	ActorID      string
	Lease        time.Duration
	ActiveDelay  time.Duration
	IdleDelay    time.Duration
	ErrorDelay   time.Duration
	Repository   WorkerRepository
	ClickHouse   ClickHouseSink
	Artifacts    ArtifactStore
	Tokens       DeliveryTokenIssuer
	Renderer     Renderer
	Clock        WorkerClock
}

type ReportWorker struct{ options ReportWorkerOptions }

func NewReportWorker(options ReportWorkerOptions) (*ReportWorker, error) {
	if !validUUID(options.DeploymentID) || !validUUID(options.ActorID) || !safeToken(options.WorkerID) ||
		options.Lease < 30*time.Second || options.Lease > 15*time.Minute ||
		options.ActiveDelay <= 0 || options.ActiveDelay > time.Minute ||
		options.IdleDelay <= 0 || options.IdleDelay > time.Minute ||
		options.ErrorDelay <= 0 || options.ErrorDelay > time.Minute ||
		options.Repository == nil || options.ClickHouse == nil || options.Artifacts == nil ||
		options.Tokens == nil || options.Renderer == nil || options.Clock == nil {
		return nil, ErrWorkerConfiguration
	}
	return &ReportWorker{options: options}, nil
}

func (worker *ReportWorker) Run(ctx context.Context) error {
	if worker == nil || ctx == nil {
		return ErrWorkerConfiguration
	}
	for {
		processed, err := worker.RunOnce(ctx)
		delay := worker.options.IdleDelay
		if processed {
			delay = worker.options.ActiveDelay
		}
		if err != nil {
			delay = worker.options.ErrorDelay
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (worker *ReportWorker) RunOnce(ctx context.Context) (bool, error) {
	if worker == nil || ctx == nil {
		return false, ErrWorkerConfiguration
	}
	now := worker.options.Clock.Now().UTC().Truncate(time.Second)
	requestID := derivedUUID("report-claim:" + worker.options.WorkerID + ":" + now.Format(time.RFC3339Nano))
	claim, ok, err := worker.options.Repository.Claim(
		ctx, worker.options.WorkerID, worker.options.ActorID, requestID, worker.options.Lease, now,
	)
	if err != nil || !ok {
		return false, err
	}
	if !validClaim(claim) {
		return true, ErrWorkerDependency
	}
	requestID = derivedUUID("report-work:" + claim.JobID + fmt.Sprintf(":%d", claim.Attempt))
	snapshot, err := worker.options.Repository.Snapshot(ctx, claim, worker.options.ActorID, requestID, now)
	if err != nil {
		return true, worker.settleProcessingError(ctx, claim, requestID, "snapshot_unavailable", err)
	}
	rows, err := decodePolicyRows(claim.ReportCode, snapshot.Rows)
	if err != nil || snapshot.Hash == ([sha256.Size]byte{}) || len(snapshot.Rows) > maxSnapshotBytes {
		return true, worker.fail(ctx, claim, requestID, "snapshot_policy_rejected")
	}
	projectionRows := makeProjectionRows(claim, snapshot, rows)
	insertID := "export:" + claim.JobID + ":v1"
	batch, err := NewInsertBatch(claim.TenantID, "export_"+claim.ReportCode, 1, insertID, projectionRows)
	if err != nil {
		return true, worker.fail(ctx, claim, requestID, "projection_policy_rejected")
	}
	clickhouseReceipt, err := worker.options.ClickHouse.Insert(ctx, batch)
	if err != nil {
		return true, worker.settleProcessingError(ctx, claim, requestID, "projection_unavailable", err)
	}
	if clickhouseReceipt.TenantID != claim.TenantID || clickhouseReceipt.InsertID != insertID ||
		clickhouseReceipt.BatchHash != batch.Hash || clickhouseReceipt.RowCount != len(rows) {
		return true, worker.fail(ctx, claim, requestID, "projection_receipt_mismatch")
	}
	projectionReceipt := ProjectionReceipt{
		ID:          derivedUUID("projection-receipt:" + claim.JobID),
		InsertID:    insertID,
		BatchHash:   batch.Hash,
		RowCount:    len(rows),
		ProjectedAt: clickhouseReceipt.InsertedAt.UTC(),
	}
	if _, err = worker.options.Repository.RecordProjection(
		ctx, claim, projectionReceipt, worker.options.ActorID, requestID,
	); err != nil {
		return true, worker.settleProcessingError(ctx, claim, requestID, "projection_receipt_unavailable", err)
	}
	body, contentType, err := worker.options.Renderer.Render(ExportFormat(claim.Format), rows)
	if err != nil {
		code := "render_failed"
		if errors.Is(err, ErrFormatUnavailable) {
			code = "format_unavailable"
		}
		return true, worker.fail(ctx, claim, requestID, code)
	}
	if len(body) == 0 || len(body) > 64<<20 {
		return true, worker.fail(ctx, claim, requestID, "artifact_size_rejected")
	}
	contentHash := sha256.Sum256(body)
	objectID := derivedUUID("report-object:" + claim.JobID)
	artifact, err := worker.options.Artifacts.Put(ctx, GeneratedArtifact{
		ObjectID: objectID, TenantID: claim.TenantID, Bucket: "exports", Category: "report-export",
		ContentType: contentType, Body: body, ContentHash: contentHash,
	})
	clear(body)
	if err != nil {
		return true, worker.settleProcessingError(ctx, claim, requestID, "artifact_store_unavailable", err)
	}
	if artifact.ObjectID != objectID || artifact.ContentHash != contentHash ||
		artifact.SizeBytes <= 0 || artifact.SizeBytes > 64<<20 || artifact.ContentType != contentType ||
		len(artifact.EncryptionMetadata) == 0 {
		return true, worker.fail(ctx, claim, requestID, "artifact_proof_mismatch")
	}
	registration := ArtifactRegistration{
		TenantID: claim.TenantID, ObjectID: objectID, Bucket: "exports", Category: "report-export",
		ContentType: contentType, SizeBytes: artifact.SizeBytes, ContentHash: contentHash,
		EncryptionMetadata: artifact.EncryptionMetadata, ActorID: worker.options.ActorID,
		RequestID: requestID, At: now,
	}
	if _, err = worker.options.Repository.RegisterArtifact(ctx, registration); err != nil {
		return true, worker.settleProcessingError(ctx, claim, requestID, "artifact_registration_unavailable", err)
	}
	token, err := worker.options.Tokens.Issue(ctx, claim.TenantID, claim.JobID, objectID, now.Add(10*time.Minute))
	if err != nil || len(token.Value) < 32 || token.Hash == ([sha256.Size]byte{}) ||
		!hmac.Equal(token.Hash[:], sha256Digest(token.Value)) {
		clear(token.Value)
		return true, worker.settleProcessingError(ctx, claim, requestID, "delivery_token_unavailable", err)
	}
	defer clear(token.Value)
	outboxID := derivedUUID("report-outbox:" + claim.JobID)
	outboxPayload, err := exportCompletedEvent(
		worker.options.DeploymentID, claim, objectID, contentHash, outboxID, requestID, now,
	)
	if err != nil {
		return true, worker.fail(ctx, claim, requestID, "event_encoding_failed")
	}
	_, err = worker.options.Repository.Complete(ctx, ExportCompletion{
		TenantID: claim.TenantID, JobID: claim.JobID, ObjectID: objectID,
		ContentHash: contentHash, DeliveryTokenHash: token.Hash, ProjectionHash: batch.Hash,
		OutboxID: outboxID, OutboxPayload: outboxPayload, ActorID: worker.options.ActorID,
		RequestID: requestID, At: now,
	})
	if err != nil {
		return true, worker.settleProcessingError(ctx, claim, requestID, "completion_unavailable", err)
	}
	return true, nil
}

func (worker *ReportWorker) settleProcessingError(
	ctx context.Context, claim WorkerClaim, requestID, code string, cause error,
) error {
	if cause == nil {
		cause = ErrWorkerDependency
	}
	if claim.Attempt < 10 {
		return errors.Join(ErrWorkerDependency, cause)
	}
	if err := worker.fail(ctx, claim, requestID, code); err != nil {
		return errors.Join(cause, err)
	}
	return nil
}

func (worker *ReportWorker) fail(ctx context.Context, claim WorkerClaim, requestID, code string) error {
	_, err := worker.options.Repository.Fail(
		ctx, claim, code, worker.options.ActorID, requestID, worker.options.Clock.Now().UTC(),
	)
	return err
}

func validClaim(claim WorkerClaim) bool {
	return validUUID(claim.TenantID) && validUUID(claim.JobID) &&
		isOneOf(claim.ReportCode, "delivery", "latency", "cost", "compliance") &&
		isOneOf(claim.Format, "csv", "xlsx", "pdf", "parquet") &&
		claim.RequestedAt.IsZero() == false && claim.Attempt >= 1 && claim.Attempt <= 10 &&
		len(claim.Filters) <= 16<<10 && json.Valid(claim.Filters)
}

func isOneOf(value string, allowed ...string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

func decodePolicyRows(reportCode string, raw json.RawMessage) ([]map[string]string, error) {
	if len(raw) == 0 || len(raw) > maxSnapshotBytes {
		return nil, ErrSnapshotPolicy
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	var source []map[string]any
	if decoder.Decode(&source) != nil || len(source) > maxSnapshotRows {
		return nil, ErrSnapshotPolicy
	}
	allowed := reportColumns(reportCode)
	if len(allowed) == 0 {
		return nil, ErrSnapshotPolicy
	}
	result := make([]map[string]string, len(source))
	for index, row := range source {
		if len(row) > len(allowed) {
			return nil, ErrSnapshotPolicy
		}
		result[index] = make(map[string]string, len(row))
		for key, value := range row {
			if _, ok := allowed[key]; !ok {
				return nil, ErrSnapshotPolicy
			}
			var text string
			switch typed := value.(type) {
			case nil:
				text = ""
			case string:
				text = typed
			case json.Number:
				text = typed.String()
			case bool:
				if typed {
					text = "true"
				} else {
					text = "false"
				}
			default:
				return nil, ErrSnapshotPolicy
			}
			if len(text) > 1000 || strings.ContainsRune(text, '\x00') {
				return nil, ErrSnapshotPolicy
			}
			result[index][key] = text
		}
	}
	return result, nil
}

func reportColumns(code string) map[string]struct{} {
	var columns []string
	switch code {
	case "delivery":
		columns = []string{"day", "total", "delivered", "undelivered", "failed", "pending"}
	case "latency":
		columns = []string{"terminal_count", "average_ms", "p50_ms", "p95_ms", "p99_ms"}
	case "cost":
		columns = []string{"currency", "event_type", "transaction_count", "amount_minor"}
	case "compliance":
		columns = []string{"consent_onay", "consent_ret", "opt_out_events", "cancelled_recipients"}
	}
	result := make(map[string]struct{}, len(columns))
	for _, column := range columns {
		result[column] = struct{}{}
	}
	return result
}

func makeProjectionRows(claim WorkerClaim, snapshot Snapshot, rows []map[string]string) []ProjectionRow {
	result := make([]ProjectionRow, len(rows))
	for index, row := range rows {
		result[index] = ProjectionRow{
			TenantID:   claim.TenantID,
			Key:        fmt.Sprintf("%s:%05d", claim.JobID, index),
			OccurredAt: snapshot.Until.UTC(),
			Values:     row,
		}
	}
	return result
}

func exportCompletedEvent(
	deploymentID string, claim WorkerClaim, objectID string, hash [sha256.Size]byte,
	eventID, requestID string, at time.Time,
) ([]byte, error) {
	return json.Marshal(map[string]any{
		"event_id": eventID, "event_type": "reporting.export_completed", "schema_version": 1,
		"deployment_id": deploymentID, "tenant_id": claim.TenantID,
		"aggregate_id": claim.JobID, "correlation_id": requestID,
		"occurred_at": at.UTC().Format(time.RFC3339Nano),
		"payload": map[string]any{
			"object_id": objectID, "content_sha256": hex.EncodeToString(hash[:]),
			"format": claim.Format, "delivery_ready": true,
		},
	})
}

func derivedUUID(seed string) string {
	digest := sha256.Sum256([]byte(seed))
	digest[6] = (digest[6] & 0x0f) | 0x50
	digest[8] = (digest[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		digest[0:4], digest[4:6], digest[6:8], digest[8:10], digest[10:16])
}

func sha256Digest(value []byte) []byte {
	hash := sha256.Sum256(value)
	return hash[:]
}
