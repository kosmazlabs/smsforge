package archive

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
)

var (
	ErrInvalidConfiguration = errors.New("archive: invalid worker configuration")
	ErrDependency           = errors.New("archive: dependency unavailable")
	ErrManifestPolicy       = errors.New("archive: manifest policy rejected")
	ErrWORMProof            = errors.New("archive: WORM proof rejected")
	ErrArtifactConflict     = errors.New("archive: artifact identity conflict")
	ErrCompletionInvalid    = errors.New("archive: completion invalid")
	ErrChainHashMismatch    = errors.New("archive: chain hash mismatch")
	ErrWORMProofMismatch    = errors.New("archive: WORM proof mismatch")
	ErrArchiveEventInvalid  = errors.New("archive: archived event invalid")
	ErrArchiveEventMismatch = errors.New("archive: archived event mismatch")
	ErrManifestConstraint   = errors.New("archive: manifest constraint rejected")
	ErrCompletionConflict   = errors.New("archive: completion identity conflict")
)

const maxMetadataBytes = 16 << 10

type Claim struct {
	TenantID, JobID, LeaseToken, WorkerID string
	EventType, TargetType                 string
	TargetID                              string
	EventOccurredAt, RequestedAt          time.Time
	PayloadHash                           [sha256.Size]byte
	Metadata                              json.RawMessage
	DeploymentEpoch                       uint64
	Sequence                              int64
	PreviousHash                          [sha256.Size]byte
	HasPrevious                           bool
	Attempt                               int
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

type Completion struct {
	TenantID, JobID, LeaseToken, ManifestID, EvidenceID string
	Sequence                                            int64
	PreviousHash                                        [sha256.Size]byte
	HasPrevious                                         bool
	ChainHash                                           [sha256.Size]byte
	ObjectID                                            string
	ObjectHash, VersionTokenHash                        [sha256.Size]byte
	RetentionUntil                                      time.Time
	LegalHold                                           bool
	WorkerID, ActorID, RequestID, OutboxID              string
	OutboxPayload                                       []byte
	At                                                  time.Time
}

type Repository interface {
	Claim(context.Context, string, string, string, time.Duration, uint64, time.Time) (Claim, bool, error)
	RegisterArtifact(context.Context, ArtifactRegistration) (bool, error)
	Complete(context.Context, Completion) (bool, error)
	Fail(context.Context, Claim, string, string, string, time.Time) (bool, error)
}

type SealedManifest struct {
	Body               []byte
	EncryptionMetadata json.RawMessage
	KMSProtected       bool
}

type ManifestSealer interface {
	Seal(context.Context, string, string, []byte) (SealedManifest, error)
	Ping(context.Context) error
}

type WORMArtifact struct {
	TenantID, ObjectID string
	Body               []byte
	ContentHash        [sha256.Size]byte
	ContentType        string
	RetentionUntil     time.Time
	LegalHold          bool
	EncryptionMetadata json.RawMessage
}

type WORMProof struct {
	ObjectID           string
	ContentHash        [sha256.Size]byte
	SizeBytes          int64
	ContentType        string
	RetentionUntil     time.Time
	LegalHold          bool
	ObjectLockMode     string
	VersionTokenHash   [sha256.Size]byte
	EncryptionMetadata json.RawMessage
	KMSProtected       bool
}

type WORMStore interface {
	PutWORM(context.Context, WORMArtifact) (WORMProof, error)
	Ping(context.Context) error
}

type Clock interface{ Now() time.Time }

type Options struct {
	DeploymentID, SiteID string
	DeploymentEpoch      uint64
	WorkerID, ActorID    string
	Lease                time.Duration
	ActiveDelay          time.Duration
	IdleDelay            time.Duration
	ErrorDelay           time.Duration
	LocalFixture         bool
	Repository           Repository
	Sealer               ManifestSealer
	Store                WORMStore
	EpochGuard           *fencing.Guard
	Clock                Clock
}

type Worker struct{ options Options }

func NewWorker(options Options) (*Worker, error) {
	if !validUUID(options.DeploymentID) || strings.TrimSpace(options.SiteID) == "" ||
		options.DeploymentEpoch == 0 || !safeToken(options.WorkerID) || !validUUID(options.ActorID) ||
		options.Lease < 30*time.Second || options.Lease > 15*time.Minute ||
		options.ActiveDelay <= 0 || options.ActiveDelay > time.Minute ||
		options.IdleDelay <= 0 || options.IdleDelay > time.Minute ||
		options.ErrorDelay <= 0 || options.ErrorDelay > time.Minute ||
		options.Repository == nil || options.Sealer == nil || options.Store == nil ||
		options.EpochGuard == nil || options.Clock == nil {
		return nil, ErrInvalidConfiguration
	}
	return &Worker{options: options}, nil
}

func (worker *Worker) Run(ctx context.Context) error {
	if worker == nil || ctx == nil {
		return ErrInvalidConfiguration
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

func (worker *Worker) RunOnce(ctx context.Context) (bool, error) {
	if worker == nil || ctx == nil {
		return false, ErrInvalidConfiguration
	}
	now := worker.options.Clock.Now().UTC().Truncate(time.Second)
	requestID := derivedUUID("archive-claim:" + worker.options.WorkerID + ":" + now.Format(time.RFC3339))
	claim, ok, err := worker.options.Repository.Claim(
		ctx, worker.options.WorkerID, worker.options.ActorID, requestID,
		worker.options.Lease, worker.options.DeploymentEpoch, now,
	)
	if err != nil || !ok {
		return false, err
	}
	if err := validateClaim(claim, worker.options.DeploymentEpoch); err != nil {
		return true, err
	}
	artifactAt := claim.RequestedAt.UTC()
	requestID = derivedUUID("archive-work:" + claim.JobID + fmt.Sprintf(":%d", claim.Attempt))
	if !now.Before(claim.RequestedAt.Add(30 * time.Minute)) {
		return true, worker.fail(ctx, claim, requestID, "archive_sla_breached")
	}
	chainHash := calculateChainHash(claim)
	manifestID := derivedUUID("archive-manifest:" + claim.JobID)
	evidenceID := "audit:" + claim.JobID
	manifest, err := canonicalManifest(
		worker.options.DeploymentID, claim, manifestID, evidenceID, chainHash, artifactAt,
	)
	if err != nil {
		return true, worker.fail(ctx, claim, requestID, "manifest_policy_rejected")
	}
	sealed, err := worker.options.Sealer.Seal(ctx, claim.TenantID, evidenceID, manifest)
	clear(manifest)
	if err != nil || len(sealed.Body) == 0 || len(sealed.Body) > 16<<20 ||
		len(sealed.EncryptionMetadata) == 0 || len(sealed.EncryptionMetadata) > 2048 ||
		(!worker.options.LocalFixture && !sealed.KMSProtected) {
		clear(sealed.Body)
		return true, worker.retryOrFail(ctx, claim, requestID, "kms_unavailable", err)
	}
	defer clear(sealed.Body)
	if err = worker.options.EpochGuard.Check(ctx, fencing.Claim{
		DeploymentID: worker.options.DeploymentID, SiteID: worker.options.SiteID,
		Epoch: claim.DeploymentEpoch, MinimumStage: fencing.StageAsyncEnabled,
	}); err != nil {
		return true, worker.retryOrFail(ctx, claim, requestID, "epoch_fence_rejected", err)
	}
	objectID := derivedUUID("archive-object:" + claim.JobID)
	contentHash := sha256.Sum256(sealed.Body)
	retentionUntil := archiveRetentionUntil(artifactAt)
	proof, err := worker.options.Store.PutWORM(ctx, WORMArtifact{
		TenantID: claim.TenantID, ObjectID: objectID, Body: sealed.Body,
		ContentHash: contentHash, ContentType: "application/json",
		RetentionUntil: retentionUntil, LegalHold: true,
		EncryptionMetadata: sealed.EncryptionMetadata,
	})
	if err != nil {
		return true, worker.retryOrFail(ctx, claim, requestID, "worm_store_unavailable", err)
	}
	if proof.ObjectID != objectID || proof.ContentHash != contentHash ||
		proof.SizeBytes != int64(len(sealed.Body)) || proof.ContentType != "application/json" ||
		proof.ObjectLockMode != "COMPLIANCE" || proof.RetentionUntil.Before(retentionUntil) ||
		!proof.LegalHold || proof.VersionTokenHash == ([sha256.Size]byte{}) ||
		len(proof.EncryptionMetadata) == 0 || (!worker.options.LocalFixture && !proof.KMSProtected) {
		return true, worker.fail(ctx, claim, requestID, "worm_proof_rejected")
	}
	completionAt := archiveCompletionTime(worker.options.Clock.Now())
	if _, err = worker.options.Repository.RegisterArtifact(ctx, ArtifactRegistration{
		TenantID: claim.TenantID, ObjectID: objectID, Bucket: "audit-evidence", Category: "audit-manifest",
		ContentType: "application/json", SizeBytes: proof.SizeBytes, ContentHash: contentHash,
		RetentionUntil: proof.RetentionUntil, LegalHold: proof.LegalHold,
		EncryptionMetadata: proof.EncryptionMetadata,
		ActorID:            worker.options.ActorID, RequestID: requestID, At: completionAt,
	}); err != nil {
		if errors.Is(err, ErrArtifactConflict) {
			return true, worker.fail(ctx, claim, requestID, "artifact_registration_conflict")
		}
		return true, worker.retryOrFail(ctx, claim, requestID, "artifact_registration_unavailable", err)
	}
	outboxID := derivedUUID("archive-outbox:" + claim.JobID)
	outboxPayload, err := archivedEvent(
		worker.options.DeploymentID, claim, manifestID, chainHash, outboxID, requestID, completionAt,
	)
	if err != nil {
		return true, worker.fail(ctx, claim, requestID, "event_encoding_failed")
	}
	_, err = worker.options.Repository.Complete(ctx, Completion{
		TenantID: claim.TenantID, JobID: claim.JobID, LeaseToken: claim.LeaseToken,
		ManifestID: manifestID, EvidenceID: evidenceID, Sequence: claim.Sequence,
		PreviousHash: claim.PreviousHash, HasPrevious: claim.HasPrevious,
		ChainHash: chainHash, ObjectID: objectID, ObjectHash: contentHash,
		VersionTokenHash: proof.VersionTokenHash, RetentionUntil: proof.RetentionUntil,
		LegalHold: proof.LegalHold, WorkerID: worker.options.WorkerID,
		ActorID: worker.options.ActorID, RequestID: requestID, OutboxID: outboxID,
		OutboxPayload: outboxPayload, At: completionAt,
	})
	if err != nil {
		if code, permanent := completionFailureCode(err); permanent {
			return true, worker.fail(ctx, claim, requestID, code)
		}
		return true, worker.retryOrFail(ctx, claim, requestID, "archive_completion_unavailable", err)
	}
	return true, nil
}

func completionFailureCode(err error) (string, bool) {
	switch {
	case errors.Is(err, ErrCompletionInvalid):
		return "archive_completion_invalid", true
	case errors.Is(err, ErrChainHashMismatch):
		return "archive_chain_hash_mismatch", true
	case errors.Is(err, ErrWORMProofMismatch):
		return "archive_worm_proof_mismatch", true
	case errors.Is(err, ErrArchiveEventInvalid):
		return "archive_event_invalid", true
	case errors.Is(err, ErrArchiveEventMismatch):
		return "archive_event_mismatch", true
	case errors.Is(err, ErrManifestConstraint):
		return "archive_manifest_constraint", true
	case errors.Is(err, ErrCompletionConflict):
		return "archive_completion_conflict", true
	default:
		return "", false
	}
}

func archiveCompletionTime(now time.Time) time.Time {
	// pgx encodes PostgreSQL timestamptz values at microsecond precision. Keep the
	// fresh, lease-fencing clock value, but normalize its wire representation so
	// the JSON outbox timestamp and the p_at bind compare exactly in SQL.
	return now.UTC().Truncate(time.Microsecond)
}

func archiveRetentionUntil(requestedAt time.Time) time.Time {
	// Canonical artifact time uses exact durable requested_at; completion uses a
	// fresh clock value so the database can enforce the active lease. S3 Object
	// Lock accepts second precision, so only retention is deterministically
	// rounded up. The extra day preserves the three-year minimum throughout the
	// bounded 30-minute archive SLA.
	requestedAt = requestedAt.UTC()
	retentionBase := requestedAt.Truncate(time.Second)
	if retentionBase.Before(requestedAt) {
		retentionBase = retentionBase.Add(time.Second)
	}
	return retentionBase.AddDate(3, 0, 1)
}

func (worker *Worker) retryOrFail(
	ctx context.Context, claim Claim, requestID, code string, cause error,
) error {
	if cause == nil {
		cause = ErrDependency
	}
	if claim.Attempt < 10 && worker.options.Clock.Now().UTC().Before(claim.RequestedAt.Add(29*time.Minute)) {
		return errors.Join(ErrDependency, cause)
	}
	if err := worker.fail(ctx, claim, requestID, code); err != nil {
		return errors.Join(cause, err)
	}
	return nil
}

func (worker *Worker) fail(ctx context.Context, claim Claim, requestID, code string) error {
	_, err := worker.options.Repository.Fail(
		ctx, claim, code, worker.options.ActorID, requestID,
		worker.options.Clock.Now().UTC().Truncate(time.Second),
	)
	return err
}

func validateClaim(claim Claim, epoch uint64) error {
	if !validUUID(claim.TenantID) || !validUUID(claim.JobID) || !validUUID(claim.LeaseToken) ||
		!safeToken(claim.WorkerID) || !safeEvent(claim.EventType) || !safeToken(claim.TargetType) ||
		(claim.TargetID != "" && !validUUID(claim.TargetID)) || claim.EventOccurredAt.IsZero() ||
		claim.RequestedAt.IsZero() || claim.PayloadHash == ([sha256.Size]byte{}) ||
		len(claim.Metadata) == 0 || len(claim.Metadata) > maxMetadataBytes || !json.Valid(claim.Metadata) ||
		claim.DeploymentEpoch != epoch || claim.Sequence < 1 ||
		(claim.Sequence == 1) == claim.HasPrevious ||
		(claim.HasPrevious && claim.PreviousHash == ([sha256.Size]byte{})) ||
		claim.Attempt < 1 || claim.Attempt > 10 {
		return ErrManifestPolicy
	}
	return nil
}

func calculateChainHash(claim Claim) [sha256.Size]byte {
	hasher := sha256.New()
	if claim.HasPrevious {
		_, _ = hasher.Write(claim.PreviousHash[:])
	} else {
		_, _ = hasher.Write(make([]byte, sha256.Size))
	}
	_, _ = hasher.Write(claim.PayloadHash[:])
	_, _ = hasher.Write([]byte("audit:" + claim.JobID))
	var sequence [8]byte
	binary.BigEndian.PutUint64(sequence[:], uint64(claim.Sequence))
	_, _ = hasher.Write(sequence[:])
	var result [sha256.Size]byte
	copy(result[:], hasher.Sum(nil))
	return result
}

func canonicalManifest(
	deploymentID string, claim Claim, manifestID, evidenceID string,
	chainHash [sha256.Size]byte, generatedAt time.Time,
) ([]byte, error) {
	if !validUUID(deploymentID) || !validUUID(manifestID) || evidenceID != "audit:"+claim.JobID ||
		chainHash == ([sha256.Size]byte{}) || generatedAt.IsZero() {
		return nil, ErrManifestPolicy
	}
	metadataHash := sha256.Sum256(claim.Metadata)
	value := map[string]any{
		"schema": "sms.audit.manifest.v1", "manifest_id": manifestID,
		"evidence_id": evidenceID, "deployment_id": deploymentID,
		"tenant_id": claim.TenantID, "archive_job_id": claim.JobID,
		"sequence": claim.Sequence, "event_type": claim.EventType,
		"target_type": claim.TargetType, "target_id": nullable(claim.TargetID),
		"event_occurred_at": claim.EventOccurredAt.UTC().Format(time.RFC3339Nano),
		"requested_at":      claim.RequestedAt.UTC().Format(time.RFC3339Nano),
		"generated_at":      generatedAt.UTC().Format(time.RFC3339Nano),
		"deployment_epoch":  claim.DeploymentEpoch,
		"payload_sha256":    hex.EncodeToString(claim.PayloadHash[:]),
		"metadata_sha256":   hex.EncodeToString(metadataHash[:]),
		"previous_sha256": func() any {
			if !claim.HasPrevious {
				return nil
			}
			return hex.EncodeToString(claim.PreviousHash[:])
		}(),
		"chain_sha256": hex.EncodeToString(chainHash[:]),
	}
	return json.Marshal(value)
}

func archivedEvent(
	deploymentID string, claim Claim, manifestID string, chain [sha256.Size]byte,
	eventID, requestID string, at time.Time,
) ([]byte, error) {
	return json.Marshal(map[string]any{
		"event_id": eventID, "event_type": "audit.evidence_archived", "schema_version": 1,
		"deployment_id": deploymentID, "tenant_id": claim.TenantID,
		"aggregate_id": claim.JobID, "correlation_id": requestID,
		"occurred_at": at.UTC().Format(time.RFC3339Nano),
		"payload": map[string]any{
			"manifest_id": manifestID, "chain_sha256": hex.EncodeToString(chain[:]),
			"sequence": claim.Sequence,
		},
	})
}

func nullable(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func derivedUUID(seed string) string {
	digest := sha256.Sum256([]byte(seed))
	digest[6] = (digest[6] & 0x0f) | 0x50
	digest[8] = (digest[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		digest[0:4], digest[4:6], digest[6:8], digest[8:10], digest[10:16])
}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return value[14] >= '1' && value[14] <= '8' && strings.ContainsRune("89ab", rune(value[19]))
}

func safeToken(value string) bool {
	return value != "" && len(value) <= 128 && strings.TrimSpace(value) == value &&
		!strings.ContainsAny(value, "\x00\r\n")
}

func safeEvent(value string) bool {
	if !safeToken(value) || !strings.Contains(value, ".") {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') ||
			character == '_' || character == '.' {
			continue
		}
		return false
	}
	return true
}

// LocalManifestSealer is a deterministic, signed fixture envelope. It is
// intentionally not KMS encryption and must only be injected when LocalFixture
// is true; production readiness requires a KMS-backed implementation.
type LocalManifestSealer struct{ key []byte }

func NewLocalManifestSealer(key []byte) (*LocalManifestSealer, error) {
	if len(key) < 32 || len(key) > 4096 {
		return nil, ErrInvalidConfiguration
	}
	return &LocalManifestSealer{key: append([]byte(nil), key...)}, nil
}

func (sealer *LocalManifestSealer) Seal(
	ctx context.Context, tenantID, evidenceID string, plaintext []byte,
) (SealedManifest, error) {
	if sealer == nil || len(sealer.key) < 32 || ctx == nil || ctx.Err() != nil ||
		!validUUID(tenantID) || !strings.HasPrefix(evidenceID, "audit:") ||
		len(plaintext) == 0 || len(plaintext) > 16<<20 || !json.Valid(plaintext) {
		return SealedManifest{}, ErrManifestPolicy
	}
	payload := base64.RawStdEncoding.EncodeToString(plaintext)
	mac := hmac.New(sha256.New, sealer.key)
	_, _ = mac.Write([]byte(tenantID + "\n" + evidenceID + "\n" + payload))
	body := []byte("SMS-LOCAL-WORM-V1\n" + payload + "\n" + hex.EncodeToString(mac.Sum(nil)))
	return SealedManifest{
		Body: body, KMSProtected: false,
		EncryptionMetadata: json.RawMessage(`{"mode":"local_fixture","envelope":"hmac-sha256"}`),
	}, nil
}

func (sealer *LocalManifestSealer) Ping(ctx context.Context) error {
	if sealer == nil || len(sealer.key) < 32 || ctx == nil || ctx.Err() != nil {
		return ErrDependency
	}
	return nil
}

func (sealer *LocalManifestSealer) Close() {
	if sealer != nil {
		clear(sealer.key)
		sealer.key = nil
	}
}
