package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/kosmazlabs/smsforge/internal/archive"
	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

var (
	ErrInvalidInput = errors.New("archive postgres: invalid input")
	ErrNotFound     = errors.New("archive postgres: not found")
	ErrConflict     = errors.New("archive postgres: conflict")
	ErrForbidden    = errors.New("archive postgres: forbidden")
	ErrRetryable    = errors.New("archive postgres: retryable")
	ErrUnavailable  = errors.New("archive postgres: unavailable")
)

type Row interface{ Scan(...any) error }
type DBTX interface {
	QueryRow(context.Context, string, ...any) Row
}
type Transactor interface {
	WithinTenantTx(context.Context, platformpg.Scope, func(DBTX) error) error
	WithinDeploymentTx(context.Context, platformpg.Scope, func(DBTX) error) error
}

type poolTransactor struct{ pool *platformpg.Pool }
type pgxDB struct{ pgx.Tx }

func (database pgxDB) QueryRow(ctx context.Context, query string, args ...any) Row {
	return database.Tx.QueryRow(ctx, query, args...)
}
func (adapter poolTransactor) WithinTenantTx(
	ctx context.Context, scope platformpg.Scope, callback func(DBTX) error,
) error {
	if adapter.pool == nil || callback == nil {
		return ErrUnavailable
	}
	return adapter.pool.WithinTenantTx(ctx, scope, func(tx pgx.Tx) error { return callback(pgxDB{tx}) })
}
func (adapter poolTransactor) WithinDeploymentTx(
	ctx context.Context, scope platformpg.Scope, callback func(DBTX) error,
) error {
	if adapter.pool == nil || callback == nil {
		return ErrUnavailable
	}
	return adapter.pool.WithinDeploymentTx(ctx, scope, func(tx pgx.Tx) error { return callback(pgxDB{tx}) })
}

type Repository struct {
	transactions Transactor
	deploymentID string
}

func New(pool *platformpg.Pool, deploymentID string) (*Repository, error) {
	return NewWithTransactor(poolTransactor{pool: pool}, deploymentID)
}

func NewWithTransactor(transactions Transactor, deploymentID string) (*Repository, error) {
	if transactions == nil || !validUUID(deploymentID) {
		return nil, ErrInvalidInput
	}
	return &Repository{transactions: transactions, deploymentID: deploymentID}, nil
}

func (repository *Repository) Claim(
	ctx context.Context, workerID, actorID, requestID string, lease time.Duration,
	epoch uint64, at time.Time,
) (archive.Claim, bool, error) {
	if !repository.valid(ctx) || !safeWorker(workerID) || !validUUID(actorID) ||
		!validUUID(requestID) || lease < 30*time.Second || lease > 15*time.Minute ||
		lease%time.Second != 0 || epoch == 0 || epoch > 1<<63-1 || at.IsZero() {
		return archive.Claim{}, false, ErrInvalidInput
	}
	var claim archive.Claim
	var payloadHash, previousHash, metadata []byte
	var targetID *string
	var databaseEpoch int64
	err := repository.transactions.WithinDeploymentTx(ctx, platformpg.Scope{
		DeploymentID: repository.deploymentID, ActorID: actorID, RequestID: requestID,
	}, func(database DBTX) error {
		return database.QueryRow(ctx, `
			SELECT tenant_id::text, archive_job_id::text, lease_token::text,
				event_type, target_type, target_id::text, event_occurred_at,
				requested_at, payload_hash, event_metadata, deployment_epoch,
				next_sequence, previous_hash, attempt_count
			FROM audit.worker_claim_archive_v1($1,$2::uuid,$3::uuid,$4,$5,$6)
		`, workerID, actorID, requestID, int(lease/time.Second), int64(epoch), at.UTC()).Scan(
			&claim.TenantID, &claim.JobID, &claim.LeaseToken, &claim.EventType,
			&claim.TargetType, &targetID, &claim.EventOccurredAt, &claim.RequestedAt,
			&payloadHash, &metadata, &databaseEpoch, &claim.Sequence, &previousHash, &claim.Attempt,
		)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return archive.Claim{}, false, nil
	}
	if err != nil {
		return archive.Claim{}, false, classify(err)
	}
	if targetID != nil {
		claim.TargetID = *targetID
	}
	claim.WorkerID = workerID
	if len(payloadHash) != sha256.Size || len(previousHash) != 0 && len(previousHash) != sha256.Size ||
		len(metadata) == 0 || len(metadata) > 16<<10 || !json.Valid(metadata) || databaseEpoch < 1 {
		return archive.Claim{}, false, ErrUnavailable
	}
	copy(claim.PayloadHash[:], payloadHash)
	if len(previousHash) == sha256.Size {
		claim.HasPrevious = true
		copy(claim.PreviousHash[:], previousHash)
	}
	claim.Metadata = append(json.RawMessage(nil), metadata...)
	claim.DeploymentEpoch = uint64(databaseEpoch)
	return claim, true, nil
}

func (repository *Repository) RegisterArtifact(
	ctx context.Context, artifact archive.ArtifactRegistration,
) (bool, error) {
	if !repository.validTenant(ctx, artifact.TenantID, artifact.ObjectID,
		artifact.ActorID, artifact.RequestID, artifact.At) || artifact.SizeBytes < 1 ||
		artifact.SizeBytes > 16<<20 || artifact.ContentHash == ([sha256.Size]byte{}) ||
		artifact.RetentionUntil.IsZero() || len(artifact.EncryptionMetadata) == 0 ||
		len(artifact.EncryptionMetadata) > 2048 || !json.Valid(artifact.EncryptionMetadata) {
		return false, ErrInvalidInput
	}
	var objectID string
	var replayed bool
	err := repository.withTenant(ctx, artifact.TenantID, artifact.ActorID, artifact.RequestID,
		func(database DBTX) error {
			return database.QueryRow(ctx, `
				SELECT object_id::text, replayed
				FROM objectstore.register_generated_artifact_v1(
					$1::uuid,$2::uuid,$3,$4,$5,$6,$7::bytea,$8,$9,$10::jsonb,
					$11::uuid,$12::uuid,$13)
			`, artifact.TenantID, artifact.ObjectID, artifact.Bucket, artifact.Category,
				artifact.ContentType, artifact.SizeBytes, artifact.ContentHash[:],
				artifact.RetentionUntil.UTC(), artifact.LegalHold, artifact.EncryptionMetadata,
				artifact.ActorID, artifact.RequestID, artifact.At.UTC()).Scan(&objectID, &replayed)
		})
	if err != nil {
		classified := classify(err)
		if errors.Is(classified, ErrConflict) {
			return false, errors.Join(archive.ErrArtifactConflict, classified)
		}
		return false, classified
	}
	if objectID != artifact.ObjectID {
		return false, ErrUnavailable
	}
	return replayed, nil
}

func (repository *Repository) Complete(
	ctx context.Context, completion archive.Completion,
) (bool, error) {
	if !repository.validTenant(ctx, completion.TenantID, completion.JobID,
		completion.ActorID, completion.RequestID, completion.At) ||
		!validUUID(completion.LeaseToken) || !validUUID(completion.ManifestID) ||
		!validUUID(completion.ObjectID) || !validUUID(completion.OutboxID) ||
		completion.EvidenceID != "audit:"+completion.JobID || completion.Sequence < 1 ||
		completion.ChainHash == ([sha256.Size]byte{}) ||
		completion.ObjectHash == ([sha256.Size]byte{}) ||
		completion.VersionTokenHash == ([sha256.Size]byte{}) ||
		completion.RetentionUntil.IsZero() || !safeWorker(completion.WorkerID) ||
		len(completion.OutboxPayload) < 2 || len(completion.OutboxPayload) > 1<<20 {
		return false, errors.Join(archive.ErrCompletionInvalid, ErrInvalidInput)
	}
	var previous any
	if completion.HasPrevious {
		previous = completion.PreviousHash[:]
	}
	var replayed bool
	err := repository.withTenant(ctx, completion.TenantID, completion.ActorID, completion.RequestID,
		func(database DBTX) error {
			return database.QueryRow(ctx, `SELECT audit.worker_complete_archive_v1(
				$1::uuid,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7::bytea,$8::bytea,
				$9::uuid,$10::bytea,$11::bytea,$12,$13,$14,$15::uuid,$16::uuid,
				$17::uuid,$18::bytea,$19)`, completion.TenantID, completion.JobID, completion.LeaseToken,
				completion.ManifestID, completion.EvidenceID, completion.Sequence, previous,
				completion.ChainHash[:], completion.ObjectID, completion.ObjectHash[:],
				completion.VersionTokenHash[:], completion.RetentionUntil.UTC(), completion.LegalHold,
				completion.WorkerID, completion.ActorID, completion.RequestID,
				completion.OutboxID, completion.OutboxPayload, completion.At.UTC()).Scan(&replayed)
		})
	logCompletionDatabaseError(err)
	return replayed, classifyCompletion(err)
}

func (repository *Repository) Fail(
	ctx context.Context, claim archive.Claim, code, actorID, requestID string, at time.Time,
) (bool, error) {
	if !repository.validTenant(ctx, claim.TenantID, claim.JobID, actorID, requestID, at) ||
		!validUUID(claim.LeaseToken) || !safeWorker(claim.WorkerID) || !safeReason(code) {
		return false, ErrInvalidInput
	}
	var replayed bool
	err := repository.withTenant(ctx, claim.TenantID, actorID, requestID, func(database DBTX) error {
		return database.QueryRow(ctx, `SELECT audit.worker_fail_archive_v1(
			$1::uuid,$2::uuid,$3::uuid,$4,$5,$6::uuid,$7::uuid,$8
		)`, claim.TenantID, claim.JobID, claim.LeaseToken, claim.WorkerID,
			code, actorID, requestID, at.UTC()).Scan(&replayed)
	})
	return replayed, classify(err)
}

func (repository *Repository) withTenant(
	ctx context.Context, tenantID, actorID, requestID string, callback func(DBTX) error,
) error {
	return repository.transactions.WithinTenantTx(ctx, platformpg.Scope{
		DeploymentID: repository.deploymentID, TenantID: tenantID,
		ActorID: actorID, RequestID: requestID,
	}, callback)
}

func (repository *Repository) valid(ctx context.Context) bool {
	return repository != nil && repository.transactions != nil && ctx != nil && validUUID(repository.deploymentID)
}
func (repository *Repository) validTenant(
	ctx context.Context, tenantID, resourceID, actorID, requestID string, at time.Time,
) bool {
	return repository.valid(ctx) && validUUID(tenantID) && validUUID(resourceID) &&
		validUUID(actorID) && validUUID(requestID) && !at.IsZero()
}

func classifyCompletion(err error) error {
	if err == nil {
		return nil
	}
	var databaseError *pgconn.PgError
	if !errors.As(err, &databaseError) {
		return classify(err)
	}
	var sentinel error
	switch {
	case databaseError.Code == "22023" && databaseError.Message == "invalid archive completion":
		sentinel = archive.ErrCompletionInvalid
	case databaseError.Code == "23514" && databaseError.Message == "archive chain hash mismatch":
		sentinel = archive.ErrChainHashMismatch
	case databaseError.Code == "23514" && databaseError.Message == "WORM object proof mismatch":
		sentinel = archive.ErrWORMProofMismatch
	case databaseError.Code == "22023" && databaseError.Message == "invalid archive event":
		sentinel = archive.ErrArchiveEventInvalid
	case databaseError.Code == "23514" && databaseError.Message == "archive event mismatch":
		sentinel = archive.ErrArchiveEventMismatch
	case databaseError.Code == "23505" && databaseError.Message == "archive completion conflict":
		sentinel = archive.ErrCompletionConflict
	case evidenceManifestConstraint(databaseError.Code, databaseError.ConstraintName):
		sentinel = archive.ErrManifestConstraint
	default:
		return classify(err)
	}
	return errors.Join(sentinel, classify(err))
}

func evidenceManifestConstraint(code, name string) bool {
	switch code {
	case "23502", "23503", "23505", "23514":
	default:
		return false
	}
	switch name {
	case "evidence_manifests_pkey",
		"evidence_manifests_tenant_fk",
		"evidence_manifests_object_same_tenant_fk",
		"evidence_manifests_tenant_id_uidx",
		"evidence_manifests_evidence_uidx",
		"evidence_manifests_sequence_uidx",
		"evidence_manifests_id_nonempty",
		"evidence_manifests_sequence_positive",
		"evidence_manifests_event_format",
		"evidence_manifests_aggregate_type",
		"evidence_manifests_hash_lengths",
		"evidence_manifests_first_link",
		"evidence_manifests_sla",
		"evidence_manifests_retention":
		return true
	default:
		return false
	}
}

func logCompletionDatabaseError(err error) {
	sqlState, constraint, ok := completionDatabaseDiagnostic(err)
	if !ok {
		return
	}
	if constraint != "" {
		slog.Warn("archive completion database rejection",
			"sqlstate", sqlState, "constraint", constraint)
		return
	}
	slog.Warn("archive completion database rejection", "sqlstate", sqlState)
}

func completionDatabaseDiagnostic(err error) (string, string, bool) {
	var databaseError *pgconn.PgError
	if !errors.As(err, &databaseError) || !safeSQLState(databaseError.Code) {
		return "", "", false
	}
	constraint := ""
	if evidenceManifestConstraint(databaseError.Code, databaseError.ConstraintName) {
		constraint = databaseError.ConstraintName
	}
	return databaseError.Code, constraint, true
}

func safeSQLState(value string) bool {
	if len(value) != 5 {
		return false
	}
	for _, character := range value {
		if (character < '0' || character > '9') &&
			(character < 'A' || character > 'Z') {
			return false
		}
	}
	return true
}

func classify(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var databaseError *pgconn.PgError
	if errors.As(err, &databaseError) {
		switch databaseError.Code {
		case "P0002":
			return ErrNotFound
		case "22023", "23514", "54000", "55000":
			return ErrInvalidInput
		case "23505":
			return ErrConflict
		case "42501":
			return ErrForbidden
		case "40001", "40P01", "55P03":
			return ErrRetryable
		default:
			return ErrUnavailable
		}
	}
	return ErrUnavailable
}

func safeWorker(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("._:-", character) {
			continue
		}
		return false
	}
	return true
}

func safeReason(value string) bool {
	if len(value) < 2 || len(value) > 63 || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for _, character := range value[1:] {
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '_' {
			continue
		}
		return false
	}
	return true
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

var _ archive.Repository = (*Repository)(nil)
