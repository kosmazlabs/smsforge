// Package postgres implements the objectstore metadata and authorization
// evidence ports on the tenant-scoped production PostgreSQL pool.
package postgres

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/kosmazlabs/smsforge/internal/objectstore"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

var (
	ErrInvalidConfig = errors.New("objectstore postgres: invalid configuration")
	ErrUnavailable   = errors.New("objectstore postgres: unavailable")
)

var reasonCodePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{1,62}$`)

type Row interface {
	Scan(...any) error
}

type DBTX interface {
	Exec(context.Context, string, ...any) (int64, error)
	QueryRow(context.Context, string, ...any) Row
}

type TenantTransactor interface {
	WithinTenantTx(context.Context, platformpostgres.Scope, func(DBTX) error) error
}

type DeploymentTransactor interface {
	WithinDeploymentTx(context.Context, platformpostgres.Scope, func(DBTX) error) error
}

// PoolTransactor adapts the hardened shared pool without exposing pgx outside
// this package. Every operation receives transaction-local RLS context.
type PoolTransactor struct {
	Pool *platformpostgres.Pool
}

func (adapter PoolTransactor) WithinTenantTx(
	ctx context.Context,
	scope platformpostgres.Scope,
	callback func(DBTX) error,
) error {
	if adapter.Pool == nil || callback == nil {
		return ErrUnavailable
	}
	return adapter.Pool.WithinTenantTx(ctx, scope, func(tx pgx.Tx) error {
		return callback(pgxDB{tx: tx})
	})
}

func (adapter PoolTransactor) WithinDeploymentTx(
	ctx context.Context,
	scope platformpostgres.Scope,
	callback func(DBTX) error,
) error {
	if adapter.Pool == nil || callback == nil {
		return ErrUnavailable
	}
	return adapter.Pool.WithinDeploymentTx(ctx, scope, func(tx pgx.Tx) error {
		return callback(pgxDB{tx: tx})
	})
}

type pgxDB struct {
	tx pgx.Tx
}

func (database pgxDB) Exec(ctx context.Context, query string, arguments ...any) (int64, error) {
	tag, err := database.tx.Exec(ctx, query, arguments...)
	return tag.RowsAffected(), err
}

func (database pgxDB) QueryRow(ctx context.Context, query string, arguments ...any) Row {
	return database.tx.QueryRow(ctx, query, arguments...)
}

type Repository struct {
	transactions TenantTransactor
	deploymentID string
}

func NewRepository(pool *platformpostgres.Pool, deploymentID string) (*Repository, error) {
	return NewRepositoryWithTransactor(PoolTransactor{Pool: pool}, deploymentID)
}

func NewRepositoryWithTransactor(
	transactions TenantTransactor,
	deploymentID string,
) (*Repository, error) {
	if transactions == nil || !validUUID(deploymentID) {
		return nil, ErrInvalidConfig
	}
	return &Repository{transactions: transactions, deploymentID: deploymentID}, nil
}

// Lookup performs one bounded equality lookup. The caller-provided key is
// parsed before PostgreSQL and is required to agree with tenant_id and id in
// both the predicate and the returned row.
func (repository *Repository) Lookup(
	ctx context.Context,
	tenantID string,
	objectKey string,
) (objectstore.Object, error) {
	if repository == nil || repository.transactions == nil || ctx == nil ||
		!validUUID(repository.deploymentID) || !validUUID(tenantID) {
		return objectstore.Object{}, objectstore.ErrInvalidRequest
	}
	parsed, err := objectstore.ParseKey(objectKey)
	if err != nil || parsed.TenantID != tenantID {
		return objectstore.Object{}, objectstore.ErrInvalidRequest
	}

	var result objectstore.Object
	var contentHash []byte
	err = repository.transactions.WithinTenantTx(ctx, platformpostgres.Scope{
		DeploymentID: repository.deploymentID,
		TenantID:     tenantID,
	}, func(database DBTX) error {
		return database.QueryRow(ctx, `
			SELECT
				id::text,
				tenant_id::text,
				bucket,
				object_key,
				state,
				scan_status,
				COALESCE(declared_mime, ''),
				COALESCE(detected_mime, ''),
				COALESCE(byte_size, -1),
				COALESCE(content_sha256, ''::bytea)
			FROM objectstore.objects
			WHERE deployment_id = $1::uuid
			  AND tenant_id = $2::uuid
			  AND id = $3::uuid
			  AND object_key = $4
			LIMIT 1
		`, repository.deploymentID, tenantID, parsed.ObjectID, objectKey).Scan(
			&result.ID,
			&result.TenantID,
			&result.Bucket,
			&result.Key,
			&result.State,
			&result.ScanStatus,
			&result.DeclaredMIME,
			&result.DetectedMIME,
			&result.SizeBytes,
			&contentHash,
		)
	})
	if err != nil {
		return objectstore.Object{}, classifyLookup(err)
	}
	if !validObjectRow(result, parsed, contentHash) {
		return objectstore.Object{}, ErrUnavailable
	}
	if len(contentHash) == len(result.ContentHash) {
		copy(result.ContentHash[:], contentHash)
	}
	return result, nil
}

type EvidenceRecorder struct {
	transactions TenantTransactor
	deploymentID string
	now          func() time.Time
}

func NewEvidenceRecorder(
	pool *platformpostgres.Pool,
	deploymentID string,
) (*EvidenceRecorder, error) {
	return NewEvidenceRecorderWithTransactor(PoolTransactor{Pool: pool}, deploymentID)
}

func NewEvidenceRecorderWithTransactor(
	transactions TenantTransactor,
	deploymentID string,
) (*EvidenceRecorder, error) {
	if transactions == nil || !validUUID(deploymentID) {
		return nil, ErrInvalidConfig
	}
	return &EvidenceRecorder{
		transactions: transactions,
		deploymentID: deploymentID,
		now:          time.Now,
	}, nil
}

// Record writes append-only authorization evidence. Neither the raw object
// key nor the signed URL is accepted by this port, so neither can enter SQL.
func (recorder *EvidenceRecorder) Record(
	ctx context.Context,
	evidence objectstore.AccessEvidence,
) error {
	if recorder == nil || recorder.transactions == nil || recorder.now == nil ||
		ctx == nil || !validEvidence(evidence, recorder.now().UTC()) {
		return objectstore.ErrAuditUnavailable
	}

	var objectID any
	if evidence.ObjectID != "" {
		objectID = evidence.ObjectID
	}
	var expiresAt any
	if !evidence.ExpiresAt.IsZero() {
		expiresAt = evidence.ExpiresAt.UTC()
	}
	hash := append([]byte(nil), evidence.KeyHash[:]...)
	err := recorder.transactions.WithinTenantTx(ctx, platformpostgres.Scope{
		DeploymentID: recorder.deploymentID,
		TenantID:     evidence.TenantID,
		ActorID:      evidence.ActorID,
		RequestID:    evidence.RequestID,
	}, func(database DBTX) error {
		rows, insertErr := database.Exec(ctx, `
			INSERT INTO objectstore.signed_url_requests (
				deployment_id,
				tenant_id,
				object_id,
				requested_key_hash,
				operation,
				actor_type,
				actor_id,
				reason_code,
				outcome,
				expires_at,
				request_id
			) VALUES (
				$1::uuid, $2::uuid, $3::uuid, $4::bytea, $5, $6,
				$7::uuid, $8, $9, $10::timestamptz, $11::uuid
			)
		`,
			recorder.deploymentID,
			evidence.TenantID,
			objectID,
			hash,
			string(evidence.Operation),
			string(evidence.ActorType),
			evidence.ActorID,
			evidence.Reason,
			evidence.Outcome,
			expiresAt,
			evidence.RequestID,
		)
		if insertErr != nil || rows != 1 {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return objectstore.ErrAuditUnavailable
	}
	return nil
}

func classifyLookup(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return objectstore.ErrNotFound
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return ErrUnavailable
}

func validObjectRow(result objectstore.Object, parsed objectstore.Key, contentHash []byte) bool {
	if result.ID != parsed.ObjectID || result.TenantID != parsed.TenantID ||
		result.Key == "" || result.SizeBytes < -1 ||
		(len(contentHash) != 0 && len(contentHash) != 32) ||
		!allowedBucket(result.Bucket) || !objectstore.ValidBucketCategory(result.Bucket, parsed.Category) || !allowedState(result.State) ||
		!allowedScanStatus(result.ScanStatus) ||
		!boundedText(result.DeclaredMIME, 255) || !boundedText(result.DetectedMIME, 255) {
		return false
	}
	canonical, err := objectstore.BuildKey(parsed.TenantID, parsed.Category, parsed.ObjectID)
	return err == nil && canonical == result.Key
}

func validEvidence(evidence objectstore.AccessEvidence, now time.Time) bool {
	if !validUUID(evidence.TenantID) || !validUUID(evidence.ActorID) ||
		!validUUID(evidence.RequestID) || !reasonCodePattern.MatchString(evidence.Reason) ||
		!nonzeroHash(evidence.KeyHash) ||
		(evidence.Operation != objectstore.OperationUpload &&
			evidence.Operation != objectstore.OperationDownload) ||
		(evidence.ActorType != objectstore.ActorUser &&
			evidence.ActorType != objectstore.ActorServiceAccount &&
			evidence.ActorType != objectstore.ActorOperator) {
		return false
	}
	switch evidence.Outcome {
	case "allowed":
		return validUUID(evidence.ObjectID) && evidence.ExpiresAt.After(now) &&
			!evidence.ExpiresAt.After(now.Add(objectstore.MaxSignedURLTTL))
	case "denied":
		return (evidence.ObjectID == "" || validUUID(evidence.ObjectID)) &&
			evidence.ExpiresAt.IsZero()
	default:
		return false
	}
}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' ||
		value[18] != '-' || value[23] != '-' {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !((character >= '0' && character <= '9') ||
			(character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return value[14] >= '1' && value[14] <= '8' &&
		strings.ContainsRune("89ab", rune(value[19]))
}

func nonzeroHash(value [32]byte) bool {
	var zero [32]byte
	return value != zero
}

func boundedText(value string, maximum int) bool {
	return len(value) <= maximum && !strings.ContainsAny(value, "\x00\r\n")
}

func allowedBucket(value string) bool {
	switch value {
	case "tenant-documents", "imports-quarantine", "exports",
		"kep-evidence", "audit-evidence", "branding", "media-assets":
		return true
	default:
		return false
	}
}

func allowedState(value string) bool {
	switch value {
	case "upload_pending", "quarantined", "available", "rejected", "deleted":
		return true
	default:
		return false
	}
}

func allowedScanStatus(value string) bool {
	switch value {
	case "pending", "clean", "infected", "error":
		return true
	default:
		return false
	}
}

var (
	_ objectstore.Repository       = (*Repository)(nil)
	_ objectstore.EvidenceRecorder = (*EvidenceRecorder)(nil)
)
