package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/kosmazlabs/smsforge/internal/objectstore"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

func (repository *Repository) CreateUpload(
	ctx context.Context,
	scope objectstore.LifecycleScope,
	input objectstore.CreateUpload,
) (objectstore.Object, error) {
	if !repository.validLifecycleCall(ctx, scope) {
		return objectstore.Object{}, objectstore.ErrInvalidRequest
	}
	var result objectstore.Object
	var contentHash []byte
	err := repository.transactions.WithinTenantTx(ctx, platformScope(scope), func(database DBTX) error {
		return database.QueryRow(ctx, `
			SELECT object_id::text, tenant_id::text, bucket, object_key,
				state, scan_status, declared_mime, COALESCE(detected_mime, ''),
				byte_size, content_sha256
			FROM objectstore.create_upload(
				$1::uuid, $2::uuid, $3::uuid, $4::uuid, $5::uuid,
				$6, $7, $8, $9, $10::bytea
			)
		`, repository.deploymentID, scope.TenantID, scope.ActorID, scope.RequestID,
			input.ID, input.Bucket, input.Category, input.DeclaredMIME,
			input.SizeBytes, append([]byte(nil), input.ContentHash[:]...),
		).Scan(
			&result.ID, &result.TenantID, &result.Bucket, &result.Key,
			&result.State, &result.ScanStatus, &result.DeclaredMIME,
			&result.DetectedMIME, &result.SizeBytes, &contentHash,
		)
	})
	if err != nil {
		return objectstore.Object{}, classifyLifecycle(err)
	}
	if !copyAndValidateObject(&result, contentHash) {
		return objectstore.Object{}, ErrUnavailable
	}
	return result, nil
}

func (repository *Repository) GetUpload(
	ctx context.Context,
	scope objectstore.LifecycleScope,
	objectID string,
) (objectstore.Object, error) {
	if !repository.validLifecycleCall(ctx, scope) || !validUUID(objectID) {
		return objectstore.Object{}, objectstore.ErrInvalidRequest
	}
	var result objectstore.Object
	var contentHash []byte
	err := repository.transactions.WithinTenantTx(ctx, platformScope(scope), func(database DBTX) error {
		return database.QueryRow(ctx, `
			SELECT id::text, tenant_id::text, bucket, object_key,
				state, scan_status, COALESCE(declared_mime, ''),
				COALESCE(detected_mime, ''), COALESCE(byte_size, -1),
				COALESCE(content_sha256, ''::bytea)
			FROM objectstore.objects
			WHERE deployment_id = $1::uuid AND tenant_id = $2::uuid
				AND id = $3::uuid
			LIMIT 1
		`, repository.deploymentID, scope.TenantID, objectID).Scan(
			&result.ID, &result.TenantID, &result.Bucket, &result.Key,
			&result.State, &result.ScanStatus, &result.DeclaredMIME,
			&result.DetectedMIME, &result.SizeBytes, &contentHash,
		)
	})
	if err != nil {
		return objectstore.Object{}, classifyLifecycle(err)
	}
	if result.ID != objectID || result.TenantID != scope.TenantID ||
		!copyAndValidateObject(&result, contentHash) {
		return objectstore.Object{}, ErrUnavailable
	}
	return result, nil
}

func (repository *Repository) MarkQuarantined(
	ctx context.Context,
	scope objectstore.LifecycleScope,
	objectID string,
	inspection objectstore.UploadInspection,
) (objectstore.Object, error) {
	if !repository.validLifecycleCall(ctx, scope) || !validUUID(objectID) {
		return objectstore.Object{}, objectstore.ErrInvalidRequest
	}
	var result objectstore.Object
	var contentHash []byte
	err := repository.transactions.WithinTenantTx(ctx, platformScope(scope), func(database DBTX) error {
		return database.QueryRow(ctx, `
			SELECT object_id::text, tenant_id::text, bucket, object_key,
				state, scan_status, declared_mime, detected_mime,
				byte_size, content_sha256
			FROM objectstore.complete_upload(
				$1::uuid, $2::uuid, $3::uuid, $4::uuid, $5::uuid,
				$6, $7, $8::bytea
			)
		`, repository.deploymentID, scope.TenantID, scope.ActorID, scope.RequestID,
			objectID, inspection.DetectedMIME, inspection.SizeBytes,
			append([]byte(nil), inspection.ContentHash[:]...),
		).Scan(
			&result.ID, &result.TenantID, &result.Bucket, &result.Key,
			&result.State, &result.ScanStatus, &result.DeclaredMIME,
			&result.DetectedMIME, &result.SizeBytes, &contentHash,
		)
	})
	if err != nil {
		return objectstore.Object{}, classifyLifecycle(err)
	}
	if result.ID != objectID || result.TenantID != scope.TenantID ||
		!copyAndValidateObject(&result, contentHash) {
		return objectstore.Object{}, ErrUnavailable
	}
	return result, nil
}

func (repository *Repository) validLifecycleCall(
	ctx context.Context,
	scope objectstore.LifecycleScope,
) bool {
	return repository != nil && repository.transactions != nil && ctx != nil &&
		scope.DeploymentID == repository.deploymentID && validUUID(scope.DeploymentID) &&
		validUUID(scope.TenantID) && validUUID(scope.ActorID) && validUUID(scope.RequestID)
}

func platformScope(scope objectstore.LifecycleScope) platformpostgres.Scope {
	return platformpostgres.Scope{
		DeploymentID: scope.DeploymentID, TenantID: scope.TenantID,
		ActorID: scope.ActorID, RequestID: scope.RequestID,
	}
}

func copyAndValidateObject(result *objectstore.Object, contentHash []byte) bool {
	if result == nil || len(contentHash) != 32 || !validUUID(result.ID) ||
		!validUUID(result.TenantID) || !allowedBucket(result.Bucket) ||
		!allowedState(result.State) || !allowedScanStatus(result.ScanStatus) ||
		result.SizeBytes < 0 || !boundedText(result.DeclaredMIME, 255) ||
		!boundedText(result.DetectedMIME, 255) {
		return false
	}
	parsed, err := objectstore.ParseKey(result.Key)
	if err != nil || parsed.TenantID != result.TenantID || parsed.ObjectID != result.ID ||
		!objectstore.ValidBucketCategory(result.Bucket, parsed.Category) {
		return false
	}
	copy(result.ContentHash[:], contentHash)
	return true
}

type scanTransactor interface {
	TenantTransactor
	DeploymentTransactor
}

type ScanRepository struct {
	transactions scanTransactor
	deploymentID string
	maxAttempts  int
}

func NewScanRepository(
	pool *platformpostgres.Pool,
	deploymentID string,
	maxAttempts int,
) (*ScanRepository, error) {
	return NewScanRepositoryWithTransactor(PoolTransactor{Pool: pool}, deploymentID, maxAttempts)
}

func NewScanRepositoryWithTransactor(
	transactions scanTransactor,
	deploymentID string,
	maxAttempts int,
) (*ScanRepository, error) {
	if transactions == nil || !validUUID(deploymentID) || maxAttempts < 1 || maxAttempts > 20 {
		return nil, ErrInvalidConfig
	}
	return &ScanRepository{
		transactions: transactions, deploymentID: deploymentID, maxAttempts: maxAttempts,
	}, nil
}

func (repository *ScanRepository) Claim(
	ctx context.Context,
	workerID string,
	actorID string,
	lease time.Duration,
) (objectstore.ScanClaim, bool, error) {
	if repository == nil || repository.transactions == nil || ctx == nil ||
		!validUUID(actorID) || !safeWorker(workerID) || lease < 5*time.Second ||
		lease > 10*time.Minute || lease%time.Second != 0 {
		return objectstore.ScanClaim{}, false, objectstore.ErrInvalidRequest
	}
	var claim objectstore.ScanClaim
	var contentHash []byte
	err := repository.transactions.WithinDeploymentTx(ctx, platformpostgres.Scope{
		DeploymentID: repository.deploymentID, ActorID: actorID,
	}, func(database DBTX) error {
		return database.QueryRow(ctx, `
			SELECT object_id::text, tenant_id::text, bucket, object_key,
				state, scan_status, declared_mime, detected_mime,
				byte_size, content_sha256, lease_token::text, attempt_count
			FROM objectstore.claim_scan($1, $2, $3)
		`, workerID, int(lease/time.Second), repository.maxAttempts).Scan(
			&claim.Object.ID, &claim.Object.TenantID, &claim.Object.Bucket,
			&claim.Object.Key, &claim.Object.State, &claim.Object.ScanStatus,
			&claim.Object.DeclaredMIME, &claim.Object.DetectedMIME,
			&claim.Object.SizeBytes, &contentHash, &claim.LeaseToken, &claim.Attempt,
		)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return objectstore.ScanClaim{}, false, nil
	}
	if err != nil {
		return objectstore.ScanClaim{}, false, classifyLifecycle(err)
	}
	if !copyAndValidateObject(&claim.Object, contentHash) ||
		!validUUID(claim.LeaseToken) || claim.Attempt < 1 ||
		claim.Attempt > repository.maxAttempts || claim.Object.State != "quarantined" ||
		claim.Object.ScanStatus != "pending" {
		return objectstore.ScanClaim{}, false, ErrUnavailable
	}
	return claim, true, nil
}

func (repository *ScanRepository) Complete(
	ctx context.Context,
	workerID string,
	actorID string,
	claim objectstore.ScanClaim,
	result objectstore.ScanResult,
	retryable bool,
	retryAfter time.Duration,
	maxAttempts int,
) error {
	if repository == nil || repository.transactions == nil || ctx == nil ||
		!validUUID(actorID) || !safeWorker(workerID) || !validUUID(claim.Object.TenantID) ||
		!validUUID(claim.Object.ID) || !validUUID(claim.LeaseToken) ||
		maxAttempts != repository.maxAttempts || retryAfter < time.Second ||
		retryAfter > time.Hour || retryAfter%time.Second != 0 {
		return objectstore.ErrInvalidRequest
	}
	var completed bool
	err := repository.transactions.WithinTenantTx(ctx, platformpostgres.Scope{
		DeploymentID: repository.deploymentID, TenantID: claim.Object.TenantID,
		ActorID: actorID,
	}, func(database DBTX) error {
		return database.QueryRow(ctx, `
			SELECT objectstore.complete_scan(
				$1::uuid, $2::uuid, $3, $4::uuid, $5, $6, $7, $8,
				$9, $10, $11, $12
			)
		`, claim.Object.TenantID, claim.Object.ID, workerID, claim.LeaseToken,
			result.Status, result.Engine, result.EngineVersion,
			result.SignatureVersion, result.ResultCode, retryable,
			int(retryAfter/time.Second), repository.maxAttempts,
		).Scan(&completed)
	})
	if err != nil {
		return classifyLifecycle(err)
	}
	if !completed {
		return objectstore.ErrLeaseLost
	}
	return nil
}

func safeWorker(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	for index, character := range value {
		if (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			(index > 0 && (character == '.' || character == '_' || character == ':' || character == '-')) {
			continue
		}
		return false
	}
	return true
}

func classifyLifecycle(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return objectstore.ErrNotFound
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) {
		switch postgresError.Code {
		case "22023", "22P02", "23514":
			return objectstore.ErrInvalidRequest
		case "23503", "42501":
			return objectstore.ErrAccessDenied
		case "23505":
			return objectstore.ErrInvalidState
		case "55000", "P0002":
			return objectstore.ErrInvalidState
		case "40001", "40P01", "55P03":
			return ErrUnavailable
		}
	}
	return ErrUnavailable
}

var (
	_ objectstore.LifecycleRepository = (*Repository)(nil)
	_ objectstore.ScanQueue           = (*ScanRepository)(nil)
)
