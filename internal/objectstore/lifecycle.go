package objectstore

import (
	"context"
	"crypto/subtle"
	"errors"
	"mime"
	"strings"
)

var (
	ErrInvalidState     = errors.New("objectstore: invalid lifecycle state")
	ErrInspectionFailed = errors.New("objectstore: upload inspection failed")
	ErrLeaseLost        = errors.New("objectstore: scan lease lost")
)

// LifecycleScope contains only server-authenticated transaction context. HTTP
// bodies and object keys must never be used to populate it.
type LifecycleScope struct {
	DeploymentID string
	TenantID     string
	ActorID      string
	RequestID    string
}

type CreateUpload struct {
	ID           string
	Bucket       string
	Category     string
	DeclaredMIME string
	SizeBytes    int64
	ContentHash  [32]byte
}

type UploadInspection struct {
	SizeBytes    int64
	ContentHash  [32]byte
	DetectedMIME string
}

// LifecycleRepository owns the atomic PostgreSQL state transitions. Its
// implementation must bind every method to transaction-local tenant context.
type LifecycleRepository interface {
	CreateUpload(context.Context, LifecycleScope, CreateUpload) (Object, error)
	GetUpload(context.Context, LifecycleScope, string) (Object, error)
	MarkQuarantined(context.Context, LifecycleScope, string, UploadInspection) (Object, error)
}

// UploadInspector verifies trusted object metadata against the configured
// object store. It never accepts a caller URL or raw object key.
type UploadInspector interface {
	InspectUploaded(context.Context, Object) (UploadInspection, error)
}

type Lifecycle struct {
	repository LifecycleRepository
	inspector  UploadInspector
	maxBytes   int64
}

func NewLifecycle(
	repository LifecycleRepository,
	inspector UploadInspector,
	maxBytes int64,
) (*Lifecycle, error) {
	if repository == nil || inspector == nil || maxBytes < 1 || maxBytes > 5<<30 {
		return nil, ErrInvalidRequest
	}
	return &Lifecycle{repository: repository, inspector: inspector, maxBytes: maxBytes}, nil
}

func (lifecycle *Lifecycle) Create(
	ctx context.Context,
	scope LifecycleScope,
	input CreateUpload,
) (Object, error) {
	if lifecycle == nil || lifecycle.repository == nil || ctx == nil ||
		!validLifecycleScope(scope) || !validCreateUpload(input, lifecycle.maxBytes) {
		return Object{}, ErrInvalidRequest
	}
	created, err := lifecycle.repository.CreateUpload(ctx, scope, input)
	if err != nil {
		return Object{}, err
	}
	if err := validateCreatedObject(created, scope, input); err != nil {
		return Object{}, ErrObjectUnavailable
	}
	return created, nil
}

func (lifecycle *Lifecycle) Complete(
	ctx context.Context,
	scope LifecycleScope,
	objectID string,
) (Object, error) {
	if lifecycle == nil || lifecycle.repository == nil || lifecycle.inspector == nil ||
		ctx == nil || !validLifecycleScope(scope) || !uuidPattern.MatchString(objectID) {
		return Object{}, ErrInvalidRequest
	}
	object, err := lifecycle.repository.GetUpload(ctx, scope, objectID)
	if err != nil {
		return Object{}, err
	}
	parsed, parseErr := ParseKey(object.Key)
	if parseErr != nil || parsed.TenantID != scope.TenantID || parsed.ObjectID != objectID ||
		object.TenantID != scope.TenantID {
		return Object{}, ErrAccessDenied
	}
	if object.State != "upload_pending" || object.ScanStatus != "pending" {
		return Object{}, ErrInvalidState
	}
	if object.SizeBytes < 1 || object.SizeBytes > lifecycle.maxBytes ||
		!allowedUploadBucket(object.Bucket) || !ValidMediaObjectMetadata(object.Bucket, parsed.Category, object.DeclaredMIME, object.DetectedMIME) || zeroContentHash(object.ContentHash) {
		return Object{}, ErrInvalidRequest
	}
	inspection, err := lifecycle.inspector.InspectUploaded(ctx, object)
	if err != nil {
		return Object{}, errors.Join(ErrInspectionFailed, err)
	}
	if !validInspection(object, inspection, lifecycle.maxBytes) {
		return Object{}, ErrInspectionFailed
	}
	quarantined, err := lifecycle.repository.MarkQuarantined(ctx, scope, objectID, inspection)
	if err != nil {
		return Object{}, err
	}
	if quarantined.ID != objectID || quarantined.TenantID != scope.TenantID ||
		quarantined.Key != object.Key || quarantined.State != "quarantined" ||
		quarantined.ScanStatus != "pending" ||
		quarantined.DetectedMIME != inspection.DetectedMIME {
		return Object{}, ErrObjectUnavailable
	}
	return quarantined, nil
}

func validLifecycleScope(scope LifecycleScope) bool {
	return uuidPattern.MatchString(scope.DeploymentID) &&
		uuidPattern.MatchString(scope.TenantID) &&
		uuidPattern.MatchString(scope.ActorID) &&
		uuidPattern.MatchString(scope.RequestID)
}

func validCreateUpload(input CreateUpload, maxBytes int64) bool {
	if !uuidPattern.MatchString(input.ID) || !categoryPattern.MatchString(input.Category) ||
		!allowedUploadBucket(input.Bucket) || !ValidBucketCategory(input.Bucket, input.Category) || input.SizeBytes < 1 || input.SizeBytes > maxBytes ||
		zeroContentHash(input.ContentHash) {
		return false
	}
	normalized, ok := normalizeAllowedMIME(input.Bucket, input.Category, input.DeclaredMIME)
	return ok && normalized == input.DeclaredMIME
}

func validateCreatedObject(created Object, scope LifecycleScope, input CreateUpload) error {
	key, err := BuildKey(scope.TenantID, input.Category, input.ID)
	if err != nil || created.ID != input.ID || created.TenantID != scope.TenantID ||
		created.Bucket != input.Bucket || created.Key != key ||
		created.State != "upload_pending" || created.ScanStatus != "pending" ||
		created.DeclaredMIME != input.DeclaredMIME || created.DetectedMIME != "" ||
		created.SizeBytes != input.SizeBytes ||
		subtle.ConstantTimeCompare(created.ContentHash[:], input.ContentHash[:]) != 1 {
		return ErrObjectUnavailable
	}
	return nil
}

func validInspection(object Object, inspection UploadInspection, maxBytes int64) bool {
	parsed, parseErr := ParseKey(object.Key)
	if parseErr != nil {
		return false
	}
	normalized, ok := normalizeAllowedMIME(object.Bucket, parsed.Category, inspection.DetectedMIME)
	return ok && normalized == inspection.DetectedMIME && normalized == object.DeclaredMIME &&
		inspection.SizeBytes == object.SizeBytes && inspection.SizeBytes >= 1 &&
		inspection.SizeBytes <= maxBytes &&
		subtle.ConstantTimeCompare(inspection.ContentHash[:], object.ContentHash[:]) == 1
}

func normalizeAllowedMIME(bucket, category, value string) (string, bool) {
	if bucket == MediaAssetsBucket || category == MediaAssetCategory {
		if !ValidBucketCategory(bucket, category) {
			return "", false
		}
		return NormalizeMediaAssetMIME(value)
	}
	if value == "" || strings.TrimSpace(value) != value ||
		strings.ContainsAny(value, "\x00\r\n") || len(value) > 255 {
		return "", false
	}
	mediaType, parameters, err := mime.ParseMediaType(strings.ToLower(value))
	if err != nil || len(parameters) != 0 {
		return "", false
	}
	_, ok := allowedMIMEs[mediaType]
	return mediaType, ok
}

func allowedUploadBucket(value string) bool {
	switch value {
	case "tenant-documents", "imports-quarantine", "branding", MediaAssetsBucket:
		return true
	default:
		return false
	}
}

func zeroContentHash(value [32]byte) bool {
	var zero [32]byte
	return value == zero
}
