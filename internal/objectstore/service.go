package objectstore

import (
	"context"
	"crypto/sha256"
	"errors"
	"mime"
	"net/http"
	"strings"
	"time"
)

const MaxSignedURLTTL = 15 * time.Minute

var (
	ErrAccessDenied      = errors.New("objectstore: access denied")
	ErrObjectUnavailable = errors.New("objectstore: object unavailable")
	ErrInvalidRequest    = errors.New("objectstore: invalid request")
	ErrAuditUnavailable  = errors.New("objectstore: authorization evidence unavailable")
	ErrScanRequired      = errors.New("objectstore: clean malware scan required")
	ErrMIMERejected      = errors.New("objectstore: mime rejected")
	ErrSizeRejected      = errors.New("objectstore: size rejected")
)

type Operation string

const (
	OperationUpload   Operation = "upload"
	OperationDownload Operation = "download"
)

type ActorType string

const (
	ActorUser           ActorType = "user"
	ActorServiceAccount ActorType = "service_account"
	ActorOperator       ActorType = "operator"
)

type Object struct {
	ID           string
	TenantID     string
	Bucket       string
	Key          string
	State        string
	ScanStatus   string
	DeclaredMIME string
	DetectedMIME string
	SizeBytes    int64
	ContentHash  [32]byte
}

type Repository interface {
	Lookup(context.Context, string, string) (Object, error)
}

type SignRequest struct {
	TenantID string
	Key      string
	Op       Operation
	Expires  time.Time
}

type SignedURL struct {
	URL       string
	ExpiresAt time.Time
}

type Signer interface {
	Sign(context.Context, SignRequest) (SignedURL, error)
}

type AccessRequest struct {
	TenantID  string
	Key       string
	Operation Operation
	ActorType ActorType
	ActorID   string
	Reason    string
	RequestID string
	TTL       time.Duration
}

type AccessEvidence struct {
	TenantID  string
	ObjectID  string
	KeyHash   [32]byte
	Operation Operation
	ActorType ActorType
	ActorID   string
	Reason    string
	RequestID string
	Outcome   string
	ExpiresAt time.Time
}

type EvidenceRecorder interface {
	Record(context.Context, AccessEvidence) error
}

type Authorizer struct {
	Repository Repository
	Signer     Signer
	Evidence   EvidenceRecorder
	Now        func() time.Time
}

func (a Authorizer) Issue(ctx context.Context, request AccessRequest) (SignedURL, error) {
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	keyHash := sha256.Sum256([]byte(request.Key))
	evidence := AccessEvidence{
		TenantID: request.TenantID, KeyHash: keyHash, Operation: request.Operation,
		ActorType: request.ActorType, ActorID: request.ActorID, Reason: request.Reason,
		RequestID: request.RequestID, Outcome: "denied",
	}
	deny := func(err error) (SignedURL, error) {
		if a.Evidence == nil || a.Evidence.Record(ctx, evidence) != nil {
			return SignedURL{}, ErrAuditUnavailable
		}
		return SignedURL{}, err
	}
	if a.Repository == nil || a.Signer == nil || a.Evidence == nil || request.TenantID == "" ||
		request.ActorID == "" || request.Reason == "" || request.RequestID == "" ||
		request.TTL <= 0 || request.TTL > MaxSignedURLTTL ||
		(request.ActorType != ActorUser && request.ActorType != ActorServiceAccount &&
			request.ActorType != ActorOperator) ||
		(request.Operation != OperationUpload && request.Operation != OperationDownload) {
		return deny(ErrInvalidRequest)
	}
	key, err := ParseKey(request.Key)
	if err != nil || key.TenantID != request.TenantID {
		return deny(ErrTenantMismatch)
	}
	object, err := a.Repository.Lookup(ctx, request.TenantID, request.Key)
	if err != nil || object.ID != key.ObjectID || object.TenantID != request.TenantID ||
		object.Key != request.Key ||
		!ValidMediaObjectMetadata(object.Bucket, key.Category, object.DeclaredMIME, object.DetectedMIME) {
		return deny(ErrAccessDenied)
	}
	// The object identifier is evidence only after a tenant-bound repository
	// lookup has proved that it belongs to the canonical requested key. Raw
	// keys and signed URLs never enter the evidence record.
	evidence.ObjectID = object.ID
	if request.ActorType == ActorUser &&
		(object.Bucket == "kep-evidence" || object.Bucket == "audit-evidence") {
		return deny(ErrAccessDenied)
	}
	switch request.Operation {
	case OperationUpload:
		if object.State != "upload_pending" {
			return deny(ErrObjectUnavailable)
		}
	case OperationDownload:
		if object.State != "available" || object.ScanStatus != "clean" {
			return deny(ErrObjectUnavailable)
		}
	}
	expires := now().UTC().Add(request.TTL)
	evidence.Outcome, evidence.ExpiresAt = "allowed", expires
	if err := a.Evidence.Record(ctx, evidence); err != nil {
		return SignedURL{}, ErrAuditUnavailable
	}
	signed, err := a.Signer.Sign(ctx, SignRequest{
		TenantID: request.TenantID, Key: request.Key, Op: request.Operation, Expires: expires,
	})
	if err != nil || signed.URL == "" || !signed.ExpiresAt.Equal(expires) {
		return SignedURL{}, ErrAccessDenied
	}
	return signed, nil
}

var allowedBuckets = map[string]struct{}{
	"tenant-documents": {}, "imports-quarantine": {}, "exports": {},
	"kep-evidence": {}, "audit-evidence": {}, "branding": {}, "media-assets": {},
}

var allowedMIMEs = map[string]struct{}{
	"application/pdf": {},
	"text/plain":      {},
	"text/csv":        {},
	"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": {},
	"image/png":  {},
	"image/jpeg": {},
}

func ValidateMetadata(object Object, maxBytes int64) error {
	if _, ok := allowedBuckets[object.Bucket]; !ok || object.SizeBytes < 0 || maxBytes <= 0 {
		return ErrInvalidRequest
	}
	category := ""
	if object.Key != "" {
		key, err := ParseKey(object.Key)
		if err != nil || key.TenantID != object.TenantID || key.ObjectID != object.ID ||
			!ValidBucketCategory(object.Bucket, key.Category) {
			return ErrInvalidRequest
		}
		category = key.Category
	} else if object.Bucket == MediaAssetsBucket {
		return ErrInvalidRequest
	}
	if object.SizeBytes > maxBytes {
		return ErrSizeRejected
	}
	mediaType, _, err := mime.ParseMediaType(strings.ToLower(object.DetectedMIME))
	if err != nil {
		return ErrMIMERejected
	}
	if object.Bucket == MediaAssetsBucket {
		if normalized, ok := NormalizeMediaAssetMIME(object.DetectedMIME); !ok ||
			normalized != mediaType ||
			!ValidMediaObjectMetadata(object.Bucket, category, object.DeclaredMIME, object.DetectedMIME) {
			return ErrMIMERejected
		}
	} else if _, ok := allowedMIMEs[mediaType]; !ok {
		return ErrMIMERejected
	}
	if object.DeclaredMIME != "" {
		declaredType, _, declaredErr := mime.ParseMediaType(strings.ToLower(object.DeclaredMIME))
		if declaredErr != nil || declaredType != mediaType {
			return ErrMIMERejected
		}
	}
	if object.ScanStatus != "clean" {
		return ErrScanRequired
	}
	return nil
}

func DetectMIME(sample []byte) string {
	if len(sample) > 512 {
		sample = sample[:512]
	}
	return strings.ToLower(http.DetectContentType(sample))
}

type ScanResult struct {
	Status           string
	Engine           string
	EngineVersion    string
	SignatureVersion string
	ResultCode       string
}

type MalwareScanner interface {
	Scan(context.Context, Object) (ScanResult, error)
}
