package s3

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/kosmazlabs/smsforge/internal/objectstore"
)

// Presigner is the narrow cryptographic boundary used by Authorizer.
type Presigner interface {
	Presign(context.Context, Request) (SignedRequest, error)
}

// AccessRequest deliberately accepts object coordinates, never a URL or raw
// key. The canonical tenant-prefixed key is derived by the server.
type AccessRequest struct {
	TenantID                   string
	Category                   string
	ObjectID                   string
	Bucket                     string
	Operation                  Operation
	ActorType                  objectstore.ActorType
	ActorID                    string
	Reason                     string
	RequestID                  string
	TTL                        time.Duration
	ContentLength              int64
	ContentType                string
	ChecksumSHA256             string
	UploadID                   string
	PartNumber                 int
	ResponseContentType        string
	ResponseContentDisposition string
}

// Authorizer couples metadata/RLS authorization and append-only evidence to
// presigning. A presigner alone is not an authorization decision.
type Authorizer struct {
	Repository objectstore.Repository
	Presigner  Presigner
	Evidence   objectstore.EvidenceRecorder
	Now        func() time.Time
}

func (authorizer Authorizer) Issue(
	ctx context.Context,
	request AccessRequest,
) (SignedRequest, error) {
	now := time.Now
	if authorizer.Now != nil {
		now = authorizer.Now
	}
	key, keyErr := objectstore.BuildKey(request.TenantID, request.Category, request.ObjectID)
	keyHash := sha256.Sum256([]byte(key))
	evidence := objectstore.AccessEvidence{
		TenantID:  request.TenantID,
		KeyHash:   keyHash,
		Operation: evidenceOperation(request.Operation),
		ActorType: request.ActorType,
		ActorID:   request.ActorID,
		Reason:    request.Reason,
		RequestID: request.RequestID,
		Outcome:   "denied",
	}
	deny := func(issue error) (SignedRequest, error) {
		if authorizer.Evidence == nil || authorizer.Evidence.Record(ctx, evidence) != nil {
			return SignedRequest{}, objectstore.ErrAuditUnavailable
		}
		return SignedRequest{}, issue
	}
	if authorizer.Repository == nil || authorizer.Presigner == nil ||
		authorizer.Evidence == nil || keyErr != nil ||
		!objectstore.ValidBucketCategory(request.Bucket, request.Category) ||
		!validOpaqueUUID(request.ActorID) || !validOpaqueUUID(request.RequestID) ||
		!validReason(request.Reason) || request.TTL <= 0 || request.TTL > maxTTL ||
		!validActorType(request.ActorType) || evidence.Operation == "" {
		return deny(objectstore.ErrInvalidRequest)
	}
	if request.Operation == UploadPart || request.Operation == AbortMultipart {
		// These public-v1 operation values are reserved for compatibility. A
		// caller-supplied upload ID is not an authorized multipart session.
		return deny(objectstore.ErrInvalidRequest)
	}
	object, err := authorizer.Repository.Lookup(ctx, request.TenantID, key)
	if err != nil || object.ID != request.ObjectID || object.TenantID != request.TenantID ||
		object.Key != key || object.Bucket != request.Bucket ||
		!objectstore.ValidMediaObjectMetadata(object.Bucket, request.Category, object.DeclaredMIME, object.DetectedMIME) {
		return deny(objectstore.ErrAccessDenied)
	}
	// Bind evidence to an object UUID only after the RLS-backed lookup proves
	// the canonical tenant/key/object relationship. Never persist the raw key.
	evidence.ObjectID = object.ID
	if request.ActorType == objectstore.ActorUser &&
		(request.Bucket == "kep-evidence" || request.Bucket == "audit-evidence") {
		return deny(objectstore.ErrAccessDenied)
	}
	switch request.Operation {
	case UploadObject:
		if object.State != "upload_pending" || request.ContentLength != object.SizeBytes ||
			object.DeclaredMIME == "" ||
			!strings.EqualFold(request.ContentType, object.DeclaredMIME) ||
			!hashMatches(object.ContentHash, request.ChecksumSHA256) {
			return deny(objectstore.ErrObjectUnavailable)
		}
	case DownloadObject:
		if object.State != "available" || object.ScanStatus != "clean" {
			return deny(objectstore.ErrObjectUnavailable)
		}
	default:
		return deny(objectstore.ErrInvalidRequest)
	}
	expiresAt := now().UTC().Truncate(time.Second).Add(request.TTL)
	signed, err := authorizer.Presigner.Presign(ctx, Request{
		TenantID:                   request.TenantID,
		Category:                   request.Category,
		ObjectID:                   request.ObjectID,
		Bucket:                     request.Bucket,
		Operation:                  request.Operation,
		ExpiresAt:                  expiresAt,
		ContentLength:              request.ContentLength,
		ContentType:                request.ContentType,
		ChecksumSHA256:             request.ChecksumSHA256,
		UploadID:                   request.UploadID,
		PartNumber:                 request.PartNumber,
		ResponseContentType:        request.ResponseContentType,
		ResponseContentDisposition: request.ResponseContentDisposition,
	})
	if err != nil || signed.URL == "" || !signed.ExpiresAt.Equal(expiresAt) {
		return deny(objectstore.ErrAccessDenied)
	}
	evidence.Outcome = "allowed"
	evidence.ExpiresAt = expiresAt
	if err := authorizer.Evidence.Record(ctx, evidence); err != nil {
		return SignedRequest{}, objectstore.ErrAuditUnavailable
	}
	return signed, nil
}

func evidenceOperation(operation Operation) objectstore.Operation {
	switch operation {
	case UploadObject, UploadPart, AbortMultipart:
		return objectstore.OperationUpload
	case DownloadObject:
		return objectstore.OperationDownload
	default:
		return ""
	}
}

func validActorType(actorType objectstore.ActorType) bool {
	return actorType == objectstore.ActorUser ||
		actorType == objectstore.ActorServiceAccount ||
		actorType == objectstore.ActorOperator
}

func validReason(reason string) bool {
	if len(reason) < 2 || len(reason) > 63 {
		return false
	}
	for _, character := range reason {
		if (character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9') ||
			character == '_' {
			continue
		}
		return false
	}
	return true
}

func hashMatches(expected [32]byte, actual string) bool {
	var zero [32]byte
	return expected != zero &&
		strings.EqualFold(hex.EncodeToString(expected[:]), actual)
}

func validOpaqueUUID(value string) bool {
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
