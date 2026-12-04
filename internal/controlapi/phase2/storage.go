package phase2

import (
	"encoding/hex"
	"net/http"
	"time"

	"github.com/kosmazlabs/smsforge/internal/objectstore"
	"github.com/kosmazlabs/smsforge/internal/objectstore/s3"
	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

func (handler *Handler) createObjectMetadata(writer http.ResponseWriter, request *http.Request) {
	var input struct {
		Bucket         string `json:"bucket"`
		Category       string `json:"category"`
		ContentLength  int64  `json:"content_length"`
		ContentType    string `json:"content_type"`
		ChecksumSHA256 string `json:"checksum_sha256"`
	}
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	digest, err := decodeStorageChecksum(input.ChecksumSHA256)
	if err != nil || input.ContentLength < 1 || input.ContentLength > handler.maxFileBytes {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	scope, authorized := handler.authorizeTo(writer, request, PermissionStorageWrite)
	if !authorized {
		return
	}
	handler.mutate(writer, request, scope, body, "storage.objects.create", func() (StoredResponse, error) {
		objectID, err := handler.uuids.New()
		if err != nil {
			return StoredResponse{}, err
		}
		created, err := handler.lifecycle.Create(request.Context(), lifecycleScope(scope), objectstore.CreateUpload{
			ID: objectID, Bucket: input.Bucket, Category: input.Category,
			DeclaredMIME: input.ContentType, SizeBytes: input.ContentLength,
			ContentHash: digest,
		})
		if err != nil {
			return StoredResponse{}, err
		}
		return marshalResponse(http.StatusCreated, storageObjectResponse(created))
	})
}

func (handler *Handler) completeObjectUpload(writer http.ResponseWriter, request *http.Request) {
	var input struct{}
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	objectID := request.PathValue("object_id")
	if !validUUID(objectID) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	scope, authorized := handler.authorizeTo(writer, request, PermissionStorageWrite)
	if !authorized {
		return
	}
	handler.mutate(writer, request, scope, body, "storage.objects.complete", func() (StoredResponse, error) {
		completed, err := handler.lifecycle.Complete(request.Context(), lifecycleScope(scope), objectID)
		if err != nil {
			return StoredResponse{}, err
		}
		return marshalResponse(http.StatusAccepted, storageObjectResponse(completed))
	})
}

type objectMetadataResponse struct {
	ID             string `json:"id"`
	Bucket         string `json:"bucket"`
	Category       string `json:"category"`
	ContentLength  int64  `json:"content_length"`
	ContentType    string `json:"content_type"`
	ChecksumSHA256 string `json:"checksum_sha256"`
	State          string `json:"state"`
	ScanStatus     string `json:"scan_status"`
}

func storageObjectResponse(object objectstore.Object) objectMetadataResponse {
	category := ""
	if parsed, err := objectstore.ParseKey(object.Key); err == nil {
		category = parsed.Category
	}
	return objectMetadataResponse{
		ID: object.ID, Bucket: object.Bucket, Category: category,
		ContentLength: object.SizeBytes, ContentType: object.DeclaredMIME,
		ChecksumSHA256: hex.EncodeToString(object.ContentHash[:]),
		State:          object.State, ScanStatus: object.ScanStatus,
	}
}

func lifecycleScope(scope platformpg.Scope) objectstore.LifecycleScope {
	return objectstore.LifecycleScope{
		DeploymentID: scope.DeploymentID, TenantID: scope.TenantID,
		ActorID: scope.ActorID, RequestID: scope.RequestID,
	}
}

func decodeStorageChecksum(value string) ([32]byte, error) {
	var result [32]byte
	if len(value) != 64 {
		return result, ErrInvalidRequest
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || hex.EncodeToString(decoded) != value || len(decoded) != len(result) {
		return result, ErrInvalidRequest
	}
	copy(result[:], decoded)
	var zero [32]byte
	if result == zero {
		return [32]byte{}, ErrInvalidRequest
	}
	return result, nil
}

func (handler *Handler) presignObject(writer http.ResponseWriter, request *http.Request) {
	var input struct {
		Category                   string `json:"category"`
		ObjectID                   string `json:"object_id"`
		Bucket                     string `json:"bucket"`
		Operation                  string `json:"operation"`
		ExpiresInSeconds           int    `json:"expires_in_seconds"`
		ContentLength              int64  `json:"content_length"`
		ContentType                string `json:"content_type"`
		ChecksumSHA256             string `json:"checksum_sha256"`
		UploadID                   string `json:"upload_id"`
		PartNumber                 int    `json:"part_number"`
		ResponseContentType        string `json:"response_content_type"`
		ResponseContentDisposition string `json:"response_content_disposition"`
	}
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	operation, permission, reason, ok := storageOperation(input.Operation)
	if !ok || input.ExpiresInSeconds < 30 || input.ExpiresInSeconds > 900 {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	scope, authorized := handler.authorizeTo(writer, request, permission)
	if !authorized {
		return
	}
	handler.mutate(writer, request, scope, body, "storage.presign."+input.Operation, func() (StoredResponse, error) {
		signed, err := handler.objects.Issue(request.Context(), s3.AccessRequest{
			TenantID: scope.TenantID, Category: input.Category,
			ObjectID: input.ObjectID, Bucket: input.Bucket, Operation: operation,
			ActorType: objectstore.ActorUser, ActorID: scope.ActorID,
			Reason: reason, RequestID: scope.RequestID,
			TTL:           time.Duration(input.ExpiresInSeconds) * time.Second,
			ContentLength: input.ContentLength, ContentType: input.ContentType,
			ChecksumSHA256: input.ChecksumSHA256, UploadID: input.UploadID,
			PartNumber:                 input.PartNumber,
			ResponseContentType:        input.ResponseContentType,
			ResponseContentDisposition: input.ResponseContentDisposition,
		})
		if err != nil {
			return StoredResponse{}, err
		}
		headers := make(map[string]string, len(signed.Headers))
		for name, values := range signed.Headers {
			if len(values) != 1 {
				return StoredResponse{}, ErrInvalidRequest
			}
			headers[name] = values[0]
		}
		return marshalResponse(http.StatusOK, struct {
			Method    string            `json:"method"`
			URL       string            `json:"url"`
			Headers   map[string]string `json:"headers"`
			ExpiresAt time.Time         `json:"expires_at"`
		}{
			Method: signed.Method, URL: signed.URL,
			Headers: headers, ExpiresAt: signed.ExpiresAt,
		})
	})
}

func storageOperation(value string) (s3.Operation, string, string, bool) {
	switch value {
	case "upload":
		return s3.UploadObject, PermissionStorageWrite, "object_upload", true
	case "download":
		return s3.DownloadObject, PermissionStorageRead, "object_download", true
	default:
		return "", "", "", false
	}
}
