package s3

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/kosmazlabs/smsforge/internal/objectstore"
)

const sourceURLTTL = time.Minute

var (
	ErrInvalidSourceObject = errors.New("s3: invalid source object")
	ErrSourceUnavailable   = errors.New("s3: object source unavailable")
)

// Open fetches the exact, trusted object metadata supplied by the scan queue.
// The URL and key are always derived locally; callers cannot supply either.
// A Client therefore also satisfies clamav.ContentSource without coupling the
// S3 package to the malware scanner implementation.
func (client *Client) Open(ctx context.Context, object objectstore.Object) (io.ReadCloser, error) {
	if client == nil || client.endpoint == nil || client.httpClient == nil || ctx == nil {
		return nil, ErrInvalidConfig
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key, err := objectstore.ParseKey(object.Key)
	if err != nil || key.TenantID != object.TenantID || key.ObjectID != object.ID ||
		object.State != "quarantined" || object.ScanStatus != "pending" ||
		object.SizeBytes < 0 || !allowedBucket(object.Bucket) ||
		!objectstore.ValidMediaObjectMetadata(object.Bucket, key.Category, object.DeclaredMIME, object.DetectedMIME) || zeroDigest(object.ContentHash) {
		return nil, ErrInvalidSourceObject
	}

	now := client.now().UTC().Truncate(time.Second)
	signed, err := client.Presign(ctx, Request{
		TenantID:  object.TenantID,
		Category:  key.Category,
		ObjectID:  key.ObjectID,
		Bucket:    object.Bucket,
		Operation: DownloadObject,
		ExpiresAt: now.Add(sourceURLTTL),
	})
	if err != nil || signed.Method != http.MethodGet || signed.URL == "" {
		return nil, ErrSourceUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, signed.Method, signed.URL, nil)
	if err != nil {
		return nil, ErrSourceUnavailable
	}
	request.Header = signed.Headers.Clone()
	request.Header.Set("Accept-Encoding", "identity")
	response, err := client.httpClient.Do(request)
	if err != nil {
		if contextErr := ctx.Err(); contextErr != nil {
			return nil, contextErr
		}
		return nil, ErrSourceUnavailable
	}
	if response.StatusCode != http.StatusOK || response.ContentLength != object.SizeBytes ||
		response.Uncompressed || response.Header.Get("Content-Encoding") != "" {
		_ = response.Body.Close()
		return nil, ErrSourceUnavailable
	}
	return &boundedObjectBody{
		reader: &io.LimitedReader{R: response.Body, N: object.SizeBytes + 1},
		body:   response.Body,
	}, nil
}

// OpenAvailable fetches one canonical, malware-clean contact import object.
// It is intentionally separate from Open: scan workers may read only
// quarantined/pending objects, while import parsers may read only
// available/clean objects. The caller cannot provide a URL or raw key.
func (client *Client) OpenAvailable(
	ctx context.Context,
	object objectstore.Object,
) (io.ReadCloser, error) {
	if client == nil || client.endpoint == nil || client.httpClient == nil || ctx == nil {
		return nil, ErrInvalidConfig
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key, err := objectstore.ParseKey(object.Key)
	if err != nil || key.TenantID != object.TenantID || key.ObjectID != object.ID ||
		key.Category != "imports" || object.Bucket != "imports-quarantine" ||
		object.State != "available" || object.ScanStatus != "clean" ||
		object.SizeBytes < 1 || zeroDigest(object.ContentHash) ||
		!validImportMIME(object.DeclaredMIME) ||
		object.DeclaredMIME != object.DetectedMIME {
		return nil, ErrInvalidSourceObject
	}

	now := client.now().UTC().Truncate(time.Second)
	signed, err := client.Presign(ctx, Request{
		TenantID:  object.TenantID,
		Category:  key.Category,
		ObjectID:  key.ObjectID,
		Bucket:    object.Bucket,
		Operation: DownloadObject,
		ExpiresAt: now.Add(sourceURLTTL),
	})
	if err != nil || signed.Method != http.MethodGet || signed.URL == "" {
		return nil, ErrSourceUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, signed.Method, signed.URL, nil)
	if err != nil {
		return nil, ErrSourceUnavailable
	}
	request.Header = signed.Headers.Clone()
	request.Header.Set("Accept-Encoding", "identity")
	response, err := client.httpClient.Do(request)
	if err != nil {
		if contextErr := ctx.Err(); contextErr != nil {
			return nil, contextErr
		}
		return nil, ErrSourceUnavailable
	}
	if response.StatusCode != http.StatusOK || response.ContentLength != object.SizeBytes ||
		response.Uncompressed || response.Header.Get("Content-Encoding") != "" ||
		response.Header.Get("Content-Type") != object.DetectedMIME {
		_ = response.Body.Close()
		return nil, ErrSourceUnavailable
	}
	return &boundedObjectBody{
		reader: &io.LimitedReader{R: response.Body, N: object.SizeBytes + 1},
		body:   response.Body,
	}, nil
}

// OpenAvailableMedia fetches only the canonical media-assets object bound by
// an immutable MediaSourcePolicy. It is a transport port for
// objectstore.VerifiedMediaSource, not a downstream playback byte source: the
// caller must still spool and verify the complete body before use.
func (client *Client) OpenAvailableMedia(
	ctx context.Context,
	object objectstore.Object,
	policy objectstore.MediaSourcePolicy,
) (io.ReadCloser, error) {
	if client == nil || client.endpoint == nil || client.httpClient == nil || ctx == nil {
		return nil, ErrInvalidConfig
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := objectstore.ValidateAvailableMediaObject(object, policy); err != nil {
		return nil, ErrInvalidSourceObject
	}
	key, err := objectstore.ParseKey(object.Key)
	if err != nil {
		return nil, ErrInvalidSourceObject
	}

	now := client.now().UTC().Truncate(time.Second)
	signed, err := client.Presign(ctx, Request{
		TenantID: object.TenantID, Category: key.Category, ObjectID: key.ObjectID,
		Bucket: object.Bucket, Operation: DownloadObject,
		ExpiresAt: now.Add(sourceURLTTL), ResponseContentType: policy.ExactMIME(),
	})
	if err != nil || signed.Method != http.MethodGet || signed.URL == "" {
		return nil, ErrSourceUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, signed.Method, signed.URL, nil)
	if err != nil {
		return nil, ErrSourceUnavailable
	}
	request.Header = signed.Headers.Clone()
	request.Header.Set("Accept-Encoding", "identity")
	response, err := client.httpClient.Do(request)
	if err != nil {
		if contextErr := ctx.Err(); contextErr != nil {
			return nil, contextErr
		}
		return nil, ErrSourceUnavailable
	}
	if response.StatusCode != http.StatusOK ||
		response.ContentLength != policy.ExpectedSizeBytes() || response.Uncompressed ||
		!absentResponseHeader(response.Header, "Content-Encoding") ||
		!absentResponseHeader(response.Header, "Content-Range") ||
		!exactResponseHeader(response.Header, "Content-Type", policy.ExactMIME()) {
		_ = response.Body.Close()
		return nil, ErrSourceUnavailable
	}
	return &boundedObjectBody{
		reader: &io.LimitedReader{R: response.Body, N: policy.ExpectedSizeBytes() + 1},
		body:   response.Body,
	}, nil
}

func exactResponseHeader(header http.Header, name, expected string) bool {
	values := header.Values(name)
	return len(values) == 1 && values[0] == expected
}

func absentResponseHeader(header http.Header, name string) bool {
	return len(header.Values(name)) == 0
}

// Close releases pooled S3 connections. It is safe to call repeatedly.
func (client *Client) Close() {
	if client == nil || client.httpClient == nil {
		return
	}
	client.httpClient.CloseIdleConnections()
}

type boundedObjectBody struct {
	reader *io.LimitedReader
	body   io.ReadCloser
}

func (body *boundedObjectBody) Read(target []byte) (int, error) {
	if body == nil || body.reader == nil {
		return 0, io.ErrClosedPipe
	}
	return body.reader.Read(target)
}

func (body *boundedObjectBody) Close() error {
	if body == nil || body.body == nil {
		return nil
	}
	return body.body.Close()
}

func zeroDigest(value [32]byte) bool {
	var zero [32]byte
	return value == zero
}

func validImportMIME(value string) bool {
	switch value {
	case "text/csv",
		"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":
		return true
	default:
		return false
	}
}

var _ objectstore.AvailableContentSource = (*Client)(nil)
var _ objectstore.AvailableMediaContentSource = (*Client)(nil)
