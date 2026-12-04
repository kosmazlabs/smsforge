package s3

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/kosmazlabs/smsforge/internal/objectstore"
)

const inspectionURLTTL = time.Minute

var ErrUploadInspection = errors.New("s3: upload inspection failed")

// InspectUploaded proves that the canonical object currently stored in S3 has
// the exact metadata registered before upload. It performs a signed HEAD and a
// bounded range GET; it never follows a caller URL or accepts a caller key.
func (client *Client) InspectUploaded(
	ctx context.Context,
	object objectstore.Object,
) (objectstore.UploadInspection, error) {
	if client == nil || client.endpoint == nil || client.httpClient == nil ||
		ctx == nil || ctx.Err() != nil || !validPendingObject(object) {
		return objectstore.UploadInspection{}, ErrUploadInspection
	}
	parsed, err := objectstore.ParseKey(object.Key)
	if err != nil || parsed.TenantID != object.TenantID || parsed.ObjectID != object.ID {
		return objectstore.UploadInspection{}, ErrUploadInspection
	}
	now := client.now().UTC().Truncate(time.Second)
	common := Request{
		TenantID: object.TenantID, Category: parsed.Category, ObjectID: parsed.ObjectID,
		Bucket: object.Bucket, ExpiresAt: now.Add(inspectionURLTTL),
	}

	headRequest := common
	headRequest.Operation = InspectObject
	head, err := client.Presign(ctx, headRequest)
	if err != nil || head.Method != http.MethodHead {
		return objectstore.UploadInspection{}, ErrUploadInspection
	}
	response, err := client.execute(ctx, head, nil)
	if err != nil {
		return objectstore.UploadInspection{}, err
	}
	if !validIdentityResponse(response) || response.StatusCode != http.StatusOK ||
		response.ContentLength != object.SizeBytes ||
		!exactStoredMIMEFor(object.Bucket, parsed.Category, response.Header.Get("Content-Type"), object.DeclaredMIME) ||
		!checksumMatches(response.Header.Get("X-Amz-Checksum-Sha256"), object.ContentHash) {
		_ = response.Body.Close()
		return objectstore.UploadInspection{}, ErrUploadInspection
	}
	if err := response.Body.Close(); err != nil {
		return objectstore.UploadInspection{}, ErrUploadInspection
	}

	getRequest := common
	getRequest.Operation = DownloadObject
	get, err := client.Presign(ctx, getRequest)
	if err != nil || get.Method != http.MethodGet {
		return objectstore.UploadInspection{}, ErrUploadInspection
	}
	sampleLength := object.SizeBytes
	if sampleLength > 512 {
		sampleLength = 512
	}
	headers := get.Headers.Clone()
	headers.Set("Range", "bytes=0-"+strconv.FormatInt(sampleLength-1, 10))
	response, err = client.execute(ctx, get, headers)
	if err != nil {
		return objectstore.UploadInspection{}, err
	}
	defer response.Body.Close()
	if !validIdentityResponse(response) || !validRangeResponse(response, object.SizeBytes, sampleLength) {
		return objectstore.UploadInspection{}, ErrUploadInspection
	}
	sample, err := io.ReadAll(&io.LimitedReader{R: response.Body, N: sampleLength + 1})
	if err != nil || int64(len(sample)) != sampleLength {
		return objectstore.UploadInspection{}, ErrUploadInspection
	}
	detected := classifySample(sample, object.DeclaredMIME)
	if detected == "" || detected != object.DeclaredMIME {
		return objectstore.UploadInspection{}, ErrUploadInspection
	}
	return objectstore.UploadInspection{
		SizeBytes: object.SizeBytes, ContentHash: object.ContentHash, DetectedMIME: detected,
	}, nil
}

func (client *Client) execute(
	ctx context.Context,
	signed SignedRequest,
	override http.Header,
) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, signed.Method, signed.URL, nil)
	if err != nil {
		return nil, ErrUploadInspection
	}
	request.Header = signed.Headers.Clone()
	for name, values := range override {
		request.Header.Del(name)
		for _, value := range values {
			request.Header.Add(name, value)
		}
	}
	request.Header.Set("Accept-Encoding", "identity")
	response, err := client.httpClient.Do(request)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, ErrUploadInspection
	}
	return response, nil
}

func validPendingObject(object objectstore.Object) bool {
	var zero [32]byte
	parsed, err := objectstore.ParseKey(object.Key)
	return err == nil && parsed.TenantID == object.TenantID && parsed.ObjectID == object.ID &&
		objectstore.ValidMediaObjectMetadata(object.Bucket, parsed.Category, object.DeclaredMIME, "") &&
		object.ID != "" && object.TenantID != "" && object.Key != "" &&
		allowedBucket(object.Bucket) && object.State == "upload_pending" &&
		object.ScanStatus == "pending" && object.SizeBytes > 0 &&
		object.ContentHash != zero && exactStoredMIMEFor(object.Bucket, parsed.Category, object.DeclaredMIME, object.DeclaredMIME)
}

func validIdentityResponse(response *http.Response) bool {
	return response != nil && response.Body != nil && !response.Uncompressed &&
		response.Header.Get("Content-Encoding") == ""
}

func checksumMatches(raw string, expected [32]byte) bool {
	if raw == "" || strings.TrimSpace(raw) != raw || len(raw) > 128 {
		return false
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(raw)
	return err == nil && len(decoded) == len(expected) &&
		subtle.ConstantTimeCompare(decoded, expected[:]) == 1
}

func exactStoredMIMEFor(bucket, category, raw, expected string) bool {
	if bucket == objectstore.MediaAssetsBucket || category == objectstore.MediaAssetCategory {
		if raw != expected || !objectstore.ValidBucketCategory(bucket, category) {
			return false
		}
		normalized, ok := objectstore.NormalizeMediaAssetMIME(raw)
		return ok && normalized == raw
	}
	return exactStoredMIME(raw, expected)
}

func mediaContainerSample(sample []byte, detected, declared string) bool {
	switch declared {
	case "audio/wav":
		return (detected == "audio/wave" || detected == "audio/x-wav") &&
			len(sample) >= 12 && bytes.Equal(sample[:4], []byte("RIFF")) &&
			bytes.Equal(sample[8:12], []byte("WAVE"))
	case "audio/mp4":
		return detected == "video/mp4" && len(sample) >= 12 &&
			bytes.Equal(sample[4:8], []byte("ftyp"))
	case "audio/ogg":
		return detected == "application/ogg" && len(sample) >= 4 &&
			bytes.Equal(sample[:4], []byte("OggS")) &&
			(bytes.Contains(sample, []byte("OpusHead")) ||
				bytes.Contains(sample, append([]byte{1}, []byte("vorbis")...)))
	default:
		return false
	}
}

func exactStoredMIME(raw, expected string) bool {
	if raw == "" || raw != strings.ToLower(raw) || raw != expected || len(raw) > 255 ||
		strings.ContainsAny(raw, "\x00\r\n") {
		return false
	}
	mediaType, parameters, err := mime.ParseMediaType(raw)
	if err != nil || len(parameters) != 0 || mediaType != raw {
		return false
	}
	switch mediaType {
	case "application/pdf", "text/plain", "text/csv",
		"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
		"image/png", "image/jpeg":
		return true
	default:
		return false
	}
}

func validRangeResponse(response *http.Response, total, sample int64) bool {
	if response.ContentLength != sample {
		return false
	}
	if total <= 512 {
		if response.StatusCode == http.StatusOK {
			return response.Header.Get("Content-Range") == ""
		}
	} else if response.StatusCode != http.StatusPartialContent {
		return false
	}
	want := "bytes 0-" + strconv.FormatInt(sample-1, 10) + "/" + strconv.FormatInt(total, 10)
	return response.StatusCode == http.StatusPartialContent && response.Header.Get("Content-Range") == want
}

func classifySample(sample []byte, declared string) string {
	detected := objectstore.DetectMIME(sample)
	if detected == declared {
		return declared
	}
	if mediaContainerSample(sample, detected, declared) {
		return declared
	}
	switch declared {
	case "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":
		if len(sample) >= 4 && bytes.Equal(sample[:4], []byte{'P', 'K', 3, 4}) {
			return declared
		}
	case "text/csv":
		if (detected == "text/plain; charset=utf-8" || detected == "text/plain; charset=us-ascii") &&
			looksLikeCSV(sample) {
			return declared
		}
	case "text/plain":
		if detected == "text/plain; charset=utf-8" || detected == "text/plain; charset=us-ascii" {
			return declared
		}
	}
	return ""
}

func looksLikeCSV(sample []byte) bool {
	if len(sample) == 0 || bytes.IndexByte(sample, 0) >= 0 {
		return false
	}
	lines := bytes.Split(sample, []byte{'\n'})
	for _, line := range lines {
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if len(line) == 0 {
			continue
		}
		if bytes.Count(line, []byte{','}) > 0 || bytes.Count(line, []byte{';'}) > 0 ||
			bytes.Count(line, []byte{'\t'}) > 0 {
			return true
		}
	}
	return false
}
