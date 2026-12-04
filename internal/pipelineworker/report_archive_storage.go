package pipelineworker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/kosmazlabs/smsforge/internal/archive"
	"github.com/kosmazlabs/smsforge/internal/objectstore/s3"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/reporting"
)

const maxS3UploadResponseBytes = 8 << 10

type localS3Artifacts struct {
	client   *s3.Client
	endpoint string
	now      func() time.Time
}

func newLocalS3Artifacts(
	loaded config.Config,
	lookup config.LookupEnv,
	now func() time.Time,
) (*localS3Artifacts, error) {
	if !loaded.AllowsLocalFixtures() || lookup == nil || now == nil {
		return nil, ErrReportArchiveSecurityPorts
	}
	accessKey, accessOK := lookup("S3_ACCESS_KEY_ID")
	secretKey, secretOK := lookup("S3_SECRET_ACCESS_KEY")
	if !accessOK || !secretOK || strings.TrimSpace(accessKey) == "" || secretKey == "" {
		return nil, ErrReportArchiveSecurityPorts
	}
	endpoint, err := url.Parse(loaded.S3Endpoint)
	if err != nil || endpoint.Scheme != "http" || endpoint.Hostname() == "" ||
		endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return nil, ErrReportArchiveSecurityPorts
	}
	sessionToken, _ := lookup("S3_SESSION_TOKEN")
	client, err := s3.New(s3.Config{
		Endpoint: loaded.S3Endpoint, Region: loaded.S3Region,
		AccessKeyID: strings.TrimSpace(accessKey), SecretAccessKey: secretKey,
		SessionToken: sessionToken, AllowedHosts: []string{endpoint.Hostname()},
		PathStyle: true, Production: false, AllowPrivateIPs: true,
		HTTPTimeout: 30 * time.Second,
	})
	if err != nil {
		return nil, ErrReportArchiveSecurityPorts
	}
	return &localS3Artifacts{client: client, endpoint: loaded.S3Endpoint, now: now}, nil
}

func (store *localS3Artifacts) Put(
	ctx context.Context,
	artifact reporting.GeneratedArtifact,
) (reporting.StoredArtifact, error) {
	if store == nil || store.client == nil || ctx == nil || ctx.Err() != nil ||
		artifact.Bucket != "exports" || artifact.Category != "report-export" ||
		artifact.RetentionUntil.IsZero() == false || artifact.LegalHold ||
		len(artifact.Body) < 1 || len(artifact.Body) > 64<<20 ||
		sha256.Sum256(artifact.Body) != artifact.ContentHash {
		return reporting.StoredArtifact{}, ErrReportArchiveConfig
	}
	now := store.now().UTC().Truncate(time.Second)
	signed, err := store.client.Presign(ctx, s3.Request{
		TenantID: artifact.TenantID, Category: artifact.Category,
		ObjectID: artifact.ObjectID, Bucket: artifact.Bucket, Operation: s3.UploadObject,
		ExpiresAt: now.Add(5 * time.Minute), ContentLength: int64(len(artifact.Body)),
		ContentType:    artifact.ContentType,
		ChecksumSHA256: hex.EncodeToString(artifact.ContentHash[:]),
	})
	if err != nil {
		return reporting.StoredArtifact{}, ErrReportArchiveSecurityPorts
	}
	version, err := store.upload(ctx, signed, artifact.Body, false)
	if err != nil {
		return reporting.StoredArtifact{}, err
	}
	metadata := json.RawMessage(`{"mode":"local_fixture","transport":"minio","encrypted":false}`)
	return reporting.StoredArtifact{
		ObjectID: artifact.ObjectID, ContentHash: artifact.ContentHash,
		SizeBytes: int64(len(artifact.Body)), ContentType: artifact.ContentType,
		EncryptionMetadata: metadata, VersionTokenHash: version,
	}, nil
}

func (store *localS3Artifacts) PutWORM(
	ctx context.Context,
	artifact archive.WORMArtifact,
) (archive.WORMProof, error) {
	if store == nil || store.client == nil || ctx == nil || ctx.Err() != nil ||
		artifact.ContentType != "application/json" || !artifact.LegalHold ||
		artifact.RetentionUntil.IsZero() || artifact.RetentionUntil.Nanosecond() != 0 ||
		len(artifact.Body) < 1 || len(artifact.Body) > 16<<20 ||
		sha256.Sum256(artifact.Body) != artifact.ContentHash ||
		len(artifact.EncryptionMetadata) == 0 || len(artifact.EncryptionMetadata) > 2048 ||
		!json.Valid(artifact.EncryptionMetadata) {
		return archive.WORMProof{}, ErrReportArchiveConfig
	}
	now := store.now().UTC().Truncate(time.Second)
	if !artifact.RetentionUntil.After(now.AddDate(3, 0, 0)) {
		return archive.WORMProof{}, ErrReportArchiveConfig
	}
	signed, err := store.client.Presign(ctx, s3.Request{
		TenantID: artifact.TenantID, Category: "audit-manifest",
		ObjectID: artifact.ObjectID, Bucket: "audit-evidence", Operation: s3.UploadObject,
		ExpiresAt: now.Add(5 * time.Minute), ContentLength: int64(len(artifact.Body)),
		ContentType:           artifact.ContentType,
		ChecksumSHA256:        hex.EncodeToString(artifact.ContentHash[:]),
		ChecksumAlgorithm:     "SHA256",
		ObjectLockMode:        "COMPLIANCE",
		ObjectLockRetainUntil: artifact.RetentionUntil.UTC(),
		ObjectLockLegalHold:   "ON",
	})
	if err != nil {
		return archive.WORMProof{}, ErrReportArchiveSecurityPorts
	}
	version, err := store.upload(ctx, signed, artifact.Body, true)
	if err != nil {
		return archive.WORMProof{}, err
	}
	return archive.WORMProof{
		ObjectID: artifact.ObjectID, ContentHash: artifact.ContentHash,
		SizeBytes: int64(len(artifact.Body)), ContentType: artifact.ContentType,
		RetentionUntil: artifact.RetentionUntil.UTC(), LegalHold: true,
		ObjectLockMode: "COMPLIANCE", VersionTokenHash: version,
		EncryptionMetadata: append(json.RawMessage(nil), artifact.EncryptionMetadata...),
		KMSProtected:       false,
	}, nil
}

func (store *localS3Artifacts) upload(
	ctx context.Context,
	signed s3.SignedRequest,
	body []byte,
	requireVersion bool,
) ([sha256.Size]byte, error) {
	if store == nil || store.client == nil || signed.Method != http.MethodPut || signed.URL == "" ||
		len(body) == 0 || signed.Headers.Get("Content-Length") == "" ||
		signed.Headers.Get("X-Amz-Checksum-Sha256") == "" {
		return [sha256.Size]byte{}, ErrReportArchiveSecurityPorts
	}
	request, err := http.NewRequestWithContext(ctx, signed.Method, signed.URL, bytes.NewReader(body))
	if err != nil {
		return [sha256.Size]byte{}, ErrReportArchiveSecurityPorts
	}
	request.Header = signed.Headers.Clone()
	request.ContentLength = int64(len(body))
	response, err := store.client.HTTPClient().Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return [sha256.Size]byte{}, ctx.Err()
		}
		return [sha256.Size]byte{}, ErrReportArchiveSecurityPorts
	}
	defer response.Body.Close()
	copied, copyErr := io.CopyN(io.Discard, response.Body, maxS3UploadResponseBytes+1)
	if copyErr != nil && !errors.Is(copyErr, io.EOF) {
		return [sha256.Size]byte{}, ErrReportArchiveSecurityPorts
	}
	if copied > maxS3UploadResponseBytes || response.StatusCode < 200 || response.StatusCode > 299 {
		return [sha256.Size]byte{}, ErrReportArchiveSecurityPorts
	}
	versionValue := strings.TrimSpace(response.Header.Get("X-Amz-Version-Id"))
	if strings.ContainsAny(versionValue, "\x00\r\n") || len(versionValue) > 1024 ||
		(requireVersion && versionValue == "") {
		return [sha256.Size]byte{}, ErrReportArchiveSecurityPorts
	}
	if versionValue == "" {
		return [sha256.Size]byte{}, nil
	}
	return sha256.Sum256([]byte(versionValue)), nil
}

func (store *localS3Artifacts) Ping(ctx context.Context) error {
	if store == nil || store.client == nil || store.endpoint == "" || ctx == nil || ctx.Err() != nil {
		return ErrReportArchiveSecurityPorts
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, store.endpoint, nil)
	if err != nil {
		return ErrReportArchiveSecurityPorts
	}
	response, err := store.client.HTTPClient().Do(request)
	if err != nil {
		return ErrReportArchiveSecurityPorts
	}
	defer response.Body.Close()
	if response.StatusCode >= 500 {
		return ErrReportArchiveSecurityPorts
	}
	return nil
}

func (store *localS3Artifacts) Close() {
	if store != nil && store.client != nil {
		store.client.Close()
		store.client = nil
	}
}

var _ reporting.ArtifactStore = (*localS3Artifacts)(nil)
var _ archive.WORMStore = (*localS3Artifacts)(nil)
