package s3

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/objectstore"
)

func TestMediaPresignUsesClosedBucketCategoryAndMIMEProfile(t *testing.T) {
	t.Parallel()
	client := testClient(t)
	base := Request{
		TenantID: tenantA, Category: objectstore.MediaAssetCategory, ObjectID: objectA,
		Bucket: objectstore.MediaAssetsBucket, Operation: UploadObject,
		ExpiresAt: client.now().Add(time.Minute), ContentLength: 64,
		ChecksumSHA256: strings.Repeat("a", 64),
	}
	for _, mimeType := range []string{
		"audio/wav", "audio/mpeg", "audio/mp4", "audio/ogg", "video/mp4", "video/webm",
	} {
		request := base
		request.ContentType = mimeType
		signed, err := client.Presign(context.Background(), request)
		if err != nil {
			t.Errorf("media MIME %s rejected: %v", mimeType, err)
			continue
		}
		parsed, _ := url.Parse(signed.URL)
		wantPath := "/media-assets/" + tenantA + "/media_asset/" + objectA
		if signed.Method != http.MethodPut || parsed.Path != wantPath ||
			signed.Headers.Get("Content-Type") != mimeType {
			t.Errorf("unsafe media signature for %s: %#v", mimeType, signed)
		}
	}

	attacks := []Request{
		func() Request { value := base; value.ContentType = "application/pdf"; return value }(),
		func() Request {
			value := base
			value.Category = "documents"
			value.ContentType = "audio/wav"
			return value
		}(),
		func() Request {
			value := base
			value.Bucket = "tenant-documents"
			value.ContentType = "audio/wav"
			return value
		}(),
		func() Request {
			value := base
			value.TenantID = "../tenant"
			value.ContentType = "audio/wav"
			return value
		}(),
		func() Request {
			value := base
			value.Category = "../media_asset"
			value.ContentType = "audio/wav"
			return value
		}(),
		func() Request { value := base; value.ContentType = "audio/wav; codecs=pcm"; return value }(),
		{
			TenantID: tenantA, Category: "documents", ObjectID: objectA,
			Bucket: "tenant-documents", Operation: UploadObject,
			ExpiresAt: client.now().Add(time.Minute), ContentLength: 64,
			ContentType: "audio/wav", ChecksumSHA256: strings.Repeat("a", 64),
		},
	}
	for index, attack := range attacks {
		if _, err := client.Presign(context.Background(), attack); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("media presign attack %d accepted: %v", index, err)
		}
	}
}

func TestMediaDownloadRequiresCleanScanAndExactBinding(t *testing.T) {
	t.Parallel()
	key, _ := objectstore.BuildKey(authorizationTenantA, objectstore.MediaAssetCategory, authorizationObject)
	request := AccessRequest{
		TenantID: authorizationTenantA, Category: objectstore.MediaAssetCategory,
		ObjectID: authorizationObject, Bucket: objectstore.MediaAssetsBucket,
		Operation: DownloadObject, ActorType: objectstore.ActorServiceAccount,
		ActorID: authorizationActor, Reason: "media_playback_fetch",
		RequestID: authorizationRequest, TTL: time.Minute,
	}
	for _, test := range []struct {
		name, state, scan string
		category          string
		wantOK            bool
	}{
		{name: "clean", state: "available", scan: "clean", category: objectstore.MediaAssetCategory, wantOK: true},
		{name: "pending scan", state: "available", scan: "pending", category: objectstore.MediaAssetCategory},
		{name: "quarantined", state: "quarantined", scan: "pending", category: objectstore.MediaAssetCategory},
		{name: "category swap", state: "available", scan: "clean", category: "documents"},
	} {
		t.Run(test.name, func(t *testing.T) {
			objectKey := key
			if test.category != objectstore.MediaAssetCategory {
				objectKey, _ = objectstore.BuildKey(authorizationTenantA, test.category, authorizationObject)
			}
			repository, err := objectstore.NewFakeRepository(core.EnvironmentTest, objectstore.Object{
				ID: authorizationObject, TenantID: authorizationTenantA,
				Bucket: objectstore.MediaAssetsBucket, Key: objectKey,
				State: test.state, ScanStatus: test.scan,
				DeclaredMIME: "audio/mpeg", DetectedMIME: "audio/mpeg",
			})
			if err != nil {
				t.Fatal(err)
			}
			presigner := &recordingPresigner{response: SignedRequest{
				Method: http.MethodGet, URL: "https://storage.example.test/media",
			}}
			evidence := &objectstore.MemoryEvidence{}
			candidate := request
			candidate.Category = test.category
			_, issueErr := (Authorizer{
				Repository: repository, Presigner: presigner, Evidence: evidence,
			}).Issue(context.Background(), candidate)
			if test.wantOK {
				if issueErr != nil || presigner.calls != 1 {
					t.Fatalf("clean media download rejected: %v calls=%d", issueErr, presigner.calls)
				}
			} else if issueErr == nil || presigner.calls != 0 {
				t.Fatalf("pre-authority media download accepted: %v calls=%d", issueErr, presigner.calls)
			}
		})
	}
}

func TestMediaInspectionAndScanSourceRejectPathSwapsBeforeNetwork(t *testing.T) {
	t.Parallel()
	wav := append([]byte("RIFF\x24\x00\x00\x00WAVEfmt "), make([]byte, 28)...)
	digest := sha256.Sum256(wav)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		want := "/media-assets/" + tenantA + "/media_asset/" + objectA
		if request.URL.Path != want {
			t.Errorf("non-canonical media path: %s", request.URL.Path)
			writer.WriteHeader(http.StatusNotFound)
			return
		}
		writer.Header().Set("Content-Type", "audio/wav")
		writer.Header().Set("Content-Length", "44")
		writer.Header().Set("X-Amz-Checksum-Sha256", base64.StdEncoding.EncodeToString(digest[:]))
		writer.WriteHeader(http.StatusOK)
		if request.Method == http.MethodGet {
			_, _ = writer.Write(wav)
		}
	}))
	defer server.Close()
	client := sourceTestClient(t, server.URL)
	defer client.Close()
	key, _ := objectstore.BuildKey(tenantA, objectstore.MediaAssetCategory, objectA)
	pending := objectstore.Object{
		ID: objectA, TenantID: tenantA, Bucket: objectstore.MediaAssetsBucket, Key: key,
		State: "upload_pending", ScanStatus: "pending", DeclaredMIME: "audio/wav",
		SizeBytes: int64(len(wav)), ContentHash: digest,
	}
	inspection, err := client.InspectUploaded(context.Background(), pending)
	if err != nil || inspection.DetectedMIME != "audio/wav" || calls.Load() != 2 {
		t.Fatalf("media inspection failed: %#v err=%v calls=%d", inspection, err, calls.Load())
	}

	quarantined := pending
	quarantined.State = "quarantined"
	quarantined.DetectedMIME = "audio/wav"
	stream, err := client.Open(context.Background(), quarantined)
	if err != nil {
		t.Fatalf("media scan source rejected: %v", err)
	}
	_, _ = io.Copy(io.Discard, stream)
	_ = stream.Close()
	before := calls.Load()
	quarantined.Key, _ = objectstore.BuildKey(tenantA, "documents", objectA)
	if _, err := client.Open(context.Background(), quarantined); !errors.Is(err, ErrInvalidSourceObject) {
		t.Fatalf("media category swap reached scan source: %v", err)
	}
	pending.Key, _ = objectstore.BuildKey("40000000-0000-4000-8000-00000000000b", objectstore.MediaAssetCategory, objectA)
	if _, err := client.InspectUploaded(context.Background(), pending); !errors.Is(err, ErrUploadInspection) {
		t.Fatalf("cross-tenant media inspection accepted: %v", err)
	}
	if calls.Load() != before {
		t.Fatalf("invalid media path reached object store: %d -> %d", before, calls.Load())
	}
}
