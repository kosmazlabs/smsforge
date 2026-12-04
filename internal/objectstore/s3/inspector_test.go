package s3

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/objectstore"
)

func TestInspectUploadedBindsCanonicalHEADChecksumAndSample(t *testing.T) {
	t.Parallel()
	content := []byte("%PDF-1.7\nopaque")
	digest := sha256.Sum256(content)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		if request.URL.Path != "/tenant-documents/20000000-0000-4000-8000-000000000001/documents/40000000-0000-4000-8000-000000000001" {
			t.Errorf("non-canonical request path: %s", request.URL.Path)
			writer.WriteHeader(http.StatusNotFound)
			return
		}
		switch request.Method {
		case http.MethodHead:
			if request.Header.Get("X-Amz-Checksum-Mode") != "ENABLED" {
				t.Error("checksum mode was not signed and forwarded")
			}
			writer.Header().Set("Content-Type", "application/pdf")
			writer.Header().Set("Content-Length", "15")
			writer.Header().Set("X-Amz-Checksum-Sha256", base64.StdEncoding.EncodeToString(digest[:]))
			writer.WriteHeader(http.StatusOK)
		case http.MethodGet:
			if request.Header.Get("Range") != "bytes=0-14" ||
				request.Header.Get("Accept-Encoding") != "identity" {
				t.Errorf("unsafe sample headers: %#v", request.Header)
			}
			writer.Header().Set("Content-Type", "application/pdf")
			writer.Header().Set("Content-Length", "15")
			writer.WriteHeader(http.StatusOK)
			_, _ = writer.Write(content)
		default:
			writer.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	client := inspectionTestClient(t, server)
	object := pendingInspectionObject(t, digest, int64(len(content)))
	inspection, err := client.InspectUploaded(context.Background(), object)
	if err != nil {
		t.Fatal(err)
	}
	if inspection.ContentHash != digest || inspection.SizeBytes != int64(len(content)) ||
		inspection.DetectedMIME != "application/pdf" || calls.Load() != 2 {
		t.Fatalf("unexpected inspection: %#v calls=%d", inspection, calls.Load())
	}
}

func TestInspectUploadedFailsClosedOnMetadataMismatchOrTenantSpoof(t *testing.T) {
	t.Parallel()
	content := []byte("%PDF-1.7\nopaque")
	digest := sha256.Sum256(content)
	wrong := sha256.Sum256([]byte("wrong"))
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		writer.Header().Set("Content-Type", "application/pdf")
		writer.Header().Set("Content-Length", "15")
		writer.Header().Set("X-Amz-Checksum-Sha256", base64.StdEncoding.EncodeToString(wrong[:]))
		writer.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	client := inspectionTestClient(t, server)
	if _, err := client.InspectUploaded(
		context.Background(), pendingInspectionObject(t, digest, int64(len(content))),
	); !errors.Is(err, ErrUploadInspection) || calls.Load() != 1 {
		t.Fatalf("checksum mismatch accepted: %v calls=%d", err, calls.Load())
	}

	spoofed := pendingInspectionObject(t, digest, int64(len(content)))
	spoofed.TenantID = "20000000-0000-4000-8000-000000000002"
	before := calls.Load()
	if _, err := client.InspectUploaded(context.Background(), spoofed); !errors.Is(err, ErrUploadInspection) {
		t.Fatalf("tenant-spoofed metadata accepted: %v", err)
	}
	if calls.Load() != before {
		t.Fatal("tenant spoof reached object-store network")
	}
}

func inspectionTestClient(t *testing.T, server *httptest.Server) *Client {
	t.Helper()
	endpoint, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return &Client{
		endpoint: endpoint, region: "local", accessKeyID: "test-access",
		secretAccessKey: "test-secret-at-least-sixteen", pathStyle: true,
		httpClient: server.Client(), now: func() time.Time {
			return time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
		},
	}
}

func pendingInspectionObject(t *testing.T, digest [32]byte, size int64) objectstore.Object {
	t.Helper()
	key, err := objectstore.BuildKey(
		"20000000-0000-4000-8000-000000000001",
		"documents",
		"40000000-0000-4000-8000-000000000001",
	)
	if err != nil {
		t.Fatal(err)
	}
	return objectstore.Object{
		ID:       "40000000-0000-4000-8000-000000000001",
		TenantID: "20000000-0000-4000-8000-000000000001",
		Bucket:   "tenant-documents", Key: key, State: "upload_pending",
		ScanStatus: "pending", DeclaredMIME: "application/pdf",
		SizeBytes: size, ContentHash: digest,
	}
}
