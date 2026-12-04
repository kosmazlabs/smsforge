package s3

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/objectstore"
)

func TestOpenFetchesOnlyDerivedQuarantineObject(t *testing.T) {
	t.Parallel()
	payload := []byte("synthetic quarantined content")
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		if request.Method != http.MethodGet ||
			request.URL.Path != "/imports-quarantine/"+tenantA+"/imports/"+objectA ||
			request.URL.Query().Get("X-Amz-Algorithm") != "AWS4-HMAC-SHA256" ||
			request.URL.Query().Get("X-Amz-Signature") == "" ||
			request.Header.Get("Accept-Encoding") != "identity" {
			t.Errorf("unexpected source request: %s %s", request.Method, request.URL.String())
		}
		_, _ = writer.Write(payload)
	}))
	defer server.Close()
	client := sourceTestClient(t, server.URL)
	defer client.Close()

	stream, err := client.Open(context.Background(), sourceObject(payload))
	if err != nil {
		t.Fatal(err)
	}
	content, readErr := io.ReadAll(stream)
	closeErr := stream.Close()
	if readErr != nil || closeErr != nil || string(content) != string(payload) || calls.Load() != 1 {
		t.Fatalf("content=%q calls=%d read=%v close=%v", content, calls.Load(), readErr, closeErr)
	}
}

func TestOpenAvailableFetchesOnlyDerivedCleanImportObject(t *testing.T) {
	t.Parallel()
	payload := []byte("phone,name\n05551234567,Ada\n")
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		if request.Method != http.MethodGet ||
			request.URL.Path != "/imports-quarantine/"+tenantA+"/imports/"+objectA ||
			request.URL.Query().Get("X-Amz-Algorithm") != "AWS4-HMAC-SHA256" ||
			request.URL.Query().Get("X-Amz-Signature") == "" ||
			request.Header.Get("Accept-Encoding") != "identity" {
			t.Errorf("unexpected source request: %s %s", request.Method, request.URL.String())
		}
		writer.Header().Set("Content-Type", "text/csv")
		_, _ = writer.Write(payload)
	}))
	defer server.Close()
	client := sourceTestClient(t, server.URL)
	defer client.Close()

	stream, err := client.OpenAvailable(context.Background(), availableSourceObject(payload))
	if err != nil {
		t.Fatal(err)
	}
	content, readErr := io.ReadAll(stream)
	closeErr := stream.Close()
	if readErr != nil || closeErr != nil || !bytes.Equal(content, payload) || calls.Load() != 1 {
		t.Fatalf("content=%q calls=%d read=%v close=%v", content, calls.Load(), readErr, closeErr)
	}
}

func TestOpenAvailableRejectsUntrustedMetadataBeforeNetwork(t *testing.T) {
	t.Parallel()
	payload := []byte("phone\n05551234567\n")
	client := testClient(t)
	base := availableSourceObject(payload)
	tests := []objectstore.Object{
		func() objectstore.Object { value := base; value.State = "quarantined"; return value }(),
		func() objectstore.Object { value := base; value.ScanStatus = "pending"; return value }(),
		func() objectstore.Object { value := base; value.TenantID = objectA; return value }(),
		func() objectstore.Object { value := base; value.ID = tenantA; return value }(),
		func() objectstore.Object {
			value := base
			value.Key, _ = objectstore.BuildKey(tenantA, "documents", objectA)
			return value
		}(),
		func() objectstore.Object { value := base; value.Bucket = "tenant-documents"; return value }(),
		func() objectstore.Object { value := base; value.DeclaredMIME = "text/plain"; return value }(),
		func() objectstore.Object { value := base; value.DetectedMIME = "text/plain"; return value }(),
		func() objectstore.Object { value := base; value.ContentHash = [32]byte{}; return value }(),
		func() objectstore.Object { value := base; value.SizeBytes = 0; return value }(),
	}
	for index, object := range tests {
		if _, err := client.OpenAvailable(
			context.Background(), object,
		); !errors.Is(err, ErrInvalidSourceObject) {
			t.Fatalf("case %d accepted: %v", index, err)
		}
	}
	if _, err := client.OpenAvailable(
		context.Background(), sourceObject(payload),
	); !errors.Is(err, ErrInvalidSourceObject) {
		t.Fatalf("scan object crossed into import source: %v", err)
	}
}

func TestOpenAvailableFailsClosedOnHTTPIdentityAndCancellation(t *testing.T) {
	t.Parallel()
	payload := []byte("phone\n05551234567\n")
	tests := []struct {
		name        string
		status      int
		body        []byte
		contentType string
		encoding    string
		location    string
	}{
		{name: "denied", status: http.StatusForbidden, body: []byte("sensitive storage detail"), contentType: "text/csv"},
		{name: "wrong length", status: http.StatusOK, body: []byte("short"), contentType: "text/csv"},
		{name: "wrong mime", status: http.StatusOK, body: payload, contentType: "text/plain"},
		{name: "encoded", status: http.StatusOK, body: payload, contentType: "text/csv", encoding: "gzip"},
		{name: "redirect", status: http.StatusFound, body: payload, contentType: "text/csv", location: "/other"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				writer.Header().Set("Content-Type", test.contentType)
				if test.encoding != "" {
					writer.Header().Set("Content-Encoding", test.encoding)
				}
				if test.location != "" {
					writer.Header().Set("Location", test.location)
				}
				writer.WriteHeader(test.status)
				_, _ = writer.Write(test.body)
			}))
			defer server.Close()
			client := sourceTestClient(t, server.URL)
			defer client.Close()
			_, err := client.OpenAvailable(context.Background(), availableSourceObject(payload))
			if !errors.Is(err, ErrSourceUnavailable) || strings.Contains(err.Error(), "sensitive") {
				t.Fatalf("unsafe source response error: %v", err)
			}
		})
	}

	client := testClient(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.OpenAvailable(
		ctx, availableSourceObject(payload),
	); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation was not preserved: %v", err)
	}
}

func TestOpenAvailableMediaFetchesOnlyPolicyBoundObject(t *testing.T) {
	t.Parallel()
	payload := mediaMP4Payload()
	object, policy := availableMediaSourceObject(t, payload, objectstore.MediaSourceAudioVideo, "video/mp4")
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		if request.Method != http.MethodGet ||
			request.URL.Path != "/media-assets/"+tenantA+"/media_asset/"+objectA ||
			request.URL.Query().Get("response-content-type") != "video/mp4" ||
			request.URL.Query().Get("X-Amz-Algorithm") != "AWS4-HMAC-SHA256" ||
			request.URL.Query().Get("X-Amz-Signature") == "" ||
			request.Header.Get("Accept-Encoding") != "identity" {
			t.Errorf("unexpected media source request: %s %s", request.Method, request.URL.String())
		}
		writer.Header().Set("Content-Type", "video/mp4")
		_, _ = writer.Write(payload)
	}))
	defer server.Close()
	client := sourceTestClient(t, server.URL)
	defer client.Close()

	stream, err := client.OpenAvailableMedia(context.Background(), object, policy)
	if err != nil {
		t.Fatal(err)
	}
	content, readErr := io.ReadAll(stream)
	closeErr := stream.Close()
	if readErr != nil || closeErr != nil || !bytes.Equal(content, payload) || calls.Load() != 1 {
		t.Fatalf("content=%x calls=%d read=%v close=%v", content, calls.Load(), readErr, closeErr)
	}
}

func TestOpenAvailableMediaRejectsMetadataTraversalAndPolicyMismatchBeforeNetwork(t *testing.T) {
	t.Parallel()
	payload := mediaMP4Payload()
	base, policy := availableMediaSourceObject(t, payload, objectstore.MediaSourceVideo, "video/mp4")
	otherDigest := sha256.Sum256([]byte("other-media"))
	tests := []objectstore.Object{
		func() objectstore.Object { value := base; value.Key += "/../" + objectA; return value }(),
		func() objectstore.Object { value := base; value.Key += `\..\`; return value }(),
		func() objectstore.Object { value := base; value.State = "quarantined"; return value }(),
		func() objectstore.Object { value := base; value.ScanStatus = "pending"; return value }(),
		func() objectstore.Object { value := base; value.TenantID = objectA; return value }(),
		func() objectstore.Object { value := base; value.ID = tenantA; return value }(),
		func() objectstore.Object {
			value := base
			value.Key, _ = objectstore.BuildKey(tenantA, "documents", objectA)
			return value
		}(),
		func() objectstore.Object { value := base; value.Bucket = "tenant-documents"; return value }(),
		func() objectstore.Object { value := base; value.DeclaredMIME = "video/webm"; return value }(),
		func() objectstore.Object { value := base; value.DetectedMIME = "video/webm"; return value }(),
		func() objectstore.Object { value := base; value.SizeBytes++; return value }(),
		func() objectstore.Object { value := base; value.ContentHash = otherDigest; return value }(),
	}
	client := testClient(t)
	for index, object := range tests {
		if _, err := client.OpenAvailableMedia(
			context.Background(), object, policy,
		); !errors.Is(err, ErrInvalidSourceObject) {
			t.Fatalf("case %d accepted: %v", index, err)
		}
	}
	if _, err := client.OpenAvailableMedia(
		context.Background(), base, objectstore.MediaSourcePolicy{},
	); !errors.Is(err, ErrInvalidSourceObject) {
		t.Fatalf("zero policy accepted: %v", err)
	}
}

func TestOpenAvailableMediaFailsClosedOnHTTPIdentity(t *testing.T) {
	t.Parallel()
	payload := mediaMP4Payload()
	tests := []struct {
		name         string
		status       int
		body         []byte
		contentType  string
		encoding     string
		contentRange string
		location     string
	}{
		{name: "denied", status: http.StatusForbidden, body: []byte("sensitive storage detail"), contentType: "video/mp4"},
		{name: "short", status: http.StatusOK, body: payload[:len(payload)-1], contentType: "video/mp4"},
		{name: "long", status: http.StatusOK, body: append(append([]byte(nil), payload...), 0), contentType: "video/mp4"},
		{name: "wrong mime", status: http.StatusOK, body: payload, contentType: "application/octet-stream"},
		{name: "parameterized mime", status: http.StatusOK, body: payload, contentType: "video/mp4; charset=binary"},
		{name: "encoded", status: http.StatusOK, body: payload, contentType: "video/mp4", encoding: "gzip"},
		{name: "partial identity", status: http.StatusOK, body: payload, contentType: "video/mp4", contentRange: "bytes 0-23/24"},
		{name: "redirect", status: http.StatusFound, body: payload, contentType: "video/mp4", location: "/other"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				writer.Header().Set("Content-Type", test.contentType)
				if test.encoding != "" {
					writer.Header().Set("Content-Encoding", test.encoding)
				}
				if test.contentRange != "" {
					writer.Header().Set("Content-Range", test.contentRange)
				}
				if test.location != "" {
					writer.Header().Set("Location", test.location)
				}
				writer.WriteHeader(test.status)
				_, _ = writer.Write(test.body)
			}))
			defer server.Close()
			client := sourceTestClient(t, server.URL)
			defer client.Close()
			object, policy := availableMediaSourceObject(
				t, payload, objectstore.MediaSourceVideo, "video/mp4",
			)
			_, err := client.OpenAvailableMedia(context.Background(), object, policy)
			if !errors.Is(err, ErrSourceUnavailable) || strings.Contains(err.Error(), "sensitive") {
				t.Fatalf("unsafe media source response error: %v", err)
			}
		})
	}

	client := testClient(t)
	object, policy := availableMediaSourceObject(
		t, payload, objectstore.MediaSourceVideo, "video/mp4",
	)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.OpenAvailableMedia(ctx, object, policy); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation was not preserved: %v", err)
	}
}

func TestOpenRejectsUntrustedMetadataBeforeNetwork(t *testing.T) {
	t.Parallel()
	payload := []byte("synthetic quarantined content")
	client := testClient(t)
	base := sourceObject(payload)
	tests := []objectstore.Object{
		func() objectstore.Object { value := base; value.State = "available"; return value }(),
		func() objectstore.Object { value := base; value.ScanStatus = "clean"; return value }(),
		func() objectstore.Object { value := base; value.TenantID = objectA; return value }(),
		func() objectstore.Object { value := base; value.ID = tenantA; return value }(),
		func() objectstore.Object { value := base; value.Bucket = "attacker"; return value }(),
		func() objectstore.Object { value := base; value.ContentHash = [32]byte{}; return value }(),
		func() objectstore.Object { value := base; value.SizeBytes = -1; return value }(),
	}
	for index, object := range tests {
		if _, err := client.Open(context.Background(), object); !errors.Is(err, ErrInvalidSourceObject) {
			t.Fatalf("case %d accepted: %v", index, err)
		}
	}
}

func TestOpenFailsClosedOnStatusLengthAndCancellation(t *testing.T) {
	t.Parallel()
	payload := []byte("synthetic quarantined content")
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{name: "denied", status: http.StatusForbidden, body: "sensitive storage detail"},
		{name: "wrong length", status: http.StatusOK, body: "short"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				writer.WriteHeader(test.status)
				_, _ = io.WriteString(writer, test.body)
			}))
			defer server.Close()
			client := sourceTestClient(t, server.URL)
			defer client.Close()
			if _, err := client.Open(context.Background(), sourceObject(payload)); !errors.Is(err, ErrSourceUnavailable) || strings.Contains(err.Error(), "sensitive") {
				t.Fatalf("unexpected source error: %v", err)
			}
		})
	}

	client := testClient(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.Open(ctx, sourceObject(payload)); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation was not preserved: %v", err)
	}
}

func sourceTestClient(t testing.TB, endpoint string) *Client {
	t.Helper()
	parsed, err := url.Parse(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(Config{
		Endpoint: endpoint, Region: "local-test-1",
		AccessKeyID: "synthetic-access", SecretAccessKey: "synthetic-secret-value",
		AllowedHosts: []string{parsed.Hostname()}, PathStyle: true, AllowPrivateIPs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Production keeps the rebinding-resistant resolver. This test-only client
	// is already bound to the httptest endpoint and needs to reach loopback.
	transport := client.httpClient.Transport.(*http.Transport)
	transport.DialContext = (&net.Dialer{Timeout: time.Second}).DialContext
	fixed := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	client.now = func() time.Time { return fixed }
	return client
}

func sourceObject(payload []byte) objectstore.Object {
	key, _ := objectstore.BuildKey(tenantA, "imports", objectA)
	return objectstore.Object{
		ID: objectA, TenantID: tenantA, Bucket: "imports-quarantine", Key: key,
		State: "quarantined", ScanStatus: "pending", SizeBytes: int64(len(payload)),
		ContentHash: sha256.Sum256(payload),
	}
}

func availableSourceObject(payload []byte) objectstore.Object {
	object := sourceObject(payload)
	object.State = "available"
	object.ScanStatus = "clean"
	object.DeclaredMIME = "text/csv"
	object.DetectedMIME = "text/csv"
	return object
}

func availableMediaSourceObject(
	t testing.TB,
	payload []byte,
	kind objectstore.MediaSourceKind,
	exactMIME string,
) (objectstore.Object, objectstore.MediaSourcePolicy) {
	t.Helper()
	digest := sha256.Sum256(payload)
	policy, err := objectstore.NewMediaSourcePolicy(
		kind, exactMIME, int64(len(payload)), digest,
	)
	if err != nil {
		t.Fatal(err)
	}
	key, err := objectstore.BuildKey(tenantA, objectstore.MediaAssetCategory, objectA)
	if err != nil {
		t.Fatal(err)
	}
	return objectstore.Object{
		ID: objectA, TenantID: tenantA,
		Bucket: objectstore.MediaAssetsBucket, Key: key,
		State: "available", ScanStatus: "clean",
		DeclaredMIME: exactMIME, DetectedMIME: exactMIME,
		SizeBytes: int64(len(payload)), ContentHash: digest,
	}, policy
}

func mediaMP4Payload() []byte {
	return []byte("\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom")
}
