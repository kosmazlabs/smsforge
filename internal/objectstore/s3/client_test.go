package s3

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

const (
	tenantA = "40000000-0000-4000-8000-00000000000a"
	objectA = "a4300000-0000-4000-8000-000000000001"
)

func TestPresignUploadBindsDerivedKeyAndIntegrityHeaders(t *testing.T) {
	t.Parallel()
	client := testClient(t)
	signed, err := client.Presign(context.Background(), Request{
		TenantID: tenantA, Category: "imports", ObjectID: objectA,
		Bucket: "imports-quarantine", Operation: UploadObject,
		ExpiresAt:     client.now().Add(5 * time.Minute),
		ContentLength: 42, ContentType: "text/csv",
		ChecksumSHA256: strings.Repeat("a", 64),
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(signed.URL)
	if err != nil {
		t.Fatal(err)
	}
	if signed.Method != http.MethodPut ||
		parsed.Path != "/imports-quarantine/"+tenantA+"/imports/"+objectA ||
		signed.Headers.Get("Content-Length") != "42" ||
		signed.Headers.Get("Content-Type") != "text/csv" ||
		signed.Headers.Get("X-Amz-Checksum-Sha256") != base64Checksum(t, strings.Repeat("a", 64)) {
		t.Fatalf("unexpected signed request: %#v", signed)
	}
	query := parsed.Query()
	if query.Get("X-Amz-Algorithm") != "AWS4-HMAC-SHA256" ||
		query.Get("X-Amz-Expires") != "300" ||
		!strings.Contains(query.Get("X-Amz-SignedHeaders"), "content-length") ||
		!strings.Contains(query.Get("X-Amz-SignedHeaders"), "x-amz-checksum-sha256") ||
		query.Get("X-Amz-Signature") == "" {
		t.Fatalf("missing SigV4 constraints: %s", parsed.RawQuery)
	}
	if strings.Contains(signed.URL, "synthetic-secret-value") {
		t.Fatal("secret leaked into signed URL")
	}
}

func base64Checksum(t *testing.T, value string) string {
	t.Helper()
	digest, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(digest)
}

func TestPresignWORMUploadBindsObjectLockAndKMSHeaders(t *testing.T) {
	t.Parallel()
	client := testClient(t)
	retention := client.now().AddDate(3, 0, 1).Truncate(time.Second)
	signed, err := client.Presign(context.Background(), Request{
		TenantID: tenantA, Category: "audit-manifest", ObjectID: objectA,
		Bucket: "audit-evidence", Operation: UploadObject,
		ExpiresAt: client.now().Add(5 * time.Minute), ContentLength: 512,
		ContentType: "application/json", ChecksumSHA256: strings.Repeat("c", 64),
		ChecksumAlgorithm: "SHA256",
		ObjectLockMode:    "COMPLIANCE", ObjectLockRetainUntil: retention,
		ObjectLockLegalHold: "ON", ServerSideEncryption: "aws:kms",
		KMSKeyID: "arn:aws:kms:eu-central-1:123456789012:key/fixture",
	})
	if err != nil {
		t.Fatal(err)
	}
	if signed.Headers.Get("X-Amz-Object-Lock-Mode") != "COMPLIANCE" ||
		signed.Headers.Get("X-Amz-Object-Lock-Retain-Until-Date") != retention.Format(time.RFC3339) ||
		signed.Headers.Get("X-Amz-Object-Lock-Legal-Hold") != "ON" ||
		signed.Headers.Get("X-Amz-Sdk-Checksum-Algorithm") != "SHA256" ||
		signed.Headers.Get("X-Amz-Server-Side-Encryption") != "aws:kms" ||
		signed.Headers.Get("X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id") == "" {
		t.Fatalf("WORM/KMS headers were not bound: %#v", signed.Headers)
	}
	parsed, _ := url.Parse(signed.URL)
	signedNames := parsed.Query().Get("X-Amz-SignedHeaders")
	for _, name := range []string{"x-amz-object-lock-mode", "x-amz-object-lock-retain-until-date",
		"x-amz-object-lock-legal-hold", "x-amz-sdk-checksum-algorithm", "x-amz-server-side-encryption",
		"x-amz-server-side-encryption-aws-kms-key-id"} {
		if !strings.Contains(signedNames, name) {
			t.Fatalf("%s is not signed: %s", name, signedNames)
		}
	}

	attack := Request{
		TenantID: tenantA, Category: "report-export", ObjectID: objectA,
		Bucket: "exports", Operation: UploadObject,
		ExpiresAt: client.now().Add(time.Minute), ContentLength: 42,
		ContentType: "text/csv", ChecksumSHA256: strings.Repeat("a", 64),
		ChecksumAlgorithm: "SHA256",
		ObjectLockMode:    "COMPLIANCE", ObjectLockRetainUntil: retention,
		ObjectLockLegalHold: "ON",
	}
	if _, err := client.Presign(context.Background(), attack); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("non-audit WORM headers accepted: %v", err)
	}
}

func TestPresignChecksumAlgorithmScopeFailsClosed(t *testing.T) {
	t.Parallel()
	client := testClient(t)
	expiresAt := client.now().Add(time.Minute)
	nonWORM := []struct {
		name    string
		request Request
	}{
		{
			name: "upload",
			request: Request{
				TenantID: tenantA, Category: "imports", ObjectID: objectA,
				Bucket: "imports-quarantine", Operation: UploadObject, ExpiresAt: expiresAt,
				ContentLength: 42, ContentType: "text/csv",
				ChecksumSHA256: strings.Repeat("a", 64),
			},
		},
		{
			name: "download",
			request: Request{
				TenantID: tenantA, Category: "documents", ObjectID: objectA,
				Bucket: "tenant-documents", Operation: DownloadObject, ExpiresAt: expiresAt,
			},
		},
		{
			name: "inspect",
			request: Request{
				TenantID: tenantA, Category: "documents", ObjectID: objectA,
				Bucket: "tenant-documents", Operation: InspectObject, ExpiresAt: expiresAt,
			},
		},
	}
	for _, test := range nonWORM {
		candidate := test.request
		candidate.ChecksumAlgorithm = "SHA256"
		if _, err := client.Presign(context.Background(), candidate); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("%s accepted checksum algorithm injection: %v", test.name, err)
		}
	}

	worm := Request{
		TenantID: tenantA, Category: "audit-manifest", ObjectID: objectA,
		Bucket: "audit-evidence", Operation: UploadObject, ExpiresAt: expiresAt,
		ContentLength: 512, ContentType: "application/json",
		ChecksumSHA256:        strings.Repeat("c", 64),
		ObjectLockMode:        "COMPLIANCE",
		ObjectLockRetainUntil: client.now().AddDate(3, 0, 1).Truncate(time.Second),
		ObjectLockLegalHold:   "ON",
	}
	for _, algorithm := range []string{"", "sha256", "SHA-256", "SHA256 "} {
		candidate := worm
		candidate.ChecksumAlgorithm = algorithm
		if _, err := client.Presign(context.Background(), candidate); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("WORM checksum algorithm %q accepted: %v", algorithm, err)
		}
	}
}

func TestPresignDownloadControlsResponseHeaders(t *testing.T) {
	t.Parallel()
	client := testClient(t)
	signed, err := client.Presign(context.Background(), Request{
		TenantID: tenantA, Category: "documents", ObjectID: objectA,
		Bucket: "tenant-documents", Operation: DownloadObject,
		ExpiresAt:                  client.now().Add(time.Minute),
		ResponseContentType:        "application/pdf",
		ResponseContentDisposition: "attachment; filename=\"belge.pdf\"",
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := url.Parse(signed.URL)
	if parsed.Query().Get("response-content-type") != "application/pdf" ||
		parsed.Query().Get("response-content-disposition") != "attachment; filename=\"belge.pdf\"" {
		t.Fatalf("response controls not signed: %s", signed.URL)
	}
}

func TestPresignRejectsTenantPathAndHeaderAttacks(t *testing.T) {
	t.Parallel()
	client := testClient(t)
	base := Request{
		TenantID: tenantA, Category: "imports", ObjectID: objectA,
		Bucket: "imports-quarantine", Operation: UploadObject,
		ExpiresAt: client.now().Add(time.Minute), ContentLength: 42,
		ContentType: "text/csv", ChecksumSHA256: strings.Repeat("a", 64),
	}
	tests := []Request{
		func() Request { value := base; value.TenantID = "../tenant"; return value }(),
		func() Request { value := base; value.Category = "../audit"; return value }(),
		func() Request { value := base; value.Bucket = "arbitrary"; return value }(),
		func() Request { value := base; value.ContentType = "text/csv\r\nX-Evil: 1"; return value }(),
		func() Request { value := base; value.ChecksumSHA256 = ""; return value }(),
		func() Request { value := base; value.ExpiresAt = client.now().Add(16 * time.Minute); return value }(),
	}
	for index, request := range tests {
		if _, err := client.Presign(context.Background(), request); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("case %d: expected invalid request, got %v", index, err)
		}
	}
}

func TestMultipartPartAndAbortFailClosed(t *testing.T) {
	t.Parallel()
	client := testClient(t)
	for _, operation := range []Operation{UploadPart, AbortMultipart} {
		_, err := client.Presign(context.Background(), Request{
			TenantID: tenantA, Category: "imports", ObjectID: objectA,
			Bucket: "imports-quarantine", Operation: operation,
			ExpiresAt: client.now().Add(time.Minute), ContentLength: 5 << 20,
			ContentType: "text/csv", ChecksumSHA256: strings.Repeat("b", 64),
			UploadID: "synthetic-upload-id-0001", PartNumber: 1,
		})
		if !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("%s was presigned: %v", operation, err)
		}
	}
}

func TestProductionConfigFailsClosedForSSRFAndTLS(t *testing.T) {
	t.Parallel()
	base := Config{
		Endpoint: "https://s3.example.com", Region: "eu-central-1",
		AccessKeyID: "synthetic-access", SecretAccessKey: "synthetic-secret-value",
		AllowedHosts: []string{"s3.example.com"}, Production: true,
	}
	tests := []Config{
		func() Config { value := base; value.Endpoint = "http://s3.example.com"; return value }(),
		func() Config {
			value := base
			value.Endpoint = "https://127.0.0.1"
			value.AllowedHosts = []string{"127.0.0.1"}
			return value
		}(),
		func() Config {
			value := base
			value.Endpoint = "https://169.254.169.254"
			value.AllowedHosts = []string{"169.254.169.254"}
			return value
		}(),
		func() Config { value := base; value.Endpoint = "https://evil.example"; return value }(),
		func() Config { value := base; value.Endpoint = "https://user:pass@s3.example.com"; return value }(),
	}
	for index, config := range tests {
		if _, err := New(config); err == nil {
			t.Fatalf("case %d: unsafe production endpoint accepted", index)
		}
	}
}

func TestVirtualHostStyleDerivesOnlyClosedBucketHosts(t *testing.T) {
	t.Parallel()
	client, err := New(Config{
		Endpoint: "https://s3.example.com", Region: "eu-central-1",
		AccessKeyID: "synthetic-access", SecretAccessKey: "synthetic-secret-value",
		AllowedHosts: []string{"s3.example.com"}, Production: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := client.allowedHosts["imports-quarantine.s3.example.com"]; !ok {
		t.Fatal("closed bucket virtual host was not derived")
	}
	if _, ok := client.allowedHosts["attacker.s3.example.com"]; ok {
		t.Fatal("arbitrary virtual host entered allowlist")
	}
}

func TestProductionPrivateStorageUsesExactDNSAndVerifiedSNI(t *testing.T) {
	t.Parallel()
	client, err := New(Config{
		Endpoint: "https://minio.storage.internal", Region: "eu-central-1",
		AccessKeyID: "synthetic-access", SecretAccessKey: "synthetic-secret-value",
		AllowedHosts: []string{"minio.storage.internal"}, Production: true,
		PathStyle: true, AllowPrivateIPs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	transport := client.httpClient.Transport.(*http.Transport)
	if transport.TLSClientConfig == nil ||
		transport.TLSClientConfig.InsecureSkipVerify ||
		transport.TLSClientConfig.MinVersion < tls.VersionTLS12 ||
		transport.TLSClientConfig.ServerName != "minio.storage.internal" {
		t.Fatalf("production TLS/SNI not pinned safely: %#v", transport.TLSClientConfig)
	}
}

func TestDNSRebindingAddressSelectionRejectsMetadataAndPrivateByDefault(t *testing.T) {
	t.Parallel()
	metadata := netip.MustParseAddr("169.254.169.254")
	private := netip.MustParseAddr("10.20.30.40")
	public := netip.MustParseAddr("8.8.8.8")
	if selected := selectResolvedAddress([]netip.Addr{metadata, private}, false); selected.IsValid() {
		t.Fatalf("unsafe rebinding address selected: %s", selected)
	}
	if selected := selectResolvedAddress([]netip.Addr{metadata, private}, true); selected != private {
		t.Fatalf("exact private storage address not selected: %s", selected)
	}
	if selected := selectResolvedAddress([]netip.Addr{private, public}, false); selected != public {
		t.Fatalf("resolver did not skip private rebinding candidate: %s", selected)
	}
	if selected := selectResolvedAddress([]netip.Addr{metadata}, true); selected.IsValid() {
		t.Fatalf("metadata address accepted even with private storage enabled: %s", selected)
	}
	for _, reserved := range []string{
		"0.0.0.1", "100.64.0.1", "192.0.2.1", "198.18.0.1",
		"198.51.100.1", "203.0.113.1", "240.0.0.1", "2001:db8::1",
	} {
		address := netip.MustParseAddr(reserved)
		if selected := selectResolvedAddress([]netip.Addr{address}, false); selected.IsValid() {
			t.Fatalf("reserved rebinding address accepted: %s", selected)
		}
	}
}

func TestClientStringRedactsCredentials(t *testing.T) {
	t.Parallel()
	client := testClient(t)
	value := client.String()
	if strings.Contains(value, "synthetic-secret-value") ||
		strings.Contains(value, "synthetic-access") {
		t.Fatalf("credentials leaked: %s", value)
	}
}

func testClient(t testing.TB) *Client {
	t.Helper()
	client, err := New(Config{
		Endpoint: "http://localhost:9000", Region: "eu-central-1",
		AccessKeyID: "synthetic-access", SecretAccessKey: "synthetic-secret-value",
		AllowedHosts: []string{"localhost"}, PathStyle: true,
		AllowPrivateIPs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	fixed := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	client.now = func() time.Time { return fixed }
	return client
}
