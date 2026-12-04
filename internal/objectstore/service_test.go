package objectstore

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

const (
	tenantA = "11111111-1111-4111-8111-111111111111"
	tenantB = "22222222-2222-4222-8222-222222222222"
	objectA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
)

func TestSignedURLRejectsCrossTenantKeyT32AndAuditsHashOnly(t *testing.T) {
	t.Parallel()
	key, err := BuildKey(tenantA, "documents", objectA)
	if err != nil {
		t.Fatal(err)
	}
	authorizer, evidence := newAuthorizer(t, Object{
		ID: objectA, TenantID: tenantA, Bucket: "tenant-documents",
		Key: key, State: "available", ScanStatus: "clean",
	})
	_, err = authorizer.Issue(context.Background(), accessRequest(tenantB, key))
	if !errors.Is(err, ErrTenantMismatch) {
		t.Fatalf("T32 expected tenant mismatch, got %v", err)
	}
	records := evidence.Records()
	if len(records) != 1 || records[0].TenantID != tenantB || records[0].Outcome != "denied" {
		t.Fatalf("missing denial evidence: %#v", records)
	}
	if records[0].ObjectID != "" {
		t.Fatalf("unverified object ID entered denial evidence: %#v", records[0])
	}
	if strings.Contains(string(records[0].KeyHash[:]), key) {
		t.Fatal("raw object key leaked into evidence")
	}
}

func TestSignedURLIsShortLivedDeterministicAndScanGated(t *testing.T) {
	t.Parallel()
	key, _ := BuildKey(tenantA, "documents", objectA)
	object := Object{ID: objectA, TenantID: tenantA, Bucket: "tenant-documents", Key: key, State: "available", ScanStatus: "clean"}
	authorizer, evidence := newAuthorizer(t, object)
	first, err := authorizer.Issue(context.Background(), accessRequest(tenantA, key))
	if err != nil {
		t.Fatal(err)
	}
	second, err := authorizer.Issue(context.Background(), accessRequest(tenantA, key))
	if err != nil || second != first {
		t.Fatalf("fake signature not deterministic: %#v %#v %v", first, second, err)
	}
	if got := first.ExpiresAt.Sub(authorizer.Now()); got != 5*time.Minute {
		t.Fatalf("unexpected URL TTL: %s", got)
	}
	if len(evidence.Records()) != 2 {
		t.Fatalf("expected two authorization records, got %d", len(evidence.Records()))
	}
	if records := evidence.Records(); records[0].ObjectID != objectA || records[1].ObjectID != objectA {
		t.Fatalf("verified object ID missing from evidence: %#v", records)
	}

	object.ScanStatus = "pending"
	authorizer, _ = newAuthorizer(t, object)
	if _, err := authorizer.Issue(context.Background(), accessRequest(tenantA, key)); !errors.Is(err, ErrObjectUnavailable) {
		t.Fatalf("unclean object should be unavailable, got %v", err)
	}
}

func TestBrowserCannotAccessKEPOrAuditBuckets(t *testing.T) {
	t.Parallel()
	key, _ := BuildKey(tenantA, "evidence", objectA)
	authorizer, _ := newAuthorizer(t, Object{
		ID: objectA, TenantID: tenantA, Bucket: "kep-evidence", Key: key,
		State: "available", ScanStatus: "clean",
	})
	if _, err := authorizer.Issue(context.Background(), accessRequest(tenantA, key)); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("browser KEP access should be denied, got %v", err)
	}
}

func TestFakeComponentsFailClosedInProduction(t *testing.T) {
	t.Parallel()
	if _, err := NewFakeRepository(core.EnvironmentProductionPrimary); !errors.Is(err, core.ErrFakeAdapterForbidden) {
		t.Fatalf("fake repository started in production: %v", err)
	}
	if _, err := NewFakeSigner(core.EnvironmentProductionDR, make([]byte, 32)); !errors.Is(err, core.ErrFakeAdapterForbidden) {
		t.Fatalf("fake signer started in production: %v", err)
	}
}

func TestMetadataValidationUsesDetectedMIMEAndCleanScan(t *testing.T) {
	t.Parallel()
	object := Object{
		Bucket: "tenant-documents", SizeBytes: 64, DeclaredMIME: "application/pdf",
		DetectedMIME: "application/pdf",
		ScanStatus:   "clean",
	}
	if err := ValidateMetadata(object, 1024); err != nil {
		t.Fatal(err)
	}
	object.DetectedMIME = "application/x-executable"
	if err := ValidateMetadata(object, 1024); !errors.Is(err, ErrMIMERejected) {
		t.Fatalf("expected MIME rejection, got %v", err)
	}
	object.DetectedMIME = "application/pdf"
	object.DeclaredMIME = "image/png"
	if err := ValidateMetadata(object, 1024); !errors.Is(err, ErrMIMERejected) {
		t.Fatalf("declared/sniffed mismatch should fail, got %v", err)
	}
}

func FuzzParseKeyNeverAcceptsTraversalOrExtraSegments(f *testing.F) {
	f.Add(tenantA + "/documents/" + objectA)
	f.Add(tenantA + "/../" + objectA)
	f.Add(tenantA + "/documents/" + objectA + "/extra")
	f.Fuzz(func(t *testing.T, raw string) {
		key, err := ParseKey(raw)
		if err == nil {
			canonical, buildErr := BuildKey(key.TenantID, key.Category, key.ObjectID)
			if buildErr != nil || canonical != raw || strings.Contains(raw, "..") {
				t.Fatalf("non-canonical key accepted: %q %#v", raw, key)
			}
		}
	})
}

func newAuthorizer(t *testing.T, object Object) (Authorizer, *MemoryEvidence) {
	t.Helper()
	repository, err := NewFakeRepository(core.EnvironmentTest, object)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewFakeSigner(core.EnvironmentTest, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	evidence := &MemoryEvidence{}
	now := time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)
	return Authorizer{Repository: repository, Signer: signer, Evidence: evidence, Now: func() time.Time { return now }}, evidence
}

func accessRequest(tenantID, key string) AccessRequest {
	return AccessRequest{
		TenantID: tenantID, Key: key, Operation: OperationDownload, ActorType: ActorUser,
		ActorID: "synthetic-user", Reason: "document_review", RequestID: "synthetic-request",
		TTL: 5 * time.Minute,
	}
}
