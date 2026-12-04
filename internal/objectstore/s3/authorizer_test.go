package s3

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/objectstore"
)

const (
	authorizationTenantA = "11111111-1111-4111-8111-111111111111"
	authorizationTenantB = "22222222-2222-4222-8222-222222222222"
	authorizationObject  = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	authorizationActor   = "33333333-3333-4333-8333-333333333333"
	authorizationRequest = "44444444-4444-4444-8444-444444444444"
)

type recordingPresigner struct {
	calls    int
	request  Request
	response SignedRequest
	err      error
}

func (presigner *recordingPresigner) Presign(
	_ context.Context,
	request Request,
) (SignedRequest, error) {
	presigner.calls++
	presigner.request = request
	if presigner.err != nil {
		return SignedRequest{}, presigner.err
	}
	response := presigner.response
	response.ExpiresAt = request.ExpiresAt
	return response, nil
}

func TestAuthorizerDerivesTenantKeyAndAuditsBeforeReturningURL(t *testing.T) {
	t.Parallel()
	key, _ := objectstore.BuildKey(authorizationTenantA, "documents", authorizationObject)
	contentHash := sha256.Sum256([]byte("content"))
	repository, err := objectstore.NewFakeRepository(core.EnvironmentTest, objectstore.Object{
		ID: authorizationObject, TenantID: authorizationTenantA,
		Bucket: "tenant-documents", Key: key, State: "upload_pending",
		DeclaredMIME: "application/pdf", SizeBytes: 7, ContentHash: contentHash,
	})
	if err != nil {
		t.Fatal(err)
	}
	evidence := &objectstore.MemoryEvidence{}
	presigner := &recordingPresigner{response: SignedRequest{
		Method: "PUT", URL: "https://storage.example.test/signed",
	}}
	now := time.Date(2026, 8, 24, 10, 0, 0, 723, time.UTC)
	authorizer := Authorizer{
		Repository: repository, Presigner: presigner, Evidence: evidence,
		Now: func() time.Time { return now },
	}
	signed, err := authorizer.Issue(context.Background(), AccessRequest{
		TenantID: authorizationTenantA, Category: "documents",
		ObjectID: authorizationObject, Bucket: "tenant-documents",
		Operation: UploadObject, ActorType: objectstore.ActorUser,
		ActorID: authorizationActor, Reason: "document_upload",
		RequestID: authorizationRequest, TTL: 5 * time.Minute,
		ContentLength: 7, ContentType: "application/pdf",
		ChecksumSHA256: "ed7002b439e9ac845f22357d822bac1444730fbdb6016d3ec9432297b9ec9f73",
	})
	if err != nil {
		t.Fatal(err)
	}
	if signed.URL == "" || presigner.calls != 1 ||
		presigner.request.TenantID != authorizationTenantA ||
		presigner.request.Category != "documents" {
		t.Fatalf("unexpected signed request: %#v %#v", signed, presigner.request)
	}
	records := evidence.Records()
	if len(records) != 1 || records[0].Outcome != "allowed" ||
		records[0].ObjectID != authorizationObject ||
		!records[0].ExpiresAt.Equal(now.Truncate(time.Second).Add(5*time.Minute)) {
		t.Fatalf("authorization evidence missing: %#v", records)
	}
}

func TestAuthorizerRejectsTenantSpoofAndUploadIntegrityMismatch(t *testing.T) {
	t.Parallel()
	key, _ := objectstore.BuildKey(authorizationTenantA, "documents", authorizationObject)
	contentHash := sha256.Sum256([]byte("content"))
	repository, _ := objectstore.NewFakeRepository(core.EnvironmentTest, objectstore.Object{
		ID: authorizationObject, TenantID: authorizationTenantA,
		Bucket: "tenant-documents", Key: key, State: "upload_pending",
		DeclaredMIME: "application/pdf", SizeBytes: 7, ContentHash: contentHash,
	})
	for _, test := range []struct {
		name      string
		tenant    string
		length    int64
		checksum  string
		wantError error
	}{
		{
			name: "cross tenant", tenant: authorizationTenantB, length: 7,
			checksum:  "ed7002b439e9ac845f22357d822bac1444730fbdb6016d3ec9432297b9ec9f73",
			wantError: objectstore.ErrAccessDenied,
		},
		{
			name: "length mismatch", tenant: authorizationTenantA, length: 6,
			checksum:  "ed7002b439e9ac845f22357d822bac1444730fbdb6016d3ec9432297b9ec9f73",
			wantError: objectstore.ErrObjectUnavailable,
		},
		{
			name: "checksum mismatch", tenant: authorizationTenantA, length: 7,
			checksum:  strings.Repeat("0", 64),
			wantError: objectstore.ErrObjectUnavailable,
		},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			presigner := &recordingPresigner{}
			evidence := &objectstore.MemoryEvidence{}
			authorizer := Authorizer{
				Repository: repository, Presigner: presigner, Evidence: evidence,
			}
			_, err := authorizer.Issue(context.Background(), AccessRequest{
				TenantID: test.tenant, Category: "documents",
				ObjectID: authorizationObject, Bucket: "tenant-documents",
				Operation: UploadObject, ActorType: objectstore.ActorUser,
				ActorID: authorizationActor, Reason: "document_upload",
				RequestID: authorizationRequest, TTL: time.Minute,
				ContentLength: test.length, ContentType: "application/pdf",
				ChecksumSHA256: test.checksum,
			})
			if !errors.Is(err, test.wantError) {
				t.Fatalf("got %v, want %v", err, test.wantError)
			}
			if presigner.calls != 0 {
				t.Fatal("denied request reached presigner")
			}
			records := evidence.Records()
			if len(records) != 1 || records[0].Outcome != "denied" {
				t.Fatalf("denial evidence missing: %#v", records)
			}
		})
	}
}

func TestAuthorizerFailsClosedWhenEvidenceWriteFails(t *testing.T) {
	t.Parallel()
	key, _ := objectstore.BuildKey(authorizationTenantA, "documents", authorizationObject)
	repository, _ := objectstore.NewFakeRepository(core.EnvironmentTest, objectstore.Object{
		ID: authorizationObject, TenantID: authorizationTenantA,
		Bucket: "tenant-documents", Key: key, State: "available", ScanStatus: "clean",
	})
	presigner := &recordingPresigner{response: SignedRequest{URL: "https://storage.example.test/signed"}}
	_, err := (Authorizer{
		Repository: repository, Presigner: presigner,
		Evidence: &objectstore.MemoryEvidence{Fail: true},
	}).Issue(context.Background(), AccessRequest{
		TenantID: authorizationTenantA, Category: "documents",
		ObjectID: authorizationObject, Bucket: "tenant-documents",
		Operation: DownloadObject, ActorType: objectstore.ActorUser,
		ActorID: authorizationActor, Reason: "document_download",
		RequestID: authorizationRequest, TTL: time.Minute,
	})
	if !errors.Is(err, objectstore.ErrAuditUnavailable) {
		t.Fatalf("got %v", err)
	}
}

func TestAuthorizerRejectsReservedMultipartBeforePresigning(t *testing.T) {
	t.Parallel()
	key, _ := objectstore.BuildKey(authorizationTenantA, "imports", authorizationObject)
	repository, _ := objectstore.NewFakeRepository(core.EnvironmentTest, objectstore.Object{
		ID: authorizationObject, TenantID: authorizationTenantA,
		Bucket: "imports-quarantine", Key: key, State: "upload_pending",
	})
	for _, operation := range []Operation{UploadPart, AbortMultipart} {
		presigner := &recordingPresigner{}
		evidence := &objectstore.MemoryEvidence{}
		_, err := (Authorizer{
			Repository: repository, Presigner: presigner, Evidence: evidence,
		}).Issue(context.Background(), AccessRequest{
			TenantID: authorizationTenantA, Category: "imports",
			ObjectID: authorizationObject, Bucket: "imports-quarantine",
			Operation: operation, ActorType: objectstore.ActorUser,
			ActorID: authorizationActor, Reason: "multipart_reserved",
			RequestID: authorizationRequest, TTL: time.Minute,
			UploadID: "caller-controlled-upload-id", PartNumber: 1,
		})
		if !errors.Is(err, objectstore.ErrInvalidRequest) || presigner.calls != 0 {
			t.Fatalf("%s escaped authorizer boundary: err=%v calls=%d",
				operation, err, presigner.calls)
		}
		records := evidence.Records()
		if len(records) != 1 || records[0].Outcome != "denied" ||
			records[0].Operation != objectstore.OperationUpload {
			t.Fatalf("%s denial evidence missing: %#v", operation, records)
		}
	}
}
