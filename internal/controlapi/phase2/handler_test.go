package phase2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
	"github.com/kosmazlabs/smsforge/internal/contacts"
	contactspg "github.com/kosmazlabs/smsforge/internal/contacts/postgres"
	"github.com/kosmazlabs/smsforge/internal/objectstore"
	"github.com/kosmazlabs/smsforge/internal/objectstore/s3"
	"github.com/kosmazlabs/smsforge/internal/onboarding"
	onboardingpg "github.com/kosmazlabs/smsforge/internal/onboarding/postgres"
	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	httpDeployment  = "10000000-0000-4000-8000-000000000001"
	httpTenantA     = "20000000-0000-4000-8000-000000000001"
	httpTenantB     = "20000000-0000-4000-8000-000000000002"
	httpActor       = "30000000-0000-4000-8000-000000000001"
	httpEntity      = "40000000-0000-4000-8000-000000000001"
	httpRequestID   = "50000000-0000-4000-8000-000000000001"
	httpIdempotency = "phase2-test-key-00000001"
)

type fakeHTTPAuthorizer struct {
	tenant     string
	mu         sync.Mutex
	calls      int
	permission string
}

func (authorizer *fakeHTTPAuthorizer) Authorize(
	_ context.Context,
	principal platformauth.Principal,
	tenantID, permission string,
) (platformauth.Authorization, error) {
	authorizer.mu.Lock()
	authorizer.calls++
	authorizer.permission = permission
	authorizer.mu.Unlock()
	if tenantID != authorizer.tenant {
		return platformauth.Authorization{}, platformauth.ErrForbidden
	}
	return platformauth.Authorization{
		Principal: principal, TenantID: tenantID, Permission: permission,
		MembershipID: httpEntity, RoleID: httpEntity,
	}, nil
}

type constantUUIDs struct{}

func (constantUUIDs) New() (string, error) { return httpRequestID, nil }

type fakeOnboardingRepository struct {
	OnboardingRepository
	mu          sync.Mutex
	createCalls int
	createScope platformpg.Scope
	createInput onboardingpg.CreateApplication
}

func (repository *fakeOnboardingRepository) CreateApplication(
	_ context.Context,
	scope platformpg.Scope,
	input onboardingpg.CreateApplication,
) (onboardingpg.Application, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.createCalls++
	repository.createScope = scope
	repository.createInput = input
	return onboardingpg.Application{
		ID: input.ID, Source: input.Source,
		RequestedServices: input.RequestedServices,
		Status:            onboarding.ApplicationDraft,
	}, nil
}

type fakeContactsRepository struct {
	ContactsRepository
	createContactInput     contactspg.ProtectedContact
	createContactCalls     int
	createSuppressionInput contactspg.CreateSuppression
	createSuppressionCalls int
	liftSuppressionID      string
	liftSuppressionReason  string
	liftSuppressionCalls   int
	importJob              contactspg.ImportJob
}

func (repository *fakeContactsRepository) CreateContact(
	_ context.Context,
	_ platformpg.Scope,
	input contactspg.ProtectedContact,
) (contactspg.Contact, error) {
	repository.createContactCalls++
	repository.createContactInput = input
	return contactspg.Contact{ID: input.ID, Source: input.Source, Status: "active"}, nil
}

func (repository *fakeContactsRepository) CreateSuppression(
	_ context.Context,
	_ platformpg.Scope,
	input contactspg.CreateSuppression,
) (contactspg.Suppression, error) {
	repository.createSuppressionCalls++
	repository.createSuppressionInput = input
	now := time.Date(2026, time.August, 24, 20, 0, 0, 0, time.UTC)
	return contactspg.Suppression{
		ID: input.ID, ReasonCode: input.ReasonCode, Source: input.Source,
		StartsAt: now, Status: "active", CreatedAt: now,
	}, nil
}

func (repository *fakeContactsRepository) LiftSuppression(
	_ context.Context,
	_ platformpg.Scope,
	id, reasonCode string,
) (contactspg.Suppression, error) {
	repository.liftSuppressionCalls++
	repository.liftSuppressionID = id
	repository.liftSuppressionReason = reasonCode
	now := time.Date(2026, time.August, 24, 20, 0, 0, 0, time.UTC)
	return contactspg.Suppression{
		ID: id, ReasonCode: "manual_block", Source: "manual",
		StartsAt: now.Add(-time.Hour), LiftedAt: &now,
		LiftReasonCode: &reasonCode, Status: "lifted", CreatedAt: now.Add(-time.Hour),
	}, nil
}

func (repository *fakeContactsRepository) GetImportJob(
	_ context.Context,
	_ platformpg.Scope,
	id string,
) (contactspg.ImportJob, error) {
	job := repository.importJob
	job.ID = id
	if job.SourceObjectID == "" {
		job.SourceObjectID = httpEntity
	}
	return job, nil
}

type fakeImportRunner struct {
	completed atomic.Bool
	calls     atomic.Int32
	err       error
}

func (runner *fakeImportRunner) Run(
	_ context.Context,
	_ platformpg.Scope,
	_ string,
	input objectstore.ImportFile,
	_ contacts.Mapping,
	_ contacts.DuplicatePolicy,
	_ bool,
) (contacts.Result, error) {
	runner.calls.Add(1)
	if runner.err != nil {
		return contacts.Result{}, runner.err
	}
	_, err := io.Copy(io.Discard, input)
	if err != nil {
		return contacts.Result{}, err
	}
	runner.completed.Store(true)
	return contacts.Result{TotalRows: 1, AcceptedRows: 1}, nil
}

type fakeImportSource struct {
	content []byte
	err     error
	calls   atomic.Int32
	closed  atomic.Bool
	scope   objectstore.LifecycleScope
	id      string
	format  string
}

func (source *fakeImportSource) OpenVerified(
	_ context.Context,
	scope objectstore.LifecycleScope,
	objectID string,
	format string,
) (objectstore.ImportFile, error) {
	source.calls.Add(1)
	source.scope, source.id, source.format = scope, objectID, format
	if source.err != nil {
		return nil, source.err
	}
	content := source.content
	if content == nil {
		content = []byte("905551112233\n")
	}
	key, _ := objectstore.BuildKey(scope.TenantID, "imports", objectID)
	metadata := objectstore.Object{
		ID: objectID, TenantID: scope.TenantID, Bucket: "imports-quarantine",
		Key: key, State: "available", ScanStatus: "clean",
		DeclaredMIME: "text/csv", DetectedMIME: "text/csv",
		SizeBytes: int64(len(content)), ContentHash: sha256.Sum256(content),
	}
	return &fakeImportFile{
		Reader: bytes.NewReader(content), metadata: metadata, closed: &source.closed,
	}, nil
}

type fakeImportFile struct {
	*bytes.Reader
	metadata objectstore.Object
	closed   *atomic.Bool
}

func (file *fakeImportFile) Close() error {
	if file.closed != nil {
		file.closed.Store(true)
	}
	return nil
}

func (file *fakeImportFile) Metadata() objectstore.Object {
	return file.metadata
}

type fakeProtector struct {
	contactInput     PIIInput
	msisdnTokenCalls int
}

func (*fakeProtector) CompanyIdentityToken(
	context.Context,
	string,
	string,
) ([32]byte, error) {
	return [32]byte{1}, nil
}

func (protector *fakeProtector) ProtectContact(
	_ context.Context,
	_ string,
	input PIIInput,
) (contactspg.ProtectedContact, error) {
	protector.contactInput = input
	return contactspg.ProtectedContact{
		MSISDNCiphertext:     json.RawMessage(`{"ciphertext":"opaque"}`),
		MSISDNToken:          [32]byte{2},
		AttributesCiphertext: json.RawMessage(`{"ciphertext":"opaque"}`),
	}, nil
}

func (protector *fakeProtector) MSISDNToken(context.Context, string, string) ([32]byte, error) {
	protector.msisdnTokenCalls++
	return [32]byte{3}, nil
}

type fakeObjectAccess struct {
	calls   int
	request s3.AccessRequest
}

type fakeObjectLifecycle struct {
	mu            sync.Mutex
	createCalls   int
	completeCalls int
	createScope   objectstore.LifecycleScope
	completeScope objectstore.LifecycleScope
	createInput   objectstore.CreateUpload
	completeID    string
	completeError error
}

func (lifecycle *fakeObjectLifecycle) Create(
	_ context.Context,
	scope objectstore.LifecycleScope,
	input objectstore.CreateUpload,
) (objectstore.Object, error) {
	lifecycle.mu.Lock()
	defer lifecycle.mu.Unlock()
	lifecycle.createCalls++
	lifecycle.createScope = scope
	lifecycle.createInput = input
	key, _ := objectstore.BuildKey(scope.TenantID, input.Category, input.ID)
	return objectstore.Object{
		ID: input.ID, TenantID: scope.TenantID, Bucket: input.Bucket, Key: key,
		State: "upload_pending", ScanStatus: "pending", DeclaredMIME: input.DeclaredMIME,
		SizeBytes: input.SizeBytes, ContentHash: input.ContentHash,
	}, nil
}

func (lifecycle *fakeObjectLifecycle) Complete(
	_ context.Context,
	scope objectstore.LifecycleScope,
	objectID string,
) (objectstore.Object, error) {
	lifecycle.mu.Lock()
	defer lifecycle.mu.Unlock()
	lifecycle.completeCalls++
	lifecycle.completeScope = scope
	lifecycle.completeID = objectID
	if lifecycle.completeError != nil {
		return objectstore.Object{}, lifecycle.completeError
	}
	hash := sha256.Sum256([]byte("upload"))
	key, _ := objectstore.BuildKey(scope.TenantID, "documents", objectID)
	return objectstore.Object{
		ID: objectID, TenantID: scope.TenantID, Bucket: "tenant-documents", Key: key,
		State: "quarantined", ScanStatus: "pending", DeclaredMIME: "application/pdf",
		DetectedMIME: "application/pdf", SizeBytes: 6, ContentHash: hash,
	}, nil
}

func (objects *fakeObjectAccess) Issue(
	_ context.Context,
	request s3.AccessRequest,
) (s3.SignedRequest, error) {
	objects.calls++
	objects.request = request
	return s3.SignedRequest{
		Method: "GET", URL: "https://storage.example.test/signed",
		ExpiresAt: time.Date(2026, 8, 24, 10, 5, 0, 0, time.UTC),
	}, nil
}

func TestApplicationHTTPBindsAuthorizedTenantAndReplaysIdempotently(t *testing.T) {
	t.Parallel()
	onboardingRepository := &fakeOnboardingRepository{}
	handler := newTestHandler(t, onboardingRepository, &fakeContactsRepository{}, &fakeImportRunner{}, &fakeProtector{}, &fakeObjectAccess{})
	body := `{"company_identifier":"1234567890","requested_services":["sms","api"]}`

	first := performJSON(handler, http.MethodPost, "/v1/onboarding/applications", httpTenantA, httpIdempotency, body)
	second := performJSON(handler, http.MethodPost, "/v1/onboarding/applications", httpTenantA, httpIdempotency, body)
	if first.Code != http.StatusCreated || second.Code != http.StatusCreated {
		t.Fatalf("unexpected statuses: %d %d, bodies %s %s", first.Code, second.Code, first.Body.String(), second.Body.String())
	}
	if second.Header().Get("Idempotent-Replayed") != "true" {
		t.Fatal("idempotent replay was not identified")
	}
	if onboardingRepository.createCalls != 1 {
		t.Fatalf("repository called %d times", onboardingRepository.createCalls)
	}
	if onboardingRepository.createScope.TenantID != httpTenantA ||
		onboardingRepository.createScope.ActorID != httpActor ||
		onboardingRepository.createInput.Source != "portal" {
		t.Fatalf("untrusted scope/source reached repository: %#v %#v",
			onboardingRepository.createScope, onboardingRepository.createInput)
	}
	if strings.Contains(first.Body.String(), "1234567890") {
		t.Fatal("company identifier leaked in response")
	}

	conflict := performJSON(
		handler, http.MethodPost, "/v1/onboarding/applications",
		httpTenantA, httpIdempotency,
		`{"company_identifier":"9999999999","requested_services":["sms"]}`,
	)
	if conflict.Code != http.StatusConflict ||
		!strings.Contains(conflict.Body.String(), "idempotency_conflict") {
		t.Fatalf("payload reuse was not rejected: %d %s", conflict.Code, conflict.Body.String())
	}
}

func TestTenantSpoofAndDuplicateTenantHeaderFailBeforeRepository(t *testing.T) {
	t.Parallel()
	repository := &fakeOnboardingRepository{}
	handler := newTestHandler(t, repository, &fakeContactsRepository{}, &fakeImportRunner{}, &fakeProtector{}, &fakeObjectAccess{})
	body := `{"company_identifier":"1234567890","requested_services":["sms"]}`

	spoof := performJSON(handler, http.MethodPost, "/v1/onboarding/applications", httpTenantB, httpIdempotency, body)
	if spoof.Code != http.StatusForbidden || repository.createCalls != 0 {
		t.Fatalf("tenant spoof reached repository: %d calls=%d", spoof.Code, repository.createCalls)
	}

	request := httptest.NewRequest(http.MethodPost, "/v1/onboarding/applications", strings.NewReader(body))
	request.Header["X-Tenant-Id"] = []string{httpTenantA, httpTenantB}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", httpIdempotency)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || repository.createCalls != 0 {
		t.Fatalf("duplicate tenant selector accepted: %d", response.Code)
	}
}

func TestJSONBodyCapReturnsTypedErrorBeforeRepository(t *testing.T) {
	t.Parallel()
	repository := &fakeOnboardingRepository{}
	idempotency, err := NewMemoryIdempotencyStore(100, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := New(Config{
		DeploymentID: httpDeployment,
		Authorizer:   &fakeHTTPAuthorizer{tenant: httpTenantA},
		Principals:   PrincipalResolverFunc(testPrincipal),
		Onboarding:   repository, Contacts: &fakeContactsRepository{},
		Imports: &fakeImportRunner{}, ImportSource: &fakeImportSource{},
		Protector: &fakeProtector{}, Objects: &fakeObjectAccess{},
		Lifecycle:   &fakeObjectLifecycle{},
		Idempotency: idempotency, UUIDs: constantUUIDs{}, MaxJSONBytes: 1024,
	})
	if err != nil {
		t.Fatal(err)
	}
	response := performJSON(
		handler, http.MethodPost, "/v1/onboarding/applications", httpTenantA,
		httpIdempotency, `{"company_identifier":"`+strings.Repeat("x", 2048)+`","requested_services":["sms"]}`,
	)
	if response.Code != http.StatusRequestEntityTooLarge ||
		!strings.Contains(response.Body.String(), "payload_too_large") || repository.createCalls != 0 {
		t.Fatalf("oversized JSON was not rejected before repository: status=%d calls=%d body=%s",
			response.Code, repository.createCalls, response.Body.String())
	}
}

func TestPageFromRequestRejectsAmbiguousOrUnknownParameters(t *testing.T) {
	t.Parallel()
	validCursor := strings.Repeat("a", 65)
	for _, test := range []struct {
		name    string
		raw     string
		wantErr bool
	}{
		{name: "valid defaults", raw: "/v1/contacts"},
		{name: "valid bounded page", raw: "/v1/contacts?limit=200&cursor=" + validCursor},
		{name: "duplicate limit", raw: "/v1/contacts?limit=1&limit=200", wantErr: true},
		{name: "duplicate cursor", raw: "/v1/contacts?cursor=" + validCursor + "&cursor=" + validCursor, wantErr: true},
		{name: "unknown parameter", raw: "/v1/contacts?tenant_id=" + httpTenantB, wantErr: true},
		{name: "empty cursor", raw: "/v1/contacts?cursor=", wantErr: true},
		{name: "short cursor", raw: "/v1/contacts?cursor=opaque", wantErr: true},
		{name: "invalid separator", raw: "/v1/contacts?limit=1;cursor=opaque", wantErr: true},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			request := httptest.NewRequest(http.MethodGet, test.raw, nil)
			_, _, err := pageFromRequest(request)
			if (err != nil) != test.wantErr {
				t.Fatalf("pageFromRequest(%q) error=%v wantErr=%v", test.raw, err, test.wantErr)
			}
		})
	}
}

func TestContactResponseNeverContainsPlaintextPII(t *testing.T) {
	t.Parallel()
	contactsRepository := &fakeContactsRepository{}
	protector := &fakeProtector{}
	handler := newTestHandler(t, &fakeOnboardingRepository{}, contactsRepository, &fakeImportRunner{}, protector, &fakeObjectAccess{})
	body := `{"msisdn":"+905551112233","first_name":"Ada","last_name":"Lovelace","attributes":{"city":"Istanbul"}}`
	response := performJSON(handler, http.MethodPost, "/v1/contacts", httpTenantA, httpIdempotency, body)
	if response.Code != http.StatusCreated {
		t.Fatalf("unexpected response: %d %s", response.Code, response.Body.String())
	}
	for _, secret := range []string{"+905551112233", "Ada", "Lovelace", "Istanbul", "ciphertext"} {
		if strings.Contains(response.Body.String(), secret) {
			t.Fatalf("PII/ciphertext leaked in response: %q", secret)
		}
	}
	if protector.contactInput.MSISDN != "+905551112233" ||
		contactsRepository.createContactInput.Source != "manual" {
		t.Fatal("PII protection/source boundary was not used")
	}
}

func TestCreateSuppressionEnforcesRequiredContractBeforeTokenization(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		body string
	}{
		{name: "missing msisdn", body: `{"reason_code":"manual_block","source":"manual","evidence_object_id":"` + httpEntity + `"}`},
		{name: "short msisdn", body: `{"msisdn":"123456789","reason_code":"manual_block","source":"manual","evidence_object_id":"` + httpEntity + `"}`},
		{name: "long msisdn", body: `{"msisdn":"` + strings.Repeat("9", 33) + `","reason_code":"manual_block","source":"manual","evidence_object_id":"` + httpEntity + `"}`},
		{name: "missing reason", body: `{"msisdn":"+905551112233","source":"manual","evidence_object_id":"` + httpEntity + `"}`},
		{name: "missing source", body: `{"msisdn":"+905551112233","reason_code":"manual_block","evidence_object_id":"` + httpEntity + `"}`},
		{name: "missing evidence object", body: `{"msisdn":"+905551112233","reason_code":"manual_block","source":"manual"}`},
		{name: "invalid evidence object", body: `{"msisdn":"+905551112233","reason_code":"manual_block","source":"manual","evidence_object_id":"not-a-uuid"}`},
		{name: "invalid reason", body: `{"msisdn":"+905551112233","reason_code":"Manual Block","source":"manual","evidence_object_id":"` + httpEntity + `"}`},
		{name: "invalid source", body: `{"msisdn":"+905551112233","reason_code":"manual_block","source":"browser","evidence_object_id":"` + httpEntity + `"}`},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			repository := &fakeContactsRepository{}
			protector := &fakeProtector{}
			handler := newTestHandler(t, &fakeOnboardingRepository{}, repository, &fakeImportRunner{}, protector, &fakeObjectAccess{})
			response := performJSON(handler, http.MethodPost, "/v1/suppressions", httpTenantA, httpIdempotency, test.body)
			if response.Code != http.StatusBadRequest || repository.createSuppressionCalls != 0 || protector.msisdnTokenCalls != 0 {
				t.Fatalf("invalid suppression crossed validation: status=%d token_calls=%d repository_calls=%d body=%s", response.Code, protector.msisdnTokenCalls, repository.createSuppressionCalls, response.Body.String())
			}
		})
	}
}

func TestCreateSuppressionReturnsPIIFreeMetadata(t *testing.T) {
	t.Parallel()
	repository := &fakeContactsRepository{}
	protector := &fakeProtector{}
	handler := newTestHandler(t, &fakeOnboardingRepository{}, repository, &fakeImportRunner{}, protector, &fakeObjectAccess{})
	body := `{"msisdn":"+905551112233","reason_code":"manual_block","source":"manual","evidence_object_id":"` + httpEntity + `"}`
	response := performJSON(handler, http.MethodPost, "/v1/suppressions", httpTenantA, httpIdempotency, body)
	if response.Code != http.StatusCreated || repository.createSuppressionCalls != 1 || protector.msisdnTokenCalls != 1 ||
		repository.createSuppressionInput.EvidenceObjectID != httpEntity ||
		repository.createSuppressionInput.ReasonCode != "manual_block" || repository.createSuppressionInput.Source != "manual" {
		t.Fatalf("valid suppression was not persisted exactly: status=%d calls=%d input=%#v body=%s", response.Code, repository.createSuppressionCalls, repository.createSuppressionInput, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "+905551112233") || strings.Contains(response.Body.String(), httpEntity) || strings.Contains(response.Body.String(), "evidence_object_id") || strings.Contains(response.Body.String(), "msisdn") {
		t.Fatalf("suppression response leaked input-only data: %s", response.Body.String())
	}
}

func TestLiftSuppressionRejectsInvalidIdentityOrReasonBeforeRepository(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		path string
		body string
	}{
		{path: "/v1/suppressions/not-a-uuid/lift", body: `{"reason_code":"manual_release"}`},
		{path: "/v1/suppressions/" + httpEntity + "/lift", body: `{"reason_code":"Manual Release"}`},
	} {
		test := test
		t.Run(test.path, func(t *testing.T) {
			t.Parallel()
			repository := &fakeContactsRepository{}
			handler := newTestHandler(t, &fakeOnboardingRepository{}, repository, &fakeImportRunner{}, &fakeProtector{}, &fakeObjectAccess{})
			response := performJSON(handler, http.MethodPost, test.path, httpTenantA, httpIdempotency, test.body)
			if response.Code != http.StatusBadRequest || repository.liftSuppressionCalls != 0 {
				t.Fatalf("invalid lift crossed validation: status=%d repository_calls=%d body=%s", response.Code, repository.liftSuppressionCalls, response.Body.String())
			}
		})
	}
}

func TestLiftSuppressionBindsIdentityReasonAndIdempotencyPath(t *testing.T) {
	t.Parallel()
	repository := &fakeContactsRepository{}
	handler := newTestHandler(t, &fakeOnboardingRepository{}, repository, &fakeImportRunner{}, &fakeProtector{}, &fakeObjectAccess{})
	path := "/v1/suppressions/" + httpEntity + "/lift"
	body := `{"reason_code":"manual_release"}`
	first := performJSON(handler, http.MethodPost, path, httpTenantA, httpIdempotency, body)
	replay := performJSON(handler, http.MethodPost, path, httpTenantA, httpIdempotency, body)
	conflict := performJSON(handler, http.MethodPost, "/v1/suppressions/"+httpTenantB+"/lift", httpTenantA, httpIdempotency, body)
	if first.Code != http.StatusOK || replay.Code != http.StatusOK || conflict.Code != http.StatusConflict {
		t.Fatalf("lift idempotency status mismatch: first=%d replay=%d conflict=%d", first.Code, replay.Code, conflict.Code)
	}
	if repository.liftSuppressionCalls != 1 ||
		repository.liftSuppressionID != httpEntity ||
		repository.liftSuppressionReason != "manual_release" {
		t.Fatalf("lift repository binding mismatch: calls=%d id=%q reason=%q", repository.liftSuppressionCalls, repository.liftSuppressionID, repository.liftSuppressionReason)
	}
	if replay.Header().Get("Idempotent-Replayed") != "true" {
		t.Fatalf("same-path replay was not marked: headers=%v", replay.Header())
	}
}

func TestStorageMetadataAndCompletionAreTenantBoundAndIdempotent(t *testing.T) {
	t.Parallel()
	lifecycle := &fakeObjectLifecycle{}
	authorizer := &fakeHTTPAuthorizer{tenant: httpTenantA}
	handler := newStorageTestHandler(t, authorizer, lifecycle)
	digest := sha256.Sum256([]byte("upload"))
	body := `{"bucket":"tenant-documents","category":"documents","content_length":6,` +
		`"content_type":"application/pdf","checksum_sha256":"` + hex.EncodeToString(digest[:]) + `"}`

	first := performJSON(handler, http.MethodPost, "/v1/storage/objects", httpTenantA, httpIdempotency, body)
	second := performJSON(handler, http.MethodPost, "/v1/storage/objects", httpTenantA, httpIdempotency, body)
	if first.Code != http.StatusCreated || second.Code != http.StatusCreated ||
		lifecycle.createCalls != 1 || !strings.Contains(second.Header().Get("Idempotent-Replayed"), "true") {
		t.Fatalf("metadata idempotency failed: statuses=%d/%d calls=%d", first.Code, second.Code, lifecycle.createCalls)
	}
	if strings.Contains(first.Body.String(), "object_key") || strings.Contains(first.Body.String(), "url") ||
		lifecycle.createScope.TenantID != httpTenantA || lifecycle.createScope.ActorID != httpActor ||
		lifecycle.createInput.ContentHash != digest || authorizer.permission != PermissionStorageWrite {
		t.Fatalf("unsafe metadata response or scope: body=%s scope=%#v input=%#v permission=%q",
			first.Body.String(), lifecycle.createScope, lifecycle.createInput, authorizer.permission)
	}

	completion := performJSON(
		handler, http.MethodPost, "/v1/storage/objects/"+httpEntity+"/complete",
		httpTenantA, "phase2-test-key-00000002", `{}`,
	)
	if completion.Code != http.StatusAccepted || lifecycle.completeCalls != 1 ||
		lifecycle.completeID != httpEntity || lifecycle.completeScope.TenantID != httpTenantA ||
		!strings.Contains(completion.Body.String(), `"state":"quarantined"`) {
		t.Fatalf("completion did not enqueue quarantine: status=%d calls=%d body=%s",
			completion.Code, lifecycle.completeCalls, completion.Body.String())
	}
}

func TestStorageRejectsSpoofAndInspectionFailureWithoutPII(t *testing.T) {
	t.Parallel()
	lifecycle := &fakeObjectLifecycle{completeError: objectstore.ErrInspectionFailed}
	handler := newStorageTestHandler(t, &fakeHTTPAuthorizer{tenant: httpTenantA}, lifecycle)
	digest := sha256.Sum256([]byte("upload"))
	body := `{"bucket":"tenant-documents","category":"documents","content_length":6,` +
		`"content_type":"application/pdf","checksum_sha256":"` + hex.EncodeToString(digest[:]) + `"}`
	spoof := performJSON(handler, http.MethodPost, "/v1/storage/objects", httpTenantB, httpIdempotency, body)
	if spoof.Code != http.StatusForbidden || lifecycle.createCalls != 0 {
		t.Fatalf("tenant spoof reached lifecycle: status=%d calls=%d", spoof.Code, lifecycle.createCalls)
	}
	failure := performJSON(
		handler, http.MethodPost, "/v1/storage/objects/"+httpEntity+"/complete",
		httpTenantA, "phase2-test-key-00000003", `{}`,
	)
	if failure.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(failure.Body.String(), "upload_verification_failed") ||
		strings.Contains(failure.Body.String(), "s3:") {
		t.Fatalf("inspection failure leaked details or succeeded: %d %s", failure.Code, failure.Body.String())
	}
}

func TestStoragePresignSupportedOperationsRemainAvailable(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name       string
		operation  string
		body       string
		want       s3.Operation
		permission string
	}{
		{
			name: "upload", operation: "upload", want: s3.UploadObject,
			permission: PermissionStorageWrite,
			body: `{"category":"documents","object_id":"` + httpEntity +
				`","bucket":"tenant-documents","operation":"upload","expires_in_seconds":300,` +
				`"content_length":6,"content_type":"application/pdf","checksum_sha256":"` +
				strings.Repeat("a", 64) + `","upload_id":"","part_number":0,` +
				`"response_content_type":"","response_content_disposition":""}`,
		},
		{
			name: "download", operation: "download", want: s3.DownloadObject,
			permission: PermissionStorageRead,
			body: `{"category":"documents","object_id":"` + httpEntity +
				`","bucket":"tenant-documents","operation":"download","expires_in_seconds":300,` +
				`"content_length":0,"content_type":"","checksum_sha256":"","upload_id":"",` +
				`"part_number":0,"response_content_type":"","response_content_disposition":""}`,
		},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			authorizer := &fakeHTTPAuthorizer{tenant: httpTenantA}
			objects := &fakeObjectAccess{}
			handler := newObjectAccessTestHandler(t, authorizer, objects)
			response := performJSON(
				handler, http.MethodPost, "/v1/storage/presign",
				httpTenantA, httpIdempotency, test.body,
			)
			if response.Code != http.StatusOK || authorizer.calls != 1 ||
				objects.calls != 1 || objects.request.Operation != test.want ||
				authorizer.permission != test.permission {
				t.Fatalf(
					"supported operation regressed: status=%d auth=%d issue=%d operation=%q permission=%q body=%s",
					response.Code, authorizer.calls, objects.calls, objects.request.Operation,
					authorizer.permission, response.Body.String(),
				)
			}
		})
	}
}

func TestStoragePresignRejectsReservedMultipartBeforeAuthorizationOrIssue(t *testing.T) {
	t.Parallel()
	for _, operation := range []string{"upload_part", "abort_multipart"} {
		operation := operation
		t.Run(operation, func(t *testing.T) {
			t.Parallel()
			authorizer := &fakeHTTPAuthorizer{tenant: httpTenantA}
			objects := &fakeObjectAccess{}
			handler := newObjectAccessTestHandler(t, authorizer, objects)
			body := `{"category":"imports","object_id":"` + httpEntity +
				`","bucket":"imports-quarantine","operation":"` + operation +
				`","expires_in_seconds":300,"content_length":5242880,` +
				`"content_type":"text/csv","checksum_sha256":"` + strings.Repeat("a", 64) +
				`","upload_id":"caller-controlled-upload-id","part_number":1,` +
				`"response_content_type":"","response_content_disposition":""}`
			response := performJSON(
				handler, http.MethodPost, "/v1/storage/presign",
				httpTenantA, httpIdempotency, body,
			)
			if response.Code != http.StatusBadRequest ||
				!strings.Contains(response.Body.String(), `"code":"invalid_request"`) ||
				authorizer.calls != 0 || objects.calls != 0 {
				t.Fatalf("reserved multipart escaped fail-closed boundary: status=%d auth=%d issue=%d body=%s",
					response.Code, authorizer.calls, objects.calls, response.Body.String())
			}
		})
	}
}

func TestImportRunRejectsMultipartAndUsesVerifiedJobSource(t *testing.T) {
	t.Parallel()
	runner := &fakeImportRunner{}
	source := &fakeImportSource{}
	repository := &fakeContactsRepository{importJob: contactspg.ImportJob{
		SourceObjectID: httpEntity, Format: "csv", Status: "uploaded",
	}}
	handler := newTestHandlerWithImportSource(
		t, &fakeOnboardingRepository{}, repository, runner,
		&fakeProtector{}, &fakeObjectAccess{}, source, 1024,
	)

	multipartRequest := httptest.NewRequest(
		http.MethodPost, "/v1/contact-imports/"+httpEntity+"/run",
		strings.NewReader("caller-controlled-file"),
	)
	multipartRequest.Header.Set("Content-Type", "multipart/form-data; boundary=attacker")
	multipartRequest.Header.Set("X-Tenant-ID", httpTenantA)
	multipartRequest.Header.Set("Idempotency-Key", httpIdempotency)
	multipartResponse := httptest.NewRecorder()
	handler.ServeHTTP(multipartResponse, multipartRequest)
	if multipartResponse.Code != http.StatusUnsupportedMediaType ||
		source.calls.Load() != 0 || runner.calls.Load() != 0 {
		t.Fatalf("multipart reached source/runner: status=%d source=%d runner=%d body=%s",
			multipartResponse.Code, source.calls.Load(), runner.calls.Load(), multipartResponse.Body.String())
	}

	body := `{"format":"csv","mapping":{"msisdn":0,"first_name":-1,"last_name":-1,"custom":{}},"duplicate_policy":"skip","has_header":false}`
	response := performJSON(
		handler, http.MethodPost, "/v1/contact-imports/"+httpEntity+"/run",
		httpTenantA, "phase2-test-key-00000009", body,
	)
	if response.Code != http.StatusOK || source.calls.Load() != 1 ||
		runner.calls.Load() != 1 || !runner.completed.Load() || !source.closed.Load() ||
		source.id != httpEntity || source.format != "csv" ||
		source.scope.TenantID != httpTenantA || source.scope.ActorID != httpActor {
		t.Fatalf("verified source binding failed: status=%d source=%d runner=%d closed=%t scope=%#v id=%q format=%q body=%s",
			response.Code, source.calls.Load(), runner.calls.Load(), source.closed.Load(),
			source.scope, source.id, source.format, response.Body.String())
	}
}

func TestImportPreviewUsesVerifiedSourceAndMapsIntegrityFailureSafely(t *testing.T) {
	t.Parallel()
	input := `{"source_object_id":"` + httpEntity + `","format":"csv",` +
		`"mapping":{"msisdn":0,"first_name":-1,"last_name":-1,"custom":{}},` +
		`"duplicate_policy":"skip","has_header":false}`
	for _, test := range []struct {
		name       string
		source     *fakeImportSource
		wantStatus int
		wantCode   string
		retryable  bool
	}{
		{name: "verified", source: &fakeImportSource{}, wantStatus: http.StatusOK},
		{name: "invalid source request", source: &fakeImportSource{err: objectstore.ErrInvalidImportSourceRequest}, wantStatus: http.StatusBadRequest, wantCode: "invalid_import_source"},
		{name: "source not ready", source: &fakeImportSource{err: objectstore.ErrImportSourceNotReady}, wantStatus: http.StatusConflict, wantCode: "import_source_not_ready"},
		{name: "format mismatch", source: &fakeImportSource{err: objectstore.ErrImportSourceFormatMismatch}, wantStatus: http.StatusUnprocessableEntity, wantCode: "import_source_format_mismatch"},
		{name: "integrity mismatch", source: &fakeImportSource{err: objectstore.ErrImportSourceIntegrity}, wantStatus: http.StatusUnprocessableEntity, wantCode: "import_source_verification_failed"},
		{name: "source unavailable", source: &fakeImportSource{err: objectstore.ErrImportSourceUnavailable}, wantStatus: http.StatusServiceUnavailable, wantCode: "import_source_unavailable", retryable: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := newTestHandlerWithImportSource(
				t, &fakeOnboardingRepository{}, &fakeContactsRepository{},
				&fakeImportRunner{}, &fakeProtector{}, &fakeObjectAccess{}, test.source, 1024,
			)
			response := performJSON(
				handler, http.MethodPost, "/v1/contact-imports/preview",
				httpTenantA, "", input,
			)
			if response.Code != test.wantStatus ||
				(test.wantCode != "" && !strings.Contains(response.Body.String(), `"code":"`+test.wantCode+`"`)) ||
				(test.wantCode != "" && !strings.Contains(response.Body.String(), `"retryable":`+strconv.FormatBool(test.retryable))) ||
				(test.source.err != nil && strings.Contains(response.Body.String(), test.source.err.Error())) {
				t.Fatalf("unexpected preview response: status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
}

func TestImportRunMapsRepositorySourceVerificationFailures(t *testing.T) {
	t.Parallel()
	body := `{"format":"csv","mapping":{"msisdn":0,"first_name":-1,"last_name":-1,"custom":{}},"duplicate_policy":"skip","has_header":false}`
	for _, test := range []struct {
		name       string
		err        error
		wantStatus int
		code       string
	}{
		{name: "binding changed", err: contactspg.ErrSourceBinding, wantStatus: http.StatusConflict, code: "import_source_changed"},
		{name: "integrity mismatch", err: contactspg.ErrSourceIntegrity, wantStatus: http.StatusUnprocessableEntity, code: "import_source_verification_failed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			runner := &fakeImportRunner{err: test.err}
			source := &fakeImportSource{}
			repository := &fakeContactsRepository{importJob: contactspg.ImportJob{
				SourceObjectID: httpEntity, Format: "csv", Status: "uploaded",
			}}
			handler := newTestHandlerWithImportSource(
				t, &fakeOnboardingRepository{}, repository, runner,
				&fakeProtector{}, &fakeObjectAccess{}, source, 1024,
			)
			response := performJSON(
				handler, http.MethodPost, "/v1/contact-imports/"+httpEntity+"/run",
				httpTenantA, "phase2-test-key-source-error", body,
			)
			if response.Code != test.wantStatus ||
				!strings.Contains(response.Body.String(), `"code":"`+test.code+`"`) ||
				!strings.Contains(response.Body.String(), `"retryable":false`) ||
				strings.Contains(response.Body.String(), test.err.Error()) ||
				runner.calls.Load() != 1 || !source.closed.Load() {
				t.Fatalf("unexpected run response: status=%d runner=%d closed=%t body=%s",
					response.Code, runner.calls.Load(), source.closed.Load(), response.Body.String())
			}
		})
	}
}

func TestPublicHandlerHasNoAdminReviewMutation(t *testing.T) {
	t.Parallel()
	handler := newTestHandler(t, &fakeOnboardingRepository{}, &fakeContactsRepository{}, &fakeImportRunner{}, &fakeProtector{}, &fakeObjectAccess{})
	response := performJSON(
		handler, http.MethodPost,
		"/v1/admin/onboarding/applications/"+httpEntity+"/reviews",
		httpTenantA, httpIdempotency,
		`{"decision":"approve","reason_code":"verified","reason_text":"ok","policy_version":"v1"}`,
	)
	if response.Code != http.StatusNotFound {
		t.Fatalf("public handler exposed admin mutation: %d", response.Code)
	}
}

type fakeAdminReviewer struct {
	AdminReviewer
	scope platformpg.Scope
	input onboardingpg.ReviewInput
}

func (reviewer *fakeAdminReviewer) ReviewApplication(
	_ context.Context,
	scope platformpg.Scope,
	input onboardingpg.ReviewInput,
) (onboardingpg.Review, error) {
	reviewer.scope, reviewer.input = scope, input
	return onboardingpg.Review{
		ID: input.ID, TargetID: input.TargetID, ActorID: scope.ActorID,
		Decision: input.Decision, ReasonCode: input.ReasonCode,
		ReasonText: input.ReasonText, PolicyVersion: input.PolicyVersion,
		RequestID: scope.RequestID,
	}, nil
}

func TestAdminReviewUsesSeparatePermissionAndServerActor(t *testing.T) {
	t.Parallel()
	idempotency, _ := NewMemoryIdempotencyStore(100, time.Hour)
	authorizer := &fakeHTTPAuthorizer{tenant: httpTenantA}
	reviewer := &fakeAdminReviewer{}
	handler, err := NewAdmin(AdminConfig{
		DeploymentID: httpDeployment, Authorizer: authorizer,
		Principals: PrincipalResolverFunc(testPrincipal),
		Reviewer:   reviewer, Idempotency: idempotency, UUIDs: constantUUIDs{},
	})
	if err != nil {
		t.Fatal(err)
	}
	response := performJSON(
		handler, http.MethodPost,
		"/v1/admin/onboarding/applications/"+httpEntity+"/reviews",
		httpTenantA, httpIdempotency,
		`{"decision":"approve","reason_code":"verified","reason_text":"Evidence checked","policy_version":"2026-08"}`,
	)
	if response.Code != http.StatusCreated {
		t.Fatalf("unexpected admin response: %d %s", response.Code, response.Body.String())
	}
	if authorizer.permission != AdminPermissionOnboardingReview ||
		reviewer.scope.ActorID != httpActor || reviewer.scope.TenantID != httpTenantA ||
		reviewer.input.TargetID != httpEntity || reviewer.input.ReasonCode != "verified" {
		t.Fatalf("review trust boundary failed: permission=%s scope=%#v input=%#v",
			authorizer.permission, reviewer.scope, reviewer.input)
	}
}

func TestMemoryIdempotencySerializesConcurrentSameKey(t *testing.T) {
	t.Parallel()
	store, _ := NewMemoryIdempotencyStore(100, time.Hour)
	request := IdempotencyRequest{
		DeploymentID: httpDeployment, TenantID: httpTenantA,
		ActorID: httpActor, Operation: "test.create", Key: httpIdempotency,
		RequestHash: [32]byte{1},
	}
	var calls atomic.Int64
	var wait sync.WaitGroup
	for range 32 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			response, _, err := store.Execute(context.Background(), request, func() (StoredResponse, error) {
				calls.Add(1)
				return marshalResponse(http.StatusCreated, map[string]string{"id": httpEntity})
			})
			if err != nil || response.Status != http.StatusCreated {
				t.Errorf("execute failed: %#v %v", response, err)
			}
		}()
	}
	wait.Wait()
	if calls.Load() != 1 {
		t.Fatalf("operation executed %d times", calls.Load())
	}
	conflict := request
	conflict.RequestHash = [32]byte{2}
	if _, _, err := store.Execute(context.Background(), conflict, func() (StoredResponse, error) {
		return StoredResponse{}, errors.New("must not run")
	}); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("request hash conflict not detected: %v", err)
	}
}

func TestProductionRejectsProcessLocalIdempotency(t *testing.T) {
	t.Parallel()
	store, _ := NewMemoryIdempotencyStore(100, time.Hour)
	_, err := New(Config{
		DeploymentID: httpDeployment,
		Authorizer:   &fakeHTTPAuthorizer{tenant: httpTenantA},
		Principals:   PrincipalResolverFunc(testPrincipal),
		Onboarding:   &fakeOnboardingRepository{}, Contacts: &fakeContactsRepository{},
		Imports: &fakeImportRunner{}, Protector: &fakeProtector{},
		Objects: &fakeObjectAccess{}, Idempotency: store, Production: true,
	})
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("production accepted volatile idempotency: %v", err)
	}
}

func TestIdempotencyKeyMatchesPublicContractAlphabet(t *testing.T) {
	t.Parallel()
	for _, key := range []string{
		"too-short",
		"fixture key 0000000000",
		"fixture/key/0000000000",
		"fixture-key-0000000000\"",
		strings.Repeat("a", 129),
	} {
		if validIdempotencyKey(key) {
			t.Fatalf("invalid contract key accepted: %q", key)
		}
	}
	if !validIdempotencyKey("Phase2.key_2026:08-24") {
		t.Fatal("valid public-contract key rejected")
	}
}

func newTestHandler(
	t *testing.T,
	onboardingRepository *fakeOnboardingRepository,
	contactsRepository *fakeContactsRepository,
	imports *fakeImportRunner,
	protector *fakeProtector,
	objects *fakeObjectAccess,
) *Handler {
	t.Helper()
	return newTestHandlerWithLimit(
		t, onboardingRepository, contactsRepository, imports, protector,
		objects, defaultMaxFileBytes,
	)
}

func newTestHandlerWithLimit(
	t *testing.T,
	onboardingRepository *fakeOnboardingRepository,
	contactsRepository *fakeContactsRepository,
	imports *fakeImportRunner,
	protector *fakeProtector,
	objects *fakeObjectAccess,
	maxFileBytes int64,
) *Handler {
	return newTestHandlerWithImportSource(
		t, onboardingRepository, contactsRepository, imports, protector,
		objects, &fakeImportSource{}, maxFileBytes,
	)
}

func newTestHandlerWithImportSource(
	t *testing.T,
	onboardingRepository *fakeOnboardingRepository,
	contactsRepository *fakeContactsRepository,
	imports *fakeImportRunner,
	protector *fakeProtector,
	objects *fakeObjectAccess,
	importSource objectstore.ImportSource,
	maxFileBytes int64,
) *Handler {
	t.Helper()
	idempotency, err := NewMemoryIdempotencyStore(100, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := New(Config{
		DeploymentID: httpDeployment,
		Authorizer:   &fakeHTTPAuthorizer{tenant: httpTenantA},
		Principals:   PrincipalResolverFunc(testPrincipal),
		Onboarding:   onboardingRepository, Contacts: contactsRepository,
		Imports: imports, ImportSource: importSource,
		Protector: protector, Objects: objects,
		Lifecycle:   &fakeObjectLifecycle{},
		Idempotency: idempotency, UUIDs: constantUUIDs{},
		MaxFileBytes: maxFileBytes,
	})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func newStorageTestHandler(
	t *testing.T,
	authorizer *fakeHTTPAuthorizer,
	lifecycle *fakeObjectLifecycle,
) *Handler {
	t.Helper()
	idempotency, err := NewMemoryIdempotencyStore(100, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := New(Config{
		DeploymentID: httpDeployment, Authorizer: authorizer,
		Principals: PrincipalResolverFunc(testPrincipal),
		Onboarding: &fakeOnboardingRepository{}, Contacts: &fakeContactsRepository{},
		Imports: &fakeImportRunner{}, ImportSource: &fakeImportSource{},
		Protector: &fakeProtector{},
		Objects:   &fakeObjectAccess{}, Lifecycle: lifecycle,
		Idempotency: idempotency, UUIDs: constantUUIDs{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func newObjectAccessTestHandler(
	t *testing.T,
	authorizer *fakeHTTPAuthorizer,
	objects *fakeObjectAccess,
) *Handler {
	t.Helper()
	idempotency, err := NewMemoryIdempotencyStore(100, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := New(Config{
		DeploymentID: httpDeployment, Authorizer: authorizer,
		Principals: PrincipalResolverFunc(testPrincipal),
		Onboarding: &fakeOnboardingRepository{}, Contacts: &fakeContactsRepository{},
		Imports: &fakeImportRunner{}, ImportSource: &fakeImportSource{},
		Protector: &fakeProtector{},
		Objects:   objects, Lifecycle: &fakeObjectLifecycle{},
		Idempotency: idempotency, UUIDs: constantUUIDs{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func testPrincipal(*http.Request) (platformauth.Principal, bool) {
	return platformauth.Principal{
		SubjectID: httpActor, Kind: platformauth.PrincipalUser,
		Issuer: "https://issuer.example.test",
	}, true
}

type httpHandler interface {
	ServeHTTP(http.ResponseWriter, *http.Request)
}

func performJSON(
	handler httpHandler,
	method, path, tenantID, idempotencyKey, body string,
) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Tenant-ID", tenantID)
	if idempotencyKey != "" {
		request.Header.Set("Idempotency-Key", idempotencyKey)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}
