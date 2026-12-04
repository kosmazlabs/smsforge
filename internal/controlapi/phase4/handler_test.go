package phase4

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	campaignpg "github.com/kosmazlabs/smsforge/internal/campaign/postgres"
	compliancepg "github.com/kosmazlabs/smsforge/internal/compliance/postgres"
	"github.com/kosmazlabs/smsforge/internal/controlapi/phase2"
	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	testDeployment = "10000000-0000-4000-8000-000000000001"
	testTenantA    = "20000000-0000-4000-8000-000000000001"
	testTenantB    = "20000000-0000-4000-8000-000000000002"
	testActor      = "30000000-0000-4000-8000-000000000001"
	testBrand      = "40000000-0000-4000-8000-000000000001"
	testRequestID  = "50000000-0000-4000-8000-000000000001"
	testIdemKey    = "phase4-test-key-00000001"
)

type testAuthorizer struct {
	mu         sync.Mutex
	tenant     string
	permission string
}

func (authorizer *testAuthorizer) Authorize(
	_ context.Context,
	principal platformauth.Principal,
	tenantID string,
	permission string,
) (platformauth.Authorization, error) {
	authorizer.mu.Lock()
	authorizer.permission = permission
	authorizer.mu.Unlock()
	if tenantID != authorizer.tenant {
		return platformauth.Authorization{}, platformauth.ErrForbidden
	}
	return platformauth.Authorization{
		Principal: principal, TenantID: tenantID, Permission: permission,
		MembershipID: testBrand, RoleID: testBrand,
	}, nil
}

type testUUIDs struct {
	mu      sync.Mutex
	counter uint64
}

func (generator *testUUIDs) New() (string, error) {
	generator.mu.Lock()
	defer generator.mu.Unlock()
	generator.counter++
	return fmt.Sprintf("70000000-0000-4000-8000-%012x", generator.counter), nil
}

type testRepository struct {
	Repository
	mu                      sync.Mutex
	createCalls             int
	createScope             platformpg.Scope
	createTemplateInput     campaignpg.CreateTemplate
	versionCalls            int
	versionInput            campaignpg.AddTemplateVersion
	listCalls               int
	expansionCalls          int
	expansionScope          platformpg.Scope
	expansionInput          campaignpg.EnqueueSnapshotExpansion
	expansionResult         campaignpg.SnapshotExpansion
	expansionGetCalls       int
	expansionGetScope       platformpg.Scope
	expansionGetCampaign    string
	expansionCancelCalls    int
	expansionCancelScope    platformpg.Scope
	expansionCancelCampaign string
	expansionCancelID       string
	expansionCancelReason   string
}

func (repository *testRepository) EnqueueSnapshotExpansion(
	_ context.Context, scope platformpg.Scope, input campaignpg.EnqueueSnapshotExpansion,
) (campaignpg.SnapshotExpansion, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.expansionCalls++
	repository.expansionScope, repository.expansionInput = scope, input
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	return campaignpg.SnapshotExpansion{ID: input.ID, CampaignID: input.CampaignID,
		SnapshotID: input.SnapshotID, SegmentVersionID: input.SegmentVersionID,
		Status: "queued", MaterialHash: strings.Repeat("a", 64), CreatedAt: now, UpdatedAt: now}, nil
}

func (repository *testRepository) GetSnapshotExpansion(
	_ context.Context, scope platformpg.Scope, campaignID string,
) (campaignpg.SnapshotExpansion, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.expansionGetCalls++
	repository.expansionGetScope, repository.expansionGetCampaign = scope, campaignID
	if repository.expansionResult.ID == "" {
		return campaignpg.SnapshotExpansion{}, campaignpg.ErrNotFound
	}
	return repository.expansionResult, nil
}

func (repository *testRepository) CancelSnapshotExpansion(
	_ context.Context, scope platformpg.Scope, campaignID, expansionID, reason string,
) (campaignpg.SnapshotExpansion, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.expansionCancelCalls++
	repository.expansionCancelScope = scope
	repository.expansionCancelCampaign, repository.expansionCancelID = campaignID, expansionID
	repository.expansionCancelReason = reason
	if repository.expansionResult.ID == "" {
		return campaignpg.SnapshotExpansion{}, campaignpg.ErrInvalidState
	}
	result := repository.expansionResult
	result.Status, result.CancellationReason = "cancel_requested", reason
	return result, nil
}

func (repository *testRepository) CreateTemplate(
	_ context.Context,
	scope platformpg.Scope,
	input campaignpg.CreateTemplate,
) (campaignpg.Template, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.createCalls++
	repository.createScope = scope
	repository.createTemplateInput = input
	return campaignpg.Template{
		ID: input.ID, BrandID: input.BrandID, Name: input.Name,
		MessageClass: input.MessageClass, Status: "draft",
		CreatedAt: time.Date(2026, 8, 24, 10, 0, 0, 0, time.UTC),
		UpdatedAt: time.Date(2026, 8, 24, 10, 0, 0, 0, time.UTC),
	}, nil
}

func (repository *testRepository) AddTemplateVersion(
	_ context.Context,
	_ platformpg.Scope,
	input campaignpg.AddTemplateVersion,
) (campaignpg.TemplateVersion, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.versionCalls++
	repository.versionInput = input
	return campaignpg.TemplateVersion{
		ID: input.ID, TemplateID: input.TemplateID, Version: 1,
		PolicyVersion: input.PolicyVersion, ReviewStatus: "draft",
		CreatedAt: time.Date(2026, 8, 24, 10, 1, 0, 0, time.UTC),
	}, nil
}

func (repository *testRepository) ListTemplates(
	context.Context,
	platformpg.Scope,
	campaignpg.PageRequest,
) (campaignpg.TemplatePage, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.listCalls++
	return campaignpg.TemplatePage{Items: []campaignpg.Template{}}, nil
}

type testConsents struct{ ConsentRepository }

func (*testConsents) GetConsent(
	context.Context,
	platformpg.Scope,
	string,
	[32]byte,
) (compliancepg.Consent, error) {
	return compliancepg.Consent{}, compliancepg.ErrNotFound
}

type testProtector struct {
	mu          sync.Mutex
	plaintext   string
	plaintextID string
	tokenInput  string
	tokenTenant string
}

type testSnapshotFinalizer struct {
	mu      sync.Mutex
	calls   int
	scope   platformpg.Scope
	command SnapshotFinalizeCommand
}

func (finalizer *testSnapshotFinalizer) Finalize(
	_ context.Context,
	scope platformpg.Scope,
	command SnapshotFinalizeCommand,
) (campaignpg.Snapshot, error) {
	finalizer.mu.Lock()
	defer finalizer.mu.Unlock()
	finalizer.calls++
	finalizer.scope = scope
	finalizer.command = command
	return campaignpg.Snapshot{
		ID: command.SnapshotID, CampaignID: command.CampaignID,
		SegmentVersionID:  command.SegmentVersionID,
		TemplateVersionID: "40000000-0000-4000-8000-000000000013",
		PolicyVersion:     "tr-v1", PriceVersion: "local-try-v1",
		TotalCount: 1, EligibleCount: 1,
		FinalizedAt: time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC),
		CreatedAt:   time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC),
	}, nil
}

func (protector *testProtector) ProtectTemplate(
	_ context.Context,
	tenantID string,
	plaintext string,
) (json.RawMessage, [32]byte, error) {
	protector.mu.Lock()
	protector.plaintext, protector.plaintextID = plaintext, tenantID
	protector.mu.Unlock()
	return json.RawMessage(`{"ciphertext":"opaque"}`), sha256.Sum256([]byte(plaintext)), nil
}

func (protector *testProtector) MSISDNToken(_ context.Context, tenantID, recipient string) ([32]byte, error) {
	protector.mu.Lock()
	protector.tokenInput, protector.tokenTenant = recipient, tenantID
	protector.mu.Unlock()
	return [32]byte{1}, nil
}

type testStepUp struct{ calls int }

func (stepUp *testStepUp) Authorize(context.Context, authhttp.Identity, string) error {
	stepUp.calls++
	return nil
}

func TestTemplateHTTPBindsTenantProtectsBodyAndReplays(t *testing.T) {
	t.Parallel()
	repository := &testRepository{}
	protector := &testProtector{}
	handler := newTestHandler(t, repository, protector)

	createBody := `{"brand_id":"` + testBrand + `","name":"Sipariş","message_class":"transactional"}`
	first := performJSON(handler, http.MethodPost, "/v1/templates", testTenantA, testIdemKey, createBody)
	second := performJSON(handler, http.MethodPost, "/v1/templates", testTenantA, testIdemKey, createBody)
	if first.Code != http.StatusCreated || second.Code != http.StatusCreated {
		t.Fatalf("create status=%d/%d bodies=%s %s", first.Code, second.Code, first.Body.String(), second.Body.String())
	}
	if second.Header().Get("Idempotency-Replayed") != "true" {
		t.Fatal("idempotent replay was not marked")
	}
	repository.mu.Lock()
	if repository.createCalls != 1 || repository.createScope.TenantID != testTenantA ||
		repository.createScope.ActorID != testActor || repository.createScope.DeploymentID != testDeployment {
		t.Fatalf("untrusted HTTP scope reached repository: calls=%d scope=%#v", repository.createCalls, repository.createScope)
	}
	templateID := repository.createTemplateInput.ID
	repository.mu.Unlock()

	secret := "Kodunuz {{code}}; kimseyle paylaşmayın"
	versionBody := `{"body":"` + secret + `","variable_schema":{"code":"string"},"policy_version":"tr-v1"}`
	version := performJSON(handler, http.MethodPost, "/v1/templates/"+templateID+"/versions",
		testTenantA, "phase4-version-key-0000001", versionBody)
	if version.Code != http.StatusCreated {
		t.Fatalf("version status=%d body=%s", version.Code, version.Body.String())
	}
	if strings.Contains(version.Body.String(), secret) || strings.Contains(version.Body.String(), "ciphertext") {
		t.Fatalf("template plaintext/ciphertext leaked: %s", version.Body.String())
	}
	protector.mu.Lock()
	if protector.plaintext != secret || protector.plaintextID != testTenantA {
		t.Fatalf("protector binding mismatch: tenant=%q plaintext=%q", protector.plaintextID, protector.plaintext)
	}
	protector.mu.Unlock()
	repository.mu.Lock()
	if repository.versionCalls != 1 || string(repository.versionInput.BodyCiphertext) != `{"ciphertext":"opaque"}` {
		t.Fatalf("repository did not receive exactly protected content: %#v", repository.versionInput)
	}
	repository.mu.Unlock()
}

func TestTenantSpoofDuplicateHeaderAndBodyTenantFailClosed(t *testing.T) {
	t.Parallel()
	repository := &testRepository{}
	handler := newTestHandler(t, repository, &testProtector{})
	body := `{"brand_id":"` + testBrand + `","name":"Template","message_class":"commercial"}`

	spoof := performJSON(handler, http.MethodPost, "/v1/templates", testTenantB, testIdemKey, body)
	if spoof.Code != http.StatusForbidden {
		t.Fatalf("tenant spoof status=%d body=%s", spoof.Code, spoof.Body.String())
	}

	request := httptest.NewRequest(http.MethodPost, "/v1/templates", strings.NewReader(body))
	request.Header["X-Tenant-Id"] = []string{testTenantA, testTenantB}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", testIdemKey)
	duplicate := httptest.NewRecorder()
	handler.ServeHTTP(duplicate, request)
	if duplicate.Code != http.StatusBadRequest {
		t.Fatalf("duplicate tenant selector status=%d", duplicate.Code)
	}

	withTenantBody := `{"tenant_id":"` + testTenantB + `","brand_id":"` + testBrand + `","name":"Template","message_class":"commercial"}`
	unknown := performJSON(handler, http.MethodPost, "/v1/templates", testTenantA, testIdemKey, withTenantBody)
	if unknown.Code != http.StatusBadRequest || !strings.Contains(unknown.Body.String(), "invalid_request") {
		t.Fatalf("body tenant selector accepted: %d %s", unknown.Code, unknown.Body.String())
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.createCalls != 0 {
		t.Fatalf("spoof requests reached repository %d times", repository.createCalls)
	}
}

func TestJSONCapPaginationAndStepUpAreFailClosed(t *testing.T) {
	t.Parallel()
	repository := &testRepository{}
	handler := newTestHandlerWithLimit(t, repository, &testProtector{}, 1024)

	large := `{"brand_id":"` + testBrand + `","name":"` + strings.Repeat("x", 2048) + `","message_class":"commercial"}`
	tooLarge := performJSON(handler, http.MethodPost, "/v1/templates", testTenantA, testIdemKey, large)
	if tooLarge.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized JSON status=%d body=%s", tooLarge.Code, tooLarge.Body.String())
	}

	for _, path := range []string{
		"/v1/templates?limit=1&limit=2",
		"/v1/templates?cursor=",
		"/v1/templates?limit=201",
		"/v1/templates?tenant_id=" + testTenantB,
	} {
		response := performJSON(handler, http.MethodGet, path, testTenantA, "", "")
		if response.Code != http.StatusBadRequest {
			t.Fatalf("ambiguous pagination %q status=%d body=%s", path, response.Code, response.Body.String())
		}
	}

	approve := performJSON(
		handler,
		http.MethodPost,
		"/v1/templates/40000000-0000-4000-8000-000000000011/versions/40000000-0000-4000-8000-000000000012/decision",
		testTenantA,
		testIdemKey,
		`{"decision":"approve","reason_code":"approved","reason_text":"independent review","policy_version":"tr-v1"}`,
	)
	if approve.Code != http.StatusForbidden || !strings.Contains(approve.Body.String(), "step_up_required") {
		t.Fatalf("missing verified identity bypassed step-up: %d %s", approve.Code, approve.Body.String())
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.createCalls != 0 || repository.listCalls != 0 {
		t.Fatalf("rejected input reached repository: create=%d list=%d", repository.createCalls, repository.listCalls)
	}
}

func TestProductionRejectsProcessLocalIdempotency(t *testing.T) {
	t.Parallel()
	store, err := phase2.NewMemoryIdempotencyStore(10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_, err = New(Config{
		DeploymentID: testDeployment,
		Authorizer:   &testAuthorizer{tenant: testTenantA},
		Principals:   phase2.PrincipalResolverFunc(testPrincipal),
		Repository:   &testRepository{}, Consents: &testConsents{},
		Protector: &testProtector{}, StepUp: &testStepUp{},
		Idempotency: store, UUIDs: &testUUIDs{}, Production: true,
	})
	if err == nil {
		t.Fatal("production accepted a process-local idempotency store")
	}
}

func TestRecipientNormalizationAndControlCharactersFailBeforePersistence(t *testing.T) {
	t.Parallel()
	repository := &testRepository{}
	protector := &testProtector{}
	handler := newTestHandler(t, repository, protector)

	lookup := performJSON(
		handler, http.MethodPost, "/v1/consents/lookup", testTenantA, "",
		`{"brand_id":"`+testBrand+`","recipient":"0555 111 22 33"}`,
	)
	if lookup.Code != http.StatusNotFound || strings.Contains(lookup.Body.String(), "0555") {
		t.Fatalf("normalized lookup response=%d %s", lookup.Code, lookup.Body.String())
	}
	protector.mu.Lock()
	if protector.tokenInput != "+905551112233" || protector.tokenTenant != testTenantA {
		t.Fatalf("tokenizer received noncanonical recipient: tenant=%q recipient=%q", protector.tokenTenant, protector.tokenInput)
	}
	protector.mu.Unlock()

	invalidRecipient := performJSON(
		handler, http.MethodPost, "/v1/consents/lookup", testTenantA, "",
		`{"brand_id":"`+testBrand+`","recipient":"+90-555-111-2233-ext"}`,
	)
	if invalidRecipient.Code != http.StatusBadRequest {
		t.Fatalf("invalid recipient reached protector/repository: %d %s", invalidRecipient.Code, invalidRecipient.Body.String())
	}
	controlName := performJSON(
		handler, http.MethodPost, "/v1/templates", testTenantA, testIdemKey,
		`{"brand_id":"`+testBrand+`","name":"line\nbreak","message_class":"commercial"}`,
	)
	if controlName.Code != http.StatusBadRequest {
		t.Fatalf("control character name accepted: %d %s", controlName.Code, controlName.Body.String())
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.createCalls != 0 {
		t.Fatalf("invalid text reached repository %d times", repository.createCalls)
	}
}

func TestFinalizeSnapshotBindsTenantAndReplaysExactlyOnce(t *testing.T) {
	t.Parallel()
	repository := &testRepository{}
	finalizer := &testSnapshotFinalizer{}
	store, err := phase2.NewMemoryIdempotencyStore(100, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := New(Config{
		DeploymentID: testDeployment,
		Authorizer:   &testAuthorizer{tenant: testTenantA},
		Principals:   phase2.PrincipalResolverFunc(testPrincipal),
		Repository:   repository, Consents: &testConsents{}, Protector: &testProtector{},
		Snapshots: finalizer, StepUp: &testStepUp{}, Idempotency: store, UUIDs: &testUUIDs{},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := "/v1/campaigns/40000000-0000-4000-8000-000000000011/snapshot/finalize"
	body := `{"segment_version_id":"40000000-0000-4000-8000-000000000012","expected_version":3}`
	first := performJSON(handler, http.MethodPost, path, testTenantA, testIdemKey, body)
	second := performJSON(handler, http.MethodPost, path, testTenantA, testIdemKey, body)
	if first.Code != http.StatusCreated || second.Code != http.StatusCreated ||
		second.Header().Get("Idempotency-Replayed") != "true" {
		t.Fatalf("finalize status=%d/%d replay=%q bodies=%s %s",
			first.Code, second.Code, second.Header().Get("Idempotency-Replayed"),
			first.Body.String(), second.Body.String())
	}
	if strings.Contains(first.Body.String(), testTenantA) || strings.Contains(first.Body.String(), "recipient") {
		t.Fatalf("tenant or recipient material leaked: %s", first.Body.String())
	}
	finalizer.mu.Lock()
	defer finalizer.mu.Unlock()
	if finalizer.calls != 1 || finalizer.scope.TenantID != testTenantA ||
		finalizer.scope.DeploymentID != testDeployment || finalizer.scope.ActorID != testActor ||
		finalizer.command.SnapshotID == "" ||
		finalizer.command.CampaignID != "40000000-0000-4000-8000-000000000011" ||
		finalizer.command.SegmentVersionID != "40000000-0000-4000-8000-000000000012" ||
		finalizer.command.ExpectedVersion != 3 {
		t.Fatalf("snapshot finalizer scope/command mismatch: calls=%d scope=%#v command=%#v",
			finalizer.calls, finalizer.scope, finalizer.command)
	}
}

func TestFinalizeSnapshotRejectsTenantInputAndMissingPort(t *testing.T) {
	t.Parallel()
	repository := &testRepository{}
	handler := newTestHandler(t, repository, &testProtector{})
	path := "/v1/campaigns/40000000-0000-4000-8000-000000000011/snapshot/finalize"
	spoof := performJSON(
		handler, http.MethodPost, path, testTenantA, testIdemKey,
		`{"tenant_id":"20000000-0000-4000-8000-000000000002","segment_version_id":"40000000-0000-4000-8000-000000000012","expected_version":3}`,
	)
	if spoof.Code != http.StatusBadRequest {
		t.Fatalf("tenant selector accepted: %d %s", spoof.Code, spoof.Body.String())
	}
	unavailable := performJSON(
		handler, http.MethodPost, path, testTenantA, "phase4-snapshot-key-0001",
		`{"segment_version_id":"40000000-0000-4000-8000-000000000012","expected_version":3}`,
	)
	if unavailable.Code != http.StatusServiceUnavailable ||
		!strings.Contains(unavailable.Body.String(), "snapshot_unavailable") {
		t.Fatalf("missing snapshot port did not fail closed: %d %s", unavailable.Code, unavailable.Body.String())
	}
}

func TestEnqueueSnapshotExpansionIsIdempotentTenantScopedAndPIIFree(t *testing.T) {
	t.Parallel()
	repository := &testRepository{}
	handler := newTestHandler(t, repository, &testProtector{})
	path := "/v1/campaigns/40000000-0000-4000-8000-000000000011/snapshot/expansions"
	body := `{"segment_version_id":"40000000-0000-4000-8000-000000000012","expected_version":3}`
	first := performJSON(handler, http.MethodPost, path, testTenantA, "phase4-expansion-key-0001", body)
	replay := performJSON(handler, http.MethodPost, path, testTenantA, "phase4-expansion-key-0001", body)
	if first.Code != http.StatusAccepted || replay.Code != http.StatusAccepted ||
		replay.Header().Get("Idempotency-Replayed") != "true" {
		t.Fatalf("expansion status=%d/%d replay=%q body=%s", first.Code, replay.Code,
			replay.Header().Get("Idempotency-Replayed"), first.Body.String())
	}
	serialized := first.Body.String()
	for _, forbidden := range []string{"recipient", "contact_id", "msisdn", "ciphertext", testTenantA} {
		if strings.Contains(strings.ToLower(serialized), forbidden) {
			t.Fatalf("expansion response leaked %q: %s", forbidden, serialized)
		}
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.expansionCalls != 1 || repository.expansionScope.TenantID != testTenantA ||
		repository.expansionScope.DeploymentID != testDeployment || repository.expansionInput.ID == "" ||
		repository.expansionInput.SnapshotID == "" || repository.expansionInput.CampaignID != "40000000-0000-4000-8000-000000000011" ||
		repository.expansionInput.SegmentVersionID != "40000000-0000-4000-8000-000000000012" ||
		repository.expansionInput.ExpectedVersion != 3 {
		t.Fatalf("expansion scope/input mismatch: calls=%d scope=%#v input=%#v",
			repository.expansionCalls, repository.expansionScope, repository.expansionInput)
	}
}

func TestGetAndCancelSnapshotExpansionAreTenantScopedIdempotentAndPIIFree(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	campaignID := "40000000-0000-4000-8000-000000000011"
	expansionID := "40000000-0000-4000-8000-000000000013"
	repository := &testRepository{expansionResult: campaignpg.SnapshotExpansion{
		ID: expansionID, CampaignID: campaignID,
		SnapshotID:       "40000000-0000-4000-8000-000000000014",
		SegmentVersionID: "40000000-0000-4000-8000-000000000012",
		Status:           "running", MaterialHash: strings.Repeat("a", 64),
		ScannedCount: 1000, TotalCount: 900, EligibleCount: 850,
		SuppressedCount: 40, InvalidCount: 10, CreatedAt: now, UpdatedAt: now,
	}}
	handler := newTestHandler(t, repository, &testProtector{})
	path := "/v1/campaigns/" + campaignID + "/snapshot/expansions"
	read := performJSON(handler, http.MethodGet, path, testTenantA, "", "")
	cancelPath := path + "/" + expansionID + "/cancel"
	body := `{"reason_code":"operator_cancel"}`
	first := performJSON(handler, http.MethodPost, cancelPath, testTenantA, "phase4-expansion-cancel-0001", body)
	replay := performJSON(handler, http.MethodPost, cancelPath, testTenantA, "phase4-expansion-cancel-0001", body)
	if read.Code != http.StatusOK || first.Code != http.StatusOK || replay.Code != http.StatusOK ||
		replay.Header().Get("Idempotency-Replayed") != "true" {
		t.Fatalf("status=%d/%d/%d replay=%q read=%s cancel=%s", read.Code, first.Code,
			replay.Code, replay.Header().Get("Idempotency-Replayed"), read.Body.String(), first.Body.String())
	}
	for _, serialized := range []string{read.Body.String(), first.Body.String()} {
		for _, forbidden := range []string{"recipient", "contact_id", "msisdn", "ciphertext", testTenantA} {
			if strings.Contains(strings.ToLower(serialized), forbidden) {
				t.Fatalf("expansion response leaked %q: %s", forbidden, serialized)
			}
		}
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.expansionGetCalls != 1 || repository.expansionGetScope.TenantID != testTenantA ||
		repository.expansionGetCampaign != campaignID || repository.expansionCancelCalls != 1 ||
		repository.expansionCancelScope.TenantID != testTenantA ||
		repository.expansionCancelCampaign != campaignID || repository.expansionCancelID != expansionID ||
		repository.expansionCancelReason != "operator_cancel" {
		t.Fatalf("get/cancel scope mismatch: repository=%#v", repository)
	}
}

func newTestHandler(t *testing.T, repository *testRepository, protector *testProtector) *Handler {
	t.Helper()
	return newTestHandlerWithLimit(t, repository, protector, defaultMaxJSONBytes)
}

func newTestHandlerWithLimit(
	t *testing.T,
	repository *testRepository,
	protector *testProtector,
	maxJSONBytes int64,
) *Handler {
	t.Helper()
	store, err := phase2.NewMemoryIdempotencyStore(100, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := New(Config{
		DeploymentID: testDeployment,
		Authorizer:   &testAuthorizer{tenant: testTenantA},
		Principals:   phase2.PrincipalResolverFunc(testPrincipal),
		Repository:   repository, Consents: &testConsents{}, Protector: protector,
		StepUp: &testStepUp{}, Idempotency: store, UUIDs: &testUUIDs{},
		MaxJSONBytes: maxJSONBytes,
	})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func testPrincipal(*http.Request) (platformauth.Principal, bool) {
	return platformauth.Principal{
		SubjectID: testActor, Kind: platformauth.PrincipalUser,
		Issuer: "https://issuer.example.test",
	}, true
}

func performJSON(
	handler http.Handler,
	method string,
	path string,
	tenantID string,
	idempotencyKey string,
	body string,
) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("X-Request-Id", testRequestID)
	request.Header.Set("X-Tenant-ID", tenantID)
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	if idempotencyKey != "" {
		request.Header.Set("Idempotency-Key", idempotencyKey)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}
