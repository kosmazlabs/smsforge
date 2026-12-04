package customer

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	"github.com/kosmazlabs/smsforge/internal/controlapi/phase2"
	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	testDeployment = "10000000-0000-4000-8000-000000000001"
	testTenant     = "20000000-0000-4000-8000-000000000001"
	testOther      = "20000000-0000-4000-8000-000000000002"
	testActor      = "30000000-0000-4000-8000-000000000001"
	testRequestID  = "40000000-0000-4000-8000-000000000001"
	testIdem       = "customer-test-key-00000001"
)

type testAuthorizer struct {
	mu         sync.Mutex
	permission string
}

type testStepUp struct {
	mu     sync.Mutex
	action string
	err    error
}

func (stepUp *testStepUp) Authorize(_ context.Context, _ authhttp.Identity, action string) error {
	stepUp.mu.Lock()
	defer stepUp.mu.Unlock()
	stepUp.action = action
	return stepUp.err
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
	if tenantID != testTenant {
		return platformauth.Authorization{}, platformauth.ErrForbidden
	}
	return platformauth.Authorization{
		Principal: principal, TenantID: tenantID, Permission: permission,
		MembershipID: testRequestID, RoleID: testRequestID,
	}, nil
}

type testRepository struct {
	mu            sync.Mutex
	inboundCalls  int
	inboundPage   PageRequest
	otpCalls      int
	otpMutation   Mutation
	otpUpdate     OTPConfigUpdate
	companyCalls  int
	companyUpdate CompanyUpdate
}

func (repository *testRepository) Inbound(
	_ context.Context, _ platformpg.Scope, page PageRequest,
) (json.RawMessage, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.inboundCalls++
	repository.inboundPage = page
	return json.RawMessage(`{"items":[]}`), nil
}

func (*testRepository) AuditEvidence(context.Context, platformpg.Scope, PageRequest) (json.RawMessage, error) {
	return json.RawMessage(`{"items":[]}`), nil
}
func (*testRepository) ESignSessions(context.Context, platformpg.Scope, PageRequest) (json.RawMessage, error) {
	return json.RawMessage(`{"items":[]}`), nil
}
func (*testRepository) Company(context.Context, platformpg.Scope) (json.RawMessage, error) {
	return json.RawMessage(`{"tenant_id":"20000000-0000-4000-8000-000000000001"}`), nil
}
func (repository *testRepository) UpdateCompany(
	_ context.Context, mutation Mutation, update CompanyUpdate,
) (json.RawMessage, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.companyCalls++
	repository.companyUpdate = update
	return json.RawMessage(`{"tenant_id":"20000000-0000-4000-8000-000000000001"}`), nil
}
func (*testRepository) Team(context.Context, platformpg.Scope, PageRequest) (json.RawMessage, error) {
	return json.RawMessage(`{"items":[]}`), nil
}
func (*testRepository) OTPConfig(context.Context, platformpg.Scope) (json.RawMessage, error) {
	return json.RawMessage(`{"version":1}`), nil
}
func (repository *testRepository) UpdateOTPConfig(
	_ context.Context, mutation Mutation, update OTPConfigUpdate,
) (json.RawMessage, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.otpCalls++
	repository.otpMutation = mutation
	repository.otpUpdate = update
	return json.RawMessage(`{"version":2}`), nil
}
func (*testRepository) OTPMetrics(context.Context, platformpg.Scope) (json.RawMessage, error) {
	return json.RawMessage(`{"submitted":0}`), nil
}
func (*testRepository) Integrations(context.Context, platformpg.Scope) (json.RawMessage, error) {
	return json.RawMessage(`{"items":[]}`), nil
}

func TestInboundRequiresExactPermissionAndForwardsBoundedPage(t *testing.T) {
	t.Parallel()
	repository := &testRepository{}
	authorizer := &testAuthorizer{}
	handler := newTestHandler(t, repository, authorizer)

	response := performRequest(handler, http.MethodGet, "/v1/inbound?limit=25", testTenant, "", "")
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	authorizer.mu.Lock()
	permission := authorizer.permission
	authorizer.mu.Unlock()
	if permission != PermissionInboundRead {
		t.Fatalf("permission=%q", permission)
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.inboundCalls != 1 || repository.inboundPage.Limit != 25 || repository.inboundPage.Cursor != "" {
		t.Fatalf("calls=%d page=%+v", repository.inboundCalls, repository.inboundPage)
	}
}

func TestInvalidCursorAndTenantFailBeforeRepository(t *testing.T) {
	t.Parallel()
	repository := &testRepository{}
	handler := newTestHandler(t, repository, &testAuthorizer{})

	invalid := performRequest(handler, http.MethodGet, "/v1/inbound?cursor=not-signed", testTenant, "", "")
	if invalid.Code != http.StatusBadRequest || !strings.Contains(invalid.Body.String(), "invalid_cursor") {
		t.Fatalf("invalid cursor response=%d %s", invalid.Code, invalid.Body.String())
	}
	crossTenant := performRequest(handler, http.MethodGet, "/v1/inbound", testOther, "", "")
	if crossTenant.Code != http.StatusForbidden || !strings.Contains(crossTenant.Body.String(), "permission_denied") {
		t.Fatalf("cross tenant response=%d %s", crossTenant.Code, crossTenant.Body.String())
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.inboundCalls != 0 {
		t.Fatalf("rejected requests reached repository: %d", repository.inboundCalls)
	}
}

func TestOTPUpdateNeverAcceptsCodeOrClassificationBypass(t *testing.T) {
	t.Parallel()
	repository := &testRepository{}
	handler := newTestHandler(t, repository, &testAuthorizer{})
	valid := `{"expected_version":1,"code_length":6,"ttl_seconds":300,"max_attempts":5,` +
		`"per_recipient_minute":1,"per_recipient_hour":5,"per_recipient_day":15,` +
		`"server_classification_required":true}`

	withCode := strings.TrimSuffix(valid, "}") + `,"code":"123456"}`
	response := performRequest(handler, http.MethodPatch, "/v1/otp/config", testTenant, testIdem, withCode)
	if response.Code != http.StatusBadRequest || strings.Contains(response.Body.String(), "123456") {
		t.Fatalf("OTP code field response=%d %s", response.Code, response.Body.String())
	}
	bypass := strings.Replace(valid, `"server_classification_required":true`, `"server_classification_required":false`, 1)
	response = performRequest(handler, http.MethodPatch, "/v1/otp/config", testTenant, testIdem, bypass)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("classification bypass response=%d %s", response.Code, response.Body.String())
	}
	response = performRequest(handler, http.MethodPatch, "/v1/otp/config", testTenant, testIdem, valid)
	if response.Code != http.StatusOK {
		t.Fatalf("valid response=%d %s", response.Code, response.Body.String())
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.otpCalls != 1 || !repository.otpUpdate.ServerClassificationRequired ||
		repository.otpMutation.Scope.TenantID != testTenant || repository.otpMutation.RequestHash == ([32]byte{}) {
		t.Fatalf("calls=%d update=%+v mutation=%+v", repository.otpCalls, repository.otpUpdate, repository.otpMutation)
	}
}

func TestCompanyUpdateCannotMutateLegalIdentity(t *testing.T) {
	t.Parallel()
	repository := &testRepository{}
	handler := newTestHandler(t, repository, &testAuthorizer{})
	body := `{"expected_updated_at":"2026-08-24T12:00:00Z","timezone":"Europe/Istanbul",` +
		`"quiet_start":"21:00","quiet_end":"09:00","default_transliteration":false,` +
		`"locale":"tr-TR","legal_name":"mutate-me"}`
	response := performRequest(handler, http.MethodPatch, "/v1/settings/company", testTenant, testIdem, body)
	if response.Code != http.StatusBadRequest || strings.Contains(response.Body.String(), "mutate-me") {
		t.Fatalf("legal identity response=%d %s", response.Code, response.Body.String())
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.companyCalls != 0 {
		t.Fatal("legal identity mutation reached repository")
	}
}

func TestCustomerMutationsRequireFreshStepUpBeforeRepository(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		path       string
		body       string
		wantAction string
	}{
		{
			name: "OTP policy", path: "/v1/otp/config", wantAction: "customer.otp_policy.update",
			body: `{"expected_version":1,"code_length":6,"ttl_seconds":300,"max_attempts":5,` +
				`"per_recipient_minute":1,"per_recipient_hour":5,"per_recipient_day":15,` +
				`"server_classification_required":true}`,
		},
		{
			name: "company defaults", path: "/v1/settings/company", wantAction: "settings.company.update",
			body: `{"expected_updated_at":"2026-08-24T12:00:00Z","timezone":"Europe/Istanbul",` +
				`"quiet_start":"21:00","quiet_end":"09:00","default_transliteration":false,"locale":"tr-TR"}`,
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			repository := &testRepository{}
			stepUp := &testStepUp{err: errors.New("fresh evidence missing")}
			handler := newTestHandlerWithStepUp(t, repository, &testAuthorizer{}, stepUp)
			response := performRequest(handler, http.MethodPatch, test.path, testTenant, testIdem, test.body)
			if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "step_up_required") {
				t.Fatalf("step-up denial response=%d %s", response.Code, response.Body.String())
			}
			stepUp.mu.Lock()
			action := stepUp.action
			stepUp.mu.Unlock()
			if action != test.wantAction {
				t.Fatalf("step-up action=%q want=%q", action, test.wantAction)
			}
			repository.mu.Lock()
			defer repository.mu.Unlock()
			if repository.otpCalls != 0 || repository.companyCalls != 0 {
				t.Fatalf("denied step-up reached repository: otp=%d company=%d", repository.otpCalls, repository.companyCalls)
			}
		})
	}
}

func TestSecurityProjectionIsReadOnlyAndFailClosed(t *testing.T) {
	t.Parallel()
	handler := newTestHandler(t, &testRepository{}, &testAuthorizer{})
	response := performRequest(handler, http.MethodGet, "/v1/settings/security", testTenant, "", "")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"required_assurance_level":"aal2"`) ||
		!strings.Contains(response.Body.String(), `"fake_adapter_allowed_in_production":false`) ||
		!strings.Contains(response.Body.String(), `"plaintext_storage_allowed":false`) {
		t.Fatalf("security response=%d %s", response.Code, response.Body.String())
	}
	mutation := performRequest(handler, http.MethodPatch, "/v1/settings/security", testTenant, testIdem, `{}`)
	if mutation.Code != http.StatusNotFound {
		t.Fatalf("security mutation route unexpectedly exists: %d %s", mutation.Code, mutation.Body.String())
	}
}

func newTestHandler(t *testing.T, repository Repository, authorizer platformauth.Authorizer) *Handler {
	return newTestHandlerWithStepUp(t, repository, authorizer, &testStepUp{})
}

func newTestHandlerWithStepUp(
	t *testing.T,
	repository Repository,
	authorizer platformauth.Authorizer,
	stepUp StepUpAuthorizer,
) *Handler {
	t.Helper()
	handler, err := New(Config{
		DeploymentID: testDeployment, Authorizer: authorizer, Repository: repository, StepUp: stepUp,
		Principals: phase2.PrincipalResolverFunc(func(*http.Request) (platformauth.Principal, bool) {
			return platformauth.Principal{
				SubjectID: testActor, Kind: platformauth.PrincipalUser,
				Issuer: "https://issuer.example.test", AuthenticatedAt: time.Now().UTC(),
			}, true
		}),
		Identities: StepUpIdentityResolverFunc(func(*http.Request) (authhttp.Identity, bool) {
			return authhttp.Identity{
				Principal: platformauth.Principal{
					SubjectID: testActor, Kind: platformauth.PrincipalUser,
					Issuer: "https://issuer.example.test", AuthenticatedAt: time.Now().UTC(),
				},
				TenantID: testTenant, Credential: authhttp.CredentialBearer,
			}, true
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func performRequest(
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
