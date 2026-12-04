package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
	"github.com/kosmazlabs/smsforge/internal/auth/apikey"
	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	"github.com/kosmazlabs/smsforge/internal/auth/jwt"
	"github.com/kosmazlabs/smsforge/internal/auth/session"
)

const (
	controlTenantA    = "20000000-0000-4000-8000-000000000001"
	controlTenantB    = "20000000-0000-4000-8000-000000000002"
	controlSubject    = "30000000-0000-4000-8000-000000000001"
	controlMembership = "40000000-0000-4000-8000-000000000001"
	controlRole       = "50000000-0000-4000-8000-000000000001"
)

type controlVerifier struct{}

func (controlVerifier) Verify(_ context.Context, token string) (platformauth.Principal, jwt.Claims, error) {
	if token != "valid-control-token" {
		return platformauth.Principal{}, jwt.Claims{}, jwt.ErrInvalidSignature
	}
	principal := platformauth.Principal{SubjectID: controlSubject, Kind: platformauth.PrincipalUser, Issuer: "https://issuer.test", AuthSessionID: "95000000-0000-4000-8000-00000000000a"}
	return principal, jwt.Claims{Subject: controlSubject, SessionID: principal.AuthSessionID, AuthenticatorLevel: "aal2"}, nil
}

type controlSessions struct{}

func (controlSessions) Create(context.Context, session.CreateInput) (session.Credentials, error) {
	return session.Credentials{}, session.ErrUnavailable
}
func (controlSessions) Rotate(context.Context, string) (session.Credentials, error) {
	return session.Credentials{}, session.ErrUnavailable
}
func (controlSessions) Authenticate(context.Context, string) (platformauth.Principal, error) {
	return platformauth.Principal{}, session.ErrUnauthorized
}
func (controlSessions) ValidateMutation(context.Context, string, string, string) (platformauth.Principal, error) {
	return platformauth.Principal{}, session.ErrCSRF
}
func (controlSessions) Revoke(context.Context, string, string) error { return session.ErrUnauthorized }
func (controlSessions) SessionCookie(session.Credentials) (*http.Cookie, error) {
	return nil, session.ErrUnavailable
}
func (controlSessions) ClearSessionCookie() *http.Cookie {
	return &http.Cookie{Name: "__Host-sms_session", Path: "/", Secure: true, HttpOnly: true}
}

type controlAPIKeys struct{}

func (controlAPIKeys) Authenticate(context.Context, apikey.AuthenticateRequest) (apikey.Authentication, error) {
	return apikey.Authentication{}, apikey.ErrUnauthorized
}

type controlResolver struct{}

func (controlResolver) ResolveActiveMembership(_ context.Context, subjectID, _ string, _ time.Time) (platformauth.Membership, error) {
	if subjectID != controlSubject {
		return platformauth.Membership{}, platformauth.ErrForbidden
	}
	return platformauth.Membership{
		MembershipID: controlMembership, SubjectID: controlSubject,
		TenantID: controlTenantA, RoleID: controlRole,
	}, nil
}

type controlMemberships struct{}

func (controlMemberships) ListActiveMemberships(context.Context, string, time.Time) ([]authhttp.MembershipSummary, error) {
	return []authhttp.MembershipSummary{}, nil
}

type downstreamRecorder struct {
	mu       sync.Mutex
	calls    int
	identity authhttp.Identity
}

func (recorder *downstreamRecorder) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	recorder.mu.Lock()
	recorder.calls++
	recorder.identity, _ = authhttp.IdentityFromContext(request.Context())
	recorder.mu.Unlock()
	writer.WriteHeader(http.StatusNoContent)
}

type controlStepUp struct {
	mu     sync.Mutex
	err    error
	calls  int
	action string
}

func (authorizer *controlStepUp) Authorize(_ context.Context, _ authhttp.Identity, action string) error {
	authorizer.mu.Lock()
	defer authorizer.mu.Unlock()
	authorizer.calls++
	authorizer.action = action
	return authorizer.err
}

func newControlServer(t testing.TB, stepError error) (*Server, *downstreamRecorder, *downstreamRecorder, *controlStepUp) {
	t.Helper()
	authenticator, err := authhttp.NewAuthenticator(authhttp.AuthenticatorConfig{
		AuthSessions: authhttp.AuthSessionReaderFunc(func(_ context.Context, subject, sessionID string, at time.Time) (authhttp.AuthSessionState, error) {
			return authhttp.AuthSessionState{SubjectID: subject, SessionID: sessionID, AssuranceLevel: "aal2", ValidUntil: at.Add(time.Hour)}, nil
		}),
		Verifier: controlVerifier{}, Sessions: controlSessions{}, APIKeys: controlAPIKeys{},
		MembershipResolver: controlResolver{},
	})
	if err != nil {
		t.Fatal(err)
	}
	authHandler, err := authhttp.NewHandler(authhttp.HandlerConfig{
		Authenticator: authenticator, Sessions: controlSessions{}, Memberships: controlMemberships{},
		AllowedOrigins: []string{"https://panel.example.test"}, Production: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	tenant, admin, step := &downstreamRecorder{}, &downstreamRecorder{}, &controlStepUp{err: stepError}
	server, err := New(Config{Auth: authHandler, Tenant: tenant, Admin: admin, StepUp: step})
	if err != nil {
		t.Fatal(err)
	}
	return server, tenant, admin, step
}

func TestControlTenantScopeUsesCurrentMembership(t *testing.T) {
	t.Parallel()
	server, tenant, _, _ := newControlServer(t, nil)
	request := httptest.NewRequest(http.MethodGet, "/v1/contacts", nil)
	request.Header.Set("Authorization", "Bearer valid-control-token")
	request.Header.Set("X-Tenant-ID", controlTenantA)
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("authorized request failed: status=%d body=%s", response.Code, response.Body.String())
	}
	tenant.mu.Lock()
	if tenant.calls != 1 || tenant.identity.TenantID != controlTenantA || tenant.identity.Principal.SubjectID != controlSubject {
		t.Fatalf("unsafe downstream identity: calls=%d identity=%#v", tenant.calls, tenant.identity)
	}
	tenant.mu.Unlock()

	spoof := httptest.NewRequest(http.MethodGet, "/v1/contacts", nil)
	spoof.Header.Set("Authorization", "Bearer valid-control-token")
	spoof.Header.Set("X-Tenant-ID", controlTenantB)
	spoofResponse := httptest.NewRecorder()
	server.ServeHTTP(spoofResponse, spoof)
	if spoofResponse.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant selector accepted: status=%d body=%s", spoofResponse.Code, spoofResponse.Body.String())
	}
	tenant.mu.Lock()
	defer tenant.mu.Unlock()
	if tenant.calls != 1 {
		t.Fatalf("spoof reached tenant handler: calls=%d", tenant.calls)
	}
}

func TestAdminRouteRequiresFreshPlatformStepUp(t *testing.T) {
	t.Parallel()
	server, _, admin, step := newControlServer(t, errors.New("expired evidence"))
	request := httptest.NewRequest(http.MethodPost, "/v1/admin/onboarding/applications/10000000-0000-4000-8000-000000000001/reviews", nil)
	request.Header.Set("Authorization", "Bearer valid-control-token")
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("admin step-up not enforced: status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	admin.mu.Lock()
	defer admin.mu.Unlock()
	if admin.calls != 0 {
		t.Fatalf("admin handler reached without step-up: %d", admin.calls)
	}
	step.mu.Lock()
	defer step.mu.Unlock()
	if step.calls != 1 || step.action != "platform.review" {
		t.Fatalf("wrong step-up action: calls=%d action=%q", step.calls, step.action)
	}
}

func TestPlatformOpsReadUsesTenantFreeIdentityWithoutStepUp(t *testing.T) {
	t.Parallel()
	server, _, admin, step := newControlServer(t, nil)
	request := httptest.NewRequest(http.MethodGet, "/v1/admin/ops/tenants", nil)
	request.Header.Set("Authorization", "Bearer valid-control-token")
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("platform read failed: status=%d body=%s", response.Code, response.Body.String())
	}
	admin.mu.Lock()
	if admin.calls != 1 || admin.identity.Principal.SubjectID != controlSubject ||
		admin.identity.TenantID != "" || admin.identity.Membership != nil {
		t.Fatalf("unsafe platform identity: calls=%d identity=%#v", admin.calls, admin.identity)
	}
	admin.mu.Unlock()
	step.mu.Lock()
	defer step.mu.Unlock()
	if step.calls != 0 {
		t.Fatalf("read unexpectedly required step-up: calls=%d", step.calls)
	}
}

func TestControlTenantRoutesRejectAPIKeys(t *testing.T) {
	t.Parallel()
	server, tenant, _, _ := newControlServer(t, nil)
	request := httptest.NewRequest(http.MethodGet, "/v1/contacts", nil)
	request.Header.Set("X-API-Key", "never-authorized-on-control-plane")
	request.Header.Set("X-Tenant-ID", controlTenantA)
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("control-plane API key accepted: status=%d body=%s", response.Code, response.Body.String())
	}
	tenant.mu.Lock()
	defer tenant.mu.Unlock()
	if tenant.calls != 0 {
		t.Fatal("API key reached control tenant handler")
	}
}
