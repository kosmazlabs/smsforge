package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
	"github.com/kosmazlabs/smsforge/internal/auth/apikey"
	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	"github.com/kosmazlabs/smsforge/internal/auth/jwt"
	"github.com/kosmazlabs/smsforge/internal/auth/session"
	messagequery "github.com/kosmazlabs/smsforge/internal/messageapi/postgres"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	testDeployment = "10000000-0000-4000-8000-000000000001"
	testTenantA    = "20000000-0000-4000-8000-000000000001"
	testTenantB    = "20000000-0000-4000-8000-000000000002"
	testSubject    = "30000000-0000-4000-8000-000000000001"
	testMembership = "40000000-0000-4000-8000-000000000001"
	testRole       = "50000000-0000-4000-8000-000000000001"
	testAPIKeyID   = "60000000-0000-4000-8000-000000000001"
)

type apiKeys struct{}

func (apiKeys) Authenticate(_ context.Context, request apikey.AuthenticateRequest) (apikey.Authentication, error) {
	if request.Plaintext != "secret-test-api-key" || !request.RemoteAddress.IsValid() {
		return apikey.Authentication{}, apikey.ErrUnauthorized
	}
	return apikey.Authentication{
		Principal: platformauth.Principal{SubjectID: testSubject, Kind: platformauth.PrincipalServiceAccount, Issuer: "api-key"},
		TenantID:  testTenantA, KeyID: testAPIKeyID, Scopes: []string{request.RequiredScope},
	}, nil
}

type verifier struct{}

func (verifier) Verify(_ context.Context, token string) (platformauth.Principal, jwt.Claims, error) {
	if token != "valid-user-token" {
		return platformauth.Principal{}, jwt.Claims{}, jwt.ErrInvalidSignature
	}
	principal := platformauth.Principal{SubjectID: testSubject, Kind: platformauth.PrincipalUser, Issuer: "https://issuer.test", AuthSessionID: "95000000-0000-4000-8000-00000000000a"}
	return principal, jwt.Claims{Subject: testSubject, SessionID: principal.AuthSessionID, AuthenticatorLevel: "aal2"}, nil
}

func liveAuthSessionFixture(_ context.Context, subject, sessionID string, at time.Time) (authhttp.AuthSessionState, error) {
	return authhttp.AuthSessionState{SubjectID: subject, SessionID: sessionID, AssuranceLevel: "aal2", ValidUntil: at.Add(time.Hour)}, nil
}

type sessions struct{}

func (sessions) Create(context.Context, session.CreateInput) (session.Credentials, error) {
	return session.Credentials{}, session.ErrUnavailable
}
func (sessions) Rotate(context.Context, string) (session.Credentials, error) {
	return session.Credentials{}, session.ErrUnavailable
}
func (sessions) Authenticate(context.Context, string) (platformauth.Principal, error) {
	return platformauth.Principal{}, session.ErrUnauthorized
}
func (sessions) ValidateMutation(context.Context, string, string, string) (platformauth.Principal, error) {
	return platformauth.Principal{}, session.ErrCSRF
}
func (sessions) Revoke(context.Context, string, string) error { return session.ErrUnauthorized }
func (sessions) SessionCookie(session.Credentials) (*http.Cookie, error) {
	return nil, session.ErrUnavailable
}
func (sessions) ClearSessionCookie() *http.Cookie {
	return &http.Cookie{Name: "__Host-sms_session", Path: "/", Secure: true, HttpOnly: true}
}

type resolver struct{}

func (resolver) ResolveActiveMembership(_ context.Context, subjectID, _ string, _ time.Time) (platformauth.Membership, error) {
	if subjectID != testSubject {
		return platformauth.Membership{}, platformauth.ErrForbidden
	}
	return platformauth.Membership{
		MembershipID: testMembership, SubjectID: testSubject, TenantID: testTenantA,
		RoleID: testRole, Permissions: []string{"message.read", "message.send", "otp.send", "otp.verify"},
	}, nil
}

type memberships struct{}

func (memberships) ListActiveMemberships(context.Context, string, time.Time) ([]authhttp.MembershipSummary, error) {
	return []authhttp.MembershipSummary{}, nil
}

type submitRecorder struct {
	mu    sync.Mutex
	calls int
}

func (recorder *submitRecorder) Submit(context.Context, worker.SubmitCommand) (worker.Response, bool, error) {
	recorder.mu.Lock()
	recorder.calls++
	recorder.mu.Unlock()
	return worker.Response{}, false, worker.ErrUnavailable
}

type previewRecorder struct {
	mu    sync.Mutex
	calls int
}

func (recorder *previewRecorder) Preview(context.Context, worker.SubmitCommand) (worker.PreviewResponse, error) {
	recorder.mu.Lock()
	recorder.calls++
	recorder.mu.Unlock()
	return worker.PreviewResponse{}, worker.ErrUnavailable
}

type queryRecorder struct {
	mu        sync.Mutex
	scope     platformpostgres.Scope
	page      messagequery.PageRequest
	listCalls int
}

func (recorder *queryRecorder) ListMessages(_ context.Context, scope platformpostgres.Scope, page messagequery.PageRequest) (messagequery.MessagePage, error) {
	recorder.mu.Lock()
	recorder.scope, recorder.page, recorder.listCalls = scope, page, recorder.listCalls+1
	recorder.mu.Unlock()
	return messagequery.MessagePage{Items: []messagequery.Message{}}, nil
}
func (*queryRecorder) GetMessage(context.Context, platformpostgres.Scope, string) (messagequery.Message, error) {
	return messagequery.Message{}, messagequery.ErrNotFound
}
func (*queryRecorder) ListEvents(context.Context, platformpostgres.Scope, string, messagequery.PageRequest) (messagequery.EventPage, error) {
	return messagequery.EventPage{Items: []messagequery.Event{}}, nil
}
func (*queryRecorder) GetBatch(context.Context, platformpostgres.Scope, string) (messagequery.Batch, error) {
	return messagequery.Batch{}, messagequery.ErrNotFound
}

type stepUp struct{ err error }

func (authorizer stepUp) Authorize(context.Context, authhttp.Identity, string) error {
	return authorizer.err
}

func newServer(t testing.TB, stepError error) (*Server, *submitRecorder, *previewRecorder, *queryRecorder) {
	t.Helper()
	authenticator, err := authhttp.NewAuthenticator(authhttp.AuthenticatorConfig{
		AuthSessions: authhttp.AuthSessionReaderFunc(liveAuthSessionFixture),
		Verifier:     verifier{}, Sessions: sessions{}, APIKeys: apiKeys{},
		MembershipResolver: resolver{}, RemoteIP: staticRemoteIP{},
	})
	if err != nil {
		t.Fatal(err)
	}
	authHandler, err := authhttp.NewHandler(authhttp.HandlerConfig{
		Authenticator: authenticator, Sessions: sessions{}, Memberships: memberships{},
		AllowedOrigins: []string{"https://panel.example.test"}, Production: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	submitter, previewer, queries := &submitRecorder{}, &previewRecorder{}, &queryRecorder{}
	server, err := New(Config{
		DeploymentID: testDeployment, Auth: authHandler, Submitter: submitter,
		Previewer: previewer, Queries: queries, StepUp: stepUp{err: stepError},
	})
	if err != nil {
		t.Fatal(err)
	}
	return server, submitter, previewer, queries
}

type staticRemoteIP struct{}

func (staticRemoteIP) ResolveRemoteIP(*http.Request) (netip.Addr, error) {
	return netip.MustParseAddr("192.0.2.10"), nil
}

func TestAPIKeyTenantComesFromServerRecordAndSpoofFails(t *testing.T) {
	t.Parallel()
	server, _, _, queries := newServer(t, nil)

	request := httptest.NewRequest(http.MethodGet, "/v1/messages?limit=200", nil)
	request.Header.Set("X-API-Key", "secret-test-api-key")
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("record-derived tenant failed: status=%d body=%s", response.Code, response.Body.String())
	}
	queries.mu.Lock()
	if queries.listCalls != 1 || queries.scope.TenantID != testTenantA ||
		queries.scope.DeploymentID != testDeployment || queries.scope.ActorID != testSubject ||
		queries.page.Limit != 200 {
		t.Fatalf("unsafe query scope: %#v page=%#v calls=%d", queries.scope, queries.page, queries.listCalls)
	}
	queries.mu.Unlock()

	spoof := httptest.NewRequest(http.MethodGet, "/v1/messages", nil)
	spoof.Header.Set("X-API-Key", "secret-test-api-key")
	spoof.Header.Set("X-Tenant-ID", testTenantB)
	spoofResponse := httptest.NewRecorder()
	server.ServeHTTP(spoofResponse, spoof)
	if spoofResponse.Code != http.StatusForbidden {
		t.Fatalf("tenant spoof accepted: status=%d body=%s", spoofResponse.Code, spoofResponse.Body.String())
	}
	queries.mu.Lock()
	defer queries.mu.Unlock()
	if queries.listCalls != 1 {
		t.Fatalf("spoof reached repository: calls=%d", queries.listCalls)
	}
}

func TestBearerRequiresMatchingCurrentMembership(t *testing.T) {
	t.Parallel()
	server, _, _, queries := newServer(t, nil)
	request := httptest.NewRequest(http.MethodGet, "/v1/messages", nil)
	request.Header.Set("Authorization", "Bearer valid-user-token")
	request.Header.Set("X-Tenant-ID", testTenantB)
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant membership accepted: status=%d body=%s", response.Code, response.Body.String())
	}
	queries.mu.Lock()
	defer queries.mu.Unlock()
	if queries.listCalls != 0 {
		t.Fatal("unauthorized bearer reached repository")
	}
}

func TestStepUpDenialPreventsSubmit(t *testing.T) {
	t.Parallel()
	server, submitter, _, _ := newServer(t, errors.New("stale e-sign"))
	request := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{}`))
	request.Header.Set("X-API-Key", "secret-test-api-key")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", "fixture-fixture-0001")
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "esign_required") {
		t.Fatalf("step-up denial not enforced: status=%d body=%s", response.Code, response.Body.String())
	}
	submitter.mu.Lock()
	defer submitter.mu.Unlock()
	if submitter.calls != 0 {
		t.Fatalf("submit called before step-up: %d", submitter.calls)
	}
}

func TestPreviewRejectsContentTypeAndOversizedBodyBeforePort(t *testing.T) {
	t.Parallel()
	server, _, previewer, _ := newServer(t, nil)
	tests := []struct {
		name        string
		contentType string
		body        string
		want        int
	}{
		{name: "content type", contentType: "text/plain", body: `{}`, want: http.StatusUnsupportedMediaType},
		{name: "one MiB cap", contentType: "application/json", body: `{"body":"` + strings.Repeat("x", maxJSONBytes) + `"}`, want: http.StatusRequestEntityTooLarge},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/v1/messages/preview", strings.NewReader(test.body))
			request.Header.Set("X-API-Key", "secret-test-api-key")
			request.Header.Set("Content-Type", test.contentType)
			response := httptest.NewRecorder()
			server.ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("status=%d want=%d body=%s", response.Code, test.want, response.Body.String())
			}
		})
	}
	previewer.mu.Lock()
	defer previewer.mu.Unlock()
	if previewer.calls != 0 {
		t.Fatalf("invalid bodies reached preview service: %d", previewer.calls)
	}
}
