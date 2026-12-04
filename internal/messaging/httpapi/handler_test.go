package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
	"github.com/kosmazlabs/smsforge/internal/auth/apikey"
	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	"github.com/kosmazlabs/smsforge/internal/auth/jwt"
	"github.com/kosmazlabs/smsforge/internal/auth/session"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
)

const (
	httpDeployment = "30000000-0000-4000-8000-000000000001"
	httpTenantA    = "40000000-0000-4000-8000-00000000000a"
	httpTenantB    = "40000000-0000-4000-8000-00000000000b"
	httpSubject    = "50000000-0000-4000-8000-00000000000a"
	httpRequestID  = "a0000000-0000-4000-8000-000000000001"
)

type httpVerifier struct{}

func (httpVerifier) Verify(_ context.Context, token string) (platformauth.Principal, jwt.Claims, error) {
	if token != "valid-es256" {
		return platformauth.Principal{}, jwt.Claims{}, jwt.ErrInvalidSignature
	}
	return platformauth.Principal{SubjectID: httpSubject, Kind: platformauth.PrincipalUser,
			Issuer: "https://supabase.local/auth/v1", AuthSessionID: "a0000000-0000-4000-8000-000000000002"},
		jwt.Claims{Subject: httpSubject, SessionID: "a0000000-0000-4000-8000-000000000002", AuthenticatorLevel: "aal2"}, nil
}

type httpSessions struct{}

func (httpSessions) Create(context.Context, session.CreateInput) (session.Credentials, error) {
	return session.Credentials{}, errors.New("not used")
}
func (httpSessions) Rotate(context.Context, string) (session.Credentials, error) {
	return session.Credentials{}, errors.New("not used")
}
func (httpSessions) Authenticate(context.Context, string) (platformauth.Principal, error) {
	return platformauth.Principal{}, session.ErrUnauthorized
}
func (httpSessions) ValidateMutation(context.Context, string, string, string) (platformauth.Principal, error) {
	return platformauth.Principal{}, session.ErrUnauthorized
}
func (httpSessions) Revoke(context.Context, string, string) error { return nil }
func (httpSessions) SessionCookie(session.Credentials) (*http.Cookie, error) {
	return nil, errors.New("not used")
}
func (httpSessions) ClearSessionCookie() *http.Cookie {
	return &http.Cookie{Name: "__Host-sms_session"}
}

type httpAPIKeys struct{}

func (httpAPIKeys) Authenticate(context.Context, apikey.AuthenticateRequest) (apikey.Authentication, error) {
	return apikey.Authentication{}, apikey.ErrUnauthorized
}

type httpResolver struct{}

func (httpResolver) ResolveActiveMembership(_ context.Context, subjectID, requestedTenant string, _ time.Time) (platformauth.Membership, error) {
	if subjectID != httpSubject || requestedTenant != httpTenantA {
		return platformauth.Membership{}, errors.New("not active")
	}
	return platformauth.Membership{MembershipID: "a0000000-0000-4000-8000-000000000003",
		SubjectID: subjectID, TenantID: httpTenantA,
		RoleID: "a0000000-0000-4000-8000-000000000004", Permissions: []string{"message.send"}}, nil
}

type httpMemberships struct{}

func (httpMemberships) ListActiveMemberships(context.Context, string, time.Time) ([]authhttp.MembershipSummary, error) {
	return []authhttp.MembershipSummary{}, nil
}

type httpClock struct{}

func (httpClock) Now() time.Time { return time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC) }

type submitterFake struct {
	calls   atomic.Int32
	command worker.SubmitCommand
	err     error
}

func (submitter *submitterFake) Submit(_ context.Context, command worker.SubmitCommand) (worker.Response, bool, error) {
	submitter.calls.Add(1)
	submitter.command = command
	if submitter.err != nil {
		return worker.Response{}, false, submitter.err
	}
	return worker.Response{BatchID: "a0000000-0000-4000-8000-000000000010", AcceptedCount: 1,
		EstimatedTotal: worker.Money{Amount: "7", Currency: "TRY"},
		Items:          []worker.ResponseItem{{Index: 0, Status: "accepted"}}}, false, nil
}

func wrappedHandler(t *testing.T, submitter *submitterFake) http.Handler {
	t.Helper()
	authenticator, err := authhttp.NewAuthenticator(authhttp.AuthenticatorConfig{
		AuthSessions: authhttp.AuthSessionReaderFunc(func(_ context.Context, subject, sessionID string, at time.Time) (authhttp.AuthSessionState, error) {
			return authhttp.AuthSessionState{SubjectID: subject, SessionID: sessionID, AssuranceLevel: "aal2", ValidUntil: at.Add(time.Hour)}, nil
		}),
		Verifier: httpVerifier{}, Sessions: httpSessions{}, APIKeys: httpAPIKeys{},
		MembershipResolver: httpResolver{}, Clock: httpClock{},
	})
	if err != nil {
		t.Fatal(err)
	}
	authBoundary, err := authhttp.NewHandler(authhttp.HandlerConfig{
		Authenticator: authenticator, Sessions: httpSessions{}, Memberships: httpMemberships{},
		AllowedOrigins: []string{"https://panel.example.test"}, Production: true, Clock: httpClock{},
	})
	if err != nil {
		t.Fatal(err)
	}
	messages, err := NewHandler(httpDeployment, submitter)
	if err != nil {
		t.Fatal(err)
	}
	return authBoundary.Require(authhttp.Policy{AllowBearer: true, AllowAPIKey: true, AllowSession: true,
		TenantRequired: true, Mutation: true, RequiredAPIKeyScope: "message.send",
		RequiredPermission: "message.send", RequiresSendAuthorization: true}, messages)
}

func validRequest(body string) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer valid-es256")
	request.Header.Set("X-Tenant-Id", httpTenantA)
	request.Header.Set("X-Request-Id", httpRequestID)
	request.Header.Set("Idempotency-Key", "idem-http-1")
	request.Header.Set("Content-Type", "application/json")
	return request
}

func validBody() string {
	return `{"brand_id":"a0000000-0000-4000-8000-000000000020","header_id":"a0000000-0000-4000-8000-000000000021","message_class":"commercial","body":"synthetic","recipients":[{"msisdn":"+905551111111"}]}`
}

func TestHandlerReturns202OnlyAfterApplicationServiceSuccess(t *testing.T) {
	t.Parallel()
	submitter := &submitterFake{}
	response := httptest.NewRecorder()
	wrappedHandler(t, submitter).ServeHTTP(response, validRequest(validBody()))
	if response.Code != http.StatusAccepted || submitter.calls.Load() != 1 {
		t.Fatalf("status=%d calls=%d body=%s", response.Code, submitter.calls.Load(), response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("X-Request-Id") != httpRequestID {
		t.Fatalf("unsafe response headers: %#v", response.Header())
	}
	if submitter.command.Identity.TenantID != httpTenantA || submitter.command.Identity.PrincipalID != httpSubject {
		t.Fatalf("untrusted identity reached service: %#v", submitter.command.Identity)
	}
}

func TestT2CrossTenantApprovedHeaderReturnsExactForbiddenCode(t *testing.T) {
	t.Parallel()
	submitter := &submitterFake{err: worker.ErrHeaderNotApproved}
	response := httptest.NewRecorder()
	wrappedHandler(t, submitter).ServeHTTP(response, validRequest(validBody()))
	var envelope struct {
		Error struct {
			Code      string `json:"code"`
			Retryable bool   `json:"retryable"`
		} `json:"error"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusForbidden || envelope.Error.Code != "header_not_approved" ||
		envelope.Error.Retryable || submitter.calls.Load() != 1 {
		t.Fatalf("status=%d error=%#v calls=%d body=%s", response.Code, envelope.Error,
			submitter.calls.Load(), response.Body.String())
	}
}

func TestCredentialConfusionFailsBeforeMessageService(t *testing.T) {
	t.Parallel()
	submitter := &submitterFake{}
	request := validRequest(validBody())
	request.Header.Set("X-API-Key", "also-present")
	response := httptest.NewRecorder()
	wrappedHandler(t, submitter).ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || submitter.calls.Load() != 0 || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status=%d calls=%d", response.Code, submitter.calls.Load())
	}
}

func TestTenantSpoofAndUnknownFieldsFailClosed(t *testing.T) {
	t.Parallel()
	for name, mutate := range map[string]func(*http.Request){
		"tenant spoof": func(request *http.Request) { request.Header.Set("X-Tenant-Id", httpTenantB) },
		"unknown body field": func(request *http.Request) {
			request.Body = io.NopCloser(strings.NewReader(strings.TrimSuffix(validBody(), "}") + `,"plaintext_log":true}`))
		},
	} {
		t.Run(name, func(t *testing.T) {
			submitter := &submitterFake{}
			request := validRequest(validBody())
			mutate(request)
			response := httptest.NewRecorder()
			wrappedHandler(t, submitter).ServeHTTP(response, request)
			if response.Code < 400 || response.Code >= 500 || submitter.calls.Load() != 0 {
				t.Fatalf("status=%d calls=%d", response.Code, submitter.calls.Load())
			}
			var envelope map[string]any
			if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil || envelope["error"] == nil {
				t.Fatalf("non-canonical error: %s", response.Body.String())
			}
		})
	}
}
