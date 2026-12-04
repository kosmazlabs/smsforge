package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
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
	"github.com/kosmazlabs/smsforge/internal/auth/jwt"
	"github.com/kosmazlabs/smsforge/internal/auth/session"
)

const (
	httpSubjectA  = "93000000-0000-4000-8000-00000000000a"
	httpTenantA   = "40000000-0000-4000-8000-00000000000a"
	httpTenantB   = "40000000-0000-4000-8000-00000000000b"
	httpSessionID = "95000000-0000-4000-8000-00000000000a"
	httpMemberA   = "94000000-0000-4000-8000-00000000000a"
	httpRoleA     = "20000000-0000-4000-8000-000000000001"
	allowedOrigin = "https://panel.example.test"
)

type fixedClock struct{ now time.Time }

func (clock fixedClock) Now() time.Time { return clock.now }

type fakeVerifier struct {
	mu    sync.Mutex
	calls int
	level string
}

func (verifier *fakeVerifier) Verify(_ context.Context, token string) (platformauth.Principal, jwt.Claims, error) {
	verifier.mu.Lock()
	verifier.calls++
	verifier.mu.Unlock()
	switch token {
	case "wrong-alg":
		return platformauth.Principal{}, jwt.Claims{}, jwt.ErrMalformedToken
	case "unknown-kid":
		return platformauth.Principal{}, jwt.Claims{}, jwt.ErrUnknownKID
	case "valid-es256":
		level := verifier.level
		if level == "" {
			level = "aal2"
		}
		return platformauth.Principal{
			SubjectID: httpSubjectA, Kind: platformauth.PrincipalUser,
			Issuer:        "https://project.supabase.local/auth/v1",
			AuthSessionID: httpSessionID,
		}, jwt.Claims{Subject: httpSubjectA, SessionID: httpSessionID, AuthenticatorLevel: level}, nil
	default:
		return platformauth.Principal{}, jwt.Claims{}, jwt.ErrInvalidSignature
	}
}

type sessionStore struct {
	mu      sync.Mutex
	records map[[sha256.Size]byte]session.Record
}

func newSessionStore() *sessionStore {
	return &sessionStore{records: make(map[[sha256.Size]byte]session.Record)}
}

func (store *sessionStore) Create(_ context.Context, record session.Record) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	if _, duplicate := store.records[record.SessionHash]; duplicate {
		return errors.New("duplicate")
	}
	store.records[record.SessionHash] = cloneSession(record)
	return nil
}

func (store *sessionStore) FindBySessionHash(_ context.Context, hash [sha256.Size]byte) (session.Record, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	record, ok := store.records[hash]
	if !ok {
		return session.Record{}, session.ErrNotFound
	}
	return cloneSession(record), nil
}

func (store *sessionStore) Rotate(_ context.Context, oldHash [sha256.Size]byte, replacement session.Record) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	old, ok := store.records[oldHash]
	if !ok || old.RevokedAt != nil {
		return session.ErrNotFound
	}
	revoked := replacement.CreatedAt
	old.RevokedAt = &revoked
	store.records[oldHash] = old
	store.records[replacement.SessionHash] = cloneSession(replacement)
	return nil
}

func (store *sessionStore) Revoke(_ context.Context, hash [sha256.Size]byte, revokedAt time.Time, _ string) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	record, ok := store.records[hash]
	if !ok {
		return session.ErrNotFound
	}
	copy := revokedAt.UTC()
	record.RevokedAt = &copy
	store.records[hash] = record
	return nil
}

func (store *sessionStore) RevokeSubject(_ context.Context, subjectID string, revokedAt time.Time, _ string) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	for hash, record := range store.records {
		if record.SubjectID == subjectID {
			copy := revokedAt.UTC()
			record.RevokedAt = &copy
			store.records[hash] = record
		}
	}
	return nil
}

func cloneSession(record session.Record) session.Record {
	if record.RevokedAt != nil {
		copy := record.RevokedAt.UTC()
		record.RevokedAt = &copy
	}
	return record
}

type fakeAPIKeys struct {
	mu                        sync.Mutex
	remoteIP                  netip.Addr
	calls                     int
	requiresSendAuthorization bool
	mutate                    func(*apikey.Authentication)
}

func (keys *fakeAPIKeys) Authenticate(_ context.Context, request apikey.AuthenticateRequest) (apikey.Authentication, error) {
	keys.mu.Lock()
	keys.remoteIP = request.RemoteAddress
	keys.calls++
	keys.requiresSendAuthorization = request.RequiresSendAuthorization
	mutate := keys.mutate
	keys.mu.Unlock()
	if request.Plaintext != "api-key-value" ||
		(request.RequiredScope != "tenant.read" && request.RequiredScope != "message.send") {
		return apikey.Authentication{}, apikey.ErrUnauthorized
	}
	authentication := apikey.Authentication{
		Principal: platformauth.Principal{
			SubjectID: "50000000-0000-4000-8000-00000000000a",
			Kind:      platformauth.PrincipalServiceAccount, Issuer: "api-key",
		},
		TenantID: httpTenantA,
		KeyID:    "96000000-0000-4000-8000-00000000000a",
		Scopes:   []string{request.RequiredScope},
	}
	if mutate != nil {
		mutate(&authentication)
	}
	return authentication, nil
}

type fakeResolver struct {
	mu          sync.Mutex
	calls       int
	forceTenant string
	requested   string
	permissions []string
	validUntil  *time.Time
}

func (resolver *fakeResolver) ResolveActiveMembership(
	_ context.Context,
	subjectID string,
	tenantID string,
	_ time.Time,
) (platformauth.Membership, error) {
	resolver.mu.Lock()
	resolver.calls++
	resolver.requested = tenantID
	forced := resolver.forceTenant
	permissions := append([]string(nil), resolver.permissions...)
	validUntil := resolver.validUntil
	resolver.mu.Unlock()
	if subjectID != httpSubjectA {
		return platformauth.Membership{}, errors.New("not found")
	}
	if forced == "" {
		forced = tenantID
	}
	if permissions == nil {
		permissions = []string{"tenant.read"}
	}
	return platformauth.Membership{
		MembershipID: httpMemberA, SubjectID: subjectID, TenantID: forced,
		RoleID: httpRoleA, Permissions: permissions, ValidUntil: validUntil,
	}, nil
}

type fakeMembershipLister struct {
	mu    sync.Mutex
	calls int
	items []MembershipSummary
}

func (lister *fakeMembershipLister) ListActiveMemberships(
	_ context.Context,
	subjectID string,
	_ time.Time,
) ([]MembershipSummary, error) {
	lister.mu.Lock()
	defer lister.mu.Unlock()
	lister.calls++
	if subjectID != httpSubjectA {
		return nil, errors.New("not found")
	}
	result := make([]MembershipSummary, len(lister.items))
	copy(result, lister.items)
	return result, nil
}

type handlerFixture struct {
	handler  *Handler
	sessions *session.Manager
	verifier *fakeVerifier
	apiKeys  *fakeAPIKeys
	resolver *fakeResolver
	lister   *fakeMembershipLister
	clock    fixedClock
}

func newHandlerFixture(t testing.TB) handlerFixture {
	t.Helper()
	clock := fixedClock{now: time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)}
	sessions, err := session.New(session.Config{
		Repository: newSessionStore(), Clock: clock, TTL: time.Hour,
		AllowedOrigins: []string{allowedOrigin}, Production: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	verifier := &fakeVerifier{}
	apiKeys := &fakeAPIKeys{}
	resolver := &fakeResolver{}
	lister := &fakeMembershipLister{items: []MembershipSummary{{
		MembershipID: httpMemberA, TenantID: httpTenantA, RoleID: httpRoleA,
		Permissions: []string{"tenant.read"},
	}}}
	authenticator, err := NewAuthenticator(AuthenticatorConfig{
		AuthSessions: AuthSessionReaderFunc(func(_ context.Context, subject, sessionID string, at time.Time) (AuthSessionState, error) {
			return AuthSessionState{SubjectID: subject, SessionID: sessionID, AssuranceLevel: "aal2", ValidUntil: at.Add(time.Hour)}, nil
		}),
		Verifier: verifier, Sessions: sessions, APIKeys: apiKeys,
		MembershipResolver: resolver, Clock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewHandler(HandlerConfig{
		Authenticator: authenticator, Sessions: sessions, Memberships: lister,
		AllowedOrigins: []string{allowedOrigin}, Production: true, Clock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return handlerFixture{
		handler: handler, sessions: sessions, verifier: verifier, apiKeys: apiKeys,
		resolver: resolver, lister: lister, clock: clock,
	}
}

func TestExchangeVerifiesAccessTokenAndSetsSecureHostCookie(t *testing.T) {
	t.Parallel()
	fixture := newHandlerFixture(t)
	request := httptest.NewRequest(http.MethodPost, "/v1/auth/session/exchange", nil)
	request.Header.Set("Authorization", "Bearer valid-es256")
	request.Header.Set("Origin", allowedOrigin)
	response := httptest.NewRecorder()
	fixture.handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("exchange failed: status=%d body=%s", response.Code, response.Body.String())
	}
	result := response.Result()
	cookies := result.Cookies()
	if len(cookies) != 1 || cookies[0].Name != "__Host-sms_session" || cookies[0].Path != "/" ||
		cookies[0].Domain != "" || !cookies[0].Secure || !cookies[0].HttpOnly ||
		cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("unsafe BFF cookie: %#v", cookies)
	}
	var body struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || body.CSRFToken == "" {
		t.Fatalf("missing CSRF token: %s, %v", response.Body.String(), err)
	}
	if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Pragma") != "no-cache" {
		t.Fatalf("sensitive response is cacheable: %v", response.Header())
	}
}

func TestExchangeRejectsAAL1WithoutCreatingSession(t *testing.T) {
	t.Parallel()
	fixture := newHandlerFixture(t)
	fixture.verifier.level = "aal1"
	request := httptest.NewRequest(http.MethodPost, "/v1/auth/session/exchange", nil)
	request.Header.Set("Authorization", "Bearer valid-es256")
	request.Header.Set("Origin", allowedOrigin)
	response := httptest.NewRecorder()
	fixture.handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || len(response.Result().Cookies()) != 0 ||
		!strings.Contains(response.Body.String(), "mfa_required") {
		t.Fatalf("AAL1 exchange accepted: status=%d cookies=%v body=%s",
			response.Code, response.Result().Cookies(), response.Body.String())
	}
}

func TestExchangeRejectsJWTWrongAlgorithmAndUnknownKID(t *testing.T) {
	t.Parallel()
	for _, token := range []string{"wrong-alg", "unknown-kid"} {
		t.Run(token, func(t *testing.T) {
			fixture := newHandlerFixture(t)
			request := httptest.NewRequest(http.MethodPost, "/v1/auth/session/exchange", nil)
			request.Header.Set("Authorization", "Bearer "+token)
			request.Header.Set("Origin", allowedOrigin)
			response := httptest.NewRecorder()
			fixture.handler.ServeHTTP(response, request)
			if response.Code != http.StatusUnauthorized || len(response.Result().Cookies()) != 0 {
				t.Fatalf("invalid JWT accepted: status=%d cookies=%v", response.Code, response.Result().Cookies())
			}
		})
	}
}

func TestRefreshRequiresExactOriginAndAtomicallyRotatesSession(t *testing.T) {
	t.Parallel()
	fixture := newHandlerFixture(t)
	credentials, err := fixture.sessions.Create(context.Background(), session.CreateInput{
		SubjectID: httpSubjectA, AuthSessionID: httpSessionID,
	})
	if err != nil {
		t.Fatal(err)
	}
	oldCookie, err := fixture.sessions.SessionCookie(credentials)
	if err != nil {
		t.Fatal(err)
	}

	rejected := httptest.NewRequest(http.MethodPost, "/v1/auth/session/refresh", nil)
	rejected.AddCookie(oldCookie)
	rejected.Header.Set("Origin", allowedOrigin+".attacker.invalid")
	rejectedResponse := httptest.NewRecorder()
	fixture.handler.ServeHTTP(rejectedResponse, rejected)
	if rejectedResponse.Code != http.StatusForbidden {
		t.Fatalf("lookalike origin accepted: %d", rejectedResponse.Code)
	}

	request := httptest.NewRequest(http.MethodPost, "/v1/auth/session/refresh", nil)
	request.AddCookie(oldCookie)
	request.Header.Set("Origin", allowedOrigin)
	response := httptest.NewRecorder()
	fixture.handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || len(response.Result().Cookies()) != 1 {
		t.Fatalf("refresh failed: status=%d body=%s", response.Code, response.Body.String())
	}
	var body struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || body.CSRFToken == "" ||
		body.CSRFToken == credentials.CSRFToken() {
		t.Fatalf("fresh CSRF credential missing: body=%s err=%v", response.Body.String(), err)
	}
	if _, err := fixture.sessions.Authenticate(context.Background(), oldCookie.Value); !errors.Is(err, session.ErrUnauthorized) {
		t.Fatalf("old session remained valid: %v", err)
	}
	newCookie := response.Result().Cookies()[0]
	if _, err := fixture.sessions.Authenticate(context.Background(), newCookie.Value); err != nil {
		t.Fatalf("replacement session invalid: %v", err)
	}
}

func TestCredentialConfusionFailsBeforeAnyVerifier(t *testing.T) {
	t.Parallel()
	tests := []func(*http.Request){
		func(request *http.Request) { request.Header.Set("X-API-Key", "api-key-value") },
		func(request *http.Request) {
			request.AddCookie(&http.Cookie{Name: "__Host-sms_session", Value: "duplicate"})
		},
		func(request *http.Request) { request.Header.Add("Authorization", "Bearer second-token") },
	}
	for index, mutate := range tests {
		fixture := newHandlerFixture(t)
		request := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
		request.Header.Set("Authorization", "Bearer valid-es256")
		request.Header.Set("X-Tenant-Id", httpTenantA)
		mutate(request)
		response := httptest.NewRecorder()
		fixture.handler.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("credential confusion %d accepted: %d", index, response.Code)
		}
		fixture.verifier.mu.Lock()
		calls := fixture.verifier.calls
		fixture.verifier.mu.Unlock()
		if calls != 0 {
			t.Fatalf("verifier called before ambiguity rejection: %d", calls)
		}
	}
}

func TestTenantHeaderCannotOverrideAuthoritativeMembership(t *testing.T) {
	t.Parallel()
	fixture := newHandlerFixture(t)
	fixture.resolver.forceTenant = httpTenantA
	request := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
	request.Header.Set("Authorization", "Bearer valid-es256")
	request.Header.Set("X-Tenant-Id", httpTenantB)
	response := httptest.NewRecorder()
	fixture.handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("tenant substitution accepted: %d %s", response.Code, response.Body.String())
	}
	fixture.resolver.mu.Lock()
	requested := fixture.resolver.requested
	fixture.resolver.mu.Unlock()
	if requested != httpTenantB {
		t.Fatalf("tenant header was not treated solely as selector: %q", requested)
	}
}

func TestLogoutRequiresExactOriginAndSessionBoundCSRF(t *testing.T) {
	t.Parallel()
	fixture := newHandlerFixture(t)
	credentials, err := fixture.sessions.Create(context.Background(), session.CreateInput{
		SubjectID: httpSubjectA, AuthSessionID: httpSessionID,
	})
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := fixture.sessions.SessionCookie(credentials)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		origin string
		csrf   string
		status int
	}{
		{name: "missing", status: http.StatusForbidden},
		{name: "lookalike origin", origin: allowedOrigin + ".attacker.invalid", csrf: credentials.CSRFToken(), status: http.StatusForbidden},
		{name: "wrong csrf", origin: allowedOrigin, csrf: strings.Repeat("a", 43), status: http.StatusForbidden},
		{name: "valid", origin: allowedOrigin, csrf: credentials.CSRFToken(), status: http.StatusNoContent},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/v1/auth/session/logout", nil)
			request.AddCookie(cookie)
			if test.origin != "" {
				request.Header.Set("Origin", test.origin)
			}
			if test.csrf != "" {
				request.Header.Set("X-CSRF-Token", test.csrf)
			}
			response := httptest.NewRecorder()
			fixture.handler.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("unexpected status: %d body=%s", response.Code, response.Body.String())
			}
		})
	}
}

func TestDirectRemoteIPIgnoresSpoofedForwardingHeaders(t *testing.T) {
	t.Parallel()
	fixture := newHandlerFixture(t)
	request := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
	request.RemoteAddr = "192.0.2.42:44321"
	request.Header.Set("X-API-Key", "api-key-value")
	request.Header.Set("X-Tenant-Id", httpTenantA)
	request.Header.Set("X-Forwarded-For", "203.0.113.99")
	request.Header.Set("Forwarded", "for=203.0.113.100")
	response := httptest.NewRecorder()
	fixture.handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("API key request failed: %d %s", response.Code, response.Body.String())
	}
	fixture.apiKeys.mu.Lock()
	remote := fixture.apiKeys.remoteIP
	fixture.apiKeys.mu.Unlock()
	if remote != netip.MustParseAddr("192.0.2.42") {
		t.Fatalf("client-controlled forwarded IP was trusted: %v", remote)
	}
}

func TestAPIKeyPortOutputIsValidatedFailClosed(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name   string
		mutate func(*apikey.Authentication)
	}{
		{name: "invalid tenant", mutate: func(authentication *apikey.Authentication) { authentication.TenantID = "tenant-from-port" }},
		{name: "invalid key", mutate: func(authentication *apikey.Authentication) { authentication.KeyID = "key-from-port" }},
		{name: "wrong principal kind", mutate: func(authentication *apikey.Authentication) {
			authentication.Principal.Kind = platformauth.PrincipalUser
		}},
		{name: "empty scopes", mutate: func(authentication *apikey.Authentication) { authentication.Scopes = nil }},
		{name: "missing exact scope", mutate: func(authentication *apikey.Authentication) { authentication.Scopes = []string{"tenant.read.extra"} }},
		{name: "duplicate scopes", mutate: func(authentication *apikey.Authentication) {
			authentication.Scopes = []string{"tenant.read", "tenant.read"}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newHandlerFixture(t)
			fixture.apiKeys.mu.Lock()
			fixture.apiKeys.mutate = test.mutate
			fixture.apiKeys.mu.Unlock()
			request := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
			request.RemoteAddr = "192.0.2.42:44321"
			request.Header.Set("X-API-Key", "api-key-value")
			request.Header.Set("X-Tenant-Id", httpTenantA)
			response := httptest.NewRecorder()
			fixture.handler.ServeHTTP(response, request)
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("corrupt API-key port output accepted: %d %s", response.Code, response.Body.String())
			}
		})
	}
}

func TestSendPolicyRequiresFreshExactUserPermission(t *testing.T) {
	t.Parallel()
	sendPolicy := Policy{
		AllowBearer: true, AllowSession: true, AllowAPIKey: true,
		TenantRequired: true, RequiredAPIKeyScope: "message.send",
		RequiredPermission: "message.send", RequiresSendAuthorization: true,
	}
	for _, test := range []struct {
		name        string
		permissions []string
		expired     bool
		wantErr     bool
	}{
		{name: "exact", permissions: []string{"message.send"}},
		{name: "missing", permissions: []string{"message.read"}, wantErr: true},
		{name: "prefix is not exact", permissions: []string{"message.send.all"}, wantErr: true},
		{name: "duplicates fail closed", permissions: []string{"message.send", "message.send"}, wantErr: true},
		{name: "expired membership", permissions: []string{"message.send"}, expired: true, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newHandlerFixture(t)
			fixture.resolver.permissions = test.permissions
			if test.expired {
				expired := fixture.clock.Now().Add(-time.Second)
				fixture.resolver.validUntil = &expired
			}
			request := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
			request.Header.Set("Authorization", "Bearer valid-es256")
			request.Header.Set("X-Tenant-Id", httpTenantA)
			identity, err := fixture.handler.authenticator.Authenticate(request, sendPolicy)
			if test.wantErr {
				if !errors.Is(err, ErrForbidden) {
					t.Fatalf("send permission accepted or leaked error: %v", err)
				}
				return
			}
			if err != nil || identity.Membership == nil || identity.TenantID != httpTenantA {
				t.Fatalf("exact send permission rejected: identity=%#v err=%v", identity, err)
			}
		})
	}
}

func TestSendPolicyPropagatesAPIKeyAuthorizationRequirement(t *testing.T) {
	t.Parallel()
	fixture := newHandlerFixture(t)
	request := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	request.RemoteAddr = "192.0.2.42:44321"
	request.Header.Set("X-API-Key", "api-key-value")
	identity, err := fixture.handler.authenticator.Authenticate(request, Policy{
		AllowBearer: true, AllowSession: true, AllowAPIKey: true,
		TenantRequired: true, RequiredAPIKeyScope: "message.send",
		RequiredPermission: "message.send", RequiresSendAuthorization: true,
	})
	if err != nil || identity.Credential != CredentialAPIKey {
		t.Fatalf("send-authorized API key rejected: identity=%#v err=%v", identity, err)
	}
	fixture.apiKeys.mu.Lock()
	required := fixture.apiKeys.requiresSendAuthorization
	fixture.apiKeys.mu.Unlock()
	if !required {
		t.Fatal("send authorization requirement was not propagated to API-key service")
	}

	spoofed := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	spoofed.RemoteAddr = "192.0.2.42:44321"
	spoofed.Header.Set("X-API-Key", "api-key-value")
	spoofed.Header.Set("X-Tenant-Id", httpTenantB)
	if _, err := fixture.handler.authenticator.Authenticate(spoofed, Policy{
		AllowAPIKey: true, TenantRequired: true, RequiredAPIKeyScope: "message.send",
		RequiresSendAuthorization: true,
	}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("API-key tenant spoof was not rejected: %v", err)
	}
}

func TestInvalidAuthorizationPoliciesFailBeforeCredentialVerification(t *testing.T) {
	t.Parallel()
	for _, policy := range []Policy{
		{AllowBearer: true, RequiredPermission: "message.send"},
		{AllowBearer: true, TenantRequired: true, RequiredPermission: "Message.Send"},
		{AllowAPIKey: true, RequiresSendAuthorization: true},
		{AllowBearer: true, RequiresSendAuthorization: true},
		{AllowBearer: true, RequiredAPIKeyScope: "tenant.read"},
	} {
		fixture := newHandlerFixture(t)
		request := httptest.NewRequest(http.MethodGet, "/v1/messages", nil)
		request.Header.Set("Authorization", "Bearer valid-es256")
		request.Header.Set("X-Tenant-Id", httpTenantA)
		_, err := fixture.handler.authenticator.Authenticate(request, policy)
		if !errors.Is(err, ErrMalformedRequest) {
			t.Fatalf("invalid policy accepted: %#v err=%v", policy, err)
		}
		fixture.verifier.mu.Lock()
		calls := fixture.verifier.calls
		fixture.verifier.mu.Unlock()
		if calls != 0 {
			t.Fatalf("credential verifier called for invalid policy %#v", policy)
		}
	}
}

func TestMembershipsAreReloadedOnEveryRequest(t *testing.T) {
	t.Parallel()
	fixture := newHandlerFixture(t)
	for range 2 {
		request := httptest.NewRequest(http.MethodGet, "/v1/memberships", nil)
		request.Header.Set("Authorization", "Bearer valid-es256")
		response := httptest.NewRecorder()
		fixture.handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("membership request failed: %d", response.Code)
		}
	}
	fixture.lister.mu.Lock()
	calls := fixture.lister.calls
	fixture.lister.mu.Unlock()
	if calls != 2 {
		t.Fatalf("membership result was cached: calls=%d", calls)
	}
}

func TestErrorsAreCanonicalNoStoreAndRequestIDBound(t *testing.T) {
	t.Parallel()
	fixture := newHandlerFixture(t)
	request := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
	request.Header.Set("X-Request-Id", "attacker-controlled\r\n")
	response := httptest.NewRecorder()
	fixture.handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected error response: %d %v", response.Code, response.Header())
	}
	var envelope struct {
		Error struct {
			Code      string `json:"code"`
			RequestID string `json:"request_id"`
		} `json:"error"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil ||
		envelope.Error.Code != "unauthorized" || !validUUID(envelope.Error.RequestID) ||
		envelope.Error.RequestID != response.Header().Get("X-Request-Id") {
		t.Fatalf("non-canonical error envelope: %s, %v", response.Body.String(), err)
	}
}

func TestExchangeNeverAcceptsPasswordBody(t *testing.T) {
	t.Parallel()
	fixture := newHandlerFixture(t)
	request := httptest.NewRequest(
		http.MethodPost, "/v1/auth/session/exchange",
		strings.NewReader(`{"email":"user@example.test","password":"do-not-proxy"}`),
	)
	request.Header.Set("Authorization", "Bearer valid-es256")
	request.Header.Set("Origin", allowedOrigin)
	response := httptest.NewRecorder()
	fixture.handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || strings.Contains(response.Body.String(), "password") {
		t.Fatalf("password body was handled or reflected: %d %s", response.Code, response.Body.String())
	}
	fixture.verifier.mu.Lock()
	calls := fixture.verifier.calls
	fixture.verifier.mu.Unlock()
	if calls != 0 {
		t.Fatal("password-bearing request reached token verifier")
	}
}
