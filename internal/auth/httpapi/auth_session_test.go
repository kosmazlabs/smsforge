package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/auth/session"
)

func TestAuthSessionRequiredAtConstruction(t *testing.T) {
	f := newHandlerFixture(t)
	_, err := NewAuthenticator(AuthenticatorConfig{Verifier: f.verifier, Sessions: f.sessions,
		APIKeys: f.apiKeys, MembershipResolver: f.resolver, Clock: f.clock})
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("missing live session reader accepted: %v", err)
	}
}

func TestFreshBearerExchangeReplacesStaleCookieWithoutFallback(t *testing.T) {
	for _, token := range []string{"valid-es256", "invalid", ""} {
		f := newHandlerFixture(t)
		r := httptest.NewRequest(http.MethodPost, "/v1/auth/session/exchange", nil)
		r.Header.Set("Origin", allowedOrigin)
		r.AddCookie(&http.Cookie{Name: defaultSessionCookie, Value: "stale-cookie"})
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, r)
		if token == "valid-es256" {
			if w.Code != 201 || len(w.Result().Cookies()) != 1 {
				t.Fatalf("fresh verified login could not replace stale cookie: %d", w.Code)
			}
		} else if w.Code != 401 || len(w.Result().Cookies()) != 0 {
			t.Fatalf("exchange fell back to old cookie: %d", w.Code)
		}
	}
	f := newHandlerFixture(t)
	r := httptest.NewRequest(http.MethodPost, "/v1/auth/session/exchange", nil)
	r.Header.Set("Origin", allowedOrigin)
	r.Header.Set("Authorization", "Bearer valid-es256")
	r.AddCookie(&http.Cookie{Name: defaultSessionCookie, Value: "one"})
	r.AddCookie(&http.Cookie{Name: defaultSessionCookie, Value: "two"})
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	if w.Code != 400 || f.verifier.calls != 0 {
		t.Fatal("ambiguous exchange cookies accepted")
	}
}

func TestLiveAuthStateCheckedOnEveryBearerAndCookieRequest(t *testing.T) {
	for _, credential := range []string{"bearer", "cookie"} {
		t.Run(credential, func(t *testing.T) {
			f := newHandlerFixture(t)
			credentials, err := f.sessions.Create(context.Background(), session.CreateInput{
				SubjectID: httpSubjectA, AuthSessionID: httpSessionID,
			})
			if err != nil {
				t.Fatal(err)
			}
			cookie, err := f.sessions.SessionCookie(credentials)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			f.handler.authenticator.authSessions = AuthSessionReaderFunc(func(_ context.Context, subject, sid string, at time.Time) (AuthSessionState, error) {
				calls++
				if subject != httpSubjectA || sid != httpSessionID || !at.Equal(f.clock.now) {
					t.Fatal("session lookup scope changed")
				}
				if calls == 2 {
					return AuthSessionState{}, ErrUnauthorized
				}
				return AuthSessionState{SubjectID: subject, SessionID: sid, AssuranceLevel: "aal2", ValidUntil: at.Add(time.Hour)}, nil
			})
			for _, want := range []int{http.StatusOK, http.StatusUnauthorized} {
				r := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
				r.Header.Set(tenantHeader, httpTenantA)
				if credential == "bearer" {
					r.Header.Set("Authorization", "Bearer valid-es256")
				} else {
					r.AddCookie(cookie)
				}
				w := httptest.NewRecorder()
				f.handler.ServeHTTP(w, r)
				if w.Code != want {
					t.Fatalf("status=%d want=%d body=%s", w.Code, want, w.Body.String())
				}
			}
			if calls != 2 || f.resolver.calls != 1 {
				t.Fatalf("cached authority or authorization after revocation: calls=%d resolver=%d", calls, f.resolver.calls)
			}
		})
	}
}

func TestLiveAuthProjectionFailsClosedBeforeMembership(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*AuthSessionState)
		err    error
		status int
		code   string
	}{
		{"missing", nil, ErrUnauthorized, 401, "unauthorized"},
		{"database unavailable", nil, errors.New("database detail must not leak"), 503, "auth_unavailable"},
		{"wrong subject", func(s *AuthSessionState) { s.SubjectID = httpTenantB }, nil, 401, "unauthorized"},
		{"wrong session", func(s *AuthSessionState) { s.SessionID = httpTenantB }, nil, 401, "unauthorized"},
		{"invalid assurance", func(s *AuthSessionState) { s.AssuranceLevel = "aal3" }, nil, 401, "unauthorized"},
		{"MFA removed", func(s *AuthSessionState) { s.AssuranceLevel = "aal1" }, nil, 403, "mfa_required"},
		{"password setup required", func(s *AuthSessionState) { s.PasswordChangeRequired = true }, nil, 403, "password_change_required"},
		{"expired", func(s *AuthSessionState) { s.ValidUntil = s.ValidUntil.Add(-time.Hour) }, nil, 401, "unauthorized"},
		{"unbounded", func(s *AuthSessionState) { s.ValidUntil = s.ValidUntil.Add(25 * time.Hour) }, nil, 401, "unauthorized"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newHandlerFixture(t)
			f.handler.authenticator.authSessions = AuthSessionReaderFunc(func(_ context.Context, subject, sid string, at time.Time) (AuthSessionState, error) {
				s := AuthSessionState{SubjectID: subject, SessionID: sid, AssuranceLevel: "aal2", ValidUntil: at.Add(time.Hour)}
				if tt.mutate != nil {
					tt.mutate(&s)
				}
				return s, tt.err
			})
			r := httptest.NewRequest(http.MethodPost, "/v1/auth/session/exchange", nil)
			r.Header.Set("Authorization", "Bearer valid-es256")
			r.Header.Set("Origin", allowedOrigin)
			w := httptest.NewRecorder()
			f.handler.ServeHTTP(w, r)
			if w.Code != tt.status || !strings.Contains(w.Body.String(), tt.code) ||
				strings.Contains(w.Body.String(), "database detail") || len(w.Result().Cookies()) != 0 || f.lister.calls != 0 {
				t.Fatalf("unsafe exchange: %d %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestAccountSetupIsNarrowAAL1ProjectionNotSessionExchange(t *testing.T) {
	f := newHandlerFixture(t)
	f.verifier.level = "aal1"
	f.handler.authenticator.authSessions = AuthSessionReaderFunc(func(_ context.Context, subject, sid string, at time.Time) (AuthSessionState, error) {
		return AuthSessionState{SubjectID: subject, SessionID: sid, AssuranceLevel: "aal1", PasswordChangeRequired: true, ValidUntil: at.Add(time.Hour)}, nil
	})
	r := httptest.NewRequest(http.MethodGet, "/v1/auth/setup", nil)
	r.Header.Set("Authorization", "Bearer valid-es256")
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"password_change_required":true,"mfa_required":true}` ||
		w.Header().Get("Cache-Control") != "no-store" || len(w.Result().Cookies()) != 0 || f.lister.calls != 0 || f.resolver.calls != 0 {
		t.Fatalf("unsafe setup projection: %d %s", w.Code, w.Body.String())
	}
	for _, path := range []string{"/v1/memberships", "/v1/me", "/v1/auth/session/exchange"} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if strings.HasSuffix(path, "exchange") {
			r.Method = http.MethodPost
			r.Header.Set("Origin", allowedOrigin)
		}
		r.Header.Set("Authorization", "Bearer valid-es256")
		r.Header.Set(tenantHeader, httpTenantA)
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, r)
		if w.Code != 403 || !strings.Contains(w.Body.String(), "password_change_required") {
			t.Fatalf("setup bypass: %s %d %s", path, w.Code, w.Body.String())
		}
	}
}

func TestAccountSetupCannotBeUsedForBusinessPolicy(t *testing.T) {
	base := Policy{AllowBearer: true, AllowAccountSetup: true}
	for _, change := range []func(*Policy){
		func(p *Policy) { p.AllowSession = true },
		func(p *Policy) { p.AllowAPIKey = true; p.RequiredAPIKeyScope = "tenant.read" },
		func(p *Policy) { p.Mutation = true },
		func(p *Policy) { p.TenantRequired = true },
		func(p *Policy) { p.RequiredPermission = "tenant.read" },
		func(p *Policy) { p.RequiresSendAuthorization = true },
	} {
		p := base
		change(&p)
		if validPolicy(p) {
			t.Fatalf("unsafe setup exception: %+v", p)
		}
	}
	for _, mutate := range []func(*http.Request){
		func(r *http.Request) { r.Header.Set(tenantHeader, httpTenantA) },
		func(r *http.Request) { r.Header.Set("X-API-Key", "api-key-value") },
		func(r *http.Request) { r.AddCookie(&http.Cookie{Name: defaultSessionCookie, Value: "cookie"}) },
	} {
		f := newHandlerFixture(t)
		r := httptest.NewRequest(http.MethodGet, "/v1/auth/setup", nil)
		r.Header.Set("Authorization", "Bearer valid-es256")
		mutate(r)
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, r)
		if w.Code != 400 || f.resolver.calls != 0 || f.lister.calls != 0 {
			t.Fatalf("setup accepted confused scope: %d %s", w.Code, w.Body.String())
		}
	}
}
