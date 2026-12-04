package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
	"github.com/kosmazlabs/smsforge/internal/auth/session"
)

const maxUnexpectedBodyBytes = 1

type HandlerConfig struct {
	Authenticator  *Authenticator
	Sessions       SessionService
	Memberships    MembershipLister
	PlatformAccess PlatformAccessChecker
	AllowedOrigins []string
	Production     bool
	Clock          Clock
}

type Handler struct {
	authenticator  *Authenticator
	sessions       SessionService
	memberships    MembershipLister
	platformAccess PlatformAccessChecker
	origins        map[string]struct{}
	clock          Clock
}

func NewHandler(config HandlerConfig) (*Handler, error) {
	if config.Authenticator == nil || config.Sessions == nil || config.Memberships == nil ||
		len(config.AllowedOrigins) == 0 || len(config.AllowedOrigins) > 32 {
		return nil, ErrInvalidConfig
	}
	if config.Clock == nil {
		config.Clock = systemClock{}
	}
	origins := make(map[string]struct{}, len(config.AllowedOrigins))
	for _, origin := range config.AllowedOrigins {
		if !validOrigin(origin, config.Production) {
			return nil, ErrInvalidConfig
		}
		if _, duplicate := origins[origin]; duplicate {
			return nil, ErrInvalidConfig
		}
		origins[origin] = struct{}{}
	}
	return &Handler{
		authenticator: config.Authenticator, sessions: config.Sessions,
		memberships: config.Memberships, platformAccess: config.PlatformAccess,
		origins: origins, clock: config.Clock,
	}, nil
}

func (handler *Handler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	requestID := ensureRequestID(request)
	writer.Header().Set("X-Request-Id", requestID)
	switch request.URL.Path {
	case "/v1/auth/setup":
		if request.Method != http.MethodGet {
			handler.methodNotAllowed(writer, requestID, http.MethodGet)
			return
		}
		handler.setupStatus(writer, request, requestID)
	case "/v1/auth/session/exchange":
		if request.Method != http.MethodPost {
			handler.methodNotAllowed(writer, requestID, http.MethodPost)
			return
		}
		handler.exchange(writer, request, requestID)
	case "/v1/auth/session/refresh":
		if request.Method != http.MethodPost {
			handler.methodNotAllowed(writer, requestID, http.MethodPost)
			return
		}
		handler.refresh(writer, request, requestID)
	case "/v1/auth/session/logout":
		if request.Method != http.MethodPost {
			handler.methodNotAllowed(writer, requestID, http.MethodPost)
			return
		}
		handler.logout(writer, request, requestID)
	case "/v1/me":
		if request.Method != http.MethodGet {
			handler.methodNotAllowed(writer, requestID, http.MethodGet)
			return
		}
		handler.me(writer, request, requestID)
	case "/v1/memberships":
		if request.Method != http.MethodGet {
			handler.methodNotAllowed(writer, requestID, http.MethodGet)
			return
		}
		handler.listMemberships(writer, request, requestID)
	default:
		writeError(writer, requestID, http.StatusNotFound, "not_found")
	}
}

// This endpoint discloses only the authenticated subject's setup requirements.
// It creates no BFF session and cannot select a tenant or grant any permission.
func (handler *Handler) setupStatus(writer http.ResponseWriter, request *http.Request, requestID string) {
	if !emptyBody(request) || request.Header.Get(tenantHeader) != "" {
		writeError(writer, requestID, http.StatusBadRequest, "invalid_request")
		return
	}
	identity, err := handler.authenticator.Authenticate(request, Policy{AllowBearer: true, AllowAccountSetup: true})
	if err != nil {
		writeAuthError(writer, requestID, err)
		return
	}
	writeJSON(writer, http.StatusOK, struct {
		PasswordChangeRequired bool `json:"password_change_required"`
		MFARequired            bool `json:"mfa_required"`
	}{identity.PasswordChangeRequired, identity.AuthenticatorLevel != "aal2"})
}

// refresh rotates both opaque browser credentials. It intentionally does not
// require the previous CSRF secret, which can disappear on a browser reload;
// exact Origin validation and a SameSite=Strict host cookie are mandatory
// before the old session is consumed atomically.
func (handler *Handler) refresh(writer http.ResponseWriter, request *http.Request, requestID string) {
	if !emptyBody(request) {
		writeError(writer, requestID, http.StatusBadRequest, "invalid_request")
		return
	}
	origin, err := singleHeader(request.Header, "Origin", true)
	if err != nil {
		writeError(writer, requestID, http.StatusForbidden, "origin_rejected")
		return
	}
	if _, allowed := handler.origins[origin]; !allowed {
		writeError(writer, requestID, http.StatusForbidden, "origin_rejected")
		return
	}
	identity, err := handler.authenticator.Authenticate(request, Policy{AllowSession: true})
	if err != nil || identity.Credential != CredentialSession || identity.sessionToken == "" {
		writeAuthError(writer, requestID, err)
		return
	}
	credentials, err := handler.sessions.Rotate(request.Context(), identity.sessionToken)
	if err != nil {
		writeAuthError(writer, requestID, err)
		return
	}
	cookie, err := handler.sessions.SessionCookie(credentials)
	if err != nil || cookie == nil || !safeHostCookie(cookie) {
		writeError(writer, requestID, http.StatusServiceUnavailable, "auth_unavailable")
		return
	}
	http.SetCookie(writer, cookie)
	writeJSON(writer, http.StatusOK, struct {
		CSRFToken string    `json:"csrf_token"`
		ExpiresAt time.Time `json:"expires_at"`
	}{CSRFToken: credentials.CSRFToken(), ExpiresAt: credentials.ExpiresAt()})
}

func (handler *Handler) exchange(writer http.ResponseWriter, request *http.Request, requestID string) {
	if !emptyBody(request) {
		writeError(writer, requestID, http.StatusBadRequest, "invalid_request")
		return
	}
	origin, err := singleHeader(request.Header, "Origin", true)
	if err != nil {
		writeError(writer, requestID, http.StatusForbidden, "origin_rejected")
		return
	}
	if _, allowed := handler.origins[origin]; !allowed {
		writeError(writer, requestID, http.StatusForbidden, "origin_rejected")
		return
	}
	// A browser can retain an expired/revoked HttpOnly cookie after password
	// change. This exact-Origin, bearer-only exchange replaces that cookie;
	// the old cookie is never used as authentication or a fallback. Business
	// endpoints continue to reject mixed credentials, as do ambiguous cookies
	// and simultaneous API-key/Bearer headers here.
	if _, present, cookieErr := cookieCredential(request, handler.authenticator.cookieName); cookieErr != nil {
		writeAuthError(writer, requestID, cookieErr)
		return
	} else if present {
		request = request.Clone(request.Context())
		request.Header.Del("Cookie")
	}
	identity, err := handler.authenticator.Authenticate(request, Policy{AllowBearer: true})
	if err != nil {
		writeAuthError(writer, requestID, err)
		return
	}
	if identity.AuthenticatorLevel != "aal2" {
		writeError(writer, requestID, http.StatusForbidden, "mfa_required")
		return
	}
	if identity.Principal.Kind != platformauth.PrincipalUser ||
		!validUUID(identity.Principal.SubjectID) || !validUUID(identity.Principal.AuthSessionID) {
		writeError(writer, requestID, http.StatusUnauthorized, "unauthorized")
		return
	}
	memberships, err := handler.memberships.ListActiveMemberships(
		request.Context(), identity.Principal.SubjectID, handler.clock.Now().UTC(),
	)
	if err != nil {
		writeError(writer, requestID, http.StatusServiceUnavailable, "auth_unavailable")
		return
	}
	if len(memberships) == 0 {
		if handler.platformAccess == nil {
			writeError(writer, requestID, http.StatusForbidden, "forbidden")
			return
		}
		allowed, accessErr := handler.platformAccess.HasActivePlatformAccess(
			request.Context(), identity.Principal.SubjectID, requestID,
			handler.clock.Now().UTC(),
		)
		if accessErr != nil {
			writeError(writer, requestID, http.StatusServiceUnavailable, "auth_unavailable")
			return
		}
		if !allowed {
			writeError(writer, requestID, http.StatusForbidden, "forbidden")
			return
		}
	} else if !validMemberships(memberships, handler.clock.Now().UTC()) {
		writeError(writer, requestID, http.StatusForbidden, "forbidden")
		return
	}
	credentials, err := handler.sessions.Create(request.Context(), session.CreateInput{
		SubjectID: identity.Principal.SubjectID, AuthSessionID: identity.Principal.AuthSessionID,
	})
	if err != nil {
		writeError(writer, requestID, http.StatusServiceUnavailable, "auth_unavailable")
		return
	}
	cookie, err := handler.sessions.SessionCookie(credentials)
	if err != nil || cookie == nil || !safeHostCookie(cookie) {
		writeError(writer, requestID, http.StatusServiceUnavailable, "auth_unavailable")
		return
	}
	http.SetCookie(writer, cookie)
	writeJSON(writer, http.StatusCreated, struct {
		CSRFToken string    `json:"csrf_token"`
		ExpiresAt time.Time `json:"expires_at"`
	}{CSRFToken: credentials.CSRFToken(), ExpiresAt: credentials.ExpiresAt()})
}

func (handler *Handler) logout(writer http.ResponseWriter, request *http.Request, requestID string) {
	if !emptyBody(request) {
		writeError(writer, requestID, http.StatusBadRequest, "invalid_request")
		return
	}
	identity, err := handler.authenticator.Authenticate(request, Policy{
		AllowSession: true, Mutation: true,
	})
	if err != nil {
		http.SetCookie(writer, handler.sessions.ClearSessionCookie())
		writeAuthError(writer, requestID, err)
		return
	}
	if err := handler.sessions.Revoke(request.Context(), identity.sessionToken, "logout"); err != nil &&
		!errors.Is(err, session.ErrNotFound) && !errors.Is(err, session.ErrUnauthorized) {
		writeError(writer, requestID, http.StatusServiceUnavailable, "auth_unavailable")
		return
	}
	http.SetCookie(writer, handler.sessions.ClearSessionCookie())
	session.SetSensitiveResponseHeaders(writer.Header())
	writer.WriteHeader(http.StatusNoContent)
}

func (handler *Handler) me(writer http.ResponseWriter, request *http.Request, requestID string) {
	identity, err := handler.authenticator.Authenticate(request, Policy{
		AllowBearer: true, AllowSession: true, AllowAPIKey: true,
		TenantRequired: true, RequiredAPIKeyScope: "tenant.read",
	})
	if err != nil {
		writeAuthError(writer, requestID, err)
		return
	}
	type membershipView struct {
		MembershipID string   `json:"membership_id"`
		RoleID       string   `json:"role_id"`
		Permissions  []string `json:"permissions"`
	}
	response := struct {
		SubjectID  string          `json:"subject_id"`
		Kind       string          `json:"kind"`
		TenantID   string          `json:"tenant_id"`
		Credential CredentialKind  `json:"credential"`
		Membership *membershipView `json:"membership,omitempty"`
	}{
		SubjectID: identity.Principal.SubjectID, Kind: string(identity.Principal.Kind),
		TenantID: identity.TenantID, Credential: identity.Credential,
	}
	if identity.Membership != nil {
		response.Membership = &membershipView{
			MembershipID: identity.Membership.MembershipID,
			RoleID:       identity.Membership.RoleID,
			Permissions:  append([]string(nil), identity.Membership.Permissions...),
		}
	}
	writeJSON(writer, http.StatusOK, response)
}

func (handler *Handler) listMemberships(writer http.ResponseWriter, request *http.Request, requestID string) {
	identity, err := handler.authenticator.Authenticate(request, Policy{
		AllowBearer: true, AllowSession: true,
	})
	if err != nil {
		writeAuthError(writer, requestID, err)
		return
	}
	if identity.Principal.Kind != platformauth.PrincipalUser {
		writeError(writer, requestID, http.StatusForbidden, "forbidden")
		return
	}
	now := handler.clock.Now().UTC()
	memberships, err := handler.memberships.ListActiveMemberships(
		request.Context(), identity.Principal.SubjectID, now,
	)
	if err != nil {
		writeError(writer, requestID, http.StatusServiceUnavailable, "auth_unavailable")
		return
	}
	if !validMemberships(memberships, now) {
		writeError(writer, requestID, http.StatusServiceUnavailable, "auth_unavailable")
		return
	}
	if memberships == nil {
		memberships = []MembershipSummary{}
	}
	writeJSON(writer, http.StatusOK, struct {
		Memberships []MembershipSummary `json:"memberships"`
	}{Memberships: memberships})
}

// Require provides the same strict authentication boundary to future handlers
// without granting them access to raw credential values.
func (handler *Handler) Require(policy Policy, next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requestID := ensureRequestID(request)
		writer.Header().Set("X-Request-Id", requestID)
		identity, err := handler.authenticator.Authenticate(request, policy)
		if err != nil {
			writeAuthError(writer, requestID, err)
			return
		}
		ctx := contextWithIdentity(request, identity)
		next.ServeHTTP(writer, request.WithContext(ctx))
	})
}

func contextWithIdentity(request *http.Request, identity Identity) context.Context {
	return context.WithValue(request.Context(), identityContextKey{}, identity)
}

func (handler *Handler) methodNotAllowed(writer http.ResponseWriter, requestID string, allowed string) {
	writer.Header().Set("Allow", allowed)
	writeError(writer, requestID, http.StatusMethodNotAllowed, "method_not_allowed")
}

func validMemberships(memberships []MembershipSummary, now time.Time) bool {
	for _, membership := range memberships {
		if !validUUID(membership.MembershipID) || !validUUID(membership.TenantID) ||
			!validUUID(membership.RoleID) ||
			(membership.ValidUntil != nil && !now.Before(membership.ValidUntil.UTC())) {
			return false
		}
	}
	return true
}

func safeHostCookie(cookie *http.Cookie) bool {
	return strings.HasPrefix(cookie.Name, "__Host-") && cookie.Value != "" &&
		cookie.Path == "/" && cookie.Domain == "" && cookie.Secure && cookie.HttpOnly &&
		(cookie.SameSite == http.SameSiteStrictMode || cookie.SameSite == http.SameSiteLaxMode)
}

func validOrigin(origin string, production bool) bool {
	if origin == "" || origin == "null" || origin == "*" || strings.ContainsAny(origin, "\r\n") {
		return false
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.User != nil || parsed.Host == "" || parsed.Path != "" ||
		parsed.RawPath != "" || parsed.RawQuery != "" || parsed.Fragment != "" ||
		(parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.String() != origin {
		return false
	}
	return !production || parsed.Scheme == "https"
}

func emptyBody(request *http.Request) bool {
	if request.Body == nil || request.Body == http.NoBody {
		return true
	}
	buffer := make([]byte, maxUnexpectedBodyBytes)
	read, _ := io.ReadFull(io.LimitReader(request.Body, maxUnexpectedBodyBytes), buffer)
	return read == 0
}

func ensureRequestID(request *http.Request) string {
	if request != nil {
		values := request.Header.Values("X-Request-Id")
		if len(values) == 1 && validUUID(values[0]) {
			return values[0]
		}
	}
	buffer := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, buffer); err != nil {
		return "00000000-0000-4000-8000-000000000000"
	}
	buffer[6] = (buffer[6] & 0x0f) | 0x40
	buffer[8] = (buffer[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(buffer)
	return encoded[0:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" +
		encoded[16:20] + "-" + encoded[20:32]
}

func writeAuthError(writer http.ResponseWriter, requestID string, err error) {
	switch {
	case errors.Is(err, ErrAmbiguousCredentials), errors.Is(err, ErrMalformedRequest):
		writeError(writer, requestID, http.StatusBadRequest, "invalid_request")
	case errors.Is(err, ErrForbidden):
		writeError(writer, requestID, http.StatusForbidden, "forbidden")
	case errors.Is(err, ErrUnavailable):
		writeError(writer, requestID, http.StatusServiceUnavailable, "auth_unavailable")
	case errors.Is(err, ErrMFARequired):
		writeError(writer, requestID, http.StatusForbidden, "mfa_required")
	case errors.Is(err, ErrPasswordChangeRequired):
		writeError(writer, requestID, http.StatusForbidden, "password_change_required")
	default:
		writeError(writer, requestID, http.StatusUnauthorized, "unauthorized")
	}
}

func writeError(writer http.ResponseWriter, requestID string, status int, code string) {
	messages := map[string]string{
		"invalid_request":          "the request is invalid",
		"unauthorized":             "authentication is required",
		"forbidden":                "the request is not permitted",
		"origin_rejected":          "the request origin is not permitted",
		"auth_unavailable":         "authentication is temporarily unavailable",
		"mfa_required":             "multi-factor authentication is required",
		"password_change_required": "password renewal is required",
		"not_found":                "the resource was not found",
		"method_not_allowed":       "the method is not allowed",
	}
	writeJSON(writer, status, struct {
		Error struct {
			Code      string `json:"code"`
			Message   string `json:"message"`
			RequestID string `json:"request_id"`
		} `json:"error"`
	}{Error: struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
	}{Code: code, Message: messages[code], RequestID: requestID}})
}

func writeJSON(writer http.ResponseWriter, status int, value any) {
	session.SetSensitiveResponseHeaders(writer.Header())
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}
