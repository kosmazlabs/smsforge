// Package httpapi provides the HTTP authentication boundary for the control
// API.  It verifies credentials but never accepts passwords, proxies password
// grants, or uses a Supabase service-role key.
package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"time"

	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
	"github.com/kosmazlabs/smsforge/internal/auth/apikey"
	"github.com/kosmazlabs/smsforge/internal/auth/jwt"
	"github.com/kosmazlabs/smsforge/internal/auth/session"
)

var (
	ErrInvalidConfig          = errors.New("invalid Auth HTTP configuration")
	ErrMalformedRequest       = errors.New("malformed Auth request")
	ErrAmbiguousCredentials   = errors.New("ambiguous credentials")
	ErrUnauthorized           = errors.New("request is unauthenticated")
	ErrForbidden              = errors.New("request is forbidden")
	ErrUnavailable            = errors.New("Auth service unavailable")
	ErrMFARequired            = errors.New("MFA is required")
	ErrPasswordChangeRequired = errors.New("password change is required")
)

// AuthSessionReader verifies the current Auth-owned session and credential
// epoch, not merely a valid JWT signature or an unexpired BFF row. Positive
// results must never be cached. A missing/revoked session returns ErrUnauthorized.
type AuthSessionReader interface {
	ReadAuthSession(context.Context, string, string, time.Time) (AuthSessionState, error)
}

type AuthSessionState struct {
	SubjectID              string
	SessionID              string
	AssuranceLevel         string
	PasswordChangeRequired bool
	ValidUntil             time.Time
}

type AuthSessionReaderFunc func(context.Context, string, string, time.Time) (AuthSessionState, error)

func (reader AuthSessionReaderFunc) ReadAuthSession(ctx context.Context, subjectID, sessionID string, at time.Time) (AuthSessionState, error) {
	if reader == nil {
		return AuthSessionState{}, ErrUnavailable
	}
	return reader(ctx, subjectID, sessionID, at)
}

type AccessTokenVerifier interface {
	Verify(ctx context.Context, token string) (platformauth.Principal, jwt.Claims, error)
}

type SessionService interface {
	Create(ctx context.Context, input session.CreateInput) (session.Credentials, error)
	Rotate(ctx context.Context, currentSessionToken string) (session.Credentials, error)
	Authenticate(ctx context.Context, sessionToken string) (platformauth.Principal, error)
	ValidateMutation(ctx context.Context, sessionToken, csrfToken, origin string) (platformauth.Principal, error)
	Revoke(ctx context.Context, sessionToken, reason string) error
	SessionCookie(credentials session.Credentials) (*http.Cookie, error)
	ClearSessionCookie() *http.Cookie
}

type APIKeyService interface {
	Authenticate(ctx context.Context, request apikey.AuthenticateRequest) (apikey.Authentication, error)
}

// RemoteIPResolver is a trust boundary. Implementations that consume Forwarded
// or X-Forwarded-For must first authenticate the immediate proxy and strip all
// client-supplied hops. DirectRemoteIPResolver intentionally ignores both.
type RemoteIPResolver interface {
	ResolveRemoteIP(request *http.Request) (netip.Addr, error)
}

type Clock interface {
	Now() time.Time
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

type MembershipSummary struct {
	MembershipID string     `json:"membership_id"`
	TenantID     string     `json:"tenant_id"`
	RoleID       string     `json:"role_id"`
	Permissions  []string   `json:"permissions"`
	ValidUntil   *time.Time `json:"valid_until,omitempty"`
}

// MembershipLister must query only current active memberships, active tenants,
// active profiles and active roles. Positive results must not be cached.
type MembershipLister interface {
	ListActiveMemberships(ctx context.Context, subjectID string, at time.Time) ([]MembershipSummary, error)
}

// PlatformAccessChecker is used only during browser-session bootstrap when a
// platform operator intentionally has no tenant membership. Authorization for
// every platform operation remains an uncached repository decision.
type PlatformAccessChecker interface {
	HasActivePlatformAccess(
		ctx context.Context, subjectID string, requestID string, at time.Time,
	) (bool, error)
}

type CredentialKind string

const (
	CredentialBearer  CredentialKind = "bearer"
	CredentialAPIKey  CredentialKind = "api_key"
	CredentialSession CredentialKind = "bff_session"
)

type Identity struct {
	Principal              platformauth.Principal
	AuthenticatorLevel     string
	TenantID               string
	Membership             *platformauth.Membership
	Credential             CredentialKind
	APIKeyID               string
	Scopes                 []string
	PasswordChangeRequired bool
	sessionToken           string
}

type Policy struct {
	AllowBearer               bool
	AllowAPIKey               bool
	AllowSession              bool
	TenantRequired            bool
	Mutation                  bool
	RequiredAPIKeyScope       string
	RequiredPermission        string
	RequiresSendAuthorization bool
	// Only the credential-scoped setup status endpoint may use AAL1 or a
	// first-password session. It may not access tenant data or mutate anything.
	AllowAccountSetup bool
}

type identityContextKey struct{}

func IdentityFromContext(ctx context.Context) (Identity, bool) {
	identity, ok := ctx.Value(identityContextKey{}).(Identity)
	return identity, ok
}
