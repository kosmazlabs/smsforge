package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
	"github.com/kosmazlabs/smsforge/internal/auth/apikey"
	"github.com/kosmazlabs/smsforge/internal/auth/jwt"
	"github.com/kosmazlabs/smsforge/internal/auth/session"
)

const (
	defaultSessionCookie = "__Host-sms_session"
	tenantHeader         = "X-Tenant-Id"
	csrfHeader           = "X-CSRF-Token"
)

type AuthenticatorConfig struct {
	Verifier           AccessTokenVerifier
	AuthSessions       AuthSessionReader
	Sessions           SessionService
	APIKeys            APIKeyService
	MembershipResolver platformauth.MembershipResolver
	RemoteIP           RemoteIPResolver
	Clock              Clock
	SessionCookieName  string
}

type Authenticator struct {
	verifier     AccessTokenVerifier
	authSessions AuthSessionReader
	sessions     SessionService
	apiKeys      APIKeyService
	resolver     platformauth.MembershipResolver
	remoteIP     RemoteIPResolver
	clock        Clock
	cookieName   string
}

func NewAuthenticator(config AuthenticatorConfig) (*Authenticator, error) {
	if config.Verifier == nil || config.AuthSessions == nil || config.Sessions == nil || config.APIKeys == nil ||
		config.MembershipResolver == nil {
		return nil, ErrInvalidConfig
	}
	if config.RemoteIP == nil {
		config.RemoteIP = DirectRemoteIPResolver{}
	}
	if config.Clock == nil {
		config.Clock = systemClock{}
	}
	if config.SessionCookieName == "" {
		config.SessionCookieName = defaultSessionCookie
	}
	if !strings.HasPrefix(config.SessionCookieName, "__Host-") ||
		strings.ContainsAny(config.SessionCookieName, "\x00\r\n\t ;,") {
		return nil, ErrInvalidConfig
	}
	return &Authenticator{
		verifier: config.Verifier, authSessions: config.AuthSessions, sessions: config.Sessions, apiKeys: config.APIKeys,
		resolver: config.MembershipResolver, remoteIP: config.RemoteIP,
		clock: config.Clock, cookieName: config.SessionCookieName,
	}, nil
}

func (authenticator *Authenticator) Authenticate(request *http.Request, policy Policy) (Identity, error) {
	if request == nil || !validPolicy(policy) {
		return Identity{}, ErrMalformedRequest
	}
	credentials, err := extractCredentials(request, authenticator.cookieName)
	if err != nil {
		return Identity{}, err
	}
	// Tenant selection is credential-specific. User credentials must select an
	// active membership explicitly, while an API key derives its tenant only
	// from the server-side key record. A matching header is tolerated for
	// backwards-compatible clients but can never establish API-key scope.
	tenantID, err := parseTenantHeader(request, false)
	if err != nil {
		return Identity{}, err
	}

	switch credentials.kind {
	case CredentialBearer:
		if !policy.AllowBearer {
			return Identity{}, ErrUnauthorized
		}
		principal, claims, verifyErr := authenticator.verifier.Verify(request.Context(), credentials.value)
		if verifyErr != nil {
			if errors.Is(verifyErr, jwt.ErrJWKSUnavailable) {
				return Identity{}, ErrUnavailable
			}
			return Identity{}, ErrUnauthorized
		}
		state, stateErr := authenticator.currentAuthSession(request.Context(), principal)
		if stateErr != nil {
			return Identity{}, stateErr
		}
		if !policy.AllowAccountSetup {
			if state.PasswordChangeRequired {
				return Identity{}, ErrPasswordChangeRequired
			}
			if claims.AuthenticatorLevel != "aal2" || state.AssuranceLevel != "aal2" {
				return Identity{}, ErrMFARequired
			}
		}
		if policy.TenantRequired && tenantID == "" {
			return Identity{}, ErrMalformedRequest
		}
		identity, identityErr := authenticator.userIdentity(
			request.Context(), principal, tenantID, policy.TenantRequired,
			policy.RequiredPermission, CredentialBearer, "",
		)
		if identityErr != nil {
			return Identity{}, identityErr
		}
		identity.AuthenticatorLevel = claims.AuthenticatorLevel
		if claims.AuthenticatorLevel != "aal2" || state.AssuranceLevel != "aal2" {
			identity.AuthenticatorLevel = "aal1"
		}
		identity.PasswordChangeRequired = state.PasswordChangeRequired
		return identity, nil
	case CredentialSession:
		if !policy.AllowSession {
			return Identity{}, ErrUnauthorized
		}
		if policy.TenantRequired && tenantID == "" {
			return Identity{}, ErrMalformedRequest
		}
		var principal platformauth.Principal
		if policy.Mutation {
			csrf, csrfErr := singleHeader(request.Header, csrfHeader, true)
			origin, originErr := singleHeader(request.Header, "Origin", true)
			if csrfErr != nil || originErr != nil {
				return Identity{}, ErrForbidden
			}
			principal, err = authenticator.sessions.ValidateMutation(
				request.Context(), credentials.value, csrf, origin,
			)
		} else {
			principal, err = authenticator.sessions.Authenticate(request.Context(), credentials.value)
		}
		if err != nil {
			if errors.Is(err, session.ErrUnavailable) {
				return Identity{}, ErrUnavailable
			}
			if errors.Is(err, session.ErrCSRF) {
				return Identity{}, ErrForbidden
			}
			return Identity{}, ErrUnauthorized
		}
		state, stateErr := authenticator.currentAuthSession(request.Context(), principal)
		if stateErr != nil {
			return Identity{}, stateErr
		}
		if state.PasswordChangeRequired {
			return Identity{}, ErrPasswordChangeRequired
		}
		if state.AssuranceLevel != "aal2" {
			return Identity{}, ErrMFARequired
		}
		return authenticator.userIdentity(
			request.Context(), principal, tenantID, policy.TenantRequired,
			policy.RequiredPermission, CredentialSession, credentials.value,
		)
	case CredentialAPIKey:
		if !policy.AllowAPIKey {
			return Identity{}, ErrUnauthorized
		}
		address, resolveErr := authenticator.remoteIP.ResolveRemoteIP(request)
		if resolveErr != nil {
			return Identity{}, ErrMalformedRequest
		}
		authentication, authenticateErr := authenticator.apiKeys.Authenticate(request.Context(), apikey.AuthenticateRequest{
			Plaintext: credentials.value, RemoteAddress: address,
			RequiredScope:             policy.RequiredAPIKeyScope,
			RequiresSendAuthorization: policy.RequiresSendAuthorization,
		})
		if authenticateErr != nil {
			if errors.Is(authenticateErr, apikey.ErrUnavailable) {
				return Identity{}, ErrUnavailable
			}
			return Identity{}, ErrUnauthorized
		}
		if authentication.Principal.Validate() != nil ||
			authentication.Principal.Kind != platformauth.PrincipalServiceAccount ||
			!validUUID(authentication.TenantID) || !validUUID(authentication.KeyID) ||
			!validReturnedAPIScopes(authentication.Scopes, policy.RequiredAPIKeyScope) {
			return Identity{}, ErrUnauthorized
		}
		if tenantID != "" && authentication.TenantID != tenantID {
			return Identity{}, ErrForbidden
		}
		return Identity{
			Principal: authentication.Principal, TenantID: authentication.TenantID,
			Credential: CredentialAPIKey, APIKeyID: authentication.KeyID,
			Scopes: append([]string(nil), authentication.Scopes...),
		}, nil
	default:
		return Identity{}, ErrUnauthorized
	}
}

func validPolicy(policy Policy) bool {
	if policy.AllowAccountSetup && (!policy.AllowBearer || policy.AllowSession || policy.AllowAPIKey ||
		policy.TenantRequired || policy.Mutation || policy.RequiredPermission != "" || policy.RequiredAPIKeyScope != "" || policy.RequiresSendAuthorization) {
		return false
	}
	if !policy.AllowBearer && !policy.AllowAPIKey && !policy.AllowSession {
		return false
	}
	if policy.AllowAPIKey != (policy.RequiredAPIKeyScope != "") {
		return false
	}
	if policy.RequiredAPIKeyScope != "" && !validAuthorizationName(policy.RequiredAPIKeyScope) {
		return false
	}
	if policy.RequiredPermission != "" {
		if !policy.TenantRequired || (!policy.AllowBearer && !policy.AllowSession) ||
			!validAuthorizationName(policy.RequiredPermission) {
			return false
		}
	}
	return !policy.RequiresSendAuthorization || policy.AllowAPIKey
}

func (authenticator *Authenticator) currentAuthSession(ctx context.Context, principal platformauth.Principal) (AuthSessionState, error) {
	if principal.Kind != platformauth.PrincipalUser || !validUUID(principal.SubjectID) || !validUUID(principal.AuthSessionID) {
		return AuthSessionState{}, ErrUnauthorized
	}
	now := authenticator.clock.Now().UTC()
	state, err := authenticator.authSessions.ReadAuthSession(ctx, principal.SubjectID, principal.AuthSessionID, now)
	if err != nil {
		if errors.Is(err, ErrUnauthorized) {
			return AuthSessionState{}, ErrUnauthorized
		}
		return AuthSessionState{}, ErrUnavailable
	}
	if state.SubjectID != principal.SubjectID || state.SessionID != principal.AuthSessionID ||
		(state.AssuranceLevel != "aal1" && state.AssuranceLevel != "aal2") ||
		!state.ValidUntil.After(now) || state.ValidUntil.After(now.Add(24*time.Hour+30*time.Second)) {
		return AuthSessionState{}, ErrUnauthorized
	}
	return state, nil
}

func validReturnedAPIScopes(scopes []string, required string) bool {
	if len(scopes) == 0 || len(scopes) > 64 || required == "" {
		return false
	}
	seen := make(map[string]struct{}, len(scopes))
	foundRequired := false
	for _, scope := range scopes {
		if !validAuthorizationName(scope) {
			return false
		}
		if _, duplicate := seen[scope]; duplicate {
			return false
		}
		seen[scope] = struct{}{}
		if scope == required {
			foundRequired = true
		}
	}
	return foundRequired
}

func validReturnedPermissions(permissions []string, required string) bool {
	if len(permissions) > 64 || (required != "" && !validAuthorizationName(required)) {
		return false
	}
	seen := make(map[string]struct{}, len(permissions))
	foundRequired := required == ""
	for _, permission := range permissions {
		if !validAuthorizationName(permission) {
			return false
		}
		if _, duplicate := seen[permission]; duplicate {
			return false
		}
		seen[permission] = struct{}{}
		if permission == required {
			foundRequired = true
		}
	}
	return foundRequired
}

func validAuthorizationName(value string) bool {
	if len(value) < 3 || len(value) > 128 || value[0] == '.' || value[len(value)-1] == '.' {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') ||
			character == '.' || character == '_' || character == '-' {
			continue
		}
		return false
	}
	return true
}

func (authenticator *Authenticator) userIdentity(
	ctx context.Context,
	principal platformauth.Principal,
	tenantID string,
	requireMembership bool,
	requiredPermission string,
	credential CredentialKind,
	sessionToken string,
) (Identity, error) {
	if err := principal.Validate(); err != nil || principal.Kind != platformauth.PrincipalUser {
		return Identity{}, ErrUnauthorized
	}
	identity := Identity{Principal: principal, Credential: credential, sessionToken: sessionToken}
	if !requireMembership {
		return identity, nil
	}
	now := authenticator.clock.Now().UTC()
	membership, err := authenticator.resolver.ResolveActiveMembership(ctx, principal.SubjectID, tenantID, now)
	if err != nil || membership.SubjectID != principal.SubjectID || membership.TenantID != tenantID ||
		membership.MembershipID == "" || membership.RoleID == "" ||
		(membership.ValidUntil != nil && !now.Before(membership.ValidUntil.UTC())) ||
		!validReturnedPermissions(membership.Permissions, requiredPermission) {
		return Identity{}, ErrForbidden
	}
	identity.TenantID = membership.TenantID
	identity.Membership = &membership
	return identity, nil
}

type extractedCredential struct {
	kind  CredentialKind
	value string
}

func extractCredentials(request *http.Request, cookieName string) (extractedCredential, error) {
	bearer, bearerPresent, err := bearerCredential(request.Header)
	if err != nil {
		return extractedCredential{}, err
	}
	apiKey, apiKeyPresent, err := opaqueHeaderCredential(request.Header, "X-API-Key")
	if err != nil {
		return extractedCredential{}, err
	}
	sessionToken, sessionPresent, err := cookieCredential(request, cookieName)
	if err != nil {
		return extractedCredential{}, err
	}
	present := 0
	for _, exists := range []bool{bearerPresent, apiKeyPresent, sessionPresent} {
		if exists {
			present++
		}
	}
	if present > 1 {
		return extractedCredential{}, ErrAmbiguousCredentials
	}
	if present == 0 {
		return extractedCredential{}, ErrUnauthorized
	}
	if bearerPresent {
		return extractedCredential{kind: CredentialBearer, value: bearer}, nil
	}
	if apiKeyPresent {
		return extractedCredential{kind: CredentialAPIKey, value: apiKey}, nil
	}
	return extractedCredential{kind: CredentialSession, value: sessionToken}, nil
}

func bearerCredential(header http.Header) (string, bool, error) {
	values := header.Values("Authorization")
	if len(values) == 0 {
		return "", false, nil
	}
	if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") {
		return "", false, ErrMalformedRequest
	}
	token := strings.TrimPrefix(values[0], "Bearer ")
	if token == "" || strings.ContainsAny(token, " \t\r\n,") {
		return "", false, ErrMalformedRequest
	}
	return token, true, nil
}

func opaqueHeaderCredential(header http.Header, name string) (string, bool, error) {
	values := header.Values(name)
	if len(values) == 0 {
		return "", false, nil
	}
	if len(values) != 1 || values[0] == "" || strings.TrimSpace(values[0]) != values[0] ||
		strings.ContainsAny(values[0], "\r\n,") {
		return "", false, ErrMalformedRequest
	}
	return values[0], true, nil
}

func cookieCredential(request *http.Request, name string) (string, bool, error) {
	var value string
	count := 0
	for _, cookie := range request.Cookies() {
		if cookie.Name == name {
			count++
			value = cookie.Value
		}
	}
	if count == 0 {
		return "", false, nil
	}
	if count != 1 || value == "" || strings.ContainsAny(value, " \t\r\n;,") {
		return "", false, ErrMalformedRequest
	}
	return value, true, nil
}

func parseTenantHeader(request *http.Request, required bool) (string, error) {
	value, present, err := optionalSingleHeader(request.Header, tenantHeader)
	if err != nil {
		return "", ErrMalformedRequest
	}
	if !present {
		if required {
			return "", ErrMalformedRequest
		}
		return "", nil
	}
	if !validUUID(value) {
		return "", ErrMalformedRequest
	}
	return value, nil
}

func singleHeader(header http.Header, name string, required bool) (string, error) {
	value, present, err := optionalSingleHeader(header, name)
	if err != nil || (required && !present) {
		return "", ErrMalformedRequest
	}
	return value, nil
}

func optionalSingleHeader(header http.Header, name string) (string, bool, error) {
	values := header.Values(name)
	if len(values) == 0 {
		return "", false, nil
	}
	if len(values) != 1 || values[0] == "" || strings.TrimSpace(values[0]) != values[0] ||
		strings.ContainsAny(values[0], "\r\n,") {
		return "", false, ErrMalformedRequest
	}
	return values[0], true, nil
}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return value[14] >= '1' && value[14] <= '8' && strings.ContainsRune("89ab", rune(value[19]))
}
