// Package runtime composes the production authentication boundary from narrow
// JWT, BFF-session, API-key, and authoritative membership adapters.
package runtime

import (
	"errors"
	"net/http"
	"strings"

	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
	"github.com/kosmazlabs/smsforge/internal/auth/apikey"
	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	"github.com/kosmazlabs/smsforge/internal/auth/jwt"
	authpostgres "github.com/kosmazlabs/smsforge/internal/auth/postgres"
	"github.com/kosmazlabs/smsforge/internal/auth/session"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

var ErrInvalidConfig = errors.New("auth runtime: invalid configuration")

type Config struct {
	Pool              *platformpostgres.Pool
	DeploymentID      string
	Issuer            string
	Audience          string
	JWKSURL           string
	AllowedOrigins    []string
	Production        bool
	APIKeyMaterial    apikey.KeyMaterialProvider
	JWKSHTTPTransport http.RoundTripper
}

type Runtime struct {
	Authenticator *authhttp.Authenticator
	Handler       *authhttp.Handler
	Authorizer    *platformauth.MembershipAuthorizer
}

func New(config Config) (*Runtime, error) {
	if config.Pool == nil || config.APIKeyMaterial == nil || config.DeploymentID == "" ||
		len(config.AllowedOrigins) == 0 {
		return nil, ErrInvalidConfig
	}
	if config.Audience == "" {
		config.Audience = "authenticated"
	}
	verifier, err := jwt.New(jwt.Config{
		Issuer: config.Issuer, Audience: config.Audience, JWKSURL: config.JWKSURL,
		Production: config.Production, Transport: config.JWKSHTTPTransport,
	})
	if err != nil {
		return nil, errors.Join(ErrInvalidConfig, err)
	}
	sessionRepository, err := authpostgres.NewSessionRepository(config.Pool, config.DeploymentID)
	if err != nil {
		return nil, errors.Join(ErrInvalidConfig, err)
	}
	sessions, err := session.New(session.Config{
		Repository: sessionRepository, AllowedOrigins: append([]string(nil), config.AllowedOrigins...),
		SameSite: http.SameSiteStrictMode, Production: config.Production,
	})
	if err != nil {
		return nil, errors.Join(ErrInvalidConfig, err)
	}
	apiKeyRepository, err := authpostgres.NewAPIKeyRepository(config.Pool, config.DeploymentID)
	if err != nil {
		return nil, errors.Join(ErrInvalidConfig, err)
	}
	apiKeys, err := apikey.New(apikey.Config{
		Keys: config.APIKeyMaterial, Repository: apiKeyRepository,
		AllowedScopes: []string{"tenant.read", "message.read", "message.send"},
		SendScopes:    []string{"message.send"},
	})
	if err != nil {
		return nil, errors.Join(ErrInvalidConfig, err)
	}
	resolver, err := authpostgres.NewMembershipResolver(config.Pool, config.DeploymentID)
	if err != nil {
		return nil, errors.Join(ErrInvalidConfig, err)
	}
	lister, err := authpostgres.NewMembershipLister(config.Pool, config.DeploymentID)
	if err != nil {
		return nil, errors.Join(ErrInvalidConfig, err)
	}
	platformAccess, err := authpostgres.NewPlatformAccessChecker(
		config.Pool, config.DeploymentID,
	)
	if err != nil {
		return nil, errors.Join(ErrInvalidConfig, err)
	}
	authorizer, err := platformauth.NewMembershipAuthorizer(resolver, nil)
	if err != nil {
		return nil, errors.Join(ErrInvalidConfig, err)
	}
	authSessions, err := authpostgres.NewAuthSessionReader(config.Pool, config.DeploymentID)
	if err != nil {
		return nil, errors.Join(ErrInvalidConfig, err)
	}
	authenticator, err := authhttp.NewAuthenticator(authhttp.AuthenticatorConfig{
		AuthSessions: authSessions,
		Verifier:     verifier, Sessions: sessions, APIKeys: apiKeys,
		MembershipResolver: resolver, RemoteIP: authhttp.DirectRemoteIPResolver{},
	})
	if err != nil {
		return nil, errors.Join(ErrInvalidConfig, err)
	}
	handler, err := authhttp.NewHandler(authhttp.HandlerConfig{
		Authenticator: authenticator, Sessions: sessions, Memberships: lister,
		PlatformAccess: platformAccess,
		AllowedOrigins: append([]string(nil), config.AllowedOrigins...), Production: config.Production,
	})
	if err != nil {
		return nil, errors.Join(ErrInvalidConfig, err)
	}
	return &Runtime{Authenticator: authenticator, Handler: handler, Authorizer: authorizer}, nil
}

// IssuerFromSupabasePublicURL derives the exact GoTrue issuer without using the
// internal JWKS host as a token claim authority.
func IssuerFromSupabasePublicURL(base string) (string, error) {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if base == "" || strings.ContainsAny(base, "\x00\r\n") {
		return "", ErrInvalidConfig
	}
	return base + "/auth/v1", nil
}
