// Package httpapi composes the authenticated control-plane HTTP surface.
// Tenant routes resolve a current tenant membership. The narrowly identified
// platform-ops routes establish only a user identity; their deployment-scoped
// repository enforces the exact platform permission without a tenant selector.
package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
)

var ErrInvalidConfig = errors.New("control api http: invalid configuration")

type StepUpAuthorizer interface {
	Authorize(context.Context, authhttp.Identity, string) error
}

type Config struct {
	Auth   *authhttp.Handler
	Tenant http.Handler
	Admin  http.Handler
	StepUp StepUpAuthorizer
}

type Server struct {
	auth         *authhttp.Handler
	tenant       http.Handler
	admin        http.Handler
	stepUp       StepUpAuthorizer
	tenantRead   http.Handler
	tenantMut    http.Handler
	adminMut     http.Handler
	platformRead http.Handler
	platformMut  http.Handler
}

func New(config Config) (*Server, error) {
	if config.Auth == nil || config.Tenant == nil || config.Admin == nil || config.StepUp == nil {
		return nil, ErrInvalidConfig
	}
	server := &Server{
		auth: config.Auth, tenant: config.Tenant, admin: config.Admin, stepUp: config.StepUp,
	}
	readPolicy := authhttp.Policy{
		AllowBearer: true, AllowSession: true, TenantRequired: true,
	}
	mutationPolicy := readPolicy
	mutationPolicy.Mutation = true
	server.tenantRead = config.Auth.Require(readPolicy, config.Tenant)
	server.tenantMut = config.Auth.Require(mutationPolicy, config.Tenant)
	server.adminMut = config.Auth.Require(mutationPolicy, server.requireAdminStepUp(config.Admin))
	platformReadPolicy := authhttp.Policy{AllowBearer: true, AllowSession: true}
	platformMutationPolicy := platformReadPolicy
	platformMutationPolicy.Mutation = true
	server.platformRead = config.Auth.Require(platformReadPolicy, config.Admin)
	server.platformMut = config.Auth.Require(
		platformMutationPolicy, server.requireAdminStepUp(config.Admin),
	)
	return server, nil
}

func (server *Server) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	requestID := ensureRequestID(request)
	request.Header.Set("X-Request-Id", requestID)
	setHeaders(writer.Header(), requestID)
	switch request.URL.Path {
	case "/v1/auth/setup", "/v1/auth/session/exchange", "/v1/auth/session/refresh", "/v1/auth/session/logout", "/v1/me", "/v1/memberships":
		server.auth.ServeHTTP(writer, request)
		return
	}
	if strings.HasPrefix(request.URL.Path, "/v1/admin/ops/") {
		if request.Method == http.MethodGet || request.Method == http.MethodHead {
			server.platformRead.ServeHTTP(writer, request)
			return
		}
		server.platformMut.ServeHTTP(writer, request)
		return
	}
	if request.Method == http.MethodPost && isPlatformReviewPath(request.URL.Path) {
		server.platformMut.ServeHTTP(writer, request)
		return
	}
	if strings.HasPrefix(request.URL.Path, "/v1/admin/") {
		server.adminMut.ServeHTTP(writer, request)
		return
	}
	if request.Method == http.MethodGet || request.Method == http.MethodHead {
		server.tenantRead.ServeHTTP(writer, request)
		return
	}
	server.tenantMut.ServeHTTP(writer, request)
}

func isPlatformReviewPath(path string) bool {
	if !strings.HasSuffix(path, "/reviews") {
		return false
	}
	return strings.HasPrefix(path, "/v1/admin/onboarding/applications/") ||
		strings.HasPrefix(path, "/v1/admin/compliance/headers/") ||
		strings.HasPrefix(path, "/v1/admin/compliance/domains/")
}

func (server *Server) requireAdminStepUp(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		identity, ok := authhttp.IdentityFromContext(request.Context())
		if !ok || server.stepUp.Authorize(request.Context(), identity, "platform.review") != nil {
			writeError(writer, ensureRequestID(request), http.StatusForbidden, "mfa_required", false)
			return
		}
		next.ServeHTTP(writer, request)
	})
}

func ensureRequestID(request *http.Request) string {
	values := request.Header.Values("X-Request-Id")
	if len(values) == 1 && validUUID(values[0]) {
		return values[0]
	}
	var raw [16]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "00000000-0000-4000-8000-000000000000"
	}
	raw[6], raw[8] = (raw[6]&0x0f)|0x40, (raw[8]&0x3f)|0x80
	encoded := hex.EncodeToString(raw[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:]
}

func writeError(writer http.ResponseWriter, requestID string, status int, code string, retryable bool) {
	setHeaders(writer.Header(), requestID)
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(struct {
		Error struct {
			Code      string         `json:"code"`
			Message   string         `json:"message"`
			RequestID string         `json:"request_id"`
			Retryable bool           `json:"retryable"`
			Details   map[string]any `json:"details"`
		} `json:"error"`
	}{Error: struct {
		Code      string         `json:"code"`
		Message   string         `json:"message"`
		RequestID string         `json:"request_id"`
		Retryable bool           `json:"retryable"`
		Details   map[string]any `json:"details"`
	}{Code: code, Message: "fresh platform step-up authorization is required",
		RequestID: requestID, Retryable: retryable, Details: map[string]any{}}})
}

func setHeaders(header http.Header, requestID string) {
	header.Set("X-Request-Id", requestID)
	header.Set("Cache-Control", "no-store")
	header.Set("Pragma", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Referrer-Policy", "no-referrer")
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
