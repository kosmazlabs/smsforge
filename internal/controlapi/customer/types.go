// Package customer exposes the authenticated tenant control-plane workspaces
// that are not owned by onboarding, campaign, finance, or Developer Center.
// Its projections deliberately exclude plaintext PII, OTP material, e-sign
// certificate material, and provider credential references.
package customer

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	"github.com/kosmazlabs/smsforge/internal/controlapi/phase2"
	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	DefaultPageSize = 50
	MaxPageSize     = 200

	PermissionInboundRead       = "messages.inbound.read"
	PermissionOTPRead           = "otp.read"
	PermissionOTPManage         = "otp.manage"
	PermissionAuditEvidenceRead = "audit.evidence.read"
	PermissionESignRead         = "auth.esign.read"
	PermissionCompanyRead       = "settings.company.read"
	PermissionCompanyManage     = "settings.company.manage"
	PermissionTeamRead          = "settings.team.read"
	PermissionSecurityRead      = "settings.security.read"
	PermissionIntegrationsRead  = "settings.integrations.read"
)

var (
	ErrInvalidConfig  = errors.New("customer control: invalid configuration")
	ErrInvalidRequest = errors.New("customer control: invalid request")
	ErrInvalidCursor  = errors.New("customer control: invalid cursor")
	ErrForbidden      = errors.New("customer control: forbidden")
	ErrNotFound       = errors.New("customer control: not found")
	ErrConflict       = errors.New("customer control: conflict")
	ErrUnavailable    = errors.New("customer control: unavailable")
)

type PageRequest struct {
	Limit  int
	Cursor string
}

type Mutation struct {
	Scope          platformpg.Scope
	IdempotencyKey string
	RequestHash    [sha256.Size]byte
}

type CompanyUpdate struct {
	ExpectedUpdatedAt      time.Time
	Timezone               string
	QuietStart             string
	QuietEnd               string
	DefaultTransliteration bool
	Locale                 string
}

type OTPConfigUpdate struct {
	ExpectedVersion              int
	CodeLength                   int
	TTLSeconds                   int
	MaxAttempts                  int
	PerRecipientMinute           int
	PerRecipientHour             int
	PerRecipientDay              int
	ServerClassificationRequired bool
}

type Repository interface {
	Inbound(context.Context, platformpg.Scope, PageRequest) (json.RawMessage, error)
	AuditEvidence(context.Context, platformpg.Scope, PageRequest) (json.RawMessage, error)
	ESignSessions(context.Context, platformpg.Scope, PageRequest) (json.RawMessage, error)
	Company(context.Context, platformpg.Scope) (json.RawMessage, error)
	UpdateCompany(context.Context, Mutation, CompanyUpdate) (json.RawMessage, error)
	Team(context.Context, platformpg.Scope, PageRequest) (json.RawMessage, error)
	OTPConfig(context.Context, platformpg.Scope) (json.RawMessage, error)
	UpdateOTPConfig(context.Context, Mutation, OTPConfigUpdate) (json.RawMessage, error)
	OTPMetrics(context.Context, platformpg.Scope) (json.RawMessage, error)
	Integrations(context.Context, platformpg.Scope) (json.RawMessage, error)
}

type StepUpAuthorizer interface {
	Authorize(context.Context, authhttp.Identity, string) error
}

type StepUpIdentityResolver interface {
	Resolve(*http.Request) (authhttp.Identity, bool)
}

type StepUpIdentityResolverFunc func(*http.Request) (authhttp.Identity, bool)

func (function StepUpIdentityResolverFunc) Resolve(request *http.Request) (authhttp.Identity, bool) {
	return function(request)
}

type Config struct {
	DeploymentID string
	Authorizer   platformauth.Authorizer
	Principals   phase2.PrincipalResolver
	Repository   Repository
	StepUp       StepUpAuthorizer
	Identities   StepUpIdentityResolver
	MaxJSONBytes int64
}

type Handler struct {
	deploymentID string
	authorizer   platformauth.Authorizer
	principals   phase2.PrincipalResolver
	repository   Repository
	stepUp       StepUpAuthorizer
	identities   StepUpIdentityResolver
	maxJSONBytes int64
	mux          *http.ServeMux
}

type errorEnvelope struct {
	Error struct {
		Code      string         `json:"code"`
		Message   string         `json:"message"`
		RequestID string         `json:"request_id"`
		Retryable bool           `json:"retryable"`
		Details   map[string]any `json:"details"`
	} `json:"error"`
}
