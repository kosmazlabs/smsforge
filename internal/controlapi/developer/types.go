// Package developer exposes the authenticated, tenant-scoped Developer Center
// control plane. Credential plaintext is generated server-side, revealed once,
// and never accepted back from list or metadata endpoints.
package developer

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"time"

	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
	"github.com/kosmazlabs/smsforge/internal/auth/apikey"
	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	"github.com/kosmazlabs/smsforge/internal/controlapi/phase2"
	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

var (
	ErrInvalidConfig         = errors.New("developer control: invalid configuration")
	ErrInvalidRequest        = errors.New("developer control: invalid request")
	ErrUnavailable           = errors.New("developer control: unavailable")
	ErrNotFound              = errors.New("developer control: not found")
	ErrConflict              = errors.New("developer control: idempotency conflict")
	ErrSecretAlreadyRevealed = errors.New("developer control: secret already revealed")
)

const (
	PermissionAPIKeyRead    = "iam.api_key.read"
	PermissionAPIKeyManage  = "iam.api_key.manage"
	PermissionServiceRead   = "iam.service_account.read"
	PermissionServiceManage = "iam.service_account.manage"
	PermissionWebhookRead   = "messaging.webhook.read"
	PermissionWebhookManage = "messaging.webhook.manage"

	StepUpAPIKeyManage   = "api_key.manage"
	StepUpSMPPCredential = "smpp.credential.manage"
	StepUpWebhookManage  = "webhook.manage"
)

type StepUpAuthorizer interface {
	Authorize(context.Context, authhttp.Identity, string) error
}

type APIKeyIssuer interface {
	Create(context.Context, apikey.CreateInput) (apikey.Created, error)
}

type Mutation struct {
	Scope          platformpg.Scope
	IdempotencyKey string
	RequestHash    [sha256.Size]byte
}

type SMPPCreateInput struct {
	ID               string
	ServiceAccountID string
	SystemID         string
	BrandID          string
	IPAllowlist      []netip.Prefix
	AllowedClasses   []string
	MaxTPS           int
	MaxBinds         int
	WindowSize       int
	ExpiresAt        time.Time
	SenderHeaderIDs  []string
}

type Repository interface {
	APIKeys(context.Context, platformpg.Scope) (json.RawMessage, error)
	Catalog(context.Context, platformpg.Scope) (json.RawMessage, error)
	SMPPSystems(context.Context, platformpg.Scope) (json.RawMessage, error)
	Webhooks(context.Context, platformpg.Scope) (json.RawMessage, error)
	RevokeAPIKey(context.Context, Mutation, string, time.Time) error
	CreateSMPP(context.Context, Mutation, SMPPCreateInput, []byte) error
	RotateSMPP(context.Context, Mutation, string, []byte) error
	DisableWebhook(context.Context, Mutation, string, string) error
}

type Clock interface{ Now() time.Time }
type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

type Config struct {
	DeploymentID string
	Authorizer   platformauth.Authorizer
	Principals   phase2.PrincipalResolver
	Repository   Repository
	APIKeys      APIKeyIssuer
	StepUp       StepUpAuthorizer
	UUIDs        phase2.UUIDGenerator
	Clock        Clock
	Random       io.Reader
	MaxJSONBytes int64
}

type Handler struct {
	deploymentID string
	authorizer   platformauth.Authorizer
	principals   phase2.PrincipalResolver
	repository   Repository
	apiKeys      APIKeyIssuer
	stepUp       StepUpAuthorizer
	uuids        phase2.UUIDGenerator
	clock        Clock
	random       io.Reader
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
