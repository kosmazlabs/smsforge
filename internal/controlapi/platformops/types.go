// Package platformops exposes the deployment-scoped operator control plane.
// It deliberately has no tenant membership authorizer: every authorization
// decision is made by the platform RPCs under a tenant-free transaction.
package platformops

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	DefaultPageSize = 50
	MaxPageSize     = 200
	MaxJSONBytes    = 64 << 10
)

var (
	ErrInvalidConfig  = errors.New("platform ops: invalid configuration")
	ErrInvalidRequest = errors.New("platform ops: invalid request")
	ErrInvalidCursor  = errors.New("platform ops: invalid cursor")
	ErrForbidden      = errors.New("platform ops: forbidden")
	ErrNotFound       = errors.New("platform ops: not found")
	ErrConflict       = errors.New("platform ops: conflict")
	ErrUnavailable    = errors.New("platform ops: unavailable")
)

type Resource string

const (
	ResourceOverview       Resource = "overview"
	ResourceTenants        Resource = "tenants"
	ResourceOnboarding     Resource = "onboarding"
	ResourceHeaderReviews  Resource = "header-reviews"
	ResourceContentReviews Resource = "content-reviews"
	ResourceIYS            Resource = "iys"
	ResourceKEP            Resource = "kep"
	ResourceESign          Resource = "esign"
	ResourceProviders      Resource = "providers"
	ResourceRoutes         Resource = "routes"
	ResourceTraffic        Resource = "traffic"
	ResourceQueues         Resource = "queues"
	ResourceDLQ            Resource = "dlq"
	ResourceAudit          Resource = "audit"
	ResourceEvidence       Resource = "evidence"
	ResourceIncidents      Resource = "incidents"
	ResourceSystem         Resource = "system"
)

var resources = map[Resource]struct{}{
	ResourceOverview: {}, ResourceTenants: {}, ResourceOnboarding: {},
	ResourceHeaderReviews: {}, ResourceContentReviews: {}, ResourceIYS: {},
	ResourceKEP: {}, ResourceESign: {}, ResourceProviders: {}, ResourceRoutes: {},
	ResourceTraffic: {}, ResourceQueues: {}, ResourceDLQ: {}, ResourceAudit: {},
	ResourceEvidence: {}, ResourceIncidents: {}, ResourceSystem: {},
}

func ValidResource(resource Resource) bool {
	_, ok := resources[resource]
	return ok
}

type SessionRole struct {
	MembershipID string     `json:"membership_id"`
	RoleCode     string     `json:"role_code"`
	Permissions  []string   `json:"permissions"`
	ValidUntil   *time.Time `json:"valid_until,omitempty"`
}

type Session struct {
	Roles       []SessionRole `json:"roles"`
	Permissions []string      `json:"permissions"`
}

type PageRequest struct {
	Resource Resource
	TenantID string
	Limit    int
	Cursor   string
}

type Item struct {
	ID         string          `json:"id"`
	TenantID   string          `json:"tenant_id,omitempty"`
	Title      string          `json:"title"`
	Status     string          `json:"status"`
	Summary    string          `json:"summary"`
	OccurredAt time.Time       `json:"occurred_at"`
	Facts      json.RawMessage `json:"facts"`
}

type Page struct {
	Resource   Resource `json:"resource"`
	Items      []Item   `json:"items"`
	NextCursor string   `json:"next_cursor,omitempty"`
}

type ReviewInput struct {
	Kind           string
	TargetID       string
	Decision       string
	ReasonCode     string
	ReasonText     string
	PolicyVersion  string
	IdempotencyKey string
}

type ReviewResult struct {
	ReviewID  string    `json:"review_id"`
	TargetID  string    `json:"target_id"`
	RequestID string    `json:"request_id"`
	Replayed  bool      `json:"replayed"`
	CreatedAt time.Time `json:"created_at"`
}

type Repository interface {
	Session(context.Context, platformpg.Scope, time.Time) (Session, error)
	Page(context.Context, platformpg.Scope, PageRequest) (Page, error)
	Review(context.Context, platformpg.Scope, ReviewInput) (ReviewResult, error)
}
