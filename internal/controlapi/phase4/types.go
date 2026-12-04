// Package phase4 exposes the tenant control-plane HTTP boundary for templates,
// segments, campaigns, and tokenized consent operations.
package phase4

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	domain "github.com/kosmazlabs/smsforge/internal/campaign"
	campaignpg "github.com/kosmazlabs/smsforge/internal/campaign/postgres"
	compliancepg "github.com/kosmazlabs/smsforge/internal/compliance/postgres"
	"github.com/kosmazlabs/smsforge/internal/controlapi/phase2"
	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

var (
	ErrInvalidConfig         = errors.New("phase4 http: invalid configuration")
	ErrInvalidRequest        = errors.New("phase4 http: invalid request")
	ErrProtectionFailed      = errors.New("phase4 http: template protection failed")
	ErrTestSenderUnavailable = errors.New("phase4 http: test sender unavailable")
	ErrSnapshotUnavailable   = errors.New("phase4 http: snapshot finalizer unavailable")
)

const (
	PermissionCampaignRead     = "campaigns.read"
	PermissionCampaignManage   = "campaigns.manage"
	PermissionCampaignApprove  = "campaigns.approve"
	PermissionCampaignTestSend = "campaigns.test_send"
	PermissionTemplateRead     = "templates.read"
	PermissionTemplateManage   = "templates.manage"
	PermissionTemplateApprove  = "templates.approve"
	PermissionSegmentRead      = "segments.read"
	PermissionSegmentManage    = "segments.manage"
	PermissionConsentRead      = "compliance.consent.read"
	PermissionConsentManage    = "compliance.consent.manage"
)

type Repository interface {
	CreateTemplate(context.Context, platformpg.Scope, campaignpg.CreateTemplate) (campaignpg.Template, error)
	AddTemplateVersion(context.Context, platformpg.Scope, campaignpg.AddTemplateVersion) (campaignpg.TemplateVersion, error)
	ReviewTemplate(context.Context, platformpg.Scope, campaignpg.ReviewTemplate) (campaignpg.TemplateReview, error)
	GetTemplate(context.Context, platformpg.Scope, string) (campaignpg.Template, error)
	ListTemplates(context.Context, platformpg.Scope, campaignpg.PageRequest) (campaignpg.TemplatePage, error)
	CreateSegment(context.Context, platformpg.Scope, string, string, string) (campaignpg.Segment, error)
	AddSegmentVersion(context.Context, platformpg.Scope, string, string, json.RawMessage) (campaignpg.SegmentVersion, error)
	GetSegment(context.Context, platformpg.Scope, string) (campaignpg.Segment, error)
	ListSegments(context.Context, platformpg.Scope, campaignpg.PageRequest) (campaignpg.SegmentPage, error)
	EstimateSegment(context.Context, platformpg.Scope, string) (campaignpg.SegmentEstimate, error)
	CreateCampaign(context.Context, platformpg.Scope, campaignpg.CreateCampaign) (campaignpg.Campaign, error)
	GetCampaign(context.Context, platformpg.Scope, string) (campaignpg.Campaign, error)
	ListCampaigns(context.Context, platformpg.Scope, string, campaignpg.PageRequest) (campaignpg.CampaignPage, error)
	GetSnapshot(context.Context, platformpg.Scope, string) (campaignpg.Snapshot, error)
	EnqueueSnapshotExpansion(context.Context, platformpg.Scope, campaignpg.EnqueueSnapshotExpansion) (campaignpg.SnapshotExpansion, error)
	GetSnapshotExpansion(context.Context, platformpg.Scope, string) (campaignpg.SnapshotExpansion, error)
	CancelSnapshotExpansion(context.Context, platformpg.Scope, string, string, string) (campaignpg.SnapshotExpansion, error)
	SubmitCampaignReview(context.Context, platformpg.Scope, campaignpg.SubmitCampaignReview) (campaignpg.Campaign, error)
	DecideCampaign(context.Context, platformpg.Scope, campaignpg.DecideCampaign) (campaignpg.Campaign, error)
	ScheduleCampaign(context.Context, platformpg.Scope, campaignpg.ScheduleCampaign) (campaignpg.Campaign, error)
	OperateCampaign(context.Context, platformpg.Scope, campaignpg.OperateCampaign) (campaignpg.Campaign, error)
}

type ConsentRepository interface {
	GetConsent(context.Context, platformpg.Scope, string, [32]byte) (compliancepg.Consent, error)
	ApplyRET(context.Context, platformpg.Scope, compliancepg.ApplyRET) (compliancepg.RETResult, error)
}

type Protector interface {
	ProtectTemplate(context.Context, string, string) (json.RawMessage, [32]byte, error)
	MSISDNToken(context.Context, string, string) ([32]byte, error)
}

type StepUpAuthorizer interface {
	Authorize(context.Context, authhttp.Identity, string) error
}

type TestSendResult struct {
	ID        string    `json:"id"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}

type TestSender interface {
	Submit(context.Context, platformpg.Scope, TestSendSubmission) (TestSendResult, error)
}

// TestSendSubmission keeps the normalized destination outside the durable
// campaign domain command. The command itself remains token-only and safe to
// persist or log; only the trusted message-acceptance adapter receives both.
type TestSendSubmission struct {
	Command   domain.TestSend
	Recipient string
}

// SnapshotFinalizeCommand intentionally contains no tenant, recipient, token,
// ciphertext, policy, template, or price material. Those values are resolved
// by the trusted finalizer from the authorized tenant scope and immutable
// server-side records.
type SnapshotFinalizeCommand struct {
	SnapshotID       string
	CampaignID       string
	SegmentVersionID string
	ExpectedVersion  int64
}

type SnapshotFinalizer interface {
	Finalize(context.Context, platformpg.Scope, SnapshotFinalizeCommand) (campaignpg.Snapshot, error)
}

type Clock interface{ Now() time.Time }
type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

type Config struct {
	DeploymentID string
	Authorizer   platformauth.Authorizer
	Principals   phase2.PrincipalResolver
	Repository   Repository
	Consents     ConsentRepository
	Protector    Protector
	StepUp       StepUpAuthorizer
	TestSender   TestSender
	Snapshots    SnapshotFinalizer
	Idempotency  phase2.IdempotencyStore
	UUIDs        phase2.UUIDGenerator
	Clock        Clock
	Production   bool
	MaxJSONBytes int64
}

type Handler struct {
	deploymentID string
	authorizer   platformauth.Authorizer
	principals   phase2.PrincipalResolver
	repository   Repository
	consents     ConsentRepository
	protector    Protector
	stepUp       StepUpAuthorizer
	testSender   TestSender
	snapshots    SnapshotFinalizer
	idempotency  phase2.IdempotencyStore
	uuids        phase2.UUIDGenerator
	clock        Clock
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

type StoredResponseAlias = phase2.StoredResponse

type cryptoUUIDGenerator struct{}

type unavailableTestSender struct{}

func (unavailableTestSender) Submit(context.Context, platformpg.Scope, TestSendSubmission) (TestSendResult, error) {
	return TestSendResult{}, ErrTestSenderUnavailable
}

type unavailableSnapshotFinalizer struct{}

func (unavailableSnapshotFinalizer) Finalize(
	context.Context,
	platformpg.Scope,
	SnapshotFinalizeCommand,
) (campaignpg.Snapshot, error) {
	return campaignpg.Snapshot{}, ErrSnapshotUnavailable
}
