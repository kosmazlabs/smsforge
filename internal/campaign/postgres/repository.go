package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	domain "github.com/kosmazlabs/smsforge/internal/campaign"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

var reasonPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{1,62}$`)

type Template struct {
	ID             string           `json:"id"`
	BrandID        string           `json:"brand_id"`
	Name           string           `json:"name"`
	MessageClass   string           `json:"message_class"`
	Status         string           `json:"status"`
	CurrentVersion int              `json:"current_version"`
	Version        *TemplateVersion `json:"version,omitempty"`
	CreatedAt      time.Time        `json:"created_at"`
	UpdatedAt      time.Time        `json:"updated_at"`
}

type TemplateVersion struct {
	ID            string    `json:"id"`
	TemplateID    string    `json:"template_id,omitempty"`
	Version       int       `json:"version"`
	MessageClass  string    `json:"message_class,omitempty"`
	PolicyVersion string    `json:"policy_version"`
	ReviewStatus  string    `json:"review_status"`
	CreatedAt     time.Time `json:"created_at"`
}

type TemplatePage struct {
	Items      []Template `json:"items"`
	NextCursor string     `json:"next_cursor,omitempty"`
}

type CreateTemplate struct {
	ID, BrandID, Name, MessageClass string
}

type AddTemplateVersion struct {
	ID, TemplateID, PolicyVersion string
	BodyCiphertext                json.RawMessage
	BodyHash                      [sha256.Size]byte
	VariableSchema                json.RawMessage
}

type ReviewTemplate struct {
	ID, TemplateID, VersionID, Decision   string
	ReasonCode, ReasonText, PolicyVersion string
}

type TemplateReview struct {
	ID            string    `json:"id"`
	TemplateID    string    `json:"template_id"`
	VersionID     string    `json:"version_id"`
	Decision      string    `json:"decision"`
	ReasonCode    string    `json:"reason_code"`
	PolicyVersion string    `json:"policy_version"`
	CreatedAt     time.Time `json:"created_at"`
}

func (repository *Repository) CreateTemplate(ctx context.Context, scope platformpostgres.Scope, input CreateTemplate) (Template, error) {
	input.Name = strings.TrimSpace(input.Name)
	if repository == nil || !validScope(scope, true) || !validUUID(input.ID) || !validUUID(input.BrandID) ||
		len(input.Name) < 1 || len(input.Name) > 200 || !validMessageClass(input.MessageClass) {
		return Template{}, ErrInvalidInput
	}
	var result Template
	err := repository.mutateJSON(ctx, scope, `
		SELECT campaign.control_create_template($1,$2,$3,$4,$5,$6,$7,$8)
	`, []any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID,
		input.ID, input.BrandID, input.Name, input.MessageClass}, &result)
	return result, err
}

func (repository *Repository) AddTemplateVersion(ctx context.Context, scope platformpostgres.Scope, input AddTemplateVersion) (TemplateVersion, error) {
	input.PolicyVersion = strings.TrimSpace(input.PolicyVersion)
	if repository == nil || !validScope(scope, true) || !validUUID(input.ID) || !validUUID(input.TemplateID) ||
		!validJSONObject(input.BodyCiphertext, 32<<10) || !nonzeroHash(input.BodyHash) ||
		!validJSONObject(input.VariableSchema, 16<<10) || len(input.PolicyVersion) < 1 || len(input.PolicyVersion) > 128 {
		return TemplateVersion{}, ErrInvalidInput
	}
	var result TemplateVersion
	err := repository.mutateJSON(ctx, scope, `
		SELECT campaign.control_add_template_version($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
	`, []any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID,
		input.ID, input.TemplateID, input.BodyCiphertext, input.BodyHash[:],
		input.VariableSchema, input.PolicyVersion}, &result)
	return result, err
}

func (repository *Repository) ReviewTemplate(ctx context.Context, scope platformpostgres.Scope, input ReviewTemplate) (TemplateReview, error) {
	input.ReasonText, input.PolicyVersion = strings.TrimSpace(input.ReasonText), strings.TrimSpace(input.PolicyVersion)
	if repository == nil || !validScope(scope, true) || !validUUID(input.ID) || !validUUID(input.TemplateID) ||
		!validUUID(input.VersionID) || !validTemplateDecision(input.Decision) ||
		!reasonPattern.MatchString(input.ReasonCode) || len(input.ReasonText) < 1 || len(input.ReasonText) > 1000 ||
		len(input.PolicyVersion) < 1 || len(input.PolicyVersion) > 128 {
		return TemplateReview{}, ErrInvalidInput
	}
	var result TemplateReview
	err := repository.mutateJSON(ctx, scope, `
		SELECT campaign.control_review_template($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
	`, []any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID,
		input.ID, input.TemplateID, input.VersionID, input.Decision,
		input.ReasonCode, input.ReasonText, input.PolicyVersion}, &result)
	return result, err
}

func (repository *Repository) GetTemplate(ctx context.Context, scope platformpostgres.Scope, id string) (Template, error) {
	if repository == nil || !validScope(scope, true) || !validUUID(id) {
		return Template{}, ErrInvalidInput
	}
	var result Template
	err := repository.readJSON(ctx, scope, `SELECT campaign.control_get_template($1,$2,$3,$4,$5)`,
		[]any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, id}, &result)
	return result, err
}

func (repository *Repository) ListTemplates(ctx context.Context, scope platformpostgres.Scope, page PageRequest) (TemplatePage, error) {
	var result TemplatePage
	if repository == nil || !validScope(scope, true) {
		return result, ErrInvalidInput
	}
	limit, cursor, err := repository.cursors.parse(page, "templates", scope.TenantID)
	if err != nil {
		return result, err
	}
	var at any
	var id any
	if cursor != nil {
		at, id = cursor.At, cursor.ID
	}
	items := make([]Template, 0, limit+1)
	err = repository.readJSON(ctx, scope, `SELECT campaign.control_list_templates($1,$2,$3,$4,$5,$6,$7)`,
		[]any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, at, id, limit + 1}, &items)
	if err != nil {
		return result, err
	}
	result.Items = items
	if len(result.Items) > limit {
		result.Items = result.Items[:limit]
		last := result.Items[len(result.Items)-1]
		result.NextCursor = repository.cursors.encode("templates", scope.TenantID, last.UpdatedAt, last.ID)
	}
	return result, nil
}

type Segment struct {
	ID             string          `json:"id"`
	Name           string          `json:"name"`
	Description    string          `json:"description,omitempty"`
	Status         string          `json:"status"`
	CurrentVersion int             `json:"current_version"`
	Version        *SegmentVersion `json:"version,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

type SegmentVersion struct {
	ID             string          `json:"id"`
	SegmentID      string          `json:"segment_id,omitempty"`
	Version        int             `json:"version"`
	RuleAST        json.RawMessage `json:"rule_ast"`
	EstimatedCount *int64          `json:"estimated_count,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
}

type SegmentPage struct {
	Items      []Segment `json:"items"`
	NextCursor string    `json:"next_cursor,omitempty"`
}

type SegmentEstimate struct {
	SegmentID      string    `json:"segment_id"`
	VersionID      string    `json:"version_id"`
	Version        int       `json:"version"`
	EstimatedCount int64     `json:"estimated_count"`
	EstimatedAt    time.Time `json:"estimated_at"`
}

func (repository *Repository) CreateSegment(ctx context.Context, scope platformpostgres.Scope, id, name, description string) (Segment, error) {
	name, description = strings.TrimSpace(name), strings.TrimSpace(description)
	if repository == nil || !validScope(scope, true) || !validUUID(id) ||
		len(name) < 1 || len(name) > 200 || len(description) > 1000 {
		return Segment{}, ErrInvalidInput
	}
	var result Segment
	err := repository.mutateJSON(ctx, scope, `SELECT contacts.control_create_segment($1,$2,$3,$4,$5,$6,$7)`,
		[]any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, id, name, description}, &result)
	return result, err
}

func (repository *Repository) AddSegmentVersion(ctx context.Context, scope platformpostgres.Scope, id, segmentID string, rule json.RawMessage) (SegmentVersion, error) {
	parsed, err := domain.ParseRule(rule)
	if repository == nil || err != nil || !validScope(scope, true) || !validUUID(id) || !validUUID(segmentID) {
		return SegmentVersion{}, ErrInvalidInput
	}
	canonical, err := json.Marshal(parsed)
	if err != nil || len(canonical) > 64<<10 {
		return SegmentVersion{}, ErrInvalidInput
	}
	hash := sha256.Sum256(canonical)
	var result SegmentVersion
	err = repository.mutateJSON(ctx, scope, `SELECT contacts.control_add_segment_version($1,$2,$3,$4,$5,$6,$7,$8)`,
		[]any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID,
			id, segmentID, canonical, hash[:]}, &result)
	return result, err
}

func (repository *Repository) GetSegment(ctx context.Context, scope platformpostgres.Scope, id string) (Segment, error) {
	if repository == nil || !validScope(scope, true) || !validUUID(id) {
		return Segment{}, ErrInvalidInput
	}
	var result Segment
	err := repository.readJSON(ctx, scope, `SELECT contacts.control_get_segment($1,$2,$3,$4,$5)`,
		[]any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, id}, &result)
	return result, err
}

func (repository *Repository) ListSegments(ctx context.Context, scope platformpostgres.Scope, page PageRequest) (SegmentPage, error) {
	var result SegmentPage
	if repository == nil || !validScope(scope, true) {
		return result, ErrInvalidInput
	}
	limit, cursor, err := repository.cursors.parse(page, "segments", scope.TenantID)
	if err != nil {
		return result, err
	}
	var at, id any
	if cursor != nil {
		at, id = cursor.At, cursor.ID
	}
	items := make([]Segment, 0, limit+1)
	err = repository.readJSON(ctx, scope, `SELECT contacts.control_list_segments($1,$2,$3,$4,$5,$6,$7)`,
		[]any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, at, id, limit + 1}, &items)
	if err != nil {
		return result, err
	}
	result.Items = items
	if len(result.Items) > limit {
		result.Items = result.Items[:limit]
		last := result.Items[len(result.Items)-1]
		result.NextCursor = repository.cursors.encode("segments", scope.TenantID, last.UpdatedAt, last.ID)
	}
	return result, nil
}

func (repository *Repository) EstimateSegment(ctx context.Context, scope platformpostgres.Scope, id string) (SegmentEstimate, error) {
	if repository == nil || !validScope(scope, true) || !validUUID(id) {
		return SegmentEstimate{}, ErrInvalidInput
	}
	var result SegmentEstimate
	err := repository.readJSON(ctx, scope, `SELECT contacts.control_estimate_segment($1,$2,$3,$4,$5)`,
		[]any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, id}, &result)
	return result, err
}

type Campaign struct {
	ID                     string     `json:"id"`
	BrandID                string     `json:"brand_id"`
	SenderHeaderID         string     `json:"sender_header_id"`
	TemplateVersionID      string     `json:"template_version_id"`
	AuthorizationSessionID string     `json:"authorization_session_id,omitempty"`
	Name                   string     `json:"name"`
	MessageClass           string     `json:"message_class"`
	Timezone               string     `json:"timezone"`
	State                  string     `json:"state"`
	ReviewRequired         bool       `json:"review_required"`
	RequestedRateTPS       int        `json:"requested_rate_tps"`
	Version                int64      `json:"version"`
	ScheduledAt            *time.Time `json:"scheduled_at,omitempty"`
	StartedAt              *time.Time `json:"started_at,omitempty"`
	CompletedAt            *time.Time `json:"completed_at,omitempty"`
	PausedAt               *time.Time `json:"paused_at,omitempty"`
	CancelledAt            *time.Time `json:"cancelled_at,omitempty"`
	CreatedAt              time.Time  `json:"created_at"`
	UpdatedAt              time.Time  `json:"updated_at"`
}

type CampaignPage struct {
	Items      []Campaign `json:"items"`
	NextCursor string     `json:"next_cursor,omitempty"`
}

type CreateCampaign struct {
	ID, VariantID, BrandID, SenderHeaderID, TemplateVersionID, AuthorizationSessionID, Name string
	RequestedRateTPS                                                                        int
}

type Snapshot struct {
	ID                string    `json:"id"`
	CampaignID        string    `json:"campaign_id"`
	SegmentVersionID  string    `json:"segment_version_id"`
	TemplateVersionID string    `json:"template_version_id"`
	PolicyVersion     string    `json:"policy_version"`
	PriceVersion      string    `json:"price_version"`
	TotalCount        int64     `json:"total_count"`
	EligibleCount     int64     `json:"eligible_count"`
	SuppressedCount   int64     `json:"suppressed_count"`
	InvalidCount      int64     `json:"invalid_count"`
	FinalizedAt       time.Time `json:"finalized_at"`
	CreatedAt         time.Time `json:"created_at"`
}

func (repository *Repository) CreateCampaign(ctx context.Context, scope platformpostgres.Scope, input CreateCampaign) (Campaign, error) {
	input.Name = strings.TrimSpace(input.Name)
	if repository == nil || !validScope(scope, true) || !validUUID(input.ID) || !validUUID(input.VariantID) ||
		!validUUID(input.BrandID) || !validUUID(input.SenderHeaderID) || !validUUID(input.TemplateVersionID) ||
		!validUUID(input.AuthorizationSessionID) || len(input.Name) < 1 || len(input.Name) > 200 ||
		input.RequestedRateTPS < 1 || input.RequestedRateTPS > 8000 {
		return Campaign{}, ErrInvalidInput
	}
	var result Campaign
	err := repository.mutateJSON(ctx, scope, `SELECT campaign.control_create_campaign($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		[]any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID,
			input.ID, input.VariantID, input.BrandID, input.SenderHeaderID, input.TemplateVersionID,
			input.AuthorizationSessionID, input.Name, input.RequestedRateTPS}, &result)
	return result, err
}

func (repository *Repository) GetCampaign(ctx context.Context, scope platformpostgres.Scope, id string) (Campaign, error) {
	if repository == nil || !validScope(scope, true) || !validUUID(id) {
		return Campaign{}, ErrInvalidInput
	}
	var result Campaign
	err := repository.readJSON(ctx, scope, `SELECT campaign.control_get_campaign($1,$2,$3,$4,$5)`,
		[]any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, id}, &result)
	return result, err
}

func (repository *Repository) ListCampaigns(ctx context.Context, scope platformpostgres.Scope, state string, page PageRequest) (CampaignPage, error) {
	var result CampaignPage
	if repository == nil || !validScope(scope, true) || (state != "" && !validCampaignState(state)) {
		return result, ErrInvalidInput
	}
	limit, cursor, err := repository.cursors.parse(page, "campaigns", scope.TenantID)
	if err != nil {
		return result, err
	}
	var at, id any
	if cursor != nil {
		at, id = cursor.At, cursor.ID
	}
	var stateArg any
	if state != "" {
		stateArg = state
	}
	items := make([]Campaign, 0, limit+1)
	err = repository.readJSON(ctx, scope, `SELECT campaign.control_list_campaigns($1,$2,$3,$4,$5,$6,$7,$8)`,
		[]any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID,
			stateArg, at, id, limit + 1}, &items)
	if err != nil {
		return result, err
	}
	result.Items = items
	if len(result.Items) > limit {
		result.Items = result.Items[:limit]
		last := result.Items[len(result.Items)-1]
		result.NextCursor = repository.cursors.encode("campaigns", scope.TenantID, last.UpdatedAt, last.ID)
	}
	return result, nil
}

func (repository *Repository) GetSnapshot(ctx context.Context, scope platformpostgres.Scope, campaignID string) (Snapshot, error) {
	if repository == nil || !validScope(scope, true) || !validUUID(campaignID) {
		return Snapshot{}, ErrInvalidInput
	}
	var result Snapshot
	err := repository.readJSON(ctx, scope, `SELECT campaign.control_get_snapshot($1,$2,$3,$4,$5)`,
		[]any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, campaignID}, &result)
	return result, err
}

// SnapshotMaterial is a trusted, tenant-scoped projection used only by a
// server-side snapshot finalizer. Ciphertexts are never returned by the public
// HTTP contract. The projection is bounded by the SQL RPC to 1,001 contacts so
// the local implementation can reject rather than silently truncate.
type SnapshotMaterial struct {
	CampaignID        string                    `json:"campaign_id"`
	CampaignVersion   int64                     `json:"campaign_version"`
	SegmentVersionID  string                    `json:"segment_version_id"`
	TemplateVersionID string                    `json:"template_version_id"`
	PolicyVersion     string                    `json:"policy_version"`
	BrandID           string                    `json:"brand_id"`
	SenderHeaderID    string                    `json:"sender_header_id"`
	MessageClass      string                    `json:"message_class"`
	RuleAST           json.RawMessage           `json:"rule_ast"`
	Variants          []SnapshotVariantMaterial `json:"variants"`
	Contacts          []SnapshotContactMaterial `json:"contacts"`
}

type SnapshotVariantMaterial struct {
	ID                string          `json:"id"`
	TemplateVersionID string          `json:"template_version_id"`
	Weight            uint32          `json:"weight"`
	BodyCiphertext    json.RawMessage `json:"body_ciphertext"`
}

type SnapshotContactMaterial struct {
	ID                   string          `json:"id"`
	MSISDNCiphertext     json.RawMessage `json:"msisdn_ciphertext"`
	MSISDNToken          string          `json:"msisdn_token"`
	FirstNameCiphertext  json.RawMessage `json:"first_name_ciphertext,omitempty"`
	LastNameCiphertext   json.RawMessage `json:"last_name_ciphertext,omitempty"`
	AttributesCiphertext json.RawMessage `json:"attributes_ciphertext"`
	ListIDs              []string        `json:"list_ids"`
	Tags                 []string        `json:"tags"`
	Suppressed           bool            `json:"suppressed"`
	CreatedAt            time.Time       `json:"created_at"`
}

type TestSendMaterial struct {
	CampaignID        string          `json:"campaign_id"`
	TemplateVersionID string          `json:"template_version_id"`
	BrandID           string          `json:"brand_id"`
	SenderHeaderID    string          `json:"sender_header_id"`
	MessageClass      string          `json:"message_class"`
	BodyCiphertext    json.RawMessage `json:"body_ciphertext"`
}

type FinalizeSnapshotItem struct {
	ContactID           string          `json:"contact_id"`
	VariantID           string          `json:"variant_id"`
	RecipientToken      string          `json:"recipient_token"`
	VariablesCiphertext json.RawMessage `json:"variables_ciphertext"`
	RenderedBodyHash    string          `json:"rendered_body_hash"`
	QuoteHash           string          `json:"quote_hash"`
}

type FinalizeSnapshot struct {
	ID, CampaignID, SegmentVersionID, TemplateVersionID      string
	PolicyVersion, PriceVersion                              string
	ManifestHash                                             [sha256.Size]byte
	ExpectedVersion                                          int64
	TotalCount, EligibleCount, SuppressedCount, InvalidCount int64
	Items                                                    []FinalizeSnapshotItem
}

func (repository *Repository) GetSnapshotMaterial(
	ctx context.Context,
	scope platformpostgres.Scope,
	campaignID string,
	segmentVersionID string,
) (SnapshotMaterial, error) {
	var result SnapshotMaterial
	if repository == nil || !validScope(scope, true) || !validUUID(campaignID) || !validUUID(segmentVersionID) {
		return result, ErrInvalidInput
	}
	err := repository.readJSON(ctx, scope, `SELECT campaign.control_snapshot_material($1,$2,$3,$4,$5,$6)`,
		[]any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, campaignID, segmentVersionID}, &result)
	return result, err
}

func (repository *Repository) GetTestSendMaterial(
	ctx context.Context,
	scope platformpostgres.Scope,
	campaignID string,
) (TestSendMaterial, error) {
	var result TestSendMaterial
	if repository == nil || !validScope(scope, true) || !validUUID(campaignID) {
		return result, ErrInvalidInput
	}
	err := repository.readJSON(ctx, scope, `SELECT campaign.control_test_send_material($1,$2,$3,$4,$5)`,
		[]any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, campaignID}, &result)
	return result, err
}

func (repository *Repository) FinalizeSnapshot(
	ctx context.Context,
	scope platformpostgres.Scope,
	input FinalizeSnapshot,
) (Snapshot, error) {
	var result Snapshot
	if repository == nil || !validScope(scope, true) || !validUUID(input.ID) ||
		!validUUID(input.CampaignID) || !validUUID(input.SegmentVersionID) ||
		!validUUID(input.TemplateVersionID) || input.ExpectedVersion < 1 ||
		len(strings.TrimSpace(input.PolicyVersion)) < 1 || len(input.PolicyVersion) > 128 ||
		len(strings.TrimSpace(input.PriceVersion)) < 1 || len(input.PriceVersion) > 128 ||
		!nonzeroHash(input.ManifestHash) || input.EligibleCount < 1 ||
		input.TotalCount != input.EligibleCount+input.SuppressedCount+input.InvalidCount ||
		input.SuppressedCount < 0 || input.InvalidCount < 0 || int64(len(input.Items)) != input.EligibleCount {
		return result, ErrInvalidInput
	}
	for _, item := range input.Items {
		if !validUUID(item.ContactID) || !validUUID(item.VariantID) || !validHexHash(item.RecipientToken) ||
			!validHexHash(item.RenderedBodyHash) || !validHexHash(item.QuoteHash) ||
			!validJSONObject(item.VariablesCiphertext, 32<<10) {
			return result, ErrInvalidInput
		}
	}
	items, err := json.Marshal(input.Items)
	if err != nil || len(items) > 2<<20 {
		return result, ErrInvalidInput
	}
	err = repository.mutateJSON(ctx, scope, `
		SELECT campaign.control_finalize_snapshot(
			$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17::jsonb
		)
	`, []any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID,
		input.ID, input.CampaignID, input.SegmentVersionID, input.TemplateVersionID,
		input.ExpectedVersion, strings.TrimSpace(input.PolicyVersion), strings.TrimSpace(input.PriceVersion),
		input.ManifestHash[:], input.TotalCount, input.EligibleCount, input.SuppressedCount,
		input.InvalidCount, items}, &result)
	return result, err
}

type SubmitCampaignReview struct {
	CampaignID, TransitionID, ReviewID, ReasonCode, PolicyVersion string
	ExpectedVersion                                               int64
}

func (repository *Repository) SubmitCampaignReview(ctx context.Context, scope platformpostgres.Scope, input SubmitCampaignReview) (Campaign, error) {
	if repository == nil || !validScope(scope, true) || !validUUID(input.CampaignID) ||
		!validUUID(input.TransitionID) || !validUUID(input.ReviewID) || input.ExpectedVersion < 1 ||
		!reasonPattern.MatchString(input.ReasonCode) || len(strings.TrimSpace(input.PolicyVersion)) < 1 ||
		len(input.PolicyVersion) > 128 {
		return Campaign{}, ErrInvalidInput
	}
	var result Campaign
	err := repository.mutateJSON(ctx, scope, `SELECT campaign.control_submit_campaign_review($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		[]any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, input.CampaignID,
			input.TransitionID, input.ReviewID, input.ExpectedVersion, input.ReasonCode, strings.TrimSpace(input.PolicyVersion)}, &result)
	return result, err
}

type DecideCampaign struct {
	CampaignID, TransitionID, ReasonCode, ReasonText string
	ExpectedVersion                                  int64
	Approve                                          bool
}

func (repository *Repository) DecideCampaign(ctx context.Context, scope platformpostgres.Scope, input DecideCampaign) (Campaign, error) {
	if repository == nil || !validScope(scope, true) || !validUUID(input.CampaignID) ||
		!validUUID(input.TransitionID) || input.ExpectedVersion < 1 || !reasonPattern.MatchString(input.ReasonCode) ||
		len(strings.TrimSpace(input.ReasonText)) < 1 || len(input.ReasonText) > 1000 {
		return Campaign{}, ErrInvalidInput
	}
	var result Campaign
	err := repository.mutateJSON(ctx, scope, `SELECT campaign.control_decide_campaign($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		[]any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, input.CampaignID,
			input.TransitionID, input.ExpectedVersion, input.Approve, input.ReasonCode, strings.TrimSpace(input.ReasonText)}, &result)
	return result, err
}

type ScheduleCampaign struct {
	CampaignID, TransitionID, ScheduleID, ReasonCode string
	ExpectedVersion                                  int64
	ScheduledAt                                      time.Time
	SendWindowStart, SendWindowEnd                   string
}

func (repository *Repository) ScheduleCampaign(ctx context.Context, scope platformpostgres.Scope, input ScheduleCampaign) (Campaign, error) {
	if repository == nil || !validScope(scope, true) || !validUUID(input.CampaignID) ||
		!validUUID(input.TransitionID) || !validUUID(input.ScheduleID) || input.ExpectedVersion < 1 ||
		input.ScheduledAt.IsZero() || !validTime(input.SendWindowStart) || !validTime(input.SendWindowEnd) ||
		input.SendWindowStart == input.SendWindowEnd || !reasonPattern.MatchString(input.ReasonCode) {
		return Campaign{}, ErrInvalidInput
	}
	var result Campaign
	err := repository.mutateJSON(ctx, scope, `SELECT campaign.control_schedule_campaign($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::time,$11::time,$12)`,
		[]any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, input.CampaignID,
			input.TransitionID, input.ScheduleID, input.ExpectedVersion, input.ScheduledAt.UTC(),
			input.SendWindowStart, input.SendWindowEnd, input.ReasonCode}, &result)
	return result, err
}

type OperateCampaign struct {
	CampaignID, TransitionID, Action, ReasonCode string
	ExpectedVersion                              int64
}

func (repository *Repository) OperateCampaign(ctx context.Context, scope platformpostgres.Scope, input OperateCampaign) (Campaign, error) {
	if repository == nil || !validScope(scope, true) || !validUUID(input.CampaignID) ||
		!validUUID(input.TransitionID) || input.ExpectedVersion < 1 ||
		(input.Action != "pause" && input.Action != "resume" && input.Action != "cancel") ||
		!reasonPattern.MatchString(input.ReasonCode) {
		return Campaign{}, ErrInvalidInput
	}
	var result Campaign
	err := repository.mutateJSON(ctx, scope, `SELECT campaign.control_operate_campaign($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		[]any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID,
			input.CampaignID, input.TransitionID, input.ExpectedVersion, input.Action, input.ReasonCode}, &result)
	return result, err
}

func (repository *Repository) readJSON(ctx context.Context, scope platformpostgres.Scope, query string, args []any, target any) error {
	var raw []byte
	err := repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		return database.QueryRow(ctx, query, args...).Scan(&raw)
	})
	if err != nil {
		return classify(err)
	}
	if len(raw) == 0 || len(raw) > 2<<20 || json.Unmarshal(raw, target) != nil {
		return ErrUnavailable
	}
	return nil
}

func (repository *Repository) mutateJSON(ctx context.Context, scope platformpostgres.Scope, query string, args []any, target any) error {
	var raw []byte
	err := repository.transactions.WithinSerializableTenantTx(ctx, scope, func(database DBTX) error {
		return database.QueryRow(ctx, query, args...).Scan(&raw)
	})
	if err != nil {
		return classify(err)
	}
	if len(raw) == 0 || len(raw) > 2<<20 || json.Unmarshal(raw, target) != nil {
		return ErrUnavailable
	}
	return nil
}

func validJSONObject(value json.RawMessage, limit int) bool {
	if len(value) < 2 || len(value) > limit {
		return false
	}
	var object map[string]any
	return json.Unmarshal(value, &object) == nil && object != nil
}

func nonzeroHash(value [sha256.Size]byte) bool {
	var zero [sha256.Size]byte
	return value != zero
}

func validMessageClass(value string) bool {
	return value == "commercial" || value == "transactional" || value == "informational" || value == "otp"
}

func validTemplateDecision(value string) bool {
	return value == "submit" || value == "approve" || value == "reject"
}

func validCampaignState(value string) bool {
	switch value {
	case "draft", "previewing", "ready_for_review", "approved", "scheduled",
		"reserving", "running", "paused", "completed", "cancelled", "failed":
		return true
	default:
		return false
	}
}

func validTime(value string) bool {
	if len(value) != 5 || value[2] != ':' {
		return false
	}
	_, err := time.Parse("15:04", value)
	return err == nil
}
