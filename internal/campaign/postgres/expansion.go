package postgres

import (
	"context"
	"strings"
	"time"

	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

// SnapshotExpansion is intentionally PII-free. Progress surfaces counts and
// immutable hashes only; contact identifiers and ciphertext never cross the
// control-plane HTTP boundary.
type SnapshotExpansion struct {
	ID                 string     `json:"id"`
	CampaignID         string     `json:"campaign_id"`
	SnapshotID         string     `json:"snapshot_id"`
	SegmentVersionID   string     `json:"segment_version_id"`
	Status             string     `json:"status"`
	MaterialHash       string     `json:"material_hash"`
	ManifestHash       string     `json:"manifest_hash,omitempty"`
	ScannedCount       int64      `json:"scanned_count"`
	TotalCount         int64      `json:"total_count"`
	EligibleCount      int64      `json:"eligible_count"`
	SuppressedCount    int64      `json:"suppressed_count"`
	InvalidCount       int64      `json:"invalid_count"`
	AttemptCount       int        `json:"attempt_count"`
	CancellationReason string     `json:"cancellation_reason,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
	FinalizedAt        *time.Time `json:"finalized_at,omitempty"`
}

type EnqueueSnapshotExpansion struct {
	ID, SnapshotID, CampaignID, SegmentVersionID string
	ExpectedVersion                              int64
}

func (repository *Repository) EnqueueSnapshotExpansion(
	ctx context.Context,
	scope platformpostgres.Scope,
	input EnqueueSnapshotExpansion,
) (SnapshotExpansion, error) {
	var result SnapshotExpansion
	if repository == nil || !validScope(scope, true) || !validUUID(input.ID) ||
		!validUUID(input.SnapshotID) || !validUUID(input.CampaignID) ||
		!validUUID(input.SegmentVersionID) || input.ExpectedVersion < 1 {
		return result, ErrInvalidInput
	}
	err := repository.mutateJSON(ctx, scope, `
		SELECT campaign.control_enqueue_snapshot_expansion($1,$2,$3,$4,$5,$6,$7,$8,$9)
	`, []any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID,
		input.ID, input.SnapshotID, input.CampaignID, input.SegmentVersionID,
		input.ExpectedVersion}, &result)
	return result, err
}

func (repository *Repository) GetSnapshotExpansion(
	ctx context.Context,
	scope platformpostgres.Scope,
	campaignID string,
) (SnapshotExpansion, error) {
	var result SnapshotExpansion
	if repository == nil || !validScope(scope, true) || !validUUID(campaignID) {
		return result, ErrInvalidInput
	}
	err := repository.readJSON(ctx, scope,
		`SELECT campaign.control_get_snapshot_expansion($1,$2,$3,$4,$5)`,
		[]any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, campaignID}, &result)
	return result, err
}

func (repository *Repository) CancelSnapshotExpansion(
	ctx context.Context,
	scope platformpostgres.Scope,
	campaignID, jobID, reasonCode string,
) (SnapshotExpansion, error) {
	var result SnapshotExpansion
	reasonCode = strings.TrimSpace(reasonCode)
	if repository == nil || !validScope(scope, true) || !validUUID(campaignID) ||
		!validUUID(jobID) || !reasonPattern.MatchString(reasonCode) {
		return result, ErrInvalidInput
	}
	err := repository.mutateJSON(ctx, scope,
		`SELECT campaign.control_cancel_snapshot_expansion($1,$2,$3,$4,$5,$6,$7)`,
		[]any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID,
			campaignID, jobID, reasonCode}, &result)
	return result, err
}
