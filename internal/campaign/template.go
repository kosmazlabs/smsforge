package campaign

import (
	"errors"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

type ApprovalStatus string

const (
	ApprovalDraft      ApprovalStatus = "draft"
	ApprovalInReview   ApprovalStatus = "in_review"
	ApprovalApproved   ApprovalStatus = "approved"
	ApprovalRejected   ApprovalStatus = "rejected"
	ApprovalSuperseded ApprovalStatus = "superseded"
)

var ErrTemplatePolicy = errors.New("campaign: template policy rejected operation")

type TemplateVersion struct {
	VersionID      string
	Number         uint32
	BodyCiphertext string
	BodyHash       string
	VariableSchema map[string]string
	Class          string
	PolicyVersion  string
	Status         ApprovalStatus
	CreatedAt      time.Time
	ApprovedAt     *time.Time
	ApprovedBy     string
	ApprovalReason string
}

type Template struct {
	TenantID       string
	TemplateID     string
	TenantJoinedAt time.Time
	Versions       []TemplateVersion
}

func (template *Template) AddVersion(version TemplateVersion) error {
	if template == nil || template.TenantID == "" || template.TemplateID == "" || template.TenantJoinedAt.IsZero() ||
		version.VersionID == "" || version.BodyCiphertext == "" || !core.IsSHA256(version.BodyHash) ||
		version.PolicyVersion == "" || version.CreatedAt.IsZero() || version.Status != ApprovalDraft ||
		version.Number != uint32(len(template.Versions)+1) {
		return ErrTemplatePolicy
	}
	version.VariableSchema = cloneVariables(version.VariableSchema)
	template.Versions = append(template.Versions, version)
	return nil
}

func (template *Template) Submit(versionID, actorID string, at time.Time) error {
	version := template.mutableVersion(versionID)
	if version == nil || actorID == "" || at.IsZero() || version.Status != ApprovalDraft {
		return ErrTemplatePolicy
	}
	version.Status = ApprovalInReview
	return nil
}

func (template *Template) Decide(versionID, actorID, reason string, approve bool, at time.Time) error {
	version := template.mutableVersion(versionID)
	if version == nil || actorID == "" || reason == "" || at.IsZero() || version.Status != ApprovalInReview {
		return ErrTemplatePolicy
	}
	if approve {
		for index := range template.Versions {
			if template.Versions[index].Status == ApprovalApproved {
				template.Versions[index].Status = ApprovalSuperseded
			}
		}
		version.Status = ApprovalApproved
		approvedAt := at.UTC()
		version.ApprovedAt = &approvedAt
		version.ApprovedBy = actorID
		version.ApprovalReason = reason
		return nil
	}
	version.Status = ApprovalRejected
	version.ApprovedBy = actorID
	version.ApprovalReason = reason
	return nil
}

func (template Template) RequiresManualReview(versionID string) bool {
	version := template.version(versionID)
	return version != nil && version.CreatedAt.Before(template.TenantJoinedAt.Add(30*24*time.Hour))
}

func (template Template) ApprovedVersion(versionID string) (TemplateVersion, error) {
	version := template.version(versionID)
	if version == nil || version.Status != ApprovalApproved || version.ApprovedAt == nil {
		return TemplateVersion{}, ErrTemplatePolicy
	}
	result := *version
	result.VariableSchema = cloneVariables(version.VariableSchema)
	return result, nil
}

func (template *Template) mutableVersion(versionID string) *TemplateVersion {
	if template == nil {
		return nil
	}
	for index := range template.Versions {
		if template.Versions[index].VersionID == versionID {
			return &template.Versions[index]
		}
	}
	return nil
}

func (template Template) version(versionID string) *TemplateVersion {
	for index := range template.Versions {
		if template.Versions[index].VersionID == versionID {
			value := template.Versions[index]
			return &value
		}
	}
	return nil
}
