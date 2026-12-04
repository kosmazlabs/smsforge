package onboarding

import "time"

type ApprovalStatus string

const (
	ApprovalDraft              ApprovalStatus = "draft"
	ApprovalSubmitted          ApprovalStatus = "submitted"
	ApprovalUnderReview        ApprovalStatus = "under_review"
	ApprovalCorrectionRequired ApprovalStatus = "correction_required"
	ApprovalApproved           ApprovalStatus = "approved"
	ApprovalRejected           ApprovalStatus = "rejected"
	ApprovalSuspended          ApprovalStatus = "suspended"
)

type Contract struct {
	TenantID  string
	Status    string
	ValidFrom time.Time
	ValidTo   time.Time
}

type SenderHeader struct {
	ID       string
	TenantID string
	Status   ApprovalStatus
}

type VerifiedDomain struct {
	ID                 string
	TenantID           string
	Status             ApprovalStatus
	VerificationStatus string
}

type SendGateInput struct {
	TenantID        string
	TenantStatus    string
	Application     Application
	Contract        Contract
	Header          SenderHeader
	Domain          *VerifiedDomain
	EvaluatedAt     time.Time
	ESignAuthorized bool
}

type GateDecision struct {
	Allowed bool
	Code    string
}

const (
	CodeAllowed              = "allowed"
	CodeTenantNotActive      = "tenant_not_active"
	CodeOnboardingIncomplete = "onboarding_incomplete"
	CodeContractInactive     = "contract_inactive"
	CodeHeaderNotApproved    = "header_not_approved"
	CodeDomainNotVerified    = "domain_not_verified"
	CodeESignRequired        = "esign_required"
)

// EvaluateSendGate is fail-closed. Tenant identity is compared at every parent
// boundary; a header/domain identifier from another tenant is indistinguishable
// from an unapproved one (T2), which avoids an existence oracle.
func EvaluateSendGate(input SendGateInput) GateDecision {
	if input.TenantID == "" || input.TenantStatus != "active" {
		return GateDecision{Code: CodeTenantNotActive}
	}
	if input.Application.TenantID != input.TenantID ||
		input.Application.Status != ApplicationApproved {
		return GateDecision{Code: CodeOnboardingIncomplete}
	}
	if input.Contract.TenantID != input.TenantID || input.Contract.Status != "active" ||
		input.EvaluatedAt.Before(input.Contract.ValidFrom) ||
		(!input.Contract.ValidTo.IsZero() && !input.EvaluatedAt.Before(input.Contract.ValidTo)) {
		return GateDecision{Code: CodeContractInactive}
	}
	if input.Header.TenantID != input.TenantID || input.Header.Status != ApprovalApproved {
		return GateDecision{Code: CodeHeaderNotApproved}
	}
	if input.Domain != nil && (input.Domain.TenantID != input.TenantID ||
		input.Domain.Status != ApprovalApproved || input.Domain.VerificationStatus != "verified") {
		return GateDecision{Code: CodeDomainNotVerified}
	}
	if !input.ESignAuthorized {
		return GateDecision{Code: CodeESignRequired}
	}
	return GateDecision{Allowed: true, Code: CodeAllowed}
}
