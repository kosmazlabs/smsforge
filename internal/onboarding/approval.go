package onboarding

import "time"

type ApprovalKind string

const (
	ApprovalSenderHeader ApprovalKind = "sender_header"
	ApprovalDomain       ApprovalKind = "domain"
)

type ApprovalDecision string

const (
	ApprovalStartReview       ApprovalDecision = "start_review"
	ApprovalRequestCorrection ApprovalDecision = "request_correction"
	ApprovalAccept            ApprovalDecision = "approve"
	ApprovalReject            ApprovalDecision = "reject"
	ApprovalSuspend           ApprovalDecision = "suspend"
)

type ApprovalRecord struct {
	ID         string
	TenantID   string
	Kind       ApprovalKind
	Status     ApprovalStatus
	IsVerified bool
	DecidedAt  time.Time
}

type ApprovalReview struct {
	TenantID      string
	TargetID      string
	ActorID       string
	ReasonCode    string
	ReasonText    string
	PolicyVersion string
	RequestID     string
	Decision      ApprovalDecision
}

func ApplyApprovalReview(
	record ApprovalRecord,
	review ApprovalReview,
	now time.Time,
) (ApprovalRecord, error) {
	if record.TenantID == "" || review.TenantID != record.TenantID ||
		review.TargetID != record.ID {
		return ApprovalRecord{}, ErrTenantMismatch
	}
	if review.ActorID == "" {
		return ApprovalRecord{}, ErrActorRequired
	}
	if !reasonCodePattern.MatchString(review.ReasonCode) || review.ReasonText == "" ||
		len(review.ReasonText) > 1000 || review.PolicyVersion == "" || review.RequestID == "" {
		return ApprovalRecord{}, ErrReasonRequired
	}
	target, ok := approvalTarget(review.Decision)
	if !ok || !canTransitionApproval(record.Status, target) {
		return ApprovalRecord{}, ErrInvalidTransition
	}
	if record.Kind == ApprovalDomain && target == ApprovalApproved && !record.IsVerified {
		return ApprovalRecord{}, ErrInvalidDecision
	}
	record.Status = target
	if target == ApprovalApproved || target == ApprovalRejected {
		record.DecidedAt = now
	}
	return record, nil
}

func approvalTarget(decision ApprovalDecision) (ApprovalStatus, bool) {
	switch decision {
	case ApprovalStartReview:
		return ApprovalUnderReview, true
	case ApprovalRequestCorrection:
		return ApprovalCorrectionRequired, true
	case ApprovalAccept:
		return ApprovalApproved, true
	case ApprovalReject:
		return ApprovalRejected, true
	case ApprovalSuspend:
		return ApprovalSuspended, true
	default:
		return "", false
	}
}

func canTransitionApproval(from, to ApprovalStatus) bool {
	if from == to {
		return true
	}
	switch from {
	case ApprovalSubmitted:
		return to == ApprovalUnderReview
	case ApprovalUnderReview:
		return to == ApprovalCorrectionRequired || to == ApprovalApproved || to == ApprovalRejected
	case ApprovalCorrectionRequired:
		return to == ApprovalSubmitted
	case ApprovalApproved:
		return to == ApprovalSuspended
	default:
		return false
	}
}
