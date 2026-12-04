package onboarding

import (
	"errors"
	"regexp"
	"time"
)

type ApplicationStatus string

const (
	ApplicationDraft              ApplicationStatus = "draft"
	ApplicationSubmitted          ApplicationStatus = "submitted"
	ApplicationUnderReview        ApplicationStatus = "under_review"
	ApplicationCorrectionRequired ApplicationStatus = "correction_required"
	ApplicationApproved           ApplicationStatus = "approved"
	ApplicationRejected           ApplicationStatus = "rejected"
	ApplicationCancelled          ApplicationStatus = "cancelled"
)

type ReviewDecision string

const (
	ReviewStart      ReviewDecision = "start_review"
	ReviewCorrection ReviewDecision = "request_correction"
	ReviewApprove    ReviewDecision = "approve"
	ReviewReject     ReviewDecision = "reject"
)

var (
	ErrInvalidTransition = errors.New("onboarding: invalid state transition")
	ErrInvalidDecision   = errors.New("onboarding: invalid review decision")
	ErrActorRequired     = errors.New("onboarding: actor required")
	ErrReasonRequired    = errors.New("onboarding: reason required")
	ErrTenantMismatch    = errors.New("onboarding: tenant mismatch")
)

var reasonCodePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{1,62}$`)

type Application struct {
	ID          string
	TenantID    string
	Status      ApplicationStatus
	SubmittedAt time.Time
	DecidedAt   time.Time
}

type Review struct {
	ID            string
	TenantID      string
	ApplicationID string
	ActorID       string
	ReasonCode    string
	ReasonText    string
	PolicyVersion string
	RequestID     string
	Decision      ReviewDecision
	OccurredAt    time.Time
}

func CanTransition(from, to ApplicationStatus) bool {
	if from == to {
		return true
	}
	switch from {
	case ApplicationDraft:
		return to == ApplicationSubmitted || to == ApplicationCancelled
	case ApplicationSubmitted:
		return to == ApplicationUnderReview || to == ApplicationCancelled
	case ApplicationUnderReview:
		return to == ApplicationCorrectionRequired || to == ApplicationApproved || to == ApplicationRejected
	case ApplicationCorrectionRequired:
		return to == ApplicationSubmitted || to == ApplicationCancelled
	default:
		return false
	}
}

func ApplyReview(application Application, review Review, now time.Time) (Application, error) {
	if application.TenantID == "" || review.TenantID != application.TenantID ||
		review.ApplicationID != application.ID {
		return Application{}, ErrTenantMismatch
	}
	if review.ActorID == "" {
		return Application{}, ErrActorRequired
	}
	if !reasonCodePattern.MatchString(review.ReasonCode) || review.ReasonText == "" ||
		len(review.ReasonText) > 1000 || review.PolicyVersion == "" || review.RequestID == "" {
		return Application{}, ErrReasonRequired
	}
	target, ok := reviewTarget(review.Decision)
	if !ok {
		return Application{}, ErrInvalidDecision
	}
	if !CanTransition(application.Status, target) {
		return Application{}, ErrInvalidTransition
	}
	application.Status = target
	if target == ApplicationApproved || target == ApplicationRejected {
		application.DecidedAt = now
	}
	return application, nil
}

func reviewTarget(decision ReviewDecision) (ApplicationStatus, bool) {
	switch decision {
	case ReviewStart:
		return ApplicationUnderReview, true
	case ReviewCorrection:
		return ApplicationCorrectionRequired, true
	case ReviewApprove:
		return ApplicationApproved, true
	case ReviewReject:
		return ApplicationRejected, true
	default:
		return "", false
	}
}
