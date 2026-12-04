package campaign

import (
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

type TestSendRequest struct {
	TenantID          string
	CampaignID        string
	TemplateVersionID string
	RecipientToken    string
	MessageClass      string
	AuthorizationID   string
	PolicyVersion     string
	RequestedAt       time.Time
}

type TestSend struct {
	TestSendID string
	TestSendRequest
	UseNormalComplianceGate  bool
	UseNormalQuoteEngine     bool
	ExcludeFromCampaignStats bool
}

// PrepareTestSend creates only a pipeline command. It never mutates the campaign
// recipient snapshot or totals and never bypasses compliance, quote, or charging.
func PrepareTestSend(aggregate Aggregate, request TestSendRequest) (TestSend, error) {
	if aggregate.TenantID != request.TenantID || aggregate.CampaignID != request.CampaignID ||
		request.TemplateVersionID == "" || request.RecipientToken == "" || request.AuthorizationID == "" ||
		request.PolicyVersion == "" || request.RequestedAt.IsZero() || !validMessageClass(request.MessageClass) ||
		!testSendState(aggregate.State) || aggregate.ArchivedAt != nil {
		return TestSend{}, ErrInvalidTransition
	}
	return TestSend{TestSendID: "testsend_" + core.HashCanonical(request.TenantID, request.CampaignID,
		request.TemplateVersionID, request.RecipientToken, request.RequestedAt.UTC().Format(time.RFC3339Nano))[:24],
		TestSendRequest: request, UseNormalComplianceGate: true, UseNormalQuoteEngine: true,
		ExcludeFromCampaignStats: true}, nil
}

func validMessageClass(value string) bool {
	switch value {
	case "commercial", "transactional", "informational", "otp":
		return true
	default:
		return false
	}
}

func testSendState(state State) bool {
	switch state {
	case StateDraft, StatePreviewing, StateReadyForReview, StateApproved, StateScheduled, StatePaused:
		return true
	default:
		return false
	}
}
