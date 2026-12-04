package phase4

import (
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	domain "github.com/kosmazlabs/smsforge/internal/campaign"
	campaignpg "github.com/kosmazlabs/smsforge/internal/campaign/postgres"
	"github.com/kosmazlabs/smsforge/internal/contacts"
)

type createCampaignRequest struct {
	BrandID                string `json:"brand_id"`
	SenderHeaderID         string `json:"sender_header_id"`
	TemplateVersionID      string `json:"template_version_id"`
	AuthorizationSessionID string `json:"authorization_session_id"`
	Name                   string `json:"name"`
	RequestedRateTPS       int    `json:"requested_rate_tps"`
}

func (handler *Handler) createCampaign(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionCampaignManage)
	if !ok {
		return
	}
	var input createCampaignRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	input.Name = strings.TrimSpace(input.Name)
	if !validUUID(input.BrandID) || !validUUID(input.SenderHeaderID) ||
		!validUUID(input.TemplateVersionID) || !validUUID(input.AuthorizationSessionID) ||
		len(input.Name) < 1 || len(input.Name) > 200 || hasControl(input.Name) ||
		input.RequestedRateTPS < 1 || input.RequestedRateTPS > 8000 {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	handler.mutate(writer, request, scope, body, "phase4.campaign.create", func() (StoredResponseAlias, error) {
		ids, err := newIDs(handler.uuids, 2)
		if err != nil {
			return StoredResponseAlias{}, err
		}
		result, err := handler.repository.CreateCampaign(request.Context(), scope, campaignpg.CreateCampaign{
			ID: ids[0], VariantID: ids[1], BrandID: input.BrandID,
			SenderHeaderID: input.SenderHeaderID, TemplateVersionID: input.TemplateVersionID,
			AuthorizationSessionID: input.AuthorizationSessionID, Name: input.Name,
			RequestedRateTPS: input.RequestedRateTPS,
		})
		if err != nil {
			return StoredResponseAlias{}, err
		}
		return marshalResponse(http.StatusCreated, result)
	})
}

func (handler *Handler) listCampaigns(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionCampaignRead)
	if !ok {
		return
	}
	page, valid := pageRequest(request, "state")
	state := request.URL.Query().Get("state")
	if !valid || len(request.URL.Query()) > 3 || (state != "" && !validCampaignState(state)) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_pagination", false)
		return
	}
	result, err := handler.repository.ListCampaigns(request.Context(), scope, state, page)
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	response, _ := marshalResponse(http.StatusOK, result)
	writeStoredResponse(writer, response)
}

func (handler *Handler) getCampaign(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionCampaignRead)
	if !ok {
		return
	}
	id := request.PathValue("campaign_id")
	if !validUUID(id) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	result, err := handler.repository.GetCampaign(request.Context(), scope, id)
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	response, _ := marshalResponse(http.StatusOK, result)
	writeStoredResponse(writer, response)
}

func (handler *Handler) getCampaignSnapshot(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionCampaignRead)
	if !ok {
		return
	}
	id := request.PathValue("campaign_id")
	if !validUUID(id) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	result, err := handler.repository.GetSnapshot(request.Context(), scope, id)
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	response, _ := marshalResponse(http.StatusOK, result)
	writeStoredResponse(writer, response)
}

type finalizeCampaignSnapshotRequest struct {
	SegmentVersionID string `json:"segment_version_id"`
	ExpectedVersion  int64  `json:"expected_version"`
}

func (handler *Handler) finalizeCampaignSnapshot(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionCampaignManage)
	if !ok {
		return
	}
	campaignID := request.PathValue("campaign_id")
	var input finalizeCampaignSnapshotRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	if !validUUID(campaignID) || !validUUID(input.SegmentVersionID) || input.ExpectedVersion < 1 {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	handler.mutate(writer, request, scope, body, "phase4.campaign.snapshot.finalize", func() (StoredResponseAlias, error) {
		ids, err := newIDs(handler.uuids, 1)
		if err != nil {
			return StoredResponseAlias{}, err
		}
		result, err := handler.snapshots.Finalize(request.Context(), scope, SnapshotFinalizeCommand{
			SnapshotID: ids[0], CampaignID: campaignID,
			SegmentVersionID: input.SegmentVersionID, ExpectedVersion: input.ExpectedVersion,
		})
		if err != nil {
			return StoredResponseAlias{}, err
		}
		return marshalResponse(http.StatusCreated, result)
	})
}

type enqueueSnapshotExpansionRequest struct {
	SegmentVersionID string `json:"segment_version_id"`
	ExpectedVersion  int64  `json:"expected_version"`
}

func (handler *Handler) enqueueCampaignSnapshotExpansion(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionCampaignManage)
	if !ok {
		return
	}
	campaignID := request.PathValue("campaign_id")
	var input enqueueSnapshotExpansionRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	if !validUUID(campaignID) || !validUUID(input.SegmentVersionID) || input.ExpectedVersion < 1 {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	handler.mutate(writer, request, scope, body, "phase4.campaign.snapshot.expansion.enqueue", func() (StoredResponseAlias, error) {
		ids, err := newIDs(handler.uuids, 2)
		if err != nil {
			return StoredResponseAlias{}, err
		}
		result, err := handler.repository.EnqueueSnapshotExpansion(request.Context(), scope, campaignpg.EnqueueSnapshotExpansion{
			ID: ids[0], SnapshotID: ids[1], CampaignID: campaignID,
			SegmentVersionID: input.SegmentVersionID, ExpectedVersion: input.ExpectedVersion,
		})
		if err != nil {
			return StoredResponseAlias{}, err
		}
		return marshalResponse(http.StatusAccepted, result)
	})
}

func (handler *Handler) getCampaignSnapshotExpansion(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionCampaignRead)
	if !ok {
		return
	}
	campaignID := request.PathValue("campaign_id")
	if !validUUID(campaignID) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	result, err := handler.repository.GetSnapshotExpansion(request.Context(), scope, campaignID)
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	response, _ := marshalResponse(http.StatusOK, result)
	writeStoredResponse(writer, response)
}

type cancelSnapshotExpansionRequest struct {
	ReasonCode string `json:"reason_code"`
}

func (handler *Handler) cancelCampaignSnapshotExpansion(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionCampaignManage)
	if !ok {
		return
	}
	campaignID, expansionID := request.PathValue("campaign_id"), request.PathValue("expansion_id")
	var input cancelSnapshotExpansionRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	if !validUUID(campaignID) || !validUUID(expansionID) || !reasonPattern.MatchString(input.ReasonCode) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	handler.mutate(writer, request, scope, body, "phase4.campaign.snapshot.expansion.cancel", func() (StoredResponseAlias, error) {
		result, err := handler.repository.CancelSnapshotExpansion(request.Context(), scope, campaignID, expansionID, input.ReasonCode)
		if err != nil {
			return StoredResponseAlias{}, err
		}
		return marshalResponse(http.StatusOK, result)
	})
}

type submitCampaignReviewRequest struct {
	ExpectedVersion int64  `json:"expected_version"`
	ReasonCode      string `json:"reason_code"`
	PolicyVersion   string `json:"policy_version"`
}

func (handler *Handler) submitCampaignReview(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionCampaignManage)
	if !ok {
		return
	}
	campaignID := request.PathValue("campaign_id")
	var input submitCampaignReviewRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	input.PolicyVersion = strings.TrimSpace(input.PolicyVersion)
	if !validUUID(campaignID) || input.ExpectedVersion < 1 ||
		!reasonPattern.MatchString(input.ReasonCode) ||
		len(input.PolicyVersion) < 1 || len(input.PolicyVersion) > 128 || hasControl(input.PolicyVersion) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	handler.mutate(writer, request, scope, body, "phase4.campaign.submit_review", func() (StoredResponseAlias, error) {
		ids, err := newIDs(handler.uuids, 2)
		if err != nil {
			return StoredResponseAlias{}, err
		}
		result, err := handler.repository.SubmitCampaignReview(request.Context(), scope, campaignpg.SubmitCampaignReview{
			CampaignID: campaignID, TransitionID: ids[0], ReviewID: ids[1],
			ExpectedVersion: input.ExpectedVersion, ReasonCode: input.ReasonCode,
			PolicyVersion: input.PolicyVersion,
		})
		if err != nil {
			return StoredResponseAlias{}, err
		}
		return marshalResponse(http.StatusOK, result)
	})
}

type decideCampaignRequest struct {
	ExpectedVersion int64  `json:"expected_version"`
	ReasonCode      string `json:"reason_code"`
	ReasonText      string `json:"reason_text"`
}

func (handler *Handler) approveCampaign(writer http.ResponseWriter, request *http.Request) {
	handler.decideCampaign(writer, request, true)
}

func (handler *Handler) rejectCampaign(writer http.ResponseWriter, request *http.Request) {
	handler.decideCampaign(writer, request, false)
}

func (handler *Handler) decideCampaign(writer http.ResponseWriter, request *http.Request, approve bool) {
	scope, ok := handler.authorize(writer, request, PermissionCampaignApprove)
	if !ok {
		return
	}
	if !handler.requireStepUp(writer, request, "campaign.approve") {
		return
	}
	campaignID := request.PathValue("campaign_id")
	var input decideCampaignRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	input.ReasonText = strings.TrimSpace(input.ReasonText)
	if !validUUID(campaignID) || input.ExpectedVersion < 1 ||
		!reasonPattern.MatchString(input.ReasonCode) ||
		len(input.ReasonText) < 1 || len(input.ReasonText) > 1000 || hasControl(input.ReasonText) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	operation := "phase4.campaign.reject"
	if approve {
		operation = "phase4.campaign.approve"
	}
	handler.mutate(writer, request, scope, body, operation, func() (StoredResponseAlias, error) {
		ids, err := newIDs(handler.uuids, 1)
		if err != nil {
			return StoredResponseAlias{}, err
		}
		result, err := handler.repository.DecideCampaign(request.Context(), scope, campaignpg.DecideCampaign{
			CampaignID: campaignID, TransitionID: ids[0], ExpectedVersion: input.ExpectedVersion,
			Approve: approve, ReasonCode: input.ReasonCode, ReasonText: input.ReasonText,
		})
		if err != nil {
			return StoredResponseAlias{}, err
		}
		return marshalResponse(http.StatusOK, result)
	})
}

type scheduleCampaignRequest struct {
	ExpectedVersion int64     `json:"expected_version"`
	ScheduledAt     time.Time `json:"scheduled_at"`
	SendWindowStart string    `json:"send_window_start"`
	SendWindowEnd   string    `json:"send_window_end"`
	ReasonCode      string    `json:"reason_code"`
}

func (handler *Handler) scheduleCampaign(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionCampaignManage)
	if !ok {
		return
	}
	if !handler.requireStepUp(writer, request, "campaign.schedule") {
		return
	}
	campaignID := request.PathValue("campaign_id")
	var input scheduleCampaignRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	if !validUUID(campaignID) || input.ExpectedVersion < 1 || input.ScheduledAt.IsZero() ||
		!validTime(input.SendWindowStart) || !validTime(input.SendWindowEnd) ||
		input.SendWindowStart == input.SendWindowEnd || !reasonPattern.MatchString(input.ReasonCode) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	handler.mutate(writer, request, scope, body, "phase4.campaign.schedule", func() (StoredResponseAlias, error) {
		ids, err := newIDs(handler.uuids, 2)
		if err != nil {
			return StoredResponseAlias{}, err
		}
		result, err := handler.repository.ScheduleCampaign(request.Context(), scope, campaignpg.ScheduleCampaign{
			CampaignID: campaignID, TransitionID: ids[0], ScheduleID: ids[1],
			ExpectedVersion: input.ExpectedVersion, ScheduledAt: input.ScheduledAt,
			SendWindowStart: input.SendWindowStart, SendWindowEnd: input.SendWindowEnd,
			ReasonCode: input.ReasonCode,
		})
		if err != nil {
			return StoredResponseAlias{}, err
		}
		return marshalResponse(http.StatusOK, result)
	})
}

type operateCampaignRequest struct {
	ExpectedVersion int64  `json:"expected_version"`
	ReasonCode      string `json:"reason_code"`
}

func (handler *Handler) pauseCampaign(writer http.ResponseWriter, request *http.Request) {
	handler.operateCampaign(writer, request, "pause")
}
func (handler *Handler) resumeCampaign(writer http.ResponseWriter, request *http.Request) {
	handler.operateCampaign(writer, request, "resume")
}
func (handler *Handler) cancelCampaign(writer http.ResponseWriter, request *http.Request) {
	handler.operateCampaign(writer, request, "cancel")
}

func (handler *Handler) operateCampaign(writer http.ResponseWriter, request *http.Request, action string) {
	scope, ok := handler.authorize(writer, request, PermissionCampaignManage)
	if !ok {
		return
	}
	campaignID := request.PathValue("campaign_id")
	var input operateCampaignRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	if !validUUID(campaignID) || input.ExpectedVersion < 1 || !reasonPattern.MatchString(input.ReasonCode) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	handler.mutate(writer, request, scope, body, "phase4.campaign."+action, func() (StoredResponseAlias, error) {
		ids, err := newIDs(handler.uuids, 1)
		if err != nil {
			return StoredResponseAlias{}, err
		}
		result, err := handler.repository.OperateCampaign(request.Context(), scope, campaignpg.OperateCampaign{
			CampaignID: campaignID, TransitionID: ids[0], ExpectedVersion: input.ExpectedVersion,
			Action: action, ReasonCode: input.ReasonCode,
		})
		if err != nil {
			return StoredResponseAlias{}, err
		}
		return marshalResponse(http.StatusOK, result)
	})
}

type testSendRequest struct {
	Recipient     string `json:"recipient"`
	PolicyVersion string `json:"policy_version"`
}

func (handler *Handler) testSendCampaign(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionCampaignTestSend)
	if !ok {
		return
	}
	if !handler.requireStepUp(writer, request, "campaign.test_send") {
		return
	}
	campaignID := request.PathValue("campaign_id")
	var input testSendRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	input.PolicyVersion = strings.TrimSpace(input.PolicyVersion)
	normalizedRecipient, normalizeErr := contacts.NormalizeTRMSISDN(input.Recipient)
	if !validUUID(campaignID) || normalizeErr != nil ||
		len(input.PolicyVersion) < 1 || len(input.PolicyVersion) > 128 || hasControl(input.PolicyVersion) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	handler.mutate(writer, request, scope, body, "phase4.campaign.test_send", func() (StoredResponseAlias, error) {
		selected, err := handler.repository.GetCampaign(request.Context(), scope, campaignID)
		if err != nil {
			return StoredResponseAlias{}, err
		}
		token, err := handler.protector.MSISDNToken(request.Context(), scope.TenantID, normalizedRecipient)
		if err != nil {
			return StoredResponseAlias{}, ErrProtectionFailed
		}
		aggregate := domain.Aggregate{
			TenantID: scope.TenantID, CampaignID: selected.ID,
			State: domain.State(selected.State), Version: uint64(selected.Version),
		}
		command, err := domain.PrepareTestSend(aggregate, domain.TestSendRequest{
			TenantID: scope.TenantID, CampaignID: campaignID,
			TemplateVersionID: selected.TemplateVersionID,
			RecipientToken:    hex.EncodeToString(token[:]), MessageClass: selected.MessageClass,
			AuthorizationID: selected.AuthorizationSessionID, PolicyVersion: input.PolicyVersion,
			RequestedAt: handler.clock.Now().UTC(),
		})
		if err != nil {
			return StoredResponseAlias{}, campaignpg.ErrInvalidState
		}
		result, err := handler.testSender.Submit(request.Context(), scope, TestSendSubmission{
			Command: command, Recipient: normalizedRecipient,
		})
		if err != nil {
			return StoredResponseAlias{}, err
		}
		return marshalResponse(http.StatusAccepted, result)
	})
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
	_, err := time.Parse("15:04", value)
	return len(value) == 5 && err == nil
}
