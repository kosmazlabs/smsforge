package phase4

import (
	"encoding/json"
	"net/http"
	"strings"

	campaignpg "github.com/kosmazlabs/smsforge/internal/campaign/postgres"
)

type createTemplateRequest struct {
	BrandID      string `json:"brand_id"`
	Name         string `json:"name"`
	MessageClass string `json:"message_class"`
}

func (handler *Handler) createTemplate(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionTemplateManage)
	if !ok {
		return
	}
	var input createTemplateRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	input.Name = strings.TrimSpace(input.Name)
	if !validUUID(input.BrandID) || len(input.Name) < 1 || len(input.Name) > 200 ||
		hasControl(input.Name) || !validMessageClass(input.MessageClass) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	handler.mutate(writer, request, scope, body, "phase4.template.create", func() (response StoredResponseAlias, err error) {
		ids, err := newIDs(handler.uuids, 1)
		if err != nil {
			return response, err
		}
		result, err := handler.repository.CreateTemplate(request.Context(), scope, campaignpg.CreateTemplate{
			ID: ids[0], BrandID: input.BrandID, Name: input.Name, MessageClass: input.MessageClass,
		})
		if err != nil {
			return response, err
		}
		return marshalResponse(http.StatusCreated, result)
	})
}

func (handler *Handler) listTemplates(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionTemplateRead)
	if !ok {
		return
	}
	page, valid := pageRequest(request)
	if !valid || len(request.URL.Query()) > 2 {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_pagination", false)
		return
	}
	result, err := handler.repository.ListTemplates(request.Context(), scope, page)
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	response, _ := marshalResponse(http.StatusOK, result)
	writeStoredResponse(writer, response)
}

func (handler *Handler) getTemplate(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionTemplateRead)
	if !ok {
		return
	}
	id := request.PathValue("template_id")
	if !validUUID(id) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	result, err := handler.repository.GetTemplate(request.Context(), scope, id)
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	response, _ := marshalResponse(http.StatusOK, result)
	writeStoredResponse(writer, response)
}

type addTemplateVersionRequest struct {
	Body           string          `json:"body"`
	VariableSchema json.RawMessage `json:"variable_schema"`
	PolicyVersion  string          `json:"policy_version"`
}

func (handler *Handler) addTemplateVersion(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionTemplateManage)
	if !ok {
		return
	}
	templateID := request.PathValue("template_id")
	var input addTemplateVersionRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	input.Body, input.PolicyVersion = strings.TrimSpace(input.Body), strings.TrimSpace(input.PolicyVersion)
	if !validUUID(templateID) || len(input.Body) < 1 || len(input.Body) > 4096 ||
		len(input.PolicyVersion) < 1 || len(input.PolicyVersion) > 128 ||
		hasControl(input.PolicyVersion) ||
		!validJSONObject(input.VariableSchema, 16<<10) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	handler.mutate(writer, request, scope, body, "phase4.template.version.create", func() (StoredResponseAlias, error) {
		ciphertext, hash, err := handler.protector.ProtectTemplate(request.Context(), scope.TenantID, input.Body)
		if err != nil {
			return StoredResponseAlias{}, ErrProtectionFailed
		}
		ids, err := newIDs(handler.uuids, 1)
		if err != nil {
			return StoredResponseAlias{}, err
		}
		result, err := handler.repository.AddTemplateVersion(request.Context(), scope, campaignpg.AddTemplateVersion{
			ID: ids[0], TemplateID: templateID, BodyCiphertext: ciphertext,
			BodyHash: hash, VariableSchema: input.VariableSchema, PolicyVersion: input.PolicyVersion,
		})
		if err != nil {
			return StoredResponseAlias{}, err
		}
		return marshalResponse(http.StatusCreated, result)
	})
}

type reviewRequest struct {
	ReasonCode    string `json:"reason_code"`
	ReasonText    string `json:"reason_text"`
	PolicyVersion string `json:"policy_version"`
	Decision      string `json:"decision,omitempty"`
}

func (handler *Handler) submitTemplateReview(writer http.ResponseWriter, request *http.Request) {
	handler.reviewTemplate(writer, request, "submit", PermissionTemplateManage, false)
}

func (handler *Handler) decideTemplate(writer http.ResponseWriter, request *http.Request) {
	handler.reviewTemplate(writer, request, "", PermissionTemplateApprove, true)
}

func (handler *Handler) reviewTemplate(
	writer http.ResponseWriter,
	request *http.Request,
	fixedDecision string,
	permission string,
	stepUp bool,
) {
	scope, ok := handler.authorize(writer, request, permission)
	if !ok {
		return
	}
	if stepUp && !handler.requireStepUp(writer, request, "template.approve") {
		return
	}
	templateID, versionID := request.PathValue("template_id"), request.PathValue("version_id")
	var input reviewRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	if fixedDecision != "" {
		if input.Decision != "" {
			handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
			return
		}
		input.Decision = fixedDecision
	}
	input.ReasonText, input.PolicyVersion = strings.TrimSpace(input.ReasonText), strings.TrimSpace(input.PolicyVersion)
	if !validUUID(templateID) || !validUUID(versionID) || !validTemplateDecision(input.Decision) ||
		!reasonPattern.MatchString(input.ReasonCode) || len(input.ReasonText) < 1 || len(input.ReasonText) > 1000 ||
		len(input.PolicyVersion) < 1 || len(input.PolicyVersion) > 128 ||
		hasControl(input.ReasonText) || hasControl(input.PolicyVersion) ||
		(stepUp && input.Decision == "submit") {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	handler.mutate(writer, request, scope, body, "phase4.template.review."+input.Decision, func() (StoredResponseAlias, error) {
		ids, err := newIDs(handler.uuids, 1)
		if err != nil {
			return StoredResponseAlias{}, err
		}
		result, err := handler.repository.ReviewTemplate(request.Context(), scope, campaignpg.ReviewTemplate{
			ID: ids[0], TemplateID: templateID, VersionID: versionID, Decision: input.Decision,
			ReasonCode: input.ReasonCode, ReasonText: input.ReasonText, PolicyVersion: input.PolicyVersion,
		})
		if err != nil {
			return StoredResponseAlias{}, err
		}
		return marshalResponse(http.StatusOK, result)
	})
}

func validMessageClass(value string) bool {
	return value == "commercial" || value == "transactional" || value == "informational" || value == "otp"
}

func validTemplateDecision(value string) bool {
	return value == "submit" || value == "approve" || value == "reject"
}

func validJSONObject(value json.RawMessage, limit int) bool {
	if len(value) < 2 || len(value) > limit {
		return false
	}
	var object map[string]any
	return json.Unmarshal(value, &object) == nil && object != nil
}
