package phase4

import (
	"net/http"
	"time"

	compliancepg "github.com/kosmazlabs/smsforge/internal/compliance/postgres"
	"github.com/kosmazlabs/smsforge/internal/contacts"
)

type consentLookupRequest struct {
	BrandID   string `json:"brand_id"`
	Recipient string `json:"recipient"`
}

func (handler *Handler) getConsent(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionConsentRead)
	if !ok {
		return
	}
	var input consentLookupRequest
	_, ok = handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	normalizedRecipient, normalizeErr := contacts.NormalizeTRMSISDN(input.Recipient)
	if !validUUID(input.BrandID) || normalizeErr != nil {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	token, err := handler.protector.MSISDNToken(request.Context(), scope.TenantID, normalizedRecipient)
	if err != nil {
		handler.writeError(writer, request, http.StatusServiceUnavailable, "protection_unavailable", true)
		return
	}
	result, err := handler.consents.GetConsent(request.Context(), scope, input.BrandID, token)
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	response, _ := marshalResponse(http.StatusOK, result)
	writeStoredResponse(writer, response)
}

type applyRETRequest struct {
	BrandID    string    `json:"brand_id"`
	Recipient  string    `json:"recipient"`
	Status     string    `json:"status"`
	OccurredAt time.Time `json:"occurred_at"`
}

func (handler *Handler) applyRET(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionConsentManage)
	if !ok {
		return
	}
	if !handler.requireStepUp(writer, request, "consent.ret") {
		return
	}
	var input applyRETRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	if input.Status != "RET" {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	normalizedRecipient, normalizeErr := contacts.NormalizeTRMSISDN(input.Recipient)
	if !validUUID(input.BrandID) || normalizeErr != nil ||
		input.OccurredAt.IsZero() ||
		input.OccurredAt.After(handler.clock.Now().UTC().Add(5*time.Minute)) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	handler.mutate(writer, request, scope, body, "phase4.consent.ret", func() (StoredResponseAlias, error) {
		token, err := handler.protector.MSISDNToken(request.Context(), scope.TenantID, normalizedRecipient)
		if err != nil {
			return StoredResponseAlias{}, ErrProtectionFailed
		}
		ids, err := newIDs(handler.uuids, 5)
		if err != nil {
			return StoredResponseAlias{}, err
		}
		result, err := handler.consents.ApplyRET(request.Context(), scope, compliancepg.ApplyRET{
			BrandID: input.BrandID, RecipientToken: token, OccurredAt: input.OccurredAt,
			ConsentID: ids[0], JobID: ids[1], EventID: ids[2],
			SuppressionID: ids[3], OutboxID: ids[4],
		})
		if err != nil {
			return StoredResponseAlias{}, err
		}
		return marshalResponse(http.StatusAccepted, result)
	})
}
