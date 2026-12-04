package phase2

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strings"

	onboardingpg "github.com/kosmazlabs/smsforge/internal/onboarding/postgres"
)

func (handler *Handler) createApplication(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionOnboardingManage)
	if !ok {
		return
	}
	var input struct {
		CompanyIdentifier string   `json:"company_identifier"`
		RequestedServices []string `json:"requested_services"`
	}
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	input.CompanyIdentifier = strings.TrimSpace(input.CompanyIdentifier)
	if !safeText(input.CompanyIdentifier, 3, 256) ||
		len(input.RequestedServices) < 1 || len(input.RequestedServices) > 5 {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	handler.mutate(writer, request, scope, body, "onboarding.application.create", func() (StoredResponse, error) {
		token, err := handler.protector.CompanyIdentityToken(
			request.Context(), scope.TenantID, input.CompanyIdentifier,
		)
		if err != nil {
			return StoredResponse{}, ErrProtectionFailed
		}
		id, err := handler.uuids.New()
		if err != nil {
			return StoredResponse{}, err
		}
		result, err := handler.onboarding.CreateApplication(
			request.Context(), scope, onboardingpg.CreateApplication{
				ID: id, Source: "portal", CompanyIdentityToken: token,
				RequestedServices: input.RequestedServices,
			},
		)
		if err != nil {
			return StoredResponse{}, err
		}
		return marshalResponse(http.StatusCreated, result)
	})
}

func (handler *Handler) listApplications(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionOnboardingRead)
	if !ok {
		return
	}
	limit, cursor, err := pageFromRequest(request)
	if err != nil {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_pagination", false)
		return
	}
	result, err := handler.onboarding.ListApplications(
		request.Context(), scope, onboardingpg.PageRequest{Limit: limit, Cursor: cursor},
	)
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	response, _ := marshalResponse(http.StatusOK, result)
	writeStoredResponse(writer, response)
}

func (handler *Handler) getApplication(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionOnboardingRead)
	if !ok {
		return
	}
	result, err := handler.onboarding.GetApplication(
		request.Context(), scope, request.PathValue("application_id"),
	)
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	response, _ := marshalResponse(http.StatusOK, result)
	writeStoredResponse(writer, response)
}

func (handler *Handler) addApplicationDocument(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionOnboardingManage)
	if !ok {
		return
	}
	var input struct {
		ObjectID     string `json:"object_id"`
		DocumentType string `json:"document_type"`
	}
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	handler.mutate(writer, request, scope, body, "onboarding.application.document.add", func() (StoredResponse, error) {
		id, err := handler.uuids.New()
		if err != nil {
			return StoredResponse{}, err
		}
		result, err := handler.onboarding.AddApplicationDocument(
			request.Context(), scope, id, request.PathValue("application_id"),
			input.ObjectID, input.DocumentType,
		)
		if err != nil {
			return StoredResponse{}, err
		}
		return marshalResponse(http.StatusCreated, result)
	})
}

func (handler *Handler) submitApplication(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionOnboardingManage)
	if !ok {
		return
	}
	var input struct{}
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	handler.mutate(writer, request, scope, body, "onboarding.application.submit", func() (StoredResponse, error) {
		result, err := handler.onboarding.SubmitApplication(
			request.Context(), scope, request.PathValue("application_id"),
		)
		if err != nil {
			return StoredResponse{}, err
		}
		return marshalResponse(http.StatusOK, result)
	})
}

func (handler *Handler) listApplicationReviews(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionOnboardingRead)
	if !ok {
		return
	}
	result, err := handler.onboarding.ListApplicationReviews(
		request.Context(), scope, request.PathValue("application_id"),
	)
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	response, _ := marshalResponse(http.StatusOK, struct {
		Items []onboardingpg.Review `json:"items"`
	}{Items: result})
	writeStoredResponse(writer, response)
}

func (handler *Handler) createHeader(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionHeaderManage)
	if !ok {
		return
	}
	var input struct {
		DisplayValue string `json:"display_value"`
	}
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	handler.mutate(writer, request, scope, body, "compliance.header.create", func() (StoredResponse, error) {
		id, err := handler.uuids.New()
		if err != nil {
			return StoredResponse{}, err
		}
		result, err := handler.onboarding.CreateHeader(
			request.Context(), scope, id, input.DisplayValue,
		)
		if err != nil {
			return StoredResponse{}, err
		}
		return marshalResponse(http.StatusCreated, result)
	})
}

func (handler *Handler) listHeaders(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionHeaderRead)
	if !ok {
		return
	}
	limit, cursor, err := pageFromRequest(request)
	if err != nil {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_pagination", false)
		return
	}
	result, err := handler.onboarding.ListHeaders(
		request.Context(), scope, onboardingpg.PageRequest{Limit: limit, Cursor: cursor},
	)
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	response, _ := marshalResponse(http.StatusOK, result)
	writeStoredResponse(writer, response)
}

func (handler *Handler) attachHeaderDocument(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionHeaderManage)
	if !ok {
		return
	}
	var input struct {
		ObjectID string `json:"object_id"`
	}
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	handler.mutate(writer, request, scope, body, "compliance.header.document.attach", func() (StoredResponse, error) {
		result, err := handler.onboarding.AttachHeaderEvidence(
			request.Context(), scope, request.PathValue("header_id"), input.ObjectID,
		)
		if err != nil {
			return StoredResponse{}, err
		}
		return marshalResponse(http.StatusOK, result)
	})
}

func (handler *Handler) submitHeader(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionHeaderManage)
	if !ok {
		return
	}
	var input struct{}
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	handler.mutate(writer, request, scope, body, "compliance.header.submit", func() (StoredResponse, error) {
		result, err := handler.onboarding.SubmitHeader(
			request.Context(), scope, request.PathValue("header_id"),
		)
		if err != nil {
			return StoredResponse{}, err
		}
		return marshalResponse(http.StatusOK, result)
	})
}

func (handler *Handler) createDomain(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionDomainManage)
	if !ok {
		return
	}
	var input struct {
		Domain             string `json:"domain"`
		VerificationMethod string `json:"verification_method"`
	}
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	handler.mutate(writer, request, scope, body, "compliance.domain.create", func() (StoredResponse, error) {
		id, err := handler.uuids.New()
		if err != nil {
			return StoredResponse{}, err
		}
		challenge, err := newDomainChallenge()
		if err != nil {
			return StoredResponse{}, err
		}
		challengeHash := sha256.Sum256([]byte(challenge))
		result, err := handler.onboarding.CreateDomain(
			request.Context(), scope, id, input.Domain,
			input.VerificationMethod, challengeHash,
		)
		if err != nil {
			return StoredResponse{}, err
		}
		return marshalResponse(http.StatusCreated, struct {
			Domain    onboardingpg.Domain `json:"domain"`
			Challenge string              `json:"challenge"`
		}{Domain: result, Challenge: challenge})
	})
}

func newDomainChallenge() (string, error) {
	var value [32]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value[:]), nil
}

func (handler *Handler) listDomains(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionDomainRead)
	if !ok {
		return
	}
	limit, cursor, err := pageFromRequest(request)
	if err != nil {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_pagination", false)
		return
	}
	result, err := handler.onboarding.ListDomains(
		request.Context(), scope, onboardingpg.PageRequest{Limit: limit, Cursor: cursor},
	)
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	response, _ := marshalResponse(http.StatusOK, result)
	writeStoredResponse(writer, response)
}

func (handler *Handler) submitDomain(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionDomainManage)
	if !ok {
		return
	}
	var input struct{}
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	handler.mutate(writer, request, scope, body, "compliance.domain.submit", func() (StoredResponse, error) {
		result, err := handler.onboarding.SubmitDomain(
			request.Context(), scope, request.PathValue("domain_id"),
		)
		if err != nil {
			return StoredResponse{}, err
		}
		return marshalResponse(http.StatusOK, result)
	})
}

func safeText(value string, minimum, maximum int) bool {
	if len(value) < minimum || len(value) > maximum ||
		strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if character == 0 || character == '\r' || character == '\n' ||
			(character < 0x20 && character != '\t') {
			return false
		}
	}
	return true
}
