package phase2

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	contactspg "github.com/kosmazlabs/smsforge/internal/contacts/postgres"
	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

func (handler *Handler) createContact(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionContactsManage)
	if !ok {
		return
	}
	var input struct {
		MSISDN     string            `json:"msisdn"`
		FirstName  string            `json:"first_name"`
		LastName   string            `json:"last_name"`
		Attributes map[string]string `json:"attributes"`
	}
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	if !validPIIInput(input.MSISDN, input.FirstName, input.LastName, input.Attributes) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	handler.mutate(writer, request, scope, body, "contacts.contact.create", func() (StoredResponse, error) {
		protected, err := handler.protector.ProtectContact(
			request.Context(), scope.TenantID, PIIInput{
				MSISDN: input.MSISDN, FirstName: input.FirstName,
				LastName: input.LastName, Attributes: input.Attributes,
			},
		)
		if err != nil {
			return StoredResponse{}, ErrProtectionFailed
		}
		protected.ID, err = handler.uuids.New()
		if err != nil {
			return StoredResponse{}, err
		}
		protected.Source = "manual"
		result, err := handler.contacts.CreateContact(request.Context(), scope, protected)
		if err != nil {
			return StoredResponse{}, err
		}
		return marshalResponse(http.StatusCreated, result)
	})
}

func (handler *Handler) listContacts(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionContactsRead)
	if !ok {
		return
	}
	page, valid := handler.contactsPage(writer, request)
	if !valid {
		return
	}
	result, err := handler.contacts.ListContacts(request.Context(), scope, page)
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	response, _ := marshalResponse(http.StatusOK, result)
	writeStoredResponse(writer, response)
}

func (handler *Handler) createList(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionContactsManage)
	if !ok {
		return
	}
	var input struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	handler.mutate(writer, request, scope, body, "contacts.list.create", func() (StoredResponse, error) {
		id, err := handler.uuids.New()
		if err != nil {
			return StoredResponse{}, err
		}
		result, err := handler.contacts.CreateList(
			request.Context(), scope, id, input.Name, input.Description,
		)
		if err != nil {
			return StoredResponse{}, err
		}
		return marshalResponse(http.StatusCreated, result)
	})
}

func (handler *Handler) listLists(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionContactsRead)
	if !ok {
		return
	}
	page, valid := handler.contactsPage(writer, request)
	if !valid {
		return
	}
	result, err := handler.contacts.ListLists(request.Context(), scope, page)
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	response, _ := marshalResponse(http.StatusOK, result)
	writeStoredResponse(writer, response)
}

func (handler *Handler) createTag(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionContactsManage)
	if !ok {
		return
	}
	var input struct {
		Name  string `json:"name"`
		Color string `json:"color"`
	}
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	handler.mutate(writer, request, scope, body, "contacts.tag.create", func() (StoredResponse, error) {
		id, err := handler.uuids.New()
		if err != nil {
			return StoredResponse{}, err
		}
		result, err := handler.contacts.CreateTag(
			request.Context(), scope, id, input.Name, input.Color,
		)
		if err != nil {
			return StoredResponse{}, err
		}
		return marshalResponse(http.StatusCreated, result)
	})
}

func (handler *Handler) listTags(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionContactsRead)
	if !ok {
		return
	}
	page, valid := handler.contactsPage(writer, request)
	if !valid {
		return
	}
	result, err := handler.contacts.ListTags(request.Context(), scope, page)
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	response, _ := marshalResponse(http.StatusOK, result)
	writeStoredResponse(writer, response)
}

func (handler *Handler) createCustomField(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionContactsManage)
	if !ok {
		return
	}
	var input struct {
		FieldKey        string          `json:"field_key"`
		DisplayName     string          `json:"display_name"`
		DataType        string          `json:"data_type"`
		ValidationRules json.RawMessage `json:"validation_rules"`
	}
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	handler.mutate(writer, request, scope, body, "contacts.custom_field.create", func() (StoredResponse, error) {
		id, err := handler.uuids.New()
		if err != nil {
			return StoredResponse{}, err
		}
		result, err := handler.contacts.CreateCustomField(
			request.Context(), scope, contactspg.CustomField{
				ID: id, FieldKey: input.FieldKey, DisplayName: input.DisplayName,
				DataType: input.DataType, ValidationRules: input.ValidationRules,
			},
		)
		if err != nil {
			return StoredResponse{}, err
		}
		return marshalResponse(http.StatusCreated, result)
	})
}

func (handler *Handler) addListMember(writer http.ResponseWriter, request *http.Request) {
	handler.relationMutation(writer, request, "contacts.list_member.add", func(
		scope platformpg.Scope,
	) error {
		id, err := handler.uuids.New()
		if err != nil {
			return err
		}
		return handler.contacts.AddListMember(
			request.Context(), scope, id,
			request.PathValue("list_id"), request.PathValue("contact_id"),
		)
	})
}

func (handler *Handler) removeListMember(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionContactsManage)
	if !ok {
		return
	}
	handler.mutate(writer, request, scope, nil, "contacts.list_member.remove", func() (StoredResponse, error) {
		if err := handler.contacts.RemoveListMember(
			request.Context(), scope,
			request.PathValue("list_id"), request.PathValue("contact_id"),
		); err != nil {
			return StoredResponse{}, err
		}
		return StoredResponse{Status: http.StatusNoContent, Header: make(http.Header)}, nil
	})
}

func (handler *Handler) addContactTag(writer http.ResponseWriter, request *http.Request) {
	handler.relationMutation(writer, request, "contacts.contact_tag.add", func(
		scope platformpg.Scope,
	) error {
		id, err := handler.uuids.New()
		if err != nil {
			return err
		}
		return handler.contacts.AddContactTag(
			request.Context(), scope, id,
			request.PathValue("contact_id"), request.PathValue("tag_id"),
		)
	})
}

func (handler *Handler) relationMutation(
	writer http.ResponseWriter,
	request *http.Request,
	operation string,
	callback func(platformpg.Scope) error,
) {
	scope, ok := handler.authorizeTo(writer, request, PermissionContactsManage)
	if !ok {
		return
	}
	var input struct{}
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	handler.mutate(writer, request, scope, body, operation, func() (StoredResponse, error) {
		if err := callback(scope); err != nil {
			return StoredResponse{}, err
		}
		return StoredResponse{Status: http.StatusNoContent, Header: make(http.Header)}, nil
	})
}

func (handler *Handler) createSuppression(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionSuppression)
	if !ok {
		return
	}
	var input struct {
		MSISDN           string     `json:"msisdn"`
		ReasonCode       string     `json:"reason_code"`
		Source           string     `json:"source"`
		EvidenceObjectID string     `json:"evidence_object_id"`
		ExpiresAt        *time.Time `json:"expires_at"`
	}
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	if len(input.MSISDN) < 10 || len(input.MSISDN) > 32 ||
		!validReasonCode(input.ReasonCode) || !validSuppressionSource(input.Source) ||
		!validUUID(input.EvidenceObjectID) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	handler.mutate(writer, request, scope, body, "contacts.suppression.create", func() (StoredResponse, error) {
		token, err := handler.protector.MSISDNToken(
			request.Context(), scope.TenantID, input.MSISDN,
		)
		if err != nil {
			return StoredResponse{}, ErrProtectionFailed
		}
		id, err := handler.uuids.New()
		if err != nil {
			return StoredResponse{}, err
		}
		result, err := handler.contacts.CreateSuppression(
			request.Context(), scope, contactspg.CreateSuppression{
				ID: id, MSISDNToken: token, ReasonCode: input.ReasonCode,
				Source: input.Source, EvidenceObjectID: input.EvidenceObjectID,
				ExpiresAt: input.ExpiresAt,
			},
		)
		if err != nil {
			return StoredResponse{}, err
		}
		return marshalResponse(http.StatusCreated, result)
	})
}

func (handler *Handler) listSuppressions(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionSuppression)
	if !ok {
		return
	}
	page, valid := handler.contactsPage(writer, request)
	if !valid {
		return
	}
	result, err := handler.contacts.ListSuppressions(request.Context(), scope, page)
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	response, _ := marshalResponse(http.StatusOK, result)
	writeStoredResponse(writer, response)
}

func (handler *Handler) liftSuppression(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionSuppression)
	if !ok {
		return
	}
	var input struct {
		ReasonCode string `json:"reason_code"`
	}
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	suppressionID := request.PathValue("suppression_id")
	if !validUUID(suppressionID) || !validReasonCode(input.ReasonCode) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	handler.mutate(writer, request, scope, body, "contacts.suppression.lift", func() (StoredResponse, error) {
		result, err := handler.contacts.LiftSuppression(
			request.Context(), scope, suppressionID, input.ReasonCode,
		)
		if err != nil {
			return StoredResponse{}, err
		}
		return marshalResponse(http.StatusOK, result)
	})
}

func validReasonCode(value string) bool {
	if len(value) < 2 || len(value) > 63 || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for _, character := range value[1:] {
		if (character < 'a' || character > 'z') &&
			(character < '0' || character > '9') && character != '_' {
			return false
		}
	}
	return true
}

func validSuppressionSource(value string) bool {
	switch value {
	case "manual", "ret", "iys", "complaint", "import", "system":
		return true
	default:
		return false
	}
}

func (handler *Handler) contactsPage(
	writer http.ResponseWriter,
	request *http.Request,
) (contactspg.PageRequest, bool) {
	limit, cursor, err := pageFromRequest(request)
	if err != nil {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_pagination", false)
		return contactspg.PageRequest{}, false
	}
	return contactspg.PageRequest{Limit: limit, Cursor: cursor}, true
}

func validPIIInput(
	msisdn, firstName, lastName string,
	attributes map[string]string,
) bool {
	if len(msisdn) < 10 || len(msisdn) > 32 ||
		len(firstName) > 200 || len(lastName) > 200 ||
		len(attributes) > 128 {
		return false
	}
	for key, value := range attributes {
		if !safeText(key, 1, 63) || len(value) > 4096 ||
			strings.ContainsAny(value, "\x00\r\n") {
			return false
		}
	}
	return true
}
