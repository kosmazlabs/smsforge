package phase2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	contactspg "github.com/kosmazlabs/smsforge/internal/contacts/postgres"
	"github.com/kosmazlabs/smsforge/internal/objectstore"
	onboardingpg "github.com/kosmazlabs/smsforge/internal/onboarding/postgres"
	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	defaultMaxJSONBytes = 1 << 20
	defaultMaxFileBytes = 25 << 20
)

type requestIDContextKey struct{}

var tenantRoutePatterns = []string{
	"GET /v1/onboarding/applications",
	"POST /v1/onboarding/applications",
	"GET /v1/onboarding/applications/{application_id}",
	"POST /v1/onboarding/applications/{application_id}/documents",
	"POST /v1/onboarding/applications/{application_id}/submit",
	"GET /v1/onboarding/applications/{application_id}/reviews",
	"GET /v1/compliance/headers",
	"POST /v1/compliance/headers",
	"POST /v1/compliance/headers/{header_id}/document",
	"POST /v1/compliance/headers/{header_id}/submit",
	"GET /v1/compliance/domains",
	"POST /v1/compliance/domains",
	"POST /v1/compliance/domains/{domain_id}/submit",
	"GET /v1/contacts",
	"POST /v1/contacts",
	"GET /v1/contact-lists",
	"POST /v1/contact-lists",
	"POST /v1/contact-lists/{list_id}/members/{contact_id}",
	"DELETE /v1/contact-lists/{list_id}/members/{contact_id}",
	"GET /v1/contact-tags",
	"POST /v1/contact-tags",
	"POST /v1/contacts/{contact_id}/tags/{tag_id}",
	"POST /v1/contact-custom-fields",
	"GET /v1/suppressions",
	"POST /v1/suppressions",
	"POST /v1/suppressions/{suppression_id}/lift",
	"POST /v1/contact-imports",
	"GET /v1/contact-imports/{import_id}",
	"POST /v1/contact-imports/{import_id}/cancel",
	"GET /v1/contact-imports/{import_id}/errors",
	"POST /v1/contact-imports/preview",
	"POST /v1/contact-imports/{import_id}/run",
	"POST /v1/storage/objects",
	"POST /v1/storage/objects/{object_id}/complete",
	"POST /v1/storage/presign",
}

func New(config Config) (*Handler, error) {
	if !validUUID(config.DeploymentID) || config.Authorizer == nil ||
		config.Onboarding == nil || config.Contacts == nil || config.Imports == nil ||
		config.ImportSource == nil ||
		config.Protector == nil || config.Objects == nil || config.Lifecycle == nil ||
		config.Idempotency == nil {
		return nil, ErrInvalidConfig
	}
	if config.Principals == nil {
		config.Principals = PrincipalResolverFunc(IdentityPrincipal)
	}
	if config.Clock == nil {
		config.Clock = systemClock{}
	}
	if config.UUIDs == nil {
		config.UUIDs = cryptoUUIDGenerator{}
	}
	if config.MaxJSONBytes == 0 {
		config.MaxJSONBytes = defaultMaxJSONBytes
	}
	if config.MaxFileBytes == 0 {
		config.MaxFileBytes = defaultMaxFileBytes
	}
	if config.MaxJSONBytes < 1024 || config.MaxJSONBytes > 4<<20 ||
		config.MaxFileBytes < 1024 || config.MaxFileBytes > 1<<30 ||
		(config.Production && !config.Idempotency.Durable()) {
		return nil, ErrInvalidConfig
	}
	handler := &Handler{
		deploymentID: config.DeploymentID,
		authorizer:   config.Authorizer, principals: config.Principals,
		onboarding: config.Onboarding, contacts: config.Contacts,
		imports: config.Imports, importSource: config.ImportSource,
		protector: config.Protector,
		objects:   config.Objects, lifecycle: config.Lifecycle, idempotency: config.Idempotency,
		workbooks: config.Workbooks, clock: config.Clock, uuids: config.UUIDs,
		maxJSONBytes: config.MaxJSONBytes, maxFileBytes: config.MaxFileBytes,
		mux: http.NewServeMux(),
	}
	handler.register(handler.mux)
	handler.mux.HandleFunc("/", func(writer http.ResponseWriter, request *http.Request) {
		handler.writeError(writer, request, http.StatusNotFound, "not_found", false)
	})
	return handler, nil
}

func Mount(target *http.ServeMux, handler *Handler) error {
	if target == nil || handler == nil {
		return ErrInvalidConfig
	}
	for _, pattern := range tenantRoutePatterns {
		target.Handle(pattern, handler)
	}
	return nil
}

func (handler *Handler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	requestID, err := handler.uuids.New()
	if err != nil || !validUUID(requestID) {
		handler.writeBareError(writer, "", http.StatusServiceUnavailable, "service_unavailable", true)
		return
	}
	writer.Header().Set("X-Request-Id", requestID)
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.Header().Set("Cache-Control", "no-store")
	request = request.WithContext(context.WithValue(
		request.Context(), requestIDContextKey{}, requestID,
	))
	handler.mux.ServeHTTP(writer, request)
}

func (handler *Handler) register(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/onboarding/applications", handler.listApplications)
	mux.HandleFunc("POST /v1/onboarding/applications", handler.createApplication)
	mux.HandleFunc("GET /v1/onboarding/applications/{application_id}", handler.getApplication)
	mux.HandleFunc("POST /v1/onboarding/applications/{application_id}/documents", handler.addApplicationDocument)
	mux.HandleFunc("POST /v1/onboarding/applications/{application_id}/submit", handler.submitApplication)
	mux.HandleFunc("GET /v1/onboarding/applications/{application_id}/reviews", handler.listApplicationReviews)
	mux.HandleFunc("GET /v1/compliance/headers", handler.listHeaders)
	mux.HandleFunc("POST /v1/compliance/headers", handler.createHeader)
	mux.HandleFunc("POST /v1/compliance/headers/{header_id}/document", handler.attachHeaderDocument)
	mux.HandleFunc("POST /v1/compliance/headers/{header_id}/submit", handler.submitHeader)
	mux.HandleFunc("GET /v1/compliance/domains", handler.listDomains)
	mux.HandleFunc("POST /v1/compliance/domains", handler.createDomain)
	mux.HandleFunc("POST /v1/compliance/domains/{domain_id}/submit", handler.submitDomain)
	mux.HandleFunc("GET /v1/contacts", handler.listContacts)
	mux.HandleFunc("POST /v1/contacts", handler.createContact)
	mux.HandleFunc("GET /v1/contact-lists", handler.listLists)
	mux.HandleFunc("POST /v1/contact-lists", handler.createList)
	mux.HandleFunc("POST /v1/contact-lists/{list_id}/members/{contact_id}", handler.addListMember)
	mux.HandleFunc("DELETE /v1/contact-lists/{list_id}/members/{contact_id}", handler.removeListMember)
	mux.HandleFunc("GET /v1/contact-tags", handler.listTags)
	mux.HandleFunc("POST /v1/contact-tags", handler.createTag)
	mux.HandleFunc("POST /v1/contacts/{contact_id}/tags/{tag_id}", handler.addContactTag)
	mux.HandleFunc("POST /v1/contact-custom-fields", handler.createCustomField)
	mux.HandleFunc("GET /v1/suppressions", handler.listSuppressions)
	mux.HandleFunc("POST /v1/suppressions", handler.createSuppression)
	mux.HandleFunc("POST /v1/suppressions/{suppression_id}/lift", handler.liftSuppression)
	mux.HandleFunc("POST /v1/contact-imports", handler.createImportJob)
	mux.HandleFunc("GET /v1/contact-imports/{import_id}", handler.getImportJob)
	mux.HandleFunc("POST /v1/contact-imports/{import_id}/cancel", handler.cancelImportJob)
	mux.HandleFunc("GET /v1/contact-imports/{import_id}/errors", handler.listImportErrors)
	mux.HandleFunc("POST /v1/contact-imports/preview", handler.previewImport)
	mux.HandleFunc("POST /v1/contact-imports/{import_id}/run", handler.runImport)
	mux.HandleFunc("POST /v1/storage/objects", handler.createObjectMetadata)
	mux.HandleFunc("POST /v1/storage/objects/{object_id}/complete", handler.completeObjectUpload)
	mux.HandleFunc("POST /v1/storage/presign", handler.presignObject)
}

// authorizeTo writes failures itself; this avoids ever accepting a tenant ID
// from a body or path. It also keeps authorization errors indistinguishable.
func (handler *Handler) authorizeTo(
	writer http.ResponseWriter,
	request *http.Request,
	permission string,
) (platformpg.Scope, bool) {
	tenantID, err := singleHeader(request.Header, "X-Tenant-ID", true)
	if err != nil || !validUUID(tenantID) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_tenant_selector", false)
		return platformpg.Scope{}, false
	}
	principal, ok := handler.principals.Resolve(request)
	if !ok {
		handler.writeError(writer, request, http.StatusUnauthorized, "unauthorized", false)
		return platformpg.Scope{}, false
	}
	authorization, err := handler.authorizer.Authorize(
		request.Context(), principal, tenantID, permission,
	)
	if err != nil || authorization.TenantID != tenantID ||
		!validUUID(authorization.Principal.SubjectID) {
		handler.writeError(writer, request, http.StatusForbidden, "permission_denied", false)
		return platformpg.Scope{}, false
	}
	requestID, _ := request.Context().Value(requestIDContextKey{}).(string)
	return platformpg.Scope{
		DeploymentID: handler.deploymentID,
		TenantID:     authorization.TenantID,
		ActorID:      authorization.Principal.SubjectID,
		RequestID:    requestID,
	}, true
}

func (handler *Handler) decodeJSON(
	writer http.ResponseWriter,
	request *http.Request,
	target any,
) ([]byte, bool) {
	if mediaType, err := singleHeader(request.Header, "Content-Type", true); err != nil ||
		!strings.EqualFold(strings.TrimSpace(strings.Split(mediaType, ";")[0]), "application/json") {
		handler.writeError(writer, request, http.StatusUnsupportedMediaType, "unsupported_media_type", false)
		return nil, false
	}
	request.Body = http.MaxBytesReader(writer, request.Body, handler.maxJSONBytes)
	body, err := io.ReadAll(request.Body)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		handler.writeError(writer, request, http.StatusRequestEntityTooLarge, "payload_too_large", false)
		return nil, false
	}
	if err != nil || len(body) == 0 {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return nil, false
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return nil, false
	}
	return body, true
}

func (handler *Handler) mutate(
	writer http.ResponseWriter,
	request *http.Request,
	scope platformpg.Scope,
	body []byte,
	operation string,
	callback func() (StoredResponse, error),
) {
	key, err := singleHeader(request.Header, "Idempotency-Key", true)
	if err != nil || !validIdempotencyKey(key) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_idempotency_key", false)
		return
	}
	digest := sha256.New()
	_, _ = digest.Write([]byte(request.Method))
	_, _ = digest.Write([]byte{0})
	_, _ = digest.Write([]byte(request.URL.EscapedPath()))
	_, _ = digest.Write([]byte{0})
	_, _ = digest.Write(body)
	var requestHash [32]byte
	copy(requestHash[:], digest.Sum(nil))
	response, replayed, err := handler.idempotency.Execute(
		request.Context(),
		IdempotencyRequest{
			DeploymentID: scope.DeploymentID, TenantID: scope.TenantID,
			ActorID: scope.ActorID, Operation: operation, Key: key,
			RequestHash: requestHash,
		},
		callback,
	)
	if err != nil {
		if errors.Is(err, ErrIdempotencyConflict) {
			handler.writeError(writer, request, http.StatusConflict, "idempotency_conflict", false)
			return
		}
		if errors.Is(err, ErrIdempotencyCapacity) {
			handler.writeError(writer, request, http.StatusServiceUnavailable, "idempotency_unavailable", true)
			return
		}
		handler.writeRepositoryError(writer, request, err)
		return
	}
	if replayed {
		writer.Header().Set("Idempotent-Replayed", "true")
	}
	writeStoredResponse(writer, response)
}

func pageFromRequest(request *http.Request) (int, string, error) {
	query, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil || len(query) > 2 {
		return 0, "", ErrInvalidRequest
	}
	for name, values := range query {
		if (name != "limit" && name != "cursor") || len(values) != 1 ||
			values[0] == "" || strings.TrimSpace(values[0]) != values[0] ||
			strings.ContainsAny(values[0], "\x00\r\n\t") {
			return 0, "", ErrInvalidRequest
		}
	}
	limit := 0
	if values, present := query["limit"]; present {
		raw := values[0]
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 200 {
			return 0, "", ErrInvalidRequest
		}
		limit = value
	}
	cursor := ""
	if values, present := query["cursor"]; present {
		cursor = values[0]
	}
	if len(cursor) < 65 && cursor != "" || len(cursor) > 512 {
		return 0, "", ErrInvalidRequest
	}
	return limit, cursor, nil
}

func singleHeader(header http.Header, name string, required bool) (string, error) {
	values, ok := header[http.CanonicalHeaderKey(name)]
	if !ok || len(values) == 0 {
		if required {
			return "", ErrInvalidRequest
		}
		return "", nil
	}
	if len(values) != 1 || strings.TrimSpace(values[0]) != values[0] ||
		strings.ContainsAny(values[0], "\x00\r\n") ||
		(required && values[0] == "") {
		return "", ErrInvalidRequest
	}
	return values[0], nil
}

func writeStoredResponse(writer http.ResponseWriter, response StoredResponse) {
	for name, values := range response.Header {
		for _, value := range values {
			writer.Header().Add(name, value)
		}
	}
	writer.WriteHeader(response.Status)
	_, _ = writer.Write(response.Body)
}

func (handler *Handler) writeRepositoryError(
	writer http.ResponseWriter,
	request *http.Request,
	err error,
) {
	switch {
	case errors.Is(err, onboardingpg.ErrInvalidInput),
		errors.Is(err, contactspg.ErrInvalidInput),
		errors.Is(err, contactspg.ErrInvalidCursor),
		errors.Is(err, onboardingpg.ErrInvalidCursor),
		errors.Is(err, objectstore.ErrInvalidRequest):
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
	case errors.Is(err, onboardingpg.ErrNotFound),
		errors.Is(err, contactspg.ErrNotFound),
		errors.Is(err, objectstore.ErrNotFound):
		handler.writeError(writer, request, http.StatusNotFound, "not_found", false)
	case errors.Is(err, onboardingpg.ErrForbidden),
		errors.Is(err, contactspg.ErrForbidden),
		errors.Is(err, objectstore.ErrAccessDenied):
		handler.writeError(writer, request, http.StatusForbidden, "permission_denied", false)
	case errors.Is(err, onboardingpg.ErrConflict),
		errors.Is(err, contactspg.ErrConflict):
		handler.writeError(writer, request, http.StatusConflict, "conflict", false)
	case errors.Is(err, onboardingpg.ErrInvalidState),
		errors.Is(err, contactspg.ErrInvalidState),
		errors.Is(err, objectstore.ErrInvalidState):
		handler.writeError(writer, request, http.StatusConflict, "invalid_state_transition", false)
	case errors.Is(err, objectstore.ErrInspectionFailed),
		errors.Is(err, objectstore.ErrMIMERejected),
		errors.Is(err, objectstore.ErrSizeRejected):
		handler.writeError(writer, request, http.StatusUnprocessableEntity, "upload_verification_failed", false)
	case errors.Is(err, onboardingpg.ErrReference),
		errors.Is(err, contactspg.ErrReference):
		handler.writeError(writer, request, http.StatusUnprocessableEntity, "invalid_reference", false)
	case errors.Is(err, onboardingpg.ErrRetryable),
		errors.Is(err, contactspg.ErrRetryable):
		handler.writeError(writer, request, http.StatusServiceUnavailable, "transaction_retry", true)
	default:
		handler.writeError(writer, request, http.StatusServiceUnavailable, "service_unavailable", true)
	}
}

func (handler *Handler) writeError(
	writer http.ResponseWriter,
	request *http.Request,
	status int,
	code string,
	retryable bool,
) {
	requestID, _ := request.Context().Value(requestIDContextKey{}).(string)
	handler.writeBareError(writer, requestID, status, code, retryable)
}

func (handler *Handler) writeBareError(
	writer http.ResponseWriter,
	requestID string,
	status int,
	code string,
	retryable bool,
) {
	var envelope errorEnvelope
	envelope.Error.Code = code
	envelope.Error.Message = "Request could not be completed."
	envelope.Error.RequestID = requestID
	envelope.Error.Retryable = retryable
	envelope.Error.Details = map[string]any{}
	response, err := marshalResponse(status, envelope)
	if err != nil {
		writer.WriteHeader(http.StatusInternalServerError)
		return
	}
	writeStoredResponse(writer, response)
}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' ||
		value[18] != '-' || value[23] != '-' {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !((character >= '0' && character <= '9') ||
			(character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return value[14] >= '1' && value[14] <= '8' &&
		strings.ContainsRune("89ab", rune(value[19]))
}
