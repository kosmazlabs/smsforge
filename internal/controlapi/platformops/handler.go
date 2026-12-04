package platformops

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

var routePatterns = []string{
	"GET /v1/admin/ops/session",
	"GET /v1/admin/ops/overview",
	"GET /v1/admin/ops/tenants",
	"GET /v1/admin/ops/tenants/{tenant_id}",
	"GET /v1/admin/ops/onboarding",
	"GET /v1/admin/ops/header-reviews",
	"GET /v1/admin/ops/content-reviews",
	"GET /v1/admin/ops/iys",
	"GET /v1/admin/ops/kep",
	"GET /v1/admin/ops/esign",
	"GET /v1/admin/ops/providers",
	"GET /v1/admin/ops/routes",
	"GET /v1/admin/ops/traffic",
	"GET /v1/admin/ops/queues",
	"GET /v1/admin/ops/dlq",
	"GET /v1/admin/ops/audit",
	"GET /v1/admin/ops/evidence",
	"GET /v1/admin/ops/incidents",
	"GET /v1/admin/ops/system",
	"POST /v1/admin/onboarding/applications/{application_id}/reviews",
	"POST /v1/admin/compliance/headers/{header_id}/reviews",
	"POST /v1/admin/compliance/domains/{domain_id}/reviews",
}

type Config struct {
	DeploymentID string
	Repository   Repository
	Clock        func() time.Time
	MaxJSONBytes int64
}

type Handler struct {
	deploymentID string
	repository   Repository
	clock        func() time.Time
	maxJSONBytes int64
	mux          *http.ServeMux
}

func New(config Config) (*Handler, error) {
	if !validUUID(config.DeploymentID) || config.Repository == nil {
		return nil, ErrInvalidConfig
	}
	if config.Clock == nil {
		config.Clock = time.Now
	}
	if config.MaxJSONBytes == 0 {
		config.MaxJSONBytes = MaxJSONBytes
	}
	if config.MaxJSONBytes < 1024 || config.MaxJSONBytes > 1<<20 {
		return nil, ErrInvalidConfig
	}
	handler := &Handler{
		deploymentID: config.DeploymentID, repository: config.Repository,
		clock: config.Clock, maxJSONBytes: config.MaxJSONBytes, mux: http.NewServeMux(),
	}
	handler.register()
	handler.mux.HandleFunc("/", func(writer http.ResponseWriter, request *http.Request) {
		handler.writeError(writer, request, http.StatusNotFound, "not_found", false)
	})
	return handler, nil
}

func Mount(target *http.ServeMux, handler *Handler) error {
	if target == nil || handler == nil {
		return ErrInvalidConfig
	}
	for _, pattern := range routePatterns {
		target.Handle(pattern, handler)
	}
	return nil
}

func (handler *Handler) register() {
	handler.mux.HandleFunc("GET /v1/admin/ops/session", handler.session)
	for _, resource := range []Resource{
		ResourceOverview, ResourceTenants, ResourceOnboarding,
		ResourceHeaderReviews, ResourceContentReviews, ResourceIYS, ResourceKEP,
		ResourceESign, ResourceProviders, ResourceRoutes, ResourceTraffic,
		ResourceQueues, ResourceDLQ, ResourceAudit, ResourceEvidence,
		ResourceIncidents, ResourceSystem,
	} {
		selected := resource
		handler.mux.HandleFunc(
			"GET /v1/admin/ops/"+string(selected),
			func(writer http.ResponseWriter, request *http.Request) {
				handler.page(writer, request, selected)
			},
		)
	}
	handler.mux.HandleFunc(
		"GET /v1/admin/ops/tenants/{tenant_id}", handler.tenant,
	)
	handler.mux.HandleFunc(
		"POST /v1/admin/onboarding/applications/{application_id}/reviews",
		func(writer http.ResponseWriter, request *http.Request) {
			handler.review(writer, request, "application", "application_id")
		},
	)
	handler.mux.HandleFunc(
		"POST /v1/admin/compliance/headers/{header_id}/reviews",
		func(writer http.ResponseWriter, request *http.Request) {
			handler.review(writer, request, "header", "header_id")
		},
	)
	handler.mux.HandleFunc(
		"POST /v1/admin/compliance/domains/{domain_id}/reviews",
		func(writer http.ResponseWriter, request *http.Request) {
			handler.review(writer, request, "domain", "domain_id")
		},
	)
}

func (handler *Handler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	setHeaders(writer.Header(), request.Header.Get("X-Request-Id"))
	handler.mux.ServeHTTP(writer, request)
}

func (handler *Handler) session(writer http.ResponseWriter, request *http.Request) {
	scope, identity, ok := handler.scope(writer, request)
	if !ok {
		return
	}
	result, err := handler.repository.Session(
		request.Context(), scope, handler.clock().UTC(),
	)
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	handler.writeJSON(writer, request, http.StatusOK, struct {
		SubjectID   string                  `json:"subject_id"`
		Credential  authhttp.CredentialKind `json:"credential"`
		Roles       []SessionRole           `json:"roles"`
		Permissions []string                `json:"permissions"`
	}{
		SubjectID: identity.Principal.SubjectID, Credential: identity.Credential,
		Roles: result.Roles, Permissions: result.Permissions,
	})
}

func (handler *Handler) page(
	writer http.ResponseWriter,
	request *http.Request,
	resource Resource,
) {
	scope, _, ok := handler.scope(writer, request)
	if !ok {
		return
	}
	pageRequest, ok := parsePageRequest(request, resource)
	if !ok {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	page, err := handler.repository.Page(request.Context(), scope, pageRequest)
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	handler.writeJSON(writer, request, http.StatusOK, page)
}

func (handler *Handler) tenant(writer http.ResponseWriter, request *http.Request) {
	scope, _, ok := handler.scope(writer, request)
	if !ok {
		return
	}
	id := request.PathValue("tenant_id")
	if !validUUID(id) || len(request.URL.Query()) != 0 {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	page, err := handler.repository.Page(request.Context(), scope, PageRequest{
		Resource: ResourceTenants, TenantID: id, Limit: 1,
	})
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	if len(page.Items) == 0 {
		handler.writeError(writer, request, http.StatusNotFound, "not_found", false)
		return
	}
	handler.writeJSON(writer, request, http.StatusOK, page.Items[0])
}

func (handler *Handler) review(
	writer http.ResponseWriter,
	request *http.Request,
	kind string,
	pathKey string,
) {
	scope, _, ok := handler.scope(writer, request)
	if !ok {
		return
	}
	key, ok := exactHeader(request.Header, "Idempotency-Key")
	if !ok || !validIdempotencyKey(key) {
		handler.writeError(
			writer, request, http.StatusBadRequest, "invalid_idempotency_key", false,
		)
		return
	}
	var body struct {
		Decision      string `json:"decision"`
		ReasonCode    string `json:"reason_code"`
		ReasonText    string `json:"reason_text"`
		PolicyVersion string `json:"policy_version"`
	}
	if !handler.decodeJSON(writer, request, &body) {
		return
	}
	result, err := handler.repository.Review(request.Context(), scope, ReviewInput{
		Kind: kind, TargetID: request.PathValue(pathKey), Decision: body.Decision,
		ReasonCode: body.ReasonCode, ReasonText: body.ReasonText,
		PolicyVersion: body.PolicyVersion, IdempotencyKey: key,
	})
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	status := http.StatusCreated
	if result.Replayed {
		status = http.StatusOK
		writer.Header().Set("Idempotent-Replayed", "true")
	}
	handler.writeJSON(writer, request, status, result)
}

func (handler *Handler) scope(
	writer http.ResponseWriter,
	request *http.Request,
) (platformpg.Scope, authhttp.Identity, bool) {
	if len(request.Header.Values("X-Tenant-ID")) != 0 {
		handler.writeError(
			writer, request, http.StatusBadRequest, "tenant_selector_forbidden", false,
		)
		return platformpg.Scope{}, authhttp.Identity{}, false
	}
	identity, ok := authhttp.IdentityFromContext(request.Context())
	requestID := request.Header.Get("X-Request-Id")
	if !ok || identity.Principal.Kind != platformauth.PrincipalUser ||
		!validUUID(identity.Principal.SubjectID) || !validUUID(requestID) ||
		(identity.Credential != authhttp.CredentialBearer &&
			identity.Credential != authhttp.CredentialSession) {
		handler.writeError(writer, request, http.StatusUnauthorized, "unauthorized", false)
		return platformpg.Scope{}, authhttp.Identity{}, false
	}
	return platformpg.Scope{
		DeploymentID: handler.deploymentID,
		ActorID:      identity.Principal.SubjectID,
		RequestID:    requestID,
	}, identity, true
}

func parsePageRequest(request *http.Request, resource Resource) (PageRequest, bool) {
	values := request.URL.Query()
	for key, entries := range values {
		if key != "cursor" && key != "limit" && key != "tenant_id" {
			return PageRequest{}, false
		}
		if len(entries) != 1 {
			return PageRequest{}, false
		}
	}
	result := PageRequest{
		Resource: resource, Cursor: values.Get("cursor"), TenantID: values.Get("tenant_id"),
	}
	if result.Cursor != "" && len(result.Cursor) > 768 {
		return PageRequest{}, false
	}
	if result.TenantID != "" && !validUUID(result.TenantID) {
		return PageRequest{}, false
	}
	if raw := values.Get("limit"); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > MaxPageSize {
			return PageRequest{}, false
		}
		result.Limit = limit
	}
	return result, true
}

func (handler *Handler) decodeJSON(
	writer http.ResponseWriter,
	request *http.Request,
	target any,
) bool {
	if request.Body == nil || request.ContentLength > handler.maxJSONBytes {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_json", false)
		return false
	}
	limited := io.LimitReader(request.Body, handler.maxJSONBytes+1)
	decoder := json.NewDecoder(limited)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_json", false)
		return false
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_json", false)
		return false
	}
	return true
}

func (handler *Handler) writeRepositoryError(
	writer http.ResponseWriter,
	request *http.Request,
	err error,
) {
	switch {
	case errors.Is(err, ErrInvalidCursor):
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_cursor", false)
	case errors.Is(err, ErrInvalidRequest):
		handler.writeError(writer, request, http.StatusUnprocessableEntity, "invalid_request", false)
	case errors.Is(err, ErrForbidden):
		handler.writeError(writer, request, http.StatusForbidden, "permission_denied", false)
	case errors.Is(err, ErrNotFound):
		handler.writeError(writer, request, http.StatusNotFound, "not_found", false)
	case errors.Is(err, ErrConflict):
		handler.writeError(writer, request, http.StatusConflict, "idempotency_conflict", false)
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
	handler.writeJSON(writer, request, status, struct {
		Error struct {
			Code      string         `json:"code"`
			Message   string         `json:"message"`
			RequestID string         `json:"request_id"`
			Retryable bool           `json:"retryable"`
			Details   map[string]any `json:"details"`
		} `json:"error"`
	}{Error: struct {
		Code      string         `json:"code"`
		Message   string         `json:"message"`
		RequestID string         `json:"request_id"`
		Retryable bool           `json:"retryable"`
		Details   map[string]any `json:"details"`
	}{
		Code: code, Message: "request could not be completed",
		RequestID: request.Header.Get("X-Request-Id"), Retryable: retryable,
		Details: map[string]any{},
	}})
}

func (handler *Handler) writeJSON(
	writer http.ResponseWriter,
	request *http.Request,
	status int,
	payload any,
) {
	setHeaders(writer.Header(), request.Header.Get("X-Request-Id"))
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(payload)
}

func exactHeader(header http.Header, name string) (string, bool) {
	values := header.Values(name)
	returnValue := ""
	if len(values) == 1 {
		returnValue = values[0]
	}
	return returnValue, len(values) == 1
}

func setHeaders(header http.Header, requestID string) {
	header.Set("X-Request-Id", requestID)
	header.Set("Cache-Control", "no-store")
	header.Set("Pragma", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Referrer-Policy", "no-referrer")
}
