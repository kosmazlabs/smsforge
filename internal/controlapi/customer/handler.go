package customer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	"github.com/kosmazlabs/smsforge/internal/controlapi/phase2"
	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const defaultMaxJSONBytes = 32 << 10

var routePatterns = []string{
	"GET /v1/inbound",
	"GET /v1/audit/evidence",
	"GET /v1/sessions/esign",
	"GET /v1/otp/config",
	"PATCH /v1/otp/config",
	"GET /v1/otp/metrics",
	"GET /v1/settings/company",
	"PATCH /v1/settings/company",
	"GET /v1/settings/team",
	"GET /v1/settings/security",
	"GET /v1/settings/integrations",
}

func New(config Config) (*Handler, error) {
	if !validUUID(config.DeploymentID) || config.Authorizer == nil || config.Repository == nil || config.StepUp == nil {
		return nil, ErrInvalidConfig
	}
	if config.Principals == nil {
		config.Principals = phase2.PrincipalResolverFunc(phase2.IdentityPrincipal)
	}
	if config.Identities == nil {
		config.Identities = StepUpIdentityResolverFunc(func(request *http.Request) (authhttp.Identity, bool) {
			return authhttp.IdentityFromContext(request.Context())
		})
	}
	if config.MaxJSONBytes == 0 {
		config.MaxJSONBytes = defaultMaxJSONBytes
	}
	if config.MaxJSONBytes < 1024 || config.MaxJSONBytes > 1<<20 {
		return nil, ErrInvalidConfig
	}
	handler := &Handler{
		deploymentID: config.DeploymentID,
		authorizer:   config.Authorizer,
		principals:   config.Principals,
		repository:   config.Repository,
		stepUp:       config.StepUp,
		identities:   config.Identities,
		maxJSONBytes: config.MaxJSONBytes,
		mux:          http.NewServeMux(),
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
	handler.mux.HandleFunc("GET /v1/inbound", handler.listInbound)
	handler.mux.HandleFunc("GET /v1/audit/evidence", handler.listAuditEvidence)
	handler.mux.HandleFunc("GET /v1/sessions/esign", handler.listESignSessions)
	handler.mux.HandleFunc("GET /v1/otp/config", handler.getOTPConfig)
	handler.mux.HandleFunc("PATCH /v1/otp/config", handler.updateOTPConfig)
	handler.mux.HandleFunc("GET /v1/otp/metrics", handler.getOTPMetrics)
	handler.mux.HandleFunc("GET /v1/settings/company", handler.getCompany)
	handler.mux.HandleFunc("PATCH /v1/settings/company", handler.updateCompany)
	handler.mux.HandleFunc("GET /v1/settings/team", handler.listTeam)
	handler.mux.HandleFunc("GET /v1/settings/security", handler.getSecurity)
	handler.mux.HandleFunc("GET /v1/settings/integrations", handler.listIntegrations)
}

func (handler *Handler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	setHeaders(writer.Header(), request.Header.Get("X-Request-Id"))
	handler.mux.ServeHTTP(writer, request)
}

func (handler *Handler) listInbound(writer http.ResponseWriter, request *http.Request) {
	handler.pageProjection(writer, request, PermissionInboundRead, handler.repository.Inbound)
}

func (handler *Handler) listAuditEvidence(writer http.ResponseWriter, request *http.Request) {
	handler.pageProjection(writer, request, PermissionAuditEvidenceRead, handler.repository.AuditEvidence)
}

func (handler *Handler) listESignSessions(writer http.ResponseWriter, request *http.Request) {
	handler.pageProjection(writer, request, PermissionESignRead, handler.repository.ESignSessions)
}

func (handler *Handler) listTeam(writer http.ResponseWriter, request *http.Request) {
	handler.pageProjection(writer, request, PermissionTeamRead, handler.repository.Team)
}

func (handler *Handler) pageProjection(
	writer http.ResponseWriter,
	request *http.Request,
	permission string,
	query func(context.Context, platformpg.Scope, PageRequest) (json.RawMessage, error),
) {
	scope, ok := handler.authorize(writer, request, permission)
	if !ok {
		return
	}
	page, ok := handler.page(writer, request)
	if !ok {
		return
	}
	payload, err := query(request.Context(), scope, page)
	handler.writeProjection(writer, request, payload, err)
}

func (handler *Handler) getOTPConfig(writer http.ResponseWriter, request *http.Request) {
	handler.simpleProjection(writer, request, PermissionOTPRead, handler.repository.OTPConfig)
}

func (handler *Handler) getOTPMetrics(writer http.ResponseWriter, request *http.Request) {
	handler.simpleProjection(writer, request, PermissionOTPRead, handler.repository.OTPMetrics)
}

func (handler *Handler) getCompany(writer http.ResponseWriter, request *http.Request) {
	handler.simpleProjection(writer, request, PermissionCompanyRead, handler.repository.Company)
}

func (handler *Handler) listIntegrations(writer http.ResponseWriter, request *http.Request) {
	handler.simpleProjection(writer, request, PermissionIntegrationsRead, handler.repository.Integrations)
}

func (handler *Handler) simpleProjection(
	writer http.ResponseWriter,
	request *http.Request,
	permission string,
	query func(context.Context, platformpg.Scope) (json.RawMessage, error),
) {
	scope, ok := handler.authorize(writer, request, permission)
	if !ok {
		return
	}
	if request.URL.RawQuery != "" {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_query", false)
		return
	}
	payload, err := query(request.Context(), scope)
	handler.writeProjection(writer, request, payload, err)
}

type companyUpdateRequest struct {
	ExpectedUpdatedAt      string `json:"expected_updated_at"`
	Timezone               string `json:"timezone"`
	QuietStart             string `json:"quiet_start"`
	QuietEnd               string `json:"quiet_end"`
	DefaultTransliteration bool   `json:"default_transliteration"`
	Locale                 string `json:"locale"`
}

func (handler *Handler) updateCompany(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionCompanyManage)
	if !ok {
		return
	}
	if !handler.requireStepUp(writer, request, scope, "settings.company.update") {
		return
	}
	if request.URL.RawQuery != "" {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_query", false)
		return
	}
	var input companyUpdateRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	update, valid := validateCompanyUpdate(input)
	if !valid {
		handler.writeError(writer, request, http.StatusUnprocessableEntity, "invalid_company_policy", false)
		return
	}
	mutation, ok := handler.mutation(writer, request, scope, body)
	if !ok {
		return
	}
	payload, err := handler.repository.UpdateCompany(request.Context(), mutation, update)
	handler.writeProjection(writer, request, payload, err)
}

type otpConfigUpdateRequest struct {
	ExpectedVersion              int  `json:"expected_version"`
	CodeLength                   int  `json:"code_length"`
	TTLSeconds                   int  `json:"ttl_seconds"`
	MaxAttempts                  int  `json:"max_attempts"`
	PerRecipientMinute           int  `json:"per_recipient_minute"`
	PerRecipientHour             int  `json:"per_recipient_hour"`
	PerRecipientDay              int  `json:"per_recipient_day"`
	ServerClassificationRequired bool `json:"server_classification_required"`
}

func (handler *Handler) updateOTPConfig(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionOTPManage)
	if !ok {
		return
	}
	if !handler.requireStepUp(writer, request, scope, "customer.otp_policy.update") {
		return
	}
	if request.URL.RawQuery != "" {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_query", false)
		return
	}
	var input otpConfigUpdateRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	update, valid := validateOTPConfigUpdate(input)
	if !valid {
		handler.writeError(writer, request, http.StatusUnprocessableEntity, "invalid_otp_policy", false)
		return
	}
	mutation, ok := handler.mutation(writer, request, scope, body)
	if !ok {
		return
	}
	payload, err := handler.repository.UpdateOTPConfig(request.Context(), mutation, update)
	handler.writeProjection(writer, request, payload, err)
}

func (handler *Handler) getSecurity(writer http.ResponseWriter, request *http.Request) {
	_, ok := handler.authorize(writer, request, PermissionSecurityRead)
	if !ok {
		return
	}
	if request.URL.RawQuery != "" {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_query", false)
		return
	}
	// This is the effective immutable browser-control policy, not tenant-editable
	// data. Values mirror internal/auth runtime defaults and are regression-tested.
	handler.writeJSON(writer, http.StatusOK, map[string]any{
		"mfa": map[string]any{
			"required": true, "provider": "supabase_totp",
			"required_assurance_level": "aal2",
		},
		"bff_session": map[string]any{
			"ttl_seconds": 28800, "cookie_http_only": true,
			"cookie_secure": true, "cookie_same_site": "strict",
		},
		"csrf": map[string]any{
			"exact_origin_required": true, "double_submit_token_required": true,
		},
		"esign": map[string]any{
			"maximum_session_ttl_seconds":        28800,
			"fake_adapter_allowed_in_production": false,
		},
		"otp": map[string]any{
			"plaintext_storage_allowed":      false,
			"server_classification_required": true,
		},
	})
}

func (handler *Handler) authorize(writer http.ResponseWriter, request *http.Request, permission string) (platformpg.Scope, bool) {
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
	authorization, err := handler.authorizer.Authorize(request.Context(), principal, tenantID, permission)
	if err != nil || authorization.TenantID != tenantID || !validUUID(authorization.Principal.SubjectID) {
		handler.writeError(writer, request, http.StatusForbidden, "permission_denied", false)
		return platformpg.Scope{}, false
	}
	requestID := request.Header.Get("X-Request-Id")
	if !validUUID(requestID) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request_id", false)
		return platformpg.Scope{}, false
	}
	return platformpg.Scope{
		DeploymentID: handler.deploymentID, TenantID: tenantID,
		ActorID: authorization.Principal.SubjectID, RequestID: requestID,
	}, true
}

func (handler *Handler) requireStepUp(
	writer http.ResponseWriter,
	request *http.Request,
	scope platformpg.Scope,
	action string,
) bool {
	identity, ok := handler.identities.Resolve(request)
	if !ok || identity.TenantID != scope.TenantID ||
		identity.Principal.SubjectID != scope.ActorID || identity.Principal.Kind != platformauth.PrincipalUser ||
		handler.stepUp.Authorize(request.Context(), identity, action) != nil {
		handler.writeError(writer, request, http.StatusForbidden, "step_up_required", false)
		return false
	}
	return true
}

func (handler *Handler) page(writer http.ResponseWriter, request *http.Request) (PageRequest, bool) {
	query := request.URL.Query()
	for key, values := range query {
		if (key != "limit" && key != "cursor") || len(values) != 1 {
			handler.writeError(writer, request, http.StatusBadRequest, "invalid_query", false)
			return PageRequest{}, false
		}
	}
	page := PageRequest{Limit: DefaultPageSize}
	if raw := query.Get("limit"); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > MaxPageSize {
			handler.writeError(writer, request, http.StatusBadRequest, "invalid_page_limit", false)
			return PageRequest{}, false
		}
		page.Limit = limit
	}
	page.Cursor = query.Get("cursor")
	if page.Cursor != "" && !validCursorSyntax(page.Cursor) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_cursor", false)
		return PageRequest{}, false
	}
	return page, true
}

func (handler *Handler) decodeJSON(writer http.ResponseWriter, request *http.Request, target any) ([]byte, bool) {
	contentType, err := singleHeader(request.Header, "Content-Type", true)
	mediaType, _, parseErr := mime.ParseMediaType(contentType)
	if err != nil || parseErr != nil || mediaType != "application/json" {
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
	if decoder.Decode(target) != nil {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return nil, false
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return nil, false
	}
	return body, true
}

func (handler *Handler) mutation(writer http.ResponseWriter, request *http.Request, scope platformpg.Scope, body []byte) (Mutation, bool) {
	key, err := singleHeader(request.Header, "Idempotency-Key", true)
	if err != nil || !validIdempotencyKey(key) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_idempotency_key", false)
		return Mutation{}, false
	}
	return Mutation{Scope: scope, IdempotencyKey: key, RequestHash: sha256.Sum256(body)}, true
}

func validateCompanyUpdate(input companyUpdateRequest) (CompanyUpdate, bool) {
	expected, err := time.Parse(time.RFC3339, input.ExpectedUpdatedAt)
	if err != nil || expected.IsZero() || len(input.Timezone) < 3 || len(input.Timezone) > 64 ||
		input.Timezone == "Local" || strings.ContainsAny(input.Timezone, "\x00\r\n\\") {
		return CompanyUpdate{}, false
	}
	if _, err = time.LoadLocation(input.Timezone); err != nil {
		return CompanyUpdate{}, false
	}
	if !validClock(input.QuietStart) || !validClock(input.QuietEnd) || input.QuietStart == input.QuietEnd ||
		(input.Locale != "tr-TR" && input.Locale != "en-US") {
		return CompanyUpdate{}, false
	}
	return CompanyUpdate{
		ExpectedUpdatedAt: expected.UTC(), Timezone: input.Timezone,
		QuietStart: input.QuietStart, QuietEnd: input.QuietEnd,
		DefaultTransliteration: input.DefaultTransliteration, Locale: input.Locale,
	}, true
}

func validateOTPConfigUpdate(input otpConfigUpdateRequest) (OTPConfigUpdate, bool) {
	if input.ExpectedVersion < 1 || (input.CodeLength != 6 && input.CodeLength != 8) ||
		input.TTLSeconds < 60 || input.TTLSeconds > 900 || input.MaxAttempts < 1 || input.MaxAttempts > 10 ||
		input.PerRecipientMinute < 1 || input.PerRecipientMinute > 10 ||
		input.PerRecipientHour < input.PerRecipientMinute || input.PerRecipientHour > 100 ||
		input.PerRecipientDay < input.PerRecipientHour || input.PerRecipientDay > 500 ||
		!input.ServerClassificationRequired {
		return OTPConfigUpdate{}, false
	}
	return OTPConfigUpdate{
		ExpectedVersion: input.ExpectedVersion, CodeLength: input.CodeLength,
		TTLSeconds: input.TTLSeconds, MaxAttempts: input.MaxAttempts,
		PerRecipientMinute: input.PerRecipientMinute,
		PerRecipientHour:   input.PerRecipientHour, PerRecipientDay: input.PerRecipientDay,
		ServerClassificationRequired: true,
	}, true
}

func (handler *Handler) writeProjection(writer http.ResponseWriter, request *http.Request, payload json.RawMessage, err error) {
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	if len(payload) < 2 || len(payload) > 2<<20 || !json.Valid(payload) {
		handler.writeError(writer, request, http.StatusServiceUnavailable, "service_unavailable", true)
		return
	}
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(payload)
	_, _ = writer.Write([]byte("\n"))
}

func (handler *Handler) writeRepositoryError(writer http.ResponseWriter, request *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalidCursor):
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_cursor", false)
	case errors.Is(err, ErrInvalidRequest):
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
	case errors.Is(err, ErrForbidden):
		handler.writeError(writer, request, http.StatusForbidden, "permission_denied", false)
	case errors.Is(err, ErrNotFound):
		handler.writeError(writer, request, http.StatusNotFound, "not_found", false)
	case errors.Is(err, ErrConflict):
		handler.writeError(writer, request, http.StatusConflict, "concurrent_update", false)
	default:
		handler.writeError(writer, request, http.StatusServiceUnavailable, "service_unavailable", true)
	}
}

func (handler *Handler) writeJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}

func (handler *Handler) writeError(writer http.ResponseWriter, request *http.Request, status int, code string, retryable bool) {
	setHeaders(writer.Header(), request.Header.Get("X-Request-Id"))
	writer.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
	writer.WriteHeader(status)
	var envelope errorEnvelope
	envelope.Error.Code = code
	envelope.Error.Message = "request could not be completed"
	envelope.Error.RequestID = request.Header.Get("X-Request-Id")
	envelope.Error.Retryable = retryable
	envelope.Error.Details = map[string]any{}
	_ = json.NewEncoder(writer).Encode(envelope)
}

func setHeaders(header http.Header, requestID string) {
	header.Set("X-Request-Id", requestID)
	header.Set("Cache-Control", "no-store")
	header.Set("Pragma", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Referrer-Policy", "no-referrer")
}

func singleHeader(header http.Header, name string, required bool) (string, error) {
	values := header.Values(name)
	if len(values) == 0 && !required {
		return "", nil
	}
	if len(values) != 1 {
		return "", ErrInvalidRequest
	}
	value := strings.TrimSpace(values[0])
	if (required && value == "") || strings.ContainsAny(value, "\x00\r\n") {
		return "", ErrInvalidRequest
	}
	return value, nil
}

func validClock(value string) bool {
	if len(value) != 5 || value[2] != ':' {
		return false
	}
	hour, hourErr := strconv.Atoi(value[:2])
	minute, minuteErr := strconv.Atoi(value[3:])
	return hourErr == nil && minuteErr == nil && hour >= 0 && hour <= 23 && minute >= 0 && minute <= 59
}

func validCursorSyntax(value string) bool {
	if len(value) < 65 || len(value) > 768 || strings.Count(value, ".") != 1 {
		return false
	}
	parts := strings.Split(value, ".")
	if len(parts[0]) == 0 || len(parts[1]) != 64 {
		return false
	}
	for _, character := range parts[0] {
		if (character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9') || character == '_' || character == '-' {
			continue
		}
		return false
	}
	for _, character := range parts[1] {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func validIdempotencyKey(value string) bool {
	if len(value) < 16 || len(value) > 128 || strings.ContainsAny(value, " \t\r\n\x00") {
		return false
	}
	for _, character := range value {
		if character < 0x21 || character > 0x7e {
			return false
		}
	}
	return true
}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return value[14] >= '1' && value[14] <= '8' && strings.ContainsRune("89ab", rune(value[19]))
}
