package developer

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/kosmazlabs/smsforge/internal/auth/apikey"
	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	"github.com/kosmazlabs/smsforge/internal/controlapi/phase2"
	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	defaultMaxJSONBytes  = 1 << 20
	maximumCredentialTTL = 90 * 24 * time.Hour
)

var routePatterns = []string{
	"GET /v1/developer/api-keys",
	"POST /v1/developer/api-keys",
	"POST /v1/developer/api-keys/{api_key_id}/revoke",
	"GET /v1/developer/catalog",
	"GET /v1/developer/webhooks",
	"POST /v1/developer/webhooks/{webhook_id}/disable",
	"GET /v1/developer/smpp",
	"POST /v1/developer/smpp",
	"POST /v1/developer/smpp/{smpp_system_id}/rotate-password",
}

type cryptoUUIDGenerator struct{}

func (cryptoUUIDGenerator) New() (string, error) {
	var raw [16]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "", err
	}
	raw[6], raw[8] = (raw[6]&0x0f)|0x40, (raw[8]&0x3f)|0x80
	encoded := make([]byte, 36)
	const hex = "0123456789abcdef"
	position := 0
	for index, value := range raw {
		if index == 4 || index == 6 || index == 8 || index == 10 {
			encoded[position] = '-'
			position++
		}
		encoded[position], encoded[position+1] = hex[value>>4], hex[value&0x0f]
		position += 2
	}
	return string(encoded), nil
}

func New(config Config) (*Handler, error) {
	if !validUUID(config.DeploymentID) || config.Authorizer == nil || config.Repository == nil ||
		config.APIKeys == nil || config.StepUp == nil {
		return nil, ErrInvalidConfig
	}
	if config.Principals == nil {
		config.Principals = phase2.PrincipalResolverFunc(phase2.IdentityPrincipal)
	}
	if config.UUIDs == nil {
		config.UUIDs = cryptoUUIDGenerator{}
	}
	if config.Clock == nil {
		config.Clock = systemClock{}
	}
	if config.Random == nil {
		config.Random = rand.Reader
	}
	if config.MaxJSONBytes == 0 {
		config.MaxJSONBytes = defaultMaxJSONBytes
	}
	if config.MaxJSONBytes < 1024 || config.MaxJSONBytes > 4<<20 {
		return nil, ErrInvalidConfig
	}
	handler := &Handler{
		deploymentID: config.DeploymentID, authorizer: config.Authorizer,
		principals: config.Principals, repository: config.Repository,
		apiKeys: config.APIKeys, stepUp: config.StepUp, uuids: config.UUIDs,
		clock: config.Clock, random: config.Random, maxJSONBytes: config.MaxJSONBytes,
		mux: http.NewServeMux(),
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
	handler.mux.HandleFunc("GET /v1/developer/api-keys", handler.listAPIKeys)
	handler.mux.HandleFunc("POST /v1/developer/api-keys", handler.createAPIKey)
	handler.mux.HandleFunc("POST /v1/developer/api-keys/{api_key_id}/revoke", handler.revokeAPIKey)
	handler.mux.HandleFunc("GET /v1/developer/catalog", handler.getCatalog)
	handler.mux.HandleFunc("GET /v1/developer/webhooks", handler.listWebhooks)
	handler.mux.HandleFunc("POST /v1/developer/webhooks/{webhook_id}/disable", handler.disableWebhook)
	handler.mux.HandleFunc("GET /v1/developer/smpp", handler.listSMPP)
	handler.mux.HandleFunc("POST /v1/developer/smpp", handler.createSMPP)
	handler.mux.HandleFunc("POST /v1/developer/smpp/{smpp_system_id}/rotate-password", handler.rotateSMPP)
}

func (handler *Handler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	setHeaders(writer.Header(), request.Header.Get("X-Request-Id"))
	handler.mux.ServeHTTP(writer, request)
}

func (handler *Handler) listAPIKeys(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionAPIKeyRead)
	if !ok {
		return
	}
	payload, err := handler.repository.APIKeys(request.Context(), scope)
	handler.writeProjection(writer, request, payload, err)
}

func (handler *Handler) getCatalog(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionServiceRead)
	if !ok {
		return
	}
	payload, err := handler.repository.Catalog(request.Context(), scope)
	handler.writeProjection(writer, request, payload, err)
}

func (handler *Handler) listSMPP(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionServiceRead)
	if !ok {
		return
	}
	payload, err := handler.repository.SMPPSystems(request.Context(), scope)
	handler.writeProjection(writer, request, payload, err)
}

func (handler *Handler) listWebhooks(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionWebhookRead)
	if !ok {
		return
	}
	payload, err := handler.repository.Webhooks(request.Context(), scope)
	handler.writeProjection(writer, request, payload, err)
}

type apiKeyCreateRequest struct {
	ServiceAccountID string   `json:"service_account_id"`
	Scopes           []string `json:"scopes"`
	IPAllowlist      []string `json:"ip_allowlist"`
	ExpiresAt        string   `json:"expires_at"`
}

func (handler *Handler) createAPIKey(writer http.ResponseWriter, request *http.Request) {
	if !handler.requireStepUp(writer, request, StepUpAPIKeyManage) {
		return
	}
	scope, ok := handler.authorize(writer, request, PermissionAPIKeyManage)
	if !ok {
		return
	}
	var input apiKeyCreateRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	mutation, ok := handler.mutation(writer, request, scope, body)
	if !ok {
		return
	}
	expiresAt, cidrs, valid := handler.validateAPIKeyCreate(input)
	if !valid {
		handler.writeError(writer, request, http.StatusUnprocessableEntity, "invalid_credential_policy", false)
		return
	}
	id, err := handler.uuids.New()
	if err != nil || !validUUID(id) {
		handler.writeError(writer, request, http.StatusServiceUnavailable, "service_unavailable", true)
		return
	}
	ctx, err := WithMutation(request.Context(), mutation)
	if err != nil {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	created, err := handler.apiKeys.Create(ctx, apikey.CreateInput{
		ID: id, TenantID: scope.TenantID, PrincipalID: input.ServiceAccountID,
		Scopes: append([]string(nil), input.Scopes...), IPAllowlist: cidrs,
		ExpiresAt: &expiresAt,
	})
	if err != nil {
		if errors.Is(err, apikey.ErrAlreadyRevealed) {
			handler.writeError(writer, request, http.StatusConflict, "secret_already_revealed", false)
			return
		}
		if errors.Is(err, apikey.ErrIdempotencyConflict) {
			handler.writeError(writer, request, http.StatusConflict, "idempotency_conflict", false)
			return
		}
		if errors.Is(err, apikey.ErrInvalidInput) {
			handler.writeError(writer, request, http.StatusUnprocessableEntity, "invalid_credential_policy", false)
			return
		}
		handler.writeError(writer, request, http.StatusServiceUnavailable, "credential_unavailable", true)
		return
	}
	defer created.Secret.Destroy()
	secret, err := created.Secret.Reveal()
	if err != nil {
		handler.writeError(writer, request, http.StatusConflict, "secret_already_revealed", false)
		return
	}
	writer.Header().Set("X-Secret-Reveal", "once")
	handler.writeJSON(writer, request, http.StatusCreated, struct {
		ID            string   `json:"id"`
		VisiblePrefix string   `json:"visible_prefix"`
		Secret        string   `json:"secret"`
		Scopes        []string `json:"scopes"`
		ExpiresAt     string   `json:"expires_at"`
	}{ID: id, VisiblePrefix: created.VisiblePrefix, Secret: secret,
		Scopes: append([]string(nil), input.Scopes...), ExpiresAt: expiresAt.Format(time.RFC3339)})
}

type confirmationRequest struct {
	Confirmation string `json:"confirmation"`
}

func (handler *Handler) revokeAPIKey(writer http.ResponseWriter, request *http.Request) {
	if !handler.requireStepUp(writer, request, StepUpAPIKeyManage) {
		return
	}
	scope, ok := handler.authorize(writer, request, PermissionAPIKeyManage)
	if !ok {
		return
	}
	id := request.PathValue("api_key_id")
	var input confirmationRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	if !validUUID(id) || input.Confirmation != "ANAHTARI İPTAL ET" {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_confirmation", false)
		return
	}
	mutation, ok := handler.mutation(writer, request, scope, body)
	if !ok {
		return
	}
	if err := handler.repository.RevokeAPIKey(request.Context(), mutation, id, handler.clock.Now().UTC()); err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

type smppCreateRequest struct {
	ServiceAccountID string   `json:"service_account_id"`
	SystemID         string   `json:"system_id"`
	BrandID          string   `json:"brand_id"`
	IPAllowlist      []string `json:"ip_allowlist"`
	AllowedClasses   []string `json:"allowed_classes"`
	MaxTPS           int      `json:"max_tps"`
	MaxBinds         int      `json:"max_binds"`
	WindowSize       int      `json:"window_size"`
	ExpiresAt        string   `json:"expires_at"`
	SenderHeaderIDs  []string `json:"sender_header_ids"`
}

func (handler *Handler) createSMPP(writer http.ResponseWriter, request *http.Request) {
	if !handler.requireStepUp(writer, request, StepUpSMPPCredential) {
		return
	}
	scope, ok := handler.authorize(writer, request, PermissionServiceManage)
	if !ok {
		return
	}
	var input smppCreateRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	mutation, ok := handler.mutation(writer, request, scope, body)
	if !ok {
		return
	}
	projected, valid := handler.validateSMPPCreate(input)
	if !valid {
		handler.writeError(writer, request, http.StatusUnprocessableEntity, "invalid_credential_policy", false)
		return
	}
	id, err := handler.uuids.New()
	if err != nil || !validUUID(id) {
		handler.writeError(writer, request, http.StatusServiceUnavailable, "service_unavailable", true)
		return
	}
	projected.ID = id
	password, err := handler.newPassword()
	if err != nil {
		handler.writeError(writer, request, http.StatusServiceUnavailable, "credential_unavailable", true)
		return
	}
	defer clear(password)
	if err := handler.repository.CreateSMPP(request.Context(), mutation, projected, password); err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	writer.Header().Set("X-Secret-Reveal", "once")
	handler.writeJSON(writer, request, http.StatusCreated, struct {
		ID        string `json:"id"`
		SystemID  string `json:"system_id"`
		Password  string `json:"password"`
		ExpiresAt string `json:"expires_at"`
	}{ID: id, SystemID: projected.SystemID, Password: string(password),
		ExpiresAt: projected.ExpiresAt.Format(time.RFC3339)})
}

func (handler *Handler) rotateSMPP(writer http.ResponseWriter, request *http.Request) {
	if !handler.requireStepUp(writer, request, StepUpSMPPCredential) {
		return
	}
	scope, ok := handler.authorize(writer, request, PermissionServiceManage)
	if !ok {
		return
	}
	id := request.PathValue("smpp_system_id")
	var input confirmationRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	if !validUUID(id) || input.Confirmation != "SMPP ROTASYONU" {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_confirmation", false)
		return
	}
	mutation, ok := handler.mutation(writer, request, scope, body)
	if !ok {
		return
	}
	password, err := handler.newPassword()
	if err != nil {
		handler.writeError(writer, request, http.StatusServiceUnavailable, "credential_unavailable", true)
		return
	}
	defer clear(password)
	if err := handler.repository.RotateSMPP(request.Context(), mutation, id, password); err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	writer.Header().Set("X-Secret-Reveal", "once")
	handler.writeJSON(writer, request, http.StatusOK, struct {
		ID       string `json:"id"`
		Password string `json:"password"`
	}{ID: id, Password: string(password)})
}

type webhookDisableRequest struct {
	ReasonCode string `json:"reason_code"`
}

func (handler *Handler) disableWebhook(writer http.ResponseWriter, request *http.Request) {
	if !handler.requireStepUp(writer, request, StepUpWebhookManage) {
		return
	}
	scope, ok := handler.authorize(writer, request, PermissionWebhookManage)
	if !ok {
		return
	}
	id := request.PathValue("webhook_id")
	var input webhookDisableRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	if !validUUID(id) || !validReason(input.ReasonCode) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	mutation, ok := handler.mutation(writer, request, scope, body)
	if !ok {
		return
	}
	if err := handler.repository.DisableWebhook(request.Context(), mutation, id, input.ReasonCode); err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func (handler *Handler) validateAPIKeyCreate(input apiKeyCreateRequest) (time.Time, []netip.Prefix, bool) {
	if !validUUID(input.ServiceAccountID) || len(input.Scopes) < 1 || len(input.Scopes) > 2 {
		return time.Time{}, nil, false
	}
	seen := map[string]struct{}{}
	for _, scope := range input.Scopes {
		if scope != "tenant.read" && scope != "message.read" {
			return time.Time{}, nil, false
		}
		if _, duplicate := seen[scope]; duplicate {
			return time.Time{}, nil, false
		}
		seen[scope] = struct{}{}
	}
	expiresAt, err := time.Parse(time.RFC3339, input.ExpiresAt)
	now := handler.clock.Now().UTC()
	if err != nil || !expiresAt.After(now) || expiresAt.After(now.Add(maximumCredentialTTL)) {
		return time.Time{}, nil, false
	}
	cidrs, valid := parseCIDRs(input.IPAllowlist, 64)
	return expiresAt.UTC(), cidrs, valid
}

func (handler *Handler) validateSMPPCreate(input smppCreateRequest) (SMPPCreateInput, bool) {
	if !validUUID(input.ServiceAccountID) || !validUUID(input.BrandID) ||
		!validSystemID(input.SystemID) || len(input.SenderHeaderIDs) < 1 || len(input.SenderHeaderIDs) > 32 ||
		input.MaxTPS < 1 || input.MaxTPS > 100000 || input.MaxBinds < 1 || input.MaxBinds > 100 ||
		input.MaxTPS < input.MaxBinds || input.WindowSize < 1 || input.WindowSize > 1000 {
		return SMPPCreateInput{}, false
	}
	classes := append([]string(nil), input.AllowedClasses...)
	if !validClasses(classes) {
		return SMPPCreateInput{}, false
	}
	headers := append([]string(nil), input.SenderHeaderIDs...)
	seenHeaders := map[string]struct{}{}
	for _, id := range headers {
		if !validUUID(id) {
			return SMPPCreateInput{}, false
		}
		if _, duplicate := seenHeaders[id]; duplicate {
			return SMPPCreateInput{}, false
		}
		seenHeaders[id] = struct{}{}
	}
	expiresAt, err := time.Parse(time.RFC3339, input.ExpiresAt)
	now := handler.clock.Now().UTC()
	if err != nil || !expiresAt.After(now) || expiresAt.After(now.Add(maximumCredentialTTL)) {
		return SMPPCreateInput{}, false
	}
	cidrs, valid := parseCIDRs(input.IPAllowlist, 32)
	if !valid {
		return SMPPCreateInput{}, false
	}
	return SMPPCreateInput{
		ServiceAccountID: input.ServiceAccountID, SystemID: input.SystemID,
		BrandID: input.BrandID, IPAllowlist: cidrs, AllowedClasses: classes,
		MaxTPS: input.MaxTPS, MaxBinds: input.MaxBinds, WindowSize: input.WindowSize,
		ExpiresAt: expiresAt.UTC(), SenderHeaderIDs: headers,
	}, true
}

func parseCIDRs(values []string, maximum int) ([]netip.Prefix, bool) {
	if len(values) < 1 || len(values) > maximum {
		return nil, false
	}
	result := make([]netip.Prefix, 0, len(values))
	seen := map[string]struct{}{}
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || !prefix.IsValid() || prefix.Bits() == 0 {
			return nil, false
		}
		prefix = prefix.Masked()
		encoded := prefix.String()
		if _, duplicate := seen[encoded]; duplicate {
			return nil, false
		}
		seen[encoded] = struct{}{}
		result = append(result, prefix)
	}
	return result, true
}

func validClasses(values []string) bool {
	if len(values) < 1 || len(values) > 3 {
		return false
	}
	seen := map[string]struct{}{}
	for _, value := range values {
		if value != "commercial" && value != "transactional" && value != "otp" {
			return false
		}
		if _, duplicate := seen[value]; duplicate {
			return false
		}
		seen[value] = struct{}{}
	}
	return true
}

func (handler *Handler) newPassword() ([]byte, error) {
	raw := make([]byte, 24)
	if _, err := io.ReadFull(handler.random, raw); err != nil {
		clear(raw)
		return nil, ErrUnavailable
	}
	encoded := make([]byte, base64.RawURLEncoding.EncodedLen(len(raw)))
	base64.RawURLEncoding.Encode(encoded, raw)
	clear(raw)
	return encoded, nil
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
	return platformpg.Scope{DeploymentID: handler.deploymentID, TenantID: tenantID,
		ActorID: authorization.Principal.SubjectID, RequestID: requestID}, true
}

func (handler *Handler) requireStepUp(writer http.ResponseWriter, request *http.Request, purpose string) bool {
	identity, ok := authhttp.IdentityFromContext(request.Context())
	if !ok || handler.stepUp.Authorize(request.Context(), identity, purpose) != nil {
		handler.writeError(writer, request, http.StatusForbidden, "step_up_required", false)
		return false
	}
	return true
}

func (handler *Handler) decodeJSON(writer http.ResponseWriter, request *http.Request, target any) ([]byte, bool) {
	mediaType, err := singleHeader(request.Header, "Content-Type", true)
	if err != nil || !strings.EqualFold(strings.TrimSpace(strings.Split(mediaType, ";")[0]), "application/json") {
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

func (handler *Handler) writeProjection(writer http.ResponseWriter, request *http.Request, payload json.RawMessage, err error) {
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	if len(payload) < 2 || len(payload) > 1<<20 || !json.Valid(payload) {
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
	case errors.Is(err, ErrNotFound):
		handler.writeError(writer, request, http.StatusNotFound, "not_found", false)
	case errors.Is(err, ErrConflict):
		handler.writeError(writer, request, http.StatusConflict, "idempotency_conflict", false)
	case errors.Is(err, ErrSecretAlreadyRevealed):
		handler.writeError(writer, request, http.StatusConflict, "secret_already_revealed", false)
	default:
		handler.writeError(writer, request, http.StatusServiceUnavailable, "service_unavailable", true)
	}
}

func (handler *Handler) writeJSON(writer http.ResponseWriter, request *http.Request, status int, value any) {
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

func validReason(value string) bool {
	if len(value) < 2 || len(value) > 63 || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for _, character := range value[1:] {
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '_' {
			return false
		}
	}
	return true
}

func validSystemID(value string) bool {
	if len(value) < 3 || len(value) > 16 {
		return false
	}
	for index, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') ||
			(index > 0 && (character == '.' || character == '_' || character == '-')) {
			continue
		}
		return false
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
