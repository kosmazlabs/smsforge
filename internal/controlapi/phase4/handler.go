package phase4

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	campaignpg "github.com/kosmazlabs/smsforge/internal/campaign/postgres"
	compliancepg "github.com/kosmazlabs/smsforge/internal/compliance/postgres"
	"github.com/kosmazlabs/smsforge/internal/controlapi/phase2"
	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const defaultMaxJSONBytes = 1 << 20

var reasonPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{1,62}$`)

var tenantRoutePatterns = []string{
	"GET /v1/templates", "POST /v1/templates",
	"GET /v1/templates/{template_id}",
	"POST /v1/templates/{template_id}/versions",
	"POST /v1/templates/{template_id}/versions/{version_id}/submit-review",
	"POST /v1/templates/{template_id}/versions/{version_id}/decision",
	"GET /v1/segments", "POST /v1/segments",
	"GET /v1/segments/{segment_id}",
	"POST /v1/segments/{segment_id}/versions",
	"POST /v1/segments/{segment_id}/estimate",
	"GET /v1/campaigns", "POST /v1/campaigns",
	"GET /v1/campaigns/{campaign_id}",
	"GET /v1/campaigns/{campaign_id}/snapshot",
	"POST /v1/campaigns/{campaign_id}/snapshot/finalize",
	"GET /v1/campaigns/{campaign_id}/snapshot/expansions",
	"POST /v1/campaigns/{campaign_id}/snapshot/expansions",
	"POST /v1/campaigns/{campaign_id}/snapshot/expansions/{expansion_id}/cancel",
	"POST /v1/campaigns/{campaign_id}/submit-review",
	"POST /v1/campaigns/{campaign_id}/approve",
	"POST /v1/campaigns/{campaign_id}/reject",
	"POST /v1/campaigns/{campaign_id}/schedule",
	"POST /v1/campaigns/{campaign_id}/pause",
	"POST /v1/campaigns/{campaign_id}/resume",
	"POST /v1/campaigns/{campaign_id}/cancel",
	"POST /v1/campaigns/{campaign_id}/test-send",
	"POST /v1/consents/lookup",
	"POST /v1/consents",
}

func New(config Config) (*Handler, error) {
	if !validUUID(config.DeploymentID) || config.Authorizer == nil || config.Repository == nil ||
		config.Consents == nil || config.Protector == nil || config.StepUp == nil ||
		config.Idempotency == nil || (config.Production && !config.Idempotency.Durable()) {
		return nil, ErrInvalidConfig
	}
	if config.Principals == nil {
		config.Principals = phase2.PrincipalResolverFunc(phase2.IdentityPrincipal)
	}
	if config.TestSender == nil {
		config.TestSender = unavailableTestSender{}
	}
	if config.Snapshots == nil {
		config.Snapshots = unavailableSnapshotFinalizer{}
	}
	if config.UUIDs == nil {
		config.UUIDs = cryptoUUIDGenerator{}
	}
	if config.Clock == nil {
		config.Clock = systemClock{}
	}
	if config.MaxJSONBytes == 0 {
		config.MaxJSONBytes = defaultMaxJSONBytes
	}
	if config.MaxJSONBytes < 1024 || config.MaxJSONBytes > 4<<20 {
		return nil, ErrInvalidConfig
	}
	handler := &Handler{
		deploymentID: config.DeploymentID, authorizer: config.Authorizer, principals: config.Principals,
		repository: config.Repository, consents: config.Consents, protector: config.Protector,
		stepUp: config.StepUp, testSender: config.TestSender, snapshots: config.Snapshots,
		idempotency: config.Idempotency,
		uuids:       config.UUIDs, clock: config.Clock, maxJSONBytes: config.MaxJSONBytes,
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
	for _, pattern := range tenantRoutePatterns {
		target.Handle(pattern, handler)
	}
	return nil
}

func (handler *Handler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	requestID := request.Header.Get("X-Request-Id")
	if !validUUID(requestID) {
		var err error
		requestID, err = handler.uuids.New()
		if err != nil || !validUUID(requestID) {
			handler.writeBareError(writer, "", http.StatusServiceUnavailable, "service_unavailable", true)
			return
		}
		request.Header.Set("X-Request-Id", requestID)
	}
	setHeaders(writer.Header(), requestID)
	handler.mux.ServeHTTP(writer, request)
}

func (handler *Handler) register() {
	handler.mux.HandleFunc("GET /v1/templates", handler.listTemplates)
	handler.mux.HandleFunc("POST /v1/templates", handler.createTemplate)
	handler.mux.HandleFunc("GET /v1/templates/{template_id}", handler.getTemplate)
	handler.mux.HandleFunc("POST /v1/templates/{template_id}/versions", handler.addTemplateVersion)
	handler.mux.HandleFunc("POST /v1/templates/{template_id}/versions/{version_id}/submit-review", handler.submitTemplateReview)
	handler.mux.HandleFunc("POST /v1/templates/{template_id}/versions/{version_id}/decision", handler.decideTemplate)
	handler.mux.HandleFunc("GET /v1/segments", handler.listSegments)
	handler.mux.HandleFunc("POST /v1/segments", handler.createSegment)
	handler.mux.HandleFunc("GET /v1/segments/{segment_id}", handler.getSegment)
	handler.mux.HandleFunc("POST /v1/segments/{segment_id}/versions", handler.addSegmentVersion)
	handler.mux.HandleFunc("POST /v1/segments/{segment_id}/estimate", handler.estimateSegment)
	handler.mux.HandleFunc("GET /v1/campaigns", handler.listCampaigns)
	handler.mux.HandleFunc("POST /v1/campaigns", handler.createCampaign)
	handler.mux.HandleFunc("GET /v1/campaigns/{campaign_id}", handler.getCampaign)
	handler.mux.HandleFunc("GET /v1/campaigns/{campaign_id}/snapshot", handler.getCampaignSnapshot)
	handler.mux.HandleFunc("POST /v1/campaigns/{campaign_id}/snapshot/finalize", handler.finalizeCampaignSnapshot)
	handler.mux.HandleFunc("GET /v1/campaigns/{campaign_id}/snapshot/expansions", handler.getCampaignSnapshotExpansion)
	handler.mux.HandleFunc("POST /v1/campaigns/{campaign_id}/snapshot/expansions", handler.enqueueCampaignSnapshotExpansion)
	handler.mux.HandleFunc("POST /v1/campaigns/{campaign_id}/snapshot/expansions/{expansion_id}/cancel", handler.cancelCampaignSnapshotExpansion)
	handler.mux.HandleFunc("POST /v1/campaigns/{campaign_id}/submit-review", handler.submitCampaignReview)
	handler.mux.HandleFunc("POST /v1/campaigns/{campaign_id}/approve", handler.approveCampaign)
	handler.mux.HandleFunc("POST /v1/campaigns/{campaign_id}/reject", handler.rejectCampaign)
	handler.mux.HandleFunc("POST /v1/campaigns/{campaign_id}/schedule", handler.scheduleCampaign)
	handler.mux.HandleFunc("POST /v1/campaigns/{campaign_id}/pause", handler.pauseCampaign)
	handler.mux.HandleFunc("POST /v1/campaigns/{campaign_id}/resume", handler.resumeCampaign)
	handler.mux.HandleFunc("POST /v1/campaigns/{campaign_id}/cancel", handler.cancelCampaign)
	handler.mux.HandleFunc("POST /v1/campaigns/{campaign_id}/test-send", handler.testSendCampaign)
	handler.mux.HandleFunc("POST /v1/consents/lookup", handler.getConsent)
	handler.mux.HandleFunc("POST /v1/consents", handler.applyRET)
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
	return platformpg.Scope{
		DeploymentID: handler.deploymentID, TenantID: tenantID,
		ActorID: authorization.Principal.SubjectID, RequestID: request.Header.Get("X-Request-Id"),
	}, true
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

func (handler *Handler) mutate(
	writer http.ResponseWriter,
	request *http.Request,
	scope platformpg.Scope,
	body []byte,
	operation string,
	fn func() (phase2.StoredResponse, error),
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
	var hash [sha256.Size]byte
	copy(hash[:], digest.Sum(nil))
	response, replayed, err := handler.idempotency.Execute(request.Context(), phase2.IdempotencyRequest{
		DeploymentID: scope.DeploymentID, TenantID: scope.TenantID, ActorID: scope.ActorID,
		Operation: operation, Key: key, RequestHash: hash,
	}, fn)
	if err != nil {
		if errors.Is(err, phase2.ErrIdempotencyConflict) {
			handler.writeError(writer, request, http.StatusConflict, "idempotency_conflict", false)
		} else if errors.Is(err, phase2.ErrIdempotencyCapacity) {
			handler.writeError(writer, request, http.StatusServiceUnavailable, "idempotency_unavailable", true)
		} else if errors.Is(err, ErrProtectionFailed) {
			handler.writeError(writer, request, http.StatusServiceUnavailable, "protection_unavailable", true)
		} else if errors.Is(err, ErrTestSenderUnavailable) {
			handler.writeError(writer, request, http.StatusServiceUnavailable, "test_send_unavailable", true)
		} else if errors.Is(err, ErrSnapshotUnavailable) {
			handler.writeError(writer, request, http.StatusServiceUnavailable, "snapshot_unavailable", true)
		} else {
			handler.writeRepositoryError(writer, request, err)
		}
		return
	}
	if replayed {
		response.Header.Set("Idempotency-Replayed", "true")
	}
	writeStoredResponse(writer, response)
}

func marshalResponse(status int, value any) (phase2.StoredResponse, error) {
	body, err := json.Marshal(value)
	if err != nil {
		return phase2.StoredResponse{}, err
	}
	return phase2.StoredResponse{
		Status: status, Header: http.Header{"Content-Type": {"application/json; charset=utf-8"}},
		Body: append(body, '\n'),
	}, nil
}

func writeStoredResponse(writer http.ResponseWriter, response phase2.StoredResponse) {
	for name, values := range response.Header {
		for _, value := range values {
			writer.Header().Add(name, value)
		}
	}
	writer.WriteHeader(response.Status)
	_, _ = writer.Write(response.Body)
}

func (handler *Handler) writeRepositoryError(writer http.ResponseWriter, request *http.Request, err error) {
	switch {
	case errors.Is(err, campaignpg.ErrInvalidInput), errors.Is(err, compliancepg.ErrInvalidInput):
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
	case errors.Is(err, campaignpg.ErrNotFound), errors.Is(err, compliancepg.ErrNotFound):
		handler.writeError(writer, request, http.StatusNotFound, "not_found", false)
	case errors.Is(err, campaignpg.ErrForbidden), errors.Is(err, compliancepg.ErrForbidden):
		handler.writeError(writer, request, http.StatusForbidden, "permission_denied", false)
	case errors.Is(err, campaignpg.ErrConflict), errors.Is(err, compliancepg.ErrConflict):
		handler.writeError(writer, request, http.StatusConflict, "conflict", false)
	case errors.Is(err, campaignpg.ErrInvalidState), errors.Is(err, compliancepg.ErrInvalidState):
		handler.writeError(writer, request, http.StatusConflict, "invalid_state_transition", false)
	case errors.Is(err, campaignpg.ErrReference):
		handler.writeError(writer, request, http.StatusUnprocessableEntity, "invalid_reference", false)
	case errors.Is(err, campaignpg.ErrUnsupported):
		handler.writeError(writer, request, http.StatusNotImplemented, "operation_unavailable", false)
	case errors.Is(err, campaignpg.ErrRetryable), errors.Is(err, compliancepg.ErrRetryable):
		handler.writeError(writer, request, http.StatusServiceUnavailable, "transaction_retry", true)
	default:
		handler.writeError(writer, request, http.StatusServiceUnavailable, "service_unavailable", true)
	}
}

func (handler *Handler) writeError(writer http.ResponseWriter, request *http.Request, status int, code string, retryable bool) {
	requestID := request.Header.Get("X-Request-Id")
	handler.writeBareError(writer, requestID, status, code, retryable)
}

func (handler *Handler) writeBareError(writer http.ResponseWriter, requestID string, status int, code string, retryable bool) {
	setHeaders(writer.Header(), requestID)
	writer.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
	writer.WriteHeader(status)
	var envelope errorEnvelope
	envelope.Error.Code, envelope.Error.Message = code, "request could not be completed"
	envelope.Error.RequestID, envelope.Error.Retryable = requestID, retryable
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
	if len(values) != 1 || strings.TrimSpace(values[0]) != values[0] || values[0] == "" ||
		strings.ContainsAny(values[0], "\r\n\x00") {
		return "", ErrInvalidRequest
	}
	return values[0], nil
}

func pageRequest(request *http.Request, extraKeys ...string) (campaignpg.PageRequest, bool) {
	values, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil || len(values["limit"]) > 1 || len(values["cursor"]) > 1 {
		return campaignpg.PageRequest{}, false
	}
	allowed := map[string]bool{"limit": true, "cursor": true}
	for _, key := range extraKeys {
		allowed[key] = true
	}
	for key, entries := range values {
		if !allowed[key] || len(entries) != 1 || entries[0] == "" {
			return campaignpg.PageRequest{}, false
		}
	}
	if cursors, present := values["cursor"]; present && (len(cursors) != 1 || cursors[0] == "") {
		return campaignpg.PageRequest{}, false
	}
	limit := 0
	if raw := values.Get("limit"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > campaignpg.MaxPageSize {
			return campaignpg.PageRequest{}, false
		}
		limit = value
	}
	return campaignpg.PageRequest{Limit: limit, Cursor: values.Get("cursor")}, true
}

func (cryptoUUIDGenerator) New() (string, error) {
	var raw [16]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "", err
	}
	raw[6], raw[8] = (raw[6]&0x0f)|0x40, (raw[8]&0x3f)|0x80
	encoded := hex.EncodeToString(raw[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" +
		encoded[16:20] + "-" + encoded[20:], nil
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

func validIdempotencyKey(key string) bool {
	if len(key) < 16 || len(key) > 128 {
		return false
	}
	for _, character := range key {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("._:-", character) {
			continue
		}
		return false
	}
	return true
}

func hasControl(value string) bool {
	for _, character := range value {
		if unicode.IsControl(character) {
			return true
		}
	}
	return false
}

func newIDs(generator phase2.UUIDGenerator, count int) ([]string, error) {
	values := make([]string, count)
	for index := range values {
		value, err := generator.New()
		if err != nil || !validUUID(value) {
			return nil, ErrInvalidRequest
		}
		values[index] = value
	}
	return values, nil
}
