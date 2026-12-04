package phase5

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
	"strconv"
	"strings"
	"unicode"

	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	billingpg "github.com/kosmazlabs/smsforge/internal/billing/postgres"
	"github.com/kosmazlabs/smsforge/internal/controlapi/phase2"
	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
	reportingpg "github.com/kosmazlabs/smsforge/internal/reporting/postgres"
)

const defaultMaxJSONBytes = 1 << 20

var tenantRoutePatterns = []string{
	"GET /v1/wallet", "GET /v1/ledger", "GET /v1/pricing", "GET /v1/tax-rules", "GET /v1/packages",
	"GET /v1/payments", "POST /v1/payments", "GET /v1/payments/{payment_id}",
	"GET /v1/invoices", "GET /v1/invoices/{invoice_id}",
	"GET /v1/reports/{report_code}", "GET /v1/exports", "POST /v1/exports", "GET /v1/exports/{export_id}",
}

var adminRoutePatterns = []string{
	"GET /v1/admin/pricing", "POST /v1/admin/pricing",
	"GET /v1/admin/tax-rules", "POST /v1/admin/tax-rules",
	"GET /v1/admin/payments", "GET /v1/admin/invoices",
	"GET /v1/admin/settlements", "POST /v1/admin/settlements", "GET /v1/admin/settlements/{settlement_id}",
	"POST /v1/admin/settlements/{settlement_id}/differences/{difference_id}/decision",
}

func New(config Config) (*Handler, error) {
	if !validUUID(config.DeploymentID) || config.Authorizer == nil || config.Billing == nil ||
		config.Reporting == nil || config.Protector == nil || config.StepUp == nil || config.Idempotency == nil ||
		(config.Production && (!config.Idempotency.Durable() || config.Payment == nil)) {
		return nil, ErrInvalidConfig
	}
	if config.Principals == nil {
		config.Principals = phase2.PrincipalResolverFunc(phase2.IdentityPrincipal)
	}
	if config.Payment == nil {
		config.Payment = unavailablePayment{}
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
		billing: config.Billing, reporting: config.Reporting, protector: config.Protector, stepUp: config.StepUp,
		payment: config.Payment, idempotency: config.Idempotency, uuids: config.UUIDs,
		clock: config.Clock, maxJSONBytes: config.MaxJSONBytes, mux: http.NewServeMux(),
	}
	handler.register()
	handler.mux.HandleFunc("/", func(writer http.ResponseWriter, request *http.Request) {
		handler.writeError(writer, request, http.StatusNotFound, "not_found", false)
	})
	return handler, nil
}

func MountTenant(target *http.ServeMux, handler *Handler) error {
	if target == nil || handler == nil {
		return ErrInvalidConfig
	}
	for _, pattern := range tenantRoutePatterns {
		target.Handle(pattern, handler)
	}
	return nil
}

func MountAdmin(target *http.ServeMux, handler *Handler) error {
	if target == nil || handler == nil {
		return ErrInvalidConfig
	}
	for _, pattern := range adminRoutePatterns {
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
	handler.mux.HandleFunc("GET /v1/wallet", handler.getWallet)
	handler.mux.HandleFunc("GET /v1/ledger", handler.listLedger)
	handler.mux.HandleFunc("GET /v1/pricing", handler.getPricing)
	handler.mux.HandleFunc("GET /v1/tax-rules", handler.getTaxes)
	handler.mux.HandleFunc("GET /v1/packages", handler.getPackages)
	handler.mux.HandleFunc("GET /v1/payments", handler.listPayments)
	handler.mux.HandleFunc("POST /v1/payments", handler.startPayment)
	handler.mux.HandleFunc("GET /v1/payments/{payment_id}", handler.getPayment)
	handler.mux.HandleFunc("GET /v1/invoices", handler.listInvoices)
	handler.mux.HandleFunc("GET /v1/invoices/{invoice_id}", handler.getInvoice)
	handler.mux.HandleFunc("GET /v1/reports/{report_code}", handler.getReport)
	handler.mux.HandleFunc("GET /v1/exports", handler.listExports)
	handler.mux.HandleFunc("POST /v1/exports", handler.enqueueExport)
	handler.mux.HandleFunc("GET /v1/exports/{export_id}", handler.getExport)
	handler.mux.HandleFunc("GET /v1/admin/pricing", handler.getPricing)
	handler.mux.HandleFunc("POST /v1/admin/pricing", handler.createPriceList)
	handler.mux.HandleFunc("GET /v1/admin/tax-rules", handler.getTaxes)
	handler.mux.HandleFunc("POST /v1/admin/tax-rules", handler.createTaxRules)
	handler.mux.HandleFunc("GET /v1/admin/payments", handler.listPayments)
	handler.mux.HandleFunc("GET /v1/admin/invoices", handler.listInvoices)
	handler.mux.HandleFunc("GET /v1/admin/settlements", handler.listSettlements)
	handler.mux.HandleFunc("POST /v1/admin/settlements", handler.openSettlement)
	handler.mux.HandleFunc("GET /v1/admin/settlements/{settlement_id}", handler.getSettlement)
	handler.mux.HandleFunc("POST /v1/admin/settlements/{settlement_id}/differences/{difference_id}/decision", handler.resolveSettlement)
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
	return platformpg.Scope{DeploymentID: handler.deploymentID, TenantID: tenantID,
		ActorID: authorization.Principal.SubjectID, RequestID: request.Header.Get("X-Request-Id")}, true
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

func (handler *Handler) mutate(writer http.ResponseWriter, request *http.Request, scope platformpg.Scope, body []byte, operation string,
	fn func(string, [sha256.Size]byte) (phase2.StoredResponse, error)) {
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
	}, func() (phase2.StoredResponse, error) { return fn(key, hash) })
	if err != nil {
		switch {
		case errors.Is(err, phase2.ErrIdempotencyConflict):
			handler.writeError(writer, request, http.StatusConflict, "idempotency_conflict", false)
		case errors.Is(err, phase2.ErrIdempotencyCapacity):
			handler.writeError(writer, request, http.StatusServiceUnavailable, "idempotency_unavailable", true)
		case errors.Is(err, ErrProtectionFailed):
			handler.writeError(writer, request, http.StatusServiceUnavailable, "protection_unavailable", true)
		case errors.Is(err, ErrPaymentUnavailable):
			handler.writeError(writer, request, http.StatusServiceUnavailable, "payment_unavailable", true)
		default:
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
	return phase2.StoredResponse{Status: status, Header: http.Header{"Content-Type": {"application/json; charset=utf-8"}}, Body: append(body, '\n')}, nil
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
	case errors.Is(err, billingpg.ErrInvalidInput), errors.Is(err, billingpg.ErrInvalidCursor), errors.Is(err, reportingpg.ErrInvalidInput), errors.Is(err, reportingpg.ErrInvalidCursor):
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
	case errors.Is(err, billingpg.ErrNotFound), errors.Is(err, reportingpg.ErrNotFound):
		handler.writeError(writer, request, http.StatusNotFound, "not_found", false)
	case errors.Is(err, billingpg.ErrForbidden), errors.Is(err, reportingpg.ErrForbidden):
		handler.writeError(writer, request, http.StatusForbidden, "permission_denied", false)
	case errors.Is(err, billingpg.ErrConflict), errors.Is(err, reportingpg.ErrConflict):
		handler.writeError(writer, request, http.StatusConflict, "conflict", false)
	case errors.Is(err, billingpg.ErrInvalidState):
		handler.writeError(writer, request, http.StatusConflict, "invalid_state_transition", false)
	case errors.Is(err, billingpg.ErrReference):
		handler.writeError(writer, request, http.StatusUnprocessableEntity, "invalid_reference", false)
	case errors.Is(err, billingpg.ErrRetryable), errors.Is(err, reportingpg.ErrRetryable):
		handler.writeError(writer, request, http.StatusServiceUnavailable, "transaction_retry", true)
	default:
		handler.writeError(writer, request, http.StatusServiceUnavailable, "service_unavailable", true)
	}
}

func (handler *Handler) writeError(writer http.ResponseWriter, request *http.Request, status int, code string, retryable bool) {
	handler.writeBareError(writer, request.Header.Get("X-Request-Id"), status, code, retryable)
}
func (handler *Handler) writeBareError(writer http.ResponseWriter, requestID string, status int, code string, retryable bool) {
	setHeaders(writer.Header(), requestID)
	writer.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
	writer.WriteHeader(status)
	var envelope errorEnvelope
	envelope.Error.Code, envelope.Error.Message = code, "request could not be completed"
	envelope.Error.RequestID, envelope.Error.Retryable, envelope.Error.Details = requestID, retryable, map[string]any{}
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
	if len(values) != 1 || strings.TrimSpace(values[0]) != values[0] || values[0] == "" || strings.ContainsAny(values[0], "\r\n\x00") {
		return "", ErrInvalidRequest
	}
	return values[0], nil
}
func parsePage(request *http.Request, allowedExtra ...string) (int, string, bool) {
	values, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil {
		return 0, "", false
	}
	allowed := map[string]bool{"limit": true, "cursor": true}
	for _, key := range allowedExtra {
		allowed[key] = true
	}
	for key, entries := range values {
		if !allowed[key] || len(entries) != 1 || entries[0] == "" {
			return 0, "", false
		}
	}
	limit := 0
	if raw := values.Get("limit"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 200 {
			return 0, "", false
		}
		limit = value
	}
	return limit, values.Get("cursor"), true
}
func (cryptoUUIDGenerator) New() (string, error) {
	var raw [16]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "", err
	}
	raw[6], raw[8] = (raw[6]&0x0f)|0x40, (raw[8]&0x3f)|0x80
	encoded := hex.EncodeToString(raw[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:], nil
}

type cryptoUUIDGenerator struct{}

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
func validIdempotencyKey(value string) bool {
	if len(value) < 16 || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') || (character >= '0' && character <= '9') || strings.ContainsRune("._:-", character) {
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
