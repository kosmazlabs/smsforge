package integrationgateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/platform/telemetry"
)

const (
	headerTenantID       = "X-Tenant-ID"
	headerRequestID      = "X-Request-ID"
	headerIdempotencyKey = "Idempotency-Key"
	headerScenario       = "X-Integration-Scenario"
	headerAdapter        = "X-Integration-Adapter"
	maximumHeaderBytes   = 4096
	maximumHeadersBytes  = 16 * 1024
)

const (
	codeUnauthorized     = "unauthorized"
	codeRequestTooLarge  = "request_too_large"
	codeHeadersTooLarge  = "request_headers_too_large"
	codeScenarioMismatch = "fixture_scenario_mismatch"
	codeGatewayClosed    = "gateway_unavailable"
)

var ErrInvalidHandler = errors.New("integration gateway: invalid HTTP handler")

type HandlerConfig struct {
	Adapters         adapterSet
	RequestTimeout   time.Duration
	MaximumBodyBytes int64
	MaximumInFlight  int
	FakeScenarios    map[Integration]string
	LiveIntegrations map[Integration]bool
	Authorizer       TenantAuthorizer
	State            *runtimeState
}

type operation struct {
	integration Integration
	sideEffect  bool
	invoke      func(context.Context, requestIdentity, []byte) (any, error)
}

type requestIdentity struct {
	tenantID       string
	requestID      string
	idempotencyKey string
}

type Handler struct {
	routes             map[string]operation
	requestTimeout     time.Duration
	maximumBodyBytes   int64
	semaphore          chan struct{}
	fakeScenarios      map[Integration]string
	live               map[Integration]bool
	authorizer         TenantAuthorizer
	state              *runtimeState
	observeIntegration func(context.Context, string, string)
}

func NewHandler(config HandlerConfig) (*Handler, error) {
	if config.RequestTimeout <= 0 || config.RequestTimeout > 10*time.Second ||
		config.MaximumBodyBytes < 1024 || config.MaximumBodyBytes > 1024*1024 ||
		config.MaximumInFlight < 1 || config.MaximumInFlight > 1024 || config.State == nil ||
		!completeAdapterSet(config.Adapters) {
		return nil, ErrInvalidHandler
	}
	fakeScenarios := make(map[Integration]string, len(config.FakeScenarios))
	for integration, scenario := range config.FakeScenarios {
		if !knownIntegration(integration) || !safeToken(scenario, 96) {
			return nil, ErrInvalidHandler
		}
		fakeScenarios[integration] = scenario
	}
	live := make(map[Integration]bool, len(config.LiveIntegrations))
	for integration, enabled := range config.LiveIntegrations {
		if !knownIntegration(integration) || !enabled || fakeScenarios[integration] != "" {
			return nil, ErrInvalidHandler
		}
		live[integration] = true
	}
	if len(live) > 0 && config.Authorizer == nil {
		return nil, ErrInvalidHandler
	}
	handler := &Handler{
		requestTimeout: config.RequestTimeout, maximumBodyBytes: config.MaximumBodyBytes,
		semaphore: make(chan struct{}, config.MaximumInFlight), fakeScenarios: fakeScenarios,
		live: live, authorizer: config.Authorizer, state: config.State,
		observeIntegration: telemetry.RecordIntegrationRequest,
	}
	handler.routes = operations(config.Adapters)
	if len(handler.routes) != 17 {
		return nil, ErrInvalidHandler
	}
	return handler, nil
}

func (handler *Handler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	setSensitiveHeaders(writer.Header(), "")
	if handler == nil || handler.state == nil || handler.observeIntegration == nil ||
		handler.state.closed.Load() || request == nil {
		writeProtocolError(writer, http.StatusServiceUnavailable, "", codeGatewayClosed, core.ErrorTransient, true, false, false, 0)
		return
	}
	if !boundedHeaders(request.Header) {
		writeProtocolError(writer, http.StatusRequestHeaderFieldsTooLarge, "", codeHeadersTooLarge, core.ErrorValidation, false, false, false, 0)
		return
	}
	current, exists := handler.routes[request.URL.Path]
	if !exists || request.URL.RawQuery != "" || request.URL.Fragment != "" {
		writeProtocolError(writer, http.StatusNotFound, "", core.CodeInvalidRequest, core.ErrorValidation, false, false, false, 0)
		return
	}
	if request.Method != http.MethodPost {
		writer.Header().Set("Allow", http.MethodPost)
		writeProtocolError(writer, http.StatusMethodNotAllowed, "", core.CodeInvalidRequest, core.ErrorValidation, false, false, false, 0)
		return
	}
	contentTypes := request.Header.Values("Content-Type")
	if len(contentTypes) != 1 || !jsonContentType(contentTypes[0]) || request.Header.Get("Content-Encoding") != "" {
		writeProtocolError(writer, http.StatusUnsupportedMediaType, "", core.CodeInvalidRequest, core.ErrorValidation, false, false, false, 0)
		return
	}
	tenantID, tenantOK := singleHeader(request.Header, headerTenantID, 64)
	requestID, requestOK := singleHeader(request.Header, headerRequestID, 64)
	idempotencyKey, idempotencyOK := optionalSingleHeader(request.Header, headerIdempotencyKey, 200)
	if !tenantOK || !requestOK || !validUUID(tenantID) || !validUUID(requestID) ||
		(current.sideEffect && (!idempotencyOK || idempotencyKey == "")) || (!current.sideEffect && !idempotencyOK) {
		writeProtocolError(writer, http.StatusBadRequest, "", core.CodeInvalidRequest, core.ErrorValidation, false, false, false, 0)
		return
	}
	setSensitiveHeaders(writer.Header(), requestID)
	configuredScenario := handler.fakeScenarios[current.integration]
	assertedScenario, scenarioHeaderOK := optionalSingleHeader(request.Header, headerScenario, 96)
	if !scenarioHeaderOK || (assertedScenario != "" && (configuredScenario == "" || assertedScenario != configuredScenario)) {
		writeProtocolError(writer, http.StatusConflict, requestID, codeScenarioMismatch, core.ErrorConflict, false, false, false, 0)
		return
	}
	if configuredScenario != "" {
		writer.Header().Set(headerAdapter, string(current.integration))
		writer.Header().Set(headerScenario, configuredScenario)
	}

	callContext, cancel := context.WithTimeout(request.Context(), handler.requestTimeout)
	defer cancel()
	if handler.live[current.integration] {
		credential, ok := authorizationCredential(request.Header)
		if !ok || handler.authorizer == nil {
			zeroBytes(credential)
			writeProtocolError(writer, http.StatusUnauthorized, requestID, codeUnauthorized, core.ErrorSecurity, false, false, false, 0)
			return
		}
		err := handler.authorizer.Authorize(callContext, tenantID, credential)
		zeroBytes(credential)
		if err != nil {
			writeProtocolError(writer, http.StatusForbidden, requestID, codeUnauthorized, core.ErrorSecurity, false, false, false, 0)
			return
		}
	}
	body, err := readBoundedBody(request.Body, handler.maximumBodyBytes)
	if err != nil {
		status, code := http.StatusBadRequest, core.CodeInvalidRequest
		if errors.Is(err, errRequestTooLarge) {
			status, code = http.StatusRequestEntityTooLarge, codeRequestTooLarge
		}
		writeProtocolError(writer, status, requestID, code, core.ErrorValidation, false, false, false, 0)
		return
	}
	select {
	case handler.semaphore <- struct{}{}:
	default:
		writeProtocolError(writer, http.StatusTooManyRequests, requestID, core.CodeRateLimited, core.ErrorRateLimit, true, false, false, time.Second)
		return
	}

	result := make(chan invocationResult, 1)
	identity := requestIdentity{tenantID: tenantID, requestID: requestID, idempotencyKey: idempotencyKey}
	var observation sync.Once
	observe := func(outcome string) {
		observation.Do(func() {
			// Observation must survive request cancellation and accepts no request
			// metadata. Site identity is attached by the process OTel resource.
			handler.observeIntegration(context.Background(), string(current.integration), outcome)
		})
	}
	go func() {
		defer func() {
			<-handler.semaphore
			if recover() != nil {
				observe("failure")
				result <- invocationResult{err: core.NewAdapterError(core.CodeMalformedResponse, core.ErrorMalformed)}
			}
		}()
		value, callErr := current.invoke(callContext, identity, body)
		observe(integrationObservationResult(callErr))
		result <- invocationResult{value: value, err: callErr}
	}()
	select {
	case completed := <-result:
		writeInvocationResult(writer, requestID, completed.value, completed.err)
	case <-callContext.Done():
		observe("failure")
		writeProtocolError(writer, http.StatusGatewayTimeout, requestID, core.CodeTimeout, core.ErrorTimeout, true, false, false, 0)
	}
}

func integrationObservationResult(err error) string {
	if err == nil {
		return "success"
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return "failure"
	}
	var adapterError *core.AdapterError
	if !errors.As(err, &adapterError) || adapterError == nil {
		return "failure"
	}
	switch adapterError.Kind {
	case core.ErrorValidation, core.ErrorConflict, core.ErrorPermanent:
		return "rejected"
	default:
		return "failure"
	}
}

func boundedHeaders(header http.Header) bool {
	total := 0
	for name, values := range header {
		total += len(name)
		for _, value := range values {
			total += len(value)
			if total > maximumHeadersBytes {
				return false
			}
		}
	}
	return true
}

type invocationResult struct {
	value any
	err   error
}

var errRequestTooLarge = errors.New("integration gateway: request body too large")

func readBoundedBody(body io.ReadCloser, maximum int64) ([]byte, error) {
	if body == nil || maximum < 1 {
		return nil, core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
	}
	defer body.Close()
	raw, err := io.ReadAll(io.LimitReader(body, maximum+1))
	if err != nil {
		return nil, core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
	}
	if int64(len(raw)) > maximum {
		return nil, errRequestTooLarge
	}
	if len(raw) < 2 {
		return nil, core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
	}
	return raw, nil
}

func jsonContentType(raw string) bool {
	mediaType, parameters, err := mime.ParseMediaType(raw)
	if err != nil || mediaType != "application/json" {
		return false
	}
	for key, value := range parameters {
		if strings.ToLower(key) != "charset" || !strings.EqualFold(value, "utf-8") {
			return false
		}
	}
	return true
}

func singleHeader(header http.Header, name string, maximum int) (string, bool) {
	values := header.Values(name)
	if len(values) != 1 || !safeToken(values[0], maximum) {
		return "", false
	}
	return values[0], true
}

func optionalSingleHeader(header http.Header, name string, maximum int) (string, bool) {
	values := header.Values(name)
	if len(values) == 0 {
		return "", true
	}
	if len(values) != 1 || !safeToken(values[0], maximum) {
		return "", false
	}
	return values[0], true
}

func authorizationCredential(header http.Header) ([]byte, bool) {
	values := header.Values("Authorization")
	if len(values) != 1 || len(values[0]) < len("Bearer ")+1 || len(values[0]) > maximumHeaderBytes ||
		!strings.HasPrefix(values[0], "Bearer ") || strings.ContainsAny(values[0], "\x00\r\n") {
		return nil, false
	}
	credential := []byte(strings.TrimPrefix(values[0], "Bearer "))
	if len(credential) == 0 {
		return nil, false
	}
	return credential, true
}

func zeroBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

func completeAdapterSet(adapters adapterSet) bool {
	return nonNil(adapters.iys) && nonNil(adapters.kep) && nonNil(adapters.esign) &&
		nonNil(adapters.payment) && nonNil(adapters.invoice) && nonNil(adapters.registry)
}

func knownIntegration(integration Integration) bool {
	for _, known := range AllIntegrations() {
		if integration == known {
			return true
		}
	}
	return false
}

func validUUID(input string) bool {
	if len(input) != 36 || input[8] != '-' || input[13] != '-' || input[18] != '-' || input[23] != '-' {
		return false
	}
	for index, character := range input {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return input[14] >= '1' && input[14] <= '8' && strings.ContainsRune("89ab", rune(input[19]))
}

type responseEnvelope struct {
	Outcome   string             `json:"outcome"`
	RequestID string             `json:"request_id,omitempty"`
	Data      any                `json:"data,omitempty"`
	Error     *responseErrorWire `json:"error,omitempty"`
}

type responseErrorWire struct {
	Code         string         `json:"code"`
	Kind         core.ErrorKind `json:"kind"`
	Retryable    bool           `json:"retryable"`
	Ambiguous    bool           `json:"ambiguous"`
	Committed    bool           `json:"committed"`
	RetryAfterMS int64          `json:"retry_after_ms,omitempty"`
}

func writeInvocationResult(writer http.ResponseWriter, requestID string, value any, err error) {
	adapterError := canonicalAdapterError(err)
	if adapterError == nil && err != nil {
		adapterError = core.NewAdapterError(core.CodeTemporaryUnavailable, core.ErrorTransient)
		adapterError.Retryable = true
	}
	if adapterError == nil {
		data, ok := toWireData(value)
		if !ok {
			writeProtocolError(writer, http.StatusBadGateway, requestID, core.CodeMalformedResponse, core.ErrorMalformed, false, false, false, 0)
			return
		}
		writeEnvelope(writer, http.StatusOK, responseEnvelope{Outcome: "succeeded", RequestID: requestID, Data: data})
		return
	}
	status := adapterHTTPStatus(adapterError)
	var data any
	if value != nil && !reflect.ValueOf(value).IsZero() {
		if mapped, ok := toWireData(value); ok {
			data = mapped
		}
	}
	outcome := "failed"
	if adapterError.Ambiguous || adapterError.Committed {
		status, outcome = http.StatusAccepted, "unknown"
	}
	setRetryAfter(writer.Header(), adapterError.RetryAfter)
	writeEnvelope(writer, status, responseEnvelope{
		Outcome: outcome, RequestID: requestID, Data: data,
		Error: &responseErrorWire{Code: adapterError.Code, Kind: adapterError.Kind,
			Retryable: adapterError.Retryable, Ambiguous: adapterError.Ambiguous,
			Committed: adapterError.Committed, RetryAfterMS: adapterError.RetryAfter.Milliseconds()},
	})
}

func writeProtocolError(writer http.ResponseWriter, status int, requestID, code string, kind core.ErrorKind, retryable, ambiguous, committed bool, retryAfter time.Duration) {
	setRetryAfter(writer.Header(), retryAfter)
	writeEnvelope(writer, status, responseEnvelope{Outcome: "failed", RequestID: requestID,
		Error: &responseErrorWire{Code: code, Kind: kind, Retryable: retryable,
			Ambiguous: ambiguous, Committed: committed, RetryAfterMS: retryAfter.Milliseconds()}})
}

func canonicalAdapterError(err error) *core.AdapterError {
	if err == nil {
		return nil
	}
	var adapterError *core.AdapterError
	if !errors.As(err, &adapterError) || adapterError == nil || !canonicalCode(adapterError.Code) || !knownErrorKind(adapterError.Kind) {
		return nil
	}
	result := adapterError.Clone()
	if result.RetryAfter < 0 || result.RetryAfter > time.Minute {
		result.RetryAfter = 0
	}
	return result
}

func canonicalCode(code string) bool {
	if len(code) < 1 || len(code) > 64 {
		return false
	}
	for _, character := range code {
		if !((character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '_') {
			return false
		}
	}
	return true
}

func knownErrorKind(kind core.ErrorKind) bool {
	switch kind {
	case core.ErrorValidation, core.ErrorConflict, core.ErrorTimeout, core.ErrorRateLimit,
		core.ErrorTransient, core.ErrorPermanent, core.ErrorMalformed, core.ErrorSecurity, core.ErrorAmbiguous:
		return true
	default:
		return false
	}
}

func adapterHTTPStatus(adapterError *core.AdapterError) int {
	switch adapterError.Kind {
	case core.ErrorValidation:
		return http.StatusBadRequest
	case core.ErrorConflict:
		return http.StatusConflict
	case core.ErrorTimeout:
		return http.StatusGatewayTimeout
	case core.ErrorRateLimit:
		return http.StatusTooManyRequests
	case core.ErrorTransient:
		return http.StatusServiceUnavailable
	case core.ErrorPermanent:
		return http.StatusUnprocessableEntity
	case core.ErrorMalformed:
		return http.StatusBadGateway
	case core.ErrorSecurity:
		return http.StatusForbidden
	case core.ErrorAmbiguous:
		return http.StatusAccepted
	default:
		return http.StatusBadGateway
	}
}

func setRetryAfter(header http.Header, duration time.Duration) {
	if duration <= 0 {
		return
	}
	seconds := int64((duration + time.Second - 1) / time.Second)
	header.Set("Retry-After", strconv.FormatInt(seconds, 10))
}

func setSensitiveHeaders(header http.Header, requestID string) {
	header.Set("Cache-Control", "no-store")
	header.Set("Pragma", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
	if requestID != "" {
		header.Set(headerRequestID, requestID)
	}
}

func writeEnvelope(writer http.ResponseWriter, status int, envelope responseEnvelope) {
	payload, err := json.Marshal(envelope)
	if err != nil || len(payload) > maximumResponseBytes {
		status = http.StatusInternalServerError
		payload = []byte(`{"outcome":"failed","error":{"code":"malformed_integration_response","kind":"malformed_response","retryable":false,"ambiguous":false,"committed":false}}`)
	}
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	writer.WriteHeader(status)
	_, _ = writer.Write(payload)
}
