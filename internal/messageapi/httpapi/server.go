// Package httpapi exposes the authenticated REST message boundary. It accepts
// only closed, contract-defined operations and delegates all durable work to
// application/repository ports.
package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	messagequery "github.com/kosmazlabs/smsforge/internal/messageapi/postgres"
	messagehttp "github.com/kosmazlabs/smsforge/internal/messaging/httpapi"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const maxJSONBytes = 1 << 20

var (
	ErrInvalidConfig  = errors.New("message api http: invalid configuration")
	ErrStepUpRequired = errors.New("message api http: step-up authorization required")
)

type Previewer interface {
	Preview(context.Context, worker.SubmitCommand) (worker.PreviewResponse, error)
}

type QueryRepository interface {
	ListMessages(context.Context, platformpostgres.Scope, messagequery.PageRequest) (messagequery.MessagePage, error)
	GetMessage(context.Context, platformpostgres.Scope, string) (messagequery.Message, error)
	ListEvents(context.Context, platformpostgres.Scope, string, messagequery.PageRequest) (messagequery.EventPage, error)
	GetBatch(context.Context, platformpostgres.Scope, string) (messagequery.Batch, error)
}

// StepUpAuthorizer verifies current e-sign/MFA evidence for user principals.
// API keys have already passed their stored, expiring send authorization in the
// authenticator, but the port still receives the identity for explicit policy.
type StepUpAuthorizer interface {
	Authorize(context.Context, authhttp.Identity, string) error
}

type Config struct {
	DeploymentID string
	Auth         *authhttp.Handler
	Submitter    submitter
	Previewer    Previewer
	Queries      QueryRepository
	StepUp       StepUpAuthorizer
	OTP          OTPService
	RemoteIP     authhttp.RemoteIPResolver
}

// worker.Submitter is intentionally mirrored here by structural typing. Keep
// the local adapter so external transports can reuse worker.Service directly.
type submitter interface {
	Submit(context.Context, worker.SubmitCommand) (worker.Response, bool, error)
}

type Server struct {
	deploymentID string
	previewer    Previewer
	queries      QueryRepository
	stepUp       StepUpAuthorizer
	otp          OTPService
	remoteIP     authhttp.RemoteIPResolver
	mux          *http.ServeMux
}

func New(config Config) (*Server, error) {
	if !validUUID(config.DeploymentID) || config.Auth == nil || config.Submitter == nil ||
		config.Previewer == nil || config.Queries == nil || config.StepUp == nil {
		return nil, ErrInvalidConfig
	}
	if config.OTP == nil {
		config.OTP = unavailableOTPService{}
	}
	if config.RemoteIP == nil {
		config.RemoteIP = authhttp.DirectRemoteIPResolver{}
	}
	submitHandler, err := messagehttp.NewHandler(config.DeploymentID, config.Submitter)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	server := &Server{
		deploymentID: config.DeploymentID, previewer: config.Previewer,
		queries: config.Queries, stepUp: config.StepUp, otp: config.OTP,
		remoteIP: config.RemoteIP, mux: http.NewServeMux(),
	}
	sendPolicy := authhttp.Policy{
		AllowBearer: true, AllowSession: true, AllowAPIKey: true,
		TenantRequired: true, Mutation: true, RequiredPermission: "message.send",
		RequiredAPIKeyScope: "message.send", RequiresSendAuthorization: true,
	}
	readPolicy := authhttp.Policy{
		AllowBearer: true, AllowSession: true, AllowAPIKey: true,
		TenantRequired: true, RequiredPermission: "message.read", RequiredAPIKeyScope: "message.read",
	}
	server.mux.Handle("POST /v1/messages", config.Auth.Require(sendPolicy,
		server.requireStepUp("message.send", submitHandler)))
	previewPolicy := sendPolicy
	previewPolicy.RequiresSendAuthorization = false
	server.mux.Handle("POST /v1/messages/preview", config.Auth.Require(previewPolicy,
		http.HandlerFunc(server.preview)))
	server.mux.Handle("GET /v1/messages", config.Auth.Require(readPolicy,
		http.HandlerFunc(server.listMessages)))
	server.mux.Handle("GET /v1/messages/{message_id}", config.Auth.Require(readPolicy,
		http.HandlerFunc(server.getMessage)))
	server.mux.Handle("GET /v1/messages/{message_id}/events", config.Auth.Require(readPolicy,
		http.HandlerFunc(server.listEvents)))
	server.mux.Handle("GET /v1/batches/{batch_id}", config.Auth.Require(readPolicy,
		http.HandlerFunc(server.getBatch)))
	otpSendPolicy := authhttp.Policy{
		AllowBearer: true, AllowSession: true, TenantRequired: true,
		Mutation: true, RequiredPermission: "otp.send",
	}
	otpVerifyPolicy := otpSendPolicy
	otpVerifyPolicy.RequiredPermission = "otp.verify"
	server.mux.Handle("POST /v1/otp/send", config.Auth.Require(otpSendPolicy,
		http.HandlerFunc(server.sendOTP)))
	server.mux.Handle("POST /v1/otp/verify", config.Auth.Require(otpVerifyPolicy,
		http.HandlerFunc(server.verifyOTP)))
	server.mux.HandleFunc("/", func(writer http.ResponseWriter, request *http.Request) {
		writeError(writer, requestID(request), http.StatusNotFound, "not_found", false)
	})
	return server, nil
}

func (server *Server) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	id := requestID(request)
	request.Header.Set("X-Request-Id", id)
	setHeaders(writer.Header(), id)
	server.mux.ServeHTTP(writer, request)
}

func (server *Server) requireStepUp(action string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		identity, ok := authhttp.IdentityFromContext(request.Context())
		if !ok || server.stepUp.Authorize(request.Context(), identity, action) != nil {
			writeError(writer, requestID(request), http.StatusForbidden, "esign_required", false)
			return
		}
		next.ServeHTTP(writer, request)
	})
}

func (server *Server) preview(writer http.ResponseWriter, request *http.Request) {
	identity, scope, ok := server.identityScope(writer, request)
	if !ok {
		return
	}
	var submission worker.Submission
	if !decodeJSON(writer, request, &submission) {
		return
	}
	response, err := server.previewer.Preview(request.Context(), worker.SubmitCommand{
		Identity: worker.Identity{
			DeploymentID: scope.DeploymentID, TenantID: scope.TenantID,
			PrincipalID: identity.Principal.SubjectID, RequestID: scope.RequestID,
		},
		Submission: submission,
	})
	if err != nil {
		switch {
		case errors.Is(err, worker.ErrInvalidRequest), errors.Is(err, worker.ErrNoEligibleRecipient):
			writeError(writer, scope.RequestID, http.StatusUnprocessableEntity, "invalid_request", false)
		default:
			writeError(writer, scope.RequestID, http.StatusServiceUnavailable, "service_unavailable", true)
		}
		return
	}
	writeJSON(writer, scope.RequestID, http.StatusOK, response)
}

func (server *Server) listMessages(writer http.ResponseWriter, request *http.Request) {
	_, scope, ok := server.identityScope(writer, request)
	if !ok {
		return
	}
	page, err := pageRequest(request, true)
	if err != nil {
		writeError(writer, scope.RequestID, http.StatusBadRequest, "invalid_request", false)
		return
	}
	result, err := server.queries.ListMessages(request.Context(), scope, page)
	server.writeQueryResult(writer, scope.RequestID, result, err)
}

func (server *Server) getMessage(writer http.ResponseWriter, request *http.Request) {
	_, scope, ok := server.identityScope(writer, request)
	if !ok {
		return
	}
	id := request.PathValue("message_id")
	if !validUUID(id) || !emptyBody(request) {
		writeError(writer, scope.RequestID, http.StatusBadRequest, "invalid_request", false)
		return
	}
	result, err := server.queries.GetMessage(request.Context(), scope, id)
	server.writeQueryResult(writer, scope.RequestID, result, err)
}

func (server *Server) listEvents(writer http.ResponseWriter, request *http.Request) {
	_, scope, ok := server.identityScope(writer, request)
	if !ok {
		return
	}
	id := request.PathValue("message_id")
	page, err := pageRequest(request, false)
	if err != nil || !validUUID(id) {
		writeError(writer, scope.RequestID, http.StatusBadRequest, "invalid_request", false)
		return
	}
	result, err := server.queries.ListEvents(request.Context(), scope, id, page)
	server.writeQueryResult(writer, scope.RequestID, result, err)
}

func (server *Server) getBatch(writer http.ResponseWriter, request *http.Request) {
	_, scope, ok := server.identityScope(writer, request)
	if !ok {
		return
	}
	id := request.PathValue("batch_id")
	if !validUUID(id) || !emptyBody(request) {
		writeError(writer, scope.RequestID, http.StatusBadRequest, "invalid_request", false)
		return
	}
	result, err := server.queries.GetBatch(request.Context(), scope, id)
	server.writeQueryResult(writer, scope.RequestID, result, err)
}

func (server *Server) identityScope(
	writer http.ResponseWriter,
	request *http.Request,
) (authhttp.Identity, platformpostgres.Scope, bool) {
	identity, ok := authhttp.IdentityFromContext(request.Context())
	requestID := requestID(request)
	if !ok || !validUUID(identity.TenantID) || !validUUID(identity.Principal.SubjectID) {
		writeError(writer, requestID, http.StatusUnauthorized, "unauthenticated", false)
		return authhttp.Identity{}, platformpostgres.Scope{}, false
	}
	return identity, platformpostgres.Scope{
		DeploymentID: server.deploymentID, TenantID: identity.TenantID,
		ActorID: identity.Principal.SubjectID, RequestID: requestID,
	}, true
}

func (server *Server) writeQueryResult(writer http.ResponseWriter, requestID string, result any, err error) {
	if err == nil {
		writeJSON(writer, requestID, http.StatusOK, result)
		return
	}
	switch {
	case errors.Is(err, messagequery.ErrInvalidInput), errors.Is(err, messagequery.ErrInvalidCursor):
		writeError(writer, requestID, http.StatusBadRequest, "invalid_request", false)
	case errors.Is(err, messagequery.ErrNotFound):
		writeError(writer, requestID, http.StatusNotFound, "not_found", false)
	default:
		writeError(writer, requestID, http.StatusServiceUnavailable, "service_unavailable", true)
	}
}

func decodeJSON(writer http.ResponseWriter, request *http.Request, target any) bool {
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeError(writer, requestID(request), http.StatusUnsupportedMediaType, "unsupported_media_type", false)
		return false
	}
	request.Body = http.MaxBytesReader(writer, request.Body, maxJSONBytes)
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()
	decoder.UseNumber()
	if err := decoder.Decode(target); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(writer, requestID(request), http.StatusRequestEntityTooLarge, "payload_too_large", false)
		} else {
			writeError(writer, requestID(request), http.StatusBadRequest, "invalid_request", false)
		}
		return false
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		writeError(writer, requestID(request), http.StatusBadRequest, "invalid_request", false)
		return false
	}
	return true
}

func pageRequest(request *http.Request, allowState bool) (messagequery.PageRequest, error) {
	if !emptyBody(request) {
		return messagequery.PageRequest{}, errors.New("unexpected body")
	}
	query := request.URL.Query()
	for key, values := range query {
		if len(values) != 1 || (key != "limit" && key != "cursor" && (!allowState || key != "state")) {
			return messagequery.PageRequest{}, errors.New("invalid query")
		}
	}
	page := messagequery.PageRequest{Cursor: query.Get("cursor")}
	if len(page.Cursor) > 512 {
		return messagequery.PageRequest{}, errors.New("cursor too long")
	}
	if allowState {
		page.State = query.Get("state")
	}
	if raw := query.Get("limit"); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > messagequery.MaxPageSize {
			return messagequery.PageRequest{}, errors.New("invalid limit")
		}
		page.Limit = limit
	}
	return page, nil
}

func emptyBody(request *http.Request) bool {
	if request.Body == nil || request.Body == http.NoBody {
		return true
	}
	var buffer [1]byte
	count, err := request.Body.Read(buffer[:])
	return count == 0 && errors.Is(err, io.EOF)
}

func requestID(request *http.Request) string {
	values := request.Header.Values("X-Request-Id")
	if len(values) == 1 && validUUID(values[0]) {
		return values[0]
	}
	var raw [16]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "00000000-0000-4000-8000-000000000000"
	}
	raw[6], raw[8] = (raw[6]&0x0f)|0x40, (raw[8]&0x3f)|0x80
	encoded := hex.EncodeToString(raw[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:]
}

func writeError(writer http.ResponseWriter, requestID string, status int, code string, retryable bool) {
	messages := map[string]string{
		"invalid_request": "the request is invalid", "unauthenticated": "authentication is required",
		"esign_required": "fresh step-up authorization is required", "not_found": "the resource was not found",
		"rate_limited": "the OTP rate limit was reached", "verification_failed": "OTP verification failed",
		"idempotency_conflict":   "the idempotency key was already used for a different request",
		"unsupported_media_type": "application/json is required", "payload_too_large": "the request body is too large",
		"service_unavailable": "a required dependency is unavailable",
	}
	writeJSON(writer, requestID, status, struct {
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
	}{Code: code, Message: messages[code], RequestID: requestID, Retryable: retryable, Details: map[string]any{}}})
}

func writeJSON(writer http.ResponseWriter, requestID string, status int, value any) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(true)
	if err := encoder.Encode(value); err != nil || buffer.Len() > maxJSONBytes {
		if status != http.StatusServiceUnavailable {
			writeError(writer, requestID, http.StatusServiceUnavailable, "service_unavailable", true)
		}
		return
	}
	setHeaders(writer.Header(), requestID)
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.Header().Set("Content-Length", strconv.Itoa(buffer.Len()))
	writer.WriteHeader(status)
	_, _ = writer.Write(buffer.Bytes())
}

func setHeaders(header http.Header, requestID string) {
	header.Set("X-Request-Id", requestID)
	header.Set("Cache-Control", "no-store")
	header.Set("Pragma", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Referrer-Policy", "no-referrer")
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
