// Package httpapi exposes the Phase 3 message acceptance application service.
// It is intended to be wrapped by auth/httpapi.Require with message.send.
package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	messagepostgres "github.com/kosmazlabs/smsforge/internal/messaging/postgres"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
)

const maxRequestBytes = 1 * 1024 * 1024

type Submitter interface {
	Submit(context.Context, worker.SubmitCommand) (worker.Response, bool, error)
}

type Handler struct {
	deploymentID string
	service      Submitter
}

func NewHandler(deploymentID string, service Submitter) (*Handler, error) {
	if deploymentID == "" || service == nil {
		return nil, worker.ErrInvalidRequest
	}
	return &Handler{deploymentID: deploymentID, service: service}, nil
}

func (handler *Handler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	requestID := requestID(request)
	setSensitiveHeaders(writer.Header(), requestID)
	if request.URL.Path != "/v1/messages" {
		writeError(writer, requestID, http.StatusNotFound, "invalid_request", false)
		return
	}
	if request.Method != http.MethodPost {
		writer.Header().Set("Allow", http.MethodPost)
		writeError(writer, requestID, http.StatusMethodNotAllowed, "invalid_request", false)
		return
	}
	identity, ok := authhttp.IdentityFromContext(request.Context())
	if !ok || identity.TenantID == "" || identity.Principal.SubjectID == "" {
		writeError(writer, requestID, http.StatusUnauthorized, "unauthenticated", false)
		return
	}
	idempotencyKey, err := singleHeader(request.Header, "Idempotency-Key")
	if err != nil || len(idempotencyKey) > 200 {
		writeError(writer, requestID, http.StatusBadRequest, "invalid_request", false)
		return
	}
	contentType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		writeError(writer, requestID, http.StatusUnsupportedMediaType, "invalid_request", false)
		return
	}
	request.Body = http.MaxBytesReader(writer, request.Body, maxRequestBytes)
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()
	decoder.UseNumber()
	var submission worker.Submission
	if err := decoder.Decode(&submission); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(writer, requestID, http.StatusRequestEntityTooLarge, "invalid_request", false)
			return
		}
		writeError(writer, requestID, http.StatusBadRequest, "invalid_request", false)
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		writeError(writer, requestID, http.StatusBadRequest, "invalid_request", false)
		return
	}
	scopedContext, err := messagepostgres.WithRequestScope(request.Context(), messagepostgres.RequestScope{
		TenantID: identity.TenantID, ActorID: identity.Principal.SubjectID, RequestID: requestID,
	})
	if err != nil {
		writeError(writer, requestID, http.StatusUnauthorized, "unauthenticated", false)
		return
	}
	response, replayed, err := handler.service.Submit(scopedContext, worker.SubmitCommand{
		Identity: worker.Identity{DeploymentID: handler.deploymentID, TenantID: identity.TenantID,
			PrincipalID: identity.Principal.SubjectID, RequestID: requestID},
		IdempotencyKey: idempotencyKey, Submission: submission,
	})
	if err != nil {
		switch {
		case errors.Is(err, worker.ErrHeaderNotApproved):
			writeError(writer, requestID, http.StatusForbidden, "header_not_approved", false)
		case worker.IsSendGateDenial(err):
			writeError(writer, requestID, http.StatusForbidden, "permission_denied", false)
		case errors.Is(err, worker.ErrInsufficientBalance):
			writeError(writer, requestID, http.StatusPaymentRequired, "insufficient_balance", false)
		case errors.Is(err, worker.ErrIdempotencyConflict), errors.Is(err, worker.ErrIdempotencyPending):
			writeError(writer, requestID, http.StatusConflict, "idempotency_conflict", false)
		case errors.Is(err, worker.ErrNoEligibleRecipient), errors.Is(err, worker.ErrInvalidRequest):
			writeError(writer, requestID, http.StatusUnprocessableEntity, "invalid_request", false)
		default:
			writeError(writer, requestID, http.StatusServiceUnavailable, "service_unavailable", true)
		}
		return
	}
	if replayed {
		writer.Header().Set("Idempotent-Replayed", "true")
	}
	writeJSON(writer, http.StatusAccepted, response)
}

func singleHeader(header http.Header, name string) (string, error) {
	values := header.Values(name)
	if len(values) != 1 || values[0] == "" || strings.TrimSpace(values[0]) != values[0] || strings.ContainsAny(values[0], "\x00\r\n,") {
		return "", worker.ErrInvalidRequest
	}
	return values[0], nil
}

func requestID(request *http.Request) string {
	if request != nil {
		values := request.Header.Values("X-Request-Id")
		if len(values) == 1 && validUUID(values[0]) {
			return values[0]
		}
	}
	buffer := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, buffer); err != nil {
		return "00000000-0000-4000-8000-000000000000"
	}
	buffer[6] = (buffer[6] & 0x0f) | 0x40
	buffer[8] = (buffer[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(buffer)
	return encoded[0:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:32]
}

func writeError(writer http.ResponseWriter, requestID string, status int, code string, retryable bool) {
	messages := map[string]string{
		"invalid_request":      "the request is invalid",
		"unauthenticated":      "authentication is required",
		"permission_denied":    "the request is not authorized",
		"header_not_approved":  "the sender header is not approved",
		"insufficient_balance": "the valid recipient set cannot be funded",
		"idempotency_conflict": "the idempotency key conflicts with an earlier request",
		"service_unavailable":  "the message acceptance service is unavailable",
	}
	writeJSON(writer, status, struct {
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

func writeJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}

func setSensitiveHeaders(header http.Header, requestID string) {
	header.Set("X-Request-Id", requestID)
	header.Set("Cache-Control", "no-store")
	header.Set("Pragma", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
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
