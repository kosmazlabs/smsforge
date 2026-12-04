package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/kosmazlabs/smsforge/internal/otp"
)

const maxOTPJSONBytes = 32 << 10

type OTPService interface {
	Send(context.Context, otp.SendInput) (otp.SendResult, error)
	Verify(context.Context, otp.VerifyInput) (otp.Verification, error)
}

type otpSendRequest struct {
	TemplateID string `json:"template_id"`
	HeaderID   string `json:"header_id"`
	Recipient  string `json:"recipient"`
	Purpose    string `json:"purpose"`
	DeviceID   string `json:"device_id"`
}

type otpVerifyRequest struct {
	ChallengeID string        `json:"challenge_id"`
	Purpose     string        `json:"purpose"`
	Code        sensitiveCode `json:"code"`
	DeviceID    string        `json:"device_id"`
}

// sensitiveCode never formats or marshals its value. UnmarshalJSON copies only
// literal ASCII digits into a zeroable Secret, without first creating a Go
// string. The request decoder clears its raw JSON buffer before returning.
type sensitiveCode struct{ value *otp.Secret }

func (code *sensitiveCode) UnmarshalJSON(raw []byte) error {
	code.destroy()
	if len(raw) != 8 && len(raw) != 10 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return errors.New("OTP code must contain six or eight digits")
	}
	for _, value := range raw[1 : len(raw)-1] {
		if value < '0' || value > '9' {
			return errors.New("OTP code must contain six or eight digits")
		}
	}
	code.value = otp.NewSecret(raw[1 : len(raw)-1])
	return nil
}

func (*sensitiveCode) String() string   { return "[REDACTED]" }
func (*sensitiveCode) GoString() string { return "[REDACTED]" }

func (code *sensitiveCode) destroy() {
	if code != nil && code.value != nil {
		code.value.Destroy()
		code.value = nil
	}
}

func (server *Server) sendOTP(writer http.ResponseWriter, request *http.Request) {
	identity, scope, ok := server.identityScope(writer, request)
	if !ok {
		return
	}
	idempotencyKey, ok := strictHeader(request.Header, "Idempotency-Key", 16, 128)
	if !ok {
		writeError(writer, scope.RequestID, http.StatusBadRequest, "invalid_request", false)
		return
	}
	remoteIP, err := server.remoteIP.ResolveRemoteIP(request)
	if err != nil || !remoteIP.IsValid() {
		writeError(writer, scope.RequestID, http.StatusBadRequest, "invalid_request", false)
		return
	}
	var input otpSendRequest
	if !decodeOTPJSON(writer, request, &input) {
		return
	}
	result, err := server.otp.Send(request.Context(), otp.SendInput{
		Identity: otp.Identity{
			DeploymentID: scope.DeploymentID, TenantID: scope.TenantID,
			PrincipalID: identity.Principal.SubjectID, RequestID: scope.RequestID,
		},
		IdempotencyKey: idempotencyKey, TemplateID: input.TemplateID,
		HeaderID: input.HeaderID, Recipient: input.Recipient,
		Purpose: input.Purpose, DeviceID: input.DeviceID, RemoteIP: remoteIP,
	})
	if err != nil {
		switch {
		case errors.Is(err, otp.ErrInvalidInput):
			writeError(writer, scope.RequestID, http.StatusUnprocessableEntity, "invalid_request", false)
		case errors.Is(err, otp.ErrRateLimited):
			writer.Header().Set("Retry-After", retryAfter(result.RetryAt))
			writeError(writer, scope.RequestID, http.StatusTooManyRequests, "rate_limited", true)
		case errors.Is(err, otp.ErrIdempotencyConflict):
			writeError(writer, scope.RequestID, http.StatusConflict, "idempotency_conflict", false)
		default:
			writeError(writer, scope.RequestID, http.StatusServiceUnavailable, "service_unavailable", true)
		}
		return
	}
	if result.Replayed {
		writer.Header().Set("Idempotency-Replayed", "true")
	}
	writeJSON(writer, scope.RequestID, http.StatusAccepted, result)
}

func (server *Server) verifyOTP(writer http.ResponseWriter, request *http.Request) {
	identity, scope, ok := server.identityScope(writer, request)
	if !ok {
		return
	}
	remoteIP, err := server.remoteIP.ResolveRemoteIP(request)
	if err != nil || !remoteIP.IsValid() {
		writeError(writer, scope.RequestID, http.StatusBadRequest, "invalid_request", false)
		return
	}
	var input otpVerifyRequest
	defer input.Code.destroy()
	if !decodeOTPJSON(writer, request, &input) || input.Code.value == nil {
		return
	}
	result, err := server.otp.Verify(request.Context(), otp.VerifyInput{
		Identity: otp.Identity{
			DeploymentID: scope.DeploymentID, TenantID: scope.TenantID,
			PrincipalID: identity.Principal.SubjectID, RequestID: scope.RequestID,
		},
		ChallengeID: input.ChallengeID, Purpose: input.Purpose,
		Code: input.Code.value, DeviceID: input.DeviceID, RemoteIP: remoteIP,
	})
	if err != nil {
		switch {
		case errors.Is(err, otp.ErrInvalidInput):
			writeError(writer, scope.RequestID, http.StatusBadRequest, "invalid_request", false)
		case errors.Is(err, otp.ErrVerificationFailed):
			writeError(writer, scope.RequestID, http.StatusUnprocessableEntity, "verification_failed", false)
		default:
			writeError(writer, scope.RequestID, http.StatusServiceUnavailable, "service_unavailable", true)
		}
		return
	}
	writeJSON(writer, scope.RequestID, http.StatusOK, result)
}

func decodeOTPJSON(writer http.ResponseWriter, request *http.Request, target any) bool {
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeError(writer, requestID(request), http.StatusUnsupportedMediaType, "unsupported_media_type", false)
		return false
	}
	limited := http.MaxBytesReader(writer, request.Body, maxOTPJSONBytes)
	raw, err := io.ReadAll(limited)
	defer clear(raw)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(writer, requestID(request), http.StatusRequestEntityTooLarge, "payload_too_large", false)
		} else {
			writeError(writer, requestID(request), http.StatusBadRequest, "invalid_request", false)
		}
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	decoder.UseNumber()
	if err := decoder.Decode(target); err != nil {
		writeError(writer, requestID(request), http.StatusBadRequest, "invalid_request", false)
		return false
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		writeError(writer, requestID(request), http.StatusBadRequest, "invalid_request", false)
		return false
	}
	return true
}

func strictHeader(header http.Header, name string, minimum, maximum int) (string, bool) {
	values := header.Values(name)
	if len(values) != 1 || len(values[0]) < minimum || len(values[0]) > maximum ||
		strings.TrimSpace(values[0]) != values[0] || strings.ContainsAny(values[0], " \t\r\n\x00") {
		return "", false
	}
	for _, character := range values[0] {
		if character < 0x21 || character > 0x7e {
			return "", false
		}
	}
	return values[0], true
}

func retryAfter(at time.Time) string {
	seconds := int64(60)
	if duration := time.Until(at); duration > 0 && duration <= 24*time.Hour {
		seconds = int64((duration + time.Second - 1) / time.Second)
	}
	if seconds < 1 {
		seconds = 1
	}
	return strconv.FormatInt(seconds, 10)
}

type unavailableOTPService struct{}

func (unavailableOTPService) Send(context.Context, otp.SendInput) (otp.SendResult, error) {
	return otp.SendResult{}, otp.ErrUnavailable
}

func (unavailableOTPService) Verify(_ context.Context, input otp.VerifyInput) (otp.Verification, error) {
	if input.Code != nil {
		input.Code.Destroy()
	}
	return otp.Verification{}, otp.ErrUnavailable
}
