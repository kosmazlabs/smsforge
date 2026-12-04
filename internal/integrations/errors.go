package integrations

import (
	"fmt"
	"time"
)

// ErrorKind describes policy-relevant error behaviour without exposing a transport
// vendor's raw response.
type ErrorKind string

const (
	ErrorValidation ErrorKind = "validation"
	ErrorConflict   ErrorKind = "conflict"
	ErrorTimeout    ErrorKind = "timeout"
	ErrorRateLimit  ErrorKind = "rate_limit"
	ErrorTransient  ErrorKind = "transient"
	ErrorPermanent  ErrorKind = "permanent"
	ErrorMalformed  ErrorKind = "malformed_response"
	ErrorSecurity   ErrorKind = "security"
	ErrorAmbiguous  ErrorKind = "ambiguous"
)

const (
	CodeInvalidRequest       = "invalid_request"
	CodeIdempotencyConflict  = "idempotency_conflict"
	CodeTimeout              = "integration_timeout"
	CodeRateLimited          = "rate_limited"
	CodeTemporaryUnavailable = "integration_temporarily_unavailable"
	CodePermanentRejection   = "integration_permanently_rejected"
	CodeMalformedResponse    = "malformed_integration_response"
	CodeOutcomeUnknown       = "integration_outcome_unknown"
	CodeSecurityFence        = "deployment_epoch_rejected"
	CodeReplayDetected       = "replay_detected"
	CodeAmountMismatch       = "amount_or_currency_mismatch"
	CodeDocumentHashMismatch = "document_hash_mismatch"
)

// AdapterError is the only error form returned by fake protocol behaviour. Its Error
// string contains a canonical code only; secrets and request data cannot leak through
// wrapping or formatting.
type AdapterError struct {
	Code       string
	Kind       ErrorKind
	Retryable  bool
	Ambiguous  bool
	Committed  bool
	RetryAfter time.Duration
}

func (e *AdapterError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("integration adapter: %s", e.Code)
}

func (e *AdapterError) Clone() *AdapterError {
	if e == nil {
		return nil
	}
	copy := *e
	return &copy
}

func NewAdapterError(code string, kind ErrorKind) *AdapterError {
	return &AdapterError{Code: code, Kind: kind}
}
