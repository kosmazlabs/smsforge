package compliance

import (
	"errors"
	"time"
)

type MessageClass string

const (
	ClassOTP           MessageClass = "otp"
	ClassTransactional MessageClass = "transactional"
	ClassInformational MessageClass = "informational"
	ClassCommercial    MessageClass = "commercial"
)

type Jurisdiction string

const (
	JurisdictionTR   Jurisdiction = "TR"
	JurisdictionINTL Jurisdiction = "INTL"
)

const (
	CodeESignRequired          = "esign_required"
	CodeConsentDenied          = "consent_denied"
	CodeIYSUnavailable         = "iys_unavailable"
	CodeIYSPullLag             = "iys_pull_lag"
	CodeContentPolicyViolation = "content_policy_violation"
	CodeContentReviewRequired  = "content_review_required"
	CodeClassMismatch          = "message_class_mismatch"
	CodeJurisdictionUnknown    = "jurisdiction_unknown"
	CodeTRHardGateImmutable    = "tr_hard_gate_immutable"
	CodeSuppressed             = "recipient_suppressed"
)

var (
	ErrInvalidRequest = errors.New("compliance: invalid request")
	ErrESignRequired  = errors.New("compliance: active e-sign authorization required")
	ErrConsentDenied  = errors.New("compliance: recipient consent denied")
	ErrIYSUnavailable = errors.New("compliance: IYS unavailable")
	ErrIYSPullLag     = errors.New("compliance: IYS pull lag exceeds hard limit")
	ErrContentPolicy  = errors.New("compliance: content policy violation")
	ErrReviewRequired = errors.New("compliance: manual content review required")
	ErrClassMismatch  = errors.New("compliance: claimed message class is not trusted")
	ErrJurisdiction   = errors.New("compliance: jurisdiction is unknown")
	ErrTRHardGate     = errors.New("compliance: TR hard gates cannot be disabled")
	ErrSuppressed     = errors.New("compliance: recipient is suppressed")
)

// PolicyError is safe for an API error envelope. It contains no message body,
// destination, credential, or provider response.
type PolicyError struct {
	Code       string
	HTTPStatus int
	Cause      error
}

func (e *PolicyError) Error() string { return e.Code }
func (e *PolicyError) Unwrap() error { return e.Cause }

func deny(code string, cause error) error {
	return &PolicyError{Code: code, HTTPStatus: 403, Cause: cause}
}

type AuditEvent struct {
	TenantID      string
	AggregateID   string
	EventType     string
	ReasonCode    string
	PolicyVersion string
	OccurredAt    time.Time
}

type AuditSink interface {
	Record(AuditEvent) error
}
