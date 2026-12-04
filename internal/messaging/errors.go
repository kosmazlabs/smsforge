package messaging

import "errors"

var (
	ErrInvalidInput        = errors.New("invalid messaging input")
	ErrInputTooLarge       = errors.New("messaging input exceeds limit")
	ErrInvalidTransition   = errors.New("invalid state transition")
	ErrIdempotencyConflict = errors.New("idempotency conflict")
	ErrIdempotencyPending  = errors.New("idempotency request is pending")
	ErrDuplicateRecord     = errors.New("record already exists")
	ErrUnknownEventMajor   = errors.New("unknown event major version")
	ErrPublishIncomplete   = errors.New("outbox publish incomplete")
	ErrRateLimited         = errors.New("rate limited")
	ErrReconciliation      = errors.New("reconciliation required")
)

const (
	MaxIdentifierBytes  = 200
	MaxIdempotencyBytes = 200
	MaxResponseBytes    = 256 * 1024
	MaxEventBytes       = 1024 * 1024
)
