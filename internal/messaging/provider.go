package messaging

import (
	"context"
	"math/big"
	"strings"
	"time"

	providerport "github.com/kosmazlabs/smsforge/internal/integrations/provider"
)

// ProviderAdapter is the existing platform contract, re-exported so messaging
// orchestrators cannot silently invent a narrower fake-only interface.
type ProviderAdapter = providerport.ProviderAdapter

var _ ProviderAdapter = (*providerport.MockProvider)(nil)

type ProviderIDFormat string

const (
	ProviderIDAuto    ProviderIDFormat = "auto"
	ProviderIDDecimal ProviderIDFormat = "decimal"
	ProviderIDHex     ProviderIDFormat = "hex"
)

// NormalizeProviderMessageID returns an unsigned base-10 canonical ID, allowing
// decimal submit IDs and hexadecimal DLR IDs to join without lossy machine ints.
func NormalizeProviderMessageID(raw string, format ProviderIDFormat) (string, error) {
	if raw == "" || len(raw) > 128 || strings.TrimSpace(raw) != raw || strings.HasPrefix(raw, "-") || strings.HasPrefix(raw, "+") {
		return "", ErrInvalidInput
	}
	value := raw
	base := 10
	switch format {
	case ProviderIDDecimal:
	case ProviderIDHex:
		base = 16
	case ProviderIDAuto, "":
		if strings.HasPrefix(value, "0x") || strings.HasPrefix(value, "0X") {
			base, value = 16, value[2:]
		} else if strings.IndexFunc(value, func(character rune) bool {
			return (character >= 'a' && character <= 'f') || (character >= 'A' && character <= 'F')
		}) >= 0 {
			base = 16
		}
	default:
		return "", ErrInvalidInput
	}
	if value == "" {
		return "", ErrInvalidInput
	}
	integer := new(big.Int)
	if _, ok := integer.SetString(value, base); !ok || integer.Sign() < 0 {
		return "", ErrInvalidInput
	}
	return integer.Text(10), nil
}

func ProviderMessageKey(providerID, normalizedID string) (string, error) {
	if !safeID(providerID) || normalizedID == "" || len(normalizedID) > 128 {
		return "", ErrInvalidInput
	}
	for _, character := range normalizedID {
		if character < '0' || character > '9' {
			return "", ErrInvalidInput
		}
	}
	return canonicalHash(providerID, normalizedID), nil
}

type CrashPoint string

const (
	CrashBeforeProviderWrite CrashPoint = "before_provider_write"
	CrashAfterProviderWrite  CrashPoint = "after_provider_write"
	CrashAfterSubmitResponse CrashPoint = "after_submit_response"
)

type CrashDecision string

const (
	CrashSafeRetry           CrashDecision = "safe_retry"
	CrashWaitReconciliation  CrashDecision = "wait_reconciliation"
	CrashPersistAccepted     CrashDecision = "persist_accepted"
	CrashOneSecondaryAttempt CrashDecision = "one_secondary_attempt"
)

type DuplicatePolicy string

const (
	PreferNoDuplicate DuplicatePolicy = "prefer_no_duplicate"
	PreferDelivery    DuplicatePolicy = "prefer_delivery"
)

type CrashContext struct {
	Point                 CrashPoint
	Policy                DuplicatePolicy
	ProviderMessageID     string
	SecondaryAttempts     uint32
	ElapsedSinceAmbiguous time.Duration
}

// DecideSubmitCrash keeps prefer-no-duplicate ambiguous attempts out of automatic
// retry. OTP prefer-delivery permits one secondary attempt only after eight seconds.
func DecideSubmitCrash(input CrashContext) (CrashDecision, error) {
	switch input.Point {
	case CrashBeforeProviderWrite:
		return CrashSafeRetry, nil
	case CrashAfterSubmitResponse:
		if input.ProviderMessageID == "" {
			return "", ErrInvalidInput
		}
		return CrashPersistAccepted, nil
	case CrashAfterProviderWrite:
		if input.ProviderMessageID != "" {
			return CrashPersistAccepted, nil
		}
		if input.Policy == PreferDelivery && input.SecondaryAttempts == 0 && input.ElapsedSinceAmbiguous >= 8*time.Second {
			return CrashOneSecondaryAttempt, nil
		}
		if input.Policy != PreferNoDuplicate && input.Policy != PreferDelivery {
			return "", ErrInvalidInput
		}
		return CrashWaitReconciliation, nil
	default:
		return "", ErrInvalidInput
	}
}

type ReconciliationRepository interface {
	FindByProviderID(context.Context, string, string) (string, bool, error)
	MarkAttemptReconciled(context.Context, string, string, time.Time) error
}
