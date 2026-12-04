package messaging

import (
	"context"
	"sort"
	"sync"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

type ServerMessageClass string

const (
	ServerClassCommercial    ServerMessageClass = "commercial"
	ServerClassTransactional ServerMessageClass = "transactional"
	ServerClassOTP           ServerMessageClass = "otp"
)

type ServerWorkflow string

const (
	WorkflowGeneral ServerWorkflow = "general"
	WorkflowOTP     ServerWorkflow = "otp_challenge"
)

type ClassificationInput struct {
	RequestedClass      string
	Workflow            ServerWorkflow
	VerifiedTemplateOTP bool
	AuthenticatedOTPAPI bool
}

// ClassifyMessage deliberately treats RequestedClass as untrusted. OTP is granted
// only when server-owned workflow, template, and API authorization all agree.
func ClassifyMessage(input ClassificationInput) ServerMessageClass {
	if input.Workflow == WorkflowOTP && input.VerifiedTemplateOTP && input.AuthenticatedOTPAPI {
		return ServerClassOTP
	}
	if input.Workflow == WorkflowGeneral {
		return ServerClassCommercial
	}
	return ServerClassTransactional
}

type OTPRateKey struct {
	TenantID         string
	DestinationToken string
	IPToken          string
	DeviceToken      string
}

type OTPRatePolicy struct {
	PerMinute uint32
	PerHour   uint32
	PerDay    uint32
}

func DefaultOTPRatePolicy() OTPRatePolicy {
	return OTPRatePolicy{PerMinute: 1, PerHour: 5, PerDay: 15}
}

type OTPRateStore interface {
	Take(context.Context, OTPRateKey, ServerMessageClass, time.Time, OTPRatePolicy) (bool, time.Time, error)
}

type otpMemoryEntry struct {
	timestamps []time.Time
}

// MemoryOTPLimiter is a fake for deterministic tests. Production must bind the
// atomic Take operation to a shared limiter; classification remains server-side.
type MemoryOTPLimiter struct {
	mu      sync.Mutex
	entries map[string]otpMemoryEntry
}

func NewMemoryOTPLimiter(environment core.Environment) (*MemoryOTPLimiter, error) {
	if err := core.ValidateFakeEnvironment(environment); err != nil {
		return nil, err
	}
	return &MemoryOTPLimiter{entries: make(map[string]otpMemoryEntry)}, nil
}

func (l *MemoryOTPLimiter) Take(ctx context.Context, key OTPRateKey, class ServerMessageClass, now time.Time, policy OTPRatePolicy) (bool, time.Time, error) {
	if err := ctx.Err(); err != nil {
		return false, time.Time{}, err
	}
	if class != ServerClassOTP {
		return false, time.Time{}, ErrInvalidInput
	}
	if !safeID(key.TenantID) || !safeID(key.DestinationToken) || len(key.IPToken) > MaxIdentifierBytes || len(key.DeviceToken) > MaxIdentifierBytes ||
		now.IsZero() || policy.PerMinute == 0 || policy.PerHour < policy.PerMinute || policy.PerDay < policy.PerHour {
		return false, time.Time{}, ErrInvalidInput
	}
	entryKey := canonicalHash(key.TenantID, key.DestinationToken, key.IPToken, key.DeviceToken)
	l.mu.Lock()
	defer l.mu.Unlock()
	entry := l.entries[entryKey]
	cutoff := now.Add(-24 * time.Hour)
	kept := entry.timestamps[:0]
	for _, timestamp := range entry.timestamps {
		if timestamp.After(cutoff) {
			kept = append(kept, timestamp)
		}
	}
	entry.timestamps = kept
	minute, hour, day := uint32(0), uint32(0), uint32(len(kept))
	for _, timestamp := range kept {
		if timestamp.After(now.Add(-time.Minute)) {
			minute++
		}
		if timestamp.After(now.Add(-time.Hour)) {
			hour++
		}
	}
	if minute >= policy.PerMinute || hour >= policy.PerHour || day >= policy.PerDay {
		retryAt := now.Add(time.Minute)
		if len(kept) > 0 {
			sorted := append([]time.Time(nil), kept...)
			sort.Slice(sorted, func(i, j int) bool { return sorted[i].Before(sorted[j]) })
			if minute >= policy.PerMinute {
				retryAt = sorted[len(sorted)-int(minute)].Add(time.Minute)
			} else if hour >= policy.PerHour {
				retryAt = sorted[len(sorted)-int(hour)].Add(time.Hour)
			} else {
				retryAt = sorted[0].Add(24 * time.Hour)
			}
		}
		l.entries[entryKey] = entry
		return false, retryAt, ErrRateLimited
	}
	entry.timestamps = append(entry.timestamps, now.UTC())
	l.entries[entryKey] = entry
	return true, time.Time{}, nil
}

var _ OTPRateStore = (*MemoryOTPLimiter)(nil)
