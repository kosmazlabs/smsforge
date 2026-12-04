package compliance

import (
	"context"
	"errors"
	"sync"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/iys"
)

const (
	MaxIYSQueryTimeout = 2 * time.Second
	MaxIYSPullLag      = 10 * time.Minute
)

type ConsentRecord struct {
	TenantID       string
	BrandToken     string
	RecipientToken string
	Status         iys.Status
	ObservedAt     time.Time
	ExpiresAt      time.Time
	ChangeID       string
	Source         string
}

type ConsentCache interface {
	Lookup(context.Context, string, string, string) (ConsentRecord, bool, error)
	Put(context.Context, ConsentRecord) error
}

type ConsentCheck struct {
	Meta               core.RequestMeta
	BrandToken         string
	RecipientToken     string
	Class              MessageClass
	LastSuccessfulPull time.Time
}

type ConsentOutcome struct {
	Allowed       bool
	ChargeAllowed bool
	Code          string
	Source        string
	ObservedAt    time.Time
}

type ConsentEngine struct {
	Persistent ConsentCache
	Hot        ConsentCache
	Adapter    iys.ConsentAdapter
	Audit      AuditSink
	Now        func() time.Time
	Timeout    time.Duration
	CacheTTL   time.Duration
}

// Check uses Redis-compatible cache as a disposable acceleration layer, then the
// PostgreSQL-compatible persistent cache, and a bounded live query only on a true
// miss. No cache or adapter ambiguity can authorize commercial traffic.
func (engine ConsentEngine) Check(ctx context.Context, request ConsentCheck) (ConsentOutcome, error) {
	if request.Meta.TenantID == "" || request.BrandToken == "" || request.RecipientToken == "" || !validClass(request.Class) {
		return ConsentOutcome{}, ErrInvalidRequest
	}
	now := time.Now().UTC()
	if engine.Now != nil {
		now = engine.Now().UTC()
	}
	if request.Class == ClassOTP || request.Class == ClassTransactional {
		if engine.Audit != nil {
			if err := engine.Audit.Record(AuditEvent{TenantID: request.Meta.TenantID, AggregateID: request.Meta.AggregateID,
				EventType: "compliance.iys_not_required", ReasonCode: string(request.Class), OccurredAt: now}); err != nil {
				return ConsentOutcome{}, ErrIYSUnavailable
			}
		}
		return ConsentOutcome{Allowed: true, ChargeAllowed: true, Code: "iys_not_required", Source: "message_class", ObservedAt: now}, nil
	}
	if engine.Persistent == nil || engine.Adapter == nil {
		return blockedIYS(CodeIYSUnavailable, ErrIYSUnavailable)
	}
	if request.LastSuccessfulPull.IsZero() || now.Sub(request.LastSuccessfulPull.UTC()) > MaxIYSPullLag {
		return blockedIYS(CodeIYSPullLag, ErrIYSPullLag)
	}

	if record, found, _ := lookupConsent(ctx, engine.Hot, request, now); found {
		return consentRecordOutcome(record)
	}
	if record, found, err := lookupConsent(ctx, engine.Persistent, request, now); err != nil {
		return blockedIYS(CodeIYSUnavailable, err)
	} else if found {
		if engine.Hot != nil {
			_ = engine.Hot.Put(ctx, record)
		}
		return consentRecordOutcome(record)
	}

	timeout := engine.Timeout
	if timeout <= 0 || timeout > MaxIYSQueryTimeout {
		timeout = MaxIYSQueryTimeout
	}
	queryCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	decision, err := engine.Adapter.Check(queryCtx, iys.CheckRequest{Meta: request.Meta, BrandToken: request.BrandToken,
		RecipientToken: request.RecipientToken, MessageClass: string(request.Class)})
	if err != nil || !decision.Found || (decision.Status != iys.StatusONAY && decision.Status != iys.StatusRET) {
		return blockedIYS(CodeIYSUnavailable, ErrIYSUnavailable)
	}
	ttl := engine.CacheTTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	record := ConsentRecord{TenantID: request.Meta.TenantID, BrandToken: request.BrandToken,
		RecipientToken: request.RecipientToken, Status: decision.Status, ObservedAt: decision.ObservedAt.UTC(),
		ExpiresAt: now.Add(ttl), ChangeID: decision.ChangeID, Source: decision.Source}
	if err := engine.Persistent.Put(ctx, record); err != nil {
		return blockedIYS(CodeIYSUnavailable, err)
	}
	if engine.Hot != nil {
		_ = engine.Hot.Put(ctx, record)
	}
	return consentRecordOutcome(record)
}

func blockedIYS(code string, cause error) (ConsentOutcome, error) {
	return ConsentOutcome{Allowed: false, ChargeAllowed: false, Code: code}, deny(code, cause)
}

func lookupConsent(ctx context.Context, cache ConsentCache, request ConsentCheck, now time.Time) (ConsentRecord, bool, error) {
	if cache == nil {
		return ConsentRecord{}, false, nil
	}
	record, found, err := cache.Lookup(ctx, request.Meta.TenantID, request.BrandToken, request.RecipientToken)
	if err != nil || !found || !record.ExpiresAt.After(now) {
		return ConsentRecord{}, false, err
	}
	return record, true, nil
}

func consentRecordOutcome(record ConsentRecord) (ConsentOutcome, error) {
	switch record.Status {
	case iys.StatusRET:
		return ConsentOutcome{Code: CodeConsentDenied, Source: record.Source, ObservedAt: record.ObservedAt}, deny(CodeConsentDenied, ErrConsentDenied)
	case iys.StatusONAY:
		return ConsentOutcome{Allowed: true, ChargeAllowed: true, Code: "consent_granted", Source: record.Source, ObservedAt: record.ObservedAt}, nil
	default:
		return blockedIYS(CodeIYSUnavailable, ErrIYSUnavailable)
	}
}

type MemoryConsentCache struct {
	mu      sync.RWMutex
	records map[string]ConsentRecord
	Fail    bool
}

func NewMemoryConsentCache() *MemoryConsentCache {
	return &MemoryConsentCache{records: make(map[string]ConsentRecord)}
}

func (cache *MemoryConsentCache) Lookup(_ context.Context, tenantID, brandToken, recipientToken string) (ConsentRecord, bool, error) {
	cache.mu.RLock()
	defer cache.mu.RUnlock()
	if cache.Fail {
		return ConsentRecord{}, false, errors.New("consent cache unavailable")
	}
	record, found := cache.records[consentCacheKey(tenantID, brandToken, recipientToken)]
	return record, found, nil
}

func (cache *MemoryConsentCache) Put(_ context.Context, record ConsentRecord) error {
	if record.TenantID == "" || record.BrandToken == "" || record.RecipientToken == "" || record.ObservedAt.IsZero() || record.ExpiresAt.IsZero() {
		return ErrInvalidRequest
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.Fail {
		return errors.New("consent cache unavailable")
	}
	key := consentCacheKey(record.TenantID, record.BrandToken, record.RecipientToken)
	if existing, found := cache.records[key]; found && existing.Status == iys.StatusRET && record.Status != iys.StatusRET {
		return nil
	}
	cache.records[key] = record
	return nil
}

func consentCacheKey(tenantID, brandToken, recipientToken string) string {
	return core.HashCanonical(tenantID, brandToken, recipientToken)
}
