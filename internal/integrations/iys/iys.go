// Package iys defines the commercial-consent port and deterministic FakeIYS.
// Recipient identities are irreversible tokens; no full MSISDN enters this boundary.
package iys

import (
	"context"
	"sort"
	"sync"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

const (
	ScenarioONAY                = "onay"
	ScenarioRET                 = "ret"
	ScenarioCacheMiss           = "cache_miss"
	ScenarioTimeout             = "timeout"
	ScenarioStaleCursor         = "stale_cursor"
	ScenarioDuplicateChange     = "duplicate_change"
	ScenarioRETOverONAY         = "ret_over_onay"
	ScenarioValidationReject    = "validation_rejection"
	ScenarioTimeoutBeforeCommit = "timeout_before_commit"
	ScenarioTimeoutAfterCommit  = "timeout_after_commit"
	ScenarioTransientFailure    = "transient_failure"
	ScenarioPermanentFailure    = "permanent_failure"
	ScenarioRateLimited         = "rate_limited"
	ScenarioMalformedResponse   = "malformed_response"
)

const CodeIYSUnavailable = "iys_unavailable"

type Status string

const (
	StatusONAY    Status = "ONAY"
	StatusRET     Status = "RET"
	StatusUnknown Status = "UNKNOWN"
)

type CheckRequest struct {
	Meta           core.RequestMeta
	BrandToken     string
	RecipientToken string
	MessageClass   string
}

type Decision struct {
	Found      bool
	Status     Status
	ObservedAt time.Time
	ChangeID   string
	Source     string
}

type ChangeRequest struct {
	Meta           core.RequestMeta
	BrandToken     string
	RecipientToken string
	Status         Status
	OccurredAt     time.Time
	Source         string
}

type ChangeReceipt struct {
	ChangeID   string
	Status     Status
	AcceptedAt time.Time
	Duplicate  bool
}

type PullRequest struct {
	Meta       core.RequestMeta
	BrandToken string
	Cursor     string
	Limit      uint32
}

type Change struct {
	ChangeID       string
	BrandToken     string
	RecipientToken string
	Status         Status
	OccurredAt     time.Time
}

type Page struct {
	Changes    []Change
	NextCursor string
	PulledAt   time.Time
}

type ConsentAdapter interface {
	Check(context.Context, CheckRequest) (Decision, error)
	Upsert(context.Context, ChangeRequest) (ChangeReceipt, error)
	Pull(context.Context, PullRequest) (Page, error)
}

type FakeIYS struct {
	runtime *core.Runtime
	changes *core.IdempotencyStore[ChangeReceipt]

	mu      sync.RWMutex
	records map[string]Change
}

var _ ConsentAdapter = (*FakeIYS)(nil)

func NewFakeIYS(config core.ScenarioConfig) (*FakeIYS, error) {
	runtime, err := core.NewRuntime("fake_iys", config, iysScenarios())
	if err != nil {
		return nil, err
	}
	return &FakeIYS{runtime: runtime, changes: core.NewIdempotencyStore[ChangeReceipt](), records: make(map[string]Change)}, nil
}

func iysScenarios() map[string]struct{} {
	return map[string]struct{}{
		ScenarioONAY: {}, ScenarioRET: {}, ScenarioCacheMiss: {}, ScenarioTimeout: {},
		ScenarioStaleCursor: {}, ScenarioDuplicateChange: {}, ScenarioRETOverONAY: {},
		ScenarioValidationReject: {}, ScenarioTimeoutBeforeCommit: {}, ScenarioTimeoutAfterCommit: {},
		ScenarioTransientFailure: {}, ScenarioPermanentFailure: {}, ScenarioRateLimited: {},
		ScenarioMalformedResponse: {},
	}
}

func (f *FakeIYS) Records() []core.CallRecord { return f.runtime.Records() }

func (f *FakeIYS) Check(ctx context.Context, request CheckRequest) (Decision, error) {
	call, err := f.runtime.Begin(request.Meta, false)
	if err != nil {
		return Decision{}, err
	}
	if adapterErr := contextError(ctx); adapterErr != nil {
		call.Finish("timeout", adapterErr, 0)
		return Decision{}, adapterErr
	}
	if request.BrandToken == "" || request.RecipientToken == "" {
		adapterErr := core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
		call.Finish("rejected", adapterErr, 0)
		return Decision{}, adapterErr
	}

	key := consentKey(request.Meta.TenantID, request.BrandToken, request.RecipientToken)
	f.mu.RLock()
	change, exists := f.records[key]
	f.mu.RUnlock()
	if exists {
		result := Decision{Found: true, Status: change.Status, ObservedAt: change.OccurredAt, ChangeID: change.ChangeID, Source: "fake_iys"}
		call.Finish(string(result.Status), nil, 0)
		return result, nil
	}

	switch f.runtime.Scenario() {
	case ScenarioONAY:
		result := f.fixedDecision(request, StatusONAY)
		call.Finish(string(result.Status), nil, 0)
		return result, nil
	case ScenarioRET, ScenarioRETOverONAY:
		result := f.fixedDecision(request, StatusRET)
		call.Finish(string(result.Status), nil, 0)
		return result, nil
	case ScenarioCacheMiss:
		result := Decision{Found: false, Status: StatusUnknown, ObservedAt: f.runtime.Now(), Source: "fake_iys"}
		call.Finish("cache_miss", nil, 0)
		return result, nil
	case ScenarioTimeout, ScenarioTimeoutBeforeCommit:
		adapterErr := core.NewAdapterError(CodeIYSUnavailable, core.ErrorTimeout)
		adapterErr.Retryable = true
		call.Finish("timeout", adapterErr, 0)
		return Decision{}, adapterErr
	case ScenarioTransientFailure, ScenarioRateLimited:
		kind := core.ErrorTransient
		code := CodeIYSUnavailable
		if f.runtime.Scenario() == ScenarioRateLimited {
			kind, code = core.ErrorRateLimit, core.CodeRateLimited
		}
		adapterErr := core.NewAdapterError(code, kind)
		adapterErr.Retryable, adapterErr.RetryAfter = true, 2*time.Second
		call.Finish("unavailable", adapterErr, 0)
		return Decision{}, adapterErr
	case ScenarioPermanentFailure, ScenarioValidationReject:
		adapterErr := core.NewAdapterError(core.CodePermanentRejection, core.ErrorPermanent)
		call.Finish("rejected", adapterErr, 0)
		return Decision{}, adapterErr
	case ScenarioMalformedResponse:
		adapterErr := core.NewAdapterError(core.CodeMalformedResponse, core.ErrorMalformed)
		call.Finish("quarantined", adapterErr, 0)
		return Decision{}, adapterErr
	default:
		result := Decision{Found: false, Status: StatusUnknown, ObservedAt: f.runtime.Now(), Source: "fake_iys"}
		call.Finish("cache_miss", nil, 0)
		return result, nil
	}
}

func (f *FakeIYS) Upsert(ctx context.Context, request ChangeRequest) (ChangeReceipt, error) {
	call, err := f.runtime.Begin(request.Meta, true)
	if err != nil {
		return ChangeReceipt{}, err
	}
	if adapterErr := contextError(ctx); adapterErr != nil {
		call.Finish("timeout", adapterErr, 0)
		return ChangeReceipt{}, adapterErr
	}
	if request.BrandToken == "" || request.RecipientToken == "" ||
		(request.Status != StatusONAY && request.Status != StatusRET) || request.Source == "" {
		adapterErr := core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
		call.Finish("rejected", adapterErr, 0)
		return ChangeReceipt{}, adapterErr
	}

	receipt, adapterErr, replayed := f.changes.Execute(core.ScopedIdempotencyKey(request.Meta), request.Meta.RequestHash,
		func() (ChangeReceipt, *core.AdapterError, *core.AdapterError) {
			return f.firstUpsert(request)
		})
	outcome := "accepted"
	if replayed {
		outcome = "replayed"
	}
	if adapterErr != nil {
		outcome = "failed"
	}
	call.Finish(outcome, adapterErr, 0)
	if adapterErr != nil {
		return receipt, adapterErr
	}
	return receipt, nil
}

func (f *FakeIYS) firstUpsert(request ChangeRequest) (ChangeReceipt, *core.AdapterError, *core.AdapterError) {
	now := f.runtime.Now()
	switch f.runtime.Scenario() {
	case ScenarioTimeoutBeforeCommit, ScenarioTimeout:
		adapterErr := core.NewAdapterError(CodeIYSUnavailable, core.ErrorTimeout)
		adapterErr.Retryable = true
		return ChangeReceipt{}, adapterErr, nil
	case ScenarioTransientFailure:
		adapterErr := core.NewAdapterError(CodeIYSUnavailable, core.ErrorTransient)
		adapterErr.Retryable = true
		return ChangeReceipt{}, adapterErr, nil
	case ScenarioRateLimited:
		adapterErr := core.NewAdapterError(core.CodeRateLimited, core.ErrorRateLimit)
		adapterErr.Retryable, adapterErr.RetryAfter = true, 2*time.Second
		return ChangeReceipt{}, adapterErr, nil
	case ScenarioPermanentFailure, ScenarioValidationReject:
		adapterErr := core.NewAdapterError(core.CodePermanentRejection, core.ErrorPermanent)
		return ChangeReceipt{}, adapterErr, nil
	case ScenarioMalformedResponse:
		adapterErr := core.NewAdapterError(core.CodeMalformedResponse, core.ErrorMalformed)
		return ChangeReceipt{}, adapterErr, nil
	}

	key := consentKey(request.Meta.TenantID, request.BrandToken, request.RecipientToken)
	f.mu.Lock()
	existing, exists := f.records[key]
	status := request.Status
	if exists && existing.Status == StatusRET {
		status = StatusRET
	}
	if f.runtime.Scenario() == ScenarioRETOverONAY {
		status = StatusRET
	}
	changeID := "iys_change_" + core.HashCanonical(key, string(status))[:24]
	change := Change{ChangeID: changeID, BrandToken: request.BrandToken, RecipientToken: request.RecipientToken,
		Status: status, OccurredAt: request.OccurredAt.UTC()}
	if change.OccurredAt.IsZero() {
		change.OccurredAt = now
	}
	f.records[key] = change
	f.mu.Unlock()

	receipt := ChangeReceipt{ChangeID: changeID, Status: status, AcceptedAt: now}
	if f.runtime.Scenario() == ScenarioTimeoutAfterCommit {
		adapterErr := core.NewAdapterError(core.CodeOutcomeUnknown, core.ErrorAmbiguous)
		adapterErr.Ambiguous, adapterErr.Committed = true, true
		return receipt, nil, adapterErr
	}
	return receipt, nil, nil
}

func (f *FakeIYS) Pull(ctx context.Context, request PullRequest) (Page, error) {
	call, err := f.runtime.Begin(request.Meta, false)
	if err != nil {
		return Page{}, err
	}
	if adapterErr := contextError(ctx); adapterErr != nil {
		call.Finish("timeout", adapterErr, 0)
		return Page{}, adapterErr
	}
	if request.BrandToken == "" || request.Limit == 0 || request.Limit > 1000 {
		adapterErr := core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
		call.Finish("rejected", adapterErr, 0)
		return Page{}, adapterErr
	}
	if f.runtime.Scenario() == ScenarioStaleCursor || request.Cursor == "stale" {
		adapterErr := core.NewAdapterError("iys_stale_cursor", core.ErrorConflict)
		call.Finish("stale_cursor", adapterErr, 0)
		return Page{}, adapterErr
	}
	if f.runtime.Scenario() == ScenarioTimeout || f.runtime.Scenario() == ScenarioTransientFailure {
		adapterErr := core.NewAdapterError(CodeIYSUnavailable, core.ErrorTimeout)
		adapterErr.Retryable = true
		call.Finish("timeout", adapterErr, 0)
		return Page{}, adapterErr
	}
	if f.runtime.Scenario() == ScenarioRateLimited {
		adapterErr := core.NewAdapterError(core.CodeRateLimited, core.ErrorRateLimit)
		adapterErr.Retryable, adapterErr.RetryAfter = true, 2*time.Second
		call.Finish("rate_limited", adapterErr, 0)
		return Page{}, adapterErr
	}

	f.mu.RLock()
	changes := make([]Change, 0, len(f.records))
	for _, change := range f.records {
		if change.BrandToken == request.BrandToken {
			changes = append(changes, change)
		}
	}
	f.mu.RUnlock()
	sort.Slice(changes, func(left, right int) bool { return changes[left].ChangeID < changes[right].ChangeID })
	if len(changes) == 0 && (f.runtime.Scenario() == ScenarioDuplicateChange || f.runtime.Scenario() == ScenarioRETOverONAY) {
		change := Change{ChangeID: "iys_change_fixture", BrandToken: request.BrandToken,
			RecipientToken: "recipient_token_synthetic", Status: StatusRET, OccurredAt: f.runtime.Now()}
		changes = append(changes, change)
	}
	if len(changes) > int(request.Limit) {
		changes = changes[:request.Limit]
	}
	if f.runtime.Scenario() == ScenarioDuplicateChange && len(changes) > 0 {
		changes = append(changes, changes[0])
	}
	page := Page{Changes: changes, NextCursor: "cursor_" + core.HashCanonical(request.BrandToken, request.Cursor)[:24], PulledAt: f.runtime.Now()}
	call.Finish("success", nil, len(changes))
	return page, nil
}

func (f *FakeIYS) fixedDecision(request CheckRequest, status Status) Decision {
	return Decision{Found: true, Status: status, ObservedAt: f.runtime.Now(),
		ChangeID: "iys_change_" + core.HashCanonical(request.Meta.TenantID, request.BrandToken, request.RecipientToken, string(status))[:24],
		Source:   "fake_iys"}
}

func consentKey(tenantID, brandToken, recipientToken string) string {
	return core.HashCanonical(tenantID, brandToken, recipientToken)
}

func contextError(ctx context.Context) *core.AdapterError {
	select {
	case <-ctx.Done():
		adapterErr := core.NewAdapterError(CodeIYSUnavailable, core.ErrorTimeout)
		adapterErr.Retryable = true
		return adapterErr
	default:
		return nil
	}
}
