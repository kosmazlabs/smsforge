// Package invoice defines the e-document port and deterministic FakeInvoice. Every
// fake output is explicitly non-fiscal test material and has no legal effect.
package invoice

import (
	"context"
	"errors"
	"sync"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

const NonFiscalLabel = "NON-FISCAL TEST/DRAFT MATERIAL"

const (
	ScenarioDraft                = "draft"
	ScenarioIssue                = "issue"
	ScenarioDuplicateCallback    = "duplicate_callback"
	ScenarioProviderRejection    = "provider_rejection"
	ScenarioCancellation         = "cancellation"
	ScenarioDocumentHashMismatch = "document_hash_mismatch"
	ScenarioValidationReject     = "validation_rejection"
	ScenarioTimeoutBeforeCommit  = "timeout_before_commit"
	ScenarioTimeoutAfterCommit   = "timeout_after_commit"
	ScenarioTransientFailure     = "transient_failure"
	ScenarioPermanentFailure     = "permanent_failure"
	ScenarioRateLimited          = "rate_limited"
	ScenarioMalformedResponse    = "malformed_response"
)

const (
	CodeInvoiceRejected = "invoice_provider_rejected"
	CodeInvoiceUnknown  = "invoice_outcome_unknown"
)

type Status string

const (
	StatusDraft      Status = "draft"
	StatusTestIssued Status = "test_issued"
	StatusRejected   Status = "rejected"
	StatusCancelled  Status = "cancelled"
)

type DraftRequest struct {
	Meta                 core.RequestMeta
	CustomerAccountToken string
	InvoiceReference     string
	Total                core.Money
	TaxPolicyVersion     string
	LineManifestHash     string
}

type Draft struct {
	TenantID         string
	DraftID          string
	InvoiceReference string
	Total            core.Money
	DocumentHash     string
	Status           Status
	CreatedAt        time.Time
	Fiscal           bool
	LegalEffect      bool
	Label            string
}

type IssueRequest struct {
	Meta         core.RequestMeta
	DraftID      string
	DocumentHash string
}

type Result struct {
	TenantID           string
	DraftID            string
	ProviderDocumentID string
	DocumentHash       string
	Status             Status
	OccurredAt         time.Time
	EvidenceRef        string
	Fiscal             bool
	LegalEffect        bool
	Label              string
}

type CallbackRequest struct {
	Meta               core.RequestMeta
	EventID            string
	DraftID            string
	ProviderDocumentID string
	DocumentHash       string
	Status             Status
}

type CancelRequest struct {
	Meta               core.RequestMeta
	DraftID            string
	ProviderDocumentID string
	ReasonToken        string
}

type InvoiceAdapter interface {
	CreateDraft(context.Context, DraftRequest) (Draft, error)
	Issue(context.Context, IssueRequest) (Result, error)
	HandleCallback(context.Context, CallbackRequest) (Result, error)
	Cancel(context.Context, CancelRequest) (Result, error)
}

type FakeInvoice struct {
	runtime   *core.Runtime
	drafts    *core.IdempotencyStore[Draft]
	issues    *core.IdempotencyStore[Result]
	callbacks *core.IdempotencyStore[Result]
	cancels   *core.IdempotencyStore[Result]

	mu      sync.RWMutex
	byDraft map[string]Draft
	results map[string]Result
}

var _ InvoiceAdapter = (*FakeInvoice)(nil)

func NewFakeInvoice(config core.ScenarioConfig) (*FakeInvoice, error) {
	runtime, err := core.NewRuntime("fake_invoice", config, invoiceScenarios())
	if err != nil {
		return nil, err
	}
	return &FakeInvoice{runtime: runtime, drafts: core.NewIdempotencyStore[Draft](),
		issues: core.NewIdempotencyStore[Result](), callbacks: core.NewIdempotencyStore[Result](),
		cancels: core.NewIdempotencyStore[Result](), byDraft: make(map[string]Draft), results: make(map[string]Result)}, nil
}

func invoiceScenarios() map[string]struct{} {
	return map[string]struct{}{
		ScenarioDraft: {}, ScenarioIssue: {}, ScenarioDuplicateCallback: {}, ScenarioProviderRejection: {},
		ScenarioCancellation: {}, ScenarioDocumentHashMismatch: {}, ScenarioValidationReject: {},
		ScenarioTimeoutBeforeCommit: {}, ScenarioTimeoutAfterCommit: {}, ScenarioTransientFailure: {},
		ScenarioPermanentFailure: {}, ScenarioRateLimited: {}, ScenarioMalformedResponse: {},
	}
}

func (f *FakeInvoice) Records() []core.CallRecord { return f.runtime.Records() }

func (f *FakeInvoice) CreateDraft(ctx context.Context, request DraftRequest) (Draft, error) {
	call, err := f.runtime.Begin(request.Meta, true)
	if err != nil {
		return Draft{}, err
	}
	if adapterErr := invoiceContextError(ctx); adapterErr != nil {
		call.Finish("timeout", adapterErr, 0)
		return Draft{}, adapterErr
	}
	if request.CustomerAccountToken == "" || request.InvoiceReference == "" || request.TaxPolicyVersion == "" ||
		!core.IsSHA256(request.LineManifestHash) || request.Total.ValidatePositive() != nil {
		adapterErr := core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
		call.Finish("rejected", adapterErr, 0)
		return Draft{}, adapterErr
	}
	draft, adapterErr, replayed := f.drafts.Execute(core.ScopedIdempotencyKey(request.Meta), request.Meta.RequestHash,
		func() (Draft, *core.AdapterError, *core.AdapterError) { return f.firstDraft(request) })
	outcome := "drafted"
	if replayed {
		outcome = "replayed"
	}
	if adapterErr != nil {
		outcome = "failed"
	}
	call.Finish(outcome, adapterErr, 0)
	if adapterErr != nil {
		return draft, adapterErr
	}
	return draft, nil
}

func (f *FakeInvoice) firstDraft(request DraftRequest) (Draft, *core.AdapterError, *core.AdapterError) {
	if adapterErr := f.preCommitError(); adapterErr != nil {
		return Draft{}, adapterErr, nil
	}
	now := f.runtime.Now()
	draftID := "invoice_draft_" + core.HashCanonical(request.Meta.TenantID, request.InvoiceReference, request.Meta.IdempotencyKey)[:24]
	draft := Draft{TenantID: request.Meta.TenantID, DraftID: draftID, InvoiceReference: request.InvoiceReference, Total: request.Total,
		DocumentHash: core.HashCanonical(request.InvoiceReference, request.Total.Amount, request.Total.Currency,
			request.TaxPolicyVersion, request.LineManifestHash),
		Status: StatusDraft, CreatedAt: now, Fiscal: false, LegalEffect: false, Label: NonFiscalLabel}
	f.mu.Lock()
	f.byDraft[draftID] = draft
	f.mu.Unlock()
	if f.runtime.Scenario() == ScenarioTimeoutAfterCommit {
		adapterErr := core.NewAdapterError(CodeInvoiceUnknown, core.ErrorAmbiguous)
		adapterErr.Ambiguous, adapterErr.Committed = true, true
		return draft, nil, adapterErr
	}
	return draft, nil, nil
}

func (f *FakeInvoice) Issue(ctx context.Context, request IssueRequest) (Result, error) {
	call, err := f.runtime.Begin(request.Meta, true)
	if err != nil {
		return Result{}, err
	}
	if adapterErr := invoiceContextError(ctx); adapterErr != nil {
		call.Finish("timeout", adapterErr, 0)
		return Result{}, adapterErr
	}
	if request.DraftID == "" || !core.IsSHA256(request.DocumentHash) {
		adapterErr := core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
		call.Finish("rejected", adapterErr, 0)
		return Result{}, adapterErr
	}
	result, adapterErr, replayed := f.issues.Execute(core.ScopedIdempotencyKey(request.Meta), request.Meta.RequestHash,
		func() (Result, *core.AdapterError, *core.AdapterError) { return f.firstIssue(request) })
	outcome := string(result.Status)
	if replayed {
		outcome = "replayed"
	}
	if adapterErr != nil && outcome == "" {
		outcome = "failed"
	}
	call.Finish(outcome, adapterErr, 0)
	if adapterErr != nil {
		return result, adapterErr
	}
	return result, nil
}

func (f *FakeInvoice) firstIssue(request IssueRequest) (Result, *core.AdapterError, *core.AdapterError) {
	f.mu.Lock()
	defer f.mu.Unlock()
	draft, exists := f.byDraft[request.DraftID]
	if !exists || draft.TenantID != request.Meta.TenantID {
		adapterErr := core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
		return Result{}, adapterErr, nil
	}
	if f.runtime.Scenario() == ScenarioDocumentHashMismatch || draft.DocumentHash != request.DocumentHash {
		adapterErr := core.NewAdapterError(core.CodeDocumentHashMismatch, core.ErrorSecurity)
		return Result{}, adapterErr, nil
	}
	if f.runtime.Scenario() == ScenarioProviderRejection || f.runtime.Scenario() == ScenarioPermanentFailure {
		result := nonFiscalResult(draft, StatusRejected, f.runtime.Now())
		adapterErr := core.NewAdapterError(CodeInvoiceRejected, core.ErrorPermanent)
		return result, adapterErr, nil
	}
	if adapterErr := f.preCommitError(); adapterErr != nil {
		return Result{}, adapterErr, nil
	}
	result := nonFiscalResult(draft, StatusTestIssued, f.runtime.Now())
	result.ProviderDocumentID = "test_invoice_" + core.HashCanonical(draft.DraftID, request.Meta.IdempotencyKey)[:24]
	result.EvidenceRef = "evidence_" + core.HashCanonical(result.ProviderDocumentID)[:24]
	f.results[draft.DraftID] = result
	if f.runtime.Scenario() == ScenarioTimeoutAfterCommit {
		adapterErr := core.NewAdapterError(CodeInvoiceUnknown, core.ErrorAmbiguous)
		adapterErr.Ambiguous, adapterErr.Committed = true, true
		return result, nil, adapterErr
	}
	return result, nil, nil
}

func (f *FakeInvoice) HandleCallback(ctx context.Context, request CallbackRequest) (Result, error) {
	call, err := f.runtime.Begin(request.Meta, true)
	if err != nil {
		return Result{}, err
	}
	if adapterErr := invoiceContextError(ctx); adapterErr != nil {
		call.Finish("timeout", adapterErr, 0)
		return Result{}, adapterErr
	}
	if request.EventID == "" || request.DraftID == "" || request.ProviderDocumentID == "" || !core.IsSHA256(request.DocumentHash) {
		adapterErr := core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
		call.Finish("rejected", adapterErr, 0)
		return Result{}, adapterErr
	}
	result, adapterErr, replayed := f.callbacks.Execute(core.ScopedIdempotencyKey(request.Meta), request.Meta.RequestHash,
		func() (Result, *core.AdapterError, *core.AdapterError) { return f.firstCallback(request) })
	outcome := string(result.Status)
	if replayed {
		outcome = "duplicate_ignored"
	}
	if adapterErr != nil && outcome == "" {
		outcome = "rejected"
	}
	call.Finish(outcome, adapterErr, 1)
	if adapterErr != nil {
		return result, adapterErr
	}
	return result, nil
}

func (f *FakeInvoice) firstCallback(request CallbackRequest) (Result, *core.AdapterError, *core.AdapterError) {
	f.mu.Lock()
	defer f.mu.Unlock()
	draft, exists := f.byDraft[request.DraftID]
	if !exists || draft.TenantID != request.Meta.TenantID || draft.DocumentHash != request.DocumentHash || f.runtime.Scenario() == ScenarioDocumentHashMismatch {
		adapterErr := core.NewAdapterError(core.CodeDocumentHashMismatch, core.ErrorSecurity)
		return Result{}, adapterErr, nil
	}
	if existing, exists := f.results[request.DraftID]; exists {
		if existing.ProviderDocumentID != request.ProviderDocumentID {
			adapterErr := core.NewAdapterError(core.CodeIdempotencyConflict, core.ErrorConflict)
			return Result{}, adapterErr, nil
		}
		return existing, nil, nil
	}
	status := request.Status
	if status != StatusTestIssued && status != StatusRejected && status != StatusCancelled {
		adapterErr := core.NewAdapterError(core.CodeMalformedResponse, core.ErrorMalformed)
		return Result{}, adapterErr, nil
	}
	result := nonFiscalResult(draft, status, f.runtime.Now())
	result.ProviderDocumentID = request.ProviderDocumentID
	result.EvidenceRef = "evidence_" + core.HashCanonical(request.EventID)[:24]
	f.results[draft.DraftID] = result
	return result, nil, nil
}

func (f *FakeInvoice) Cancel(ctx context.Context, request CancelRequest) (Result, error) {
	call, err := f.runtime.Begin(request.Meta, true)
	if err != nil {
		return Result{}, err
	}
	if adapterErr := invoiceContextError(ctx); adapterErr != nil {
		call.Finish("timeout", adapterErr, 0)
		return Result{}, adapterErr
	}
	if request.DraftID == "" || request.ProviderDocumentID == "" || request.ReasonToken == "" {
		adapterErr := core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
		call.Finish("rejected", adapterErr, 0)
		return Result{}, adapterErr
	}
	result, adapterErr, replayed := f.cancels.Execute(core.ScopedIdempotencyKey(request.Meta), request.Meta.RequestHash,
		func() (Result, *core.AdapterError, *core.AdapterError) { return f.firstCancel(request) })
	outcome := string(result.Status)
	if replayed {
		outcome = "replayed"
	}
	if adapterErr != nil && outcome == "" {
		outcome = "rejected"
	}
	call.Finish(outcome, adapterErr, 0)
	if adapterErr != nil {
		return result, adapterErr
	}
	return result, nil
}

func (f *FakeInvoice) firstCancel(request CancelRequest) (Result, *core.AdapterError, *core.AdapterError) {
	f.mu.Lock()
	defer f.mu.Unlock()
	result, exists := f.results[request.DraftID]
	if !exists || result.TenantID != request.Meta.TenantID || result.ProviderDocumentID != request.ProviderDocumentID || result.Status != StatusTestIssued {
		adapterErr := core.NewAdapterError(core.CodePermanentRejection, core.ErrorPermanent)
		return Result{}, adapterErr, nil
	}
	result.Status, result.OccurredAt = StatusCancelled, f.runtime.Now()
	f.results[request.DraftID] = result
	if f.runtime.Scenario() == ScenarioTimeoutAfterCommit {
		adapterErr := core.NewAdapterError(CodeInvoiceUnknown, core.ErrorAmbiguous)
		adapterErr.Ambiguous, adapterErr.Committed = true, true
		return result, nil, adapterErr
	}
	return result, nil, nil
}

func (f *FakeInvoice) CallbackFixtures(draftID string) ([]CallbackRequest, error) {
	f.mu.RLock()
	draft, exists := f.byDraft[draftID]
	f.mu.RUnlock()
	if !exists {
		return nil, errors.New("invoice draft does not exist")
	}
	eventID := "invoice_event_" + core.HashCanonical(draftID)[:24]
	callback := CallbackRequest{Meta: core.RequestMeta{TenantID: draft.TenantID, AggregateID: draftID,
		IdempotencyKey: eventID, RequestHash: core.HashCanonical(eventID, draft.DocumentHash)},
		EventID: eventID, DraftID: draftID, ProviderDocumentID: "test_invoice_" + core.HashCanonical(draftID)[:24],
		DocumentHash: draft.DocumentHash, Status: StatusTestIssued}
	callbacks := []CallbackRequest{callback}
	if f.runtime.Scenario() == ScenarioDuplicateCallback {
		callbacks = append(callbacks, callback)
	}
	return callbacks, nil
}

func nonFiscalResult(draft Draft, status Status, occurredAt time.Time) Result {
	return Result{TenantID: draft.TenantID, DraftID: draft.DraftID, DocumentHash: draft.DocumentHash, Status: status,
		OccurredAt: occurredAt, Fiscal: false, LegalEffect: false, Label: NonFiscalLabel}
}

func (f *FakeInvoice) preCommitError() *core.AdapterError {
	switch f.runtime.Scenario() {
	case ScenarioTimeoutBeforeCommit:
		adapterErr := core.NewAdapterError(core.CodeTimeout, core.ErrorTimeout)
		adapterErr.Retryable = true
		return adapterErr
	case ScenarioTransientFailure:
		adapterErr := core.NewAdapterError(core.CodeTemporaryUnavailable, core.ErrorTransient)
		adapterErr.Retryable = true
		return adapterErr
	case ScenarioRateLimited:
		adapterErr := core.NewAdapterError(core.CodeRateLimited, core.ErrorRateLimit)
		adapterErr.Retryable, adapterErr.RetryAfter = true, 2*time.Second
		return adapterErr
	case ScenarioPermanentFailure, ScenarioValidationReject:
		return core.NewAdapterError(core.CodePermanentRejection, core.ErrorPermanent)
	case ScenarioMalformedResponse:
		return core.NewAdapterError(core.CodeMalformedResponse, core.ErrorMalformed)
	default:
		return nil
	}
}

func invoiceContextError(ctx context.Context) *core.AdapterError {
	select {
	case <-ctx.Done():
		adapterErr := core.NewAdapterError(core.CodeTimeout, core.ErrorTimeout)
		adapterErr.Retryable = true
		return adapterErr
	default:
		return nil
	}
}
