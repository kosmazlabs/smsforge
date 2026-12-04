// Package payment defines an exact-decimal 3-D Secure payment port and deterministic
// FakePayment. It accepts payment-method tokens only; cardholder/card data is forbidden.
package payment

import (
	"context"
	"errors"
	"sync"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

const (
	Scenario3DSSuccess          = "3ds_success"
	Scenario3DSFailure          = "3ds_failure"
	ScenarioTimeoutBeforeResult = "timeout_before_result"
	ScenarioDuplicateCallback   = "duplicate_callback"
	ScenarioRefund              = "refund"
	ScenarioAmountMismatch      = "amount_currency_mismatch"
	ScenarioValidationReject    = "validation_rejection"
	ScenarioTimeoutBeforeCommit = "timeout_before_commit"
	ScenarioTimeoutAfterCommit  = "timeout_after_commit"
	ScenarioTransientFailure    = "transient_failure"
	ScenarioPermanentFailure    = "permanent_failure"
	ScenarioRateLimited         = "rate_limited"
	ScenarioMalformedResponse   = "malformed_response"
)

const (
	Code3DSFailed      = "payment_3ds_failed"
	CodePaymentUnknown = "payment_outcome_unknown"
	CodeRefundRejected = "refund_rejected"
)

type Status string

const (
	StatusRequires3DS Status = "requires_3ds"
	StatusCaptured    Status = "captured"
	StatusFailed      Status = "failed"
	StatusReconciling Status = "reconciling"
	StatusRefunded    Status = "refunded"
)

type StartRequest struct {
	Meta               core.RequestMeta
	OrderID            string
	Amount             core.Money
	PaymentMethodToken string
	ReturnTargetToken  string
}

type Session struct {
	TenantID         string
	SessionID        string
	OrderID          string
	Amount           core.Money
	Status           Status
	ChallengeToken   string
	ProviderTxnToken string
	CreatedAt        time.Time
	ReconcileAfter   time.Time
}

type CallbackRequest struct {
	Meta             core.RequestMeta
	EventID          string
	SessionID        string
	ProviderTxnToken string
	Amount           core.Money
	Authenticated    bool
}

type Result struct {
	TenantID         string
	SessionID        string
	OrderID          string
	ProviderTxnToken string
	Amount           core.Money
	Status           Status
	OccurredAt       time.Time
	EvidenceRef      string
}

type RefundRequest struct {
	Meta             core.RequestMeta
	SessionID        string
	ProviderTxnToken string
	Amount           core.Money
	ReasonToken      string
}

type RefundResult struct {
	TenantID         string
	RefundID         string
	SessionID        string
	Amount           core.Money
	Status           Status
	OccurredAt       time.Time
	ProviderRefToken string
}

type LookupRequest struct {
	Meta      core.RequestMeta
	SessionID string
}

type PaymentAdapter interface {
	Start3DS(context.Context, StartRequest) (Session, error)
	HandleCallback(context.Context, CallbackRequest) (Result, error)
	Refund(context.Context, RefundRequest) (RefundResult, error)
	Reconcile(context.Context, LookupRequest) (Result, error)
}

type FakePayment struct {
	runtime   *core.Runtime
	starts    *core.IdempotencyStore[Session]
	callbacks *core.IdempotencyStore[Result]
	refunds   *core.IdempotencyStore[RefundResult]

	mu       sync.RWMutex
	sessions map[string]Session
	results  map[string]Result
}

var _ PaymentAdapter = (*FakePayment)(nil)

func NewFakePayment(config core.ScenarioConfig) (*FakePayment, error) {
	runtime, err := core.NewRuntime("fake_payment", config, paymentScenarios())
	if err != nil {
		return nil, err
	}
	return &FakePayment{runtime: runtime, starts: core.NewIdempotencyStore[Session](),
		callbacks: core.NewIdempotencyStore[Result](), refunds: core.NewIdempotencyStore[RefundResult](),
		sessions: make(map[string]Session), results: make(map[string]Result)}, nil
}

func paymentScenarios() map[string]struct{} {
	return map[string]struct{}{
		Scenario3DSSuccess: {}, Scenario3DSFailure: {}, ScenarioTimeoutBeforeResult: {},
		ScenarioDuplicateCallback: {}, ScenarioRefund: {}, ScenarioAmountMismatch: {},
		ScenarioValidationReject: {}, ScenarioTimeoutBeforeCommit: {}, ScenarioTimeoutAfterCommit: {},
		ScenarioTransientFailure: {}, ScenarioPermanentFailure: {}, ScenarioRateLimited: {},
		ScenarioMalformedResponse: {},
	}
}

func (f *FakePayment) Records() []core.CallRecord { return f.runtime.Records() }

func (f *FakePayment) Start3DS(ctx context.Context, request StartRequest) (Session, error) {
	call, err := f.runtime.Begin(request.Meta, true)
	if err != nil {
		return Session{}, err
	}
	if adapterErr := paymentContextError(ctx); adapterErr != nil {
		call.Finish("timeout", adapterErr, 0)
		return Session{}, adapterErr
	}
	if request.OrderID == "" || request.PaymentMethodToken == "" || request.ReturnTargetToken == "" || request.Amount.ValidatePositive() != nil {
		adapterErr := core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
		call.Finish("rejected", adapterErr, 0)
		return Session{}, adapterErr
	}
	session, adapterErr, replayed := f.starts.Execute(core.ScopedIdempotencyKey(request.Meta), request.Meta.RequestHash,
		func() (Session, *core.AdapterError, *core.AdapterError) { return f.firstStart(request) })
	outcome := string(session.Status)
	if replayed {
		outcome = "replayed"
	}
	if adapterErr != nil && outcome == "" {
		outcome = "failed"
	}
	call.Finish(outcome, adapterErr, 0)
	if adapterErr != nil {
		return session, adapterErr
	}
	return session, nil
}

func (f *FakePayment) firstStart(request StartRequest) (Session, *core.AdapterError, *core.AdapterError) {
	if adapterErr := f.preCommitError(); adapterErr != nil {
		return Session{}, adapterErr, nil
	}
	now := f.runtime.Now()
	sessionID := "pay_session_" + core.HashCanonical(request.Meta.TenantID, request.OrderID, request.Meta.IdempotencyKey)[:24]
	session := Session{TenantID: request.Meta.TenantID, SessionID: sessionID, OrderID: request.OrderID, Amount: request.Amount,
		Status: StatusRequires3DS, ChallengeToken: "3ds_" + core.HashCanonical(sessionID, "challenge")[:24], CreatedAt: now}
	if f.runtime.Scenario() == ScenarioTimeoutBeforeResult {
		session.Status, session.ReconcileAfter = StatusReconciling, now.Add(time.Minute)
		session.ProviderTxnToken = "txn_" + core.HashCanonical(sessionID)[:24]
	}
	f.mu.Lock()
	f.sessions[sessionID] = session
	f.mu.Unlock()
	if f.runtime.Scenario() == ScenarioTimeoutBeforeResult || f.runtime.Scenario() == ScenarioTimeoutAfterCommit {
		adapterErr := core.NewAdapterError(CodePaymentUnknown, core.ErrorAmbiguous)
		adapterErr.Ambiguous, adapterErr.Committed = true, true
		return session, nil, adapterErr
	}
	return session, nil, nil
}

func (f *FakePayment) HandleCallback(ctx context.Context, request CallbackRequest) (Result, error) {
	call, err := f.runtime.Begin(request.Meta, true)
	if err != nil {
		return Result{}, err
	}
	if adapterErr := paymentContextError(ctx); adapterErr != nil {
		call.Finish("timeout", adapterErr, 0)
		return Result{}, adapterErr
	}
	if request.EventID == "" || request.SessionID == "" || request.ProviderTxnToken == "" || request.Amount.ValidatePositive() != nil {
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

func (f *FakePayment) firstCallback(request CallbackRequest) (Result, *core.AdapterError, *core.AdapterError) {
	f.mu.Lock()
	defer f.mu.Unlock()
	session, exists := f.sessions[request.SessionID]
	if !exists || session.TenantID != request.Meta.TenantID {
		adapterErr := core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
		return Result{}, adapterErr, nil
	}
	if f.runtime.Scenario() == ScenarioAmountMismatch || !session.Amount.Equal(request.Amount) {
		adapterErr := core.NewAdapterError(core.CodeAmountMismatch, core.ErrorSecurity)
		return Result{}, adapterErr, nil
	}
	if existing, exists := f.results[request.SessionID]; exists {
		if existing.ProviderTxnToken != request.ProviderTxnToken {
			adapterErr := core.NewAdapterError(core.CodeIdempotencyConflict, core.ErrorConflict)
			return Result{}, adapterErr, nil
		}
		return existing, nil, nil
	}
	status := StatusCaptured
	if f.runtime.Scenario() == Scenario3DSFailure || !request.Authenticated {
		status = StatusFailed
	}
	result := Result{TenantID: session.TenantID, SessionID: session.SessionID, OrderID: session.OrderID,
		ProviderTxnToken: request.ProviderTxnToken, Amount: session.Amount, Status: status,
		OccurredAt: f.runtime.Now(), EvidenceRef: "evidence_" + core.HashCanonical(request.EventID, request.ProviderTxnToken)[:24]}
	session.Status, session.ProviderTxnToken = status, request.ProviderTxnToken
	f.sessions[session.SessionID] = session
	f.results[session.SessionID] = result
	if status == StatusFailed {
		adapterErr := core.NewAdapterError(Code3DSFailed, core.ErrorPermanent)
		return result, adapterErr, nil
	}
	return result, nil, nil
}

func (f *FakePayment) Refund(ctx context.Context, request RefundRequest) (RefundResult, error) {
	call, err := f.runtime.Begin(request.Meta, true)
	if err != nil {
		return RefundResult{}, err
	}
	if adapterErr := paymentContextError(ctx); adapterErr != nil {
		call.Finish("timeout", adapterErr, 0)
		return RefundResult{}, adapterErr
	}
	if request.SessionID == "" || request.ProviderTxnToken == "" || request.ReasonToken == "" || request.Amount.ValidatePositive() != nil {
		adapterErr := core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
		call.Finish("rejected", adapterErr, 0)
		return RefundResult{}, adapterErr
	}
	refund, adapterErr, replayed := f.refunds.Execute(core.ScopedIdempotencyKey(request.Meta), request.Meta.RequestHash,
		func() (RefundResult, *core.AdapterError, *core.AdapterError) { return f.firstRefund(request) })
	outcome := string(refund.Status)
	if replayed {
		outcome = "replayed"
	}
	if adapterErr != nil && outcome == "" {
		outcome = "rejected"
	}
	call.Finish(outcome, adapterErr, 0)
	if adapterErr != nil {
		return refund, adapterErr
	}
	return refund, nil
}

func (f *FakePayment) firstRefund(request RefundRequest) (RefundResult, *core.AdapterError, *core.AdapterError) {
	f.mu.Lock()
	defer f.mu.Unlock()
	result, exists := f.results[request.SessionID]
	if !exists || result.TenantID != request.Meta.TenantID || result.Status != StatusCaptured || result.ProviderTxnToken != request.ProviderTxnToken || !result.Amount.Equal(request.Amount) {
		adapterErr := core.NewAdapterError(CodeRefundRejected, core.ErrorPermanent)
		return RefundResult{}, adapterErr, nil
	}
	refund := RefundResult{TenantID: request.Meta.TenantID, RefundID: "refund_" + core.HashCanonical(request.SessionID, request.Meta.IdempotencyKey)[:24],
		SessionID: request.SessionID, Amount: request.Amount, Status: StatusRefunded,
		OccurredAt: f.runtime.Now(), ProviderRefToken: "refund_ref_" + core.HashCanonical(request.ProviderTxnToken)[:20]}
	result.Status = StatusRefunded
	f.results[request.SessionID] = result
	session := f.sessions[request.SessionID]
	session.Status = StatusRefunded
	f.sessions[request.SessionID] = session
	if f.runtime.Scenario() == ScenarioTimeoutAfterCommit {
		adapterErr := core.NewAdapterError(CodePaymentUnknown, core.ErrorAmbiguous)
		adapterErr.Ambiguous, adapterErr.Committed = true, true
		return refund, nil, adapterErr
	}
	return refund, nil, nil
}

func (f *FakePayment) Reconcile(ctx context.Context, request LookupRequest) (Result, error) {
	call, err := f.runtime.Begin(request.Meta, false)
	if err != nil {
		return Result{}, err
	}
	if adapterErr := paymentContextError(ctx); adapterErr != nil {
		call.Finish("timeout", adapterErr, 0)
		return Result{}, adapterErr
	}
	f.mu.RLock()
	result, resultExists := f.results[request.SessionID]
	session, sessionExists := f.sessions[request.SessionID]
	f.mu.RUnlock()
	if resultExists && result.TenantID != request.Meta.TenantID {
		resultExists = false
	}
	if sessionExists && session.TenantID != request.Meta.TenantID {
		sessionExists = false
	}
	if resultExists {
		call.Finish(string(result.Status), nil, 0)
		return result, nil
	}
	if !sessionExists {
		adapterErr := core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
		call.Finish("not_found", adapterErr, 0)
		return Result{}, adapterErr
	}
	result = Result{SessionID: session.SessionID, OrderID: session.OrderID,
		ProviderTxnToken: session.ProviderTxnToken, Amount: session.Amount, Status: session.Status,
		OccurredAt: f.runtime.Now(), EvidenceRef: "evidence_" + core.HashCanonical(session.SessionID, "reconcile")[:24]}
	call.Finish(string(result.Status), nil, 0)
	return result, nil
}

// CallbackFixtures returns the same signed-event identity twice for the duplicate
// scenario, allowing consumers to prove inbox/idempotency deduplication.
func (f *FakePayment) CallbackFixtures(sessionID string) ([]CallbackRequest, error) {
	f.mu.RLock()
	session, exists := f.sessions[sessionID]
	f.mu.RUnlock()
	if !exists {
		return nil, errors.New("payment session does not exist")
	}
	eventID := "payment_event_" + core.HashCanonical(sessionID)[:24]
	callback := CallbackRequest{Meta: core.RequestMeta{TenantID: "tenant_synthetic", AggregateID: sessionID,
		IdempotencyKey: eventID, RequestHash: core.HashCanonical(eventID, session.Amount.Amount, session.Amount.Currency)},
		EventID: eventID, SessionID: sessionID, ProviderTxnToken: "txn_" + core.HashCanonical(sessionID)[:24],
		Amount: session.Amount, Authenticated: f.runtime.Scenario() != Scenario3DSFailure}
	callbacks := []CallbackRequest{callback}
	if f.runtime.Scenario() == ScenarioDuplicateCallback {
		callbacks = append(callbacks, callback)
	}
	return callbacks, nil
}

func (f *FakePayment) preCommitError() *core.AdapterError {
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

func paymentContextError(ctx context.Context) *core.AdapterError {
	select {
	case <-ctx.Done():
		adapterErr := core.NewAdapterError(core.CodeTimeout, core.ErrorTimeout)
		adapterErr.Retryable = true
		return adapterErr
	default:
		return nil
	}
}
