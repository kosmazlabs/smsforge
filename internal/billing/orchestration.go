package billing

import (
	"context"
	"errors"
	"strings"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	invoiceadapter "github.com/kosmazlabs/smsforge/internal/integrations/invoice"
	paymentadapter "github.com/kosmazlabs/smsforge/internal/integrations/payment"
)

var ErrUnsafePaymentToken = errors.New("unsafe payment token")

type PaymentState string

const (
	PaymentRequiresAction PaymentState = "requires_action"
	PaymentUnknown        PaymentState = "unknown"
	PaymentSucceeded      PaymentState = "succeeded"
	PaymentFailed         PaymentState = "failed"
)

type PaymentOutcome struct {
	State                  PaymentState
	Session                paymentadapter.Session
	Result                 paymentadapter.Result
	ReconciliationRequired bool
}

type RefundOutcome struct {
	State                  PaymentState
	Result                 paymentadapter.RefundResult
	ReconciliationRequired bool
}

type PaymentOrchestrator struct{ adapter paymentadapter.PaymentAdapter }

func NewPaymentOrchestrator(adapter paymentadapter.PaymentAdapter) (*PaymentOrchestrator, error) {
	if adapter == nil {
		return nil, ErrInvalidPricing
	}
	return &PaymentOrchestrator{adapter: adapter}, nil
}

func (orchestrator *PaymentOrchestrator) Start(ctx context.Context, request paymentadapter.StartRequest) (PaymentOutcome, error) {
	if unsafeRawCardToken(request.PaymentMethodToken) {
		return PaymentOutcome{}, ErrUnsafePaymentToken
	}
	session, err := orchestrator.adapter.Start3DS(ctx, request)
	if err != nil {
		if ambiguous(err) {
			return PaymentOutcome{State: PaymentUnknown, Session: session, ReconciliationRequired: true}, nil
		}
		return PaymentOutcome{State: PaymentFailed, Session: session}, err
	}
	return PaymentOutcome{State: PaymentRequiresAction, Session: session}, nil
}

func (orchestrator *PaymentOrchestrator) Reconcile(ctx context.Context, request paymentadapter.LookupRequest) (PaymentOutcome, error) {
	result, err := orchestrator.adapter.Reconcile(ctx, request)
	if err != nil {
		if ambiguous(err) {
			return PaymentOutcome{State: PaymentUnknown, Result: result, ReconciliationRequired: true}, nil
		}
		return PaymentOutcome{State: PaymentFailed, Result: result}, err
	}
	state := PaymentFailed
	if result.Status == paymentadapter.StatusCaptured || result.Status == paymentadapter.StatusRefunded {
		state = PaymentSucceeded
	}
	return PaymentOutcome{State: state, Result: result}, nil
}

func (orchestrator *PaymentOrchestrator) Refund(ctx context.Context, request paymentadapter.RefundRequest) (RefundOutcome, error) {
	if unsafeRawCardToken(request.ProviderTxnToken) {
		return RefundOutcome{}, ErrUnsafePaymentToken
	}
	result, err := orchestrator.adapter.Refund(ctx, request)
	if err != nil {
		if ambiguous(err) {
			return RefundOutcome{State: PaymentUnknown, Result: result, ReconciliationRequired: true}, nil
		}
		return RefundOutcome{State: PaymentFailed, Result: result}, err
	}
	if result.Status != paymentadapter.StatusRefunded {
		return RefundOutcome{}, core.NewAdapterError(core.CodeMalformedResponse, core.ErrorMalformed)
	}
	return RefundOutcome{State: PaymentSucceeded, Result: result}, nil
}

type InvoiceOutcome struct {
	Result                 invoiceadapter.Result
	ReconciliationRequired bool
}

type InvoiceOrchestrator struct{ adapter invoiceadapter.InvoiceAdapter }

func NewInvoiceOrchestrator(adapter invoiceadapter.InvoiceAdapter) (*InvoiceOrchestrator, error) {
	if adapter == nil {
		return nil, ErrInvalidPricing
	}
	return &InvoiceOrchestrator{adapter: adapter}, nil
}

func (orchestrator *InvoiceOrchestrator) Issue(ctx context.Context, request invoiceadapter.IssueRequest) (InvoiceOutcome, error) {
	result, err := orchestrator.adapter.Issue(ctx, request)
	if err != nil && ambiguous(err) {
		return InvoiceOutcome{Result: result, ReconciliationRequired: true}, nil
	}
	if err != nil {
		return InvoiceOutcome{Result: result}, err
	}
	if result.Fiscal || result.LegalEffect || result.Label != invoiceadapter.NonFiscalLabel {
		return InvoiceOutcome{}, core.NewAdapterError(core.CodeMalformedResponse, core.ErrorSecurity)
	}
	return InvoiceOutcome{Result: result}, nil
}

type Event struct {
	ID, TenantID, Type, AggregateType, AggregateID string
	OccurredAt                                     time.Time
	PayloadHash                                    [32]byte
}

// AtomicCommitPort is the transaction-side event boundary. Its production
// implementation must persist business state and the canonical messaging
// outbox row in one PostgreSQL transaction; this package never creates a second
// generic outbox.
type AtomicCommitPort interface {
	Commit(context.Context, []Event) error
}

func ambiguous(err error) bool {
	var adapterError *core.AdapterError
	return errors.As(err, &adapterError) && adapterError.Ambiguous
}

func unsafeRawCardToken(token string) bool {
	if token == "" || len(token) > 256 || strings.TrimSpace(token) != token || strings.ContainsAny(token, "\r\n\x00") {
		return true
	}
	if len(token) < 12 || len(token) > 19 {
		return false
	}
	for _, character := range token {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}
