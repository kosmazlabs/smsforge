// Package phase5 exposes the tenant and platform finance/reporting HTTP boundary.
package phase5

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	billingpg "github.com/kosmazlabs/smsforge/internal/billing/postgres"
	"github.com/kosmazlabs/smsforge/internal/controlapi/phase2"
	"github.com/kosmazlabs/smsforge/internal/integrations/payment"
	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
	reportingpg "github.com/kosmazlabs/smsforge/internal/reporting/postgres"
)

var (
	ErrInvalidConfig      = errors.New("phase5 http: invalid configuration")
	ErrInvalidRequest     = errors.New("phase5 http: invalid request")
	ErrProtectionFailed   = errors.New("phase5 http: payment token protection failed")
	ErrPaymentUnavailable = errors.New("phase5 http: payment integration unavailable")
)

const (
	PermissionWalletRead           = "finance.wallet.read"
	PermissionLedgerRead           = "finance.ledger.read"
	PermissionPricingRead          = "finance.pricing.read"
	PermissionPricingManage        = "finance.pricing.manage"
	PermissionTaxesRead            = "finance.taxes.read"
	PermissionTaxesManage          = "finance.taxes.manage"
	PermissionPaymentsRead         = "finance.payments.read"
	PermissionPaymentsManage       = "finance.payments.manage"
	PermissionInvoicesRead         = "finance.invoices.read"
	PermissionReconciliationRead   = "finance.reconciliation.read"
	PermissionReconciliationManage = "finance.reconciliation.manage"
	PermissionReportsRead          = "reports.read"
	PermissionReportsExport        = "reports.export"
)

type BillingRepository interface {
	Wallets(context.Context, platformpg.Scope) (json.RawMessage, error)
	Ledger(context.Context, platformpg.Scope, billingpg.PageRequest, string, *time.Time, *time.Time) (billingpg.Page, error)
	Pricing(context.Context, platformpg.Scope, time.Time) (json.RawMessage, error)
	Taxes(context.Context, platformpg.Scope, time.Time) (json.RawMessage, error)
	Packages(context.Context, platformpg.Scope, time.Time) (json.RawMessage, error)
	StartPayment(context.Context, platformpg.Scope, billingpg.StartPayment) (billingpg.Payment, error)
	ApplyPaymentAttempt(context.Context, platformpg.Scope, billingpg.ApplyPaymentAttempt) (billingpg.PaymentAttempt, error)
	Payments(context.Context, platformpg.Scope, billingpg.PageRequest, string) (billingpg.Page, error)
	Payment(context.Context, platformpg.Scope, string) (billingpg.Payment, error)
	Invoices(context.Context, platformpg.Scope, billingpg.PageRequest, string) (billingpg.Page, error)
	Invoice(context.Context, platformpg.Scope, string) (json.RawMessage, error)
	CreatePriceList(context.Context, platformpg.Scope, billingpg.PriceListInput) (json.RawMessage, error)
	CreateTaxRules(context.Context, platformpg.Scope, billingpg.TaxRulesInput) (json.RawMessage, error)
	Settlements(context.Context, platformpg.Scope, billingpg.PageRequest, string) (billingpg.Page, error)
	Settlement(context.Context, platformpg.Scope, string) (json.RawMessage, error)
	OpenSettlement(context.Context, platformpg.Scope, billingpg.SettlementOpen) (json.RawMessage, error)
	ResolveSettlement(context.Context, platformpg.Scope, billingpg.SettlementDecision) (json.RawMessage, error)
}

type ReportingRepository interface {
	Report(context.Context, platformpg.Scope, string, time.Time, time.Time) (json.RawMessage, error)
	Enqueue(context.Context, platformpg.Scope, reportingpg.ExportInput) (json.RawMessage, error)
	Exports(context.Context, platformpg.Scope, reportingpg.PageRequest, string, string) (reportingpg.ExportPage, error)
	Export(context.Context, platformpg.Scope, string) (json.RawMessage, error)
}

type PaymentTokenProtector interface {
	PaymentMethodToken(context.Context, string, string) ([sha256.Size]byte, error)
}

type StepUpAuthorizer interface {
	Authorize(context.Context, authhttp.Identity, string) error
}

type Clock interface{ Now() time.Time }
type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

type Config struct {
	DeploymentID string
	Authorizer   platformauth.Authorizer
	Principals   phase2.PrincipalResolver
	Billing      BillingRepository
	Reporting    ReportingRepository
	Protector    PaymentTokenProtector
	StepUp       StepUpAuthorizer
	Payment      payment.PaymentAdapter
	Idempotency  phase2.IdempotencyStore
	UUIDs        phase2.UUIDGenerator
	Clock        Clock
	Production   bool
	MaxJSONBytes int64
}

type Handler struct {
	deploymentID string
	authorizer   platformauth.Authorizer
	principals   phase2.PrincipalResolver
	billing      BillingRepository
	reporting    ReportingRepository
	protector    PaymentTokenProtector
	stepUp       StepUpAuthorizer
	payment      payment.PaymentAdapter
	idempotency  phase2.IdempotencyStore
	uuids        phase2.UUIDGenerator
	clock        Clock
	maxJSONBytes int64
	mux          *http.ServeMux
}

type errorEnvelope struct {
	Error struct {
		Code      string         `json:"code"`
		Message   string         `json:"message"`
		RequestID string         `json:"request_id"`
		Retryable bool           `json:"retryable"`
		Details   map[string]any `json:"details"`
	} `json:"error"`
}

type unavailablePayment struct{}

func (unavailablePayment) Start3DS(context.Context, payment.StartRequest) (payment.Session, error) {
	return payment.Session{}, ErrPaymentUnavailable
}
func (unavailablePayment) HandleCallback(context.Context, payment.CallbackRequest) (payment.Result, error) {
	return payment.Result{}, ErrPaymentUnavailable
}
func (unavailablePayment) Refund(context.Context, payment.RefundRequest) (payment.RefundResult, error) {
	return payment.RefundResult{}, ErrPaymentUnavailable
}
func (unavailablePayment) Reconcile(context.Context, payment.LookupRequest) (payment.Result, error) {
	return payment.Result{}, ErrPaymentUnavailable
}
