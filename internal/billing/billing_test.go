package billing

import (
	"context"
	"crypto/sha256"
	"errors"
	"math"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	paymentadapter "github.com/kosmazlabs/smsforge/internal/integrations/payment"
)

var billingNow = time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)

func TestT47QuoteSnapshotIsDeterministicAcrossPriceChange(t *testing.T) {
	rule := PriceRule{ID: "rule-v1", PriceListID: "list", PriceListVersion: 1, OperatorCode: "*",
		MessageClass: "commercial", MinSegments: 1, UnitMinor: 7, Currency: "TRY", Approved: true,
		EffectiveFrom: billingNow.Add(-time.Hour), RuleHash: sha256.Sum256([]byte("rule-v1")),
		CapabilitySnapshot: map[string]string{"encoding": "gsm7"}}
	request := QuoteRequest{ID: "quote-1", TenantID: "tenant-a", Source: QuoteCampaign,
		SourceReference: "campaign-1", SegmentCount: 2, QuotedAt: billingNow, ExpiresAt: billingNow.Add(time.Hour)}
	first, err := BuildQuote(rule, request)
	if err != nil || first.SubtotalMinor != 14 {
		t.Fatalf("quote=%+v err=%v", first, err)
	}
	rule.PriceListVersion, rule.UnitMinor, rule.RuleHash = 2, 9, sha256.Sum256([]byte("rule-v2"))
	second, err := BuildQuote(rule, QuoteRequest{ID: "quote-2", TenantID: "tenant-a", Source: QuoteCampaign,
		SourceReference: "campaign-2", SegmentCount: 2, QuotedAt: billingNow, ExpiresAt: billingNow.Add(time.Hour)})
	if err != nil || second.SubtotalMinor != 18 || first.SubtotalMinor != 14 || first.Hash == second.Hash {
		t.Fatalf("first=%+v second=%+v err=%v", first, second, err)
	}
}

func TestPricingOverflowAndUnapprovedRuleFailClosed(t *testing.T) {
	rule := PriceRule{ID: "rule", PriceListID: "list", PriceListVersion: 1, MinSegments: 1,
		UnitMinor: 2, Currency: "TRY", EffectiveFrom: billingNow.Add(-time.Hour),
		RuleHash: sha256.Sum256([]byte("rule"))}
	request := QuoteRequest{ID: "quote", TenantID: "tenant", Source: QuoteMessage, SourceReference: "message",
		SegmentCount: math.MaxInt64, QuotedAt: billingNow, ExpiresAt: billingNow.Add(time.Hour)}
	if _, err := BuildQuote(rule, request); !errors.Is(err, ErrPricingNotEffective) {
		t.Fatalf("unapproved rule accepted: %v", err)
	}
	rule.Approved = true
	if _, err := BuildQuote(rule, request); !errors.Is(err, ErrInvalidPricing) {
		t.Fatalf("overflow accepted: %v", err)
	}
}

type taxPort struct {
	decision TaxDecision
	err      error
}

func (port taxPort) Decide(context.Context, TaxRequest) (TaxDecision, error) {
	return port.decision, port.err
}

func TestExternalTaxDecisionUsesExactHalfUpAndFailsClosed(t *testing.T) {
	decision := TaxDecision{Approved: true, ExternalReference: "advisor-1",
		EvidenceHash: sha256.Sum256([]byte("approval")), EffectiveFrom: billingNow.Add(-time.Hour),
		Rates: []TaxRate{{Type: "OIV", Version: 1, BasisPoints: 1000, Order: 1},
			{Type: "VAT", Version: 1, BasisPoints: 2000, Order: 2, CompoundOnPrevious: true}}}
	result, err := CalculateInvoiceTax(context.Background(), taxPort{decision: decision}, TaxRequest{
		TenantID: "tenant-a", Currency: "TRY", Subtotal: 101, InvoiceAt: billingNow})
	if err != nil || result.Lines[0].TaxMinor != 10 || result.Lines[1].BaseMinor != 111 ||
		result.Lines[1].TaxMinor != 22 || result.TotalMinor != 133 {
		t.Fatalf("tax=%+v err=%v", result, err)
	}
	decision.Approved = false
	if _, err := CalculateInvoiceTax(context.Background(), taxPort{decision: decision}, TaxRequest{
		TenantID: "tenant-a", Currency: "TRY", Subtotal: 101, InvoiceAt: billingNow}); !errors.Is(err, ErrTaxDecisionUnavailable) {
		t.Fatalf("unapproved tax accepted: %v", err)
	}
}

func TestPaymentUnknownRequiresReconciliationAndRawPANIsRejected(t *testing.T) {
	config := core.ScenarioConfig{Environment: core.EnvironmentTest, ScenarioID: paymentadapter.ScenarioTimeoutBeforeResult,
		Clock: core.NewManualClock(billingNow), IDs: core.NewCounterIDSource("billing-payment")}
	fake, err := paymentadapter.NewFakePayment(config)
	if err != nil {
		t.Fatal(err)
	}
	orchestrator, _ := NewPaymentOrchestrator(fake)
	meta := core.RequestMeta{TenantID: "tenant-a", AggregateID: "order-1", IdempotencyKey: "payment-1",
		RequestHash: core.HashCanonical("payment-1")}
	outcome, err := orchestrator.Start(context.Background(), paymentadapter.StartRequest{Meta: meta, OrderID: "order-1",
		Amount: core.Money{Amount: "10", Currency: "TRY"}, PaymentMethodToken: "tok_test_123", ReturnTargetToken: "return-1"})
	if err != nil || outcome.State != PaymentUnknown || !outcome.ReconciliationRequired {
		t.Fatalf("outcome=%+v err=%v", outcome, err)
	}
	if _, err := orchestrator.Start(context.Background(), paymentadapter.StartRequest{Meta: meta, OrderID: "order-2",
		Amount: core.Money{Amount: "10", Currency: "TRY"}, PaymentMethodToken: "4111111111111111", ReturnTargetToken: "return-1"}); !errors.Is(err, ErrUnsafePaymentToken) {
		t.Fatalf("raw PAN accepted: %v", err)
	}
}

func TestRefundTimeoutAfterCommitReplaysWithoutSecondEffect(t *testing.T) {
	config := core.ScenarioConfig{Environment: core.EnvironmentTest, ScenarioID: paymentadapter.ScenarioTimeoutAfterCommit,
		Clock: core.NewManualClock(billingNow), IDs: core.NewCounterIDSource("billing-refund")}
	fake, err := paymentadapter.NewFakePayment(config)
	if err != nil {
		t.Fatal(err)
	}
	startMeta := core.RequestMeta{TenantID: "tenant_synthetic", AggregateID: "order-refund",
		IdempotencyKey: "payment-refund", RequestHash: core.HashCanonical("payment-refund")}
	session, _ := fake.Start3DS(context.Background(), paymentadapter.StartRequest{Meta: startMeta,
		OrderID: "order-refund", Amount: core.Money{Amount: "10", Currency: "TRY"},
		PaymentMethodToken: "tok_test_refund", ReturnTargetToken: "return-refund"})
	callbacks, err := fake.CallbackFixtures(session.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	result, err := fake.HandleCallback(context.Background(), callbacks[0])
	if err != nil || result.Status != paymentadapter.StatusCaptured {
		t.Fatalf("capture=%+v err=%v", result, err)
	}
	orchestrator, _ := NewPaymentOrchestrator(fake)
	refundMeta := core.RequestMeta{TenantID: "tenant_synthetic", AggregateID: session.SessionID,
		IdempotencyKey: "refund-1", RequestHash: core.HashCanonical("refund-1", result.Amount.Amount)}
	request := paymentadapter.RefundRequest{Meta: refundMeta, SessionID: session.SessionID,
		ProviderTxnToken: result.ProviderTxnToken, Amount: result.Amount, ReasonToken: "customer_refund"}
	unknown, err := orchestrator.Refund(context.Background(), request)
	if err != nil || unknown.State != PaymentUnknown || !unknown.ReconciliationRequired ||
		unknown.Result.Status != paymentadapter.StatusRefunded {
		t.Fatalf("unknown=%+v err=%v", unknown, err)
	}
	replayed, err := orchestrator.Refund(context.Background(), request)
	if err != nil || replayed.State != PaymentSucceeded || replayed.ReconciliationRequired ||
		replayed.Result.RefundID != unknown.Result.RefundID {
		t.Fatalf("replayed=%+v err=%v", replayed, err)
	}
}

func FuzzBuildQuoteNeverProducesNegative(f *testing.F) {
	f.Add(uint64(2), int64(7))
	f.Fuzz(func(t *testing.T, segments uint64, unit int64) {
		rule := PriceRule{ID: "rule", PriceListID: "list", PriceListVersion: 1, MinSegments: 1,
			UnitMinor: unit, Currency: "TRY", Approved: true, EffectiveFrom: billingNow.Add(-time.Hour),
			RuleHash: sha256.Sum256([]byte("rule"))}
		quote, err := BuildQuote(rule, QuoteRequest{ID: "quote", TenantID: "tenant", Source: QuoteMessage,
			SourceReference: "message", SegmentCount: segments, QuotedAt: billingNow, ExpiresAt: billingNow.Add(time.Hour)})
		if err == nil && quote.SubtotalMinor <= 0 {
			t.Fatalf("non-positive quote: %+v", quote)
		}
	})
}
