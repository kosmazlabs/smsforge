package payment

import (
	"context"
	"errors"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

var paymentNow = time.Date(2026, 8, 23, 11, 0, 0, 0, time.UTC)

func Test3DSSuccessAndDuplicateCallbackAreIdempotent(t *testing.T) {
	t.Parallel()
	fake := newPayment(t, ScenarioDuplicateCallback)
	session := startPayment(t, fake, "success")
	callbacks, err := fake.CallbackFixtures(session.SessionID)
	if err != nil || len(callbacks) != 2 || callbacks[0].EventID != callbacks[1].EventID {
		t.Fatalf("unexpected duplicate fixtures: %#v %v", callbacks, err)
	}
	first, err := fake.HandleCallback(context.Background(), callbacks[0])
	if err != nil || first.Status != StatusCaptured {
		t.Fatalf("capture failed: %#v %v", first, err)
	}
	second, err := fake.HandleCallback(context.Background(), callbacks[1])
	if err != nil || second != first {
		t.Fatalf("duplicate callback created different result: first=%#v second=%#v err=%v", first, second, err)
	}
}

func Test3DSFailureIsPermanentAndNotCaptured(t *testing.T) {
	t.Parallel()
	fake := newPayment(t, Scenario3DSFailure)
	session := startPayment(t, fake, "failure")
	callbacks, err := fake.CallbackFixtures(session.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	result, err := fake.HandleCallback(context.Background(), callbacks[0])
	assertPaymentError(t, err, Code3DSFailed)
	if result.Status != StatusFailed {
		t.Fatalf("failed 3DS was captured: %#v", result)
	}
}

func TestTimeoutBeforeResultEntersReconciliation(t *testing.T) {
	t.Parallel()
	fake := newPayment(t, ScenarioTimeoutBeforeResult)
	request := startRequest("unknown")
	session, err := fake.Start3DS(context.Background(), request)
	adapterErr := assertPaymentError(t, err, CodePaymentUnknown)
	if !adapterErr.Ambiguous || !adapterErr.Committed || session.Status != StatusReconciling || session.ReconcileAfter.IsZero() {
		t.Fatalf("ambiguous payment was not sent to reconciliation: %#v %#v", session, adapterErr)
	}
	replayed, err := fake.Start3DS(context.Background(), request)
	if err != nil || replayed != session {
		t.Fatalf("payment retry created a second session: %#v %v", replayed, err)
	}
	result, err := fake.Reconcile(context.Background(), LookupRequest{Meta: paymentMeta("lookup", "", "lookup"), SessionID: session.SessionID})
	if err != nil || result.Status != StatusReconciling || result.SessionID != session.SessionID {
		t.Fatalf("reconciliation lookup failed: %#v %v", result, err)
	}
}

func TestAmountOrCurrencyMismatchIsRejected(t *testing.T) {
	t.Parallel()
	fake := newPayment(t, ScenarioAmountMismatch)
	session := startPayment(t, fake, "mismatch")
	callbacks, err := fake.CallbackFixtures(session.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = fake.HandleCallback(context.Background(), callbacks[0])
	assertPaymentError(t, err, core.CodeAmountMismatch)

	valid := newPayment(t, Scenario3DSSuccess)
	validSession := startPayment(t, valid, "currency")
	validCallbacks, _ := valid.CallbackFixtures(validSession.SessionID)
	validCallbacks[0].Amount.Currency = "USD"
	validCallbacks[0].Meta.RequestHash = core.HashCanonical("currency mismatch")
	_, err = valid.HandleCallback(context.Background(), validCallbacks[0])
	assertPaymentError(t, err, core.CodeAmountMismatch)
}

func TestRefundIsExactAndIdempotent(t *testing.T) {
	t.Parallel()
	fake := newPayment(t, ScenarioRefund)
	session := startPayment(t, fake, "refund")
	callbacks, _ := fake.CallbackFixtures(session.SessionID)
	paymentResult, err := fake.HandleCallback(context.Background(), callbacks[0])
	if err != nil {
		t.Fatal(err)
	}
	request := RefundRequest{Meta: paymentMeta("refund", "refund-key", "refund"), SessionID: session.SessionID,
		ProviderTxnToken: paymentResult.ProviderTxnToken, Amount: paymentResult.Amount, ReasonToken: "reason_token"}
	first, err := fake.Refund(context.Background(), request)
	if err != nil || first.Status != StatusRefunded || !first.Amount.Equal(paymentResult.Amount) {
		t.Fatalf("refund failed: %#v %v", first, err)
	}
	second, err := fake.Refund(context.Background(), request)
	if err != nil || second != first {
		t.Fatalf("duplicate refund changed result: first=%#v second=%#v err=%v", first, second, err)
	}
}

func TestRefundAmountMismatchCannotMutatePayment(t *testing.T) {
	t.Parallel()
	fake := newPayment(t, ScenarioRefund)
	session := startPayment(t, fake, "bad-refund")
	callbacks, _ := fake.CallbackFixtures(session.SessionID)
	paymentResult, err := fake.HandleCallback(context.Background(), callbacks[0])
	if err != nil {
		t.Fatal(err)
	}
	request := RefundRequest{Meta: paymentMeta("bad-refund", "bad-refund-key", "bad-refund"),
		SessionID: session.SessionID, ProviderTxnToken: paymentResult.ProviderTxnToken,
		Amount: core.Money{Amount: "1.00", Currency: "TRY"}, ReasonToken: "reason_token"}
	_, err = fake.Refund(context.Background(), request)
	assertPaymentError(t, err, CodeRefundRejected)
	current, err := fake.Reconcile(context.Background(), LookupRequest{Meta: paymentMeta("lookup-after", "", "lookup-after"), SessionID: session.SessionID})
	if err != nil || current.Status != StatusCaptured {
		t.Fatalf("rejected refund mutated captured result: %#v %v", current, err)
	}
}

func TestPaymentRejectsNonExactDecimalInput(t *testing.T) {
	t.Parallel()
	fake := newPayment(t, Scenario3DSSuccess)
	request := startRequest("invalid-decimal")
	request.Amount.Amount = "10.1234567"
	_, err := fake.Start3DS(context.Background(), request)
	assertPaymentError(t, err, core.CodeInvalidRequest)
}

func newPayment(t *testing.T, scenario string) *FakePayment {
	t.Helper()
	fake, err := NewFakePayment(core.ScenarioConfig{Environment: core.EnvironmentTest, ScenarioID: scenario,
		Clock: core.NewManualClock(paymentNow), IDs: core.NewCounterIDSource("payment-" + scenario)})
	if err != nil {
		t.Fatal(err)
	}
	return fake
}

func startPayment(t *testing.T, fake *FakePayment, aggregate string) Session {
	t.Helper()
	session, err := fake.Start3DS(context.Background(), startRequest(aggregate))
	if err != nil {
		t.Fatal(err)
	}
	return session
}

func startRequest(aggregate string) StartRequest {
	return StartRequest{Meta: paymentMeta(aggregate, aggregate+"-key", aggregate), OrderID: "order_" + aggregate,
		Amount: core.Money{Amount: "123.450000", Currency: "TRY"}, PaymentMethodToken: "payment_method_token",
		ReturnTargetToken: "return_target_token"}
}

func paymentMeta(aggregate, key, hashPart string) core.RequestMeta {
	return core.RequestMeta{TenantID: "tenant_synthetic", AggregateID: aggregate, IdempotencyKey: key,
		RequestHash: core.HashCanonical(aggregate, key, hashPart)}
}

func assertPaymentError(t *testing.T, err error, code string) *core.AdapterError {
	t.Helper()
	var adapterErr *core.AdapterError
	if !errors.As(err, &adapterErr) || adapterErr.Code != code {
		t.Fatalf("expected adapter error %q, got %v", code, err)
	}
	return adapterErr
}
func TestPaymentSessionAndIdempotencyAreTenantScoped(t *testing.T) {
	t.Parallel()
	fake := newPayment(t, Scenario3DSSuccess)
	requestA := startRequest("tenant-scope")
	sessionA, err := fake.Start3DS(context.Background(), requestA)
	if err != nil {
		t.Fatal(err)
	}
	requestB := requestA
	requestB.Meta.TenantID = "tenant_other"
	sessionB, err := fake.Start3DS(context.Background(), requestB)
	if err != nil || sessionB.SessionID == sessionA.SessionID || sessionB.TenantID != "tenant_other" {
		t.Fatalf("tenant-scoped key did not create an isolated session: A=%#v B=%#v err=%v", sessionA, sessionB, err)
	}
	callbacks, err := fake.CallbackFixtures(sessionA.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	callbacks[0].Meta.TenantID = "tenant_other"
	_, err = fake.HandleCallback(context.Background(), callbacks[0])
	assertPaymentError(t, err, core.CodeInvalidRequest)
}

func TestPaymentRateLimitIsTypedAndBounded(t *testing.T) {
	t.Parallel()
	fake := newPayment(t, ScenarioRateLimited)
	_, err := fake.Start3DS(context.Background(), startRequest("rate"))
	adapterErr := assertPaymentError(t, err, core.CodeRateLimited)
	if adapterErr.Kind != core.ErrorRateLimit || !adapterErr.Retryable || adapterErr.RetryAfter <= 0 {
		t.Fatalf("invalid rate-limit classification: %#v", adapterErr)
	}
}
