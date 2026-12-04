package phase5

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	billingpg "github.com/kosmazlabs/smsforge/internal/billing/postgres"
	"github.com/kosmazlabs/smsforge/internal/controlapi/phase2"
	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/payment"
	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	testDeployment = "10000000-0000-4000-8000-000000000001"
	testTenantA    = "20000000-0000-4000-8000-000000000001"
	testTenantB    = "20000000-0000-4000-8000-000000000002"
	testActor      = "30000000-0000-4000-8000-000000000001"
	testRequestID  = "40000000-0000-4000-8000-000000000001"
	testIdemKey    = "phase5-payment-key-00000001"
)

var testNow = time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)

type testAuthorizer struct {
	mu         sync.Mutex
	tenant     string
	permission string
}

func (authorizer *testAuthorizer) Authorize(
	_ context.Context,
	principal platformauth.Principal,
	tenantID string,
	permission string,
) (platformauth.Authorization, error) {
	authorizer.mu.Lock()
	authorizer.permission = permission
	authorizer.mu.Unlock()
	if tenantID != authorizer.tenant {
		return platformauth.Authorization{}, platformauth.ErrForbidden
	}
	return platformauth.Authorization{
		Principal: principal, TenantID: tenantID, Permission: permission,
		MembershipID: "50000000-0000-4000-8000-000000000001",
		RoleID:       "50000000-0000-4000-8000-000000000002",
	}, nil
}

type testUUIDs struct {
	mu      sync.Mutex
	counter uint64
}

func (generator *testUUIDs) New() (string, error) {
	generator.mu.Lock()
	defer generator.mu.Unlock()
	generator.counter++
	return fmt.Sprintf("60000000-0000-4000-8000-%012x", generator.counter), nil
}

type fixedClock struct{ at time.Time }

func (clock fixedClock) Now() time.Time { return clock.at }

type testBilling struct {
	BillingRepository
	mu         sync.Mutex
	starts     int
	attempts   int
	scope      platformpg.Scope
	startInput billingpg.StartPayment
	attempt    billingpg.ApplyPaymentAttempt
}

func (repository *testBilling) StartPayment(
	_ context.Context,
	scope platformpg.Scope,
	input billingpg.StartPayment,
) (billingpg.Payment, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.starts++
	repository.scope = scope
	repository.startInput = input
	return billingpg.Payment{
		ID: input.PaymentID, WalletID: input.WalletID, OrderReference: input.OrderReference,
		AmountMinor: input.AmountMinor, Currency: input.Currency, Status: "initiated", CreatedAt: input.At,
	}, nil
}

func (repository *testBilling) ApplyPaymentAttempt(
	_ context.Context,
	_ platformpg.Scope,
	input billingpg.ApplyPaymentAttempt,
) (billingpg.PaymentAttempt, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.attempts++
	repository.attempt = input
	return billingpg.PaymentAttempt{
		AttemptID: input.AttemptID, PaymentID: input.PaymentID,
		Status: "requires_action", UpdatedAt: input.At,
	}, nil
}

type testReporting struct{ ReportingRepository }

type testProtector struct {
	mu        sync.Mutex
	calls     int
	tenantID  string
	plaintext string
}

type testStepUp struct{}

func (testStepUp) Authorize(context.Context, authhttp.Identity, string) error { return nil }

func (protector *testProtector) PaymentMethodToken(
	_ context.Context,
	tenantID string,
	plaintext string,
) ([sha256.Size]byte, error) {
	protector.mu.Lock()
	defer protector.mu.Unlock()
	protector.calls++
	protector.tenantID, protector.plaintext = tenantID, plaintext
	return sha256.Sum256([]byte(tenantID + "\x00" + plaintext)), nil
}

type testPayment struct {
	mu      sync.Mutex
	calls   int
	request payment.StartRequest
}

func (adapter *testPayment) Start3DS(_ context.Context, request payment.StartRequest) (payment.Session, error) {
	adapter.mu.Lock()
	defer adapter.mu.Unlock()
	adapter.calls++
	adapter.request = request
	return payment.Session{
		TenantID: request.Meta.TenantID, SessionID: "provider-session-safe-reference",
		OrderID: request.OrderID, Amount: request.Amount, Status: payment.StatusRequires3DS,
		ChallengeToken: "challenge-must-never-leave-server", CreatedAt: testNow,
	}, nil
}

func (*testPayment) HandleCallback(context.Context, payment.CallbackRequest) (payment.Result, error) {
	return payment.Result{}, nil
}
func (*testPayment) Refund(context.Context, payment.RefundRequest) (payment.RefundResult, error) {
	return payment.RefundResult{}, nil
}
func (*testPayment) Reconcile(context.Context, payment.LookupRequest) (payment.Result, error) {
	return payment.Result{}, nil
}

func TestStartPaymentBindsTenantProtectsSecretsAndReplays(t *testing.T) {
	t.Parallel()
	billing := &testBilling{}
	protector := &testProtector{}
	adapter := &testPayment{}
	handler := newTestHandler(t, billing, protector, adapter, defaultMaxJSONBytes)
	paymentMethodToken := "opaque-method-token-0000000001"
	returnTargetToken := "opaque-return-target-00000001"
	body := `{"amount_minor":12550,"currency":"TRY","payment_method_token":"` + paymentMethodToken +
		`","return_target_token":"` + returnTargetToken + `","order_reference":"order-42","reason_code":"wallet_top_up"}`

	first := performJSON(handler, http.MethodPost, "/v1/payments", testTenantA, testIdemKey, body)
	second := performJSON(handler, http.MethodPost, "/v1/payments", testTenantA, testIdemKey, body)
	if first.Code != http.StatusAccepted || second.Code != http.StatusAccepted {
		t.Fatalf("payment statuses=%d/%d bodies=%s %s", first.Code, second.Code, first.Body.String(), second.Body.String())
	}
	if second.Header().Get("Idempotency-Replayed") != "true" {
		t.Fatal("durable mutation contract did not mark the replay")
	}
	for _, forbidden := range []string{paymentMethodToken, returnTargetToken, "challenge-must-never-leave-server"} {
		if strings.Contains(first.Body.String(), forbidden) || strings.Contains(second.Body.String(), forbidden) {
			t.Fatalf("payment secret leaked in HTTP response: %q", forbidden)
		}
	}
	billing.mu.Lock()
	if billing.starts != 1 || billing.attempts != 1 || billing.scope.DeploymentID != testDeployment ||
		billing.scope.TenantID != testTenantA || billing.scope.ActorID != testActor ||
		billing.startInput.PaymentMethodTokenHash == ([sha256.Size]byte{}) || billing.attempt.RequestHash == ([sha256.Size]byte{}) {
		t.Fatalf("repository binding/calls mismatch: starts=%d attempts=%d scope=%#v", billing.starts, billing.attempts, billing.scope)
	}
	billing.mu.Unlock()
	protector.mu.Lock()
	if protector.calls != 1 || protector.tenantID != testTenantA || protector.plaintext != paymentMethodToken {
		t.Fatalf("token protector binding mismatch: calls=%d tenant=%q plaintext=%q", protector.calls, protector.tenantID, protector.plaintext)
	}
	protector.mu.Unlock()
	adapter.mu.Lock()
	if adapter.calls != 1 || adapter.request.Meta.TenantID != testTenantA || adapter.request.Meta.AggregateID == "" ||
		adapter.request.Meta.IdempotencyKey != testIdemKey || adapter.request.PaymentMethodToken != paymentMethodToken ||
		adapter.request.ReturnTargetToken != returnTargetToken || adapter.request.Amount != (core.Money{Amount: "125.50", Currency: "TRY"}) {
		t.Fatalf("payment adapter binding mismatch: calls=%d request=%#v", adapter.calls, adapter.request)
	}
	adapter.mu.Unlock()
}

func TestTenantSpoofDuplicateSelectorBodySelectorAndBoundsFailClosed(t *testing.T) {
	t.Parallel()
	billing := &testBilling{}
	handler := newTestHandler(t, billing, &testProtector{}, &testPayment{}, 1024)
	validBody := `{"amount_minor":100,"currency":"TRY","payment_method_token":"opaque-method-token-0000000001","return_target_token":"opaque-return-target-00000001","order_reference":"order-1","reason_code":"wallet_top_up"}`

	spoof := performJSON(handler, http.MethodPost, "/v1/payments", testTenantB, testIdemKey, validBody)
	if spoof.Code != http.StatusForbidden {
		t.Fatalf("tenant spoof status=%d body=%s", spoof.Code, spoof.Body.String())
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/payments", strings.NewReader(validBody))
	request.Header["X-Tenant-Id"] = []string{testTenantA, testTenantB}
	request.Header.Set("X-Request-Id", testRequestID)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", testIdemKey)
	duplicate := httptest.NewRecorder()
	handler.ServeHTTP(duplicate, request)
	if duplicate.Code != http.StatusBadRequest {
		t.Fatalf("duplicate tenant selector status=%d body=%s", duplicate.Code, duplicate.Body.String())
	}
	withTenantBody := strings.TrimSuffix(validBody, "}") + `,"tenant_id":"` + testTenantB + `"}`
	unknown := performJSON(handler, http.MethodPost, "/v1/payments", testTenantA, testIdemKey, withTenantBody)
	if unknown.Code != http.StatusBadRequest {
		t.Fatalf("body tenant selector status=%d body=%s", unknown.Code, unknown.Body.String())
	}
	oversized := `{"amount_minor":100,"currency":"TRY","payment_method_token":"` + strings.Repeat("x", 2048) +
		`","return_target_token":"opaque-return-target-00000001","order_reference":"order-1","reason_code":"wallet_top_up"}`
	large := performJSON(handler, http.MethodPost, "/v1/payments", testTenantA, testIdemKey, oversized)
	if large.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status=%d body=%s", large.Code, large.Body.String())
	}
	for _, path := range []string{
		"/v1/payments?limit=201", "/v1/payments?limit=1&limit=2", "/v1/payments?tenant_id=" + testTenantB,
	} {
		response := performJSON(handler, http.MethodGet, path, testTenantA, "", "")
		if response.Code != http.StatusBadRequest {
			t.Fatalf("invalid page %q status=%d body=%s", path, response.Code, response.Body.String())
		}
	}
	billing.mu.Lock()
	defer billing.mu.Unlock()
	if billing.starts != 0 || billing.attempts != 0 {
		t.Fatalf("rejected input reached persistence: starts=%d attempts=%d", billing.starts, billing.attempts)
	}
}

func TestPaymentValidationAndProductionDependenciesFailClosed(t *testing.T) {
	t.Parallel()
	billing := &testBilling{}
	handler := newTestHandler(t, billing, &testProtector{}, &testPayment{}, defaultMaxJSONBytes)
	for name, body := range map[string]string{
		"unknown field": `{"amount_minor":100,"currency":"TRY","payment_method_token":"opaque-method-token-0000000001","return_target_token":"opaque-return-target-00000001","order_reference":"order-1","reason_code":"wallet_top_up","card_number":"4111111111111111"}`,
		"control":       `{"amount_minor":100,"currency":"TRY","payment_method_token":"opaque-method-token-0000000001","return_target_token":"opaque-return-target-00000001","order_reference":"bad\norder","reason_code":"wallet_top_up"}`,
		"float":         `{"amount_minor":1.25,"currency":"TRY","payment_method_token":"opaque-method-token-0000000001","return_target_token":"opaque-return-target-00000001","order_reference":"order-1","reason_code":"wallet_top_up"}`,
	} {
		response := performJSON(handler, http.MethodPost, "/v1/payments", testTenantA, testIdemKey, body)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("%s accepted: %d %s", name, response.Code, response.Body.String())
		}
	}
	store, err := phase2.NewMemoryIdempotencyStore(10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	base := Config{
		DeploymentID: testDeployment, Authorizer: &testAuthorizer{tenant: testTenantA},
		Principals: phase2.PrincipalResolverFunc(testPrincipal), Billing: billing,
		Reporting: &testReporting{}, Protector: &testProtector{}, StepUp: testStepUp{}, Idempotency: store,
		UUIDs: &testUUIDs{}, Clock: fixedClock{at: testNow}, Production: true,
	}
	if _, err = New(base); err == nil {
		t.Fatal("production accepted process-local idempotency and a missing payment adapter")
	}
	base.Payment = &testPayment{}
	if _, err = New(base); err == nil {
		t.Fatal("production accepted process-local idempotency")
	}
}

func TestAdminMutationsRequireVerifiedStepUpBeforeBodyOrRepository(t *testing.T) {
	t.Parallel()
	handler := newTestHandler(t, &testBilling{}, &testProtector{}, &testPayment{}, defaultMaxJSONBytes)
	for _, test := range []struct {
		path string
		body string
	}{
		{"/v1/admin/pricing", `{"tenant_id":"` + testTenantB + `"}`},
		{"/v1/admin/tax-rules", `{"tenant_id":"` + testTenantB + `"}`},
		{"/v1/admin/settlements", `{"tenant_id":"` + testTenantB + `"}`},
		{"/v1/admin/settlements/60000000-0000-4000-8000-000000000001/differences/60000000-0000-4000-8000-000000000002/decision", `{"tenant_id":"` + testTenantB + `"}`},
	} {
		response := performJSON(handler, http.MethodPost, test.path, testTenantA, testIdemKey, test.body)
		if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "step_up_required") {
			t.Fatalf("admin mutation %q bypassed verified step-up: %d %s", test.path, response.Code, response.Body.String())
		}
	}
}

func TestPhase5ConfigurationRequiresStepUpPort(t *testing.T) {
	t.Parallel()
	store, err := phase2.NewMemoryIdempotencyStore(10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_, err = New(Config{
		DeploymentID: testDeployment, Authorizer: &testAuthorizer{tenant: testTenantA},
		Principals: phase2.PrincipalResolverFunc(testPrincipal), Billing: &testBilling{},
		Reporting: &testReporting{}, Protector: &testProtector{}, Payment: &testPayment{},
		Idempotency: store,
	})
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("missing step-up port was not rejected: %v", err)
	}
}

func newTestHandler(
	t *testing.T,
	billing BillingRepository,
	protector PaymentTokenProtector,
	adapter payment.PaymentAdapter,
	maxJSONBytes int64,
) *Handler {
	t.Helper()
	store, err := phase2.NewMemoryIdempotencyStore(100, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := New(Config{
		DeploymentID: testDeployment, Authorizer: &testAuthorizer{tenant: testTenantA},
		Principals: phase2.PrincipalResolverFunc(testPrincipal), Billing: billing,
		Reporting: &testReporting{}, Protector: protector, StepUp: testStepUp{}, Payment: adapter,
		Idempotency: store, UUIDs: &testUUIDs{}, Clock: fixedClock{at: testNow}, MaxJSONBytes: maxJSONBytes,
	})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func testPrincipal(*http.Request) (platformauth.Principal, bool) {
	return platformauth.Principal{SubjectID: testActor, Kind: platformauth.PrincipalUser, Issuer: "https://issuer.example.test"}, true
}

func performJSON(handler http.Handler, method, path, tenantID, idempotencyKey, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("X-Request-Id", testRequestID)
	request.Header.Set("X-Tenant-ID", tenantID)
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	if idempotencyKey != "" {
		request.Header.Set("Idempotency-Key", idempotencyKey)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func TestProblemEnvelopeIsPIIFreeJSON(t *testing.T) {
	t.Parallel()
	handler := newTestHandler(t, &testBilling{}, &testProtector{}, &testPayment{}, defaultMaxJSONBytes)
	secret := "4111111111111111"
	response := performJSON(handler, http.MethodPost, "/v1/payments", testTenantA, testIdemKey, `{"card_number":"`+secret+`"}`)
	if response.Code != http.StatusBadRequest || strings.Contains(response.Body.String(), secret) {
		t.Fatalf("unsafe problem response: %d %s", response.Code, response.Body.String())
	}
	var document map[string]json.RawMessage
	if json.Unmarshal(response.Body.Bytes(), &document) != nil {
		t.Fatalf("problem envelope is not JSON: %s", response.Body.String())
	}
}
