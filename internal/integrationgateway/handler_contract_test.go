package integrationgateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/esign"
	"github.com/kosmazlabs/smsforge/internal/integrations/invoice"
	"github.com/kosmazlabs/smsforge/internal/integrations/iys"
	"github.com/kosmazlabs/smsforge/internal/integrations/kep"
	"github.com/kosmazlabs/smsforge/internal/integrations/payment"
	"github.com/kosmazlabs/smsforge/internal/integrations/registry"
)

const (
	tenantA = "11111111-1111-4111-8111-111111111111"
	tenantB = "22222222-2222-4222-8222-222222222222"
)

var requestSequence atomic.Uint64

type observedResponse struct {
	status  int
	header  http.Header
	body    []byte
	decoded struct {
		Outcome   string         `json:"outcome"`
		RequestID string         `json:"request_id"`
		Data      map[string]any `json:"data"`
		Error     *struct {
			Code         string         `json:"code"`
			Kind         core.ErrorKind `json:"kind"`
			Retryable    bool           `json:"retryable"`
			Ambiguous    bool           `json:"ambiguous"`
			Committed    bool           `json:"committed"`
			RetryAfterMS int64          `json:"retry_after_ms"`
		} `json:"error"`
	}
}

func TestFixtureHTTPContractExposesAllSixAdapters(t *testing.T) {
	server, handler := fixtureServer(t, nil)
	hash := core.HashCanonical("synthetic-body")
	cases := []struct {
		name        string
		path        string
		body        string
		integration Integration
		scenario    string
	}{
		{"iys", "/v1/iys/check", `{"brand_token":"brand_synthetic","recipient_token":"recipient_synthetic","message_class":"commercial"}`, IntegrationIYS, "onay"},
		{"kep", "/v1/kep/send", fmt.Sprintf(`{"kep_address_token":"kep_synthetic","purpose":"onboarding","subject_token":"subject_synthetic","body_object_ref":"object/synthetic","body_sha256":%q,"attachments":[]}`, hash), IntegrationKEP, "success"},
		{"esign", "/v1/esign/challenges", fmt.Sprintf(`{"principal_id":"principal_synthetic","purpose":"sender_authorization","payload_hash":%q,"ttl_seconds":300}`, hash), IntegrationESign, "valid"},
		{"payment", "/v1/payments/3ds/sessions", `{"order_id":"order_synthetic","amount":{"amount":"10.25","currency":"TRY"},"payment_method_token":"payment_method_synthetic","return_target_token":"return_synthetic"}`, IntegrationPayment, "3ds_success"},
		{"invoice", "/v1/invoices/drafts", fmt.Sprintf(`{"customer_account_token":"account_synthetic","invoice_reference":"invoice_synthetic","total":{"amount":"10.25","currency":"TRY"},"tax_policy_version":"test-v1","line_manifest_hash":%q}`, hash), IntegrationInvoice, "issue"},
		{"registry", "/v1/registry/companies/lookup", `{"tax_number_token":"tax_synthetic","registry_number_token":"registry_synthetic","expected_name_token":"name_synthetic"}`, IntegrationRegistry, "company_match"},
	}
	for index, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			response := postFixture(t, server, test.path, tenantA, fmt.Sprintf("success-%d", index), test.body, nil)
			if response.status != http.StatusOK || response.decoded.Outcome != "succeeded" || response.decoded.Error != nil {
				t.Fatalf("response = status %d body %s", response.status, response.body)
			}
			if response.header.Get(headerAdapter) != string(test.integration) || response.header.Get(headerScenario) != test.scenario {
				t.Fatalf("fixture headers = %q / %q", response.header.Get(headerAdapter), response.header.Get(headerScenario))
			}
			if response.header.Get("Cache-Control") != "no-store" || response.header.Get("X-Content-Type-Options") != "nosniff" {
				t.Fatalf("sensitive response headers missing: %#v", response.header)
			}
		})
	}
	if len(handler.routes) != 17 {
		t.Fatalf("route count = %d", len(handler.routes))
	}
	var sideEffects int
	for _, route := range handler.routes {
		if route.sideEffect {
			sideEffects++
		}
	}
	if sideEffects != 11 {
		t.Fatalf("side-effect route count = %d, want 11", sideEffects)
	}
}

func TestFixtureHTTPStatefulOperations(t *testing.T) {
	server, _ := fixtureServer(t, nil)
	hash := core.HashCanonical("stateful-synthetic-body")

	iysChange := postFixture(t, server, "/v1/iys/changes", tenantA, "iys-stateful",
		`{"brand_token":"brand_stateful","recipient_token":"recipient_stateful","status":"RET","occurred_at":"2026-01-01T00:00:00Z","source":"fixture"}`, nil)
	assertStatus(t, iysChange, http.StatusOK)
	assertStatus(t, postFixture(t, server, "/v1/iys/pull", tenantA, "",
		`{"brand_token":"brand_stateful","cursor":"","limit":10}`, nil), http.StatusOK)

	kepSend := postFixture(t, server, "/v1/kep/send", tenantA, "kep-stateful",
		fmt.Sprintf(`{"kep_address_token":"kep_stateful","purpose":"contract","subject_token":"subject_stateful","body_object_ref":"object/stateful","body_sha256":%q,"attachments":[]}`, hash), nil)
	assertStatus(t, kepSend, http.StatusOK)
	kepID := requiredString(t, kepSend, "provider_message_id")
	assertStatus(t, postFixture(t, server, "/v1/kep/receipt", tenantA, "",
		fmt.Sprintf(`{"provider_message_id":%q}`, kepID), nil), http.StatusOK)
	assertStatus(t, postFixture(t, server, "/v1/kep/inbox", tenantA, "",
		`{"cursor":"","limit":10}`, nil), http.StatusOK)

	challenge := postFixture(t, server, "/v1/esign/challenges", tenantA, "esign-challenge-stateful",
		fmt.Sprintf(`{"principal_id":"principal_stateful","purpose":"authorization","payload_hash":%q,"ttl_seconds":300}`, hash), nil)
	assertStatus(t, challenge, http.StatusOK)
	challengeID := requiredString(t, challenge, "challenge_id")
	assertStatus(t, postFixture(t, server, "/v1/esign/verifications", tenantA, "esign-verify-stateful",
		fmt.Sprintf(`{"challenge_id":%q,"principal_id":"principal_stateful","purpose":"authorization","payload_hash":%q,"signature_object_ref":"object/signature-stateful","signer_token":"signer_stateful","expected_signer_token":"signer_stateful"}`, challengeID, hash), nil), http.StatusOK)

	paymentSession := postFixture(t, server, "/v1/payments/3ds/sessions", tenantA, "payment-start-stateful",
		`{"order_id":"order_stateful","amount":{"amount":"23.50","currency":"TRY"},"payment_method_token":"payment_method_stateful","return_target_token":"return_stateful"}`, nil)
	assertStatus(t, paymentSession, http.StatusOK)
	sessionID := requiredString(t, paymentSession, "session_id")
	providerTransaction := "txn_stateful"
	assertStatus(t, postFixture(t, server, "/v1/payments/callbacks", tenantA, "payment-callback-stateful",
		fmt.Sprintf(`{"event_id":"payment_event_stateful","session_id":%q,"provider_txn_token":%q,"amount":{"amount":"23.50","currency":"TRY"},"authenticated":true}`, sessionID, providerTransaction), nil), http.StatusOK)
	assertStatus(t, postFixture(t, server, "/v1/payments/reconcile", tenantA, "",
		fmt.Sprintf(`{"session_id":%q}`, sessionID), nil), http.StatusOK)
	assertStatus(t, postFixture(t, server, "/v1/payments/refunds", tenantA, "payment-refund-stateful",
		fmt.Sprintf(`{"session_id":%q,"provider_txn_token":%q,"amount":{"amount":"23.50","currency":"TRY"},"reason_token":"reason_stateful"}`, sessionID, providerTransaction), nil), http.StatusOK)

	invoiceDraft := postFixture(t, server, "/v1/invoices/drafts", tenantA, "invoice-draft-stateful",
		fmt.Sprintf(`{"customer_account_token":"account_stateful","invoice_reference":"invoice_stateful","total":{"amount":"23.50","currency":"TRY"},"tax_policy_version":"test-v1","line_manifest_hash":%q}`, hash), nil)
	assertStatus(t, invoiceDraft, http.StatusOK)
	draftID := requiredString(t, invoiceDraft, "draft_id")
	documentHash := requiredString(t, invoiceDraft, "document_hash")
	issued := postFixture(t, server, "/v1/invoices/issues", tenantA, "invoice-issue-stateful",
		fmt.Sprintf(`{"draft_id":%q,"document_hash":%q}`, draftID, documentHash), nil)
	assertStatus(t, issued, http.StatusOK)
	providerDocumentID := requiredString(t, issued, "provider_document_id")
	assertStatus(t, postFixture(t, server, "/v1/invoices/callbacks", tenantA, "invoice-callback-stateful",
		fmt.Sprintf(`{"event_id":"invoice_event_stateful","draft_id":%q,"provider_document_id":%q,"document_hash":%q,"status":"test_issued"}`, draftID, providerDocumentID, documentHash), nil), http.StatusOK)
	cancelled := postFixture(t, server, "/v1/invoices/cancellations", tenantA, "invoice-cancel-stateful",
		fmt.Sprintf(`{"draft_id":%q,"provider_document_id":%q,"reason_token":"reason_stateful"}`, draftID, providerDocumentID), nil)
	assertStatus(t, cancelled, http.StatusOK)
	if cancelled.decoded.Data["fiscal"] != false || cancelled.decoded.Data["legal_effect"] != false {
		t.Fatalf("fake invoice gained legal effect: %s", cancelled.body)
	}
}

func TestCanonicalScenarioErrorsMapToStableHTTP(t *testing.T) {
	body := `{"brand_token":"brand_synthetic","recipient_token":"recipient_synthetic","status":"ONAY","occurred_at":"2026-01-01T00:00:00Z","source":"local_fixture"}`
	cases := []struct {
		scenario string
		status   int
		kind     core.ErrorKind
		code     string
	}{
		{iys.ScenarioPermanentFailure, http.StatusUnprocessableEntity, core.ErrorPermanent, core.CodePermanentRejection},
		{iys.ScenarioTransientFailure, http.StatusServiceUnavailable, core.ErrorTransient, iys.CodeIYSUnavailable},
		{iys.ScenarioTimeoutBeforeCommit, http.StatusGatewayTimeout, core.ErrorTimeout, iys.CodeIYSUnavailable},
		{iys.ScenarioRateLimited, http.StatusTooManyRequests, core.ErrorRateLimit, core.CodeRateLimited},
		{iys.ScenarioMalformedResponse, http.StatusBadGateway, core.ErrorMalformed, core.CodeMalformedResponse},
	}
	for _, test := range cases {
		t.Run(test.scenario, func(t *testing.T) {
			server, _ := fixtureServer(t, map[string]string{"IYS_FAKE_SCENARIO": test.scenario})
			response := postFixture(t, server, "/v1/iys/changes", tenantA, "scenario-case", body,
				map[string]string{headerScenario: test.scenario})
			if response.status != test.status || response.decoded.Error == nil ||
				response.decoded.Error.Kind != test.kind || response.decoded.Error.Code != test.code {
				t.Fatalf("response = status %d body %s", response.status, response.body)
			}
			if test.kind == core.ErrorRateLimit && response.header.Get("Retry-After") != "2" {
				t.Fatalf("Retry-After = %q", response.header.Get("Retry-After"))
			}
		})
	}
}

func TestEveryAdapterHasARegisteredHTTPFailureFixture(t *testing.T) {
	hash := core.HashCanonical("failure-fixture")
	cases := []struct {
		name     string
		override map[string]string
		path     string
		body     string
		status   int
	}{
		{"iys", map[string]string{"IYS_FAKE_SCENARIO": iys.ScenarioTransientFailure}, "/v1/iys/changes",
			`{"brand_token":"brand","recipient_token":"recipient","status":"ONAY","occurred_at":"2026-01-01T00:00:00Z","source":"fixture"}`, http.StatusServiceUnavailable},
		{"kep", map[string]string{"KEP_FAKE_SCENARIO": kep.ScenarioTransientFailure}, "/v1/kep/send",
			fmt.Sprintf(`{"kep_address_token":"kep","purpose":"onboarding","subject_token":"subject","body_object_ref":"object/body","body_sha256":%q,"attachments":[]}`, hash), http.StatusServiceUnavailable},
		{"esign", map[string]string{"ESIGN_FAKE_SCENARIO": esign.ScenarioTimeoutBeforeCommit}, "/v1/esign/challenges",
			fmt.Sprintf(`{"principal_id":"principal","purpose":"authorization","payload_hash":%q,"ttl_seconds":300}`, hash), http.StatusGatewayTimeout},
		{"payment", map[string]string{"PAYMENT_FAKE_SCENARIO": payment.ScenarioRateLimited}, "/v1/payments/3ds/sessions",
			`{"order_id":"order","amount":{"amount":"10","currency":"TRY"},"payment_method_token":"method","return_target_token":"return"}`, http.StatusTooManyRequests},
		{"invoice", map[string]string{"INVOICE_FAKE_SCENARIO": invoice.ScenarioPermanentFailure}, "/v1/invoices/drafts",
			fmt.Sprintf(`{"customer_account_token":"account","invoice_reference":"reference","total":{"amount":"10","currency":"TRY"},"tax_policy_version":"test-v1","line_manifest_hash":%q}`, hash), http.StatusUnprocessableEntity},
		{"registry", map[string]string{"REGISTRY_FAKE_SCENARIO": registry.ScenarioMalformedResponse}, "/v1/registry/companies/lookup",
			`{"tax_number_token":"tax","registry_number_token":"registry","expected_name_token":"name"}`, http.StatusBadGateway},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			server, _ := fixtureServer(t, test.override)
			response := postFixture(t, server, test.path, tenantA, "failure-fixture-key", test.body, nil)
			if response.status != test.status || response.decoded.Error == nil {
				t.Fatalf("response = status %d body %s", response.status, response.body)
			}
		})
	}
}

func TestAmbiguousResultReplaysAndConflictsIdempotently(t *testing.T) {
	server, _ := fixtureServer(t, map[string]string{"IYS_FAKE_SCENARIO": iys.ScenarioTimeoutAfterCommit})
	body := `{"brand_token":"brand_synthetic","recipient_token":"recipient_synthetic","status":"ONAY","occurred_at":"2026-01-01T00:00:00Z","source":"local_fixture"}`
	headers := map[string]string{headerScenario: iys.ScenarioTimeoutAfterCommit}
	first := postFixture(t, server, "/v1/iys/changes", tenantA, "ambiguous-key", body, headers)
	if first.status != http.StatusAccepted || first.decoded.Outcome != "unknown" || first.decoded.Error == nil ||
		!first.decoded.Error.Ambiguous || !first.decoded.Error.Committed || first.decoded.Data["change_id"] == "" {
		t.Fatalf("first response = status %d body %s", first.status, first.body)
	}
	replay := postFixture(t, server, "/v1/iys/changes", tenantA, "ambiguous-key", body, headers)
	if replay.status != http.StatusOK || replay.decoded.Data["change_id"] != first.decoded.Data["change_id"] {
		t.Fatalf("replay response = status %d body %s", replay.status, replay.body)
	}
	changed := `{"brand_token":"brand_synthetic","recipient_token":"recipient_synthetic","status":"RET","occurred_at":"2026-01-01T00:00:00Z","source":"local_fixture"}`
	conflict := postFixture(t, server, "/v1/iys/changes", tenantA, "ambiguous-key", changed, headers)
	if conflict.status != http.StatusConflict || conflict.decoded.Error == nil || conflict.decoded.Error.Code != core.CodeIdempotencyConflict {
		t.Fatalf("conflict response = status %d body %s", conflict.status, conflict.body)
	}
}

func TestIdempotencyHashUsesCanonicalJSONSemantics(t *testing.T) {
	server, _ := fixtureServer(t, nil)
	first := postFixture(t, server, "/v1/payments/3ds/sessions", tenantA, "canonical-money-key",
		`{"order_id":"canonical_order","amount":{"amount":"10.00","currency":"TRY"},"payment_method_token":"method","return_target_token":"return"}`, nil)
	assertStatus(t, first, http.StatusOK)
	reformatted := postFixture(t, server, "/v1/payments/3ds/sessions", tenantA, "canonical-money-key",
		`{ "return_target_token":"return", "payment_method_token":"method", "amount":{"currency":"TRY","amount":"10.0"}, "order_id":"canonical_order" }`, nil)
	assertStatus(t, reformatted, http.StatusOK)
	if requiredString(t, first, "session_id") != requiredString(t, reformatted, "session_id") {
		t.Fatalf("canonical replay changed semantic result: first=%s second=%s", first.body, reformatted.body)
	}
}

func fixtureServer(t *testing.T, overrides map[string]string) (*httptest.Server, *Handler) {
	t.Helper()
	dependencies, err := builder(Ports{}, mapLookup(overrides))(context.Background(), localGatewayConfig(), nil)
	if err != nil {
		t.Fatalf("builder() error = %v", err)
	}
	handler, ok := dependencies.Handler.(*Handler)
	if !ok {
		t.Fatalf("handler type = %T", dependencies.Handler)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(func() {
		server.Close()
		if err := dependencies.Close(context.Background()); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	})
	return server, handler
}

func postFixture(t *testing.T, server *httptest.Server, path, tenant, idempotencyKey, body string, extra map[string]string) observedResponse {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, server.URL+path, bytes.NewBufferString(body))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(headerTenantID, tenant)
	request.Header.Set(headerRequestID, nextRequestID())
	if idempotencyKey != "" {
		request.Header.Set(headerIdempotencyKey, idempotencyKey)
	}
	for name, value := range extra {
		request.Header.Set(name, value)
	}
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, maximumResponseBytes+1))
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	observed := observedResponse{status: response.StatusCode, header: response.Header.Clone(), body: raw}
	if err := json.Unmarshal(raw, &observed.decoded); err != nil {
		t.Fatalf("decode response %q: %v", raw, err)
	}
	return observed
}

func nextRequestID() string {
	return fmt.Sprintf("aaaaaaaa-aaaa-4aaa-8aaa-%012x", requestSequence.Add(1))
}

func assertStatus(t *testing.T, response observedResponse, want int) {
	t.Helper()
	if response.status != want {
		t.Fatalf("status = %d, want %d: %s", response.status, want, response.body)
	}
}

func requiredString(t *testing.T, response observedResponse, field string) string {
	t.Helper()
	value, ok := response.decoded.Data[field].(string)
	if !ok || value == "" {
		t.Fatalf("missing %s: %s", field, response.body)
	}
	return value
}
