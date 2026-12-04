package integrationgateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/registry"
)

func TestTenantScopedIdempotencyAndLookupIsolation(t *testing.T) {
	server, _ := fixtureServer(t, nil)
	hash := core.HashCanonical("synthetic-kep-body")
	body := fmt.Sprintf(`{"kep_address_token":"kep_synthetic","purpose":"onboarding","subject_token":"subject_synthetic","body_object_ref":"object/synthetic","body_sha256":%q,"attachments":[]}`, hash)

	firstA := postFixture(t, server, "/v1/kep/send", tenantA, "shared-idempotency-key", body, nil)
	replayA := postFixture(t, server, "/v1/kep/send", tenantA, "shared-idempotency-key", body, nil)
	firstB := postFixture(t, server, "/v1/kep/send", tenantB, "shared-idempotency-key", body, nil)
	if firstA.status != http.StatusOK || replayA.status != http.StatusOK || firstB.status != http.StatusOK {
		t.Fatalf("send statuses = %d/%d/%d", firstA.status, replayA.status, firstB.status)
	}
	providerA := firstA.decoded.Data["provider_message_id"]
	if providerA == "" || providerA != replayA.decoded.Data["provider_message_id"] || providerA == firstB.decoded.Data["provider_message_id"] {
		t.Fatalf("tenant scoped IDs = %#v / %#v / %#v", providerA,
			replayA.decoded.Data["provider_message_id"], firstB.decoded.Data["provider_message_id"])
	}
	receiptBody := fmt.Sprintf(`{"provider_message_id":%q}`, providerA)
	crossTenant := postFixture(t, server, "/v1/kep/receipt", tenantB, "", receiptBody, nil)
	if crossTenant.status != http.StatusBadRequest || crossTenant.decoded.Error == nil || crossTenant.decoded.Error.Code != core.CodeInvalidRequest {
		t.Fatalf("cross-tenant receipt = status %d body %s", crossTenant.status, crossTenant.body)
	}
	ownTenant := postFixture(t, server, "/v1/kep/receipt", tenantA, "", receiptBody, nil)
	if ownTenant.status != http.StatusOK {
		t.Fatalf("own-tenant receipt = status %d body %s", ownTenant.status, ownTenant.body)
	}

	iysBody := `{"brand_token":"shared_brand","recipient_token":"tenant_a_recipient","status":"RET","occurred_at":"2026-01-01T00:00:00Z","source":"fixture"}`
	assertStatus(t, postFixture(t, server, "/v1/iys/changes", tenantA, "tenant-a-iys", iysBody, nil), http.StatusOK)
	pullBody := `{"brand_token":"shared_brand","cursor":"","limit":10}`
	pullA := postFixture(t, server, "/v1/iys/pull", tenantA, "", pullBody, nil)
	pullB := postFixture(t, server, "/v1/iys/pull", tenantB, "", pullBody, nil)
	assertStatus(t, pullA, http.StatusOK)
	assertStatus(t, pullB, http.StatusOK)
	changesA, okA := pullA.decoded.Data["changes"].([]any)
	changesB, okB := pullB.decoded.Data["changes"].([]any)
	if !okA || !okB || len(changesA) != 1 || len(changesB) != 0 {
		t.Fatalf("IYS tenant pull isolation failed: A=%s B=%s", pullA.body, pullB.body)
	}
}

func TestStrictIngressAndSecretRedaction(t *testing.T) {
	server, handler := fixtureServer(t, nil)
	secret := "TOP-SECRET-API-VALUE"
	cases := []struct {
		name   string
		path   string
		body   string
		header map[string]string
		status int
	}{
		{"unknown secret field", "/v1/registry/companies/lookup", `{"tax_number_token":"tax","registry_number_token":"registry","expected_name_token":"name","api_secret":"` + secret + `"}`, nil, http.StatusBadRequest},
		{"duplicate key", "/v1/iys/check", `{"brand_token":"one","brand_token":"two","recipient_token":"recipient","message_class":"commercial"}`, nil, http.StatusBadRequest},
		{"noncanonical key", "/v1/iys/check", `{"BRAND_TOKEN":"one","recipient_token":"recipient","message_class":"commercial"}`, nil, http.StatusBadRequest},
		{"scenario override", "/v1/iys/check", `{"brand_token":"brand","recipient_token":"recipient","message_class":"commercial"}`, map[string]string{headerScenario: "ret"}, http.StatusConflict},
		{"missing idempotency", "/v1/iys/changes", `{"brand_token":"brand","recipient_token":"recipient","status":"ONAY","occurred_at":"2026-01-01T00:00:00Z","source":"fixture"}`, nil, http.StatusBadRequest},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			response := postFixture(t, server, test.path, tenantA, "", test.body, test.header)
			if response.status != test.status || strings.Contains(string(response.body), secret) {
				t.Fatalf("response = status %d body %s", response.status, response.body)
			}
		})
	}

	large := `{"brand_token":"` + strings.Repeat("a", int(defaultMaximumBodyBytes)) + `","recipient_token":"recipient","message_class":"commercial"}`
	tooLarge := postFixture(t, server, "/v1/iys/check", tenantA, "", large, nil)
	if tooLarge.status != http.StatusRequestEntityTooLarge || tooLarge.decoded.Error == nil || tooLarge.decoded.Error.Code != codeRequestTooLarge {
		t.Fatalf("large response = status %d body %s", tooLarge.status, tooLarge.body)
	}

	request, err := http.NewRequest(http.MethodGet, server.URL+"/v1/iys/check", nil)
	if err != nil {
		t.Fatal(err)
	}
	methodResponse, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = methodResponse.Body.Close()
	if methodResponse.StatusCode != http.StatusMethodNotAllowed || methodResponse.Header.Get("Allow") != http.MethodPost {
		t.Fatalf("method response = %d", methodResponse.StatusCode)
	}

	headerRequest, err := http.NewRequest(http.MethodPost, server.URL+"/v1/iys/check", bytes.NewBufferString(
		`{"brand_token":"brand","recipient_token":"recipient","message_class":"commercial"}`))
	if err != nil {
		t.Fatal(err)
	}
	headerRequest.Header.Set("Content-Type", "application/json")
	headerRequest.Header.Add("Content-Type", "application/json")
	headerRequest.Header.Set(headerTenantID, tenantA)
	headerRequest.Header.Set(headerRequestID, nextRequestID())
	headerResponse, err := server.Client().Do(headerRequest)
	if err != nil {
		t.Fatal(err)
	}
	_ = headerResponse.Body.Close()
	if headerResponse.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("duplicate content type response = %d", headerResponse.StatusCode)
	}

	maliciousError := errors.New("provider failed with " + secret + " at vault://private/reference")
	handler.routes["/v1/registry/companies/lookup"] = operation{integration: IntegrationRegistry,
		invoke: func(context.Context, requestIdentity, []byte) (any, error) { return nil, maliciousError }}
	redacted := postFixture(t, server, "/v1/registry/companies/lookup", tenantA, "",
		`{"tax_number_token":"tax","registry_number_token":"registry","expected_name_token":"name"}`, nil)
	if redacted.status != http.StatusServiceUnavailable || redacted.decoded.Error == nil ||
		redacted.decoded.Error.Code != core.CodeTemporaryUnavailable || strings.Contains(string(redacted.body), secret) ||
		strings.Contains(string(redacted.body), "vault://") {
		t.Fatalf("raw adapter error was not redacted: status %d body %s", redacted.status, redacted.body)
	}
}

func TestAuthorizationBytesAreNotCachedOrReturned(t *testing.T) {
	server, handler := fixtureServer(t, nil)
	authorizer := &retainingAuthorizer{}
	delete(handler.fakeScenarios, IntegrationRegistry)
	handler.live[IntegrationRegistry] = true
	handler.authorizer = authorizer
	secret := "authorization-secret-synthetic"
	response := postFixture(t, server, "/v1/registry/companies/lookup", tenantA, "",
		`{"tax_number_token":"tax","registry_number_token":"registry","expected_name_token":"name"}`,
		map[string]string{"Authorization": "Bearer " + secret})
	if response.status != http.StatusOK || strings.Contains(string(response.body), secret) {
		t.Fatalf("response = status %d body %s", response.status, response.body)
	}
	if len(authorizer.seen) != len(secret) {
		t.Fatalf("authorizer bytes = %d", len(authorizer.seen))
	}
	for _, character := range authorizer.seen {
		if character != 0 {
			t.Fatal("authorization bytes remained in handler-owned buffer")
		}
	}
}

func TestRequestDeadlineAndInFlightLimitBoundUncooperativeClient(t *testing.T) {
	server, handler := fixtureServer(t, nil)
	release := make(chan struct{})
	defer close(release)
	handler.requestTimeout = 50 * time.Millisecond
	handler.semaphore = make(chan struct{}, 1)
	handler.routes["/v1/registry/companies/lookup"] = operation{integration: IntegrationRegistry,
		invoke: func(context.Context, requestIdentity, []byte) (any, error) {
			<-release
			return registry.Record{Matched: true}, nil
		}}
	body := `{"tax_number_token":"tax","registry_number_token":"registry","expected_name_token":"name"}`
	started := time.Now()
	timedOut := postFixture(t, server, "/v1/registry/companies/lookup", tenantA, "", body, nil)
	if timedOut.status != http.StatusGatewayTimeout || time.Since(started) > 500*time.Millisecond {
		t.Fatalf("timeout response = status %d elapsed %s", timedOut.status, time.Since(started))
	}
	throttled := postFixture(t, server, "/v1/registry/companies/lookup", tenantA, "", body, nil)
	if throttled.status != http.StatusTooManyRequests || throttled.header.Get("Retry-After") != "1" {
		t.Fatalf("throttle response = status %d body %s", throttled.status, throttled.body)
	}
}

func TestConcurrentIdempotentRequestsProduceOneSemanticResult(t *testing.T) {
	server, _ := fixtureServer(t, nil)
	body := `{"brand_token":"brand_concurrent","recipient_token":"recipient_concurrent","status":"ONAY","occurred_at":"2026-01-01T00:00:00Z","source":"fixture"}`
	const workers = 48
	results := make(chan string, workers)
	errorsFound := make(chan error, workers)
	var wait sync.WaitGroup
	for index := 0; index < workers; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			changeID, err := concurrentChange(server.Client(), server.URL, body)
			if err != nil {
				errorsFound <- err
				return
			}
			results <- changeID
		}()
	}
	wait.Wait()
	close(results)
	close(errorsFound)
	for err := range errorsFound {
		if err != nil {
			t.Fatal(err)
		}
	}
	var expected string
	var count int
	for changeID := range results {
		count++
		if expected == "" {
			expected = changeID
		}
		if changeID == "" || changeID != expected {
			t.Fatalf("change ID = %q, want %q", changeID, expected)
		}
	}
	if count != workers {
		t.Fatalf("result count = %d, want %d", count, workers)
	}
}

type retainingAuthorizer struct{ seen []byte }

func (authorizer *retainingAuthorizer) Authorize(_ context.Context, tenant string, credential []byte) error {
	if tenant != tenantA {
		return errors.New("unexpected tenant")
	}
	authorizer.seen = credential
	return nil
}

func concurrentChange(client *http.Client, baseURL, body string) (string, error) {
	request, err := http.NewRequest(http.MethodPost, baseURL+"/v1/iys/changes", bytes.NewBufferString(body))
	if err != nil {
		return "", err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(headerTenantID, tenantA)
	request.Header.Set(headerRequestID, nextRequestID())
	request.Header.Set(headerIdempotencyKey, "concurrent-key")
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, maximumResponseBytes+1))
	if err != nil {
		return "", err
	}
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status %d: %s", response.StatusCode, raw)
	}
	var decoded struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return "", err
	}
	changeID, ok := decoded.Data["change_id"].(string)
	if !ok {
		return "", errors.New("missing change ID")
	}
	return changeID, nil
}
