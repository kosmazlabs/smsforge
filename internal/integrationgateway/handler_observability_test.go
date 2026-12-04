package integrationgateway

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/registry"
)

type recordedIntegrationObservation struct {
	integration string
	result      string
}

type capturedIntegrationObservations struct {
	mu     sync.Mutex
	values []recordedIntegrationObservation
}

func (capture *capturedIntegrationObservations) record(_ context.Context, integration, result string) {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	capture.values = append(capture.values, recordedIntegrationObservation{integration: integration, result: result})
}

func (capture *capturedIntegrationObservations) snapshot() []recordedIntegrationObservation {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	return append([]recordedIntegrationObservation(nil), capture.values...)
}

func TestIntegrationObservationClassifiesAdmittedOutcomesAndExcludesProtocolRejects(t *testing.T) {
	server, handler := fixtureServer(t, nil)
	observations := &capturedIntegrationObservations{}
	handler.observeIntegration = observations.record

	success := postFixture(t, server, "/v1/iys/check", tenantA, "",
		`{"brand_token":"brand","recipient_token":"recipient","message_class":"commercial"}`, nil)
	if success.status != http.StatusOK {
		t.Fatalf("success status = %d body %s", success.status, success.body)
	}
	rejected := postFixture(t, server, "/v1/iys/check", tenantA, "",
		`{"brand_token":"brand","recipient_token":"recipient","message_class":"commercial","unexpected":"value"}`, nil)
	if rejected.status != http.StatusBadRequest {
		t.Fatalf("rejected status = %d body %s", rejected.status, rejected.body)
	}

	handler.routes["/v1/registry/companies/lookup"] = operation{
		integration: IntegrationRegistry,
		invoke: func(context.Context, requestIdentity, []byte) (any, error) {
			return nil, core.NewAdapterError(core.CodeTemporaryUnavailable, core.ErrorTransient)
		},
	}
	failed := postFixture(t, server, "/v1/registry/companies/lookup", tenantA, "",
		`{"tax_number_token":"tax","registry_number_token":"registry","expected_name_token":"name"}`, nil)
	if failed.status != http.StatusServiceUnavailable {
		t.Fatalf("failure status = %d body %s", failed.status, failed.body)
	}

	request, err := http.NewRequest(http.MethodGet, server.URL+"/v1/iys/check", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("protocol rejection status = %d", response.StatusCode)
	}

	want := []recordedIntegrationObservation{
		{integration: "iys", result: "success"},
		{integration: "iys", result: "rejected"},
		{integration: "registry", result: "failure"},
	}
	got := observations.snapshot()
	if len(got) != len(want) {
		t.Fatalf("observations = %#v, want %#v", got, want)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("observation %d = %#v, want %#v", index, got[index], want[index])
		}
	}
}

func TestIntegrationObservationTimeoutPanicAndLateReturnExactlyOnce(t *testing.T) {
	server, handler := fixtureServer(t, nil)
	observations := &capturedIntegrationObservations{}
	handler.observeIntegration = observations.record
	handler.requestTimeout = 50 * time.Millisecond
	handler.semaphore = make(chan struct{}, 1)

	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseCall := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseCall()
	handler.routes["/v1/registry/companies/lookup"] = operation{
		integration: IntegrationRegistry,
		invoke: func(context.Context, requestIdentity, []byte) (any, error) {
			<-release
			return registry.Record{Matched: true}, nil
		},
	}
	body := `{"tax_number_token":"tax","registry_number_token":"registry","expected_name_token":"name"}`
	timedOut := postFixture(t, server, "/v1/registry/companies/lookup", tenantA, "", body, nil)
	if timedOut.status != http.StatusGatewayTimeout {
		t.Fatalf("timeout status = %d body %s", timedOut.status, timedOut.body)
	}
	if got := observations.snapshot(); len(got) != 1 ||
		got[0] != (recordedIntegrationObservation{integration: "registry", result: "failure"}) {
		t.Fatalf("timeout observations = %#v", got)
	}

	releaseCall()
	select {
	case handler.semaphore <- struct{}{}:
		<-handler.semaphore
	case <-time.After(time.Second):
		t.Fatal("late invocation did not return")
	}
	if got := observations.snapshot(); len(got) != 1 {
		t.Fatalf("late success double-counted: %#v", got)
	}

	handler.routes["/v1/registry/companies/lookup"] = operation{
		integration: IntegrationRegistry,
		invoke: func(context.Context, requestIdentity, []byte) (any, error) {
			panic("sensitive panic detail")
		},
	}
	panicked := postFixture(t, server, "/v1/registry/companies/lookup", tenantA, "", body, nil)
	if panicked.status != http.StatusBadGateway {
		t.Fatalf("panic status = %d body %s", panicked.status, panicked.body)
	}
	if got := observations.snapshot(); len(got) != 2 ||
		got[1] != (recordedIntegrationObservation{integration: "registry", result: "failure"}) {
		t.Fatalf("panic observations = %#v", got)
	}
}

func TestIntegrationObservationResultUsesClosedAvailabilityClasses(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{name: "success", want: "success"},
		{name: "validation", err: core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation), want: "rejected"},
		{name: "conflict", err: core.NewAdapterError(core.CodeIdempotencyConflict, core.ErrorConflict), want: "rejected"},
		{name: "permanent", err: core.NewAdapterError(core.CodePermanentRejection, core.ErrorPermanent), want: "rejected"},
		{name: "timeout", err: core.NewAdapterError(core.CodeTimeout, core.ErrorTimeout), want: "failure"},
		{name: "rate limit", err: core.NewAdapterError(core.CodeRateLimited, core.ErrorRateLimit), want: "failure"},
		{name: "transient", err: core.NewAdapterError(core.CodeTemporaryUnavailable, core.ErrorTransient), want: "failure"},
		{name: "malformed", err: core.NewAdapterError(core.CodeMalformedResponse, core.ErrorMalformed), want: "failure"},
		{name: "security", err: core.NewAdapterError(core.CodeSecurityFence, core.ErrorSecurity), want: "failure"},
		{name: "ambiguous", err: core.NewAdapterError(core.CodeOutcomeUnknown, core.ErrorAmbiguous), want: "failure"},
		{name: "canceled", err: context.Canceled, want: "failure"},
		{name: "deadline", err: context.DeadlineExceeded, want: "failure"},
		{name: "untyped", err: errors.New("sensitive adapter detail"), want: "failure"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := integrationObservationResult(test.err); got != test.want {
				t.Fatalf("result = %q, want %q", got, test.want)
			}
		})
	}
}
