package registry

import (
	"context"
	"errors"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

var registryNow = time.Date(2026, 8, 23, 13, 0, 0, 0, time.UTC)

func TestCompanyMatchMismatchAndStaleCases(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		scenario string
		matched  bool
		fresh    bool
		age      time.Duration
	}{
		{ScenarioCompanyMatch, true, true, 0},
		{ScenarioCompanyMismatch, false, true, 0},
		{ScenarioStaleRecord, true, false, 48 * time.Hour},
	} {
		t.Run(test.scenario, func(t *testing.T) {
			fake := newRegistry(t, test.scenario)
			record, err := fake.LookupCompany(context.Background(), registryRequest(test.scenario))
			if err != nil || record.Matched != test.matched || record.Fresh != test.fresh ||
				record.CompanyRecordToken == "" || record.EvidenceRef == "" || registryNow.Sub(record.AsOf) != test.age {
				t.Fatalf("unexpected registry record: %#v %v", record, err)
			}
			if record.TaxNumberToken != "tax_number_token" || record.RegistryNumberToken != "registry_number_token" {
				t.Fatalf("token identity changed: %#v", record)
			}
		})
	}
}

func TestUnavailableRateLimitPermanentAndMalformed(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		scenario string
		code     string
		retry    bool
	}{
		{ScenarioUnavailable, CodeRegistryUnavailable, true},
		{ScenarioRateLimited, core.CodeRateLimited, true},
		{ScenarioPermanentFailure, core.CodePermanentRejection, false},
		{ScenarioMalformedResponse, core.CodeMalformedResponse, false},
	} {
		t.Run(test.scenario, func(t *testing.T) {
			fake := newRegistry(t, test.scenario)
			_, err := fake.LookupCompany(context.Background(), registryRequest(test.scenario))
			adapterErr := assertRegistryError(t, err, test.code)
			if adapterErr.Retryable != test.retry {
				t.Fatalf("unexpected retry classification: %#v", adapterErr)
			}
		})
	}
}

func TestRegistryRejectsRawlessOrIncompleteLookup(t *testing.T) {
	t.Parallel()
	fake := newRegistry(t, ScenarioCompanyMatch)
	request := registryRequest("invalid")
	request.TaxNumberToken = ""
	_, err := fake.LookupCompany(context.Background(), request)
	assertRegistryError(t, err, core.CodeInvalidRequest)
}

func TestRegistryConstructorRejectsProductionFake(t *testing.T) {
	t.Parallel()
	_, err := NewFakeRegistry(core.ScenarioConfig{Environment: core.EnvironmentProductionPrimary,
		ScenarioID: ScenarioCompanyMatch, Clock: core.NewManualClock(registryNow), IDs: core.NewCounterIDSource("seed")})
	if !errors.Is(err, core.ErrFakeAdapterForbidden) {
		t.Fatalf("production fake did not fail closed: %v", err)
	}
}

func newRegistry(t *testing.T, scenario string) *FakeRegistry {
	t.Helper()
	fake, err := NewFakeRegistry(core.ScenarioConfig{Environment: core.EnvironmentTest, ScenarioID: scenario,
		Clock: core.NewManualClock(registryNow), IDs: core.NewCounterIDSource("registry-" + scenario)})
	if err != nil {
		t.Fatal(err)
	}
	return fake
}

func registryRequest(aggregate string) LookupRequest {
	return LookupRequest{Meta: core.RequestMeta{TenantID: "tenant_synthetic", AggregateID: aggregate,
		RequestHash: core.HashCanonical(aggregate, "registry")}, TaxNumberToken: "tax_number_token",
		RegistryNumberToken: "registry_number_token", ExpectedNameToken: "company_name_token"}
}

func assertRegistryError(t *testing.T, err error, code string) *core.AdapterError {
	t.Helper()
	var adapterErr *core.AdapterError
	if !errors.As(err, &adapterErr) || adapterErr.Code != code {
		t.Fatalf("expected adapter error %q, got %v", code, err)
	}
	return adapterErr
}
