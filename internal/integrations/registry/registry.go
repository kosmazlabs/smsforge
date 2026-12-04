// Package registry defines the company-registry lookup port and deterministic
// FakeRegistry. Queries use tax/registry tokens only; raw identifiers are forbidden.
package registry

import (
	"context"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

const (
	ScenarioCompanyMatch      = "company_match"
	ScenarioCompanyMismatch   = "company_mismatch"
	ScenarioUnavailable       = "unavailable"
	ScenarioStaleRecord       = "stale_record"
	ScenarioMalformedResponse = "malformed_response"
	ScenarioValidationReject  = "validation_rejection"
	ScenarioTimeout           = "timeout"
	ScenarioTransientFailure  = "transient_failure"
	ScenarioPermanentFailure  = "permanent_failure"
	ScenarioRateLimited       = "rate_limited"
)

const CodeRegistryUnavailable = "registry_unavailable"

type LookupRequest struct {
	Meta                core.RequestMeta
	TaxNumberToken      string
	RegistryNumberToken string
	ExpectedNameToken   string
}

type Record struct {
	Matched             bool
	CompanyRecordToken  string
	LegalNameSynthetic  string
	Status              string
	TaxNumberToken      string
	RegistryNumberToken string
	AsOf                time.Time
	Fresh               bool
	EvidenceRef         string
}

type RegistryAdapter interface {
	LookupCompany(context.Context, LookupRequest) (Record, error)
}

type FakeRegistry struct{ runtime *core.Runtime }

var _ RegistryAdapter = (*FakeRegistry)(nil)

func NewFakeRegistry(config core.ScenarioConfig) (*FakeRegistry, error) {
	runtime, err := core.NewRuntime("fake_registry", config, registryScenarios())
	if err != nil {
		return nil, err
	}
	return &FakeRegistry{runtime: runtime}, nil
}

func registryScenarios() map[string]struct{} {
	return map[string]struct{}{
		ScenarioCompanyMatch: {}, ScenarioCompanyMismatch: {}, ScenarioUnavailable: {}, ScenarioStaleRecord: {},
		ScenarioMalformedResponse: {}, ScenarioValidationReject: {}, ScenarioTimeout: {},
		ScenarioTransientFailure: {}, ScenarioPermanentFailure: {}, ScenarioRateLimited: {},
	}
}

func (f *FakeRegistry) Records() []core.CallRecord { return f.runtime.Records() }

func (f *FakeRegistry) LookupCompany(ctx context.Context, request LookupRequest) (Record, error) {
	call, err := f.runtime.Begin(request.Meta, false)
	if err != nil {
		return Record{}, err
	}
	if adapterErr := registryContextError(ctx); adapterErr != nil {
		call.Finish("timeout", adapterErr, 0)
		return Record{}, adapterErr
	}
	if request.TaxNumberToken == "" || request.RegistryNumberToken == "" || request.ExpectedNameToken == "" ||
		f.runtime.Scenario() == ScenarioValidationReject {
		adapterErr := core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
		call.Finish("rejected", adapterErr, 0)
		return Record{}, adapterErr
	}
	switch f.runtime.Scenario() {
	case ScenarioUnavailable, ScenarioTimeout, ScenarioTransientFailure:
		adapterErr := core.NewAdapterError(CodeRegistryUnavailable, core.ErrorTransient)
		adapterErr.Retryable = true
		call.Finish("unavailable", adapterErr, 0)
		return Record{}, adapterErr
	case ScenarioRateLimited:
		adapterErr := core.NewAdapterError(core.CodeRateLimited, core.ErrorRateLimit)
		adapterErr.Retryable, adapterErr.RetryAfter = true, 2*time.Second
		call.Finish("rate_limited", adapterErr, 0)
		return Record{}, adapterErr
	case ScenarioPermanentFailure:
		adapterErr := core.NewAdapterError(core.CodePermanentRejection, core.ErrorPermanent)
		call.Finish("rejected", adapterErr, 0)
		return Record{}, adapterErr
	case ScenarioMalformedResponse:
		adapterErr := core.NewAdapterError(core.CodeMalformedResponse, core.ErrorMalformed)
		call.Finish("quarantined", adapterErr, 0)
		return Record{}, adapterErr
	}

	now := f.runtime.Now()
	record := Record{Matched: f.runtime.Scenario() != ScenarioCompanyMismatch,
		CompanyRecordToken: "company_" + core.HashCanonical(request.TaxNumberToken, request.RegistryNumberToken)[:24],
		LegalNameSynthetic: "SENTETIK TEST SIRKETI A.S.", Status: "active",
		TaxNumberToken: request.TaxNumberToken, RegistryNumberToken: request.RegistryNumberToken,
		AsOf: now, Fresh: true,
		EvidenceRef: "evidence_" + core.HashCanonical(request.TaxNumberToken, "registry")[:24]}
	if f.runtime.Scenario() == ScenarioCompanyMismatch {
		record.LegalNameSynthetic = "FARKLI SENTETIK TEST SIRKETI A.S."
	}
	if f.runtime.Scenario() == ScenarioStaleRecord {
		record.AsOf, record.Fresh = now.Add(-48*time.Hour), false
	}
	call.Finish("success", nil, 0)
	return record, nil
}

func registryContextError(ctx context.Context) *core.AdapterError {
	select {
	case <-ctx.Done():
		adapterErr := core.NewAdapterError(CodeRegistryUnavailable, core.ErrorTimeout)
		adapterErr.Retryable = true
		return adapterErr
	default:
		return nil
	}
}
