package provider

import (
	"context"
	"errors"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

// ReconciliationStatus is the closed, side-effect-free outcome vocabulary for
// resolving an ambiguous submit. NotFound is safe to retry only when
// Authoritative is true; absence of evidence is otherwise inconclusive.
type ReconciliationStatus string

const (
	ReconciliationAccepted         ReconciliationStatus = "accepted"
	ReconciliationNotFound         ReconciliationStatus = "not_found"
	ReconciliationDeliveryObserved ReconciliationStatus = "delivery_observed"
	ReconciliationInconclusive     ReconciliationStatus = "inconclusive"
	ReconciliationManual           ReconciliationStatus = "manual"
)

type QueryOutcomeRequest struct {
	Meta         core.RequestMeta
	DeploymentID string
	AttemptID    string
	MessageID    string
	ProviderID   string
}

type QueryOutcomeResult struct {
	Status                      ReconciliationStatus
	Authoritative               bool
	ProviderMessageIDRaw        string
	ProviderMessageIDNormalized string
	DeliveryStatus              DeliveryStatus
	ProviderOccurredAt          time.Time
	ObservedAt                  time.Time
	EvidenceRef                 string
	RetryAfter                  time.Duration
}

// OutcomeQuerier performs a provider lookup only. Implementations must never
// create or replay a submit as part of this call.
type OutcomeQuerier interface {
	QueryOutcome(context.Context, QueryOutcomeRequest) (QueryOutcomeResult, error)
}

var _ OutcomeQuerier = (*MockProvider)(nil)

func (m *MockProvider) QueryOutcome(ctx context.Context, request QueryOutcomeRequest) (QueryOutcomeResult, error) {
	if m == nil || m.runtime == nil {
		return QueryOutcomeResult{}, errors.New("mock provider is unavailable")
	}
	call, err := m.runtime.Begin(request.Meta, false)
	if err != nil {
		return QueryOutcomeResult{}, err
	}
	if adapterErr := contextAdapterError(ctx); adapterErr != nil {
		call.Finish("timeout", adapterErr, 0)
		return QueryOutcomeResult{}, adapterErr
	}
	if request.DeploymentID == "" || request.AttemptID == "" || request.MessageID == "" ||
		request.ProviderID != m.providerID || request.Meta.AggregateID != request.MessageID {
		adapterErr := core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
		call.Finish("rejected", adapterErr, 0)
		return QueryOutcomeResult{}, adapterErr
	}

	m.mu.RLock()
	effect, found := m.effects[request.AttemptID]
	m.mu.RUnlock()
	now := m.runtime.Now()
	evidence := "evidence://mock/reconciliation/" + core.HashCanonical(request.AttemptID, request.Meta.RequestHash)[:32]
	if found && (effect.tenantID != request.Meta.TenantID ||
		effect.deploymentID != request.DeploymentID || effect.messageID != request.MessageID ||
		effect.providerID != request.ProviderID || effect.requestHash != request.Meta.RequestHash) {
		adapterErr := core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
		call.Finish("rejected", adapterErr, 0)
		return QueryOutcomeResult{}, adapterErr
	}
	if !found {
		if m.runtime.Scenario() != ScenarioTimeoutBeforeCommit {
			result := QueryOutcomeResult{Status: ReconciliationInconclusive,
				ObservedAt: now, EvidenceRef: evidence, RetryAfter: time.Second}
			call.Finish("inconclusive", nil, 0)
			return result, nil
		}
		result := QueryOutcomeResult{Status: ReconciliationNotFound, Authoritative: true,
			ObservedAt: now, EvidenceRef: evidence, RetryAfter: time.Second}
		call.Finish("not_found", nil, 0)
		return result, nil
	}

	result := QueryOutcomeResult{
		Status:                      ReconciliationAccepted,
		Authoritative:               true,
		ProviderMessageIDRaw:        effect.result.ProviderMessageIDRaw,
		ProviderMessageIDNormalized: effect.result.ProviderMessageIDNormalized,
		ObservedAt:                  now,
		EvidenceRef:                 evidence,
	}
	switch m.runtime.Scenario() {
	case ScenarioImmediateDelivered:
		result.Status = ReconciliationDeliveryObserved
		result.DeliveryStatus = DeliveryDelivered
		result.ProviderOccurredAt = effect.when.Add(time.Second)
	case ScenarioUndelivered:
		result.Status = ReconciliationDeliveryObserved
		result.DeliveryStatus = DeliveryUndelivered
		result.ProviderOccurredAt = effect.when.Add(time.Second)
	case ScenarioExpired:
		result.Status = ReconciliationDeliveryObserved
		result.DeliveryStatus = DeliveryExpired
		result.ProviderOccurredAt = effect.when.Add(time.Second)
	}
	call.Finish(string(result.Status), nil, 0)
	return result, nil
}
