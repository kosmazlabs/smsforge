package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	providerport "github.com/kosmazlabs/smsforge/internal/integrations/provider"
)

const reconciliationAttempt = "a3000000-0000-4000-8000-000000000001"

func reconciliationWork() ReconciliationWork {
	requestHash := sha256.Sum256([]byte("ambiguous-provider-request"))
	return ReconciliationWork{
		CaseID:      "a3000000-0000-4000-8000-000000000002",
		TenantID:    serviceTenant,
		AttemptID:   reconciliationAttempt,
		MessageID:   "a3000000-0000-4000-8000-000000000003",
		ProviderID:  "provider-a",
		RequestHash: requestHash,
		CheckCount:  1,
	}
}

func reconciliationIdentity() Identity {
	return Identity{
		DeploymentID: serviceDeployment,
		TenantID:     serviceTenant,
		PrincipalID:  servicePrincipal,
		RequestID:    serviceRequest,
	}
}

type dueCallLog struct {
	mu      sync.Mutex
	entries []string
}

func (log *dueCallLog) add(entry string) {
	if log == nil {
		return
	}
	log.mu.Lock()
	defer log.mu.Unlock()
	log.entries = append(log.entries, entry)
}

func (log *dueCallLog) snapshot() []string {
	log.mu.Lock()
	defer log.mu.Unlock()
	return append([]string(nil), log.entries...)
}

type dueOutcomeQueryFake struct {
	mu      sync.Mutex
	result  providerport.QueryOutcomeResult
	err     error
	hook    func()
	request providerport.QueryOutcomeRequest
	calls   int
	log     *dueCallLog
}

func (query *dueOutcomeQueryFake) QueryOutcome(
	_ context.Context,
	request providerport.QueryOutcomeRequest,
) (providerport.QueryOutcomeResult, error) {
	query.log.add("query")
	query.mu.Lock()
	query.calls++
	query.request = request
	hook := query.hook
	result, err := query.result, query.err
	query.mu.Unlock()
	if hook != nil {
		hook()
	}
	return result, err
}

func (query *dueOutcomeQueryFake) snapshot() (int, providerport.QueryOutcomeRequest) {
	query.mu.Lock()
	defer query.mu.Unlock()
	return query.calls, query.request
}

type dueRepositoryFake struct {
	mu sync.Mutex

	work           ReconciliationWork
	found          bool
	findErr        error
	settleDecision string
	settleErr      error
	log            *dueCallLog

	findCalls          int
	findIdentity       Identity
	findProviderID     string
	settleCalls        int
	settleIdentity     Identity
	settlement         ReconciliationSettlement
	settleCtxErr       error
	settleDeadline     time.Time
	settleHasDeadline  bool
	settleContextValue any
}

func newDueRepositoryFake() *dueRepositoryFake {
	return &dueRepositoryFake{
		work:           reconciliationWork(),
		found:          true,
		settleDecision: "applied",
	}
}

func (repository *dueRepositoryFake) FindDueReconciliation(
	_ context.Context,
	identity Identity,
	providerID string,
) (ReconciliationWork, bool, error) {
	repository.log.add("find")
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.findCalls++
	repository.findIdentity = identity
	repository.findProviderID = providerID
	return repository.work, repository.found, repository.findErr
}

type dueSettlementContextKey struct{}

func (repository *dueRepositoryFake) SettleReconciliation(
	ctx context.Context,
	identity Identity,
	settlement ReconciliationSettlement,
) (string, error) {
	repository.log.add("settle")
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.settleCalls++
	repository.settleIdentity = identity
	repository.settlement = settlement
	repository.settleCtxErr = ctx.Err()
	repository.settleDeadline, repository.settleHasDeadline = ctx.Deadline()
	repository.settleContextValue = ctx.Value(dueSettlementContextKey{})
	return repository.settleDecision, repository.settleErr
}

type dueFailingIDs struct{}

func (dueFailingIDs) NewID() (string, error) {
	return "", errors.New("id source unavailable")
}

func newFocusedDueReconciler(
	t *testing.T,
	query providerport.OutcomeQuerier,
	repository DueReconciliationRepository,
	ids IDPort,
) *Reconciler {
	t.Helper()
	if ids == nil {
		ids = &sequenceIDs{}
	}
	reconciler, err := NewReconciler(
		serviceDeployment,
		query,
		repository,
		ids,
		fixedClock{serviceTestNow},
	)
	if err != nil {
		t.Fatal(err)
	}
	return reconciler
}

func acceptedDueOutcome() providerport.QueryOutcomeResult {
	return providerport.QueryOutcomeResult{
		Status:                      providerport.ReconciliationAccepted,
		Authoritative:               true,
		ProviderMessageIDRaw:        "0x2a",
		ProviderMessageIDNormalized: "42",
		ObservedAt:                  serviceTestNow,
		EvidenceRef:                 "evidence://provider/reconciliation/accepted",
	}
}

func TestReconcileDueQueriesBeforeSettlementAndBindsExactObservation(t *testing.T) {
	log := &dueCallLog{}
	repository := newDueRepositoryFake()
	repository.log = log
	query := &dueOutcomeQueryFake{result: acceptedDueOutcome(), log: log}
	reconciler := newFocusedDueReconciler(t, query, repository, nil)
	identity := reconciliationIdentity()

	result, found, err := reconciler.ReconcileDue(
		context.Background(),
		identity,
		repository.work.ProviderID,
	)
	if err != nil || !found || !result.Applied ||
		result.AttemptID != repository.work.AttemptID ||
		result.Decision != string(providerport.ReconciliationAccepted) {
		t.Fatalf("result=%+v found=%v err=%v", result, found, err)
	}
	if got := log.snapshot(); !reflect.DeepEqual(got, []string{"find", "query", "settle"}) {
		t.Fatalf("call order=%v", got)
	}

	calls, request := query.snapshot()
	if calls != 1 {
		t.Fatalf("provider calls=%d", calls)
	}
	expectedMeta := core.RequestMeta{
		TenantID:    repository.work.TenantID,
		AggregateID: repository.work.MessageID,
		RequestHash: hex.EncodeToString(repository.work.RequestHash[:]),
	}
	if request.Meta != expectedMeta ||
		request.DeploymentID != identity.DeploymentID ||
		request.AttemptID != repository.work.AttemptID ||
		request.MessageID != repository.work.MessageID ||
		request.ProviderID != repository.work.ProviderID {
		t.Fatalf("provider request=%+v expected meta=%+v", request, expectedMeta)
	}

	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.findCalls != 1 ||
		repository.findIdentity != identity ||
		repository.findProviderID != repository.work.ProviderID ||
		repository.settleCalls != 1 ||
		repository.settleIdentity != identity ||
		repository.settlement.Expected != repository.work ||
		repository.settlement.Resolution == nil ||
		repository.settlement.Deferral != nil ||
		repository.settlement.Resolution.Resolution != string(providerport.ReconciliationAccepted) {
		t.Fatalf(
			"find identity=%+v provider=%q settlement=%+v",
			repository.findIdentity,
			repository.findProviderID,
			repository.settlement,
		)
	}
}

func TestReconcileDueStopsWhenDiscoveryHasNoWorkOrFails(t *testing.T) {
	discoveryErr := errors.New("discovery unavailable")
	tests := []struct {
		name      string
		found     bool
		findErr   error
		wantError error
	}{
		{name: "no work", found: false},
		{name: "discovery error", found: false, findErr: discoveryErr, wantError: ErrUnavailable},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repository := newDueRepositoryFake()
			repository.found = test.found
			repository.findErr = test.findErr
			query := &dueOutcomeQueryFake{result: acceptedDueOutcome()}
			reconciler := newFocusedDueReconciler(t, query, repository, nil)

			result, found, err := reconciler.ReconcileDue(
				context.Background(),
				reconciliationIdentity(),
				repository.work.ProviderID,
			)
			if found || result != (ReconciliationResult{}) || !errors.Is(err, test.wantError) {
				t.Fatalf("result=%+v found=%v err=%v", result, found, err)
			}
			if calls, _ := query.snapshot(); calls != 0 {
				t.Fatalf("provider calls=%d", calls)
			}
			repository.mu.Lock()
			defer repository.mu.Unlock()
			if repository.settleCalls != 0 {
				t.Fatalf("settle=%d", repository.settleCalls)
			}
		})
	}
}

func TestReconcileDueRejectsBadDiscoveryWithoutProviderOrSettlement(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*ReconciliationWork)
	}{
		{
			name: "tenant mismatch",
			mutate: func(work *ReconciliationWork) {
				work.TenantID = "40000000-0000-4000-8000-00000000000b"
			},
		},
		{
			name: "provider mismatch",
			mutate: func(work *ReconciliationWork) {
				work.ProviderID = "provider-b"
			},
		},
		{
			name: "zero request hash",
			mutate: func(work *ReconciliationWork) {
				work.RequestHash = [32]byte{}
			},
		},
		{
			name: "invalid attempt",
			mutate: func(work *ReconciliationWork) {
				work.AttemptID = "not-an-attempt"
			},
		},
		{
			name: "invalid case",
			mutate: func(work *ReconciliationWork) {
				work.CaseID = ""
			},
		},
		{
			name: "invalid message",
			mutate: func(work *ReconciliationWork) {
				work.MessageID = ""
			},
		},
		{
			name: "zero check count",
			mutate: func(work *ReconciliationWork) {
				work.CheckCount = 0
			},
		},
		{
			name: "excessive check count",
			mutate: func(work *ReconciliationWork) {
				work.CheckCount = 101
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repository := newDueRepositoryFake()
			test.mutate(&repository.work)
			query := &dueOutcomeQueryFake{result: acceptedDueOutcome()}
			reconciler := newFocusedDueReconciler(t, query, repository, nil)

			result, found, err := reconciler.ReconcileDue(
				context.Background(),
				reconciliationIdentity(),
				"provider-a",
			)
			if !found || !errors.Is(err, ErrUnavailable) {
				t.Fatalf("result=%+v found=%v err=%v", result, found, err)
			}
			if calls, _ := query.snapshot(); calls != 0 {
				t.Fatalf("provider calls=%d", calls)
			}
			repository.mu.Lock()
			defer repository.mu.Unlock()
			if repository.settleCalls != 0 {
				t.Fatalf("settle=%d", repository.settleCalls)
			}
		})
	}
}

func TestReconcileDueValidatesScopeBeforeDiscovery(t *testing.T) {
	tests := []struct {
		name       string
		identity   Identity
		providerID string
		context    func() context.Context
	}{
		{
			name: "deployment mismatch",
			identity: func() Identity {
				identity := reconciliationIdentity()
				identity.DeploymentID = "30000000-0000-4000-8000-000000000002"
				return identity
			}(),
			providerID: "provider-a",
			context:    context.Background,
		},
		{
			name:       "unsafe provider",
			identity:   reconciliationIdentity(),
			providerID: " provider-a",
			context:    context.Background,
		},
		{
			name:       "canceled context",
			identity:   reconciliationIdentity(),
			providerID: "provider-a",
			context: func() context.Context {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				return ctx
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repository := newDueRepositoryFake()
			query := &dueOutcomeQueryFake{result: acceptedDueOutcome()}
			reconciler := newFocusedDueReconciler(t, query, repository, nil)

			result, found, err := reconciler.ReconcileDue(
				test.context(),
				test.identity,
				test.providerID,
			)
			if result != (ReconciliationResult{}) || found || !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("result=%+v found=%v err=%v", result, found, err)
			}
			repository.mu.Lock()
			defer repository.mu.Unlock()
			if repository.findCalls != 0 || repository.settleCalls != 0 {
				t.Fatalf("find=%d settle=%d", repository.findCalls, repository.settleCalls)
			}
		})
	}
}

func TestReconcileDueUsesCancelSafeFiveSecondSettlementAndTypedRetryAfter(t *testing.T) {
	log := &dueCallLog{}
	repository := newDueRepositoryFake()
	repository.log = log
	adapterErr := core.NewAdapterError(core.CodeRateLimited, core.ErrorRateLimit)
	adapterErr.Retryable = true
	adapterErr.RetryAfter = 7 * time.Second

	base := context.WithValue(context.Background(), dueSettlementContextKey{}, "preserved")
	ctx, cancel := context.WithCancel(base)
	query := &dueOutcomeQueryFake{
		err:  fmt.Errorf("lookup wrapper: %w", adapterErr),
		hook: cancel,
		log:  log,
	}
	reconciler := newFocusedDueReconciler(t, query, repository, nil)
	started := time.Now()

	result, found, err := reconciler.ReconcileDue(
		ctx,
		reconciliationIdentity(),
		repository.work.ProviderID,
	)
	if err != nil || !found || !result.Applied || result.Decision != "deferred" {
		t.Fatalf("result=%+v found=%v err=%v", result, found, err)
	}
	if ctx.Err() == nil {
		t.Fatal("provider hook did not cancel parent context")
	}
	if got := log.snapshot(); !reflect.DeepEqual(got, []string{"find", "query", "settle"}) {
		t.Fatalf("call order=%v", got)
	}

	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.settlement.Resolution != nil ||
		repository.settlement.Deferral == nil ||
		repository.settlement.Deferral.ErrorCode != "RATE_LIMITED" ||
		!repository.settlement.Deferral.NextCheck.Equal(serviceTestNow.Add(reconciliationPersistenceMinimumDelay)) {
		t.Fatalf("settlement=%+v", repository.settlement)
	}
	if repository.settleCtxErr != nil ||
		!repository.settleHasDeadline ||
		repository.settleDeadline.Before(started.Add(4*time.Second)) ||
		repository.settleDeadline.After(time.Now().Add(dueReconciliationSettleTimeout+100*time.Millisecond)) ||
		repository.settleContextValue != "preserved" {
		t.Fatalf(
			"ctxErr=%v deadline=%v hasDeadline=%v value=%v",
			repository.settleCtxErr,
			repository.settleDeadline,
			repository.settleHasDeadline,
			repository.settleContextValue,
		)
	}
}

func TestReconcileDueDurablyDefersMalformedAndInconclusiveOutcomes(t *testing.T) {
	tests := []struct {
		name        string
		result      providerport.QueryOutcomeResult
		errorCode   string
		nextCheck   time.Time
		evidenceRef *string
	}{
		{
			name: "malformed response",
			result: func() providerport.QueryOutcomeResult {
				result := acceptedDueOutcome()
				result.Authoritative = false
				return result
			}(),
			errorCode:   "MALFORMED_INTEGRATION_RESPONSE",
			nextCheck:   serviceTestNow.Add(reconciliationPersistenceMinimumDelay),
			evidenceRef: nullable("evidence://provider/reconciliation/accepted"),
		},
		{
			name: "malformed response with unsafe evidence",
			result: func() providerport.QueryOutcomeResult {
				result := acceptedDueOutcome()
				result.EvidenceRef = "https://provider.invalid/raw"
				return result
			}(),
			errorCode: "MALFORMED_INTEGRATION_RESPONSE",
			nextCheck: serviceTestNow.Add(reconciliationPersistenceMinimumDelay),
		},
		{
			name: "inconclusive response",
			result: providerport.QueryOutcomeResult{
				Status:      providerport.ReconciliationInconclusive,
				ObservedAt:  serviceTestNow,
				EvidenceRef: "evidence://provider/reconciliation/inconclusive",
				RetryAfter:  9 * time.Second,
			},
			errorCode:   "INTEGRATION_OUTCOME_UNKNOWN",
			nextCheck:   serviceTestNow.Add(reconciliationPersistenceMinimumDelay),
			evidenceRef: nullable("evidence://provider/reconciliation/inconclusive"),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repository := newDueRepositoryFake()
			query := &dueOutcomeQueryFake{result: test.result}
			reconciler := newFocusedDueReconciler(t, query, repository, nil)

			result, found, err := reconciler.ReconcileDue(
				context.Background(),
				reconciliationIdentity(),
				repository.work.ProviderID,
			)
			if err != nil || !found || !result.Applied || result.Decision != "deferred" {
				t.Fatalf("result=%+v found=%v err=%v", result, found, err)
			}

			repository.mu.Lock()
			defer repository.mu.Unlock()
			deferral := repository.settlement.Deferral
			if repository.settleCalls != 1 ||
				repository.settlement.Resolution != nil ||
				deferral == nil ||
				deferral.TenantID != repository.work.TenantID ||
				deferral.AttemptID != repository.work.AttemptID ||
				deferral.ErrorCode != test.errorCode ||
				!deferral.NextCheck.Equal(test.nextCheck) ||
				!equalOptionalString(deferral.EvidenceRef, test.evidenceRef) {
				t.Fatalf("settlement=%+v", repository.settlement)
			}
		})
	}
}

func equalOptionalString(left, right *string) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}

func TestReconcileDueConvertsEveryFinalDeferralToManualAtomically(t *testing.T) {
	adapterErr := core.NewAdapterError(core.CodeTemporaryUnavailable, core.ErrorTransient)
	adapterErr.RetryAfter = 7 * time.Second
	tests := []struct {
		name   string
		result providerport.QueryOutcomeResult
		err    error
	}{
		{
			name: "provider query error",
			err:  adapterErr,
		},
		{
			name: "malformed outcome",
			result: func() providerport.QueryOutcomeResult {
				result := acceptedDueOutcome()
				result.Authoritative = false
				return result
			}(),
		},
		{
			name: "inconclusive outcome",
			result: providerport.QueryOutcomeResult{
				Status:      providerport.ReconciliationInconclusive,
				ObservedAt:  serviceTestNow,
				EvidenceRef: "evidence://provider/reconciliation/final",
				RetryAfter:  11 * time.Second,
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repository := newDueRepositoryFake()
			repository.work.CheckCount = 100
			query := &dueOutcomeQueryFake{result: test.result, err: test.err}
			reconciler := newFocusedDueReconciler(t, query, repository, nil)

			result, found, err := reconciler.ReconcileDue(
				context.Background(),
				reconciliationIdentity(),
				repository.work.ProviderID,
			)
			if err != nil || !found || !result.Applied || result.Decision != "manual" {
				t.Fatalf("result=%+v found=%v err=%v", result, found, err)
			}

			repository.mu.Lock()
			defer repository.mu.Unlock()
			resolution := repository.settlement.Resolution
			expectedEvidence := "evidence://smsplatform/reconciliation/exhausted/" + repository.work.CaseID
			if repository.settleCalls != 1 ||
				repository.settlement.Deferral != nil ||
				resolution == nil ||
				resolution.Resolution != "manual" ||
				resolution.EvidenceRef != expectedEvidence ||
				resolution.RetryAt != nil ||
				resolution.ProviderMessageIDRaw != nil ||
				resolution.ProviderMessageIDNormalized != nil {
				t.Fatalf("settlement=%+v", repository.settlement)
			}
		})
	}
}

func TestReconcileDueTreatsNotClaimedRaceAsNormal(t *testing.T) {
	repository := newDueRepositoryFake()
	repository.settleDecision = "not_claimed"
	query := &dueOutcomeQueryFake{result: acceptedDueOutcome()}
	reconciler := newFocusedDueReconciler(t, query, repository, nil)

	result, found, err := reconciler.ReconcileDue(
		context.Background(),
		reconciliationIdentity(),
		repository.work.ProviderID,
	)
	if err != nil || !found || result.Applied ||
		result.AttemptID != repository.work.AttemptID ||
		result.Decision != "not_claimed" {
		t.Fatalf("result=%+v found=%v err=%v", result, found, err)
	}
	if calls, _ := query.snapshot(); calls != 1 {
		t.Fatalf("provider calls=%d", calls)
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.settleCalls != 1 {
		t.Fatalf("settle calls=%d", repository.settleCalls)
	}
}

func TestReconcileDueReturnsSemanticDecisionForAppliedResolution(t *testing.T) {
	tests := []struct {
		name     string
		result   providerport.QueryOutcomeResult
		decision string
		verify   func(*testing.T, ReconciliationResolution)
	}{
		{
			name:     "accepted",
			result:   acceptedDueOutcome(),
			decision: "accepted",
			verify: func(t *testing.T, resolution ReconciliationResolution) {
				t.Helper()
				if resolution.ProviderMessageIDRaw == nil ||
					*resolution.ProviderMessageIDRaw != "0x2a" ||
					resolution.ProviderMessageIDNormalized == nil ||
					*resolution.ProviderMessageIDNormalized != "42" {
					t.Fatalf("resolution=%+v", resolution)
				}
			},
		},
		{
			name: "delivery observed",
			result: providerport.QueryOutcomeResult{
				Status:                      providerport.ReconciliationDeliveryObserved,
				Authoritative:               true,
				ProviderMessageIDRaw:        "0x2a",
				ProviderMessageIDNormalized: "42",
				DeliveryStatus:              providerport.DeliveryDelivered,
				ProviderOccurredAt:          serviceTestNow.Add(-time.Second),
				ObservedAt:                  serviceTestNow,
				EvidenceRef:                 "evidence://provider/reconciliation/delivered",
			},
			decision: "delivery_observed",
			verify: func(t *testing.T, resolution ReconciliationResolution) {
				t.Helper()
				if resolution.DeliveryStatus == nil ||
					*resolution.DeliveryStatus != "DELIVERED" ||
					resolution.ProviderOccurredAt == nil ||
					resolution.OutboxID == nil ||
					len(resolution.OutboxPayload) == 0 {
					t.Fatalf("resolution=%+v", resolution)
				}
				var envelope struct {
					EventType string `json:"event_type"`
					Payload   struct {
						AttemptID            string `json:"attempt_id"`
						ProviderMessageToken string `json:"provider_message_token"`
						DeliveryStatus       string `json:"delivery_status"`
					} `json:"payload"`
				}
				if err := json.Unmarshal(resolution.OutboxPayload, &envelope); err != nil ||
					envelope.EventType != "delivery.received" ||
					envelope.Payload.AttemptID != reconciliationAttempt ||
					len(envelope.Payload.ProviderMessageToken) != 64 ||
					envelope.Payload.DeliveryStatus != "delivered" {
					t.Fatalf("envelope=%+v err=%v", envelope, err)
				}
			},
		},
		{
			name: "authoritative not found",
			result: providerport.QueryOutcomeResult{
				Status:        providerport.ReconciliationNotFound,
				Authoritative: true,
				ObservedAt:    serviceTestNow,
				EvidenceRef:   "evidence://provider/reconciliation/not-found",
				RetryAfter:    3 * time.Second,
			},
			decision: "not_found",
			verify: func(t *testing.T, resolution ReconciliationResolution) {
				t.Helper()
				if resolution.RetryAt == nil ||
					!resolution.RetryAt.Equal(serviceTestNow.Add(reconciliationPersistenceMinimumDelay)) {
					t.Fatalf("resolution=%+v", resolution)
				}
			},
		},
		{
			name: "manual",
			result: providerport.QueryOutcomeResult{
				Status:      providerport.ReconciliationManual,
				ObservedAt:  serviceTestNow,
				EvidenceRef: "evidence://provider/reconciliation/manual",
			},
			decision: "manual",
			verify: func(t *testing.T, resolution ReconciliationResolution) {
				t.Helper()
				if resolution.RetryAt != nil ||
					resolution.ProviderMessageIDRaw != nil ||
					resolution.DeliveryStatus != nil {
					t.Fatalf("resolution=%+v", resolution)
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repository := newDueRepositoryFake()
			query := &dueOutcomeQueryFake{result: test.result}
			reconciler := newFocusedDueReconciler(t, query, repository, nil)

			result, found, err := reconciler.ReconcileDue(
				context.Background(),
				reconciliationIdentity(),
				repository.work.ProviderID,
			)
			if err != nil || !found || !result.Applied || result.Decision != test.decision {
				t.Fatalf("result=%+v found=%v err=%v", result, found, err)
			}

			repository.mu.Lock()
			defer repository.mu.Unlock()
			if repository.settlement.Resolution == nil ||
				repository.settlement.Resolution.Resolution != test.decision ||
				repository.settlement.Deferral != nil {
				t.Fatalf("settlement=%+v", repository.settlement)
			}
			test.verify(t, *repository.settlement.Resolution)
		})
	}
}

func TestReconcileDueDoesNotLeakQueryErrorAfterSettlement(t *testing.T) {
	queryErr := core.NewAdapterError(core.CodeTimeout, core.ErrorTimeout)
	queryErr.RetryAfter = 2 * time.Second
	tests := []struct {
		name           string
		settleDecision string
		wantDecision   string
		wantApplied    bool
	}{
		{
			name:           "deferral applied",
			settleDecision: "applied",
			wantDecision:   "deferred",
			wantApplied:    true,
		},
		{
			name:           "lost claim race",
			settleDecision: "not_claimed",
			wantDecision:   "not_claimed",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repository := newDueRepositoryFake()
			repository.settleDecision = test.settleDecision
			query := &dueOutcomeQueryFake{err: queryErr}
			reconciler := newFocusedDueReconciler(t, query, repository, nil)

			result, found, err := reconciler.ReconcileDue(
				context.Background(),
				reconciliationIdentity(),
				repository.work.ProviderID,
			)
			if err != nil || !found ||
				result.Decision != test.wantDecision ||
				result.Applied != test.wantApplied {
				t.Fatalf("result=%+v found=%v err=%v", result, found, err)
			}
		})
	}
}

func TestReconcileDueMapsSettlementFailureWithoutLeakingQueryError(t *testing.T) {
	queryErr := core.NewAdapterError(core.CodeTimeout, core.ErrorTimeout)
	repositoryErr := errors.New("transaction failed")
	repository := newDueRepositoryFake()
	repository.settleErr = repositoryErr
	query := &dueOutcomeQueryFake{err: queryErr}
	reconciler := newFocusedDueReconciler(t, query, repository, nil)

	result, found, err := reconciler.ReconcileDue(
		context.Background(),
		reconciliationIdentity(),
		repository.work.ProviderID,
	)
	if !found || !errors.Is(err, ErrUnavailable) ||
		errors.Is(err, queryErr) ||
		result.AttemptID != repository.work.AttemptID {
		t.Fatalf("result=%+v found=%v err=%v", result, found, err)
	}
}

func TestReconcileDueDoesNotSettleLocalResolutionConstructionFailure(t *testing.T) {
	repository := newDueRepositoryFake()
	query := &dueOutcomeQueryFake{result: acceptedDueOutcome()}
	reconciler := newFocusedDueReconciler(t, query, repository, dueFailingIDs{})

	result, found, err := reconciler.ReconcileDue(
		context.Background(),
		reconciliationIdentity(),
		repository.work.ProviderID,
	)
	if !found || !errors.Is(err, ErrUnavailable) ||
		result.AttemptID != repository.work.AttemptID {
		t.Fatalf("result=%+v found=%v err=%v", result, found, err)
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.settleCalls != 0 {
		t.Fatalf("settle calls=%d", repository.settleCalls)
	}
}

func TestReconcileDueRejectsUnknownSettlementDecision(t *testing.T) {
	repository := newDueRepositoryFake()
	repository.settleDecision = "replay"
	query := &dueOutcomeQueryFake{result: acceptedDueOutcome()}
	reconciler := newFocusedDueReconciler(t, query, repository, nil)

	_, found, err := reconciler.ReconcileDue(
		context.Background(),
		reconciliationIdentity(),
		repository.work.ProviderID,
	)
	if !found || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("found=%v err=%v", found, err)
	}
}
