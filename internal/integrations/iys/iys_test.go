package iys

import (
	"context"
	"errors"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

var iysNow = time.Date(2026, 8, 23, 8, 0, 0, 0, time.UTC)

func TestCheckDeterministicConsentCases(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		scenario string
		found    bool
		status   Status
		code     string
	}{
		{ScenarioONAY, true, StatusONAY, ""},
		{ScenarioRET, true, StatusRET, ""},
		{ScenarioCacheMiss, false, StatusUnknown, ""},
		{ScenarioTimeout, false, "", CodeIYSUnavailable},
	} {
		t.Run(test.scenario, func(t *testing.T) {
			fake := newIYS(t, test.scenario)
			result, err := fake.Check(context.Background(), checkRequest(test.scenario))
			if test.code != "" {
				adapterErr := iysAdapterError(t, err, test.code)
				if !adapterErr.Retryable {
					t.Fatal("IYS timeout must be retryable while dispatch remains fail-closed")
				}
				return
			}
			if err != nil || result.Found != test.found || result.Status != test.status || !result.ObservedAt.Equal(iysNow) {
				t.Fatalf("unexpected decision: %#v %v", result, err)
			}
		})
	}
}

func TestRETRemainsAuthoritativeOverLaterONAY(t *testing.T) {
	t.Parallel()
	fake := newIYS(t, ScenarioONAY)
	ret := changeRequest("consent", "ret-key", StatusRET)
	retReceipt, err := fake.Upsert(context.Background(), ret)
	if err != nil || retReceipt.Status != StatusRET {
		t.Fatalf("RET failed: %#v %v", retReceipt, err)
	}
	onay := changeRequest("consent", "onay-key", StatusONAY)
	onay.Meta.RequestHash = core.HashCanonical("consent", "ONAY")
	receipt, err := fake.Upsert(context.Background(), onay)
	if err != nil || receipt.Status != StatusRET {
		t.Fatalf("later ONAY overrode RET: %#v %v", receipt, err)
	}
	decision, err := fake.Check(context.Background(), checkRequest("consent"))
	if err != nil || decision.Status != StatusRET {
		t.Fatalf("stored RET was not visible: %#v %v", decision, err)
	}
}

func TestChangeIdempotencyAndConflict(t *testing.T) {
	t.Parallel()
	fake := newIYS(t, ScenarioONAY)
	request := changeRequest("idem", "same-key", StatusONAY)
	first, err := fake.Upsert(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	second, err := fake.Upsert(context.Background(), request)
	if err != nil || second.ChangeID != first.ChangeID || second.Status != first.Status {
		t.Fatalf("same request was not replayed: first=%#v second=%#v err=%v", first, second, err)
	}
	request.Meta.RequestHash = core.HashCanonical("changed")
	_, err = fake.Upsert(context.Background(), request)
	iysAdapterError(t, err, core.CodeIdempotencyConflict)
}

func TestStaleCursorAndDuplicatePull(t *testing.T) {
	t.Parallel()
	stale := newIYS(t, ScenarioStaleCursor)
	_, err := stale.Pull(context.Background(), pullRequest("stale"))
	iysAdapterError(t, err, "iys_stale_cursor")

	duplicate := newIYS(t, ScenarioDuplicateChange)
	page, err := duplicate.Pull(context.Background(), pullRequest("duplicate"))
	if err != nil || len(page.Changes) != 2 || page.Changes[0] != page.Changes[1] {
		t.Fatalf("duplicate change fixture is not stable: %#v %v", page, err)
	}
}

func TestAfterCommitTimeoutReconcilesWithoutSecondChange(t *testing.T) {
	t.Parallel()
	fake := newIYS(t, ScenarioTimeoutAfterCommit)
	request := changeRequest("after-commit", "after-key", StatusRET)
	first, err := fake.Upsert(context.Background(), request)
	adapterErr := iysAdapterError(t, err, core.CodeOutcomeUnknown)
	if !adapterErr.Committed || first.ChangeID == "" {
		t.Fatalf("ambiguous response did not retain committed effect: %#v %#v", first, adapterErr)
	}
	second, err := fake.Upsert(context.Background(), request)
	if err != nil || second.ChangeID != first.ChangeID || second.Status != first.Status {
		t.Fatalf("replay did not reconcile first effect: %#v %v", second, err)
	}
}

func TestIYSTraceContainsNoRecipientValue(t *testing.T) {
	t.Parallel()
	fake := newIYS(t, ScenarioRET)
	request := checkRequest("privacy")
	if _, err := fake.Check(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	records := fake.Records()
	if len(records) != 1 || records[0].RequestHash != request.Meta.RequestHash || records[0].CanonicalError != "" {
		t.Fatalf("unexpected safe trace: %#v", records)
	}
}

func newIYS(t *testing.T, scenario string) *FakeIYS {
	t.Helper()
	fake, err := NewFakeIYS(core.ScenarioConfig{Environment: core.EnvironmentTest, ScenarioID: scenario,
		Clock: core.NewManualClock(iysNow), IDs: core.NewCounterIDSource("iys-" + scenario)})
	if err != nil {
		t.Fatal(err)
	}
	return fake
}

func checkRequest(aggregate string) CheckRequest {
	return CheckRequest{Meta: core.RequestMeta{TenantID: "tenant_synthetic", AggregateID: aggregate,
		RequestHash: core.HashCanonical(aggregate, "brand_token", "recipient_token")},
		BrandToken: "brand_token", RecipientToken: "recipient_token", MessageClass: "commercial"}
}

func changeRequest(aggregate, key string, status Status) ChangeRequest {
	return ChangeRequest{Meta: core.RequestMeta{TenantID: "tenant_synthetic", AggregateID: aggregate,
		IdempotencyKey: key, RequestHash: core.HashCanonical(aggregate, string(status))},
		BrandToken: "brand_token", RecipientToken: "recipient_token", Status: status,
		OccurredAt: iysNow, Source: "tenant_api"}
}

func pullRequest(aggregate string) PullRequest {
	return PullRequest{Meta: core.RequestMeta{TenantID: "tenant_synthetic", AggregateID: aggregate,
		RequestHash: core.HashCanonical(aggregate, "pull")}, BrandToken: "brand_token", Cursor: "cursor", Limit: 100}
}

func iysAdapterError(t *testing.T, err error, code string) *core.AdapterError {
	t.Helper()
	var adapterErr *core.AdapterError
	if !errors.As(err, &adapterErr) || adapterErr.Code != code {
		t.Fatalf("expected adapter error %q, got %v", code, err)
	}
	return adapterErr
}

func TestIYSRateLimitIsTypedAndBounded(t *testing.T) {
	t.Parallel()
	fake := newIYS(t, ScenarioRateLimited)
	_, err := fake.Upsert(context.Background(), changeRequest("rate", "rate-key", StatusONAY))
	adapterErr := iysAdapterError(t, err, core.CodeRateLimited)
	if adapterErr.Kind != core.ErrorRateLimit || !adapterErr.Retryable || adapterErr.RetryAfter <= 0 {
		t.Fatalf("invalid rate-limit classification: %#v", adapterErr)
	}
}
