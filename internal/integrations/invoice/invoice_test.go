package invoice

import (
	"context"
	"errors"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

var invoiceNow = time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)

func TestDraftAndIssueRemainNonFiscal(t *testing.T) {
	t.Parallel()
	fake := newInvoice(t, ScenarioIssue)
	draft := createDraft(t, fake, "issue")
	assertDraftNonFiscal(t, draft)
	result, err := fake.Issue(context.Background(), issueRequest(draft, "issue-key"))
	if err != nil || result.Status != StatusTestIssued || result.ProviderDocumentID == "" {
		t.Fatalf("test issue failed: %#v %v", result, err)
	}
	assertResultNonFiscal(t, result)
}

func TestDuplicateCallbackCannotCreateSecondDocument(t *testing.T) {
	t.Parallel()
	fake := newInvoice(t, ScenarioDuplicateCallback)
	draft := createDraft(t, fake, "callback")
	callbacks, err := fake.CallbackFixtures(draft.DraftID)
	if err != nil || len(callbacks) != 2 || callbacks[0].EventID != callbacks[1].EventID {
		t.Fatalf("unexpected callback fixtures: %#v %v", callbacks, err)
	}
	first, err := fake.HandleCallback(context.Background(), callbacks[0])
	if err != nil {
		t.Fatal(err)
	}
	second, err := fake.HandleCallback(context.Background(), callbacks[1])
	if err != nil || second != first {
		t.Fatalf("duplicate callback changed result: first=%#v second=%#v err=%v", first, second, err)
	}
	assertResultNonFiscal(t, first)
}

func TestProviderRejectionIsCanonical(t *testing.T) {
	t.Parallel()
	fake := newInvoice(t, ScenarioProviderRejection)
	draft := createDraft(t, fake, "rejected")
	result, err := fake.Issue(context.Background(), issueRequest(draft, "reject-key"))
	assertInvoiceError(t, err, CodeInvoiceRejected)
	if result.Status != StatusRejected {
		t.Fatalf("provider rejection fabricated issuance: %#v", result)
	}
	assertResultNonFiscal(t, result)
}

func TestCancellationIsIdempotent(t *testing.T) {
	t.Parallel()
	fake := newInvoice(t, ScenarioCancellation)
	draft := createDraft(t, fake, "cancel")
	issued, err := fake.Issue(context.Background(), issueRequest(draft, "issue-cancel-key"))
	if err != nil {
		t.Fatal(err)
	}
	request := CancelRequest{Meta: invoiceMeta("cancel-op", "cancel-key", "cancel"), DraftID: draft.DraftID,
		ProviderDocumentID: issued.ProviderDocumentID, ReasonToken: "reason_token"}
	first, err := fake.Cancel(context.Background(), request)
	if err != nil || first.Status != StatusCancelled {
		t.Fatalf("cancel failed: %#v %v", first, err)
	}
	second, err := fake.Cancel(context.Background(), request)
	if err != nil || second != first {
		t.Fatalf("cancel replay changed result: first=%#v second=%#v err=%v", first, second, err)
	}
	assertResultNonFiscal(t, first)
}

func TestDocumentHashMismatchIsFailClosed(t *testing.T) {
	t.Parallel()
	fake := newInvoice(t, ScenarioDocumentHashMismatch)
	draft := createDraft(t, fake, "hash")
	request := issueRequest(draft, "hash-key")
	_, err := fake.Issue(context.Background(), request)
	adapterErr := assertInvoiceError(t, err, core.CodeDocumentHashMismatch)
	if adapterErr.Kind != core.ErrorSecurity {
		t.Fatalf("hash mismatch was not a security failure: %#v", adapterErr)
	}
}

func TestAfterCommitTimeoutReconcilesWithoutSecondInvoice(t *testing.T) {
	t.Parallel()
	fake := newInvoice(t, ScenarioTimeoutAfterCommit)
	draftRequest := invoiceDraftRequest("after")
	draft, err := fake.CreateDraft(context.Background(), draftRequest)
	adapterErr := assertInvoiceError(t, err, CodeInvoiceUnknown)
	if !adapterErr.Committed || draft.DraftID == "" {
		t.Fatalf("draft effect missing: %#v %#v", draft, adapterErr)
	}
	replayedDraft, err := fake.CreateDraft(context.Background(), draftRequest)
	if err != nil || replayedDraft != draft {
		t.Fatalf("draft did not reconcile: %#v %v", replayedDraft, err)
	}
	request := issueRequest(draft, "after-issue-key")
	result, err := fake.Issue(context.Background(), request)
	adapterErr = assertInvoiceError(t, err, CodeInvoiceUnknown)
	if !adapterErr.Committed || result.ProviderDocumentID == "" {
		t.Fatalf("issue effect missing: %#v %#v", result, adapterErr)
	}
	replayedResult, err := fake.Issue(context.Background(), request)
	if err != nil || replayedResult != result {
		t.Fatalf("issue did not reconcile: %#v %v", replayedResult, err)
	}
	assertResultNonFiscal(t, replayedResult)
}

func TestDraftIdempotencyConflict(t *testing.T) {
	t.Parallel()
	fake := newInvoice(t, ScenarioDraft)
	request := invoiceDraftRequest("idem")
	first, err := fake.CreateDraft(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	second, err := fake.CreateDraft(context.Background(), request)
	if err != nil || second != first {
		t.Fatalf("draft was not idempotent: first=%#v second=%#v err=%v", first, second, err)
	}
	request.Meta.RequestHash = core.HashCanonical("different invoice")
	_, err = fake.CreateDraft(context.Background(), request)
	assertInvoiceError(t, err, core.CodeIdempotencyConflict)
}

func newInvoice(t *testing.T, scenario string) *FakeInvoice {
	t.Helper()
	fake, err := NewFakeInvoice(core.ScenarioConfig{Environment: core.EnvironmentTest, ScenarioID: scenario,
		Clock: core.NewManualClock(invoiceNow), IDs: core.NewCounterIDSource("invoice-" + scenario)})
	if err != nil {
		t.Fatal(err)
	}
	return fake
}

func createDraft(t *testing.T, fake *FakeInvoice, aggregate string) Draft {
	t.Helper()
	draft, err := fake.CreateDraft(context.Background(), invoiceDraftRequest(aggregate))
	if err != nil {
		t.Fatal(err)
	}
	return draft
}

func invoiceDraftRequest(aggregate string) DraftRequest {
	return DraftRequest{Meta: invoiceMeta(aggregate, aggregate+"-key", "draft"),
		CustomerAccountToken: "customer_account_token", InvoiceReference: "invoice_ref_" + aggregate,
		Total: core.Money{Amount: "987.654321", Currency: "TRY"}, TaxPolicyVersion: "tax-policy-test-v1",
		LineManifestHash: core.HashCanonical("synthetic line manifest", aggregate)}
}

func issueRequest(draft Draft, key string) IssueRequest {
	return IssueRequest{Meta: invoiceMeta(draft.DraftID, key, draft.DocumentHash), DraftID: draft.DraftID, DocumentHash: draft.DocumentHash}
}

func invoiceMeta(aggregate, key, hashPart string) core.RequestMeta {
	return core.RequestMeta{TenantID: "tenant_synthetic", AggregateID: aggregate, IdempotencyKey: key,
		RequestHash: core.HashCanonical(aggregate, key, hashPart)}
}

func assertDraftNonFiscal(t *testing.T, draft Draft) {
	t.Helper()
	if draft.Fiscal || draft.LegalEffect || draft.Label != NonFiscalLabel {
		t.Fatalf("fake draft claimed fiscal/legal effect: %#v", draft)
	}
}

func assertResultNonFiscal(t *testing.T, result Result) {
	t.Helper()
	if result.Fiscal || result.LegalEffect || result.Label != NonFiscalLabel {
		t.Fatalf("fake invoice claimed fiscal/legal effect: %#v", result)
	}
}

func assertInvoiceError(t *testing.T, err error, code string) *core.AdapterError {
	t.Helper()
	var adapterErr *core.AdapterError
	if !errors.As(err, &adapterErr) || adapterErr.Code != code {
		t.Fatalf("expected adapter error %q, got %v", code, err)
	}
	return adapterErr
}
func TestInvoiceDraftCannotCrossTenantBoundary(t *testing.T) {
	t.Parallel()
	fake := newInvoice(t, ScenarioIssue)
	draft := createDraft(t, fake, "tenant-scope")
	request := issueRequest(draft, "cross-tenant-key")
	request.Meta.TenantID = "tenant_other"
	_, err := fake.Issue(context.Background(), request)
	assertInvoiceError(t, err, core.CodeInvalidRequest)
}

func TestInvoiceRateLimitIsTypedAndBounded(t *testing.T) {
	t.Parallel()
	fake := newInvoice(t, ScenarioRateLimited)
	_, err := fake.CreateDraft(context.Background(), invoiceDraftRequest("rate"))
	adapterErr := assertInvoiceError(t, err, core.CodeRateLimited)
	if adapterErr.Kind != core.ErrorRateLimit || !adapterErr.Retryable || adapterErr.RetryAfter <= 0 {
		t.Fatalf("invalid rate-limit classification: %#v", adapterErr)
	}
}
