package kep

import (
	"context"
	"errors"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

var kepNow = time.Date(2026, 8, 23, 9, 0, 0, 0, time.UTC)

func TestOutboxSuccessIdempotencyAndConflict(t *testing.T) {
	t.Parallel()
	fake := newKEP(t, ScenarioSuccess)
	request := kepSendRequest("outbox", "kep-key")
	first, err := fake.Send(context.Background(), request)
	if err != nil || first.Status != OutboxSubmitted || first.ProviderMessageID == "" || first.ContentHash == "" {
		t.Fatalf("unexpected outbox receipt: %#v %v", first, err)
	}
	second, err := fake.Send(context.Background(), request)
	if err != nil || second != first {
		t.Fatalf("KEP replay changed semantic result: first=%#v second=%#v err=%v", first, second, err)
	}
	request.Meta.RequestHash = core.HashCanonical("different content")
	_, err = fake.Send(context.Background(), request)
	assertKEPError(t, err, core.CodeIdempotencyConflict)
}

func TestDuplicateInboxUsesProviderIDAndContentHash(t *testing.T) {
	t.Parallel()
	fake := newKEP(t, ScenarioDuplicateMessage)
	page, err := fake.Inbox(context.Background(), InboxRequest{Meta: kepMeta("inbox", ""), Limit: 100})
	if err != nil || len(page.Messages) != 2 {
		t.Fatalf("unexpected inbox page: %#v %v", page, err)
	}
	left, right := page.Messages[0], page.Messages[1]
	if left.ProviderMessageID != right.ProviderMessageID || left.ContentHash != right.ContentHash ||
		left.ProviderMessageID == "" || left.ContentHash == "" {
		t.Fatalf("duplicate identity is not deduplicable: left=%#v right=%#v", left, right)
	}
}

func TestDelayedReceiptIsDeterministic(t *testing.T) {
	t.Parallel()
	fake := newKEP(t, ScenarioDelayedReceipt)
	request := kepSendRequest("delayed", "delayed-key")
	sent, err := fake.Send(context.Background(), request)
	if err != nil || sent.Status != OutboxPending {
		t.Fatalf("expected pending receipt: %#v %v", sent, err)
	}
	receipt, err := fake.Receipt(context.Background(), ReceiptRequest{Meta: kepMeta("receipt", ""), ProviderMessageID: sent.ProviderMessageID})
	if err != nil || receipt.Status != OutboxDelivered || receipt.OccurredAt.Sub(sent.AcceptedAt) != 10*time.Minute {
		t.Fatalf("delayed receipt was not deterministic: %#v %v", receipt, err)
	}
}

func TestOutageDoesNotDisruptWithFabricatedSuccess(t *testing.T) {
	t.Parallel()
	fake := newKEP(t, ScenarioOutage)
	_, err := fake.Send(context.Background(), kepSendRequest("outage", "outage-key"))
	adapterErr := assertKEPError(t, err, CodeKEPUnavailable)
	if !adapterErr.Retryable {
		t.Fatal("KEP outage should hold work for retry")
	}
	_, err = fake.Inbox(context.Background(), InboxRequest{Meta: kepMeta("inbox-outage", ""), Limit: 10})
	assertKEPError(t, err, CodeKEPUnavailable)
}

func TestMalformedAttachmentRemainsQuarantined(t *testing.T) {
	t.Parallel()
	fake := newKEP(t, ScenarioMalformedAttachment)
	page, err := fake.Inbox(context.Background(), InboxRequest{Meta: kepMeta("malformed", ""), Limit: 10})
	if err != nil || len(page.Messages) != 1 || len(page.Messages[0].Attachments) != 1 {
		t.Fatalf("unexpected malformed fixture: %#v %v", page, err)
	}
	attachment := page.Messages[0].Attachments[0]
	if attachment.Status != AttachmentQuarantined || attachment.QuarantineReason != "mime_signature_mismatch" {
		t.Fatalf("malformed attachment escaped quarantine: %#v", attachment)
	}
}

func TestSendRejectsUnscannedAttachment(t *testing.T) {
	t.Parallel()
	fake := newKEP(t, ScenarioSuccess)
	request := kepSendRequest("unsafe", "unsafe-key")
	request.Attachments[0].Status = AttachmentQuarantined
	_, err := fake.Send(context.Background(), request)
	assertKEPError(t, err, core.CodeInvalidRequest)
}

func TestAfterCommitTimeoutReplaysSingleKEPEffect(t *testing.T) {
	t.Parallel()
	fake := newKEP(t, ScenarioTimeoutAfterCommit)
	request := kepSendRequest("after", "after-key")
	first, err := fake.Send(context.Background(), request)
	adapterErr := assertKEPError(t, err, core.CodeOutcomeUnknown)
	if !adapterErr.Committed || first.ProviderMessageID == "" {
		t.Fatalf("after-commit timeout lost KEP effect: %#v %#v", first, adapterErr)
	}
	second, err := fake.Send(context.Background(), request)
	if err != nil || second != first {
		t.Fatalf("replay created a second KEP message: %#v %v", second, err)
	}
}

func newKEP(t *testing.T, scenario string) *FakeKEP {
	t.Helper()
	fake, err := NewFakeKEP(core.ScenarioConfig{Environment: core.EnvironmentTest, ScenarioID: scenario,
		Clock: core.NewManualClock(kepNow), IDs: core.NewCounterIDSource("kep-" + scenario)})
	if err != nil {
		t.Fatal(err)
	}
	return fake
}

func kepSendRequest(aggregate, key string) SendRequest {
	attachment := AttachmentRef{ObjectRef: "objects/synthetic.pdf", SHA256: core.HashCanonical("synthetic attachment"),
		MIME: "application/pdf", SizeBytes: 128, Status: AttachmentClean}
	return SendRequest{Meta: kepMeta(aggregate, key), KepAddressToken: "kep_address_token",
		Purpose: PurposeOnboarding, SubjectToken: "subject_token", BodyObjectRef: "objects/synthetic-body",
		BodySHA256: core.HashCanonical("synthetic body"), Attachments: []AttachmentRef{attachment}}
}

func kepMeta(aggregate, key string) core.RequestMeta {
	return core.RequestMeta{TenantID: "tenant_synthetic", AggregateID: aggregate, IdempotencyKey: key,
		RequestHash: core.HashCanonical(aggregate, key, "kep request")}
}

func assertKEPError(t *testing.T, err error, code string) *core.AdapterError {
	t.Helper()
	var adapterErr *core.AdapterError
	if !errors.As(err, &adapterErr) || adapterErr.Code != code {
		t.Fatalf("expected adapter error %q, got %v", code, err)
	}
	return adapterErr
}
func TestKEPReceiptCannotCrossTenantBoundary(t *testing.T) {
	t.Parallel()
	fake := newKEP(t, ScenarioSuccess)
	sent, err := fake.Send(context.Background(), kepSendRequest("tenant-scope", "tenant-scope-key"))
	if err != nil {
		t.Fatal(err)
	}
	meta := kepMeta("cross-tenant-receipt", "")
	meta.TenantID = "tenant_other"
	_, err = fake.Receipt(context.Background(), ReceiptRequest{Meta: meta, ProviderMessageID: sent.ProviderMessageID})
	assertKEPError(t, err, core.CodeInvalidRequest)
}

func TestKEPRejectsNonHexDigest(t *testing.T) {
	t.Parallel()
	fake := newKEP(t, ScenarioSuccess)
	request := kepSendRequest("bad-hash", "bad-hash-key")
	request.BodySHA256 = request.BodySHA256[:63] + "z"
	_, err := fake.Send(context.Background(), request)
	assertKEPError(t, err, core.CodeInvalidRequest)
}

func TestKEPRateLimitIsTypedAndBounded(t *testing.T) {
	t.Parallel()
	fake := newKEP(t, ScenarioRateLimited)
	_, err := fake.Send(context.Background(), kepSendRequest("rate", "rate-key"))
	adapterErr := assertKEPError(t, err, core.CodeRateLimited)
	if adapterErr.Kind != core.ErrorRateLimit || !adapterErr.Retryable || adapterErr.RetryAfter <= 0 {
		t.Fatalf("invalid rate-limit classification: %#v", adapterErr)
	}
}
