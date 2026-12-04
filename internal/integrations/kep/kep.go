// Package kep defines the KEP inbox/outbox port and its deterministic, network-free
// FakeKEP. Only hashes and object references cross this boundary; content and document
// bytes never enter traces or fixtures.
package kep

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

const (
	ScenarioSuccess             = "success"
	ScenarioDuplicateMessage    = "duplicate_provider_id_hash"
	ScenarioDelayedReceipt      = "delayed_receipt"
	ScenarioOutage              = "outage"
	ScenarioMalformedAttachment = "malformed_attachment"
	ScenarioValidationReject    = "validation_rejection"
	ScenarioTimeoutBeforeCommit = "timeout_before_commit"
	ScenarioTimeoutAfterCommit  = "timeout_after_commit"
	ScenarioTransientFailure    = "transient_failure"
	ScenarioPermanentFailure    = "permanent_failure"
	ScenarioRateLimited         = "rate_limited"
	ScenarioMalformedResponse   = "malformed_response"
)

const CodeKEPUnavailable = "kep_unavailable"

type Purpose string

const (
	PurposeOnboarding   Purpose = "onboarding"
	PurposeHeader       Purpose = "sender_header"
	PurposeContract     Purpose = "contract"
	PurposeNotification Purpose = "official_notification"
)

type AttachmentStatus string

const (
	AttachmentClean       AttachmentStatus = "clean"
	AttachmentQuarantined AttachmentStatus = "quarantined"
)

type AttachmentRef struct {
	ObjectRef        string
	SHA256           string
	MIME             string
	SizeBytes        int64
	Status           AttachmentStatus
	QuarantineReason string
}

type SendRequest struct {
	Meta            core.RequestMeta
	KepAddressToken string
	Purpose         Purpose
	SubjectToken    string
	BodyObjectRef   string
	BodySHA256      string
	Attachments     []AttachmentRef
}

type OutboxStatus string

const (
	OutboxSubmitted OutboxStatus = "submitted"
	OutboxPending   OutboxStatus = "receipt_pending"
	OutboxDelivered OutboxStatus = "delivered"
)

type OutboxReceipt struct {
	TenantID          string
	ProviderMessageID string
	ContentHash       string
	Status            OutboxStatus
	AcceptedAt        time.Time
	EvidenceRef       string
}

type InboxRequest struct {
	Meta   core.RequestMeta
	Cursor string
	Limit  uint32
}

type Message struct {
	TenantID          string
	ProviderMessageID string
	Purpose           Purpose
	HeadersHash       string
	BodyHash          string
	ContentHash       string
	Attachments       []AttachmentRef
	ReceivedAt        time.Time
	EvidenceRef       string
}

type InboxPage struct {
	Messages   []Message
	NextCursor string
	PolledAt   time.Time
}

type ReceiptRequest struct {
	Meta              core.RequestMeta
	ProviderMessageID string
}

type DeliveryReceipt struct {
	ProviderMessageID string
	Status            OutboxStatus
	OccurredAt        time.Time
	EvidenceRef       string
}

type KepAdapter interface {
	Send(context.Context, SendRequest) (OutboxReceipt, error)
	Inbox(context.Context, InboxRequest) (InboxPage, error)
	Receipt(context.Context, ReceiptRequest) (DeliveryReceipt, error)
}

type FakeKEP struct {
	runtime *core.Runtime
	sends   *core.IdempotencyStore[OutboxReceipt]

	mu     sync.RWMutex
	outbox map[string]OutboxReceipt
}

var _ KepAdapter = (*FakeKEP)(nil)

func NewFakeKEP(config core.ScenarioConfig) (*FakeKEP, error) {
	runtime, err := core.NewRuntime("fake_kep", config, kepScenarios())
	if err != nil {
		return nil, err
	}
	return &FakeKEP{runtime: runtime, sends: core.NewIdempotencyStore[OutboxReceipt](), outbox: make(map[string]OutboxReceipt)}, nil
}

func kepScenarios() map[string]struct{} {
	return map[string]struct{}{
		ScenarioSuccess: {}, ScenarioDuplicateMessage: {}, ScenarioDelayedReceipt: {}, ScenarioOutage: {},
		ScenarioMalformedAttachment: {}, ScenarioValidationReject: {}, ScenarioTimeoutBeforeCommit: {},
		ScenarioTimeoutAfterCommit: {}, ScenarioTransientFailure: {}, ScenarioPermanentFailure: {},
		ScenarioRateLimited: {}, ScenarioMalformedResponse: {},
	}
}

func (f *FakeKEP) Records() []core.CallRecord { return f.runtime.Records() }

func (f *FakeKEP) Send(ctx context.Context, request SendRequest) (OutboxReceipt, error) {
	call, err := f.runtime.Begin(request.Meta, true)
	if err != nil {
		return OutboxReceipt{}, err
	}
	if adapterErr := kepContextError(ctx); adapterErr != nil {
		call.Finish("timeout", adapterErr, 0)
		return OutboxReceipt{}, adapterErr
	}
	if err := validateSend(request); err != nil {
		adapterErr := core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
		call.Finish("rejected", adapterErr, 0)
		return OutboxReceipt{}, adapterErr
	}

	receipt, adapterErr, replayed := f.sends.Execute(core.ScopedIdempotencyKey(request.Meta), request.Meta.RequestHash,
		func() (OutboxReceipt, *core.AdapterError, *core.AdapterError) { return f.firstSend(request) })
	outcome := "submitted"
	if replayed {
		outcome = "replayed"
	}
	if adapterErr != nil {
		outcome = "failed"
	}
	call.Finish(outcome, adapterErr, 0)
	if adapterErr != nil {
		return receipt, adapterErr
	}
	return receipt, nil
}

func (f *FakeKEP) firstSend(request SendRequest) (OutboxReceipt, *core.AdapterError, *core.AdapterError) {
	scenario := f.runtime.Scenario()
	switch scenario {
	case ScenarioOutage, ScenarioTimeoutBeforeCommit:
		adapterErr := core.NewAdapterError(CodeKEPUnavailable, core.ErrorTimeout)
		adapterErr.Retryable = true
		return OutboxReceipt{}, adapterErr, nil
	case ScenarioTransientFailure:
		adapterErr := core.NewAdapterError(CodeKEPUnavailable, core.ErrorTransient)
		adapterErr.Retryable, adapterErr.RetryAfter = true, 3*time.Second
		return OutboxReceipt{}, adapterErr, nil
	case ScenarioRateLimited:
		adapterErr := core.NewAdapterError(core.CodeRateLimited, core.ErrorRateLimit)
		adapterErr.Retryable, adapterErr.RetryAfter = true, 3*time.Second
		return OutboxReceipt{}, adapterErr, nil
	case ScenarioPermanentFailure, ScenarioValidationReject:
		adapterErr := core.NewAdapterError(core.CodePermanentRejection, core.ErrorPermanent)
		return OutboxReceipt{}, adapterErr, nil
	case ScenarioMalformedResponse:
		adapterErr := core.NewAdapterError(core.CodeMalformedResponse, core.ErrorMalformed)
		return OutboxReceipt{}, adapterErr, nil
	}

	now := f.runtime.Now()
	contentHash := core.HashCanonical(request.SubjectToken, request.BodySHA256, attachmentManifestHash(request.Attachments))
	providerID := "kep_" + core.HashCanonical(request.Meta.TenantID, request.Meta.IdempotencyKey, contentHash)[:24]
	status := OutboxSubmitted
	if scenario == ScenarioDelayedReceipt {
		status = OutboxPending
	}
	receipt := OutboxReceipt{TenantID: request.Meta.TenantID, ProviderMessageID: providerID, ContentHash: contentHash, Status: status,
		AcceptedAt: now, EvidenceRef: "evidence_" + core.HashCanonical(providerID)[:24]}
	f.mu.Lock()
	f.outbox[providerID] = receipt
	f.mu.Unlock()
	if scenario == ScenarioTimeoutAfterCommit {
		adapterErr := core.NewAdapterError(core.CodeOutcomeUnknown, core.ErrorAmbiguous)
		adapterErr.Ambiguous, adapterErr.Committed = true, true
		return receipt, nil, adapterErr
	}
	return receipt, nil, nil
}

func (f *FakeKEP) Inbox(ctx context.Context, request InboxRequest) (InboxPage, error) {
	call, err := f.runtime.Begin(request.Meta, false)
	if err != nil {
		return InboxPage{}, err
	}
	if adapterErr := kepContextError(ctx); adapterErr != nil {
		call.Finish("timeout", adapterErr, 0)
		return InboxPage{}, adapterErr
	}
	if request.Limit == 0 || request.Limit > 1000 {
		adapterErr := core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
		call.Finish("rejected", adapterErr, 0)
		return InboxPage{}, adapterErr
	}
	if f.runtime.Scenario() == ScenarioOutage || f.runtime.Scenario() == ScenarioTransientFailure {
		adapterErr := core.NewAdapterError(CodeKEPUnavailable, core.ErrorTransient)
		adapterErr.Retryable = true
		call.Finish("unavailable", adapterErr, 0)
		return InboxPage{}, adapterErr
	}
	if f.runtime.Scenario() == ScenarioRateLimited {
		adapterErr := core.NewAdapterError(core.CodeRateLimited, core.ErrorRateLimit)
		adapterErr.Retryable, adapterErr.RetryAfter = true, 3*time.Second
		call.Finish("rate_limited", adapterErr, 0)
		return InboxPage{}, adapterErr
	}
	if f.runtime.Scenario() == ScenarioMalformedResponse {
		adapterErr := core.NewAdapterError(core.CodeMalformedResponse, core.ErrorMalformed)
		call.Finish("quarantined", adapterErr, 0)
		return InboxPage{}, adapterErr
	}

	message := f.syntheticInboxMessage(request.Meta.TenantID)
	messages := []Message{message}
	if f.runtime.Scenario() == ScenarioDuplicateMessage {
		messages = append(messages, cloneMessage(message))
	}
	if len(messages) > int(request.Limit) {
		messages = messages[:request.Limit]
	}
	page := InboxPage{Messages: messages,
		NextCursor: "kep_cursor_" + core.HashCanonical(request.Meta.TenantID, request.Cursor)[:24], PolledAt: f.runtime.Now()}
	call.Finish("success", nil, len(messages))
	return page, nil
}

func (f *FakeKEP) Receipt(ctx context.Context, request ReceiptRequest) (DeliveryReceipt, error) {
	call, err := f.runtime.Begin(request.Meta, false)
	if err != nil {
		return DeliveryReceipt{}, err
	}
	if adapterErr := kepContextError(ctx); adapterErr != nil {
		call.Finish("timeout", adapterErr, 0)
		return DeliveryReceipt{}, adapterErr
	}
	f.mu.RLock()
	outbox, exists := f.outbox[request.ProviderMessageID]
	f.mu.RUnlock()
	if !exists || outbox.TenantID != request.Meta.TenantID {
		adapterErr := core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
		call.Finish("not_found", adapterErr, 0)
		return DeliveryReceipt{}, adapterErr
	}
	status := OutboxDelivered
	occurredAt := outbox.AcceptedAt.Add(time.Second)
	if f.runtime.Scenario() == ScenarioDelayedReceipt {
		occurredAt = outbox.AcceptedAt.Add(10 * time.Minute)
	}
	receipt := DeliveryReceipt{ProviderMessageID: outbox.ProviderMessageID, Status: status,
		OccurredAt: occurredAt, EvidenceRef: outbox.EvidenceRef}
	call.Finish("delivered", nil, 1)
	return receipt, nil
}

func (f *FakeKEP) syntheticInboxMessage(tenantID string) Message {
	providerID := "kep_inbox_" + core.HashCanonical(f.runtime.Scenario())[:24]
	attachment := AttachmentRef{ObjectRef: "quarantine/object-synthetic", SHA256: core.HashCanonical("synthetic attachment"),
		MIME: "application/pdf", SizeBytes: 128, Status: AttachmentClean}
	if f.runtime.Scenario() == ScenarioMalformedAttachment {
		attachment.MIME = "application/x-malformed"
		attachment.Status = AttachmentQuarantined
		attachment.QuarantineReason = "mime_signature_mismatch"
	}
	bodyHash := core.HashCanonical("synthetic kep body")
	contentHash := core.HashCanonical(providerID, bodyHash, attachment.SHA256)
	return Message{TenantID: tenantID, ProviderMessageID: providerID, Purpose: PurposeOnboarding,
		HeadersHash: core.HashCanonical("synthetic headers"), BodyHash: bodyHash, ContentHash: contentHash,
		Attachments: []AttachmentRef{attachment}, ReceivedAt: f.runtime.Now(),
		EvidenceRef: "evidence_" + core.HashCanonical(providerID)[:24]}
}

func validateSend(request SendRequest) error {
	if request.KepAddressToken == "" || request.SubjectToken == "" || request.BodyObjectRef == "" ||
		!core.IsSHA256(request.BodySHA256) || !validPurpose(request.Purpose) {
		return errors.New("invalid kep send request")
	}
	for _, attachment := range request.Attachments {
		if attachment.ObjectRef == "" || !core.IsSHA256(attachment.SHA256) || attachment.MIME == "" ||
			attachment.SizeBytes <= 0 || attachment.Status != AttachmentClean {
			return errors.New("invalid or unscanned kep attachment")
		}
	}
	return nil
}

func validPurpose(purpose Purpose) bool {
	switch purpose {
	case PurposeOnboarding, PurposeHeader, PurposeContract, PurposeNotification:
		return true
	default:
		return false
	}
}

func attachmentManifestHash(attachments []AttachmentRef) string {
	hashes := make([]string, 0, len(attachments))
	for _, attachment := range attachments {
		hashes = append(hashes, core.HashCanonical(attachment.ObjectRef, attachment.SHA256, attachment.MIME))
	}
	sort.Strings(hashes)
	return core.HashCanonical(hashes...)
}

func cloneMessage(message Message) Message {
	copy := message
	copy.Attachments = append([]AttachmentRef(nil), message.Attachments...)
	return copy
}

func kepContextError(ctx context.Context) *core.AdapterError {
	select {
	case <-ctx.Done():
		adapterErr := core.NewAdapterError(CodeKEPUnavailable, core.ErrorTimeout)
		adapterErr.Retryable = true
		return adapterErr
	default:
		return nil
	}
}
