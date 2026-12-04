package integrationgateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"sort"
	"strings"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/esign"
	"github.com/kosmazlabs/smsforge/internal/integrations/invoice"
	"github.com/kosmazlabs/smsforge/internal/integrations/iys"
	"github.com/kosmazlabs/smsforge/internal/integrations/kep"
	"github.com/kosmazlabs/smsforge/internal/integrations/payment"
	"github.com/kosmazlabs/smsforge/internal/integrations/registry"
)

type moneyWire struct {
	Amount   string `json:"amount"`
	Currency string `json:"currency"`
}

func (money moneyWire) port() core.Money {
	return core.Money{Amount: money.Amount, Currency: money.Currency}
}

type iysCheckWire struct {
	BrandToken     string `json:"brand_token"`
	RecipientToken string `json:"recipient_token"`
	MessageClass   string `json:"message_class"`
}

type iysChangeWire struct {
	BrandToken     string     `json:"brand_token"`
	RecipientToken string     `json:"recipient_token"`
	Status         iys.Status `json:"status"`
	OccurredAt     time.Time  `json:"occurred_at"`
	Source         string     `json:"source"`
}

type iysPullWire struct {
	BrandToken string `json:"brand_token"`
	Cursor     string `json:"cursor"`
	Limit      uint32 `json:"limit"`
}

type kepAttachmentWire struct {
	ObjectRef        string               `json:"object_ref"`
	SHA256           string               `json:"sha256"`
	MIME             string               `json:"mime"`
	SizeBytes        int64                `json:"size_bytes"`
	Status           kep.AttachmentStatus `json:"status"`
	QuarantineReason string               `json:"quarantine_reason,omitempty"`
}

func (attachment kepAttachmentWire) port() kep.AttachmentRef {
	return kep.AttachmentRef{ObjectRef: attachment.ObjectRef, SHA256: attachment.SHA256, MIME: attachment.MIME,
		SizeBytes: attachment.SizeBytes, Status: attachment.Status, QuarantineReason: attachment.QuarantineReason}
}

type kepSendWire struct {
	KepAddressToken string              `json:"kep_address_token"`
	Purpose         kep.Purpose         `json:"purpose"`
	SubjectToken    string              `json:"subject_token"`
	BodyObjectRef   string              `json:"body_object_ref"`
	BodySHA256      string              `json:"body_sha256"`
	Attachments     []kepAttachmentWire `json:"attachments"`
}

type kepInboxWire struct {
	Cursor string `json:"cursor"`
	Limit  uint32 `json:"limit"`
}

type kepReceiptWire struct {
	ProviderMessageID string `json:"provider_message_id"`
}

type esignChallengeWire struct {
	PrincipalID string `json:"principal_id"`
	Purpose     string `json:"purpose"`
	PayloadHash string `json:"payload_hash"`
	TTLSeconds  int64  `json:"ttl_seconds"`
}

type esignVerificationWire struct {
	ChallengeID         string `json:"challenge_id"`
	PrincipalID         string `json:"principal_id"`
	Purpose             string `json:"purpose"`
	PayloadHash         string `json:"payload_hash"`
	SignatureObjectRef  string `json:"signature_object_ref"`
	SignerToken         string `json:"signer_token"`
	ExpectedSignerToken string `json:"expected_signer_token"`
}

type paymentStartWire struct {
	OrderID            string    `json:"order_id"`
	Amount             moneyWire `json:"amount"`
	PaymentMethodToken string    `json:"payment_method_token"`
	ReturnTargetToken  string    `json:"return_target_token"`
}

type paymentCallbackWire struct {
	EventID          string    `json:"event_id"`
	SessionID        string    `json:"session_id"`
	ProviderTxnToken string    `json:"provider_txn_token"`
	Amount           moneyWire `json:"amount"`
	Authenticated    bool      `json:"authenticated"`
}

type paymentRefundWire struct {
	SessionID        string    `json:"session_id"`
	ProviderTxnToken string    `json:"provider_txn_token"`
	Amount           moneyWire `json:"amount"`
	ReasonToken      string    `json:"reason_token"`
}

type paymentReconcileWire struct {
	SessionID string `json:"session_id"`
}

type invoiceDraftWire struct {
	CustomerAccountToken string    `json:"customer_account_token"`
	InvoiceReference     string    `json:"invoice_reference"`
	Total                moneyWire `json:"total"`
	TaxPolicyVersion     string    `json:"tax_policy_version"`
	LineManifestHash     string    `json:"line_manifest_hash"`
}

type invoiceIssueWire struct {
	DraftID      string `json:"draft_id"`
	DocumentHash string `json:"document_hash"`
}

type invoiceCallbackWire struct {
	EventID            string         `json:"event_id"`
	DraftID            string         `json:"draft_id"`
	ProviderDocumentID string         `json:"provider_document_id"`
	DocumentHash       string         `json:"document_hash"`
	Status             invoice.Status `json:"status"`
}

type invoiceCancelWire struct {
	DraftID            string `json:"draft_id"`
	ProviderDocumentID string `json:"provider_document_id"`
	ReasonToken        string `json:"reason_token"`
}

type registryLookupWire struct {
	TaxNumberToken      string `json:"tax_number_token"`
	RegistryNumberToken string `json:"registry_number_token"`
	ExpectedNameToken   string `json:"expected_name_token"`
}

func operations(adapters adapterSet) map[string]operation {
	return map[string]operation{
		"/v1/iys/check": {integration: IntegrationIYS, invoke: func(ctx context.Context, identity requestIdentity, raw []byte) (any, error) {
			body, err := decodeBody[iysCheckWire](raw)
			if err != nil {
				return nil, err
			}
			request := iys.CheckRequest{Meta: requestMeta(identity, "/v1/iys/check", body.RecipientToken, body),
				BrandToken: body.BrandToken, RecipientToken: body.RecipientToken, MessageClass: body.MessageClass}
			return adapters.iys.Check(ctx, request)
		}},
		"/v1/iys/changes": {integration: IntegrationIYS, sideEffect: true, invoke: func(ctx context.Context, identity requestIdentity, raw []byte) (any, error) {
			body, err := decodeBody[iysChangeWire](raw)
			if err != nil {
				return nil, err
			}
			body.OccurredAt = body.OccurredAt.UTC()
			request := iys.ChangeRequest{Meta: requestMeta(identity, "/v1/iys/changes", body.RecipientToken, body),
				BrandToken: body.BrandToken, RecipientToken: body.RecipientToken, Status: body.Status,
				OccurredAt: body.OccurredAt, Source: body.Source}
			return adapters.iys.Upsert(ctx, request)
		}},
		"/v1/iys/pull": {integration: IntegrationIYS, invoke: func(ctx context.Context, identity requestIdentity, raw []byte) (any, error) {
			body, err := decodeBody[iysPullWire](raw)
			if err != nil {
				return nil, err
			}
			request := iys.PullRequest{Meta: requestMeta(identity, "/v1/iys/pull", body.BrandToken, body),
				BrandToken: body.BrandToken, Cursor: body.Cursor, Limit: body.Limit}
			return adapters.iys.Pull(ctx, request)
		}},
		"/v1/kep/send": {integration: IntegrationKEP, sideEffect: true, invoke: func(ctx context.Context, identity requestIdentity, raw []byte) (any, error) {
			body, err := decodeBody[kepSendWire](raw)
			if err != nil {
				return nil, err
			}
			sort.Slice(body.Attachments, func(left, right int) bool {
				return kepAttachmentKey(body.Attachments[left]) < kepAttachmentKey(body.Attachments[right])
			})
			attachments := make([]kep.AttachmentRef, len(body.Attachments))
			for index, attachment := range body.Attachments {
				attachments[index] = attachment.port()
			}
			request := kep.SendRequest{Meta: requestMeta(identity, "/v1/kep/send", body.KepAddressToken, body),
				KepAddressToken: body.KepAddressToken, Purpose: body.Purpose, SubjectToken: body.SubjectToken,
				BodyObjectRef: body.BodyObjectRef, BodySHA256: body.BodySHA256, Attachments: attachments}
			return adapters.kep.Send(ctx, request)
		}},
		"/v1/kep/inbox": {integration: IntegrationKEP, invoke: func(ctx context.Context, identity requestIdentity, raw []byte) (any, error) {
			body, err := decodeBody[kepInboxWire](raw)
			if err != nil {
				return nil, err
			}
			return adapters.kep.Inbox(ctx, kep.InboxRequest{Meta: requestMeta(identity, "/v1/kep/inbox", "inbox", body), Cursor: body.Cursor, Limit: body.Limit})
		}},
		"/v1/kep/receipt": {integration: IntegrationKEP, invoke: func(ctx context.Context, identity requestIdentity, raw []byte) (any, error) {
			body, err := decodeBody[kepReceiptWire](raw)
			if err != nil {
				return nil, err
			}
			return adapters.kep.Receipt(ctx, kep.ReceiptRequest{Meta: requestMeta(identity, "/v1/kep/receipt", body.ProviderMessageID, body), ProviderMessageID: body.ProviderMessageID})
		}},
		"/v1/esign/challenges": {integration: IntegrationESign, sideEffect: true, invoke: func(ctx context.Context, identity requestIdentity, raw []byte) (any, error) {
			body, err := decodeBody[esignChallengeWire](raw)
			if err != nil || body.TTLSeconds < 1 || body.TTLSeconds > 15*60 {
				return nil, core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
			}
			request := esign.ChallengeRequest{Meta: requestMeta(identity, "/v1/esign/challenges", body.PrincipalID, body),
				PrincipalID: body.PrincipalID, Purpose: body.Purpose, PayloadHash: body.PayloadHash, TTL: time.Duration(body.TTLSeconds) * time.Second}
			return adapters.esign.CreateChallenge(ctx, request)
		}},
		"/v1/esign/verifications": {integration: IntegrationESign, sideEffect: true, invoke: func(ctx context.Context, identity requestIdentity, raw []byte) (any, error) {
			body, err := decodeBody[esignVerificationWire](raw)
			if err != nil {
				return nil, err
			}
			request := esign.VerificationRequest{Meta: requestMeta(identity, "/v1/esign/verifications", body.ChallengeID, body),
				ChallengeID: body.ChallengeID, PrincipalID: body.PrincipalID, Purpose: body.Purpose,
				PayloadHash: body.PayloadHash, SignatureObjectRef: body.SignatureObjectRef,
				SignerToken: body.SignerToken, ExpectedSignerToken: body.ExpectedSignerToken}
			return adapters.esign.Verify(ctx, request)
		}},
		"/v1/payments/3ds/sessions": {integration: IntegrationPayment, sideEffect: true, invoke: func(ctx context.Context, identity requestIdentity, raw []byte) (any, error) {
			body, err := decodeBody[paymentStartWire](raw)
			if err != nil {
				return nil, err
			}
			body.Amount, err = canonicalMoneyWire(body.Amount)
			if err != nil {
				return nil, err
			}
			request := payment.StartRequest{Meta: requestMeta(identity, "/v1/payments/3ds/sessions", body.OrderID, body),
				OrderID: body.OrderID, Amount: body.Amount.port(), PaymentMethodToken: body.PaymentMethodToken,
				ReturnTargetToken: body.ReturnTargetToken}
			return adapters.payment.Start3DS(ctx, request)
		}},
		"/v1/payments/callbacks": {integration: IntegrationPayment, sideEffect: true, invoke: func(ctx context.Context, identity requestIdentity, raw []byte) (any, error) {
			body, err := decodeBody[paymentCallbackWire](raw)
			if err != nil {
				return nil, err
			}
			body.Amount, err = canonicalMoneyWire(body.Amount)
			if err != nil {
				return nil, err
			}
			request := payment.CallbackRequest{Meta: requestMeta(identity, "/v1/payments/callbacks", body.SessionID, body),
				EventID: body.EventID, SessionID: body.SessionID, ProviderTxnToken: body.ProviderTxnToken,
				Amount: body.Amount.port(), Authenticated: body.Authenticated}
			return adapters.payment.HandleCallback(ctx, request)
		}},
		"/v1/payments/refunds": {integration: IntegrationPayment, sideEffect: true, invoke: func(ctx context.Context, identity requestIdentity, raw []byte) (any, error) {
			body, err := decodeBody[paymentRefundWire](raw)
			if err != nil {
				return nil, err
			}
			body.Amount, err = canonicalMoneyWire(body.Amount)
			if err != nil {
				return nil, err
			}
			request := payment.RefundRequest{Meta: requestMeta(identity, "/v1/payments/refunds", body.SessionID, body),
				SessionID: body.SessionID, ProviderTxnToken: body.ProviderTxnToken,
				Amount: body.Amount.port(), ReasonToken: body.ReasonToken}
			return adapters.payment.Refund(ctx, request)
		}},
		"/v1/payments/reconcile": {integration: IntegrationPayment, invoke: func(ctx context.Context, identity requestIdentity, raw []byte) (any, error) {
			body, err := decodeBody[paymentReconcileWire](raw)
			if err != nil {
				return nil, err
			}
			return adapters.payment.Reconcile(ctx, payment.LookupRequest{Meta: requestMeta(identity, "/v1/payments/reconcile", body.SessionID, body), SessionID: body.SessionID})
		}},
		"/v1/invoices/drafts": {integration: IntegrationInvoice, sideEffect: true, invoke: func(ctx context.Context, identity requestIdentity, raw []byte) (any, error) {
			body, err := decodeBody[invoiceDraftWire](raw)
			if err != nil {
				return nil, err
			}
			body.Total, err = canonicalMoneyWire(body.Total)
			if err != nil {
				return nil, err
			}
			request := invoice.DraftRequest{Meta: requestMeta(identity, "/v1/invoices/drafts", body.InvoiceReference, body),
				CustomerAccountToken: body.CustomerAccountToken, InvoiceReference: body.InvoiceReference,
				Total: body.Total.port(), TaxPolicyVersion: body.TaxPolicyVersion, LineManifestHash: body.LineManifestHash}
			return adapters.invoice.CreateDraft(ctx, request)
		}},
		"/v1/invoices/issues": {integration: IntegrationInvoice, sideEffect: true, invoke: func(ctx context.Context, identity requestIdentity, raw []byte) (any, error) {
			body, err := decodeBody[invoiceIssueWire](raw)
			if err != nil {
				return nil, err
			}
			return adapters.invoice.Issue(ctx, invoice.IssueRequest{Meta: requestMeta(identity, "/v1/invoices/issues", body.DraftID, body), DraftID: body.DraftID, DocumentHash: body.DocumentHash})
		}},
		"/v1/invoices/callbacks": {integration: IntegrationInvoice, sideEffect: true, invoke: func(ctx context.Context, identity requestIdentity, raw []byte) (any, error) {
			body, err := decodeBody[invoiceCallbackWire](raw)
			if err != nil {
				return nil, err
			}
			request := invoice.CallbackRequest{Meta: requestMeta(identity, "/v1/invoices/callbacks", body.DraftID, body),
				EventID: body.EventID, DraftID: body.DraftID, ProviderDocumentID: body.ProviderDocumentID,
				DocumentHash: body.DocumentHash, Status: body.Status}
			return adapters.invoice.HandleCallback(ctx, request)
		}},
		"/v1/invoices/cancellations": {integration: IntegrationInvoice, sideEffect: true, invoke: func(ctx context.Context, identity requestIdentity, raw []byte) (any, error) {
			body, err := decodeBody[invoiceCancelWire](raw)
			if err != nil {
				return nil, err
			}
			request := invoice.CancelRequest{Meta: requestMeta(identity, "/v1/invoices/cancellations", body.DraftID, body),
				DraftID: body.DraftID, ProviderDocumentID: body.ProviderDocumentID, ReasonToken: body.ReasonToken}
			return adapters.invoice.Cancel(ctx, request)
		}},
		"/v1/registry/companies/lookup": {integration: IntegrationRegistry, invoke: func(ctx context.Context, identity requestIdentity, raw []byte) (any, error) {
			body, err := decodeBody[registryLookupWire](raw)
			if err != nil {
				return nil, err
			}
			request := registry.LookupRequest{Meta: requestMeta(identity, "/v1/registry/companies/lookup", body.TaxNumberToken, body),
				TaxNumberToken: body.TaxNumberToken, RegistryNumberToken: body.RegistryNumberToken,
				ExpectedNameToken: body.ExpectedNameToken}
			return adapters.registry.LookupCompany(ctx, request)
		}},
	}
}

func requestMeta(identity requestIdentity, route, aggregateSeed string, body any) core.RequestMeta {
	canonical, _ := json.Marshal(body)
	return core.RequestMeta{
		TenantID:       identity.tenantID,
		AggregateID:    strings.TrimPrefix(route, "/v1/")[:3] + "_" + core.HashCanonical(route, aggregateSeed)[:32],
		IdempotencyKey: identity.idempotencyKey,
		RequestHash:    core.HashCanonical(route, string(canonical)),
	}
}

func canonicalMoneyWire(input moneyWire) (moneyWire, error) {
	amount, err := core.CanonicalAmount(input.Amount)
	if err != nil {
		return moneyWire{}, core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
	}
	result := moneyWire{Amount: amount, Currency: input.Currency}
	if result.port().ValidatePositive() != nil {
		return moneyWire{}, core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
	}
	return result, nil
}

func kepAttachmentKey(attachment kepAttachmentWire) string {
	encoded, _ := json.Marshal(attachment)
	return string(encoded)
}

func decodeBody[T any](raw []byte) (T, error) {
	var result T
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' || rejectDuplicateKeys(trimmed) != nil {
		return result, core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil {
		return result, core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return result, core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
	}
	return result, nil
}

func rejectDuplicateKeys(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := walkJSON(decoder, 0); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
	}
	return nil
}

func walkJSON(decoder *json.Decoder, depth int) error {
	if depth > 32 {
		return core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, composite := token.(json.Delim)
	if !composite {
		return nil
	}
	switch delimiter {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, keyErr := decoder.Token()
			key, ok := keyToken.(string)
			if keyErr != nil || !ok || !canonicalJSONKey(key) {
				return core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
			}
			if _, duplicate := seen[key]; duplicate {
				return core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
			}
			seen[key] = struct{}{}
			if err := walkJSON(decoder, depth+1); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	case '[':
		for decoder.More() {
			if err := walkJSON(decoder, depth+1); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	default:
		return core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
	}
}

func canonicalJSONKey(key string) bool {
	if len(key) < 1 || len(key) > 128 || key[0] < 'a' || key[0] > 'z' {
		return false
	}
	for _, character := range key {
		if !((character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '_') {
			return false
		}
	}
	return true
}
