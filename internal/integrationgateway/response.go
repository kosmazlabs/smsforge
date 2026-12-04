package integrationgateway

import (
	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/esign"
	"github.com/kosmazlabs/smsforge/internal/integrations/invoice"
	"github.com/kosmazlabs/smsforge/internal/integrations/iys"
	"github.com/kosmazlabs/smsforge/internal/integrations/kep"
	"github.com/kosmazlabs/smsforge/internal/integrations/payment"
	"github.com/kosmazlabs/smsforge/internal/integrations/registry"
)

// toWireData is deliberately exhaustive. It prevents a future adapter from
// accidentally serialising internal structs, raw transport responses, or
// secret-bearing fields through the gateway.
func toWireData(value any) (any, bool) {
	switch result := value.(type) {
	case iys.Decision:
		return map[string]any{"found": result.Found, "status": result.Status, "observed_at": result.ObservedAt,
			"change_id": result.ChangeID, "source": result.Source}, true
	case iys.ChangeReceipt:
		return map[string]any{"change_id": result.ChangeID, "status": result.Status,
			"accepted_at": result.AcceptedAt, "duplicate": result.Duplicate}, true
	case iys.Page:
		changes := make([]any, len(result.Changes))
		for index, change := range result.Changes {
			changes[index] = map[string]any{"change_id": change.ChangeID, "brand_token": change.BrandToken,
				"recipient_token": change.RecipientToken, "status": change.Status, "occurred_at": change.OccurredAt}
		}
		return map[string]any{"changes": changes, "next_cursor": result.NextCursor, "pulled_at": result.PulledAt}, true
	case kep.OutboxReceipt:
		return map[string]any{"tenant_id": result.TenantID, "provider_message_id": result.ProviderMessageID,
			"content_hash": result.ContentHash, "status": result.Status, "accepted_at": result.AcceptedAt,
			"evidence_ref": result.EvidenceRef}, true
	case kep.InboxPage:
		messages := make([]any, len(result.Messages))
		for index, message := range result.Messages {
			attachments := make([]any, len(message.Attachments))
			for attachmentIndex, attachment := range message.Attachments {
				attachments[attachmentIndex] = kepAttachmentData(attachment)
			}
			messages[index] = map[string]any{"tenant_id": message.TenantID,
				"provider_message_id": message.ProviderMessageID, "purpose": message.Purpose,
				"headers_hash": message.HeadersHash, "body_hash": message.BodyHash,
				"content_hash": message.ContentHash, "attachments": attachments,
				"received_at": message.ReceivedAt, "evidence_ref": message.EvidenceRef}
		}
		return map[string]any{"messages": messages, "next_cursor": result.NextCursor, "polled_at": result.PolledAt}, true
	case kep.DeliveryReceipt:
		return map[string]any{"provider_message_id": result.ProviderMessageID, "status": result.Status,
			"occurred_at": result.OccurredAt, "evidence_ref": result.EvidenceRef}, true
	case esign.Challenge:
		return map[string]any{"challenge_id": result.ChallengeID, "tenant_id": result.TenantID,
			"principal_id": result.PrincipalID, "purpose": result.Purpose, "payload_hash": result.PayloadHash,
			"nonce_token": result.NonceToken, "created_at": result.CreatedAt, "expires_at": result.ExpiresAt}, true
	case esign.VerificationEvidence:
		return map[string]any{"evidence_id": result.EvidenceID, "challenge_id": result.ChallengeID,
			"tenant_id": result.TenantID, "principal_id": result.PrincipalID, "purpose": result.Purpose,
			"payload_hash": result.PayloadHash, "signer_token": result.SignerToken,
			"certificate_hash": result.CertificateHash, "timestamp_hash": result.TimestampHash,
			"verified_at": result.VerifiedAt, "valid_until": result.ValidUntil, "evidence_ref": result.EvidenceRef}, true
	case payment.Session:
		return map[string]any{"tenant_id": result.TenantID, "session_id": result.SessionID, "order_id": result.OrderID,
			"amount": moneyData(result.Amount), "status": result.Status, "challenge_token": result.ChallengeToken,
			"provider_txn_token": result.ProviderTxnToken, "created_at": result.CreatedAt,
			"reconcile_after": result.ReconcileAfter}, true
	case payment.Result:
		return map[string]any{"tenant_id": result.TenantID, "session_id": result.SessionID, "order_id": result.OrderID,
			"provider_txn_token": result.ProviderTxnToken, "amount": moneyData(result.Amount), "status": result.Status,
			"occurred_at": result.OccurredAt, "evidence_ref": result.EvidenceRef}, true
	case payment.RefundResult:
		return map[string]any{"tenant_id": result.TenantID, "refund_id": result.RefundID, "session_id": result.SessionID,
			"amount": moneyData(result.Amount), "status": result.Status, "occurred_at": result.OccurredAt,
			"provider_ref_token": result.ProviderRefToken}, true
	case invoice.Draft:
		return map[string]any{"tenant_id": result.TenantID, "draft_id": result.DraftID,
			"invoice_reference": result.InvoiceReference, "total": moneyData(result.Total),
			"document_hash": result.DocumentHash, "status": result.Status, "created_at": result.CreatedAt,
			"fiscal": result.Fiscal, "legal_effect": result.LegalEffect, "label": result.Label}, true
	case invoice.Result:
		return map[string]any{"tenant_id": result.TenantID, "draft_id": result.DraftID,
			"provider_document_id": result.ProviderDocumentID, "document_hash": result.DocumentHash,
			"status": result.Status, "occurred_at": result.OccurredAt, "evidence_ref": result.EvidenceRef,
			"fiscal": result.Fiscal, "legal_effect": result.LegalEffect, "label": result.Label}, true
	case registry.Record:
		return map[string]any{"matched": result.Matched, "company_record_token": result.CompanyRecordToken,
			"legal_name_synthetic": result.LegalNameSynthetic, "status": result.Status,
			"tax_number_token": result.TaxNumberToken, "registry_number_token": result.RegistryNumberToken,
			"as_of": result.AsOf, "fresh": result.Fresh, "evidence_ref": result.EvidenceRef}, true
	default:
		return nil, false
	}
}

func moneyData(money core.Money) map[string]any {
	return map[string]any{"amount": money.Amount, "currency": money.Currency}
}

func kepAttachmentData(attachment kep.AttachmentRef) map[string]any {
	return map[string]any{"object_ref": attachment.ObjectRef, "sha256": attachment.SHA256,
		"mime": attachment.MIME, "size_bytes": attachment.SizeBytes, "status": attachment.Status,
		"quarantine_reason": attachment.QuarantineReason}
}
