package evidence

import (
	"context"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/kep"
)

// KEPArchivePort is satisfied by integrations/kep.KepAdapter. Keeping the
// narrower send-only boundary prevents campaign code from reaching inbox state.
type KEPArchivePort interface {
	Send(context.Context, kep.SendRequest) (kep.OutboxReceipt, error)
}

func ArchiveKEP(ctx context.Context, port KEPArchivePort, request kep.SendRequest) (kep.OutboxReceipt, error) {
	if port == nil {
		return kep.OutboxReceipt{}, ErrInvalidEvidence
	}
	receipt, err := port.Send(ctx, request)
	if err != nil {
		return receipt, err
	}
	if receipt.TenantID != request.Meta.TenantID || receipt.ProviderMessageID == "" || !core.IsSHA256(receipt.ContentHash) || receipt.EvidenceRef == "" {
		return kep.OutboxReceipt{}, ErrInvalidEvidence
	}
	return receipt, nil
}
