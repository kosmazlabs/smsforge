package compliance

import (
	"context"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/iys"
)

type IYSRETWrite struct {
	Meta           core.RequestMeta
	BrandToken     string
	RecipientToken string
	OccurredAt     time.Time
	Source         string
}

// WriteRET executes one previously persisted iys_write_job. Local RET is already
// authoritative before this call; an adapter error therefore schedules retry and
// can never unsuppress the recipient.
func WriteRET(ctx context.Context, adapter iys.ConsentAdapter, timeout time.Duration, command IYSRETWrite) (iys.ChangeReceipt, error) {
	if adapter == nil || command.Meta.TenantID == "" || command.BrandToken == "" || command.RecipientToken == "" ||
		command.OccurredAt.IsZero() || command.Source == "" {
		return iys.ChangeReceipt{}, ErrInvalidRequest
	}
	if timeout <= 0 || timeout > MaxIYSQueryTimeout {
		timeout = MaxIYSQueryTimeout
	}
	writeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	receipt, err := adapter.Upsert(writeCtx, iys.ChangeRequest{Meta: command.Meta, BrandToken: command.BrandToken,
		RecipientToken: command.RecipientToken, Status: iys.StatusRET, OccurredAt: command.OccurredAt.UTC(), Source: command.Source})
	if err != nil {
		return receipt, err
	}
	if receipt.Status != iys.StatusRET || receipt.ChangeID == "" || receipt.AcceptedAt.IsZero() {
		return iys.ChangeReceipt{}, ErrIYSUnavailable
	}
	return receipt, nil
}
