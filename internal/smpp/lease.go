package smpp

import (
	"context"
	"time"
)

func (current *session) renewLoop(ctx context.Context) {
	ticker := time.NewTicker(current.server.config.BindLeaseRefresh)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		principal, bound := current.currentPrincipal()
		if !bound {
			return
		}
		operationContext, cancel := context.WithTimeout(ctx, current.server.config.OperationTimeout)
		renewed, err := current.server.repository.RenewBind(operationContext, principal)
		cancel()
		if err != nil || !renewed {
			current.cancel()
			_ = current.connection.Close()
			return
		}
	}
}
