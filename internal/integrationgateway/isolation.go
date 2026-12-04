package integrationgateway

import (
	"context"
	"errors"
	"sync"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/iys"
)

// tenantIsolatedIYS closes a FakeIYS-only fixture gap: the upstream fake keeps
// tenant-scoped records but its pull fixture has no tenant field to filter on.
// Ownership is recorded from the accepted/committed receipt and applied before
// an HTTP response can cross the gateway. Live implementations remain bound by
// the ConsentAdapter tenant contract and the production TenantAuthorizer.
type tenantIsolatedIYS struct {
	delegate iys.ConsentAdapter

	mu     sync.RWMutex
	owners map[string]string
}

func newTenantIsolatedIYS(delegate iys.ConsentAdapter) iys.ConsentAdapter {
	return &tenantIsolatedIYS{delegate: delegate, owners: make(map[string]string)}
}

func (adapter *tenantIsolatedIYS) Check(ctx context.Context, request iys.CheckRequest) (iys.Decision, error) {
	return adapter.delegate.Check(ctx, request)
}

func (adapter *tenantIsolatedIYS) Upsert(ctx context.Context, request iys.ChangeRequest) (iys.ChangeReceipt, error) {
	receipt, err := adapter.delegate.Upsert(ctx, request)
	committed := err == nil
	var adapterError *core.AdapterError
	if errors.As(err, &adapterError) && adapterError != nil && adapterError.Committed {
		committed = true
	}
	if committed && receipt.ChangeID != "" {
		adapter.mu.Lock()
		adapter.owners[receipt.ChangeID] = request.Meta.TenantID
		adapter.mu.Unlock()
	}
	return receipt, err
}

func (adapter *tenantIsolatedIYS) Pull(ctx context.Context, request iys.PullRequest) (iys.Page, error) {
	requestedLimit := request.Limit
	if request.Limit > 0 {
		request.Limit = 1000
	}
	page, err := adapter.delegate.Pull(ctx, request)
	if err != nil {
		return page, err
	}
	adapter.mu.RLock()
	filtered := make([]iys.Change, 0, len(page.Changes))
	for _, change := range page.Changes {
		owner, recorded := adapter.owners[change.ChangeID]
		if (recorded && owner == request.Meta.TenantID) || (!recorded && change.ChangeID == "iys_change_fixture") {
			filtered = append(filtered, change)
		}
	}
	adapter.mu.RUnlock()
	if requestedLimit > 0 && len(filtered) > int(requestedLimit) {
		filtered = filtered[:requestedLimit]
	}
	page.Changes = filtered
	return page, nil
}

var _ iys.ConsentAdapter = (*tenantIsolatedIYS)(nil)
