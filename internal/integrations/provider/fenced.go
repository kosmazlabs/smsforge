package provider

import (
	"context"
	"errors"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
)

var ErrInvalidFenceConfiguration = errors.New("invalid provider fence configuration")

// FencedAdapter is the mandatory production submit boundary. It asks the
// independent epoch authority at the last possible point and invokes the
// underlying transport only when deployment, site, epoch, freshness, and
// activation stage all match.
type FencedAdapter struct {
	next   ProviderAdapter
	guard  *fencing.Guard
	siteID string
}

var _ ProviderAdapter = (*FencedAdapter)(nil)

func NewFencedAdapter(next ProviderAdapter, guard *fencing.Guard, siteID string) (*FencedAdapter, error) {
	if next == nil || guard == nil || siteID == "" {
		return nil, ErrInvalidFenceConfiguration
	}
	return &FencedAdapter{next: next, guard: guard, siteID: siteID}, nil
}

func (adapter *FencedAdapter) Quote(ctx context.Context, request QuoteRequest) (QuoteResult, error) {
	return adapter.next.Quote(ctx, request)
}

func (adapter *FencedAdapter) Submit(ctx context.Context, attempt DispatchAttempt) (SubmitResult, error) {
	if adapter == nil || adapter.next == nil || adapter.guard == nil {
		return fencedRejection()
	}
	if err := adapter.guard.Check(ctx, fencing.Claim{
		DeploymentID: attempt.DeploymentID,
		SiteID:       adapter.siteID,
		Epoch:        attempt.DeploymentEpoch,
		MinimumStage: fencing.StageProviderCanary,
	}); err != nil {
		return fencedRejection()
	}
	return adapter.next.Submit(ctx, attempt)
}

func (adapter *FencedAdapter) Health(ctx context.Context, request HealthRequest) (Health, error) {
	return adapter.next.Health(ctx, request)
}

func (adapter *FencedAdapter) Capabilities(ctx context.Context, request CapabilitiesRequest) (Capabilities, error) {
	return adapter.next.Capabilities(ctx, request)
}

func (adapter *FencedAdapter) ParseDeliveryReport(ctx context.Context, raw RawDelivery) (NormalizedDelivery, error) {
	return adapter.next.ParseDeliveryReport(ctx, raw)
}

func (adapter *FencedAdapter) ParseInbound(ctx context.Context, raw RawInbound) (NormalizedInbound, error) {
	return adapter.next.ParseInbound(ctx, raw)
}

func fencedRejection() (SubmitResult, error) {
	adapterErr := core.NewAdapterError(core.CodeSecurityFence, core.ErrorSecurity)
	return SubmitResult{Outcome: SubmitRejected, CanonicalError: adapterErr.Code}, adapterErr
}
