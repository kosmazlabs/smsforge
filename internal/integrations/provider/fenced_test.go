package provider

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
)

type fenceAuthority struct {
	snapshot fencing.Snapshot
	err      error
}

func (authority fenceAuthority) Current(context.Context) (fencing.Snapshot, error) {
	return authority.snapshot, authority.err
}

type submitSpy struct {
	count int
}

func (spy *submitSpy) Quote(context.Context, QuoteRequest) (QuoteResult, error) {
	return QuoteResult{}, nil
}

func (spy *submitSpy) Submit(_ context.Context, _ DispatchAttempt) (SubmitResult, error) {
	spy.count++
	return SubmitResult{Outcome: SubmitAccepted}, nil
}

func (spy *submitSpy) Health(context.Context, HealthRequest) (Health, error) {
	return Health{}, nil
}

func (spy *submitSpy) Capabilities(context.Context, CapabilitiesRequest) (Capabilities, error) {
	return Capabilities{}, nil
}

func (spy *submitSpy) ParseDeliveryReport(context.Context, RawDelivery) (NormalizedDelivery, error) {
	return NormalizedDelivery{}, nil
}

func (spy *submitSpy) ParseInbound(context.Context, RawInbound) (NormalizedInbound, error) {
	return NormalizedInbound{}, nil
}

func TestFencedAdapterChecksAuthorityImmediatelyBeforeSubmit(t *testing.T) {
	now := time.Date(2026, 8, 24, 13, 0, 0, 0, time.UTC)
	spy := &submitSpy{}
	guard, err := fencing.NewGuard(fenceAuthority{snapshot: fencing.Snapshot{
		DeploymentID: "deployment-a", ActiveSiteID: "tr-primary-1", Epoch: 9,
		Stage: fencing.StageProviderCanary, ObservedAt: now.Add(-time.Second), ValidUntil: now.Add(time.Second),
	}}, fencing.Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := NewFencedAdapter(spy, guard, "tr-primary-1")
	if err != nil {
		t.Fatal(err)
	}
	attempt := DispatchAttempt{DeploymentID: "deployment-a", DeploymentEpoch: 9}
	result, err := adapter.Submit(context.Background(), attempt)
	if err != nil || result.Outcome != SubmitAccepted || spy.count != 1 {
		t.Fatalf("result=%+v count=%d err=%v", result, spy.count, err)
	}

	attempt.DeploymentEpoch = 8
	result, err = adapter.Submit(context.Background(), attempt)
	var adapterErr *core.AdapterError
	if !errors.As(err, &adapterErr) || adapterErr.Code != core.CodeSecurityFence ||
		result.Outcome != SubmitRejected || spy.count != 1 {
		t.Fatalf("stale submit escaped fence: result=%+v count=%d err=%v", result, spy.count, err)
	}
}

func TestFencedAdapterHidesAuthorityErrorAndCreatesNoEffect(t *testing.T) {
	spy := &submitSpy{}
	guard, err := fencing.NewGuard(fenceAuthority{err: errors.New("sentinel authority detail")}, fencing.Options{})
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := NewFencedAdapter(spy, guard, "tr-primary-1")
	if err != nil {
		t.Fatal(err)
	}
	_, err = adapter.Submit(context.Background(), DispatchAttempt{DeploymentID: "deployment-a", DeploymentEpoch: 9})
	if err == nil || strings.Contains(err.Error(), "sentinel") || spy.count != 0 {
		t.Fatalf("authority detail/effect escaped: count=%d err=%v", spy.count, err)
	}
}

func TestFencedAdapterRejectsMissingDependencies(t *testing.T) {
	if _, err := NewFencedAdapter(nil, nil, ""); !errors.Is(err, ErrInvalidFenceConfiguration) {
		t.Fatalf("got %v", err)
	}
}
