package localfixture

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/kosmazlabs/smsforge/internal/messaging"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
)

const testDeployment = "30000000-0000-4000-8000-000000000001"

func TestSharedLocalPolicyScenarios(t *testing.T) {
	t.Parallel()
	ports, err := New(testDeployment, strings.Repeat("a", 32))
	if err != nil {
		t.Fatal(err)
	}
	identity := worker.Identity{DeploymentID: testDeployment,
		TenantID: LocalTenantID, PrincipalID: "50000000-0000-4000-8000-00000000000a",
		RequestID: "60000000-0000-4000-8000-000000000001"}
	if err := ports.SendGate.Authorize(context.Background(), worker.SendGateRequest{
		Identity: identity, BrandID: LocalBrandID, HeaderID: LocalApprovedHeaderID,
		Class: messaging.ServerClassCommercial,
	}); err != nil {
		t.Fatalf("approved seed tuple denied: %v", err)
	}
	allowed, err := ports.Consent.Check(context.Background(), identity, "+905551110001", messaging.ServerClassCommercial)
	if err != nil || allowed != worker.ConsentAllowed {
		t.Fatalf("allowed=%q err=%v", allowed, err)
	}
	blocked, err := ports.Consent.Check(context.Background(), identity, "+905551110002", messaging.ServerClassCommercial)
	if err != nil || blocked != worker.ConsentBlocked {
		t.Fatalf("blocked=%q err=%v", blocked, err)
	}
	ret, err := ports.Consent.Check(context.Background(), identity, "+905551110003", messaging.ServerClassTransactional)
	if err != nil || ret != worker.ConsentRET {
		t.Fatalf("ret=%q err=%v", ret, err)
	}
	quote, err := ports.Quotes.Quote(context.Background(), identity, strings.Repeat("A", 156), nil, messaging.ServerClassCommercial)
	if err != nil || quote.RouteID != "local-mock-tr" || quote.Segments != 2 || quote.AmountMinor != 2 {
		t.Fatalf("quote=%#v err=%v", quote, err)
	}
	if authorized, err := ports.Balance.Authorize(context.Background(), identity, quote.AmountMinor, quote.Currency, quote.SnapshotHash); err != nil || !authorized {
		t.Fatalf("authorized=%v err=%v", authorized, err)
	}
	identity.TenantID = InsufficientTenantID
	if authorized, err := ports.Balance.Authorize(context.Background(), identity, quote.AmountMinor, quote.Currency, quote.SnapshotHash); err != nil || authorized {
		t.Fatalf("insufficient authorized=%v err=%v", authorized, err)
	}
}

func TestLocalSendGateAllowsOnlyApprovedSeedTuple(t *testing.T) {
	t.Parallel()
	ports, err := New(testDeployment, strings.Repeat("g", 32))
	if err != nil {
		t.Fatal(err)
	}
	base := worker.SendGateRequest{
		Identity: worker.Identity{DeploymentID: testDeployment, TenantID: LocalTenantID,
			PrincipalID: "50000000-0000-4000-8000-00000000000a", RequestID: "60000000-0000-4000-8000-000000000001"},
		BrandID: LocalBrandID, HeaderID: LocalApprovedHeaderID, Class: messaging.ServerClassCommercial,
	}
	cases := map[string]func(*worker.SendGateRequest){
		"tenant b with tenant a header": func(input *worker.SendGateRequest) { input.Identity.TenantID = InsufficientTenantID },
		"cross-brand":                   func(input *worker.SendGateRequest) { input.BrandID = "80000000-0000-4000-8000-000000000002" },
		"rejected header":               func(input *worker.SendGateRequest) { input.HeaderID = LocalRejectedHeaderID },
		"unknown header":                func(input *worker.SendGateRequest) { input.HeaderID = "81000000-0000-4000-8000-000000000099" },
		"wrong deployment": func(input *worker.SendGateRequest) {
			input.Identity.DeploymentID = "30000000-0000-4000-8000-000000000002"
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			input := base
			mutate(&input)
			if err := ports.SendGate.Authorize(context.Background(), input); !errors.Is(err, worker.ErrHeaderNotApproved) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestProtectionIsDeterministicPurposeBoundAndOpaque(t *testing.T) {
	t.Parallel()
	ports, err := New(testDeployment, strings.Repeat("b", 32))
	if err != nil {
		t.Fatal(err)
	}
	identity := worker.Identity{TenantID: "40000000-0000-4000-8000-00000000000a"}
	first, err := ports.Protection.Protect(context.Background(), identity, "+905551110001", "synthetic body")
	if err != nil {
		t.Fatal(err)
	}
	replay, err := ports.Protection.Protect(context.Background(), identity, "+905551110001", "synthetic body")
	if err != nil || first != replay {
		t.Fatalf("replay=%#v err=%v", replay, err)
	}
	other, err := ports.Protection.Protect(context.Background(), identity, "+905551110004", "synthetic body")
	if err != nil || bytes.Equal(first.DestinationToken[:], other.DestinationToken[:]) {
		t.Fatal("destination token was not data-bound")
	}
	serialized := first.EncryptedDestinationRef + first.EncryptedBodyRef
	if strings.Contains(serialized, "905551110001") || strings.Contains(serialized, "synthetic body") {
		t.Fatal("opaque references leaked plaintext")
	}
}
