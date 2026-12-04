package runtime

import (
	"context"
	"errors"
	"testing"

	authruntime "github.com/kosmazlabs/smsforge/internal/auth/runtime"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
)

type configBrandAuthority struct{}

func (configBrandAuthority) AuthorizeBrand(context.Context, worker.Identity, string) (bool, error) {
	return false, nil
}

type configSendGate struct{}

func (configSendGate) Authorize(context.Context, worker.SendGateRequest) error {
	return worker.ErrSendGateUnavailable
}

func TestProductionPortConfigRequiresExactlyOneGateInputAndProjectsProtection(t *testing.T) {
	t.Parallel()
	complete := Ports{
		APIKeyMaterial: authruntime.UnavailableKeyMaterial{},
		BrandAuthority: configBrandAuthority{},
		Consent:        unavailableConsent{}, Quotes: unavailableQuotes{}, Balance: unavailableBalance{},
		StepUp: unavailableStepUp{}, CursorKey: make([]byte, 32),
		OTPPolicies: unavailableOTPPolicies{}, OTPRenderer: unavailableOTPRenderer{},
		OTPStore: unavailableOTPStore{},
	}
	if err := validateProductionPortConfig(complete); err != nil {
		t.Fatalf("brand-authority gate composition and projected protection were treated as injection gaps: %v", err)
	}
	externalGate := complete
	externalGate.BrandAuthority = nil
	externalGate.SendGate = configSendGate{}
	if err := validateProductionPortConfig(externalGate); err != nil {
		t.Fatalf("complete external send gate was rejected: %v", err)
	}
	ambiguous := complete
	ambiguous.SendGate = configSendGate{}
	if err := validateProductionPortConfig(ambiguous); !errors.Is(err, ErrExternalSecurityPorts) {
		t.Fatalf("ambiguous send gate and brand authority config error = %v", err)
	}
	tests := []struct {
		name   string
		mutate func(*Ports)
	}{
		{name: "brand authority", mutate: func(ports *Ports) { ports.BrandAuthority = nil }},
		{name: "api key material", mutate: func(ports *Ports) { ports.APIKeyMaterial = nil }},
		{name: "consent", mutate: func(ports *Ports) { ports.Consent = nil }},
		{name: "quotes", mutate: func(ports *Ports) { ports.Quotes = nil }},
		{name: "balance", mutate: func(ports *Ports) { ports.Balance = nil }},
		{name: "step up", mutate: func(ports *Ports) { ports.StepUp = nil }},
		{name: "short cursor key", mutate: func(ports *Ports) { ports.CursorKey = make([]byte, 31) }},
		{name: "oversized cursor key", mutate: func(ports *Ports) { ports.CursorKey = make([]byte, 4097) }},
		{name: "otp policies", mutate: func(ports *Ports) { ports.OTPPolicies = nil }},
		{name: "otp renderer", mutate: func(ports *Ports) { ports.OTPRenderer = nil }},
		{name: "otp store", mutate: func(ports *Ports) { ports.OTPStore = nil }},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			candidate := complete
			candidate.CursorKey = append([]byte(nil), complete.CursorKey...)
			test.mutate(&candidate)
			if err := validateProductionPortConfig(candidate); !errors.Is(err, ErrExternalSecurityPorts) {
				t.Fatalf("missing %s config error = %v", test.name, err)
			}
		})
	}
}
