package runtime

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/kosmazlabs/smsforge/internal/messaging"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/smpp"
)

type runtimeBrandAuthority struct{}

func (runtimeBrandAuthority) AuthorizeBrand(context.Context, worker.Identity, string) (bool, error) {
	return false, nil
}

type nilSendGate struct{}

func (*nilSendGate) Authorize(context.Context, worker.SendGateRequest) error { return nil }

type nilBrandAuthority struct{}

func (*nilBrandAuthority) AuthorizeBrand(context.Context, worker.Identity, string) (bool, error) {
	return false, nil
}

type nilConsent struct{}

func (*nilConsent) Check(context.Context, worker.Identity, string, messaging.ServerMessageClass) (worker.ConsentDisposition, error) {
	return "", nil
}

type nilQuotes struct{}

func (*nilQuotes) Quote(context.Context, worker.Identity, string, map[string]string, messaging.ServerMessageClass) (messaging.Quote, error) {
	return messaging.Quote{}, nil
}

type nilBalance struct{}

func (*nilBalance) Authorize(context.Context, worker.Identity, int64, string, string) (bool, error) {
	return false, nil
}

type nilProtection struct{}

func (*nilProtection) Protect(context.Context, worker.Identity, string, string) (worker.ProtectedPayload, error) {
	return worker.ProtectedPayload{}, nil
}

type nilInboundPayloads struct{}

func (*nilInboundPayloads) ResolveInbound(context.Context, smpp.Principal, smpp.Delivery) (smpp.InboundPayload, error) {
	return smpp.InboundPayload{}, nil
}

func TestNormalizeInterfacePortsRejectsEveryTypedNilPort(t *testing.T) {
	t.Parallel()
	var sendGate *nilSendGate
	var brandAuthority *nilBrandAuthority
	var consent *nilConsent
	var quotes *nilQuotes
	var balance *nilBalance
	var protection *nilProtection
	var inbound *nilInboundPayloads
	resolved := normalizeInterfacePorts(Ports{
		SendGate: sendGate, BrandAuthority: brandAuthority, Consent: consent,
		Quotes: quotes, Balance: balance, Protection: protection, InboundPayloads: inbound,
	})
	if resolved.SendGate != nil || resolved.BrandAuthority != nil || resolved.Consent != nil ||
		resolved.Quotes != nil || resolved.Balance != nil || resolved.Protection != nil ||
		resolved.InboundPayloads != nil {
		t.Fatalf("typed-nil interface survived normalization: %#v", resolved)
	}
}

func TestBuilderRejectsInvalidListenerConfigBeforePortResolution(t *testing.T) {
	t.Setenv("SMPP_ALLOW_PLAINTEXT", "not-a-boolean")
	_, err := Builder(Ports{})(context.Background(), config.Config{Environment: config.EnvironmentProductionPrimary}, nil)
	if !errors.Is(err, smpp.ErrInvalidConfig) || errors.Is(err, ErrExternalSecurityPorts) {
		t.Fatalf("listener config was not rejected before external port materialization: %v", err)
	}
}
func TestResolvePortsUsesSyntheticAdaptersOnlyInLocalCI(t *testing.T) {
	t.Parallel()
	for _, environment := range []string{config.EnvironmentStaging, config.EnvironmentProductionPrimary, config.EnvironmentProductionDR, config.EnvironmentRestore} {
		_, _, err := resolvePorts(context.Background(), config.Config{Environment: environment}, Ports{})
		if !errors.Is(err, ErrExternalSecurityPorts) {
			t.Fatalf("environment %s accepted missing authoritative ports: %v", environment, err)
		}
	}
	loaded := config.Config{Environment: config.EnvironmentCI, DeploymentID: "10000000-0000-4000-8000-000000000001",
		Secrets: config.Secrets{APISecret: strings.Repeat("a", 32)}}
	ports, owned, err := resolvePorts(context.Background(), loaded, Ports{})
	if owned != nil {
		defer func() { _ = owned.Close() }()
	}
	if err != nil || ports.SendGate == nil || ports.Consent == nil || ports.Quotes == nil || ports.Balance == nil || ports.Protection == nil {
		t.Fatalf("ports=%#v err=%v", ports, err)
	}
	withoutGate := ports
	withoutGate.SendGate = nil
	if _, _, err := resolvePorts(context.Background(), config.Config{Environment: config.EnvironmentProductionPrimary}, withoutGate); !errors.Is(err, ErrExternalSecurityPorts) {
		t.Fatalf("production accepted missing send gate: %v", err)
	}
}

func TestResolvePortsRequiresExactlyOneProductionGateInput(t *testing.T) {
	t.Parallel()
	local := config.Config{Environment: config.EnvironmentCI,
		DeploymentID: "10000000-0000-4000-8000-000000000001",
		Secrets:      config.Secrets{APISecret: strings.Repeat("c", 32)}}
	complete, owned, err := resolvePorts(context.Background(), local, Ports{})
	if owned != nil {
		defer func() { _ = owned.Close() }()
	}
	if err != nil {
		t.Fatal(err)
	}
	production := config.Config{Environment: config.EnvironmentProductionPrimary}

	withAuthority := complete
	withAuthority.SendGate = nil
	withAuthority.BrandAuthority = runtimeBrandAuthority{}
	resolved, projected, err := resolvePorts(context.Background(), production, withAuthority)
	if projected != nil {
		defer func() { _ = projected.Close() }()
	}
	if err != nil || resolved.SendGate != nil || resolved.BrandAuthority == nil {
		t.Fatalf("brand authority composition input was not preserved: ports=%#v err=%v", resolved, err)
	}

	ambiguous := complete
	ambiguous.BrandAuthority = runtimeBrandAuthority{}
	if _, _, err := resolvePorts(context.Background(), production, ambiguous); !errors.Is(err, ErrExternalSecurityPorts) {
		t.Fatalf("production accepted ambiguous send gate and brand authority: %v", err)
	}
	neither := complete
	neither.SendGate = nil
	if _, _, err := resolvePorts(context.Background(), production, neither); !errors.Is(err, ErrExternalSecurityPorts) {
		t.Fatalf("production accepted no gate input: %v", err)
	}
	typedNilCases := []struct {
		name   string
		mutate func(*Ports)
	}{
		{name: "send gate", mutate: func(ports *Ports) { var value *nilSendGate; ports.SendGate = value }},
		{name: "brand authority", mutate: func(ports *Ports) { var value *nilBrandAuthority; ports.SendGate, ports.BrandAuthority = nil, value }},
		{name: "consent", mutate: func(ports *Ports) { var value *nilConsent; ports.Consent = value }},
		{name: "quotes", mutate: func(ports *Ports) { var value *nilQuotes; ports.Quotes = value }},
		{name: "balance", mutate: func(ports *Ports) { var value *nilBalance; ports.Balance = value }},
		{name: "protection", mutate: func(ports *Ports) { var value *nilProtection; ports.Protection = value }},
		{name: "inbound payloads", mutate: func(ports *Ports) { var value *nilInboundPayloads; ports.InboundPayloads = value }},
	}
	for _, test := range typedNilCases {
		t.Run("typed nil "+test.name, func(t *testing.T) {
			candidate := complete
			test.mutate(&candidate)
			if _, owned, err := resolvePorts(context.Background(), production, candidate); !errors.Is(err, ErrExternalSecurityPorts) {
				if owned != nil {
					_ = owned.Close()
				}
				t.Fatalf("production accepted typed-nil %s port: %v", test.name, err)
			}
		})
	}
}

func TestResolvePortsDoesNotReplaceExplicitLocalBrandAuthorityWithFixtureGate(t *testing.T) {
	t.Parallel()
	loaded := config.Config{Environment: config.EnvironmentCI,
		DeploymentID: "10000000-0000-4000-8000-000000000001",
		Secrets:      config.Secrets{APISecret: strings.Repeat("d", 32)}}
	resolved, owned, err := resolvePorts(context.Background(), loaded, Ports{BrandAuthority: runtimeBrandAuthority{}})
	if owned != nil {
		defer func() { _ = owned.Close() }()
	}
	if err != nil || resolved.SendGate != nil || resolved.BrandAuthority == nil ||
		resolved.Consent == nil || resolved.Quotes == nil || resolved.Balance == nil ||
		resolved.Protection == nil || resolved.InboundPayloads == nil {
		t.Fatalf("explicit local brand authority was not composed safely: ports=%#v err=%v", resolved, err)
	}
}

func TestLocalPortsProduceBoundedOpaquePersistenceValues(t *testing.T) {
	t.Parallel()
	loaded := config.Config{Environment: config.EnvironmentLocal, DeploymentID: "10000000-0000-4000-8000-000000000001",
		Secrets: config.Secrets{APISecret: strings.Repeat("b", 32)}}
	ports, owned, err := resolvePorts(context.Background(), loaded, Ports{})
	if owned != nil {
		defer func() { _ = owned.Close() }()
	}
	if err != nil {
		t.Fatal(err)
	}
	identity := worker.Identity{DeploymentID: loaded.DeploymentID,
		TenantID: "20000000-0000-4000-8000-000000000001", PrincipalID: "30000000-0000-4000-8000-000000000001",
		RequestID: "40000000-0000-4000-8000-000000000001"}
	quote, err := ports.Quotes.Quote(context.Background(), identity, "synthetic notice", nil, messaging.ServerClassTransactional)
	if err != nil || quote.Segments != 1 || quote.AmountMinor != 1 || quote.Currency != "TRY" {
		t.Fatalf("quote=%#v err=%v", quote, err)
	}
	protected, err := ports.Protection.Protect(context.Background(), identity, "905551112233", quote.RenderedBody)
	if err != nil || protected.DestinationToken == ([32]byte{}) ||
		!strings.HasPrefix(protected.EncryptedDestinationRef, "enc://local/message/destination/") ||
		!strings.HasPrefix(protected.EncryptedBodyRef, "enc://local/message/body/") {
		t.Fatalf("protected=%#v err=%v", protected, err)
	}
	serialized := protected.EncryptedDestinationRef + protected.EncryptedBodyRef
	if strings.Contains(serialized, "905551112233") || strings.Contains(serialized, "synthetic notice") {
		t.Fatal("local protection reference leaked destination/body plaintext")
	}
	second, err := ports.Protection.Protect(context.Background(), identity, "905551112234", quote.RenderedBody)
	if err != nil || bytes.Equal(protected.DestinationToken[:], second.DestinationToken[:]) {
		t.Fatal("destination-specific HMAC token was not purpose/data bound")
	}
}
