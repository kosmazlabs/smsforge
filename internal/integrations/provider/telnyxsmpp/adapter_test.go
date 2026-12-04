package telnyxsmpp

import (
	"context"
	"errors"
	"testing"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider/genericsmpp"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider/smppclient"
)

type telnyxSecrets struct{}

func (telnyxSecrets) ReadSecret(context.Context, string) ([]byte, error) {
	return []byte("fixture1"), nil
}

type telnyxPayloads struct{}

func (telnyxPayloads) Resolve(context.Context, provider.DispatchAttempt) (genericsmpp.Payload, error) {
	return genericsmpp.Payload{
		SourceAddress: []byte("SMSBRAND"), DestinationAddress: []byte("+15551234567"),
		Parts: []genericsmpp.Part{{Body: []byte("fixture"), DataCoding: 0}},
	}, nil
}

func baseGenericConfig(production bool) genericsmpp.Config {
	return genericsmpp.Config{
		Capabilities: provider.Capabilities{
			SupportsAlphaSender: true, ConcatMode: provider.ConcatProviderManaged,
			SupportsUCS2: true, MaxTPS: 100, SupportedCountries: []string{"US"},
			SupportedMessageClasses: []provider.MessageClass{provider.ClassTransactional},
		},
		Payloads: telnyxPayloads{},
		Transport: smppclient.Config{
			Production: production, SystemIDRef: "telnyx-system-id", PasswordRef: "telnyx-password",
			Secrets: telnyxSecrets{},
		},
	}
}

func TestProductionEndpointAndTLSAreNotOverridable(t *testing.T) {
	valid := baseGenericConfig(true)
	adapter, err := New(Config{Generic: valid})
	if err != nil {
		t.Fatalf("official production config rejected: %v", err)
	}
	_ = adapter.Close()

	for name, mutate := range map[string]func(*genericsmpp.Config){
		"endpoint": func(config *genericsmpp.Config) {
			config.Transport.Endpoint = "evil.example:2775"
			config.Transport.TLS = true
		},
		"allowlist": func(config *genericsmpp.Config) {
			config.Transport.AllowedEndpoints = []string{OfficialEndpoint, "evil.example:2775"}
		},
		"server name": func(config *genericsmpp.Config) {
			config.Transport.ServerName = "evil.example"
		},
		"local fixture": func(config *genericsmpp.Config) {
			config.Transport.AllowLocalFixture = true
		},
		"plaintext": func(config *genericsmpp.Config) {
			config.Transport.Endpoint = OfficialEndpoint
			config.Transport.TLS = false
		},
	} {
		t.Run(name, func(t *testing.T) {
			config := baseGenericConfig(true)
			mutate(&config)
			if _, err := New(Config{Generic: config}); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("unsafe override accepted: %v", err)
			}
		})
	}
}

func TestLocalFixtureStillExposesFullPAD(t *testing.T) {
	config := baseGenericConfig(false)
	config.Transport.Endpoint = "127.0.0.1:2775"
	config.Transport.AllowedEndpoints = []string{"127.0.0.1:2775"}
	config.Transport.AllowLocalFixture = true
	adapter, err := New(Config{Generic: config})
	if err != nil {
		t.Fatal(err)
	}
	defer adapter.Close()
	meta := core.RequestMeta{
		TenantID: "tenant_synthetic", AggregateID: "message-synthetic",
		RequestHash: core.HashCanonical("telnyx-smpp", "message-synthetic"),
	}
	quote, err := adapter.Quote(context.Background(), provider.QuoteRequest{
		Meta: meta, DeploymentID: "deployment-primary",
		Message: provider.NormalizedMessage{
			MessageID: "message-synthetic", DestinationToken: "destination_token",
			EncryptedDestinationRef: "cipher_destination", EncryptedBodyRef: "cipher_body",
			Encoding: provider.EncodingGSM7, EncodedUnits: 160,
		},
		Route: provider.Route{
			RouteID: "route-telnyx-smpp", ProviderID: "telnyx_smpp",
			UnitPrice: core.Money{Amount: "0.01", Currency: "USD"},
		},
	})
	if err != nil || quote.ProviderID != "telnyx_smpp" || quote.Segments != 1 {
		t.Fatalf("quote=%#v err=%v", quote, err)
	}
	delivery, err := adapter.ParseDeliveryReport(context.Background(), provider.RawDelivery{
		Meta: meta, EventID: "event-1", ProviderID: "telnyx_smpp",
		ProviderMessageIDRaw: "0x2a", RawStatus: "DELIVRD",
		ProviderOccurredAt: quote.ExpiresAt, ReceivedAt: quote.ExpiresAt,
		EvidenceRef: "evidence://fixture/42",
	})
	if err != nil || delivery.ProviderMessageIDNormalized != "42" || delivery.Status != provider.DeliveryDelivered {
		t.Fatalf("delivery=%#v err=%v", delivery, err)
	}
}

func TestUndocumentedTelnyxTurkishNLIIsRejected(t *testing.T) {
	config := baseGenericConfig(true)
	config.Capabilities.SupportsTRNLI = true
	if _, err := New(Config{Generic: config}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("undocumented NLI capability accepted: %v", err)
	}
}
