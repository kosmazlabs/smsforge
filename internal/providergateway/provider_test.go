package providergateway

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider/genericsmpp"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider/smppclient"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider/telnyxrest"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
)

func TestBuildProviderRunsExplicitMockWithoutExternalPorts(t *testing.T) {
	loaded := config.Config{
		Environment: config.EnvironmentLocal, ProviderMode: ModeMock,
		DeploymentID: "a0000000-0000-4000-8000-000000000001", SiteID: "local-primary",
	}
	runtime, err := LoadRuntimeConfig(loaded, mapLookup(map[string]string{
		"PROVIDER_MOCK_SCENARIO": "immediate_delivered",
	}))
	if err != nil {
		t.Fatal(err)
	}
	created, err := buildProvider(context.Background(), loaded, runtime, Ports{})
	if err != nil {
		t.Fatal(err)
	}
	if created.outcomes != created.mock {
		t.Fatalf("mock outcome querier was not preserved: %T", created.outcomes)
	}
	health, err := created.adapter.Health(context.Background(), provider.HealthRequest{Meta: core.RequestMeta{
		TenantID: loaded.DeploymentID, AggregateID: "provider-readiness",
		RequestHash: core.HashCanonical("provider-gateway-readiness", loaded.DeploymentID),
	}})
	if err != nil || health.Status != provider.HealthHealthy {
		t.Fatalf("health=%#v err=%v", health, err)
	}
	if err := created.close(); err != nil {
		t.Fatal(err)
	}
}

func TestBuildProductionProviderFailsClosedWithoutCredentialBackend(t *testing.T) {
	reference := "vault://secret/providers/sentinel-reference"
	loaded := config.Config{
		Environment: config.EnvironmentProductionPrimary, ProviderMode: ModeTelnyxREST,
		ProviderCredentialRef: reference, DeploymentID: "a0000000-0000-4000-8000-000000000001",
		SiteID: "tr-primary-1", EgressAllowedHosts: []string{"api.telnyx.com"},
	}
	runtime := RuntimeConfig{
		Mode: ModeTelnyxREST, ProviderID: "telnyx", ActorID: "a0000000-0000-4000-8000-000000000002",
		ProviderCredentialRef: reference, ProviderSecretDirectory: t.TempDir() + "/absent",
		TelnyxMessagingProfileID: "a0000000-0000-4000-8000-000000000003",
		SMPPConcatMode:           provider.ConcatUDH, MaxTPS: 100, SupportsConcat: true,
		SupportsUCS2: true, SupportedCountries: []string{"TR"},
	}
	_, err := buildProvider(context.Background(), loaded, runtime, Ports{})
	if !errors.Is(err, ErrCredentialBackendUnavailable) || !errors.Is(err, ErrProviderConstruction) {
		t.Fatalf("error = %v", err)
	}
	if strings.Contains(err.Error(), "sentinel-reference") || strings.Contains(err.Error(), runtime.ProviderSecretDirectory) {
		t.Fatalf("configuration detail leaked: %v", err)
	}
}

func TestBuildRealAdaptersAlwaysInstallsFreshFence(t *testing.T) {
	loaded := config.Config{
		Environment: config.EnvironmentLocal, ProviderMode: ModeTelnyxREST,
		ProviderCredentialRef: "vault://secret/providers/telnyx",
		DeploymentID:          "a0000000-0000-4000-8000-000000000001", SiteID: "local-primary",
	}
	runtime, err := LoadRuntimeConfig(loaded, mapLookup(map[string]string{
		"TELNYX_MESSAGING_PROFILE_ID": "a0000000-0000-4000-8000-000000000003",
		"PROVIDER_REST_BASE_URL":      "http://127.0.0.1:18080/v2",
	}))
	if err != nil {
		t.Fatal(err)
	}
	credentials := &recordingCredentials{values: map[CredentialField][]byte{
		CredentialAPIKey: []byte("0123456789abcdef"),
	}}
	outcomes := &providerOutcomeQuerierStub{}
	ports := Ports{
		Credentials: credentials, RESTPayloads: restPayloads{}, OutcomeQuerier: outcomes,
		Authority: staticAuthority{snapshot: fencing.Snapshot{
			DeploymentID: loaded.DeploymentID, ActiveSiteID: loaded.SiteID, Epoch: 1,
			Stage: fencing.StageAsyncEnabled, ObservedAt: time.Now().UTC(), ValidUntil: time.Now().UTC().Add(time.Minute),
		}},
	}
	created, err := buildProvider(context.Background(), loaded, runtime, ports)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := created.adapter.(*provider.FencedAdapter); !ok {
		t.Fatalf("real adapter was not fenced: %T", created.adapter)
	}
	if created.outcomes != outcomes {
		t.Fatalf("real outcome querier was not preserved: %T", created.outcomes)
	}
	if err := created.close(); err != nil {
		t.Fatal(err)
	}

	ports.Authority = nil
	if _, err := buildProvider(context.Background(), loaded, runtime, ports); !errors.Is(err, ErrFencingAuthority) {
		t.Fatalf("missing authority = %v", err)
	}
}

func TestEveryRealProductionModeConstructsFromStartupSelection(t *testing.T) {
	tests := []struct {
		mode       string
		egressHost string
		values     map[string]string
	}{
		{ModeTelnyxREST, "api.telnyx.com", map[string]string{
			"TELNYX_MESSAGING_PROFILE_ID": "a0000000-0000-4000-8000-000000000003",
		}},
		{ModeTelnyxSMPP, "smpp.telnyx.com", nil},
		{ModeGenericSMPP, "smpp.operator.example", map[string]string{
			"PROVIDER_ID": "operator-a", "PROVIDER_SMPP_ENDPOINT": "smpp.operator.example:2775",
		}},
	}
	for _, test := range tests {
		t.Run(test.mode, func(t *testing.T) {
			loaded := config.Config{
				Environment: config.EnvironmentProductionPrimary, SiteRole: config.SiteRolePrimary,
				ProviderMode: test.mode, ProviderCredentialRef: "vault://secret/providers/selected",
				DeploymentID: testDeployment, SiteID: "tr-primary-1", EgressAllowedHosts: []string{test.egressHost},
			}
			values := cloneMap(test.values)
			values["PROVIDER_GATEWAY_ACTOR_ID"] = testActor
			values["PROVIDER_CALLBACK_TENANT_ID"] = "a0000000-0000-4000-8000-000000000004"
			values["PROVIDER_MAINTENANCE_TENANT_ID"] = "a0000000-0000-4000-8000-000000000004"
			runtime, err := LoadRuntimeConfig(loaded, mapLookup(values))
			if err != nil {
				t.Fatal(err)
			}
			credentials := &recordingCredentials{values: map[CredentialField][]byte{
				CredentialAPIKey: []byte("0123456789abcdef"), CredentialSMPPSystemID: []byte("system"),
				CredentialSMPPPassword: []byte("secret"),
			}}
			ports := Ports{
				Credentials: credentials, RESTPayloads: restPayloads{}, SMPPPayloads: smppPayloads{},
				SMPPParts: smppParts{}, SMPPInbound: smppInbound{},
				Authority: staticAuthority{snapshot: fencing.Snapshot{
					DeploymentID: loaded.DeploymentID, ActiveSiteID: loaded.SiteID, Epoch: 1,
					Stage: fencing.StageAsyncEnabled, ObservedAt: handlerNow, ValidUntil: handlerNow.Add(time.Minute),
				}},
			}
			created, err := buildProvider(context.Background(), loaded, runtime, ports)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := created.adapter.(*provider.FencedAdapter); !ok {
				t.Fatalf("adapter is not fenced: %T", created.adapter)
			}
			if err := created.close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

type restPayloads struct{}

func (restPayloads) Resolve(context.Context, provider.DispatchAttempt) (telnyxrest.Payload, error) {
	return telnyxrest.Payload{To: "+905551112233", From: "TEST", Text: "hello"}, nil
}

type smppPayloads struct{}

func (smppPayloads) Resolve(context.Context, provider.DispatchAttempt) (genericsmpp.Payload, error) {
	return genericsmpp.Payload{SourceAddress: []byte("TEST"), DestinationAddress: []byte("+905551112233"),
		Parts: []genericsmpp.Part{{Body: []byte("hello")}}}, nil
}

type smppParts struct{}

func (smppParts) RecordProviderPart(context.Context, provider.DispatchAttempt, uint32, uint32, string, string) error {
	return nil
}

type smppInbound struct{}

func (smppInbound) HandleDelivery(context.Context, smppclient.InboundPDU) error { return nil }

type staticAuthority struct{ snapshot fencing.Snapshot }

func (authority staticAuthority) Current(context.Context) (fencing.Snapshot, error) {
	return authority.snapshot, nil
}

type providerOutcomeQuerierStub struct{}

func (*providerOutcomeQuerierStub) QueryOutcome(
	context.Context,
	provider.QueryOutcomeRequest,
) (provider.QueryOutcomeResult, error) {
	return provider.QueryOutcomeResult{}, nil
}

func TestProviderOutcomeQuerierRequirementFailsClosedOnlyWhenMaintenanceIsActive(t *testing.T) {
	var typedNil *providerOutcomeQuerierStub
	for _, test := range []struct {
		name    string
		active  bool
		outcome provider.OutcomeQuerier
		wantErr bool
	}{
		{name: "inactive without extension"},
		{name: "active missing extension", active: true, wantErr: true},
		{name: "active typed nil extension", active: true, outcome: typedNil, wantErr: true},
		{name: "active explicit extension", active: true, outcome: &providerOutcomeQuerierStub{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := requireProviderOutcomeQuerier(test.active, providerRuntime{outcomes: test.outcome})
			if errors.Is(err, ErrProviderOutcomeQuerier) != test.wantErr {
				t.Fatalf("error=%v wantErr=%v", err, test.wantErr)
			}
		})
	}
}
