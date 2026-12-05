package providergateway

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider/genericsmpp"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider/smppclient"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider/telnyxrest"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider/telnyxsmpp"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
	"github.com/kosmazlabs/smsforge/internal/provideringest"
)

var (
	ErrProviderConstruction    = errors.New("provider gateway: provider construction failed")
	ErrProviderPayloadResolver = errors.New("provider gateway: provider payload resolver unavailable")
	ErrProviderPartRecorder    = errors.New("provider gateway: SMPP part recorder unavailable")
	ErrProviderInboundHandler  = errors.New("provider gateway: SMPP inbound handler unavailable")
	ErrFencingAuthority        = errors.New("provider gateway: deployment fencing authority unavailable")
	ErrProviderOutcomeQuerier  = errors.New("provider gateway: provider outcome querier unavailable")
)

// Ports contains only replaceable security and external-system edges. Provider
// choice is deliberately absent: it is loaded from startup configuration.
type Ports struct {
	Credentials CredentialBackend

	RESTPayloads telnyxrest.PayloadResolver
	SMPPPayloads genericsmpp.PayloadResolver
	SMPPParts    genericsmpp.PartRecorder
	SMPPInbound  smppclient.InboundHandler
	RootCAs      *x509.CertPool

	// CallbackAuth is a trusted production security boundary. Implementations
	// must derive tenant identity from authenticated provider configuration or
	// credentials, never from an unsigned callback field or tenant header.
	CallbackAuth provideringest.CallbackAuthenticator

	// OutcomeQuerier is an optional, side-effect-free provider lookup extension.
	// It is deliberately not part of ProviderAdapter or FencedAdapter.
	OutcomeQuerier provider.OutcomeQuerier

	Authority fencing.Authority
	Clock     worker.Clock
	IDs       worker.IDPort
	MockIDs   core.IDSource
}

type providerRuntime struct {
	adapter     provider.ProviderAdapter
	mock        *provider.MockProvider
	outcomes    provider.OutcomeQuerier
	credentials CredentialBackend
	close       func() error
}

func buildProvider(
	ctx context.Context,
	loaded config.Config,
	runtime RuntimeConfig,
	ports Ports,
) (providerRuntime, error) {
	if ctx == nil {
		return providerRuntime{}, ErrProviderConstruction
	}
	clock := ports.Clock
	if clock == nil {
		clock = systemClock{}
	}
	capabilities := providerCapabilities(runtime)
	if runtime.Mode == ModeMock {
		mockIDs := ports.MockIDs
		if mockIDs == nil {
			mockIDs = core.NewCounterIDSource("provider-gateway/" + loaded.DeploymentID + "/" + runtime.MockScenario)
		}
		adapter, err := provider.NewMockProvider(provider.MockConfig{
			ProviderID: runtime.ProviderID,
			Scenario: core.ScenarioConfig{
				Environment: core.Environment(loaded.Environment), ScenarioID: runtime.MockScenario,
				Clock: clock, IDs: mockIDs,
			},
			CurrentDeploymentEpoch: runtime.MockEpoch,
			Capabilities:           capabilities,
			CredentialState:        provider.CredentialValid,
		})
		if err != nil {
			return providerRuntime{}, ErrProviderConstruction
		}
		return providerRuntime{
			adapter: adapter, mock: adapter, outcomes: adapter,
			close: func() error { return nil },
		}, nil
	}

	backend := ports.Credentials
	var ownedBackend *DirectoryCredentialBackend
	if backend == nil {
		var err error
		ownedBackend, err = NewDirectoryCredentialBackend(runtime.ProviderSecretDirectory, runtime.ProviderCredentialRef)
		if err != nil {
			return providerRuntime{}, errors.Join(ErrProviderConstruction, ErrCredentialBackendUnavailable)
		}
		backend = ownedBackend
	}
	closeOwnedBackend := func() {
		if ownedBackend != nil {
			_ = ownedBackend.Close()
		}
	}
	secrets, err := newAdapterSecretProvider(runtime.ProviderCredentialRef, backend)
	if err != nil {
		closeOwnedBackend()
		return providerRuntime{}, errors.Join(ErrProviderConstruction, ErrCredentialBackendUnavailable)
	}

	var adapter provider.ProviderAdapter
	var closeAdapter func() error
	switch runtime.Mode {
	case ModeTelnyxREST:
		if ports.RESTPayloads == nil {
			closeOwnedBackend()
			return providerRuntime{}, errors.Join(ErrProviderConstruction, ErrProviderPayloadResolver)
		}
		if err := preflightCredentials(ctx, secrets, string(CredentialAPIKey)); err != nil {
			closeOwnedBackend()
			return providerRuntime{}, errors.Join(ErrProviderConstruction, ErrProviderCredentialUnavailable)
		}
		tenantProfiles, err := resolveTelnyxTenantProfiles(runtime)
		if err != nil {
			closeOwnedBackend()
			return providerRuntime{}, ErrProviderConstruction
		}
		created, err := telnyxrest.New(telnyxrest.Config{
			ProviderID: runtime.ProviderID, BaseURL: runtime.RESTBaseURL,
			APIKeyRef: string(CredentialAPIKey), MessagingProfile: runtime.TelnyxMessagingProfileID,
			TenantMessagingProfiles: tenantProfiles,
			Capabilities:            capabilities, Production: loaded.IsProduction(),
			AllowLocalFixture: localFixtureEnvironment(loaded.Environment),
			RootCAs:           ports.RootCAs, Now: clock.Now, Secrets: secrets, Payloads: ports.RESTPayloads,
		})
		if err != nil {
			closeOwnedBackend()
			return providerRuntime{}, ErrProviderConstruction
		}
		adapter = created
		closeAdapter = func() error { created.Close(); return nil }
	case ModeTelnyxSMPP, ModeGenericSMPP:
		if ports.SMPPPayloads == nil {
			closeOwnedBackend()
			return providerRuntime{}, errors.Join(ErrProviderConstruction, ErrProviderPayloadResolver)
		}
		if runtime.SupportsConcat && runtime.SMPPConcatMode != provider.ConcatProviderManaged && ports.SMPPParts == nil {
			closeOwnedBackend()
			return providerRuntime{}, errors.Join(ErrProviderConstruction, ErrProviderPartRecorder)
		}
		if (runtime.SupportsDLR || runtime.SupportsMO) && ports.SMPPInbound == nil {
			closeOwnedBackend()
			return providerRuntime{}, errors.Join(ErrProviderConstruction, ErrProviderInboundHandler)
		}
		if err := preflightCredentials(ctx, secrets, string(CredentialSMPPSystemID), string(CredentialSMPPPassword)); err != nil {
			closeOwnedBackend()
			return providerRuntime{}, errors.Join(ErrProviderConstruction, ErrProviderCredentialUnavailable)
		}
		allowedEndpoints := []string(nil)
		if runtime.SMPPEndpoint != "" {
			allowedEndpoints = []string{runtime.SMPPEndpoint}
		}
		genericConfig := genericsmpp.Config{
			ProviderID: runtime.ProviderID, AllowedTenantID: runtime.CallbackTenantID,
			Capabilities: capabilities,
			Payloads:     ports.SMPPPayloads, Parts: ports.SMPPParts, Now: clock.Now,
			Transport: smppclient.Config{
				Endpoint: runtime.SMPPEndpoint, AllowedEndpoints: allowedEndpoints,
				Production: loaded.IsProduction(), TLS: runtime.SMPPTLS,
				AllowLocalFixture: localFixtureEnvironment(loaded.Environment),
				ServerName:        runtime.SMPPServerName, RootCAs: ports.RootCAs,
				SystemIDRef: string(CredentialSMPPSystemID), PasswordRef: string(CredentialSMPPPassword),
				SystemType: runtime.SMPPSystemType, MaxTPS: runtime.MaxTPS,
				Secrets: secrets, Inbound: ports.SMPPInbound, Now: clock.Now,
			},
		}
		if runtime.Mode == ModeTelnyxSMPP {
			created, err := telnyxsmpp.New(telnyxsmpp.Config{Generic: genericConfig})
			if err != nil {
				closeOwnedBackend()
				return providerRuntime{}, ErrProviderConstruction
			}
			adapter = created
			closeAdapter = created.Close
		} else {
			created, err := genericsmpp.New(genericConfig)
			if err != nil {
				closeOwnedBackend()
				return providerRuntime{}, ErrProviderConstruction
			}
			adapter = created
			closeAdapter = created.Close
		}
	default:
		closeOwnedBackend()
		return providerRuntime{}, ErrProviderConstruction
	}

	if ports.Authority == nil {
		_ = closeAdapter()
		closeOwnedBackend()
		return providerRuntime{}, errors.Join(ErrProviderConstruction, ErrFencingAuthority)
	}
	guard, err := fencing.NewGuard(ports.Authority, fencing.Options{Now: clock.Now})
	if err != nil {
		_ = closeAdapter()
		closeOwnedBackend()
		return providerRuntime{}, errors.Join(ErrProviderConstruction, ErrFencingAuthority)
	}
	fenced, err := provider.NewFencedAdapter(adapter, guard, loaded.SiteID)
	if err != nil {
		_ = closeAdapter()
		closeOwnedBackend()
		return providerRuntime{}, errors.Join(ErrProviderConstruction, ErrFencingAuthority)
	}
	return providerRuntime{
		adapter: fenced, outcomes: ports.OutcomeQuerier, credentials: backend,
		close: func() error {
			adapterErr := closeAdapter()
			backendErr := error(nil)
			if ownedBackend != nil {
				backendErr = ownedBackend.Close()
			}
			if adapterErr != nil || backendErr != nil {
				return ErrProviderConstruction
			}
			return nil
		},
	}, nil
}
func requireProviderOutcomeQuerier(active bool, runtime providerRuntime) error {
	if active && !maintenancePortAvailable(runtime.outcomes) {
		return ErrProviderOutcomeQuerier
	}
	return nil
}

func providerCapabilities(runtime RuntimeConfig) provider.Capabilities {
	concatMode := runtime.SMPPConcatMode
	if runtime.Mode == ModeTelnyxREST {
		concatMode = provider.ConcatProviderManaged
	}
	return provider.Capabilities{
		SupportsAlphaSender: runtime.SupportsAlpha,
		SupportsConcat:      runtime.SupportsConcat, ConcatMode: concatMode,
		SupportsUCS2: runtime.SupportsUCS2, SupportsTRNLI: runtime.SupportsTRNLI,
		SupportsDLR: runtime.SupportsDLR, SupportsMO: runtime.SupportsMO,
		MaxTPS: runtime.MaxTPS, MaxValiditySeconds: 24 * 60 * 60,
		SupportedCountries: append([]string(nil), runtime.SupportedCountries...),
		SupportedMessageClasses: []provider.MessageClass{
			provider.ClassCommercial, provider.ClassTransactional, provider.ClassOTP,
		},
		GSM7SingleUnits: 160, GSM7MultipartUnits: 153,
		GSM7TRSingleUnits: 155, GSM7TRMultipartUnits: 149,
		UCS2SingleUnits: 70, UCS2MultipartUnits: 67,
	}
}

func localFixtureEnvironment(environment string) bool {
	return environment == config.EnvironmentLocal || environment == config.EnvironmentCI
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now().UTC() }

type cryptoIDs struct{ random io.Reader }

func (generator cryptoIDs) NewID() (string, error) {
	random := generator.random
	if random == nil {
		random = rand.Reader
	}
	var raw [16]byte
	if _, err := io.ReadFull(random, raw[:]); err != nil {
		return "", err
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(raw[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", encoded[:8], encoded[8:12], encoded[12:16], encoded[16:20], encoded[20:]), nil
}

var _ worker.IDPort = cryptoIDs{}
