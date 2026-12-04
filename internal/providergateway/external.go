package providergateway

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
)

const localFixtureFencingSnapshotTTL = 3 * time.Second

var errLocalFixtureFencingAuthority = errors.New("provider gateway: local fixture fencing authority unavailable")

type localFixtureFencingAuthority struct {
	deploymentID string
	siteID       string
	epoch        uint64
	now          func() time.Time
}

func newLocalFixtureFencingAuthority(
	loaded config.Config,
	runtime RuntimeConfig,
	now func() time.Time,
) (fencing.Authority, error) {
	if !exactLocalNetworkFixture(loaded, runtime) || loaded.DeploymentID == "" || loaded.SiteID == "" || now == nil {
		return nil, errLocalFixtureFencingAuthority
	}
	return &localFixtureFencingAuthority{
		deploymentID: loaded.DeploymentID,
		siteID:       loaded.SiteID,
		epoch:        runtime.LocalFixtureEpoch,
		now:          now,
	}, nil
}

func (authority *localFixtureFencingAuthority) Current(ctx context.Context) (fencing.Snapshot, error) {
	if authority == nil || authority.now == nil || ctx == nil || ctx.Err() != nil {
		return fencing.Snapshot{}, errLocalFixtureFencingAuthority
	}
	observedAt := authority.now().UTC()
	validUntil := observedAt.Add(localFixtureFencingSnapshotTTL)
	if observedAt.IsZero() || !validUntil.After(observedAt) {
		return fencing.Snapshot{}, errLocalFixtureFencingAuthority
	}
	return fencing.Snapshot{
		DeploymentID: authority.deploymentID,
		ActiveSiteID: authority.siteID,
		Epoch:        authority.epoch,
		Stage:        fencing.StageAsyncEnabled,
		ObservedAt:   observedAt,
		ValidUntil:   validUntil,
	}, nil
}

type externalPorts struct {
	ports Ports
	close func() error
}

func prepareExternalPorts(ctx context.Context, loaded config.Config, runtime RuntimeConfig, supplied Ports, lookup config.LookupEnv) (externalPorts, error) {
	if ctx == nil || ctx.Err() != nil || lookup == nil {
		return externalPorts{}, ErrDependencyConstruction
	}
	if runtime.Mode == ModeMock {
		return externalPorts{ports: supplied, close: func() error { return nil }}, nil
	}
	result := supplied
	var ownedCredentials *DirectoryCredentialBackend
	var closeAuthority func()
	fail := func() {
		if closeAuthority != nil {
			closeAuthority()
		}
		if ownedCredentials != nil {
			_ = ownedCredentials.Close()
		}
	}
	if result.Credentials == nil {
		var err error
		ownedCredentials, err = NewDirectoryCredentialBackend(runtime.ProviderSecretDirectory, runtime.ProviderCredentialRef)
		if err != nil {
			return externalPorts{}, errors.Join(ErrDependencyConstruction, ErrCredentialBackendUnavailable)
		}
		result.Credentials = ownedCredentials
	}
	if exactLocalNetworkFixture(loaded, runtime) {
		if result.RootCAs != nil {
			fail()
			return externalPorts{}, errors.Join(ErrDependencyConstruction, ErrProviderRootCAs)
		}
	} else if result.RootCAs == nil {
		roots, err := loadProviderRootCAs(lookup)
		if err != nil {
			fail()
			return externalPorts{}, errors.Join(ErrDependencyConstruction, ErrProviderRootCAs)
		}
		result.RootCAs = roots
	} else {
		result.RootCAs = result.RootCAs.Clone()
	}
	if result.Authority == nil {
		if exactLocalNetworkFixture(loaded, runtime) {
			now := systemClock{}.Now
			if result.Clock != nil {
				now = result.Clock.Now
			}
			authority, err := newLocalFixtureFencingAuthority(loaded, runtime, now)
			if err != nil {
				fail()
				return externalPorts{}, errors.Join(ErrDependencyConstruction, errLocalFixtureFencingAuthority)
			}
			result.Authority = authority
		} else {
			authority, closeTransport, err := newDefaultFencingAuthority(loaded, result.RootCAs)
			if err != nil {
				fail()
				return externalPorts{}, errors.Join(ErrDependencyConstruction, ErrDefaultFencingAuthority)
			}
			result.Authority, closeAuthority = authority, closeTransport
		}
	}
	secrets, err := newAdapterSecretProvider(runtime.ProviderCredentialRef, result.Credentials)
	if err != nil {
		fail()
		return externalPorts{}, errors.Join(ErrDependencyConstruction, ErrCredentialBackendUnavailable)
	}
	aliases := []string{}
	switch runtime.Mode {
	case ModeTelnyxREST:
		aliases = append(aliases, string(CredentialAPIKey))
		if result.RESTPayloads == nil {
			aliases = append(aliases, string(CredentialPayloadAEADKey))
		}
		if callbacksActive(loaded, runtime) && result.CallbackAuth == nil {
			aliases = append(aliases, string(CredentialTelnyxPublicKey))
		}
	case ModeTelnyxSMPP, ModeGenericSMPP:
		aliases = append(aliases, string(CredentialSMPPSystemID), string(CredentialSMPPPassword))
		if result.SMPPPayloads == nil || ((runtime.SupportsDLR || runtime.SupportsMO) && result.SMPPInbound == nil) {
			aliases = append(aliases, string(CredentialPayloadAEADKey))
		}
	default:
		fail()
		return externalPorts{}, ErrDependencyConstruction
	}
	if preflightCredentials(ctx, secrets, aliases...) != nil {
		fail()
		return externalPorts{}, errors.Join(ErrDependencyConstruction, ErrProviderCredentialUnavailable)
	}
	var once sync.Once
	var closeErr error
	closeOwned := func() error {
		once.Do(func() {
			if closeAuthority != nil {
				closeAuthority()
			}
			if ownedCredentials != nil && ownedCredentials.Close() != nil {
				closeErr = ErrDependencyConstruction
			}
		})
		return closeErr
	}
	return externalPorts{ports: result, close: closeOwned}, nil
}
