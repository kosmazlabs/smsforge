package providergateway

import (
	"errors"

	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
	messagingpostgres "github.com/kosmazlabs/smsforge/internal/messaging/postgres"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
	"github.com/kosmazlabs/smsforge/internal/provideringest"
)

func attachDatabasePorts(loaded config.Config, runtime RuntimeConfig, pool *platformpostgres.Pool, supplied Ports) (Ports, error) {
	if pool == nil || !validUUID(loaded.DeploymentID) {
		return Ports{}, ErrDependencyConstruction
	}
	if runtime.Mode == ModeMock {
		return supplied, nil
	}
	repository, err := messagingpostgres.NewProviderRuntimeRepository(pool, loaded.DeploymentID)
	if err != nil {
		return Ports{}, errors.Join(ErrDependencyConstruction, ErrProviderPayloadMaterial)
	}
	resolver, err := newPostgresPayloadResolver(runtime.Mode, loaded.DeploymentID, repository, supplied.Credentials)
	if err != nil {
		return Ports{}, errors.Join(ErrDependencyConstruction, ErrProviderPayloadMaterial)
	}
	result := supplied
	switch runtime.Mode {
	case ModeTelnyxREST:
		if result.RESTPayloads == nil {
			result.RESTPayloads = resolver
		}
	case ModeTelnyxSMPP, ModeGenericSMPP:
		if result.SMPPPayloads == nil {
			result.SMPPPayloads = smppPayloadResolver{next: resolver}
		}
		if runtime.SupportsConcat && runtime.SMPPConcatMode != provider.ConcatProviderManaged && result.SMPPParts == nil {
			result.SMPPParts = postgresPartRecorder{store: repository}
		}
		if (runtime.SupportsDLR || runtime.SupportsMO) && result.SMPPInbound == nil {
			ingestRepository, err := provideringest.NewPostgresRepository(pool, loaded.DeploymentID)
			if err != nil {
				return Ports{}, errors.Join(ErrDependencyConstruction, ErrSMPPInbound)
			}
			clock := result.Clock
			if clock == nil {
				clock = systemClock{}
			}
			inbound, err := newSMPPInboundBridge(loaded.DeploymentID, runtime, result.Credentials, ingestRepository, clock)
			if err != nil {
				return Ports{}, errors.Join(ErrDependencyConstruction, ErrSMPPInbound)
			}
			result.SMPPInbound = inbound
		}
	default:
		return Ports{}, ErrDependencyConstruction
	}
	return result, nil
}
