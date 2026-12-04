// Package telnyxsmpp provides the Telnyx-specific SMPP ProviderAdapter policy.
// Telnyx's official setup guide requires smpp.telnyx.com:2775 over TLS with
// international/ISDN TON/NPI values; production callers cannot override them.
package telnyxsmpp

import (
	"errors"

	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider/genericsmpp"
)

const (
	OfficialEndpoint = "smpp.telnyx.com:2775"
	officialHost     = "smpp.telnyx.com"
	defaultProvider  = "telnyx_smpp"
)

var ErrInvalidConfig = errors.New("telnyx smpp: invalid configuration")

type Payload = genericsmpp.Payload
type Part = genericsmpp.Part
type PayloadResolver = genericsmpp.PayloadResolver
type PartRecorder = genericsmpp.PartRecorder

type Config struct {
	Generic genericsmpp.Config
}

// Adapter embeds only the provider-neutral implementation after the Telnyx
// production fence has been applied. Promoted methods implement the full PAD.
type Adapter struct {
	*genericsmpp.Adapter
}

var _ provider.ProviderAdapter = (*Adapter)(nil)

func New(config Config) (*Adapter, error) {
	generic := config.Generic
	if generic.ProviderID == "" {
		generic.ProviderID = defaultProvider
	}
	if generic.Capabilities.SupportsTRNLI {
		// Telnyx's published SMPP guide does not declare Turkish NLI support.
		return nil, ErrInvalidConfig
	}
	if generic.Transport.Production {
		if (generic.Transport.Endpoint != "" && generic.Transport.Endpoint != OfficialEndpoint) ||
			(len(generic.Transport.AllowedEndpoints) != 0 &&
				(len(generic.Transport.AllowedEndpoints) != 1 || generic.Transport.AllowedEndpoints[0] != OfficialEndpoint)) ||
			(generic.Transport.ServerName != "" && generic.Transport.ServerName != officialHost) ||
			generic.Transport.AllowLocalFixture || (generic.Transport.TLS == false && generic.Transport.Endpoint != "") {
			return nil, ErrInvalidConfig
		}
		generic.Transport.Endpoint = OfficialEndpoint
		generic.Transport.AllowedEndpoints = []string{OfficialEndpoint}
		generic.Transport.TLS = true
		generic.Transport.ServerName = officialHost
	} else {
		if !generic.Transport.AllowLocalFixture || generic.Transport.Endpoint == "" ||
			len(generic.Transport.AllowedEndpoints) != 1 ||
			generic.Transport.AllowedEndpoints[0] != generic.Transport.Endpoint {
			return nil, ErrInvalidConfig
		}
	}
	generic.Transport.BindTON = 1
	generic.Transport.BindNPI = 1
	generic.SourceTON = 1
	generic.SourceNPI = 1
	generic.DestinationTON = 1
	generic.DestinationNPI = 1
	inner, err := genericsmpp.New(generic)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	return &Adapter{Adapter: inner}, nil
}
