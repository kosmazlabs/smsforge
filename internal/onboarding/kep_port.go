package onboarding

import (
	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/kep"
)

// KEPPort reuses the protocol contract and deterministic FakeKEP maintained by
// the integration boundary. Only object references and hashes cross this port.
type KEPPort = kep.KepAdapter
type FakeKEP = kep.FakeKEP

func NewFakeKEP(config core.ScenarioConfig) (*FakeKEP, error) {
	return kep.NewFakeKEP(config)
}
