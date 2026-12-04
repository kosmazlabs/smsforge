package smpp

import (
	"context"
	"errors"
)

var ErrInboundPayloadUnavailable = errors.New("SMPP inbound payload unavailable")

// FixtureInboundPayloadResolver is deliberately synthetic and can only be
// constructed for local/CI. It never dereferences Vault/KMS references.
type FixtureInboundPayloadResolver struct{ environment string }

func NewFixtureInboundPayloadResolver(environment string) (*FixtureInboundPayloadResolver, error) {
	if environment != "local" && environment != "ci" {
		return nil, ErrInvalidConfig
	}
	return &FixtureInboundPayloadResolver{environment: environment}, nil
}

func (resolver *FixtureInboundPayloadResolver) ResolveInbound(ctx context.Context, _ Principal, delivery Delivery) (InboundPayload, error) {
	if resolver == nil || (resolver.environment != "local" && resolver.environment != "ci") || ctx == nil || ctx.Err() != nil || delivery.Kind != DeliveryInbound || !reference(delivery.EncryptedSourceRef) || !reference(delivery.EncryptedBodyRef) {
		return InboundPayload{}, ErrInboundPayloadUnavailable
	}
	body := []byte("TEST")
	if delivery.InboundAction == "ret" {
		body = []byte("RET")
	}
	return InboundPayload{SourceAddress: []byte("905550000000"), Body: body, DataCoding: 0}, nil
}

var _ InboundPayloadResolver = (*FixtureInboundPayloadResolver)(nil)
