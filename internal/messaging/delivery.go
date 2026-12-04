package messaging

import (
	"context"
	"time"
)

type DeliveryEvent struct {
	TenantID           string
	ProviderID         string
	ProviderMessageID  string
	CanonicalStatus    string
	ProviderOccurredAt time.Time
}

type InboundEvent struct {
	TenantID   string
	ProviderID string
	InboundID  string
	Action     string
	ReceivedAt time.Time
}

func DeliveryDedupeKey(event DeliveryEvent) (string, error) {
	if !safeID(event.TenantID) || !safeID(event.ProviderID) || event.ProviderMessageID == "" || !safeID(event.CanonicalStatus) || event.ProviderOccurredAt.IsZero() {
		return "", ErrInvalidInput
	}
	return canonicalHash("dlr", event.TenantID, event.ProviderID, event.ProviderMessageID, event.CanonicalStatus), nil
}

func InboundDedupeKey(event InboundEvent) (string, error) {
	if !safeID(event.TenantID) || !safeID(event.ProviderID) || !safeID(event.InboundID) || !safeID(event.Action) || event.ReceivedAt.IsZero() {
		return "", ErrInvalidInput
	}
	return canonicalHash("mo", event.TenantID, event.ProviderID, event.InboundID), nil
}

// ProcessDeliveryOnce deduplicates semantically identical DLRs even when the
// provider delivers them with different transport event IDs.
func ProcessDeliveryOnce(ctx context.Context, store UnitOfWork, consumer string, event DeliveryEvent, processedAt time.Time, effect func(BusinessTx, DeliveryEvent) error) (bool, error) {
	key, err := DeliveryDedupeKey(event)
	if err != nil || store == nil || effect == nil || !safeID(consumer) || processedAt.IsZero() {
		return false, ErrInvalidInput
	}
	processed := false
	err = store.WithinTransaction(ctx, func(tx BusinessTx) error {
		claimed, claimErr := tx.ClaimInbox(consumer, key, processedAt)
		if claimErr != nil || !claimed {
			return claimErr
		}
		if effectErr := effect(tx, event); effectErr != nil {
			return effectErr
		}
		processed = true
		return nil
	})
	return processed, err
}

func ProcessInboundOnce(ctx context.Context, store UnitOfWork, consumer string, event InboundEvent, processedAt time.Time, effect func(BusinessTx, InboundEvent) error) (bool, error) {
	key, err := InboundDedupeKey(event)
	if err != nil || store == nil || effect == nil || !safeID(consumer) || processedAt.IsZero() {
		return false, ErrInvalidInput
	}
	processed := false
	err = store.WithinTransaction(ctx, func(tx BusinessTx) error {
		claimed, claimErr := tx.ClaimInbox(consumer, key, processedAt)
		if claimErr != nil || !claimed {
			return claimErr
		}
		if effectErr := effect(tx, event); effectErr != nil {
			return effectErr
		}
		processed = true
		return nil
	})
	return processed, err
}
