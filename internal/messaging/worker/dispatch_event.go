package worker

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"
	"time"

	"github.com/kosmazlabs/smsforge/internal/messaging"
)

const MessageDispatchEventType = "message.dispatch"

type DispatchPayload struct {
	MessageID       string    `json:"message_id"`
	AttemptID       string    `json:"attempt_id"`
	AttemptNumber   int       `json:"attempt_number"`
	RouteID         string    `json:"route_id"`
	ProviderID      string    `json:"provider_id"`
	MessageClass    string    `json:"message_class"`
	DuplicatePolicy string    `json:"duplicate_policy"`
	RequestHash     string    `json:"request_hash"`
	DeploymentEpoch uint64    `json:"deployment_epoch"`
	ReadyAt         time.Time `json:"ready_at"`
}

// RegisterDispatchEvent installs a strict v1 payload decoder. The shared
// registry validates the common envelope; ingress adapters remain responsible
// for their broker topic/key bounds before calling it.
func RegisterDispatchEvent(registry *messaging.EventRegistry) error {
	if registry == nil {
		return ErrInvalidRequest
	}
	return registry.Register(MessageDispatchEventType, 1, decodeDispatchPayload)
}

func decodeDispatchPayload(raw json.RawMessage) (any, error) {
	if len(raw) < 2 || len(raw) > messaging.MaxEventBytes {
		return nil, ErrInvalidRequest
	}
	var payload DispatchPayload
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil {
		return nil, ErrInvalidRequest
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, ErrInvalidRequest
	}
	if !validUUID(payload.MessageID) || !validUUID(payload.AttemptID) ||
		payload.AttemptNumber < 1 || payload.AttemptNumber > 16 ||
		!safeDispatchID(payload.RouteID) || !safeDispatchID(payload.ProviderID) ||
		payload.DeploymentEpoch == 0 || payload.ReadyAt.IsZero() ||
		len(payload.RequestHash) != sha256.Size*2 || payload.RequestHash != strings.ToLower(payload.RequestHash) {
		return nil, ErrInvalidRequest
	}
	decoded, err := hex.DecodeString(payload.RequestHash)
	if err != nil || len(decoded) != sha256.Size {
		return nil, ErrInvalidRequest
	}
	var requestHash [sha256.Size]byte
	copy(requestHash[:], decoded)
	probe := DispatchEvent{
		EventID:         "a0000000-0000-4000-8000-000000000001",
		DeploymentID:    "a0000000-0000-4000-8000-000000000002",
		TenantID:        "a0000000-0000-4000-8000-000000000003",
		MessageID:       payload.MessageID,
		AttemptID:       payload.AttemptID,
		AttemptNumber:   payload.AttemptNumber,
		RouteID:         payload.RouteID,
		ProviderID:      payload.ProviderID,
		MessageClass:    payload.MessageClass,
		DuplicatePolicy: payload.DuplicatePolicy,
		RequestHash:     requestHash,
		DeploymentEpoch: payload.DeploymentEpoch,
		CorrelationID:   "a0000000-0000-4000-8000-000000000004",
		ReadyAt:         payload.ReadyAt,
	}
	if !validDispatchEvent(probe) {
		return nil, ErrInvalidRequest
	}
	return payload, nil
}

// DispatchEventFromDecoded binds common envelope identity to the already
// decoded payload. Aggregate/message mismatches are rejected before a database
// claim can be attempted.
func DispatchEventFromDecoded(decoded messaging.DecodedEvent) (DispatchEvent, error) {
	payload, ok := decoded.Payload.(DispatchPayload)
	envelope := decoded.Envelope
	if !ok || envelope.EventType != MessageDispatchEventType || envelope.SchemaVersion != 1 ||
		envelope.AggregateID != payload.MessageID {
		return DispatchEvent{}, ErrInvalidRequest
	}
	requestBytes, err := hex.DecodeString(payload.RequestHash)
	if err != nil || len(requestBytes) != sha256.Size {
		return DispatchEvent{}, ErrInvalidRequest
	}
	var requestHash [sha256.Size]byte
	copy(requestHash[:], requestBytes)
	event := DispatchEvent{
		EventID:         envelope.EventID,
		DeploymentID:    envelope.DeploymentID,
		TenantID:        envelope.TenantID,
		MessageID:       payload.MessageID,
		AttemptID:       payload.AttemptID,
		AttemptNumber:   payload.AttemptNumber,
		RouteID:         payload.RouteID,
		ProviderID:      payload.ProviderID,
		MessageClass:    payload.MessageClass,
		DuplicatePolicy: payload.DuplicatePolicy,
		RequestHash:     requestHash,
		DeploymentEpoch: payload.DeploymentEpoch,
		CorrelationID:   envelope.CorrelationID,
		ReadyAt:         payload.ReadyAt,
	}
	if !validDispatchEvent(event) {
		return DispatchEvent{}, ErrInvalidRequest
	}
	return event, nil
}
