package worker

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/messaging"
)

func dispatchEnvelopeJSON(payload string) []byte {
	return []byte(`{
        "event_id":"a2000000-0000-4000-8000-000000000101",
        "event_type":"message.dispatch",
        "schema_version":1,
        "deployment_id":"30000000-0000-4000-8000-000000000001",
        "tenant_id":"40000000-0000-4000-8000-00000000000a",
        "aggregate_id":"a2000000-0000-4000-8000-000000000001",
        "correlation_id":"a0000000-0000-4000-8000-000000000001",
        "causation_id":null,
        "occurred_at":"2026-08-24T00:00:00Z",
        "traceparent":null,
        "payload":` + payload + `}`)
}

func validDispatchPayloadJSON() string {
	return `{
        "message_id":"a2000000-0000-4000-8000-000000000001",
        "attempt_id":"a2000000-0000-4000-8000-000000000011",
        "attempt_number":1,
        "route_id":"route-primary",
        "provider_id":"provider-a",
        "message_class":"commercial",
        "duplicate_policy":"prefer_no_duplicate",
        "request_hash":"` + strings.Repeat("ab", 32) + `",
        "deployment_epoch":7,
        "ready_at":"2026-08-24T00:00:00Z"
    }`
}

func TestDispatchEventRegistryStrictlyBindsStableIdentifiers(t *testing.T) {
	t.Parallel()
	registry := messaging.NewEventRegistry()
	if err := RegisterDispatchEvent(registry); err != nil {
		t.Fatal(err)
	}
	decoded, err := registry.Decode(dispatchEnvelopeJSON(validDispatchPayloadJSON()), time.Now().UTC())
	if err != nil || decoded.Disposition != messaging.EventProcess {
		t.Fatalf("decode=%+v err=%v", decoded, err)
	}
	event, err := DispatchEventFromDecoded(decoded.Event)
	if err != nil || event.EventID != "a2000000-0000-4000-8000-000000000101" ||
		event.AttemptID != "a2000000-0000-4000-8000-000000000011" || event.AttemptNumber != 1 ||
		event.DeploymentEpoch != 7 || event.RequestHash[0] != 0xab {
		t.Fatalf("event=%+v err=%v", event, err)
	}
}

func TestDispatchEventPayloadRejectsUnknownMissingAndNonCanonicalFields(t *testing.T) {
	t.Parallel()
	valid := validDispatchPayloadJSON()
	cases := map[string]string{
		"unknown":         strings.Replace(valid, `"ready_at":`, `"unexpected":true,"ready_at":`, 1),
		"missing attempt": strings.Replace(valid, `"attempt_number":1,`, ``, 1),
		"uppercase hash":  strings.Replace(valid, strings.Repeat("ab", 32), strings.Repeat("AB", 32), 1),
		"zero epoch":      strings.Replace(valid, `"deployment_epoch":7`, `"deployment_epoch":0`, 1),
		"bad class":       strings.Replace(valid, `"commercial"`, `"informational"`, 1),
	}
	for name, payload := range cases {
		name, payload := name, payload
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			registry := messaging.NewEventRegistry()
			if err := RegisterDispatchEvent(registry); err != nil {
				t.Fatal(err)
			}
			if _, err := registry.Decode(dispatchEnvelopeJSON(payload), time.Now().UTC()); err == nil {
				t.Fatal("invalid payload was accepted")
			}
		})
	}
}

func TestDispatchEventRejectsAggregateMessageMismatch(t *testing.T) {
	t.Parallel()
	payload := DispatchPayload{
		MessageID: "a2000000-0000-4000-8000-000000000001", AttemptID: "a2000000-0000-4000-8000-000000000011",
		AttemptNumber: 1, RouteID: "route-primary", ProviderID: "provider-a", MessageClass: "commercial",
		DuplicatePolicy: "prefer_no_duplicate", RequestHash: strings.Repeat("ab", 32), DeploymentEpoch: 7,
		ReadyAt: time.Date(2026, 8, 24, 0, 0, 0, 0, time.UTC),
	}
	_, err := DispatchEventFromDecoded(messaging.DecodedEvent{
		Envelope: messaging.EventEnvelope{
			EventID: "a2000000-0000-4000-8000-000000000101", EventType: MessageDispatchEventType,
			SchemaVersion: 1, DeploymentID: serviceDeployment, TenantID: serviceTenant,
			AggregateID: "a2000000-0000-4000-8000-000000000099", CorrelationID: serviceRequest,
		},
		Payload: payload,
	})
	if !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("mismatch err=%v", err)
	}
}

func TestDispatchPayloadDecoderRejectsTrailingJSON(t *testing.T) {
	t.Parallel()
	raw, _ := json.Marshal(DispatchPayload{
		MessageID: "a2000000-0000-4000-8000-000000000001", AttemptID: "a2000000-0000-4000-8000-000000000011",
		AttemptNumber: 1, RouteID: "route-primary", ProviderID: "provider-a", MessageClass: "commercial",
		DuplicatePolicy: "prefer_no_duplicate", RequestHash: strings.Repeat("ab", 32), DeploymentEpoch: 7,
		ReadyAt: time.Date(2026, 8, 24, 0, 0, 0, 0, time.UTC),
	})
	if _, err := decodeDispatchPayload(append(raw, []byte(` {}`)...)); err == nil {
		t.Fatal("trailing JSON was accepted")
	}
}
