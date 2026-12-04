package worker

import (
	"context"
	"encoding/json"
	"testing"

	"go.opentelemetry.io/otel/trace"
)

func TestAcceptedOutboxEnvelopeMatchesVersionedContract(t *testing.T) {
	t.Parallel()
	service, _, _, _, repository := newServiceForTest(t, true)
	command := submitCommand()
	response, replayed, err := service.Submit(context.Background(), command)
	if err != nil || replayed || response.AcceptedCount != 1 {
		t.Fatalf("submit response=%+v replayed=%v err=%v", response, replayed, err)
	}
	var accepted PersistRecipient
	for _, recipient := range repository.command.Recipients {
		if recipient.Outcome == "accepted" {
			accepted = recipient
			break
		}
	}
	if len(accepted.OutboxPayload) == 0 {
		t.Fatal("accepted message has no transactional outbox payload")
	}
	var envelope struct {
		EventID       string  `json:"event_id"`
		EventType     string  `json:"event_type"`
		SchemaVersion int     `json:"schema_version"`
		DeploymentID  string  `json:"deployment_id"`
		TenantID      string  `json:"tenant_id"`
		AggregateID   string  `json:"aggregate_id"`
		CorrelationID string  `json:"correlation_id"`
		CausationID   *string `json:"causation_id"`
		Traceparent   *string `json:"traceparent"`
		OccurredAt    string  `json:"occurred_at"`
		Payload       struct {
			MessageID       string `json:"message_id"`
			BatchID         string `json:"batch_id"`
			MessageClass    string `json:"message_class"`
			DuplicatePolicy string `json:"duplicate_policy"`
			AcceptedAt      string `json:"accepted_at"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(accepted.OutboxPayload, &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.EventID != accepted.OutboxID || envelope.EventType != "message.accepted" || envelope.SchemaVersion != 1 ||
		envelope.DeploymentID != command.Identity.DeploymentID || envelope.TenantID != command.Identity.TenantID ||
		envelope.AggregateID != accepted.MessageID || envelope.CorrelationID != command.Identity.RequestID ||
		envelope.CausationID != nil || envelope.Traceparent != nil || envelope.OccurredAt == "" ||
		envelope.Payload.MessageID != accepted.MessageID || envelope.Payload.BatchID != repository.command.BatchID ||
		envelope.Payload.MessageClass != repository.command.MessageClass ||
		envelope.Payload.DuplicatePolicy != repository.command.DuplicatePolicy || envelope.Payload.AcceptedAt == "" {
		t.Fatalf("contract-incompatible accepted envelope: %+v", envelope)
	}
}

func TestAcceptedOutboxEnvelopeCarriesOnlyCanonicalTraceParent(t *testing.T) {
	t.Parallel()
	service, _, _, _, repository := newServiceForTest(t, true)
	traceID, _ := trace.TraceIDFromHex("0123456789abcdef0123456789abcdef")
	spanID, _ := trace.SpanIDFromHex("0123456789abcdef")
	ctx := trace.ContextWithSpanContext(context.Background(), trace.NewSpanContext(trace.SpanContextConfig{
		TraceID: traceID, SpanID: spanID, TraceFlags: trace.FlagsSampled,
	}))
	if _, _, err := service.Submit(ctx, submitCommand()); err != nil {
		t.Fatal(err)
	}
	var accepted PersistRecipient
	for _, recipient := range repository.command.Recipients {
		if recipient.Outcome == "accepted" {
			accepted = recipient
			break
		}
	}
	var envelope struct {
		Traceparent *string `json:"traceparent"`
	}
	if err := json.Unmarshal(accepted.OutboxPayload, &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Traceparent == nil || *envelope.Traceparent !=
		"00-0123456789abcdef0123456789abcdef-0123456789abcdef-01" {
		t.Fatalf("traceparent=%v", envelope.Traceparent)
	}
}
