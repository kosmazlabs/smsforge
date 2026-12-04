package telemetry

import (
	"context"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

type businessMetrics struct {
	messageAcceptance metric.Int64Counter
	messagesAccepted  metric.Int64Counter
	messagesRejected  metric.Int64Counter
	messageDuration   metric.Float64Histogram
	pipelineEvents    metric.Int64Counter
	segmentsProcessed metric.Int64Counter
	pipelineDuration  metric.Float64Histogram
	providerSubmit    metric.Int64Counter
	providerRisk      metric.Int64Counter
	providerDuration  metric.Float64Histogram
	deadLetterEvents  metric.Int64Counter
	integrationCalls  metric.Int64Counter
}

var (
	businessMetricsOnce sync.Once
	businessInstruments businessMetrics
)

func getBusinessMetrics() businessMetrics {
	businessMetricsOnce.Do(func() {
		meter := otel.Meter(instrumentationScope)
		businessInstruments.messageAcceptance, _ = meter.Int64Counter("sms.message.acceptance")
		businessInstruments.messagesAccepted, _ = meter.Int64Counter("sms.messages.accepted")
		businessInstruments.messagesRejected, _ = meter.Int64Counter("sms.messages.rejected")
		businessInstruments.messageDuration, _ = meter.Float64Histogram("sms.message.acceptance.duration", metric.WithUnit("s"),
			metric.WithExplicitBucketBoundaries(.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 15))
		businessInstruments.pipelineEvents, _ = meter.Int64Counter("sms.pipeline.events")
		businessInstruments.segmentsProcessed, _ = meter.Int64Counter("sms.segments.processed")
		businessInstruments.pipelineDuration, _ = meter.Float64Histogram("sms.pipeline.stage.duration", metric.WithUnit("s"),
			metric.WithExplicitBucketBoundaries(.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30, 60))
		businessInstruments.providerSubmit, _ = meter.Int64Counter("sms.provider.submit")
		businessInstruments.providerRisk, _ = meter.Int64Counter("sms.provider.duplicate_risk")
		businessInstruments.providerDuration, _ = meter.Float64Histogram("sms.provider.submit.duration", metric.WithUnit("s"),
			metric.WithExplicitBucketBoundaries(.01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30))
		businessInstruments.deadLetterEvents, _ = meter.Int64Counter("sms.event.dead_letter")
		businessInstruments.integrationCalls, _ = meter.Int64Counter("sms.integration.requests")
	})
	return businessInstruments
}

// StartMessageAcceptance creates a non-PII internal span for the shared REST
// and SMPP acceptance service.
func StartMessageAcceptance(ctx context.Context, transport string) (context.Context, trace.Span, time.Time) {
	ctx = nonNilContext(ctx)
	transport = closedLabel(transport, []string{"rest", "smpp", "invalid"}, "invalid")
	started := time.Now()
	ctx, span := otel.Tracer(instrumentationScope).Start(ctx, "message.acceptance",
		trace.WithAttributes(attribute.String("transport", transport)))
	return ctx, span, started
}

// RecordMessageAcceptance records request and recipient counts only. It never
// accepts tenant, destination, body, idempotency key, or arbitrary error text.
func RecordMessageAcceptance(
	ctx context.Context,
	span trace.Span,
	started time.Time,
	transport string,
	accepted int,
	rejected int,
	replayed bool,
	result string,
) {
	ctx = nonNilContext(ctx)
	transport = closedLabel(transport, []string{"rest", "smpp", "invalid"}, "invalid")
	result = closedLabel(result, []string{
		"success", "invalid", "no_eligible", "insufficient_balance", "idempotency_conflict",
		"idempotency_pending", "unavailable", "canceled",
	}, "unavailable")
	attributes := []attribute.KeyValue{
		attribute.String("transport", transport),
		attribute.String("result", result),
		attribute.Bool("replay", replayed),
	}
	instruments := getBusinessMetrics()
	instruments.messageAcceptance.Add(ctx, 1, metric.WithAttributes(attributes...))
	if accepted > 0 {
		instruments.messagesAccepted.Add(ctx, int64(accepted), metric.WithAttributes(attributes...))
	}
	if rejected > 0 {
		instruments.messagesRejected.Add(ctx, int64(rejected), metric.WithAttributes(attributes...))
	}
	instruments.messageDuration.Record(ctx, boundedDuration(started).Seconds(), metric.WithAttributes(attributes...))
	finishSpan(span, result, attributes,
		attribute.Int("accepted_count", max(accepted, 0)),
		attribute.Int("rejected_count", max(rejected, 0)),
	)
}

// StartPipelineStage starts a consumer span after a validated event
// traceparent has been extracted.
func StartPipelineStage(ctx context.Context, stage string) (context.Context, trace.Span, time.Time) {
	ctx = nonNilContext(ctx)
	stage = closedLabel(stage, []string{"compliance", "quote", "billing", "routing"}, "invalid")
	started := time.Now()
	ctx, span := otel.Tracer(instrumentationScope).Start(ctx, "pipeline."+stage,
		trace.WithSpanKind(trace.SpanKindConsumer),
		trace.WithAttributes(
			attribute.String("messaging.system", "redpanda"),
			attribute.String("stage", stage),
		))
	return ctx, span, started
}

// RecordPipelineStage counts a segment only after the authoritative repository
// returns "applied". Replays and failed/dead-lettered work remain visible as
// event outcomes but cannot inflate throughput.
func RecordPipelineStage(ctx context.Context, span trace.Span, started time.Time, stage, result string, segments int) {
	ctx = nonNilContext(ctx)
	stage = closedLabel(stage, []string{"compliance", "quote", "billing", "routing"}, "invalid")
	result = closedLabel(result, []string{"applied", "replay", "dead_letter", "retryable", "poison", "invalid"}, "retryable")
	attributes := []attribute.KeyValue{attribute.String("stage", stage), attribute.String("result", result)}
	instruments := getBusinessMetrics()
	instruments.pipelineEvents.Add(ctx, 1, metric.WithAttributes(attributes...))
	if result == "applied" && segments > 0 {
		instruments.segmentsProcessed.Add(ctx, int64(segments), metric.WithAttributes(attribute.String("stage", stage)))
	}
	instruments.pipelineDuration.Record(ctx, boundedDuration(started).Seconds(), metric.WithAttributes(attributes...))
	finishSpan(span, result, attributes, attribute.Int("segments", max(segments, 0)))
}

// StartProviderSubmit starts a client span around exactly one external submit.
func StartProviderSubmit(ctx context.Context, providerID string) (context.Context, trace.Span, time.Time) {
	ctx = nonNilContext(ctx)
	providerID = providerLabel(providerID)
	started := time.Now()
	ctx, span := otel.Tracer(instrumentationScope).Start(ctx, "provider.submit",
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(
			attribute.String("provider_id", providerID),
			attribute.String("network.protocol.name", "sms"),
		))
	return ctx, span, started
}

// RecordProviderSubmit is called once per actual provider I/O, never for claim
// replays. Unknown outcomes increment the duplicate-risk series used by the P0
// runbook and alert.
func RecordProviderSubmit(ctx context.Context, span trace.Span, started time.Time, providerID, result string) {
	ctx = nonNilContext(ctx)
	providerID = providerLabel(providerID)
	result = closedLabel(result, []string{"accepted", "rejected", "retryable_failure", "unknown"}, "unknown")
	attributes := []attribute.KeyValue{
		attribute.String("provider_id", providerID),
		attribute.String("result", result),
	}
	instruments := getBusinessMetrics()
	instruments.providerSubmit.Add(ctx, 1, metric.WithAttributes(attributes...))
	if result == "unknown" {
		instruments.providerRisk.Add(ctx, 1, metric.WithAttributes(attribute.String("provider_id", providerID)))
	}
	instruments.providerDuration.Record(ctx, boundedDuration(started).Seconds(), metric.WithAttributes(attributes...))
	finishSpan(span, result, attributes)
}

// RecordDeadLetter counts a durable dead-letter outcome at the broker ingress
// boundary. Both dimensions are closed sets: callers cannot put tenant, event,
// schema, payload, or other unbounded values into telemetry.
func RecordDeadLetter(ctx context.Context, consumer, failureClass string) {
	ctx = nonNilContext(ctx)
	consumer = closedLabel(consumer, []string{"provider_dispatch"}, "other")
	failureClass = closedLabel(failureClass, []string{"unknown_schema_major"}, "other")
	getBusinessMetrics().deadLetterEvents.Add(ctx, 1, metric.WithAttributes(
		attribute.String("consumer", consumer),
		attribute.String("failure_class", failureClass),
	))
}

// RecordIntegrationRequest counts one admitted integration-gateway invocation
// outcome. Both dimensions are closed sets; tenant identity, operation paths,
// request identifiers, payloads, credentials, and raw error text are never
// accepted by this boundary.
func RecordIntegrationRequest(ctx context.Context, integration, result string) {
	ctx = nonNilContext(ctx)
	integration = closedLabel(integration, []string{
		"iys", "kep", "esign", "payment", "invoice", "registry",
	}, "other")
	result = closedLabel(result, []string{"success", "rejected", "failure"}, "failure")
	getBusinessMetrics().integrationCalls.Add(ctx, 1, metric.WithAttributes(
		attribute.String("integration", integration),
		attribute.String("result", result),
	))
}

func finishSpan(span trace.Span, result string, attributes []attribute.KeyValue, extra ...attribute.KeyValue) {
	if span == nil {
		return
	}
	span.SetAttributes(append(attributes, extra...)...)
	if result != "success" && result != "applied" && result != "replay" && result != "accepted" {
		span.SetStatus(codes.Error, result)
	}
	span.End()
}

func nonNilContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func boundedDuration(started time.Time) time.Duration {
	if started.IsZero() {
		return 0
	}
	value := time.Since(started)
	if value < 0 {
		return 0
	}
	return value
}

func closedLabel(value string, allowed []string, fallback string) string {
	for _, candidate := range allowed {
		if value == candidate {
			return value
		}
	}
	return fallback
}

func providerLabel(value string) string {
	if safeOperational(value, 64) {
		return value
	}
	return "other"
}
