package telemetry

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

func TestRuntimeConfigurationFailsClosed(t *testing.T) {
	base := Config{
		ServiceName: "message-api", ServiceVersion: "2026.08.24", Environment: "production-primary",
		SiteID: "tr-primary-1", SiteRole: "primary", Endpoint: "https://otel.observability.svc:4318",
		TraceSampleRatio: 0.1, MetricExportInterval: 15 * time.Second, Production: true,
	}
	if err := validateConfig(base); err != nil {
		t.Fatal(err)
	}
	mutations := []func(*Config){
		func(candidate *Config) { candidate.Endpoint = "" },
		func(candidate *Config) { candidate.Endpoint = "http://otel.observability.svc:4318" },
		func(candidate *Config) { candidate.Endpoint = "https://user:password@otel.observability.svc:4318" },
		func(candidate *Config) { candidate.Endpoint = "https://otel.observability.svc:4318/v1/traces" },
		func(candidate *Config) { candidate.TraceSampleRatio = 1.01 },
		func(candidate *Config) { candidate.MetricExportInterval = 500 * time.Millisecond },
		func(candidate *Config) { candidate.SiteID = "unsafe site" },
	}
	for index, mutate := range mutations {
		candidate := base
		mutate(&candidate)
		if err := validateConfig(candidate); err == nil {
			t.Errorf("mutation %d was accepted", index)
		}
	}
	local := base
	local.Production = false
	local.Environment = "local"
	local.SiteID = "local-site"
	local.Endpoint = ""
	local.TraceSampleRatio = 1
	if runtime, err := New(context.Background(), local); err != nil || runtime == nil {
		t.Fatalf("disabled local runtime=%#v err=%v", runtime, err)
	}
}

func TestTraceParentValidationAndLogCorrelation(t *testing.T) {
	traceID, _ := trace.TraceIDFromHex("0123456789abcdef0123456789abcdef")
	spanID, _ := trace.SpanIDFromHex("0123456789abcdef")
	spanContext := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID: traceID, SpanID: spanID, TraceFlags: trace.FlagsSampled,
	})
	ctx := trace.ContextWithSpanContext(context.Background(), spanContext)
	value := TraceParent(ctx)
	if value == nil || *value != "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01" {
		t.Fatalf("traceparent=%v", value)
	}
	remote, err := ContextWithTraceParent(context.Background(), value)
	if err != nil || !trace.SpanContextFromContext(remote).IsRemote() {
		t.Fatalf("remote context=%v err=%v", trace.SpanContextFromContext(remote), err)
	}
	invalid := []string{
		"01-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
		"00-00000000000000000000000000000000-0123456789abcdef-01",
		"00-0123456789ABCDEF0123456789ABCDEF-0123456789abcdef-01",
	}
	for _, candidate := range invalid {
		if _, err := ContextWithTraceParent(context.Background(), &candidate); err == nil {
			t.Errorf("invalid traceparent accepted: %s", candidate)
		}
	}

	var output bytes.Buffer
	logger := Logger(Logger(slog.New(slog.NewJSONHandler(&output, nil))))
	logger.InfoContext(remote, "correlated event", "result", "safe")
	text := output.String()
	if !strings.Contains(text, `"trace_id":"0123456789abcdef0123456789abcdef"`) ||
		!strings.Contains(text, `"span_id":"0123456789abcdef"`) ||
		strings.Count(text, `"trace_id":`) != 1 || strings.Count(text, `"span_id":`) != 1 {
		t.Fatalf("missing correlation fields: %s", text)
	}
}

func TestRuntimeExportsToStandardOTLPPaths(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "http://ambient.invalid/wrong-traces")
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "http://ambient.invalid/wrong-metrics")
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "x-ambient-secret=must-not-be-sent")
	var mu sync.Mutex
	requests := make(map[string]int)
	var protocolErrors []string
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = io.Copy(io.Discard, request.Body)
		_ = request.Body.Close()
		mu.Lock()
		requests[request.URL.Path]++
		if request.Header.Get("Content-Type") != "application/x-protobuf" {
			protocolErrors = append(protocolErrors, "content-type="+request.Header.Get("Content-Type"))
		}
		if request.Header.Get("Content-Encoding") != "gzip" {
			protocolErrors = append(protocolErrors, "content-encoding="+request.Header.Get("Content-Encoding"))
		}
		if request.Header.Get("X-Ambient-Secret") != "" {
			protocolErrors = append(protocolErrors, "ambient exporter header was not cleared")
		}
		mu.Unlock()
		writer.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	runtime, err := New(context.Background(), Config{
		ServiceName: "message-api", ServiceVersion: "2026.08.24", Environment: "local",
		SiteID: "local-site", SiteRole: "primary", Endpoint: server.URL,
		TraceSampleRatio: 1, MetricExportInterval: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, span := otel.Tracer(instrumentationScope).Start(context.Background(), "otlp.contract")
	span.End()
	shutdownContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := runtime.Shutdown(shutdownContext); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	if requests["/v1/traces"] < 1 || requests["/v1/metrics"] < 1 {
		t.Fatalf("OTLP requests=%v", requests)
	}
	if len(requests) != 2 || len(protocolErrors) != 0 {
		t.Fatalf("unexpected OTLP protocol requests=%v errors=%v", requests, protocolErrors)
	}
}

func TestHTTPAndBusinessSignalsAreBoundedAndRecorded(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	meterProvider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	spans := &spanSink{}
	traceProvider := sdktrace.NewTracerProvider(
		sdktrace.WithSyncer(spans),
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
	)
	otel.SetMeterProvider(meterProvider)
	otel.SetTracerProvider(traceProvider)
	otel.SetTextMapPropagator(propagation.TraceContext{})
	t.Cleanup(func() {
		_ = meterProvider.Shutdown(context.Background())
		_ = traceProvider.Shutdown(context.Background())
	})

	const sensitive = "905551112233-secret-token"
	var logs bytes.Buffer
	logger := Logger(slog.New(slog.NewJSONHandler(&logs, nil)))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/items/{item_id}", func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	})
	handler, err := HTTPHandler("message-api", logger, mux)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "http://sms.local/v1/items/"+sensitive+"?token="+sensitive, nil)
	request.Header.Set("Authorization", "Bearer "+sensitive)
	request.Header.Set("traceparent", "00-11111111111111111111111111111111-2222222222222222-01")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("status=%d", response.Code)
	}

	ctx, span, started := StartMessageAcceptance(context.Background(), "rest")
	RecordMessageAcceptance(ctx, span, started, "rest", 2, 1, false, "success")
	ctx, span, started = StartPipelineStage(context.Background(), "routing")
	RecordPipelineStage(ctx, span, started, "routing", "applied", 2)
	ctx, span, started = StartProviderSubmit(context.Background(), "provider-a")
	RecordProviderSubmit(ctx, span, started, "provider-a", "unknown")
	RecordDeadLetter(context.Background(), "provider_dispatch", "unknown_schema_major")
	RecordDeadLetter(context.Background(), sensitive, sensitive)
	RecordIntegrationRequest(context.Background(), "iys", "failure")
	RecordIntegrationRequest(context.Background(), "kep", "success")
	RecordIntegrationRequest(context.Background(), sensitive, sensitive)
	readiness, err := NewReadiness("message-api")
	if err != nil {
		t.Fatal(err)
	}
	readiness.Set(context.Background(), true)
	readiness.Set(context.Background(), true)

	probe := httptest.NewRequest(http.MethodGet, "http://sms.local/health/ready", nil)
	probeResponse := httptest.NewRecorder()
	handler.ServeHTTP(probeResponse, probe)

	var collected metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &collected); err != nil {
		t.Fatal(err)
	}
	metrics := metricMap(collected)
	for _, name := range []string{
		"sms.http.requests", "sms.http.request.duration", "sms.message.acceptance",
		"sms.messages.accepted", "sms.messages.rejected", "sms.segments.processed",
		"sms.pipeline.events", "sms.provider.submit", "sms.provider.duplicate_risk",
		"sms.event.dead_letter", "sms.integration.requests", "sms.service.ready",
	} {
		if _, found := metrics[name]; !found {
			t.Errorf("metric %s was not recorded", name)
		}
	}
	httpSum, ok := metrics["sms.http.requests"].Data.(metricdata.Sum[int64])
	if !ok || len(httpSum.DataPoints) != 1 || httpSum.DataPoints[0].Value != 1 {
		t.Fatalf("HTTP request metric=%#v", metrics["sms.http.requests"].Data)
	}
	route, found := httpSum.DataPoints[0].Attributes.Value(attribute.Key("http.route"))
	if !found || route.AsString() != "/v1/items/{item_id}" {
		t.Fatalf("route attribute=%v found=%t", route, found)
	}
	segmentSum := metrics["sms.segments.processed"].Data.(metricdata.Sum[int64])
	if len(segmentSum.DataPoints) != 1 || segmentSum.DataPoints[0].Value != 2 {
		t.Fatalf("segment metric=%#v", segmentSum)
	}
	riskSum := metrics["sms.provider.duplicate_risk"].Data.(metricdata.Sum[int64])
	if len(riskSum.DataPoints) != 1 || riskSum.DataPoints[0].Value != 1 {
		t.Fatalf("provider risk metric=%#v", riskSum)
	}
	deadLetterSum := metrics["sms.event.dead_letter"].Data.(metricdata.Sum[int64])
	if len(deadLetterSum.DataPoints) != 2 {
		t.Fatalf("dead-letter metric=%#v", deadLetterSum)
	}
	seenKnown, seenFallback := false, false
	for _, point := range deadLetterSum.DataPoints {
		if point.Value != 1 || point.Attributes.Len() != 2 {
			t.Fatalf("unbounded dead-letter point=%#v", point)
		}
		consumer, consumerFound := point.Attributes.Value(attribute.Key("consumer"))
		failureClass, failureFound := point.Attributes.Value(attribute.Key("failure_class"))
		if !consumerFound || !failureFound || strings.Contains(consumer.AsString(), sensitive) ||
			strings.Contains(failureClass.AsString(), sensitive) {
			t.Fatalf("unsafe dead-letter attributes=%#v", point.Attributes.ToSlice())
		}
		switch {
		case consumer.AsString() == "provider_dispatch" && failureClass.AsString() == "unknown_schema_major":
			seenKnown = true
		case consumer.AsString() == "other" && failureClass.AsString() == "other":
			seenFallback = true
		default:
			t.Fatalf("unexpected dead-letter attributes=%#v", point.Attributes.ToSlice())
		}
	}
	if !seenKnown || !seenFallback {
		t.Fatalf("dead-letter bounded labels known=%t fallback=%t", seenKnown, seenFallback)
	}
	integrationSum, ok := metrics["sms.integration.requests"].Data.(metricdata.Sum[int64])
	if !ok || len(integrationSum.DataPoints) != 3 {
		t.Fatalf("integration request metric=%#v", metrics["sms.integration.requests"].Data)
	}
	seenIntegrations := map[string]bool{}
	for _, point := range integrationSum.DataPoints {
		if point.Value != 1 || point.Attributes.Len() != 2 {
			t.Fatalf("unbounded integration point=%#v", point)
		}
		integration, integrationFound := point.Attributes.Value(attribute.Key("integration"))
		result, resultFound := point.Attributes.Value(attribute.Key("result"))
		if !integrationFound || !resultFound || strings.Contains(integration.AsString(), sensitive) ||
			strings.Contains(result.AsString(), sensitive) {
			t.Fatalf("unsafe integration attributes=%#v", point.Attributes.ToSlice())
		}
		key := integration.AsString() + "/" + result.AsString()
		switch key {
		case "iys/failure", "kep/success", "other/failure":
			seenIntegrations[key] = true
		default:
			t.Fatalf("unexpected integration attributes=%#v", point.Attributes.ToSlice())
		}
	}
	for _, key := range []string{"iys/failure", "kep/success", "other/failure"} {
		if !seenIntegrations[key] {
			t.Fatalf("missing bounded integration point %s: %#v", key, seenIntegrations)
		}
	}
	readySum := metrics["sms.service.ready"].Data.(metricdata.Sum[int64])
	if readySum.IsMonotonic || len(readySum.DataPoints) != 1 || readySum.DataPoints[0].Value != 1 {
		t.Fatalf("readiness metric=%#v", readySum)
	}

	logOutput := logs.String()
	if !strings.Contains(logOutput, `"route":"/v1/items/{item_id}"`) ||
		!strings.Contains(logOutput, `"trace_id":`) || strings.Contains(logOutput, sensitive) {
		t.Fatalf("unsafe or incomplete access log: %s", logOutput)
	}
	for _, recorded := range spans.snapshot() {
		if strings.HasPrefix(recorded.Name(), "GET ") && recorded.Name() != "GET /v1/items/{item_id}" {
			t.Fatalf("unsafe HTTP span name: %s", recorded.Name())
		}
		for _, current := range recorded.Attributes() {
			if strings.Contains(current.Value.Emit(), sensitive) {
				t.Fatalf("sensitive value reached span %s", recorded.Name())
			}
		}
	}
}

type spanSink struct {
	mu    sync.Mutex
	spans []sdktrace.ReadOnlySpan
}

func (sink *spanSink) ExportSpans(_ context.Context, spans []sdktrace.ReadOnlySpan) error {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	sink.spans = append(sink.spans, spans...)
	return nil
}

func (*spanSink) Shutdown(context.Context) error { return nil }

func (sink *spanSink) snapshot() []sdktrace.ReadOnlySpan {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	return append([]sdktrace.ReadOnlySpan(nil), sink.spans...)
}

func metricMap(resources metricdata.ResourceMetrics) map[string]metricdata.Metrics {
	result := make(map[string]metricdata.Metrics)
	for _, scope := range resources.ScopeMetrics {
		for _, current := range scope.Metrics {
			result[current.Name] = current
		}
	}
	return result
}
