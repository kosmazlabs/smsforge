package telemetry

import (
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

// HTTPHandler instruments one shared application listener. Probe endpoints are
// deliberately excluded so availability and latency SLOs describe user/API
// traffic rather than Kubernetes or Compose health polling.
func HTTPHandler(service string, logger *slog.Logger, next http.Handler) (http.Handler, error) {
	if !safeOperational(service, 64) || logger == nil || next == nil {
		return nil, ErrInvalidConfig
	}
	meter := otel.Meter(instrumentationScope)
	requests, err := meter.Int64Counter("sms.http.requests",
		metric.WithDescription("Completed application HTTP requests"),
	)
	if err != nil {
		return nil, errorsJoinInstrument(err)
	}
	duration, err := meter.Float64Histogram("sms.http.request.duration",
		metric.WithDescription("Application HTTP request duration"),
		metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 15),
	)
	if err != nil {
		return nil, errorsJoinInstrument(err)
	}

	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if probePath(request.URL.Path) {
			next.ServeHTTP(writer, request)
			return
		}
		method := methodLabel(request.Method)
		parent := propagation.TraceContext{}.Extract(request.Context(), propagation.HeaderCarrier(request.Header))
		ctx, span := otel.Tracer(instrumentationScope).Start(parent, "HTTP "+method,
			trace.WithSpanKind(trace.SpanKindServer),
			trace.WithAttributes(attribute.String("http.request.method", method)),
		)
		request = request.WithContext(ctx)
		started := time.Now()
		statusWriter := &responseStatusWriter{ResponseWriter: writer, status: http.StatusOK}
		completed := false
		defer func() {
			if !completed {
				statusWriter.status = http.StatusInternalServerError
			}
			elapsed := time.Since(started)
			if elapsed < 0 {
				elapsed = 0
			}
			route := routeLabel(request.Pattern)
			statusClass := fmt.Sprintf("%dxx", statusWriter.status/100)
			if statusWriter.status < 100 || statusWriter.status > 599 {
				statusClass = "other"
			}
			attributes := []attribute.KeyValue{
				attribute.String("http.request.method", method),
				attribute.String("http.route", route),
				attribute.String("status_class", statusClass),
			}
			requests.Add(request.Context(), 1, metric.WithAttributes(attributes...))
			duration.Record(request.Context(), elapsed.Seconds(), metric.WithAttributes(attributes...))
			span.SetName(method + " " + route)
			span.SetAttributes(
				attribute.String("http.route", route),
				attribute.Int("http.response.status_code", statusWriter.status),
				attribute.String("status_class", statusClass),
			)
			if statusWriter.status >= 500 {
				span.SetStatus(codes.Error, statusClass)
			}
			logger.InfoContext(request.Context(), "http request completed",
				"service", service,
				"method", method,
				"route", route,
				"status", statusWriter.status,
				"duration_ms", elapsed.Milliseconds(),
			)
			span.End()
		}()
		next.ServeHTTP(statusWriter, request)
		completed = true
	}), nil
}

type responseStatusWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (writer *responseStatusWriter) WriteHeader(status int) {
	if writer.wroteHeader {
		return
	}
	writer.status = status
	writer.wroteHeader = true
	writer.ResponseWriter.WriteHeader(status)
}

func (writer *responseStatusWriter) Write(body []byte) (int, error) {
	if !writer.wroteHeader {
		writer.WriteHeader(http.StatusOK)
	}
	return writer.ResponseWriter.Write(body)
}

// Unwrap preserves optional ResponseController operations (flush, hijack,
// deadlines) without having to guess which interfaces the real writer owns.
func (writer *responseStatusWriter) Unwrap() http.ResponseWriter { return writer.ResponseWriter }

func probePath(path string) bool {
	return path == "/health/live" || path == "/health/ready"
}

func methodLabel(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodConnect, http.MethodOptions, http.MethodTrace:
		return method
	default:
		return "OTHER"
	}
}

func routeLabel(pattern string) string {
	parts := strings.Fields(pattern)
	if len(parts) == 2 && methodLabel(parts[0]) != "OTHER" {
		pattern = parts[1]
	}
	if len(pattern) < 1 || len(pattern) > 128 || strings.ContainsAny(pattern, "\r\n\t?") {
		return "unmatched"
	}
	for _, character := range pattern {
		if !((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune(" /._{}*:-", character)) {
			return "unmatched"
		}
	}
	return pattern
}

func errorsJoinInstrument(err error) error {
	return fmt.Errorf("%w: metric instrument: %v", ErrSetupFailed, err)
}
