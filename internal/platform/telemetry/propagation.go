package telemetry

import (
	"context"
	"errors"
	"log/slog"

	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

var ErrInvalidTraceParent = errors.New("telemetry: invalid traceparent")

// ContextWithTraceParent accepts only the fixed W3C version-00 representation
// used by the event envelope contract. Invalid or all-zero identifiers fail
// closed instead of silently creating an unrelated trace.
func ContextWithTraceParent(ctx context.Context, value *string) (context.Context, error) {
	if ctx == nil {
		return nil, ErrInvalidTraceParent
	}
	if value == nil {
		return ctx, nil
	}
	if len(*value) != 55 || (*value)[:3] != "00-" || (*value)[35] != '-' || (*value)[52] != '-' {
		return nil, ErrInvalidTraceParent
	}
	carrier := propagation.MapCarrier{"traceparent": *value}
	extracted := propagation.TraceContext{}.Extract(ctx, carrier)
	spanContext := trace.SpanContextFromContext(extracted)
	if !spanContext.IsValid() || !spanContext.IsRemote() {
		return nil, ErrInvalidTraceParent
	}
	return extracted, nil
}

// TraceParent returns a canonical W3C value for an event envelope or nil when
// no valid span exists. It never emits tracestate or baggage.
func TraceParent(ctx context.Context) *string {
	if ctx == nil || !trace.SpanContextFromContext(ctx).IsValid() {
		return nil
	}
	carrier := propagation.MapCarrier{}
	propagation.TraceContext{}.Inject(ctx, carrier)
	value := carrier.Get("traceparent")
	if value == "" {
		return nil
	}
	if _, err := ContextWithTraceParent(context.Background(), &value); err != nil {
		return nil
	}
	return &value
}

// Logger adds trace identifiers only when the slog call carries an active
// context. It does not copy baggage, request headers, or span attributes.
func Logger(logger *slog.Logger) *slog.Logger {
	if logger == nil {
		return nil
	}
	if _, wrapped := logger.Handler().(traceHandler); wrapped {
		return logger
	}
	return slog.New(traceHandler{next: logger.Handler()})
}

type traceHandler struct{ next slog.Handler }

func (handler traceHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return handler.next.Enabled(ctx, level)
}

func (handler traceHandler) Handle(ctx context.Context, record slog.Record) error {
	spanContext := trace.SpanContextFromContext(ctx)
	if spanContext.IsValid() {
		record.AddAttrs(
			slog.String("trace_id", spanContext.TraceID().String()),
			slog.String("span_id", spanContext.SpanID().String()),
		)
	}
	return handler.next.Handle(ctx, record)
}

func (handler traceHandler) WithAttrs(attributes []slog.Attr) slog.Handler {
	return traceHandler{next: handler.next.WithAttrs(attributes)}
}

func (handler traceHandler) WithGroup(name string) slog.Handler {
	return traceHandler{next: handler.next.WithGroup(name)}
}
