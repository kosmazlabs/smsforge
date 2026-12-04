package telemetry

import (
	"context"
	"sync/atomic"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Readiness records the process readiness bit observed by health probes. The
// up/down counter is a real state transition signal: repeated probes do not
// inflate it, and graceful shutdown records the transition back to zero.
type Readiness struct {
	ready   atomic.Bool
	counter metric.Int64UpDownCounter
	service attribute.KeyValue
}

func NewReadiness(service string) (*Readiness, error) {
	if !safeOperational(service, 64) {
		return nil, ErrInvalidConfig
	}
	counter, err := otel.Meter(instrumentationScope).Int64UpDownCounter("sms.service.ready",
		metric.WithDescription("Process readiness observed by the application health boundary"),
	)
	if err != nil {
		return nil, errorsJoinInstrument(err)
	}
	return &Readiness{counter: counter, service: attribute.String("service", service)}, nil
}

func (readiness *Readiness) Set(ctx context.Context, ready bool) {
	if readiness == nil || readiness.counter == nil {
		return
	}
	previous := readiness.ready.Swap(ready)
	if previous == ready {
		return
	}
	delta := int64(-1)
	if ready {
		delta = 1
	}
	readiness.counter.Add(nonNilContext(ctx), delta, metric.WithAttributes(readiness.service))
}
