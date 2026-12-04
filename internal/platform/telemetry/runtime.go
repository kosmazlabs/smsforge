// Package telemetry owns the platform's bounded, PII-safe OpenTelemetry
// boundary. Application packages record operational facts only; message
// content, destinations, tenant identifiers, secrets, request URLs, and raw
// integration errors are never accepted as metric or span attributes.
package telemetry

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net/url"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

const (
	instrumentationScope = "github.com/kosmazlabs/smsforge/internal/platform/telemetry"
	exporterTimeout      = 5 * time.Second
)

var (
	ErrInvalidConfig = errors.New("telemetry: invalid configuration")
	ErrSetupFailed   = errors.New("telemetry: setup failed")
)

// Config is intentionally smaller than the process configuration. Every
// value becomes either exporter policy or bounded resource metadata.
type Config struct {
	ServiceName          string
	ServiceVersion       string
	Environment          string
	SiteID               string
	SiteRole             string
	ImageDigest          string
	MigrationVersion     string
	Endpoint             string
	TraceSampleRatio     float64
	MetricExportInterval time.Duration
	Production           bool
}

// Runtime owns both providers and flushes them during process shutdown. An
// empty local endpoint returns a disabled runtime; production validation never
// permits that state.
type Runtime struct {
	traces  *sdktrace.TracerProvider
	metrics *sdkmetric.MeterProvider
}

// New installs one OTLP/HTTP protobuf trace and metric pipeline. The endpoint
// is a base URL; the exporters append /v1/traces and /v1/metrics. Production
// endpoints require HTTPS and system-root certificate verification.
func New(ctx context.Context, config Config) (*Runtime, error) {
	if ctx == nil || validateConfig(config) != nil {
		return nil, ErrInvalidConfig
	}
	if config.Endpoint == "" {
		return &Runtime{}, nil
	}

	resources, err := resource.New(ctx, resource.WithAttributes(
		attribute.String("service.name", config.ServiceName),
		// The stable service label is retained for the provisioned Prometheus
		// dashboards after resource-to-telemetry conversion.
		attribute.String("service", config.ServiceName),
		attribute.String("service.version", config.ServiceVersion),
		attribute.String("deployment.environment.name", config.Environment),
		attribute.String("site_id", config.SiteID),
		attribute.String("site_role", config.SiteRole),
	))
	if err != nil {
		return nil, errors.Join(ErrSetupFailed, err)
	}
	parsedEndpoint, _ := url.Parse(config.Endpoint) // validateConfig already proved this is a canonical base URL.
	traceOptions := []otlptracehttp.Option{
		otlptracehttp.WithEndpoint(parsedEndpoint.Host),
		otlptracehttp.WithURLPath("/v1/traces"),
		otlptracehttp.WithHeaders(map[string]string{}),
		otlptracehttp.WithCompression(otlptracehttp.GzipCompression),
		otlptracehttp.WithTimeout(exporterTimeout),
	}
	metricOptions := []otlpmetrichttp.Option{
		otlpmetrichttp.WithEndpoint(parsedEndpoint.Host),
		otlpmetrichttp.WithURLPath("/v1/metrics"),
		otlpmetrichttp.WithHeaders(map[string]string{}),
		otlpmetrichttp.WithCompression(otlpmetrichttp.GzipCompression),
		otlpmetrichttp.WithTimeout(exporterTimeout),
	}
	if parsedEndpoint.Scheme == "https" {
		tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12} // #nosec G402 -- verified system roots; TLS 1.2 is the compatibility floor.
		traceOptions = append(traceOptions, otlptracehttp.WithTLSClientConfig(tlsConfig))
		metricOptions = append(metricOptions, otlpmetrichttp.WithTLSClientConfig(tlsConfig))
	} else {
		// Plain HTTP is accepted only for local/CI collector networks.
		traceOptions = append(traceOptions, otlptracehttp.WithInsecure())
		metricOptions = append(metricOptions, otlpmetrichttp.WithInsecure())
	}

	traceExporter, err := otlptracehttp.New(ctx, traceOptions...)
	if err != nil {
		return nil, errors.Join(ErrSetupFailed, err)
	}
	traceProvider := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(traceExporter,
			sdktrace.WithBatchTimeout(5*time.Second),
			sdktrace.WithExportTimeout(exporterTimeout),
			sdktrace.WithMaxQueueSize(2048),
			sdktrace.WithMaxExportBatchSize(512),
		),
		sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.TraceIDRatioBased(config.TraceSampleRatio))),
		sdktrace.WithResource(resources),
	)

	metricExporter, err := otlpmetrichttp.New(ctx, metricOptions...)
	if err != nil {
		_ = traceProvider.Shutdown(context.WithoutCancel(ctx))
		return nil, errors.Join(ErrSetupFailed, err)
	}
	metricReader := sdkmetric.NewPeriodicReader(metricExporter,
		sdkmetric.WithInterval(config.MetricExportInterval),
		sdkmetric.WithTimeout(exporterTimeout),
	)
	metricProvider := sdkmetric.NewMeterProvider(
		sdkmetric.WithReader(metricReader),
		sdkmetric.WithResource(resources),
	)

	if err := registerBuildInfo(metricProvider, config); err != nil {
		_ = metricProvider.Shutdown(context.WithoutCancel(ctx))
		_ = traceProvider.Shutdown(context.WithoutCancel(ctx))
		return nil, errors.Join(ErrSetupFailed, err)
	}

	otel.SetTextMapPropagator(propagation.TraceContext{})
	otel.SetTracerProvider(traceProvider)
	otel.SetMeterProvider(metricProvider)
	return &Runtime{traces: traceProvider, metrics: metricProvider}, nil
}

// Shutdown performs the final bounded metric and trace flush. Callers should
// invoke it after their last structured lifecycle log.
func (runtime *Runtime) Shutdown(ctx context.Context) error {
	if runtime == nil || ctx == nil {
		return nil
	}
	var metricErr, traceErr error
	if runtime.metrics != nil {
		metricErr = runtime.metrics.Shutdown(ctx)
	}
	if runtime.traces != nil {
		traceErr = runtime.traces.Shutdown(ctx)
	}
	return errors.Join(metricErr, traceErr)
}

func registerBuildInfo(provider *sdkmetric.MeterProvider, config Config) error {
	meter := provider.Meter(instrumentationScope)
	gauge, err := meter.Int64ObservableGauge("sms.build.info",
		metric.WithDescription("Immutable application release identity"),
	)
	if err != nil {
		return err
	}
	imageDigest := fallbackOperational(config.ImageDigest, "unknown")
	migrationVersion := fallbackOperational(config.MigrationVersion, "unknown")
	_, err = meter.RegisterCallback(func(_ context.Context, observer metric.Observer) error {
		observer.ObserveInt64(gauge, 1, metric.WithAttributes(
			attribute.String("service", config.ServiceName),
			attribute.String("version", config.ServiceVersion),
			attribute.String("image_digest", imageDigest),
			attribute.String("migration_version", migrationVersion),
		))
		return nil
	}, gauge)
	return err
}

func validateConfig(config Config) error {
	if !safeOperational(config.ServiceName, 64) || !safeOperational(config.ServiceVersion, 128) ||
		!safeOperational(config.Environment, 64) || !safeOperational(config.SiteID, 128) ||
		!safeOperational(config.SiteRole, 32) || math.IsNaN(config.TraceSampleRatio) ||
		math.IsInf(config.TraceSampleRatio, 0) || config.TraceSampleRatio < 0 ||
		config.TraceSampleRatio > 1 || config.MetricExportInterval < time.Second ||
		config.MetricExportInterval > 5*time.Minute {
		return ErrInvalidConfig
	}
	if config.Endpoint == "" {
		if config.Production {
			return ErrInvalidConfig
		}
		return nil
	}
	parsed, err := url.Parse(config.Endpoint)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" ||
		parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") ||
		(parsed.Scheme != "http" && parsed.Scheme != "https") ||
		(config.Production && parsed.Scheme != "https") {
		return ErrInvalidConfig
	}
	return nil
}

func safeOperational(value string, maximum int) bool {
	if len(value) < 1 || len(value) > maximum || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if !((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("._+:-", character)) {
			return false
		}
	}
	return true
}

func fallbackOperational(value, fallback string) string {
	if safeOperational(value, 128) {
		return value
	}
	return fallback
}

func (config Config) String() string {
	return fmt.Sprintf("telemetry{service=%s enabled=%t production=%t}",
		fallbackOperational(config.ServiceName, "unknown"), config.Endpoint != "", config.Production)
}
