// Package app implements the common, fail-fast process lifecycle.
package app

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/buildinfo"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/platform/health"
	"github.com/kosmazlabs/smsforge/internal/platform/service"
	"github.com/kosmazlabs/smsforge/internal/platform/telemetry"
)

var ErrRuntimeIntegrityUnavailable = errors.New("runtime integrity evidence unavailable")

var (
	ErrInvalidDependencies   = errors.New("invalid application dependencies")
	ErrDependencyUnavailable = errors.New("application dependency unavailable")
	ErrHTTPServerStopped     = errors.New("HTTP server stopped unexpectedly")
	ErrWorkloadStopped       = errors.New("application workload stopped unexpectedly")
	ErrShutdownTimeout       = errors.New("application shutdown timed out")
)

// RuntimeIntegritySource reads authoritative migration and RLS evidence from
// the connected database. Environment variables are not an acceptable source.
type RuntimeIntegritySource interface {
	Current(context.Context) (config.RuntimeIntegrity, error)
}

// Workload is the long-running, cancellation-aware process owned by a worker
// deployment. Run must return after ctx is cancelled. Returning while the
// process is otherwise healthy is treated as a fatal error.
type Workload interface {
	Run(context.Context) error
}

type WorkloadFunc func(context.Context) error

func (function WorkloadFunc) Run(ctx context.Context) error {
	return function(ctx)
}

type Dependencies struct {
	RuntimeIntegrity RuntimeIntegritySource
	Handler          http.Handler
	Workload         Workload
	Ready            func(context.Context) error
	Close            func(context.Context) error
}

// Builder constructs the service-specific dependency graph after typed config
// validation and before any listener or workload is started. Resources returned
// in Dependencies.Close are released exactly once by MainWithBuilder.
type Builder func(context.Context, config.Config, *slog.Logger) (Dependencies, error)

// Main loads and validates configuration before opening a listener. It returns
// a process exit code so command packages remain tiny and uniform.
func Main(descriptor service.Descriptor) int {
	return main(descriptor, nil)
}

// MainWithBuilder is the production entry point for a composed service. Main
// remains available for local health-only diagnostics, but a production process
// still fails closed without an authoritative RuntimeIntegrity source.
func MainWithBuilder(descriptor service.Descriptor, builder Builder) int {
	if builder == nil {
		return 1
	}
	return main(descriptor, builder)
}

func main(descriptor service.Descriptor, builder Builder) int {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	info := buildinfo.Current(descriptor.Name)

	loaded, err := config.Load(descriptor)
	if err != nil {
		logger.Error("startup configuration rejected", "service", info.Service, "version", info.Version, "error", err)
		return 1
	}
	telemetryRuntime, err := telemetry.New(context.Background(), telemetry.Config{
		ServiceName:          info.Service,
		ServiceVersion:       info.Version,
		Environment:          loaded.Environment,
		SiteID:               loaded.SiteID,
		SiteRole:             loaded.SiteRole,
		ImageDigest:          loaded.RunningImageDigest,
		MigrationVersion:     loaded.ExpectedMigrationVersion,
		Endpoint:             loaded.TelemetryEndpoint,
		TraceSampleRatio:     loaded.TelemetryTraceSampleRatio,
		MetricExportInterval: loaded.TelemetryMetricExportInterval,
		Production:           loaded.IsProduction(),
	})
	if err != nil {
		logger.Error("telemetry initialization failed", "service", info.Service, "version", info.Version, "error", err)
		return 1
	}
	logger = telemetry.Logger(logger)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	dependencies := Dependencies{}
	if builder != nil {
		dependencies, err = builder(ctx, loaded, logger)
		if err != nil {
			logger.Error("service dependency construction failed", "service", info.Service, "version", info.Version, "error", err)
			_ = shutdownTelemetry(loaded.ShutdownTimeout, telemetryRuntime)
			return 1
		}
	}
	runErr := RunWithDependencies(ctx, loaded, info, logger, dependencies)
	closeErr := closeDependencies(loaded.ShutdownTimeout, dependencies.Close)
	serviceErr := errors.Join(runErr, closeErr)
	if serviceErr != nil {
		logger.Error("service stopped with error", "service", info.Service, "version", info.Version, "error", serviceErr)
	}
	telemetryErr := shutdownTelemetry(loaded.ShutdownTimeout, telemetryRuntime)
	if telemetryErr != nil {
		logger.Error("telemetry shutdown failed", "service", info.Service, "version", info.Version, "error", telemetryErr)
	}
	if errors.Join(serviceErr, telemetryErr) != nil {
		return 1
	}
	return 0
}

// Run serves health endpoints until ctx is cancelled or the HTTP server fails.
// Config must already be valid, but is revalidated defensively for direct use.
func Run(ctx context.Context, loaded config.Config, info buildinfo.Info, logger *slog.Logger) error {
	return RunWithDependencies(ctx, loaded, info, logger, Dependencies{})
}

// RunWithDependencies validates production dependency evidence before opening
// a listener. The default Run remains convenient for local/CI but deliberately
// cannot mark a production process ready without an authoritative source.
func RunWithDependencies(
	ctx context.Context,
	loaded config.Config,
	info buildinfo.Info,
	logger *slog.Logger,
	dependencies Dependencies,
) error {
	if ctx == nil {
		return ErrInvalidDependencies
	}
	if err := loaded.Validate(); err != nil {
		return err
	}
	if err := verifyRuntimeIntegrity(ctx, loaded, dependencies.RuntimeIntegrity); err != nil {
		return err
	}
	if dependencies.Ready != nil {
		if err := dependencies.Ready(ctx); err != nil {
			return errors.Join(ErrDependencyUnavailable, err)
		}
	}
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(os.Stdout, nil))
	}
	logger = telemetry.Logger(logger)
	readiness, err := telemetry.NewReadiness(info.Service)
	if err != nil {
		return err
	}

	probe := health.New(info)
	if dependencies.Ready != nil {
		readinessCheck := func(ctx context.Context) error {
			err := dependencies.Ready(ctx)
			readiness.Set(ctx, err == nil)
			return err
		}
		if !probe.SetReadinessCheck(readinessCheck, 7*time.Second) {
			return ErrInvalidDependencies
		}
	}
	mux := http.NewServeMux()
	probe.Register(mux)
	if dependencies.Handler != nil {
		mux.Handle("/", dependencies.Handler)
	}
	instrumentedHandler, err := telemetry.HTTPHandler(info.Service, logger, mux)
	if err != nil {
		return err
	}
	server := &http.Server{
		Handler:           instrumentedHandler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	listener, err := net.Listen("tcp", loaded.HTTPAddress)
	if err != nil {
		return err
	}
	defer listener.Close()

	runContext, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	serveErrors := make(chan error, 1)
	go func() {
		serveErrors <- server.Serve(listener)
	}()
	var workloadErrors chan error
	if dependencies.Workload != nil {
		workloadErrors = make(chan error, 1)
		go func() {
			workloadErrors <- dependencies.Workload.Run(runContext)
		}()
	}

	probe.SetReady(true)
	readiness.Set(ctx, true)
	logger.Info("service ready",
		"service", info.Service,
		"version", info.Version,
		"environment", loaded.Environment,
		"site_id", loaded.SiteID,
		"site_role", loaded.SiteRole,
		"worker_mode", loaded.WorkerMode,
	)

	var terminalErr error
	serverFinished := false
	workloadFinished := false
	select {
	case err := <-serveErrors:
		serverFinished = true
		if err == nil || errors.Is(err, http.ErrServerClosed) {
			if ctx.Err() == nil {
				terminalErr = ErrHTTPServerStopped
			}
		} else {
			terminalErr = err
		}
	case err := <-workloadErrors:
		workloadFinished = true
		if err == nil {
			if ctx.Err() == nil {
				terminalErr = ErrWorkloadStopped
			}
		} else if ctx.Err() == nil ||
			(!errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)) {
			terminalErr = err
		}
	case <-ctx.Done():
	}

	probe.SetReady(false)
	readiness.Set(context.Background(), false)
	cancelRun()
	shutdownContext, cancelShutdown := context.WithTimeout(context.Background(), loaded.ShutdownTimeout)
	defer cancelShutdown()
	shutdownErr := stopHTTPServer(shutdownContext, server, serveErrors, serverFinished)
	if dependencies.Workload != nil && !workloadFinished {
		select {
		case err := <-workloadErrors:
			if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
				shutdownErr = errors.Join(shutdownErr, err)
			}
		case <-shutdownContext.Done():
			shutdownErr = errors.Join(shutdownErr, ErrShutdownTimeout)
		}
	}
	return errors.Join(terminalErr, shutdownErr)
}

func shutdownTelemetry(timeout time.Duration, runtime *telemetry.Runtime) error {
	if runtime == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return runtime.Shutdown(ctx)
}

func stopHTTPServer(
	ctx context.Context,
	server *http.Server,
	serveErrors <-chan error,
	serverFinished bool,
) error {
	if serverFinished {
		return nil
	}
	shutdownErr := server.Shutdown(ctx)
	if shutdownErr != nil {
		_ = server.Close()
	}
	select {
	case err := <-serveErrors:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			shutdownErr = errors.Join(shutdownErr, err)
		}
	case <-ctx.Done():
		shutdownErr = errors.Join(shutdownErr, ErrShutdownTimeout)
	}
	return shutdownErr
}

func closeDependencies(timeout time.Duration, close func(context.Context) error) error {
	if close == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- close(ctx) }()
	select {
	case err := <-result:
		return err
	case <-ctx.Done():
		return ErrShutdownTimeout
	}
}

func verifyRuntimeIntegrity(
	ctx context.Context,
	loaded config.Config,
	source RuntimeIntegritySource,
) error {
	if !loaded.IsProduction() {
		return nil
	}
	if ctx == nil || source == nil {
		return ErrRuntimeIntegrityUnavailable
	}
	actual, err := source.Current(ctx)
	if err != nil {
		return ErrRuntimeIntegrityUnavailable
	}
	return loaded.ValidateRuntimeIntegrity(actual)
}
