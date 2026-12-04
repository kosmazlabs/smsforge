package pipelineworker

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/kosmazlabs/smsforge/internal/objectstore"
	"github.com/kosmazlabs/smsforge/internal/objectstore/clamav"
	objectpostgres "github.com/kosmazlabs/smsforge/internal/objectstore/postgres"
	"github.com/kosmazlabs/smsforge/internal/objectstore/s3"
	"github.com/kosmazlabs/smsforge/internal/platform/app"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
	"github.com/kosmazlabs/smsforge/internal/platform/service"
)

var ErrStorageSecurityPorts = errors.New("pipeline worker: storage security ports unavailable")

const storageDatabaseRole = "svc_compliance"

// StoragePorts is the production injection seam for secret-backed S3 and
// ClamAV transports. Production requires all three ports, including a live
// readiness probe. The command's empty Ports intentionally fails readiness.
type StoragePorts struct {
	Client    *s3.Client
	Scanner   objectstore.MalwareScanner
	Readiness readinessPort
}

func buildStorageCompliance(
	ctx context.Context,
	loaded config.Config,
	ports StoragePorts,
) (app.Dependencies, error) {
	if err := validateStorageWorker(loaded); err != nil {
		return app.Dependencies{}, err
	}
	client, scanner, ready := ports.Client, ports.Scanner, ports.Readiness
	productionComplete := client != nil && scanner != nil && ready != nil
	ownedClient := false
	if !loaded.IsProduction() && (client == nil || scanner == nil || ready == nil) {
		var err error
		client, scanner, ready, err = localStoragePorts(loaded, os.LookupEnv)
		if err != nil {
			return app.Dependencies{}, ErrStorageSecurityPorts
		}
		ownedClient = true
	}
	if scanner == nil {
		scanner = unavailableScanner{}
	}

	pool, err := platformpostgres.Open(ctx, platformpostgres.Config{
		ConnectionString: loaded.DatabaseURL,
		ApplicationName:  "pipeline-worker-compliance-storage",
		DeploymentID:     loaded.DeploymentID,
		RequiredRole:     storageDatabaseRole,
		Production:       loaded.IsProduction(),
		MinConnections:   1,
		MaxConnections:   5,
		ConnectTimeout:   5 * time.Second,
		StatementTimeout: 3 * time.Minute,
	})
	if err != nil {
		if ownedClient && client != nil {
			client.Close()
		}
		return app.Dependencies{}, err
	}
	closeOnError := func() {
		pool.Close()
		if ownedClient && client != nil {
			client.Close()
		}
	}
	integrity, err := platformpostgres.NewRuntimeIntegritySource(pool)
	if err != nil {
		closeOnError()
		return app.Dependencies{}, err
	}
	actorID, err := (cryptoIDs{}).NewID()
	if err != nil {
		closeOnError()
		return app.Dependencies{}, err
	}
	repository, err := objectpostgres.NewScanRepository(pool, loaded.DeploymentID, 5)
	if err != nil {
		closeOnError()
		return app.Dependencies{}, err
	}
	worker, err := objectstore.NewScanWorker(repository, scanner, objectstore.ScanWorkerOptions{
		WorkerID: "storage-scan-" + loaded.DeploymentID,
		ActorID:  actorID, Lease: 3 * time.Minute, MaxAttempts: 5,
		ActiveDelay: 25 * time.Millisecond, IdleDelay: 500 * time.Millisecond,
		ErrorDelay: time.Second, CleanupTimeout: 3 * time.Second,
	})
	if err != nil {
		closeOnError()
		return app.Dependencies{}, err
	}

	var closeOnce sync.Once
	return app.Dependencies{
		RuntimeIntegrity: integrity,
		Workload:         worker,
		Ready: func(readyContext context.Context) error {
			if loaded.IsProduction() && !productionComplete {
				return ErrStorageSecurityPorts
			}
			if ready == nil {
				return ErrStorageSecurityPorts
			}
			return dependenciesReady(readyContext, pool, ready)
		},
		Close: func(context.Context) error {
			closeOnce.Do(func() {
				pool.Close()
				if client != nil {
					client.Close()
				}
			})
			return nil
		},
	}, nil
}

func validateStorageWorker(loaded config.Config) error {
	if loaded.Service != service.PipelineWorker || loaded.WorkerMode != "compliance" {
		return ErrUnsupportedMode
	}
	if loaded.SiteRole != config.SiteRolePrimary ||
		loaded.Environment == config.EnvironmentProductionDR ||
		loaded.Environment == config.EnvironmentRestore {
		return ErrInactiveSite
	}
	return nil
}

type environmentLookup func(string) (string, bool)

func localStoragePorts(
	loaded config.Config,
	lookup environmentLookup,
) (*s3.Client, objectstore.MalwareScanner, readinessPort, error) {
	if loaded.IsProduction() || lookup == nil {
		return nil, nil, nil, ErrStorageSecurityPorts
	}
	accessKey, accessOK := lookup("S3_ACCESS_KEY_ID")
	secretKey, secretOK := lookup("S3_SECRET_ACCESS_KEY")
	clamAddress, clamOK := lookup("CLAMAV_ADDRESS")
	if !accessOK || !secretOK || !clamOK || accessKey == "" || secretKey == "" ||
		clamAddress == "" {
		return nil, nil, nil, ErrStorageSecurityPorts
	}
	endpoint, err := url.Parse(loaded.S3Endpoint)
	if err != nil || endpoint.Hostname() == "" || endpoint.Scheme != "http" {
		// Plain HTTP and private-address dialing are deliberately local/CI only.
		return nil, nil, nil, ErrStorageSecurityPorts
	}
	sessionToken, _ := lookup("S3_SESSION_TOKEN")
	client, err := s3.New(s3.Config{
		Endpoint: loaded.S3Endpoint, Region: loaded.S3Region,
		AccessKeyID: accessKey, SecretAccessKey: secretKey, SessionToken: sessionToken,
		AllowedHosts: []string{endpoint.Hostname()}, PathStyle: true,
		Production: false, AllowPrivateIPs: true, HTTPTimeout: 20 * time.Second,
	})
	if err != nil {
		return nil, nil, nil, ErrStorageSecurityPorts
	}
	scanner, err := clamav.New(clamav.Config{
		Network: clamav.NetworkTCP, Address: clamAddress,
		AllowedAddresses: []string{clamAddress}, Production: false, AllowPlaintext: true,
		MaxObjectBytes: loaded.MaxUploadBytes, OverallTimeout: 2 * time.Minute,
		EngineVersion: "local", SignatureVersion: "local",
	}, client)
	if err != nil {
		client.Close()
		return nil, nil, nil, ErrStorageSecurityPorts
	}
	return client, scanner, &localStorageReadiness{
		endpoint: loaded.S3Endpoint, http: client.HTTPClient(), clamAddress: clamAddress,
	}, nil
}

type localStorageReadiness struct {
	endpoint    string
	http        *http.Client
	clamAddress string
}

func (readiness *localStorageReadiness) Ping(ctx context.Context) error {
	if readiness == nil || ctx == nil || readiness.http == nil ||
		readiness.endpoint == "" || readiness.clamAddress == "" {
		return ErrStorageSecurityPorts
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, readiness.endpoint, nil)
	if err != nil {
		return ErrStorageSecurityPorts
	}
	response, err := readiness.http.Do(request)
	if err != nil {
		return ErrStorageSecurityPorts
	}
	_ = response.Body.Close()
	if response.StatusCode >= 500 {
		return ErrStorageSecurityPorts
	}
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	connection, err := dialer.DialContext(ctx, "tcp", readiness.clamAddress)
	if err != nil {
		return ErrStorageSecurityPorts
	}
	return connection.Close()
}

type unavailableScanner struct{}

func (unavailableScanner) Scan(
	context.Context,
	objectstore.Object,
) (objectstore.ScanResult, error) {
	return objectstore.ScanResult{
		Status: "error", Engine: "clamav", EngineVersion: "unavailable",
		SignatureVersion: "unavailable", ResultCode: "source_unavailable",
	}, ErrStorageSecurityPorts
}
