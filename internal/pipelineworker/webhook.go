package pipelineworker

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/app"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
	"github.com/kosmazlabs/smsforge/internal/platform/redpanda"
	"github.com/kosmazlabs/smsforge/internal/platform/service"
	customerwebhook "github.com/kosmazlabs/smsforge/internal/webhook"
	webhookpostgres "github.com/kosmazlabs/smsforge/internal/webhook/postgres"
)

const (
	webhookClientID               = "pipeline-webhook"
	webhookHandlerTimeout         = 45 * time.Second
	webhookCommitTimeout          = 5 * time.Second
	defaultWebhookSecretDirectory = "/var/run/secrets/sms-platform/webhook"
	localWebhookActor             = "f3000000-0000-4000-8000-000000000001"
)

var (
	ErrWebhookConfiguration = errors.New("pipeline worker: invalid webhook configuration")
	ErrWebhookSecurityPorts = errors.New("pipeline worker: webhook security ports unavailable")
)

type WebhookPorts struct {
	Secrets   customerwebhook.SecretResolver
	Transport http.RoundTripper
	Authority fencing.Authority
	Clock     customerwebhook.Clock
	Jitter    customerwebhook.JitterSource
}

type webhookRuntime struct {
	actorID                 string
	secretDirectory         string
	secretDirectoryExplicit bool
	allowLocalHTTP          bool
	allowLocalHTTPExplicit  bool
	httpTimeout             time.Duration
}

type webhookSecurityGraph struct {
	secrets   customerwebhook.SecretResolver
	sender    customerwebhook.Sender
	authority fencing.Authority
	guard     *fencing.Guard
	clock     customerwebhook.Clock
	jitter    customerwebhook.JitterSource
	close     func() error
}

type ownedWebhookSecretResolver interface {
	customerwebhook.SecretResolver
	Close() error
}

type webhookSecretResolverFactory func(string) (ownedWebhookSecretResolver, error)

func buildWebhook(
	ctx context.Context,
	loaded config.Config,
	ports WebhookPorts,
	lookup config.LookupEnv,
) (app.Dependencies, error) {
	if loaded.Service != service.PipelineWorker || loaded.WorkerMode != "webhook" {
		return app.Dependencies{}, ErrUnsupportedMode
	}
	if loaded.SiteRole != config.SiteRolePrimary ||
		loaded.Environment == config.EnvironmentProductionDR ||
		loaded.Environment == config.EnvironmentRestore {
		return app.Dependencies{}, ErrInactiveSite
	}
	runtime, err := loadWebhookRuntime(loaded, lookup)
	if err != nil {
		return app.Dependencies{}, err
	}
	security, err := buildWebhookSecurity(loaded, runtime, ports, lookup)
	if err != nil {
		return app.Dependencies{}, err
	}
	closeSecurityOnError := func() {
		if security.close != nil {
			_ = security.close()
		}
	}

	brokerRuntime, err := redpanda.LoadRuntimeConfig(
		loaded.Environment, loaded.RedpandaBrokers, loaded.RedpandaTLSEnabled,
		redpanda.LookupEnv(lookup),
	)
	if err != nil {
		closeSecurityOnError()
		return app.Dependencies{}, ErrWebhookConfiguration
	}
	brokerRuntime.Client.ClientID = webhookClientID
	brokerRuntime.Client.AllowedTopics = []string{customerwebhook.PendingTopic}
	if brokerRuntime.Client.Validate() != nil {
		closeSecurityOnError()
		return app.Dependencies{}, ErrWebhookConfiguration
	}
	var brokerSecrets *redpanda.DirectorySecretProvider
	if brokerRuntime.Client.Transport == redpanda.TransportTLS {
		brokerSecrets, err = redpanda.NewDirectorySecretProvider(brokerRuntime.SecretDirectory)
		if err != nil {
			closeSecurityOnError()
			return app.Dependencies{}, ErrWebhookSecurityPorts
		}
	}
	closeBrokerSecretsOnError := func() {
		if brokerSecrets != nil {
			_ = brokerSecrets.Close()
			brokerSecrets = nil
		}
	}

	pool, err := platformpostgres.Open(ctx, platformpostgres.Config{
		ConnectionString: loaded.DatabaseURL, ApplicationName: webhookClientID,
		DeploymentID: loaded.DeploymentID, RequiredRole: serviceDatabaseRole,
		Production: loaded.IsProduction(), MinConnections: 1, MaxConnections: 12,
		ConnectTimeout: 5 * time.Second, StatementTimeout: 20 * time.Second,
	})
	if err != nil {
		closeBrokerSecretsOnError()
		closeSecurityOnError()
		return app.Dependencies{}, ErrWebhookConfiguration
	}
	closeOnError := func() {
		pool.Close()
		closeBrokerSecretsOnError()
		closeSecurityOnError()
	}
	integrity, err := platformpostgres.NewRuntimeIntegritySource(pool)
	if err != nil {
		closeOnError()
		return app.Dependencies{}, ErrWebhookConfiguration
	}
	repository, err := webhookpostgres.NewRepository(pool, loaded.DeploymentID)
	if err != nil {
		closeOnError()
		return app.Dependencies{}, ErrWebhookConfiguration
	}
	worker, err := customerwebhook.NewWorker(
		customerwebhook.WorkerConfig{
			DeploymentID: loaded.DeploymentID,
			ActorID:      runtime.actorID,
			Retry:        customerwebhook.DefaultRetryPolicy(),
		},
		repository, security.secrets, security.guard, security.sender,
		security.clock, security.jitter,
	)
	if err != nil {
		closeOnError()
		return app.Dependencies{}, ErrWebhookConfiguration
	}
	consumer, err := redpanda.NewConsumer(ctx, redpanda.ConsumerConfig{
		Client: brokerRuntime.Client, GroupID: customerwebhook.ConsumerGroup,
		Topics: []string{customerwebhook.PendingTopic}, MaxPollRecords: 1,
		HandlerTimeout: webhookHandlerTimeout, CommitTimeout: webhookCommitTimeout,
	}, brokerSecrets, worker)
	if err != nil {
		closeOnError()
		return app.Dependencies{}, ErrWebhookConfiguration
	}
	workload := &retryingConsumer{
		consumer: consumer,
		backoff:  retryBackoff{base: 250 * time.Millisecond, maximum: 10 * time.Second},
	}
	var closeOnce sync.Once
	var closeErr error
	return app.Dependencies{
		RuntimeIntegrity: integrity,
		Workload:         workload,
		Ready: func(readyContext context.Context) error {
			return webhookReadiness(readyContext, loaded, pool, consumer, security)
		},
		Close: func(closeContext context.Context) error {
			closeOnce.Do(func() {
				closeErr = consumer.Close()
				pool.Close()
				if brokerSecrets != nil {
					closeErr = errors.Join(closeErr, brokerSecrets.Close())
				}
				if security.close != nil {
					closeErr = errors.Join(closeErr, security.close())
				}
				if closeContext == nil || closeContext.Err() != nil {
					closeErr = errors.Join(closeErr, ErrReadiness)
				}
			})
			return closeErr
		},
	}, nil
}

func loadWebhookRuntime(loaded config.Config, lookup config.LookupEnv) (webhookRuntime, error) {
	if lookup == nil {
		return webhookRuntime{}, ErrWebhookConfiguration
	}
	local := loaded.Environment == config.EnvironmentLocal || loaded.Environment == config.EnvironmentCI
	actorID, actorSet := lookup("WEBHOOK_WORKER_ACTOR_ID")
	actorID = strings.TrimSpace(actorID)
	if !actorSet && local {
		actorID = localWebhookActor
	}
	secretDirectory, secretDirectorySet := lookup("WEBHOOK_SECRET_DIRECTORY")
	secretDirectory = strings.TrimSpace(secretDirectory)
	if !secretDirectorySet {
		secretDirectory = defaultWebhookSecretDirectory
	}
	timeout := 10 * time.Second
	if value, exists := lookup("WEBHOOK_HTTP_TIMEOUT"); exists {
		parsed, parseErr := time.ParseDuration(strings.TrimSpace(value))
		if parseErr != nil {
			return webhookRuntime{}, ErrWebhookConfiguration
		}
		timeout = parsed
	}
	allowLocal := false
	allowLocalSet := false
	if value, exists := lookup("WEBHOOK_ALLOW_LOCAL_HTTP_FIXTURE"); exists {
		parsed, parseErr := strconv.ParseBool(strings.TrimSpace(value))
		if parseErr != nil {
			return webhookRuntime{}, ErrWebhookConfiguration
		}
		allowLocal, allowLocalSet = parsed, true
	}
	if !validRuntimeUUID(actorID) || timeout < 100*time.Millisecond || timeout > 30*time.Second ||
		secretDirectory == "" || !strings.HasPrefix(secretDirectory, "/") || strings.ContainsAny(secretDirectory, "\x00\r\n") {
		return webhookRuntime{}, ErrWebhookConfiguration
	}
	if !local && secretDirectorySet && secretDirectory != defaultWebhookSecretDirectory {
		return webhookRuntime{}, ErrWebhookSecurityPorts
	}
	if !local && (!actorSet || actorID == localWebhookActor || allowLocal || allowLocalSet) {
		return webhookRuntime{}, ErrWebhookSecurityPorts
	}
	return webhookRuntime{
		actorID: actorID, secretDirectory: secretDirectory,
		secretDirectoryExplicit: secretDirectorySet, allowLocalHTTP: allowLocal,
		allowLocalHTTPExplicit: allowLocalSet, httpTimeout: timeout,
	}, nil
}

func buildWebhookSecurity(loaded config.Config, runtime webhookRuntime, ports WebhookPorts, lookup config.LookupEnv) (webhookSecurityGraph, error) {
	return buildWebhookSecurityWithSecretFactory(
		loaded, runtime, ports, lookup,
		func(directory string) (ownedWebhookSecretResolver, error) {
			return customerwebhook.NewDirectorySecretResolver(directory)
		},
	)
}

func buildWebhookSecurityWithSecretFactory(
	loaded config.Config,
	runtime webhookRuntime,
	ports WebhookPorts,
	lookup config.LookupEnv,
	secretFactory webhookSecretResolverFactory,
) (webhookSecurityGraph, error) {
	local := loaded.Environment == config.EnvironmentLocal || loaded.Environment == config.EnvironmentCI
	for _, port := range []any{ports.Secrets, ports.Transport, ports.Authority, ports.Clock, ports.Jitter} {
		if port != nil && !nonNilRuntimePort(port) {
			return webhookSecurityGraph{}, ErrWebhookSecurityPorts
		}
	}
	clock := ports.Clock
	if clock == nil {
		clock = systemClock{}
	}
	secrets := ports.Secrets
	var ownedSecrets ownedWebhookSecretResolver
	if secrets == nil {
		if !runtime.secretDirectoryExplicit || secretFactory == nil ||
			(!local && runtime.secretDirectory != defaultWebhookSecretDirectory) {
			return webhookSecurityGraph{}, ErrWebhookSecurityPorts
		}
		created, err := secretFactory(runtime.secretDirectory)
		if err != nil {
			if nonNilRuntimePort(created) {
				_ = created.Close()
			}
			return webhookSecurityGraph{}, ErrWebhookSecurityPorts
		}
		if !nonNilRuntimePort(created) {
			return webhookSecurityGraph{}, ErrWebhookSecurityPorts
		}
		ownedSecrets, secrets = created, created
	}
	var ownedTransport *http.Transport
	var closeAuthority func()
	var cleanupOnce sync.Once
	var cleanupErr error
	cleanup := func() error {
		cleanupOnce.Do(func() {
			if closeAuthority != nil {
				closeAuthority()
			}
			if ownedTransport != nil {
				ownedTransport.CloseIdleConnections()
			}
			if ownedSecrets != nil {
				cleanupErr = ownedSecrets.Close()
			}
		})
		return cleanupErr
	}
	transport := ports.Transport
	if transport == nil {
		if local {
			if !runtime.allowLocalHTTPExplicit || !runtime.allowLocalHTTP {
				_ = cleanup()
				return webhookSecurityGraph{}, ErrWebhookSecurityPorts
			}
			ownedTransport = newLocalWebhookTransport()
		} else {
			var transportErr error
			ownedTransport, transportErr = newProductionWebhookTransport(
				loaded.EgressAllowedHosts, runtime.httpTimeout,
			)
			if transportErr != nil {
				_ = cleanup()
				return webhookSecurityGraph{}, ErrWebhookSecurityPorts
			}
		}
		transport = ownedTransport
	}
	authority := ports.Authority
	if authority == nil {
		if lookup == nil {
			_ = cleanup()
			return webhookSecurityGraph{}, ErrWebhookSecurityPorts
		}
		if local {
			raw, exists := lookup("WEBHOOK_LOCAL_DEPLOYMENT_EPOCH")
			epoch, parseErr := strconv.ParseUint(strings.TrimSpace(raw), 10, 63)
			if !exists || parseErr != nil || epoch < 1 {
				_ = cleanup()
				return webhookSecurityGraph{}, ErrWebhookSecurityPorts
			}
			authority = webhookLocalAuthority{
				deploymentID: loaded.DeploymentID, siteID: loaded.SiteID,
				epoch: epoch, clock: clock,
			}
		} else {
			var authorityErr error
			authority, closeAuthority, authorityErr = newDefaultEpochAuthority(loaded)
			if authorityErr != nil || authority == nil || closeAuthority == nil {
				_ = cleanup()
				return webhookSecurityGraph{}, ErrWebhookSecurityPorts
			}
		}
	}
	guard, err := fencing.NewGuard(authority, fencing.Options{Now: clock.Now})
	if err != nil {
		_ = cleanup()
		return webhookSecurityGraph{}, ErrWebhookSecurityPorts
	}
	sender, err := customerwebhook.NewHTTPSender(customerwebhook.HTTPConfig{
		Environment: loaded.Environment, AllowedHosts: append([]string(nil), loaded.EgressAllowedHosts...),
		AllowLocalHTTP: runtime.allowLocalHTTP, Timeout: runtime.httpTimeout, Transport: transport,
	})
	if err != nil {
		_ = cleanup()
		return webhookSecurityGraph{}, ErrWebhookSecurityPorts
	}
	jitter := ports.Jitter
	if jitter == nil {
		created, jitterErr := newWebhookJitter()
		if jitterErr != nil {
			_ = cleanup()
			return webhookSecurityGraph{}, ErrWebhookSecurityPorts
		}
		jitter = created
	}
	return webhookSecurityGraph{
		secrets: secrets, sender: sender, authority: authority,
		guard: guard, clock: clock, jitter: jitter, close: cleanup,
	}, nil
}

func webhookReadiness(ctx context.Context, loaded config.Config, pool *platformpostgres.Pool, consumer *redpanda.Consumer, security webhookSecurityGraph) error {
	if dependenciesReady(ctx, pool, consumer) != nil || security.authority == nil || security.guard == nil || security.clock == nil {
		return ErrReadiness
	}
	snapshot, err := security.authority.Current(ctx)
	if err != nil || snapshot.DeploymentID != loaded.DeploymentID || snapshot.ActiveSiteID != loaded.SiteID || snapshot.Epoch == 0 || snapshot.Stage != fencing.StageAsyncEnabled {
		return ErrReadiness
	}
	if err := security.guard.Check(ctx, fencing.Claim{DeploymentID: loaded.DeploymentID, SiteID: loaded.SiteID, Epoch: snapshot.Epoch, MinimumStage: fencing.StageAsyncEnabled}); err != nil {
		return ErrReadiness
	}
	return nil
}

type webhookLocalAuthority struct {
	deploymentID string
	siteID       string
	epoch        uint64
	clock        customerwebhook.Clock
}

func (authority webhookLocalAuthority) Current(context.Context) (fencing.Snapshot, error) {
	if !validRuntimeUUID(authority.deploymentID) || authority.siteID == "" || authority.epoch == 0 || authority.clock == nil {
		return fencing.Snapshot{}, fencing.ErrAuthorityUnavailable
	}
	now := authority.clock.Now().UTC()
	if now.IsZero() {
		return fencing.Snapshot{}, fencing.ErrAuthorityUnavailable
	}
	return fencing.Snapshot{
		DeploymentID: authority.deploymentID, ActiveSiteID: authority.siteID,
		Epoch: authority.epoch, Stage: fencing.StageAsyncEnabled, ObservedAt: now,
		ValidUntil: now.Add(10 * time.Second),
	}, nil
}

func newLocalWebhookTransport() *http.Transport {
	return &http.Transport{
		Proxy:             nil,
		DialContext:       (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2: true, MaxIdleConns: 20, MaxIdleConnsPerHost: 4,
		IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: 5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second, ExpectContinueTimeout: time.Second,
		DisableCompression: true,
	}
}

type webhookJitter struct {
	mu    sync.Mutex
	state uint64
}

func newWebhookJitter() (*webhookJitter, error) {
	var seed [8]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, ErrWebhookSecurityPorts
	}
	state := binary.BigEndian.Uint64(seed[:])
	if state == 0 {
		state = 0x9e3779b97f4a7c15
	}
	return &webhookJitter{state: state}, nil
}

func (jitter *webhookJitter) Uint64n(limit uint64) uint64 {
	if jitter == nil || limit == 0 {
		return 0
	}
	jitter.mu.Lock()
	value := jitter.state
	value ^= value << 13
	value ^= value >> 7
	value ^= value << 17
	jitter.state = value
	jitter.mu.Unlock()
	return value % limit
}

var _ customerwebhook.JitterSource = (*webhookJitter)(nil)
