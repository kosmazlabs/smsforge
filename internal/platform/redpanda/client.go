package redpanda

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/sasl"
	"github.com/twmb/franz-go/pkg/sasl/plain"
	"github.com/twmb/franz-go/pkg/sasl/scram"
)

const protocolOverheadBytes = 128 * 1024

type franzClient interface {
	ProduceSync(context.Context, ...*kgo.Record) kgo.ProduceResults
	Ping(context.Context) error
	Close()
}

type clientFactory func(...kgo.Opt) (franzClient, error)

// Client is a synchronous, bounded producer. franz-go idempotent production
// remains enabled (the upstream API enables it by default and only exposes a
// disabling option, which is intentionally never used here).
type Client struct {
	inner          franzClient
	allowedTopics  map[string]struct{}
	publishTimeout time.Duration
	pingTimeout    time.Duration
	closed         atomic.Bool
	closeOnce      sync.Once
}

func NewClient(ctx context.Context, config Config, secrets SecretProvider) (*Client, error) {
	return newClient(ctx, config, secrets, func(options ...kgo.Opt) (franzClient, error) {
		return kgo.NewClient(options...)
	})
}

func newClient(ctx context.Context, config Config, secrets SecretProvider, factory clientFactory) (*Client, error) {
	if ctx == nil || factory == nil || config.Validate() != nil {
		return nil, ErrInvalidConfig
	}
	brokers, err := normalizeBrokers(config.Brokers, config.Transport == TransportTLS)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	dial, mechanism, err := secureDialer(ctx, config, brokers, secrets)
	if err != nil {
		return nil, err
	}

	options := []kgo.Opt{
		kgo.WithContext(ctx),
		kgo.SeedBrokers(brokers...),
		kgo.ClientID(config.ClientID),
		kgo.Dialer(dial),
		kgo.DialTimeout(config.DialTimeout),
		kgo.RequestTimeoutOverhead(config.RequestTimeout),
		kgo.RequestRetries(3),
		kgo.RetryTimeout(config.RequestTimeout),
		kgo.RetryBackoffFn(boundedRetry(config.RetryBackoff)),
		kgo.MetadataMinAge(5 * time.Second),
		kgo.MetadataMaxAge(time.Minute),
		kgo.BrokerMaxWriteBytes(MaxMessageBytes + protocolOverheadBytes),
		kgo.BrokerMaxReadBytes(4 * MaxMessageBytes),
		// franz-go validates producer and consumer bounds even when this
		// client has no consumed topics. Keep the unused fetch side bounded
		// below the socket read ceiling instead of inheriting its 50 MiB
		// default, which would make the otherwise valid producer config fail.
		kgo.FetchMaxBytes(4 * MaxMessageBytes),
		kgo.FetchMaxPartitionBytes(MaxMessageBytes),
		kgo.RequiredAcks(kgo.AllISRAcks()),
		kgo.ProducerBatchMaxBytes(MaxMessageBytes),
		kgo.MaxBufferedRecords(config.MaxBufferedRecords),
		kgo.MaxBufferedBytes(MaxMessageBytes + protocolOverheadBytes),
		kgo.RecordPartitioner(kgo.StickyKeyPartitioner(nil)),
		kgo.ProducerBatchCompression(kgo.NoCompression()),
		kgo.ProduceRequestTimeout(config.RequestTimeout),
		kgo.RecordRetries(config.RecordRetries),
		kgo.UnknownTopicRetries(2),
		kgo.RecordDeliveryTimeout(config.PublishTimeout),
		kgo.ProducerLinger(0),
	}
	// Auto topic creation is disabled by franz-go's default. Do not add
	// kgo.AllowAutoTopicCreation. One SASL mechanism is supplied, never a
	// fallback list that could downgrade authentication.
	if mechanism != nil {
		options = append(options, kgo.SASL(mechanism))
	}
	inner, err := factory(options...)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	allowed := make(map[string]struct{}, len(config.AllowedTopics))
	for _, topic := range config.AllowedTopics {
		allowed[topic] = struct{}{}
	}
	return &Client{inner: inner, allowedTopics: allowed,
		publishTimeout: config.PublishTimeout, pingTimeout: config.PingTimeout}, nil
}

// Write performs one synchronous produce and returns only after the all-ISR
// acknowledgement or a bounded, safely classified failure.
func (client *Client) Write(ctx context.Context, topic, key string, payload []byte) error {
	if client == nil || client.inner == nil || ctx == nil {
		return ErrInvalidConfig
	}
	if client.closed.Load() {
		return ErrClosed
	}
	if _, allowed := client.allowedTopics[topic]; !allowed || !safeRecordKey(key) || len(payload) < 2 {
		return ErrInvalidMessage
	}
	if len(topic)+len(key)+len(payload) > MaxMessageBytes {
		return ErrMessageTooBig
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	operationContext, cancel := context.WithTimeout(ctx, client.publishTimeout)
	defer cancel()
	record := &kgo.Record{Topic: topic, Key: []byte(key), Value: append([]byte(nil), payload...)}
	_, err := client.inner.ProduceSync(operationContext, record).First()
	if err != nil {
		return mapError(err, operationContext)
	}
	return nil
}

func (client *Client) Ping(ctx context.Context) error {
	if client == nil || client.inner == nil || ctx == nil {
		return ErrInvalidConfig
	}
	if client.closed.Load() {
		return ErrClosed
	}
	operationContext, cancel := context.WithTimeout(ctx, client.pingTimeout)
	defer cancel()
	if err := client.inner.Ping(operationContext); err != nil {
		return mapError(err, operationContext)
	}
	return nil
}

func (client *Client) Close() error {
	if client == nil {
		return nil
	}
	client.closeOnce.Do(func() {
		client.closed.Store(true)
		if client.inner != nil {
			client.inner.Close()
		}
	})
	return nil
}

func secureDialer(ctx context.Context, config Config, brokers []string, secrets SecretProvider) (
	func(context.Context, string, string) (net.Conn, error), sasl.Mechanism, error,
) {
	direct := &net.Dialer{Timeout: config.DialTimeout, KeepAlive: 30 * time.Second}
	next := direct.DialContext
	var mechanism sasl.Mechanism
	if config.Transport == TransportTLS {
		tlsConfig, saslMechanism, err := loadSecurity(ctx, config, secrets)
		if err != nil {
			return nil, nil, err
		}
		mechanism = saslMechanism
		next = func(ctx context.Context, network, address string) (net.Conn, error) {
			raw, err := direct.DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			host, _, splitErr := net.SplitHostPort(address)
			if splitErr != nil {
				_ = raw.Close()
				return nil, ErrInvalidConfig
			}
			perBroker := tlsConfig.Clone()
			perBroker.ServerName = host
			connection := tls.Client(raw, perBroker)
			if err := connection.HandshakeContext(ctx); err != nil {
				_ = raw.Close()
				return nil, err
			}
			return connection, nil
		}
	}
	return newGuardedDialer(brokers, next).DialContext, mechanism, nil
}

func loadSecurity(ctx context.Context, config Config, provider SecretProvider) (*tls.Config, sasl.Mechanism, error) {
	caPEM, err := readSecret(ctx, provider, config.TLS.CARef)
	if err != nil {
		return nil, nil, redactedSecretError("tls ca")
	}
	defer zero(caPEM)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, nil, redactedSecretError("tls ca")
	}
	tlsConfig := &tls.Config{ // #nosec G402 -- minimum TLS 1.2, full verification is mandatory.
		MinVersion: tls.VersionTLS12,
		RootCAs:    roots,
	}
	if config.TLS.MutualTLS {
		certificatePEM, certErr := readSecret(ctx, provider, config.TLS.ClientCertRef)
		if certErr != nil {
			return nil, nil, redactedSecretError("tls client certificate")
		}
		defer zero(certificatePEM)
		keyPEM, keyErr := readSecret(ctx, provider, config.TLS.ClientKeyRef)
		if keyErr != nil {
			return nil, nil, redactedSecretError("tls client key")
		}
		defer zero(keyPEM)
		certificate, pairErr := tls.X509KeyPair(certificatePEM, keyPEM)
		if pairErr != nil {
			return nil, nil, redactedSecretError("tls client identity")
		}
		tlsConfig.Certificates = []tls.Certificate{certificate}
	}
	usernameBytes, err := readSecret(ctx, provider, config.SASL.UsernameRef)
	if err != nil {
		return nil, nil, redactedSecretError("sasl username")
	}
	defer zero(usernameBytes)
	passwordBytes, err := readSecret(ctx, provider, config.SASL.PasswordRef)
	if err != nil {
		return nil, nil, redactedSecretError("sasl password")
	}
	defer zero(passwordBytes)
	username, err := credentialString(usernameBytes)
	if err != nil {
		return nil, nil, redactedSecretError("sasl username")
	}
	password, err := credentialString(passwordBytes)
	if err != nil {
		return nil, nil, redactedSecretError("sasl password")
	}
	credentials := scram.Auth{User: username, Pass: password}
	switch config.SASL.Mechanism {
	case SASLPlain:
		return tlsConfig, plain.Auth{User: username, Pass: password}.AsMechanism(), nil
	case SASLSCRAMSHA256:
		return tlsConfig, credentials.AsSha256Mechanism(), nil
	case SASLSCRAMSHA512:
		return tlsConfig, credentials.AsSha512Mechanism(), nil
	default:
		return nil, nil, ErrInvalidConfig
	}
}

type guardedDialer struct {
	allowed map[string]struct{}
	next    func(context.Context, string, string) (net.Conn, error)
}

func newGuardedDialer(brokers []string, next func(context.Context, string, string) (net.Conn, error)) guardedDialer {
	allowed := make(map[string]struct{}, len(brokers))
	for _, broker := range brokers {
		allowed[broker] = struct{}{}
	}
	return guardedDialer{allowed: allowed, next: next}
}

func (dialer guardedDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if ctx == nil || dialer.next == nil || (network != "tcp" && network != "tcp4" && network != "tcp6") {
		return nil, ErrInvalidConfig
	}
	normalized, _, err := normalizeAddress(address)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	if _, allowed := dialer.allowed[normalized]; !allowed {
		// This also rejects an allowlisted seed that advertises an unexpected
		// broker address through metadata; no proxy or redirect path exists.
		return nil, ErrUnauthorized
	}
	return dialer.next(ctx, network, normalized)
}

func boundedRetry(base time.Duration) func(int) time.Duration {
	return func(attempt int) time.Duration {
		if attempt < 0 {
			attempt = 0
		}
		if attempt > 3 {
			attempt = 3
		}
		delay := base << attempt
		if delay > 2*time.Second {
			return 2 * time.Second
		}
		return delay
	}
}

func safeRecordKey(value string) bool {
	if len(value) < 1 || len(value) > 512 || strings.ContainsAny(value, "\x00\r\n") {
		return false
	}
	return true
}

func mapError(err error, operationContext context.Context) error {
	if err == nil {
		return nil
	}
	if operationContext != nil {
		if contextErr := operationContext.Err(); contextErr != nil {
			if errors.Is(contextErr, context.DeadlineExceeded) {
				return ErrTimeout
			}
			return contextErr
		}
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ErrTimeout
	}
	if errors.Is(err, kgo.ErrClientClosed) {
		return ErrClosed
	}
	for _, authorizationError := range []error{
		kerr.TopicAuthorizationFailed,
		kerr.GroupAuthorizationFailed,
		kerr.ClusterAuthorizationFailed,
		kerr.TransactionalIDAuthorizationFailed,
		kerr.DelegationTokenAuthorizationFailed,
		kerr.SaslAuthenticationFailed,
		kerr.UnsupportedSaslMechanism,
		kerr.IllegalSaslState,
		kerr.SecurityDisabled,
	} {
		if errors.Is(err, authorizationError) {
			return ErrUnauthorized
		}
	}
	if errors.Is(err, kerr.MessageTooLarge) || errors.Is(err, kerr.RecordListTooLarge) {
		return ErrMessageTooBig
	}
	var networkError net.Error
	if errors.As(err, &networkError) && networkError.Timeout() {
		return ErrTimeout
	}
	return ErrUnavailable
}

var _ interface {
	Write(context.Context, string, string, []byte) error
	Ping(context.Context) error
	Close() error
} = (*Client)(nil)
