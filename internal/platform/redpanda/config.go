package redpanda

import (
	"errors"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var (
	ErrInvalidConfig = errors.New("invalid Redpanda configuration")
	ErrUnauthorized  = errors.New("Redpanda authorization failed")
	ErrTimeout       = errors.New("Redpanda operation timed out")
	ErrClosed        = errors.New("Redpanda client closed")
	ErrMessageTooBig = errors.New("Redpanda message exceeds size limit")
	ErrSecret        = errors.New("Redpanda secret unavailable")
)

const (
	MaxMessageBytes = 1 << 20

	EnvironmentLocal = "local"
	EnvironmentCI    = "ci"

	TransportTLS              = "tls"
	TransportPlaintextFixture = "plaintext-fixture"

	SASLPlain       = "plain"
	SASLSCRAMSHA256 = "scram-sha-256"
	SASLSCRAMSHA512 = "scram-sha-512"

	TLSCARef               SecretRef = "tls-ca.pem"
	TLSClientCertRef       SecretRef = "tls-client-cert.pem"
	TLSClientKeyRef        SecretRef = "tls-client-key.pem"
	SASLUsernameRef        SecretRef = "sasl-username"
	SASLPasswordRef        SecretRef = "sasl-password"
	defaultClientID                  = "sms-pipeline-outbox"
	defaultSecretDirectory           = "/var/run/secrets/sms-platform/redpanda"
)

var defaultTopics = []string{
	"messages.accepted.v1",
	"messages.cleared.v1",
	"messages.quoted.v1",
	"messages.funded.v1",
	"messages.dispatch.v1",
	"messages.priority.otp.v1",
	"deliveries.received.v1",
	"inbound.received.v1",
	"provider.ingest.quarantined.v1",
	"media.action_requested.v1",
	"media.action_completed.v1",
	"media.asset_registered.v1",
	"media.asset_retired.v1",
	"media.asset_grant_issued.v1",
	"media.asset_grant_revoked.v1",
	"media.asset_accessed.v1",
	"media.playback_requested.v1",
	"media.playback_operation_requested.v1",
	"media.playback_operation_completed.v1",
	"media.playback_event_received.v1",
	"consents.changed.v1",
	"audit.events.v1",
	"webhooks.pending.v1",
	"campaigns.run.requested.v1",
}

// LookupEnv matches os.LookupEnv and makes worker configuration deterministic
// in tests. Secret bytes are deliberately outside this lookup contract.
type LookupEnv func(string) (string, bool)

type TLSConfig struct {
	CARef         SecretRef
	ClientCertRef SecretRef
	ClientKeyRef  SecretRef
	MutualTLS     bool
}

type SASLConfig struct {
	Mechanism   string
	UsernameRef SecretRef
	PasswordRef SecretRef
}

// Config is a closed producer configuration. Brokers are both seed brokers
// and the exact allowlist enforced for every address learned from metadata.
// Topic ACLs must also exist on Redpanda; AllowedTopics is the client-side
// least-privilege boundary and is never populated from an event.
type Config struct {
	Environment        string
	Brokers            []string
	ClientID           string
	AllowedTopics      []string
	Transport          string
	TLS                TLSConfig
	SASL               SASLConfig
	DialTimeout        time.Duration
	RequestTimeout     time.Duration
	PublishTimeout     time.Duration
	PingTimeout        time.Duration
	RetryBackoff       time.Duration
	RecordRetries      int
	MaxBufferedRecords int
}

// RuntimeConfig keeps the non-secret mount location next to the typed client
// config. The client receives secret material only through SecretProvider.
type RuntimeConfig struct {
	Client          Config
	SecretDirectory string
}

// LoadRuntimeConfig translates the shared process facts plus Redpanda-only
// environment controls into a closed configuration. Plaintext is accepted
// only for local/CI when REDPANDA_PLAINTEXT_FIXTURE=true is explicit.
func LoadRuntimeConfig(environment string, brokers []string, tlsEnabled bool, lookup LookupEnv) (RuntimeConfig, error) {
	if lookup == nil {
		return RuntimeConfig{}, ErrInvalidConfig
	}
	clientID := valueOrDefault(lookup, "REDPANDA_CLIENT_ID", defaultClientID)
	plaintext, err := boolValue(lookup, "REDPANDA_PLAINTEXT_FIXTURE")
	if err != nil {
		return RuntimeConfig{}, ErrInvalidConfig
	}
	mutualTLS, err := boolValue(lookup, "REDPANDA_MTLS_ENABLED")
	if err != nil {
		return RuntimeConfig{}, ErrInvalidConfig
	}

	config := Config{
		Environment:        environment,
		Brokers:            append([]string(nil), brokers...),
		ClientID:           clientID,
		AllowedTopics:      DefaultTopics(),
		DialTimeout:        3 * time.Second,
		RequestTimeout:     5 * time.Second,
		PublishTimeout:     12 * time.Second,
		PingTimeout:        5 * time.Second,
		RetryBackoff:       250 * time.Millisecond,
		RecordRetries:      3,
		MaxBufferedRecords: 16,
	}
	runtime := RuntimeConfig{Client: config}

	if !tlsEnabled {
		if (environment != EnvironmentLocal && environment != EnvironmentCI) || !plaintext || mutualTLS {
			return RuntimeConfig{}, ErrInvalidConfig
		}
		config.Transport = TransportPlaintextFixture
		runtime.Client = config
		if err := runtime.Client.Validate(); err != nil {
			return RuntimeConfig{}, err
		}
		return runtime, nil
	}

	// TLS without SASL is intentionally not a production mode. Redpanda ACLs
	// are bound to the authenticated SASL principal provisioned out of band.
	if plaintext {
		return RuntimeConfig{}, ErrInvalidConfig
	}
	config.Transport = TransportTLS
	config.TLS = TLSConfig{CARef: TLSCARef, MutualTLS: mutualTLS}
	if mutualTLS {
		config.TLS.ClientCertRef = TLSClientCertRef
		config.TLS.ClientKeyRef = TLSClientKeyRef
	}
	config.SASL = SASLConfig{
		Mechanism:   strings.ToLower(strings.TrimSpace(valueOrDefault(lookup, "REDPANDA_SASL_MECHANISM", ""))),
		UsernameRef: SASLUsernameRef,
		PasswordRef: SASLPasswordRef,
	}
	runtime.Client = config
	runtime.SecretDirectory = valueOrDefault(lookup, "REDPANDA_SECRET_DIRECTORY", defaultSecretDirectory)
	if !validSecretDirectory(runtime.SecretDirectory) || runtime.Client.Validate() != nil {
		return RuntimeConfig{}, ErrInvalidConfig
	}
	return runtime, nil
}

func (config Config) Validate() error {
	if !validEnvironment(config.Environment) || !safeClientID(config.ClientID) || len(config.AllowedTopics) == 0 ||
		config.DialTimeout < 100*time.Millisecond || config.DialTimeout > 30*time.Second ||
		config.RequestTimeout < time.Second || config.RequestTimeout > 30*time.Second ||
		config.PublishTimeout < config.RequestTimeout || config.PublishTimeout > time.Minute ||
		config.PingTimeout < 100*time.Millisecond || config.PingTimeout > 30*time.Second ||
		config.RetryBackoff < 10*time.Millisecond || config.RetryBackoff > 5*time.Second ||
		config.RecordRetries < 0 || config.RecordRetries > 10 ||
		config.MaxBufferedRecords < 1 || config.MaxBufferedRecords > 1000 {
		return ErrInvalidConfig
	}
	secure := config.Transport == TransportTLS
	if !secure && (config.Transport != TransportPlaintextFixture ||
		(config.Environment != EnvironmentLocal && config.Environment != EnvironmentCI)) {
		return ErrInvalidConfig
	}
	if _, err := normalizeBrokers(config.Brokers, secure); err != nil {
		return err
	}
	if !validTopics(config.AllowedTopics) {
		return ErrInvalidConfig
	}
	if !secure {
		if config.TLS != (TLSConfig{}) || config.SASL != (SASLConfig{}) {
			return ErrInvalidConfig
		}
		return nil
	}
	if config.TLS.CARef != TLSCARef ||
		(config.SASL.Mechanism != SASLPlain && config.SASL.Mechanism != SASLSCRAMSHA256 && config.SASL.Mechanism != SASLSCRAMSHA512) ||
		config.SASL.UsernameRef != SASLUsernameRef || config.SASL.PasswordRef != SASLPasswordRef {
		return ErrInvalidConfig
	}
	if config.TLS.MutualTLS {
		if config.TLS.ClientCertRef != TLSClientCertRef || config.TLS.ClientKeyRef != TLSClientKeyRef {
			return ErrInvalidConfig
		}
	} else if config.TLS.ClientCertRef != "" || config.TLS.ClientKeyRef != "" {
		return ErrInvalidConfig
	}
	return nil
}

func validEnvironment(value string) bool {
	switch value {
	case EnvironmentLocal, EnvironmentCI, "staging", "production-primary", "production-dr", "restore":
		return true
	default:
		return false
	}
}

func DefaultTopics() []string {
	return append([]string(nil), defaultTopics...)
}

func normalizeBrokers(brokers []string, secure bool) ([]string, error) {
	if len(brokers) < 1 || len(brokers) > 32 {
		return nil, ErrInvalidConfig
	}
	result := make([]string, 0, len(brokers))
	seen := make(map[string]struct{}, len(brokers))
	for _, broker := range brokers {
		normalized, host, err := normalizeAddress(broker)
		if err != nil || (secure && localHost(host)) {
			return nil, ErrInvalidConfig
		}
		if _, exists := seen[normalized]; exists {
			return nil, ErrInvalidConfig
		}
		seen[normalized] = struct{}{}
		result = append(result, normalized)
	}
	return result, nil
}

func normalizeAddress(address string) (string, string, error) {
	trimmed := strings.TrimSpace(address)
	if trimmed == "" || trimmed != address || strings.ContainsAny(trimmed, "*/?#@\\") {
		return "", "", ErrInvalidConfig
	}
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil || host == "" || strings.HasSuffix(host, ".") {
		return "", "", ErrInvalidConfig
	}
	parsedPort, err := strconv.Atoi(port)
	if err != nil || parsedPort < 1 || parsedPort > 65535 {
		return "", "", ErrInvalidConfig
	}
	normalizedHost := strings.ToLower(host)
	if ip := net.ParseIP(normalizedHost); ip != nil {
		normalizedHost = ip.String()
	} else if !exactDNSName(normalizedHost) {
		return "", "", ErrInvalidConfig
	}
	return net.JoinHostPort(normalizedHost, strconv.Itoa(parsedPort)), normalizedHost, nil
}

func validTopics(topics []string) bool {
	approved := make(map[string]struct{}, len(defaultTopics))
	for _, topic := range defaultTopics {
		approved[topic] = struct{}{}
	}
	seen := make(map[string]struct{}, len(topics))
	for _, topic := range topics {
		if _, ok := approved[topic]; !ok {
			return false
		}
		if _, duplicate := seen[topic]; duplicate {
			return false
		}
		seen[topic] = struct{}{}
	}
	return len(seen) > 0
}

func safeClientID(value string) bool {
	if len(value) < 3 || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if !((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || character == '.' || character == '_' || character == '-') {
			return false
		}
	}
	return true
}

func exactDNSName(host string) bool {
	if len(host) < 1 || len(host) > 253 || strings.Contains(host, "..") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if !((character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '-') {
				return false
			}
		}
	}
	return true
}

func localHost(host string) bool {
	normalized := strings.ToLower(strings.Trim(host, "[]"))
	if normalized == "localhost" || strings.HasSuffix(normalized, ".localhost") {
		return true
	}
	ip := net.ParseIP(normalized)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}

func validSecretDirectory(value string) bool {
	cleaned := filepath.Clean(strings.TrimSpace(value))
	return filepath.IsAbs(cleaned) && cleaned == value &&
		(cleaned == "/var/run/secrets" || strings.HasPrefix(cleaned, "/var/run/secrets/"))
}

func boolValue(lookup LookupEnv, name string) (bool, error) {
	value, exists := lookup(name)
	if !exists || strings.TrimSpace(value) == "" {
		return false, nil
	}
	parsed, err := strconv.ParseBool(strings.TrimSpace(value))
	if err != nil {
		return false, ErrInvalidConfig
	}
	return parsed, nil
}

func valueOrDefault(lookup LookupEnv, name, fallback string) string {
	if value, exists := lookup(name); exists && strings.TrimSpace(value) != "" {
		return strings.TrimSpace(value)
	}
	return fallback
}
