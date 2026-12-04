package redpanda

import (
	"errors"
	"testing"
)

func env(values map[string]string) LookupEnv {
	return func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	}
}

func TestPlaintextRequiresExplicitLocalOrCIFixture(t *testing.T) {
	t.Parallel()
	for _, environment := range []string{EnvironmentLocal, EnvironmentCI} {
		if _, err := LoadRuntimeConfig(environment, []string{"127.0.0.1:9092"}, false, env(nil)); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("%s implicit plaintext error = %v", environment, err)
		}
		loaded, err := LoadRuntimeConfig(environment, []string{"127.0.0.1:9092"}, false,
			env(map[string]string{"REDPANDA_PLAINTEXT_FIXTURE": "true"}))
		if err != nil || loaded.Client.Transport != TransportPlaintextFixture || loaded.SecretDirectory != "" {
			t.Fatalf("%s explicit fixture = %#v, %v", environment, loaded, err)
		}
	}
	if _, err := LoadRuntimeConfig("staging", []string{"redpanda.data.svc:9093"}, false,
		env(map[string]string{"REDPANDA_PLAINTEXT_FIXTURE": "true"})); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("staging plaintext error = %v", err)
	}
}

func TestSecureRuntimeRequiresTLSAndOneSASLMechanism(t *testing.T) {
	t.Parallel()
	brokers := []string{"redpanda-0.data.svc.cluster.local:9093", "redpanda-1.data.svc.cluster.local:9093"}
	if _, err := LoadRuntimeConfig("production-primary", brokers, true, env(nil)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("missing SASL mechanism error = %v", err)
	}
	loaded, err := LoadRuntimeConfig("production-primary", brokers, true,
		env(map[string]string{"REDPANDA_SASL_MECHANISM": SASLSCRAMSHA512}))
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Client.Transport != TransportTLS || loaded.Client.SASL.Mechanism != SASLSCRAMSHA512 ||
		loaded.Client.TLS.CARef != TLSCARef || loaded.SecretDirectory != defaultSecretDirectory {
		t.Fatalf("secure config = %#v", loaded)
	}
	loaded.Client.Brokers[0] = "attacker.invalid:9093"
	if brokers[0] != "redpanda-0.data.svc.cluster.local:9093" {
		t.Fatal("runtime config aliased caller broker slice")
	}
}

func TestBrokerAndTopicAllowlistsRejectAmbiguity(t *testing.T) {
	t.Parallel()
	base := Config{
		Environment: EnvironmentLocal, Brokers: []string{"localhost:9092"}, ClientID: "outbox-test",
		AllowedTopics: DefaultTopics(), Transport: TransportPlaintextFixture,
		DialTimeout: 1, RequestTimeout: 1, PublishTimeout: 1, PingTimeout: 1,
		RetryBackoff: 1, RecordRetries: 1, MaxBufferedRecords: 1,
	}
	// Durations above are deliberately invalid; use a loaded valid fixture for
	// mutation tests so every rejection is attributable to the mutated field.
	loaded, err := LoadRuntimeConfig(EnvironmentLocal, []string{"localhost:9092"}, false,
		env(map[string]string{"REDPANDA_PLAINTEXT_FIXTURE": "true"}))
	if err != nil {
		t.Fatal(err)
	}
	base = loaded.Client
	mutations := []func(*Config){
		func(config *Config) { config.Environment = "untrusted-environment" },
		func(config *Config) { config.Brokers = []string{"localhost:9092/path"} },
		func(config *Config) { config.Brokers = []string{"localhost:9092", "LOCALHOST:9092"} },
		func(config *Config) { config.Brokers = []string{"*:9092"} },
		func(config *Config) { config.AllowedTopics = append(config.AllowedTopics, "attacker.topic") },
		func(config *Config) { config.ClientID = "unsafe/client" },
	}
	for index, mutate := range mutations {
		candidate := base
		candidate.Brokers = append([]string(nil), base.Brokers...)
		candidate.AllowedTopics = append([]string(nil), base.AllowedTopics...)
		mutate(&candidate)
		if err := candidate.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("mutation %d error = %v", index, err)
		}
	}
}

func TestDefaultTopicsReturnsDefensiveCopy(t *testing.T) {
	t.Parallel()
	first := DefaultTopics()
	first[0] = "attacker.topic"
	if DefaultTopics()[0] == "attacker.topic" {
		t.Fatal("default topic allowlist was mutable")
	}
}

func TestDefaultTopicsIncludeOnlyTheProviderQuarantineSourceTopic(t *testing.T) {
	t.Parallel()
	found := false
	for _, topic := range DefaultTopics() {
		if topic == "provider.ingest.quarantined.v1" {
			found = true
		}
		if topic == "provider.ingest.quarantined.dlq.v1" {
			t.Fatal("outbox producer allowlist unexpectedly contains a consumer DLQ topic")
		}
	}
	if !found {
		t.Fatal("provider ingest quarantine source topic is missing")
	}
}

func TestDefaultTopicsIncludeOnlyMediaActionSourceTopics(t *testing.T) {
	t.Parallel()
	want := map[string]bool{
		"media.action_requested.v1": false,
		"media.action_completed.v1": false,
	}
	for _, topic := range DefaultTopics() {
		if _, ok := want[topic]; ok {
			want[topic] = true
		}
		if topic == "media.action_requested.dlq.v1" || topic == "media.action_completed.dlq.v1" {
			t.Fatalf("outbox producer allowlist unexpectedly contains a consumer DLQ topic: %s", topic)
		}
	}
	for topic, found := range want {
		if !found {
			t.Errorf("media action source topic is missing: %s", topic)
		}
	}
}

func TestConfigAllowsOnlyNonEmptyApprovedTopicSubsets(t *testing.T) {
	t.Parallel()
	loaded, err := LoadRuntimeConfig(EnvironmentLocal, []string{"localhost:9092"}, false,
		env(map[string]string{"REDPANDA_PLAINTEXT_FIXTURE": "true"}))
	if err != nil {
		t.Fatal(err)
	}
	loaded.Client.AllowedTopics = []string{"messages.dispatch.v1"}
	if err := loaded.Client.Validate(); err != nil {
		t.Fatalf("approved least-privilege subset rejected: %v", err)
	}
	loaded.Client.AllowedTopics = nil
	if err := loaded.Client.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("empty topic set accepted: %v", err)
	}
}
