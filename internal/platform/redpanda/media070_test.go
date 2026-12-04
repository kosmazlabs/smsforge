package redpanda

import (
	"context"
	"strings"
	"testing"
)

var media070SourceTopics = []string{
	"media.asset_registered.v1",
	"media.asset_retired.v1",
	"media.asset_grant_issued.v1",
	"media.asset_grant_revoked.v1",
	"media.asset_accessed.v1",
	"media.playback_requested.v1",
	"media.playback_operation_requested.v1",
	"media.playback_operation_completed.v1",
	"media.playback_event_received.v1",
}

func TestDefaultTopicsContainExactMedia070SourcesWithoutDLQs(t *testing.T) {
	t.Parallel()
	approved := make(map[string]int, len(DefaultTopics()))
	for _, topic := range DefaultTopics() {
		approved[topic]++
		if strings.HasPrefix(topic, "media.") && strings.HasSuffix(topic, ".dlq.v1") {
			t.Fatalf("producer allowlist contains media DLQ topic: %s", topic)
		}
	}
	for _, topic := range media070SourceTopics {
		if approved[topic] != 1 {
			t.Errorf("070 source topic count %s=%d", topic, approved[topic])
		}
		if approved[strings.TrimSuffix(topic, ".v1")+".dlq.v1"] != 0 {
			t.Errorf("070 DLQ entered source allowlist: %s", topic)
		}
	}
}

func TestPublisherAllowsEveryMedia070SourceAndRejectsLookalikes(t *testing.T) {
	t.Parallel()
	for _, topic := range media070SourceTopics {
		writer := &recordingWriter{}
		publisher, err := NewPublisher(writer)
		if err != nil {
			t.Fatal(err)
		}
		if err := publisher.Publish(context.Background(), topic, publisherKey, []byte(`{}`)); err != nil {
			t.Errorf("publish %s: %v", topic, err)
		} else if writer.topic != topic || writer.key != publisherKey {
			t.Errorf("published topic=%q key=%q", writer.topic, writer.key)
		}
	}
	for _, topic := range []string{
		"media.playback_operation_requested.v2",
		"media.playback_operation_requested.dlq.v1",
		"media.asset_registered.v1.attacker",
	} {
		publisher, err := NewPublisher(&recordingWriter{})
		if err != nil {
			t.Fatal(err)
		}
		if err := publisher.Publish(context.Background(), topic, publisherKey, []byte(`{}`)); err != ErrInvalidMessage {
			t.Errorf("lookalike %s error=%v", topic, err)
		}
	}
}

func TestConfigAllowsLeastPrivilegePlaybackOperationProducerSubset(t *testing.T) {
	t.Parallel()
	loaded, err := LoadRuntimeConfig(EnvironmentLocal, []string{"localhost:9092"}, false,
		env(map[string]string{"REDPANDA_PLAINTEXT_FIXTURE": "true"}))
	if err != nil {
		t.Fatal(err)
	}
	loaded.Client.AllowedTopics = []string{"media.playback_operation_requested.v1"}
	if err := loaded.Client.Validate(); err != nil {
		t.Fatalf("playback operation subset rejected: %v", err)
	}
	loaded.Client.AllowedTopics = []string{"media.playback_operation_requested.v1", "media.playback_operation_requested.v1"}
	if err := loaded.Client.Validate(); err != ErrInvalidConfig {
		t.Fatalf("duplicate playback topic accepted: %v", err)
	}
}
