package redpanda

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const publisherKey = "a0000000-0000-4000-8000-000000000001:b0000000-0000-4000-8000-000000000001"

type recordingWriter struct {
	topic   string
	key     string
	payload []byte
	err     error
}

func (writer *recordingWriter) Write(_ context.Context, topic, key string, payload []byte) error {
	writer.topic = topic
	writer.key = key
	writer.payload = append([]byte(nil), payload...)
	return writer.err
}

func TestPublisherEnforcesTopicKeyAndPayloadContract(t *testing.T) {
	t.Parallel()
	writer := &recordingWriter{}
	publisher, err := NewPublisher(writer)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"event_id":"a"}`)
	if err := publisher.Publish(context.Background(), "messages.accepted.v1", publisherKey, payload); err != nil {
		t.Fatal(err)
	}
	payload[2] = 'X'
	if writer.topic != "messages.accepted.v1" || writer.key != publisherKey || string(writer.payload) != `{"event_id":"a"}` {
		t.Fatalf("published record = %q %q %q", writer.topic, writer.key, writer.payload)
	}
	for _, invalid := range []struct{ topic, key string }{
		{"attacker.topic", publisherKey},
		{"messages.accepted.v1", "tenant:aggregate"},
		{"messages.accepted.v1", strings.ToUpper(publisherKey)},
	} {
		if err := publisher.Publish(context.Background(), invalid.topic, invalid.key, []byte(`{}`)); !errors.Is(err, ErrInvalidMessage) {
			t.Errorf("invalid publish (%q,%q) = %v", invalid.topic, invalid.key, err)
		}
	}
}

func TestPublisherAllowsProviderIngestQuarantineOutboxTopic(t *testing.T) {
	t.Parallel()
	writer := &recordingWriter{}
	publisher, err := NewPublisher(writer)
	if err != nil {
		t.Fatal(err)
	}
	if err := publisher.Publish(context.Background(), "provider.ingest.quarantined.v1", publisherKey, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if writer.topic != "provider.ingest.quarantined.v1" || writer.key != publisherKey {
		t.Fatalf("published record = %q %q", writer.topic, writer.key)
	}
}

func TestPublisherAllowsMediaActionOutboxTopics(t *testing.T) {
	t.Parallel()
	for _, topic := range []string{"media.action_requested.v1", "media.action_completed.v1"} {
		writer := &recordingWriter{}
		publisher, err := NewPublisher(writer)
		if err != nil {
			t.Fatal(err)
		}
		if err := publisher.Publish(context.Background(), topic, publisherKey, []byte(`{}`)); err != nil {
			t.Errorf("publish %s: %v", topic, err)
			continue
		}
		if writer.topic != topic || writer.key != publisherKey {
			t.Errorf("published record = %q %q, want topic %q", writer.topic, writer.key, topic)
		}
	}
}

func TestPublisherPreservesOnlySafeErrors(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		upstream error
		want     error
	}{
		{ErrUnauthorized, ErrUnauthorized},
		{ErrTimeout, ErrTimeout},
		{ErrMessageTooBig, ErrMessageTooBig},
		{errors.New("broker leaked sensitive response"), ErrUnavailable},
	} {
		publisher, err := NewPublisher(&recordingWriter{err: test.upstream})
		if err != nil {
			t.Fatal(err)
		}
		got := publisher.Publish(context.Background(), "messages.accepted.v1", publisherKey, []byte(`{}`))
		if !errors.Is(got, test.want) || strings.Contains(got.Error(), "sensitive") {
			t.Errorf("publisher error = %v, want %v", got, test.want)
		}
	}
}
