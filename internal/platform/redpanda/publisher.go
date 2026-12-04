// Package redpanda is the narrow broker boundary used by the transactional
// outbox relay. Retry/DLQ ownership remains in messaging/outbox and PostgreSQL.
package redpanda

import (
	"context"
	"errors"
	"strings"
)

var (
	ErrInvalidMessage = errors.New("invalid Redpanda message")
	ErrUnavailable    = errors.New("Redpanda unavailable")
)

const MaxPayloadBytes = 1024 * 1024

var topics = func() map[string]struct{} {
	result := make(map[string]struct{}, len(defaultTopics))
	for _, topic := range defaultTopics {
		result[topic] = struct{}{}
	}
	return result
}()

type Writer interface {
	Write(context.Context, string, string, []byte) error
}

type Publisher struct{ client Writer }

func NewPublisher(client Writer) (*Publisher, error) {
	if client == nil {
		return nil, ErrUnavailable
	}
	return &Publisher{client: client}, nil
}

func (publisher *Publisher) Publish(ctx context.Context, topic, key string, payload []byte) error {
	if publisher == nil || publisher.client == nil || ctx == nil || len(payload) < 2 || len(payload) > MaxPayloadBytes {
		return ErrInvalidMessage
	}
	if _, ok := topics[topic]; !ok || !validPartitionKey(key) {
		return ErrInvalidMessage
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	copy := append([]byte(nil), payload...)
	if err := publisher.client.Write(ctx, topic, key, copy); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrTimeout) || errors.Is(err, ErrClosed) ||
			errors.Is(err, ErrMessageTooBig) || errors.Is(err, ErrInvalidMessage) || errors.Is(err, ErrUnavailable) {
			return err
		}
		return ErrUnavailable
	}
	return nil
}

func validPartitionKey(value string) bool {
	if len(value) != 73 || strings.Count(value, ":") != 1 {
		return false
	}
	parts := strings.Split(value, ":")
	return len(parts) == 2 && validUUID(parts[0]) && validUUID(parts[1])
}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return value[14] >= '1' && value[14] <= '8' && strings.ContainsRune("89ab", rune(value[19]))
}
