package messaging

import (
	"context"
	"sort"
	"time"
)

type OutboxRepository interface {
	ClaimOutbox(context.Context, string, int, time.Time, time.Duration) ([]OutboxRecord, error)
	MarkOutboxPublished(context.Context, string, string, time.Time) error
	ReleaseOutbox(context.Context, string, string) error
}

type EventPublisher interface {
	Publish(context.Context, string, string, []byte) error
}

// PublishOutboxOnce is at-least-once. A crash after Publish but before Mark may
// duplicate an event; consumer inbox dedupe must absorb it. It cannot lose a row.
func PublishOutboxOnce(ctx context.Context, repository OutboxRepository, publisher EventPublisher, worker string, now time.Time, lease time.Duration, limit int) (int, error) {
	if repository == nil || publisher == nil || !safeID(worker) || now.IsZero() || lease <= 0 || limit <= 0 || limit > 1000 {
		return 0, ErrInvalidInput
	}
	records, err := repository.ClaimOutbox(ctx, worker, limit, now, lease)
	if err != nil {
		return 0, err
	}
	published := 0
	for _, record := range records {
		if err := ctx.Err(); err != nil {
			_ = repository.ReleaseOutbox(context.Background(), record.ID, worker)
			return published, err
		}
		if err := publisher.Publish(ctx, record.Topic, record.PartitionKey, record.Payload); err != nil {
			_ = repository.ReleaseOutbox(context.Background(), record.ID, worker)
			return published, err
		}
		if err := repository.MarkOutboxPublished(ctx, record.ID, worker, now); err != nil {
			return published, ErrPublishIncomplete
		}
		published++
	}
	return published, nil
}

func (s *MemoryStore) ClaimOutbox(ctx context.Context, worker string, limit int, now time.Time, lease time.Duration) ([]OutboxRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !safeID(worker) || limit <= 0 || limit > 1000 || now.IsZero() || lease <= 0 {
		return nil, ErrInvalidInput
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]string, 0, len(s.data.outbox))
	for id, record := range s.data.outbox {
		if record.PublishedAt.IsZero() && (record.ClaimedUntil.IsZero() || !record.ClaimedUntil.After(now)) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if len(ids) > limit {
		ids = ids[:limit]
	}
	result := make([]OutboxRecord, 0, len(ids))
	for _, id := range ids {
		record := s.data.outbox[id]
		record.ClaimedBy, record.ClaimedUntil = worker, now.Add(lease)
		s.data.outbox[id] = record
		record.Payload = append([]byte(nil), record.Payload...)
		result = append(result, record)
	}
	return result, nil
}

func (s *MemoryStore) MarkOutboxPublished(ctx context.Context, id, worker string, at time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.data.outbox[id]
	if !ok || record.ClaimedBy != worker || at.After(record.ClaimedUntil) {
		return errLeaseLost
	}
	record.PublishedAt, record.ClaimedBy, record.ClaimedUntil = at, "", time.Time{}
	s.data.outbox[id] = record
	return nil
}

func (s *MemoryStore) ReleaseOutbox(ctx context.Context, id, worker string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.data.outbox[id]
	if !ok || record.ClaimedBy != worker {
		return errLeaseLost
	}
	record.ClaimedBy, record.ClaimedUntil = "", time.Time{}
	s.data.outbox[id] = record
	return nil
}

var _ OutboxRepository = (*MemoryStore)(nil)
