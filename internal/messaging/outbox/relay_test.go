package outbox

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/redpanda"
)

type relayRepository struct {
	mu       sync.Mutex
	records  []Record
	claimErr error
	claims   int
	marked   int
	released int
	failed   int
	failures []string
}

func (repository *relayRepository) Claim(context.Context, string, int, time.Duration) ([]Record, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.claims++
	return append([]Record(nil), repository.records...), repository.claimErr
}

func (repository *relayRepository) MarkPublished(context.Context, string, string) error {
	repository.mu.Lock()
	repository.marked++
	repository.mu.Unlock()
	return nil
}

func (repository *relayRepository) Release(context.Context, string, string) error {
	repository.mu.Lock()
	repository.released++
	repository.mu.Unlock()
	return nil
}

func (repository *relayRepository) Fail(
	_ context.Context,
	_, _, code string,
	_ time.Duration,
	_ int,
	_ string,
) (string, error) {
	repository.mu.Lock()
	repository.failed++
	repository.failures = append(repository.failures, code)
	repository.mu.Unlock()
	return "retry_scheduled", nil
}

type relayPublisher struct {
	mu       sync.Mutex
	calls    int
	err      error
	topics   []string
	keys     []string
	payloads [][]byte
}

type relayWriter struct {
	mu      sync.Mutex
	topic   string
	key     string
	payload []byte
	calls   int
}

func (writer *relayWriter) Write(_ context.Context, topic, key string, payload []byte) error {
	writer.mu.Lock()
	defer writer.mu.Unlock()
	writer.calls++
	writer.topic = topic
	writer.key = key
	writer.payload = append([]byte(nil), payload...)
	return nil
}

func (publisher *relayPublisher) Publish(_ context.Context, topic, key string, payload []byte) error {
	publisher.mu.Lock()
	defer publisher.mu.Unlock()
	publisher.calls++
	publisher.topics = append(publisher.topics, topic)
	publisher.keys = append(publisher.keys, key)
	publisher.payloads = append(publisher.payloads, append([]byte(nil), payload...))
	return publisher.err
}

type relayIDs struct{}

func (relayIDs) NewID() (string, error) { return "a0000000-0000-4000-8000-000000000099", nil }

type relayBackoff struct{}

func (relayBackoff) Delay(int) time.Duration { return time.Second }

type relayScheduler struct {
	mu      sync.Mutex
	delays  []time.Duration
	started chan struct{}
	onWait  func(int)
}

func (scheduler *relayScheduler) Wait(ctx context.Context, delay, _ time.Duration) error {
	scheduler.mu.Lock()
	scheduler.delays = append(scheduler.delays, delay)
	count := len(scheduler.delays)
	started := scheduler.started
	onWait := scheduler.onWait
	scheduler.mu.Unlock()
	if started != nil && count == 1 {
		close(started)
	}
	if onWait != nil {
		onWait(count)
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
		return nil
	}
}

func validRecord() Record {
	const tenantID = "a0000000-0000-4000-8000-000000000001"
	const messageID = "a0000000-0000-4000-8000-000000000002"
	return Record{ID: "a0000000-0000-4000-8000-000000000003", TenantID: tenantID, AggregateID: messageID,
		Topic: "messages.accepted.v1", PartitionKey: tenantID + ":" + messageID,
		Payload: []byte(`{"event_id":"a0000000-0000-4000-8000-000000000003"}`)}
}

func newRelayForTest(t *testing.T, repository *relayRepository, publisher *relayPublisher) *Relay {
	t.Helper()
	relay, err := NewRelay(repository, publisher, relayIDs{}, relayBackoff{}, Options{
		WorkerID: "relay-a", Lease: 30 * time.Second, Limit: 10, MaxAttempts: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	return relay
}

func TestRelayPublishesThenMarks(t *testing.T) {
	t.Parallel()
	repository := &relayRepository{records: []Record{validRecord()}}
	publisher := &relayPublisher{}
	count, err := newRelayForTest(t, repository, publisher).RunOnce(context.Background())
	if err != nil || count != 1 || publisher.calls != 1 || repository.marked != 1 || repository.failed != 0 {
		t.Fatalf("count=%d publish=%d mark=%d fail=%d err=%v", count, publisher.calls, repository.marked, repository.failed, err)
	}
}

func TestRelayBrokerFailureSchedulesBoundedRetry(t *testing.T) {
	t.Parallel()
	repository := &relayRepository{records: []Record{validRecord()}}
	publisher := &relayPublisher{err: errors.New("broker unavailable")}
	count, err := newRelayForTest(t, repository, publisher).RunOnce(context.Background())
	if !errors.Is(err, ErrPublish) || count != 0 || repository.failed != 1 || repository.marked != 0 {
		t.Fatalf("count=%d fail=%d mark=%d err=%v", count, repository.failed, repository.marked, err)
	}
}

func TestRelayDispatchTopicsWithPersistedEpochPublishExactlyOnce(t *testing.T) {
	t.Parallel()
	for _, topic := range []string{"messages.dispatch.v1", "messages.priority.otp.v1"} {
		topic := topic
		t.Run(topic, func(t *testing.T) {
			t.Parallel()
			record := validRecord()
			record.Topic = topic
			record.DeploymentEpoch = 7
			repository := &relayRepository{records: []Record{record}}
			publisher := &relayPublisher{}
			count, err := newRelayForTest(t, repository, publisher).RunOnce(context.Background())
			if err != nil || count != 1 || publisher.calls != 1 || repository.marked != 1 || repository.failed != 0 {
				t.Fatalf("count=%d publish=%d mark=%d fail=%d err=%v", count, publisher.calls, repository.marked, repository.failed, err)
			}
			if len(publisher.topics) != 1 || publisher.topics[0] != topic ||
				len(publisher.keys) != 1 || publisher.keys[0] != record.PartitionKey ||
				len(publisher.payloads) != 1 || !bytes.Equal(publisher.payloads[0], record.Payload) {
				t.Fatalf("published topics=%v keys=%v payloads=%q", publisher.topics, publisher.keys, publisher.payloads)
			}
		})
	}
}

func TestRelayPriorityOTPPublishesThroughClosedBrokerBoundary(t *testing.T) {
	t.Parallel()
	record := validRecord()
	record.Topic = "messages.priority.otp.v1"
	record.DeploymentEpoch = 7
	repository := &relayRepository{records: []Record{record}}
	writer := &relayWriter{}
	publisher, err := redpanda.NewPublisher(writer)
	if err != nil {
		t.Fatal(err)
	}
	relay, err := NewRelay(repository, publisher, relayIDs{}, relayBackoff{}, Options{
		WorkerID: "relay-otp", Lease: 30 * time.Second, Limit: 10, MaxAttempts: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	count, err := relay.RunOnce(context.Background())
	if err != nil || count != 1 || repository.marked != 1 || repository.failed != 0 {
		t.Fatalf("count=%d mark=%d fail=%d err=%v", count, repository.marked, repository.failed, err)
	}
	writer.mu.Lock()
	defer writer.mu.Unlock()
	if writer.calls != 1 || writer.topic != record.Topic || writer.key != record.PartitionKey ||
		!bytes.Equal(writer.payload, record.Payload) {
		t.Fatalf("calls=%d topic=%q key=%q payload=%q", writer.calls, writer.topic, writer.key, writer.payload)
	}
}

func TestRelayDispatchTopicsWithoutPersistedEpochNeverReachBroker(t *testing.T) {
	t.Parallel()
	for _, topic := range []string{"messages.dispatch.v1", "messages.priority.otp.v1"} {
		topic := topic
		t.Run(topic, func(t *testing.T) {
			t.Parallel()
			record := validRecord()
			record.Topic = topic
			repository := &relayRepository{records: []Record{record}}
			publisher := &relayPublisher{}
			count, err := newRelayForTest(t, repository, publisher).RunOnce(context.Background())
			if err != nil || count != 0 || publisher.calls != 0 || repository.failed != 1 || repository.marked != 0 {
				t.Fatalf("count=%d publish=%d mark=%d fail=%d err=%v", count, publisher.calls, repository.marked, repository.failed, err)
			}
		})
	}
}

func TestRelayEpochValidationUsesExactDispatchTopicsAndTenantPartition(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		topic string
		key   string
		epoch uint64
	}{
		{name: "non dispatch epoch", topic: "messages.accepted.v1", epoch: 7},
		{name: "otp lookalike", topic: "messages.priority.otp.v2", epoch: 7},
		{name: "otp tenant mismatch", topic: "messages.priority.otp.v1", key: "a0000000-0000-4000-8000-000000000099:a0000000-0000-4000-8000-000000000002", epoch: 7},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			record := validRecord()
			record.Topic = test.topic
			record.DeploymentEpoch = test.epoch
			if test.key != "" {
				record.PartitionKey = test.key
			}
			repository := &relayRepository{records: []Record{record}}
			publisher := &relayPublisher{}
			count, err := newRelayForTest(t, repository, publisher).RunOnce(context.Background())
			if err != nil || count != 0 || publisher.calls != 0 || repository.failed != 1 || repository.marked != 0 {
				t.Fatalf("count=%d publish=%d mark=%d fail=%d err=%v", count, publisher.calls, repository.marked, repository.failed, err)
			}
		})
	}
}

func TestRelayCancellationReleasesLease(t *testing.T) {
	t.Parallel()
	repository := &relayRepository{records: []Record{validRecord()}}
	publisher := &relayPublisher{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	count, err := newRelayForTest(t, repository, publisher).RunOnce(ctx)
	if !errors.Is(err, context.Canceled) || count != 0 || publisher.calls != 0 || repository.released != 1 {
		t.Fatalf("count=%d publish=%d release=%d err=%v", count, publisher.calls, repository.released, err)
	}
}

func TestRelayWorkloadIdleWaitIsCancellationAware(t *testing.T) {
	t.Parallel()
	repository := &relayRepository{}
	publisher := &relayPublisher{}
	started := make(chan struct{})
	scheduler := &blockingRelayScheduler{started: started}
	relay, err := NewRelay(repository, publisher, relayIDs{}, relayBackoff{}, Options{
		WorkerID: "relay-idle", Lease: 30 * time.Second, Limit: 10, MaxAttempts: 5,
		Scheduler: scheduler,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- relay.Run(ctx) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("relay did not enter idle wait")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run cancellation = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("relay did not stop on cancellation")
	}
	if scheduler.delay != 500*time.Millisecond {
		t.Fatalf("idle delay = %v", scheduler.delay)
	}
}

func TestRelayWorkloadUsesCappedErrorBackoff(t *testing.T) {
	t.Parallel()
	repository := &relayRepository{claimErr: errors.New("database unavailable")}
	publisher := &relayPublisher{}
	ctx, cancel := context.WithCancel(context.Background())
	scheduler := &relayScheduler{onWait: func(count int) {
		if count == 5 {
			cancel()
		}
	}}
	relay, err := NewRelay(repository, publisher, relayIDs{}, relayBackoff{}, Options{
		WorkerID: "relay-backoff", Lease: 30 * time.Second, Limit: 10, MaxAttempts: 5,
		ErrorBase: 100 * time.Millisecond, ErrorMax: 400 * time.Millisecond,
		PollJitter: time.Millisecond, Scheduler: scheduler,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := relay.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run error = %v", err)
	}
	scheduler.mu.Lock()
	delays := append([]time.Duration(nil), scheduler.delays...)
	scheduler.mu.Unlock()
	want := []time.Duration{100 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond, 400 * time.Millisecond, 400 * time.Millisecond}
	if len(delays) != len(want) {
		t.Fatalf("backoff delays = %v", delays)
	}
	for index := range want {
		if delays[index] != want[index] {
			t.Errorf("delay %d = %v, want %v", index, delays[index], want[index])
		}
	}
}

func TestRelayFullBatchStillWaitsBeforeNextPoll(t *testing.T) {
	t.Parallel()
	repository := &relayRepository{records: []Record{validRecord()}}
	publisher := &relayPublisher{}
	ctx, cancel := context.WithCancel(context.Background())
	scheduler := &relayScheduler{onWait: func(int) { cancel() }}
	relay, err := NewRelay(repository, publisher, relayIDs{}, relayBackoff{}, Options{
		WorkerID: "relay-active", Lease: 30 * time.Second, Limit: 1, MaxAttempts: 5,
		ActiveDelay: 17 * time.Millisecond, Scheduler: scheduler,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := relay.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run error = %v", err)
	}
	scheduler.mu.Lock()
	defer scheduler.mu.Unlock()
	if len(scheduler.delays) != 1 || scheduler.delays[0] != 17*time.Millisecond {
		t.Fatalf("active delays = %v", scheduler.delays)
	}
}

func TestTimerSchedulerChecksCancellationBeforeJitterRead(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := (timerScheduler{random: bytes.NewReader(nil)}).Wait(ctx, time.Second, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled scheduler = %v", err)
	}
}

type blockingRelayScheduler struct {
	started chan struct{}
	delay   time.Duration
}

func (scheduler *blockingRelayScheduler) Wait(ctx context.Context, delay, _ time.Duration) error {
	scheduler.delay = delay
	close(scheduler.started)
	<-ctx.Done()
	return ctx.Err()
}
