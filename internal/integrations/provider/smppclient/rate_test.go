package smppclient

import (
	"context"
	"sync"
	"testing"
	"time"
)

type deterministicRateClock struct {
	mu    sync.Mutex
	now   time.Time
	waits []time.Duration
}

func (clock *deterministicRateClock) Now() time.Time {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	return clock.now
}

func (clock *deterministicRateClock) Wait(ctx context.Context, delay time.Duration) error {
	if ctx == nil || delay <= 0 {
		return ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	clock.mu.Lock()
	clock.waits = append(clock.waits, delay)
	clock.now = clock.now.Add(delay)
	clock.mu.Unlock()
	return nil
}

func (clock *deterministicRateClock) Waits() []time.Duration {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	return append([]time.Duration(nil), clock.waits...)
}

func newDeterministicRateClient(t *testing.T, maximum uint32, clock *deterministicRateClock) *Client {
	t.Helper()
	config := testClientConfig("127.0.0.1:2775")
	config.MaxTPS = maximum
	client, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	client.rateNow = clock.Now
	client.rateWait = clock.Wait
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func TestEffectiveTPSDecreaseImmediatelyChangesDeterministicPacing(t *testing.T) {
	clock := &deterministicRateClock{now: time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)}
	client := newDeterministicRateClient(t, 100, clock)
	if stats := client.Stats(); stats.EffectiveTPS != 100 {
		t.Fatalf("initial stats = %#v", stats)
	}
	if err := client.waitRate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if waits := clock.Waits(); len(waits) != 0 {
		t.Fatalf("first slot unexpectedly waited: %v", waits)
	}

	client.observeSubmitStatus(StatusThrottled)
	if stats := client.Stats(); stats.EffectiveTPS != 50 {
		t.Fatalf("throttled stats = %#v", stats)
	}
	if err := client.waitRate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := client.waitRate(context.Background()); err != nil {
		t.Fatal(err)
	}
	waits := clock.Waits()
	want := rateInterval(50)
	if len(waits) != 2 || waits[0] != want || waits[1] != want || want != 2*rateInterval(100) {
		t.Fatalf("adaptive waits = %v, want two %v slots", waits, want)
	}
}

func TestEffectiveTPSMinimumRecoveryAndMaximumAreBounded(t *testing.T) {
	clock := &deterministicRateClock{now: time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)}
	client := newDeterministicRateClient(t, 8, clock)
	client.observeSubmitStatus(StatusQueueFull)
	client.observeSubmitStatus(StatusThrottled)
	client.observeSubmitStatus(StatusQueueFull)
	client.observeSubmitStatus(StatusThrottled)
	if stats := client.Stats(); stats.EffectiveTPS != effectiveTPSMinimum || stats.CurrentWindow != 1 {
		t.Fatalf("minimum stats = %#v", stats)
	}

	for index := uint32(1); index < effectiveTPSSuccessThreshold; index++ {
		client.observeSubmitStatus(StatusOK)
	}
	if current := client.Stats().EffectiveTPS; current != effectiveTPSMinimum {
		t.Fatalf("premature recovery = %d", current)
	}
	client.observeSubmitStatus(StatusQueueFull)
	for index := uint32(1); index < effectiveTPSSuccessThreshold; index++ {
		client.observeSubmitStatus(StatusOK)
	}
	if current := client.Stats().EffectiveTPS; current != effectiveTPSMinimum {
		t.Fatalf("throttle did not reset success threshold: %d", current)
	}
	client.observeSubmitStatus(StatusOK)
	if current := client.Stats().EffectiveTPS; current != 6 {
		t.Fatalf("first additive recovery = %d", current)
	}
	for index := uint32(0); index < effectiveTPSSuccessThreshold; index++ {
		client.observeSubmitStatus(StatusOK)
	}
	if current := client.Stats().EffectiveTPS; current != 8 {
		t.Fatalf("maximum clamp = %d", current)
	}
	for index := uint32(0); index < effectiveTPSSuccessThreshold; index++ {
		client.observeSubmitStatus(StatusOK)
	}
	if current := client.Stats().EffectiveTPS; current != 8 {
		t.Fatalf("maximum exceeded = %d", current)
	}
}

func TestEffectiveTPSLimiterIsConcurrentAndBounded(t *testing.T) {
	limiter := newEffectiveTPSLimiter(1000)
	if limiter == nil {
		t.Fatal("limiter construction failed")
	}
	start := make(chan struct{})
	var wait sync.WaitGroup
	for worker := 0; worker < 24; worker++ {
		worker := worker
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			for index := 0; index < 1000; index++ {
				switch (worker + index) % 3 {
				case 0:
					limiter.Throttled()
				case 1:
					limiter.Succeeded()
				default:
					limiter.Current()
				}
			}
		}()
	}
	close(start)
	wait.Wait()
	if current := limiter.Current(); current < effectiveTPSMinimum || current > 1000 {
		t.Fatalf("concurrent current = %d", current)
	}
}
