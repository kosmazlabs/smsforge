package redpanda

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
)

const (
	consumerTopic = "messages.dispatch.v1"
	consumerKey   = "40000000-0000-4000-8000-00000000000a:a4300000-0000-4000-8000-000000000001"
)

type fakeConsumerClient struct {
	mu           sync.Mutex
	fetches      kgo.Fetches
	pollFn       func(context.Context) kgo.Fetches
	commitErr    error
	pingErr      error
	committed    []*kgo.Record
	beforeCommit func()
	closeFn      func()
	rebalances   atomic.Int32
	closes       atomic.Int32
	polls        atomic.Int32
}

type countingDecompressor struct{ calls atomic.Int32 }

func (decompressor *countingDecompressor) Decompress(
	source []byte,
	_ kgo.CompressionCodecType,
) ([]byte, error) {
	decompressor.calls.Add(1)
	return source, nil
}

func (client *fakeConsumerClient) PollRecords(ctx context.Context, _ int) kgo.Fetches {
	client.polls.Add(1)
	client.mu.Lock()
	pollFn := client.pollFn
	fetches := client.fetches
	client.mu.Unlock()
	if pollFn != nil {
		return pollFn(ctx)
	}
	return fetches
}

func (client *fakeConsumerClient) CommitRecords(_ context.Context, records ...*kgo.Record) error {
	client.mu.Lock()
	defer client.mu.Unlock()
	if client.beforeCommit != nil {
		client.beforeCommit()
	}
	client.committed = append(client.committed, records...)
	return client.commitErr
}

func (client *fakeConsumerClient) AllowRebalance()            { client.rebalances.Add(1) }
func (client *fakeConsumerClient) Ping(context.Context) error { return client.pingErr }
func (client *fakeConsumerClient) Close() {
	if client.closeFn != nil {
		client.closeFn()
	}
	client.closes.Add(1)
}

func TestConsumerHandlesThenCommitsAndCopiesPayload(t *testing.T) {
	t.Parallel()
	record := &kgo.Record{
		Topic: consumerTopic, Key: []byte(consumerKey), Value: []byte(`{"event_id":"safe"}`),
		Partition: 3, Offset: 41, Timestamp: time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC),
	}
	fake := &fakeConsumerClient{fetches: fetchRecords(record)}
	var handled atomic.Int32
	consumer := testConsumer(fake, MessageHandlerFunc(func(_ context.Context, message Message) error {
		handled.Add(1)
		if message.Topic != consumerTopic || message.Key != consumerKey ||
			message.Partition != 3 || message.Offset != 41 || string(message.Value) != `{"event_id":"safe"}` {
			t.Fatalf("message=%#v", message)
		}
		message.Value[2] = 'X'
		return nil
	}))
	processed, err := consumer.RunOnce(context.Background())
	if err != nil || processed != 1 || handled.Load() != 1 || fake.rebalances.Load() != 1 {
		t.Fatalf("processed=%d handled=%d rebalances=%d err=%v", processed, handled.Load(), fake.rebalances.Load(), err)
	}
	fake.mu.Lock()
	committed := append([]*kgo.Record(nil), fake.committed...)
	fake.mu.Unlock()
	if len(committed) != 1 || committed[0] != record || string(record.Value) != `{"event_id":"safe"}` {
		t.Fatalf("commit=%#v record=%q", committed, record.Value)
	}
}

func TestConsumerNeverCommitsHandlerOrValidationFailure(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name    string
		record  *kgo.Record
		handler MessageHandler
		want    error
	}{
		{
			name: "handler", record: validConsumerRecord(), want: ErrHandlerFailed,
			handler: MessageHandlerFunc(func(context.Context, Message) error {
				return errors.New("sensitive business failure")
			}),
		},
		{
			name: "topic", record: func() *kgo.Record {
				value := validConsumerRecord()
				value.Topic = "audit.events.v1"
				return value
			}(), want: ErrInvalidMessage,
			handler: MessageHandlerFunc(func(context.Context, Message) error {
				t.Fatal("invalid record reached handler")
				return nil
			}),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			fake := &fakeConsumerClient{fetches: fetchRecords(test.record)}
			processed, err := testConsumer(fake, test.handler).RunOnce(context.Background())
			fake.mu.Lock()
			commits := len(fake.committed)
			fake.mu.Unlock()
			if processed != 0 || !errors.Is(err, test.want) || commits != 0 ||
				(test.want == ErrHandlerFailed && err.Error() != ErrHandlerFailed.Error()) {
				t.Fatalf("processed=%d commits=%d err=%v", processed, commits, err)
			}
		})
	}
}

func TestConsumerCommitsUnknownMajorOnlyAfterDurableDeadLetter(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name     string
		storeErr error
		commits  int
		wantErr  error
	}{
		{name: "durable", commits: 1},
		{name: "store failure", storeErr: errors.New("sensitive dead-letter failure"), wantErr: ErrHandlerFailed},
	} {
		t.Run(test.name, func(t *testing.T) {
			var storeCalls atomic.Int32
			var stored atomic.Bool
			var committedBeforeStore atomic.Bool
			fake := &fakeConsumerClient{
				fetches: fetchRecords(validConsumerRecord()),
				beforeCommit: func() {
					if !stored.Load() {
						committedBeforeStore.Store(true)
					}
				},
			}
			handler := MessageHandlerFunc(func(context.Context, Message) error {
				storeCalls.Add(1)
				if test.storeErr != nil {
					return test.storeErr
				}
				stored.Store(true)
				return nil
			})

			processed, err := testConsumer(fake, handler).RunOnce(context.Background())
			fake.mu.Lock()
			commits := len(fake.committed)
			fake.mu.Unlock()
			if processed != test.commits || commits != test.commits || storeCalls.Load() != 1 ||
				committedBeforeStore.Load() || !errors.Is(err, test.wantErr) {
				t.Fatalf("processed=%d commits=%d stores=%d before_store=%v err=%v",
					processed, commits, storeCalls.Load(), committedBeforeStore.Load(), err)
			}
			if test.storeErr != nil && (err == nil || err.Error() != ErrHandlerFailed.Error()) {
				t.Fatalf("store detail leaked: %v", err)
			}
		})
	}
}

func TestConsumerMapsFetchAndCommitFailuresAndClosesOnce(t *testing.T) {
	t.Parallel()
	fetchFailure := &fakeConsumerClient{fetches: kgo.Fetches{{Topics: []kgo.FetchTopic{{
		Topic: consumerTopic, Partitions: []kgo.FetchPartition{{Partition: 1, Err: kerr.TopicAuthorizationFailed}},
	}}}}}
	if _, err := testConsumer(fetchFailure, MessageHandlerFunc(func(context.Context, Message) error { return nil })).
		RunOnce(context.Background()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("fetch error=%v", err)
	}

	commitFailure := &fakeConsumerClient{fetches: fetchRecords(validConsumerRecord()), commitErr: kerr.GroupAuthorizationFailed}
	consumer := testConsumer(commitFailure, MessageHandlerFunc(func(context.Context, Message) error { return nil }))
	if processed, err := consumer.RunOnce(context.Background()); processed != 0 || !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("processed=%d commit error=%v", processed, err)
	}
	_ = consumer.Close()
	_ = consumer.Close()
	if commitFailure.closes.Load() != 1 {
		t.Fatalf("closes=%d", commitFailure.closes.Load())
	}
	if _, err := consumer.RunOnce(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("run after close=%v", err)
	}
}

func TestVerifySubscriptionStashesFetchedRecordWithoutHandlerOrCommit(t *testing.T) {
	record := validConsumerRecord()
	fake := &fakeConsumerClient{}
	var handled atomic.Int32
	consumer := testConsumer(fake, MessageHandlerFunc(func(context.Context, Message) error {
		handled.Add(1)
		return nil
	}))
	fake.pollFn = func(context.Context) kgo.Fetches {
		consumer.assignment.assigned(context.Background(), nil, map[string][]int32{consumerTopic: {0}})
		return fetchRecords(record)
	}

	if err := consumer.VerifySubscription(context.Background(), testConsumerSubscription()); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	commitsBeforeRun := len(fake.committed)
	fake.mu.Unlock()
	if handled.Load() != 0 || commitsBeforeRun != 0 || fake.rebalances.Load() != 0 || fake.polls.Load() != 1 {
		t.Fatalf("preflight handled=%d commits=%d rebalances=%d polls=%d",
			handled.Load(), commitsBeforeRun, fake.rebalances.Load(), fake.polls.Load())
	}

	processed, err := consumer.RunOnce(context.Background())
	fake.mu.Lock()
	commitsAfterRun := append([]*kgo.Record(nil), fake.committed...)
	fake.mu.Unlock()
	if err != nil || processed != 1 || handled.Load() != 1 || fake.polls.Load() != 1 ||
		fake.rebalances.Load() != 1 || len(commitsAfterRun) != 1 || commitsAfterRun[0] != record {
		t.Fatalf("run processed=%d handled=%d commits=%d rebalances=%d polls=%d err=%v",
			processed, handled.Load(), len(commitsAfterRun), fake.rebalances.Load(), fake.polls.Load(), err)
	}
}

func TestConsumerCloseReleasesPendingPreflightBeforeClosingClient(t *testing.T) {
	record := validConsumerRecord()
	fake := &fakeConsumerClient{}
	var closeBeforeRebalance atomic.Bool
	consumer := testConsumer(fake, MessageHandlerFunc(func(context.Context, Message) error {
		t.Fatal("close invoked pending handler")
		return nil
	}))
	fake.pollFn = func(context.Context) kgo.Fetches {
		consumer.assignment.assigned(context.Background(), nil, map[string][]int32{consumerTopic: {0}})
		return fetchRecords(record)
	}
	fake.closeFn = func() {
		if fake.rebalances.Load() == 0 {
			closeBeforeRebalance.Store(true)
		}
	}
	if err := consumer.VerifySubscription(context.Background(), testConsumerSubscription()); err != nil {
		t.Fatal(err)
	}
	if err := consumer.Close(); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	commits := len(fake.committed)
	fake.mu.Unlock()
	if closeBeforeRebalance.Load() || fake.rebalances.Load() != 1 || fake.closes.Load() != 1 ||
		commits != 0 || consumer.pendingFetches != nil {
		t.Fatalf("close_before_rebalance=%v rebalances=%d closes=%d commits=%d pending=%v",
			closeBeforeRebalance.Load(), fake.rebalances.Load(), fake.closes.Load(), commits,
			consumer.pendingFetches != nil)
	}
}

func TestVerifySubscriptionRequiresExactIdentityAndMapsAuthorizationFailure(t *testing.T) {
	consumer := testConsumer(&fakeConsumerClient{}, MessageHandlerFunc(func(context.Context, Message) error {
		t.Fatal("preflight invoked handler")
		return nil
	}))
	consumer.assignment.assigned(context.Background(), nil, map[string][]int32{consumerTopic: {0}})
	for _, mutate := range []func(*ConsumerSubscription){
		func(value *ConsumerSubscription) { value.ClientID = "another-client" },
		func(value *ConsumerSubscription) { value.GroupID = "another-group" },
		func(value *ConsumerSubscription) { value.Topics = []string{"audit.events.v1"} },
		func(value *ConsumerSubscription) { value.MaxPollRecords = 2 },
	} {
		expected := testConsumerSubscription()
		mutate(&expected)
		if err := consumer.VerifySubscription(context.Background(), expected); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("mismatched subscription error=%v", err)
		}
	}

	unauthorized := &fakeConsumerClient{fetches: kgo.Fetches{{Topics: []kgo.FetchTopic{{
		Topic: consumerTopic, Partitions: []kgo.FetchPartition{{Partition: 0, Err: kerr.GroupAuthorizationFailed}},
	}}}}}
	consumer = testConsumer(unauthorized, MessageHandlerFunc(func(context.Context, Message) error {
		t.Fatal("authorization preflight invoked handler")
		return nil
	}))
	if err := consumer.VerifySubscription(context.Background(), testConsumerSubscription()); !errors.Is(err, ErrUnauthorized) || unauthorized.rebalances.Load() != 1 {
		t.Fatalf("authorization error=%v rebalances=%d", err, unauthorized.rebalances.Load())
	}
}

func TestVerifySubscriptionAssignmentTracksRevokeAndLoss(t *testing.T) {
	t.Parallel()
	assignment := newConsumerAssignment()
	assignment.assigned(context.Background(), nil, map[string][]int32{consumerTopic: {1, 2}})
	if !assignment.exact([]string{consumerTopic}) {
		t.Fatal("exact assignment was not observed")
	}
	assignment.revoked(context.Background(), nil, map[string][]int32{consumerTopic: {1}})
	if !assignment.exact([]string{consumerTopic}) {
		t.Fatal("partial revoke removed retained partition")
	}
	assignment.assigned(context.Background(), nil, map[string][]int32{consumerTopic: {3}})
	assignment.revoked(context.Background(), nil, map[string][]int32{consumerTopic: {2}})
	if !assignment.exact([]string{consumerTopic}) ||
		len(assignment.partitions[consumerTopic]) != 1 {
		t.Fatal("cooperative incremental assignment did not retain the newly assigned partition")
	}
	assignment.revoked(context.Background(), nil, map[string][]int32{consumerTopic: {3}})
	if assignment.exact([]string{consumerTopic}) {
		t.Fatal("full revoke retained assignment")
	}
	assignment.assigned(context.Background(), nil, map[string][]int32{consumerTopic: {3}, "audit.events.v1": {0}})
	if assignment.exact([]string{consumerTopic}) {
		t.Fatal("over-broad assignment accepted")
	}
	assignment.lost(context.Background(), nil, nil)
	if assignment.exact([]string{consumerTopic}) {
		t.Fatal("lost assignment retained ownership")
	}
}

func TestVerifySubscriptionNeverRacesRunPollAndHonorsWaiterContext(t *testing.T) {
	entered := make(chan struct{})
	var enteredOnce sync.Once
	fake := &fakeConsumerClient{pollFn: func(ctx context.Context) kgo.Fetches {
		enteredOnce.Do(func() { close(entered) })
		<-ctx.Done()
		return kgo.NewErrFetch(ctx.Err())
	}}
	consumer := testConsumer(fake, MessageHandlerFunc(func(context.Context, Message) error { return nil }))
	runContext, cancelRun := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		_, err := consumer.RunOnce(runContext)
		runDone <- err
	}()
	<-entered

	verifyContext, cancelVerify := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancelVerify()
	if err := consumer.VerifySubscription(verifyContext, testConsumerSubscription()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("contended verify error=%v", err)
	}
	if fake.polls.Load() != 1 {
		t.Fatalf("concurrent broker polls=%d", fake.polls.Load())
	}
	cancelRun()
	if err := <-runDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("run cancellation error=%v", err)
	}
}

func TestConsumerConstructionContextCancellationDoesNotCloseFranzLifetime(t *testing.T) {
	loaded, err := LoadRuntimeConfig(EnvironmentLocal, []string{"localhost:9092"}, false,
		env(map[string]string{"REDPANDA_PLAINTEXT_FIXTURE": "true"}))
	if err != nil {
		t.Fatal(err)
	}
	loaded.Client.ClientID = "media-gateway-action"
	loaded.Client.AllowedTopics = []string{consumerTopic}
	constructionContext, cancelConstruction := context.WithCancel(context.Background())
	consumer, err := NewVerifiableConsumer(constructionContext, ConsumerConfig{
		Client: loaded.Client, GroupID: "media-gateway-action-v1", Topics: []string{consumerTopic},
		MaxPollRecords: 1, HandlerTimeout: time.Second, CommitTimeout: time.Second,
	}, nil, MessageHandlerFunc(func(context.Context, Message) error { return nil }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = consumer.Close() })
	_, ok := consumer.inner.(*kgo.Client)
	if !ok {
		t.Fatalf("verifiable consumer callbacks missing: inner=%T", consumer.inner)
	}
	if consumer.assignment == nil {
		t.Fatal("verifiable consumer assignment tracker is nil")
	}
	cancelConstruction()

	operationContext, cancelOperation := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancelOperation()
	_, err = consumer.RunOnce(operationContext)
	if errors.Is(err, ErrClosed) {
		t.Fatalf("constructor context cancellation closed franz lifetime: %v", err)
	}
}

func TestNewConsumerRequiresExactLeastPrivilegeTopicSet(t *testing.T) {
	t.Parallel()
	loaded, err := LoadRuntimeConfig(EnvironmentLocal, []string{"localhost:9092"}, false,
		env(map[string]string{"REDPANDA_PLAINTEXT_FIXTURE": "true"}))
	if err != nil {
		t.Fatal(err)
	}
	loaded.Client.AllowedTopics = []string{consumerTopic}
	config := ConsumerConfig{
		Client: loaded.Client, GroupID: "provider-gateway-dispatch-v1", Topics: []string{consumerTopic},
		MaxPollRecords: 1, HandlerTimeout: time.Second, CommitTimeout: time.Second,
	}
	if _, err := newConsumer(context.Background(), config, nil,
		MessageHandlerFunc(func(context.Context, Message) error { return nil }),
		func(...kgo.Opt) (consumerFranzClient, error) { return &fakeConsumerClient{}, nil }); err != nil {
		t.Fatal(err)
	}
	config.Topics = append(config.Topics, "audit.events.v1")
	if _, err := newConsumer(context.Background(), config, nil,
		MessageHandlerFunc(func(context.Context, Message) error { return nil }),
		func(...kgo.Opt) (consumerFranzClient, error) { return &fakeConsumerClient{}, nil }); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("over-broad consume set accepted: %v", err)
	}
}

func TestRealFranzConsumerOptionsBoundAggregateFetchMemoryAtMaxBrokers(t *testing.T) {
	t.Parallel()
	brokers := make([]string, 32)
	for index := range brokers {
		brokers[index] = fmt.Sprintf("redpanda-%02d.local:9092", index)
	}
	loaded, err := LoadRuntimeConfig(EnvironmentLocal, brokers, false,
		env(map[string]string{"REDPANDA_PLAINTEXT_FIXTURE": "true"}))
	if err != nil {
		t.Fatal(err)
	}
	loaded.Client.AllowedTopics = []string{consumerTopic}
	consumer, err := NewConsumer(context.Background(), ConsumerConfig{
		Client: loaded.Client, GroupID: "provider-gateway-dispatch-v1", Topics: []string{consumerTopic},
		MaxPollRecords: maxConsumerPollRecords, HandlerTimeout: time.Second, CommitTimeout: time.Second,
	}, nil, MessageHandlerFunc(func(context.Context, Message) error { return nil }))
	if err != nil {
		t.Fatalf("real franz consumer options rejected: %v", err)
	}
	t.Cleanup(func() { _ = consumer.Close() })

	franz, ok := consumer.inner.(*kgo.Client)
	if !ok {
		t.Fatalf("consumer inner type = %T", consumer.inner)
	}
	if consumer.assignment != nil {
		t.Fatal("standard consumer unexpectedly enabled assignment tracking")
	}
	if err := consumer.VerifySubscription(context.Background(), ConsumerSubscription{
		ClientID: loaded.Client.ClientID, GroupID: "provider-gateway-dispatch-v1",
		Topics: []string{consumerTopic}, MaxPollRecords: maxConsumerPollRecords,
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("standard consumer exposed unverifiable assignment: %v", err)
	}
	fetchMax := int32(maxConsumerPollRecords * (MaxMessageBytes + protocolOverheadBytes))
	for _, check := range []struct {
		name   string
		option any
		want   any
	}{
		{"max concurrent fetches", kgo.MaxConcurrentFetches, maxConcurrentConsumerFetches},
		{"fetch max bytes", kgo.FetchMaxBytes, fetchMax},
		{"fetch max partition bytes", kgo.FetchMaxPartitionBytes, int32(MaxMessageBytes + protocolOverheadBytes)},
		{"broker max read bytes", kgo.BrokerMaxReadBytes, fetchMax + int32(protocolOverheadBytes)},
		{"broker max write bytes", kgo.BrokerMaxWriteBytes, int32(protocolOverheadBytes)},
		{"producer batch max bytes", kgo.ProducerBatchMaxBytes, int32(protocolOverheadBytes)},
	} {
		if got := franz.OptValue(check.option); got != check.want {
			t.Errorf("%s = %v (%T), want %v (%T)", check.name, got, got, check.want, check.want)
		}
	}
	if _, ok := franz.OptValue(kgo.WithDecompressor).(uncompressedOnlyDecompressor); !ok {
		t.Fatalf("consumer decompressor = %T, want strict uncompressed-only policy",
			franz.OptValue(kgo.WithDecompressor))
	}

	concurrentFetches, ok := franz.OptValue(kgo.MaxConcurrentFetches).(int)
	if !ok {
		t.Fatalf("max concurrent fetch type = %T", franz.OptValue(kgo.MaxConcurrentFetches))
	}
	brokerReadMax, ok := franz.OptValue(kgo.BrokerMaxReadBytes).(int32)
	if !ok {
		t.Fatalf("broker max read type = %T", franz.OptValue(kgo.BrokerMaxReadBytes))
	}
	if got := concurrentFetches * int(brokerReadMax); got != maxAggregateConsumerFetchResponseBytes {
		t.Fatalf("aggregate concurrent response ceiling = %d, want %d", got, maxAggregateConsumerFetchResponseBytes)
	}
}

func TestConsumerDecompressorRejectsEveryCompressedCodecWithoutAllocation(t *testing.T) {
	decompressor := uncompressedOnlyDecompressor{}
	compressed := []byte{0x28, 0xb5, 0x2f, 0xfd}
	for _, codec := range []kgo.CompressionCodecType{
		kgo.CodecGzip,
		kgo.CodecSnappy,
		kgo.CodecLz4,
		kgo.CodecZstd,
	} {
		codec := codec
		t.Run(fmt.Sprintf("codec-%d", codec), func(t *testing.T) {
			if output, err := decompressor.Decompress(compressed, codec); output != nil || !errors.Is(err, ErrCompressedBatch) {
				t.Fatalf("output=%x err=%v", output, err)
			}
			var callErr error
			allocations := testing.AllocsPerRun(1000, func() {
				_, callErr = decompressor.Decompress(compressed, codec)
			})
			if !errors.Is(callErr, ErrCompressedBatch) || allocations != 0 {
				t.Fatalf("err=%v allocations=%f", callErr, allocations)
			}
		})
	}
}

func TestConsumerDecompressorCodecNoneInterfacePassthrough(t *testing.T) {
	t.Parallel()
	decompressor := uncompressedOnlyDecompressor{}
	source := []byte("interface-contract-passthrough")
	output, err := decompressor.Decompress(source, kgo.CodecNone)
	if err != nil || string(output) != string(source) || &output[0] != &source[0] {
		t.Fatalf("passthrough output=%q err=%v", output, err)
	}
	large := make([]byte, 2*(MaxMessageBytes+protocolOverheadBytes))
	if output, err = decompressor.Decompress(large, kgo.CodecNone); err != nil || len(output) != len(large) {
		t.Fatalf("direct CodecNone contract unexpectedly imposed a size policy: output=%d err=%v", len(output), err)
	}
}

func TestVendoredCodecNonePreflightRejectsLyingCountWithoutHeapAmplification(t *testing.T) {
	const largeRawValueBytes = 64 * 1024
	rawRecords := encodeKafkaRecords(kmsg.Record{
		OffsetDelta: 0,
		Value:       bytes.Repeat([]byte{'x'}, largeRawValueBytes),
	})
	// The declaration is chosen to match the raw byte length. The old parser
	// could therefore use it to allocate three large record slices even though
	// the body frames exactly one record.
	declaredRecords := int32(len(rawRecords))
	partition := crcValidCodecNonePartition(0, 0, declaredRecords, rawRecords)
	decompressor := &countingDecompressor{}
	parse := func() kgo.FetchPartition {
		fetch, _ := kgo.ProcessFetchPartition(kgo.ProcessFetchPartitionOpts{
			Topic: consumerTopic, Partition: 0, Offset: 0,
		}, partition, decompressor, nil)
		return fetch
	}

	fetch := parse()
	if fetch.Err == nil || !strings.Contains(fetch.Err.Error(), "declared record count") ||
		!strings.Contains(fetch.Err.Error(), "framed count 1") {
		t.Fatalf("lying record-count error = %v", fetch.Err)
	}
	if len(fetch.Records) != 0 {
		t.Fatalf("lying record count returned %d records", len(fetch.Records))
	}
	if calls := decompressor.calls.Load(); calls != 0 {
		t.Fatalf("CodecNone unexpectedly called custom decompressor %d times", calls)
	}

	benchmark := testing.Benchmark(func(benchmark *testing.B) {
		benchmark.ReportAllocs()
		for iteration := 0; iteration < benchmark.N; iteration++ {
			if parsed := parse(); parsed.Err == nil {
				benchmark.Fatal("lying record count unexpectedly passed preflight")
			}
		}
	})
	allocationLimit := int64(2*len(partition.RecordBatches) + 64*1024)
	if allocated := benchmark.AllocedBytesPerOp(); allocated > allocationLimit {
		t.Fatalf("lying-count rejection allocated %d bytes/op, want <= %d", allocated, allocationLimit)
	}
	if calls := decompressor.calls.Load(); calls != 0 {
		t.Fatalf("CodecNone unexpectedly called custom decompressor during benchmark %d times", calls)
	}
}

func TestVendoredCodecNonePreflightRejectsMalformedHeaderCount(t *testing.T) {
	rawRecords := encodeKafkaRecords(kmsg.Record{OffsetDelta: 0, Value: []byte("safe")})
	// The canonical zero header count is the final one-byte varint. Ten headers
	// cannot fit in the empty remaining record body, while the outer record and
	// batch lengths and CRC remain internally consistent.
	rawRecords[len(rawRecords)-1] = 0x14
	decompressor := &countingDecompressor{}
	fetch, _ := kgo.ProcessFetchPartition(kgo.ProcessFetchPartitionOpts{
		Topic: consumerTopic, Partition: 0, Offset: 0,
	}, crcValidCodecNonePartition(0, 0, 1, rawRecords), decompressor, nil)
	if fetch.Err == nil || !strings.Contains(fetch.Err.Error(), "invalid record header count") {
		t.Fatalf("malformed header-count error = %v", fetch.Err)
	}
	if len(fetch.Records) != 0 || decompressor.calls.Load() != 0 {
		t.Fatalf("malformed batch records=%d decompressor calls=%d", len(fetch.Records), decompressor.calls.Load())
	}
}

func TestVendoredCodecNonePreflightPreservesValidLargeCountBatch(t *testing.T) {
	const recordCount = 1001
	records := make([]kmsg.Record, 0, recordCount)
	for index := 0; index < recordCount; index++ {
		record := kmsg.Record{OffsetDelta: int32(index), Value: []byte("v")}
		if index == 0 {
			record.Headers = []kmsg.Header{{Key: "trace", Value: []byte("safe")}}
		}
		records = append(records, record)
	}
	decompressor := &countingDecompressor{}
	fetch, nextOffset := kgo.ProcessFetchPartition(kgo.ProcessFetchPartitionOpts{
		Topic: consumerTopic, Partition: 0, Offset: 100,
	}, crcValidCodecNonePartition(100, recordCount-1, recordCount, encodeKafkaRecords(records...)), decompressor, nil)
	if fetch.Err != nil || len(fetch.Records) != recordCount || nextOffset != 100+recordCount {
		t.Fatalf("valid large-count batch records=%d next=%d err=%v", len(fetch.Records), nextOffset, fetch.Err)
	}
	if fetch.Records[0].Offset != 100 || fetch.Records[recordCount-1].Offset != 100+recordCount-1 ||
		len(fetch.Records[0].Headers) != 1 || fetch.Records[0].Headers[0].Key != "trace" {
		t.Fatalf("valid large-count batch boundaries were not preserved")
	}
	if calls := decompressor.calls.Load(); calls != 0 {
		t.Fatalf("CodecNone unexpectedly called custom decompressor %d times", calls)
	}
}

func TestVendoredCodecNonePreflightPreservesCompactedEmptyBatch(t *testing.T) {
	decompressor := &countingDecompressor{}
	fetch, nextOffset := kgo.ProcessFetchPartition(kgo.ProcessFetchPartitionOpts{
		Topic: consumerTopic, Partition: 0, Offset: 500,
	}, crcValidCodecNonePartition(500, 7, 0, nil), decompressor, nil)
	if fetch.Err != nil || len(fetch.Records) != 0 || nextOffset != 508 {
		t.Fatalf("compacted-empty batch records=%d next=%d err=%v", len(fetch.Records), nextOffset, fetch.Err)
	}
	if calls := decompressor.calls.Load(); calls != 0 {
		t.Fatalf("CodecNone unexpectedly called custom decompressor %d times", calls)
	}
}

func encodeKafkaRecords(records ...kmsg.Record) []byte {
	var encoded []byte
	for index := range records {
		record := records[index]
		record.Length = 0
		// Length=0 always has a one-byte varint prefix. Everything after that
		// prefix is independent of Length, so this first pass gives the exact
		// body length even when the final length varint needs more bytes.
		placeholder := record.AppendTo(nil)
		record.Length = int32(len(placeholder) - 1)
		encoded = append(encoded, record.AppendTo(nil)...)
	}
	return encoded
}

func crcValidCodecNonePartition(
	firstOffset int64,
	lastOffsetDelta int32,
	numRecords int32,
	records []byte,
) *kmsg.FetchResponseTopicPartition {
	const recordBatchFieldsAfterLength = 49
	batch := kmsg.RecordBatch{
		FirstOffset: firstOffset, Length: int32(recordBatchFieldsAfterLength + len(records)),
		Magic: 2, LastOffsetDelta: lastOffsetDelta, NumRecords: numRecords, Records: records,
	}
	wire := batch.AppendTo(nil)
	binary.BigEndian.PutUint32(
		wire[17:21],
		crc32.Checksum(wire[21:], crc32.MakeTable(crc32.Castagnoli)),
	)
	return &kmsg.FetchResponseTopicPartition{Partition: 0, RecordBatches: wire}
}

func testConsumer(client consumerFranzClient, handler MessageHandler) *Consumer {
	operation := make(chan struct{}, 1)
	operation <- struct{}{}
	lifetime, cancelLifetime := context.WithCancel(context.Background())
	return &Consumer{
		inner: client, handler: handler, allowedTopics: map[string]struct{}{consumerTopic: {}},
		subscription: testConsumerSubscription(), assignment: newConsumerAssignment(), operation: operation,
		lifetime: lifetime, cancelLifetime: cancelLifetime,
		maxPollRecords: 1, handlerTimeout: time.Second, commitTimeout: time.Second, pingTimeout: time.Second,
	}
}

func testConsumerSubscription() ConsumerSubscription {
	return ConsumerSubscription{
		ClientID: "media-gateway-action", GroupID: "media-gateway-action-v1",
		Topics: []string{consumerTopic}, MaxPollRecords: 1,
	}
}

func validConsumerRecord() *kgo.Record {
	return &kgo.Record{Topic: consumerTopic, Key: []byte(consumerKey), Value: []byte(`{"event_id":"safe"}`)}
}

func fetchRecords(records ...*kgo.Record) kgo.Fetches {
	return kgo.Fetches{{Topics: []kgo.FetchTopic{{
		Topic: consumerTopic, Partitions: []kgo.FetchPartition{{Partition: 0, Records: records}},
	}}}}
}
