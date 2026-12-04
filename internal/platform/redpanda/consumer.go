package redpanda

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/sasl"
)

var ErrHandlerFailed = errors.New("Redpanda message handler failed")

const (
	maxConsumerPollRecords       = 16
	maxConcurrentConsumerFetches = 2
	subscriptionProbePollTimeout = 100 * time.Millisecond
	// This is the hard aggregate ceiling for concurrently accepted broker
	// wire response bytes at the largest allowed poll size. Compressed codecs
	// are rejected before decode by the consumer option below.
	// FetchMaxBytes supplies the per-fetch target; BrokerMaxReadBytes supplies
	// the per-response hard ceiling used in this calculation.
	maxAggregateConsumerFetchResponseBytes = maxConcurrentConsumerFetches *
		(maxConsumerPollRecords*(MaxMessageBytes+protocolOverheadBytes) + protocolOverheadBytes)
)

// handlerFailure preserves the public, PII-safe error text while retaining
// machine-readable causes for a workload's retry/poison policy.
type handlerFailure struct{ causes []error }

func (failure handlerFailure) Error() string { return ErrHandlerFailed.Error() }

func (failure handlerFailure) Unwrap() []error {
	return append([]error{ErrHandlerFailed}, failure.causes...)
}

type ConsumerConfig struct {
	Client         Config
	GroupID        string
	Topics         []string
	MaxPollRecords int
	HandlerTimeout time.Duration
	CommitTimeout  time.Duration
}

// ConsumerSubscription is the immutable, non-secret identity of a group
// consumer. VerifySubscription requires an exact match before it performs any
// broker operation.
type ConsumerSubscription struct {
	ClientID       string
	GroupID        string
	Topics         []string
	MaxPollRecords int
}

type Message struct {
	Topic     string
	Key       string
	Value     []byte
	Partition int32
	Offset    int64
	Timestamp time.Time
}

type MessageHandler interface {
	HandleMessage(context.Context, Message) error
}

type MessageHandlerFunc func(context.Context, Message) error

func (handler MessageHandlerFunc) HandleMessage(ctx context.Context, message Message) error {
	return handler(ctx, message)
}

type consumerFranzClient interface {
	PollRecords(context.Context, int) kgo.Fetches
	CommitRecords(context.Context, ...*kgo.Record) error
	AllowRebalance()
	Ping(context.Context) error
	Close()
}

type consumerFactory func(...kgo.Opt) (consumerFranzClient, error)

// Consumer is an at-least-once group consumer. It disables auto-commit and
// commits an offset only after the injected handler has durably completed.
type Consumer struct {
	inner          consumerFranzClient
	handler        MessageHandler
	allowedTopics  map[string]struct{}
	subscription   ConsumerSubscription
	assignment     *consumerAssignment
	operation      chan struct{}
	pendingFetches kgo.Fetches
	lifetime       context.Context
	cancelLifetime context.CancelFunc
	maxPollRecords int
	handlerTimeout time.Duration
	commitTimeout  time.Duration
	pingTimeout    time.Duration
	closed         atomic.Bool
	closeOnce      sync.Once
}

func NewConsumer(ctx context.Context, config ConsumerConfig, secrets SecretProvider, handler MessageHandler) (*Consumer, error) {
	return newConsumer(ctx, config, secrets, handler, func(options ...kgo.Opt) (consumerFranzClient, error) {
		return kgo.NewClient(options...)
	})
}

// NewVerifiableConsumer enables assignment callbacks required by
// VerifySubscription. NewConsumer deliberately remains callback-free so
// existing workloads that do not perform startup preflight preserve their
// original BlockRebalanceOnPoll join behavior.
func NewVerifiableConsumer(
	ctx context.Context,
	config ConsumerConfig,
	secrets SecretProvider,
	handler MessageHandler,
) (*Consumer, error) {
	return newVerifiableConsumer(ctx, config, secrets, handler, func(options ...kgo.Opt) (consumerFranzClient, error) {
		return kgo.NewClient(options...)
	})
}

func newConsumer(
	ctx context.Context,
	config ConsumerConfig,
	secrets SecretProvider,
	handler MessageHandler,
	factory consumerFactory,
) (*Consumer, error) {
	return newConsumerWithAssignment(ctx, config, secrets, handler, factory, false)
}

func newVerifiableConsumer(
	ctx context.Context,
	config ConsumerConfig,
	secrets SecretProvider,
	handler MessageHandler,
	factory consumerFactory,
) (*Consumer, error) {
	return newConsumerWithAssignment(ctx, config, secrets, handler, factory, true)
}

func newConsumerWithAssignment(
	ctx context.Context,
	config ConsumerConfig,
	secrets SecretProvider,
	handler MessageHandler,
	factory consumerFactory,
	trackAssignment bool,
) (*Consumer, error) {
	if ctx == nil || handler == nil || factory == nil || validateConsumerConfig(config) != nil {
		return nil, ErrInvalidConfig
	}
	brokers, err := normalizeBrokers(config.Client.Brokers, config.Client.Transport == TransportTLS)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	dial, mechanism, err := secureDialer(ctx, config.Client, brokers, secrets)
	if err != nil {
		return nil, err
	}
	var assignment *consumerAssignment
	if trackAssignment {
		assignment = newConsumerAssignment()
	}
	options := consumerOptions(config, brokers, dial, mechanism, assignment)
	inner, err := factory(options...)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	allowed := make(map[string]struct{}, len(config.Topics))
	for _, topic := range config.Topics {
		allowed[topic] = struct{}{}
	}
	operation := make(chan struct{}, 1)
	operation <- struct{}{}
	lifetime, cancelLifetime := context.WithCancel(context.Background())
	return &Consumer{
		inner: inner, handler: handler, allowedTopics: allowed,
		subscription: ConsumerSubscription{
			ClientID: config.Client.ClientID, GroupID: config.GroupID,
			Topics: append([]string(nil), config.Topics...), MaxPollRecords: config.MaxPollRecords,
		},
		assignment: assignment, operation: operation, lifetime: lifetime, cancelLifetime: cancelLifetime,
		maxPollRecords: config.MaxPollRecords, handlerTimeout: config.HandlerTimeout,
		commitTimeout: config.CommitTimeout, pingTimeout: config.Client.PingTimeout,
	}, nil
}

func consumerOptions(
	config ConsumerConfig,
	brokers []string,
	dial func(context.Context, string, string) (net.Conn, error),
	mechanism sasl.Mechanism,
	assignment *consumerAssignment,
) []kgo.Opt {
	fetchMax := int32(config.MaxPollRecords * (MaxMessageBytes + protocolOverheadBytes))
	options := []kgo.Opt{
		// The constructor context bounds credential loading only. Retaining it
		// here would close the client as soon as a composition root cancels its
		// bounded construction context. The client owns background goroutines
		// until Consumer.Close, while every public operation remains caller-
		// context bounded.
		kgo.SeedBrokers(brokers...),
		kgo.ClientID(config.Client.ClientID),
		kgo.Dialer(dial),
		kgo.DialTimeout(config.Client.DialTimeout),
		kgo.RequestTimeoutOverhead(config.Client.RequestTimeout),
		kgo.RequestRetries(3),
		kgo.RetryTimeout(config.Client.RequestTimeout),
		kgo.RetryBackoffFn(boundedRetry(config.Client.RetryBackoff)),
		kgo.MetadataMinAge(5 * time.Second),
		kgo.MetadataMaxAge(time.Minute),
		kgo.BrokerMaxReadBytes(fetchMax + protocolOverheadBytes),
		kgo.BrokerMaxWriteBytes(protocolOverheadBytes),
		// franz-go validates the producer batch ceiling for every client,
		// including consume-only clients. Bound that unused side to the exact
		// socket write ceiling so no producer-capable default widens it or
		// invalidates this least-privilege consumer configuration.
		kgo.ProducerBatchMaxBytes(protocolOverheadBytes),
		kgo.ConsumeTopics(config.Topics...),
		kgo.ConsumerGroup(config.GroupID),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
		kgo.DisableAutoCommit(),
		kgo.BlockRebalanceOnPoll(),
		kgo.FetchMinBytes(1),
		kgo.FetchMaxBytes(fetchMax),
		kgo.FetchMaxPartitionBytes(MaxMessageBytes + protocolOverheadBytes),
		// All project producers use NoCompression and topic policy preserves
		// the producer codec. Reject gzip/snappy/lz4/zstd before decoding so a
		// hostile or corrupt compressed batch cannot amplify into heap memory.
		kgo.WithDecompressor(uncompressedOnlyDecompressor{}),
		// FetchMaxBytes is per broker. Without this explicit limit franz-go
		// permits one concurrent fetch per broker, multiplying buffered memory
		// by as many as the 32 brokers accepted by Config. Two preserves a small
		// amount of prefetch while making aggregate response memory independent
		// of broker count.
		kgo.MaxConcurrentFetches(maxConcurrentConsumerFetches),
		kgo.FetchMaxWait(time.Second),
		kgo.SessionTimeout(30 * time.Second),
		kgo.HeartbeatInterval(3 * time.Second),
		kgo.RebalanceTimeout(2 * time.Minute),
	}
	if assignment != nil {
		options = append(options,
			kgo.OnPartitionsAssigned(assignment.assigned),
			kgo.OnPartitionsRevoked(assignment.revoked),
			kgo.OnPartitionsLost(assignment.lost),
		)
	}
	if mechanism != nil {
		options = append(options, kgo.SASL(mechanism))
	}
	return options
}

func validateConsumerConfig(config ConsumerConfig) error {
	if config.Client.Validate() != nil || !safeClientID(config.GroupID) ||
		config.MaxPollRecords < 1 || config.MaxPollRecords > maxConsumerPollRecords ||
		config.HandlerTimeout < 100*time.Millisecond || config.HandlerTimeout > 2*time.Minute ||
		config.CommitTimeout < 100*time.Millisecond || config.CommitTimeout > 30*time.Second ||
		!sameTopicSet(config.Client.AllowedTopics, config.Topics) {
		return ErrInvalidConfig
	}
	return nil
}

func sameTopicSet(left, right []string) bool {
	if len(left) == 0 || len(left) != len(right) {
		return false
	}
	seen := make(map[string]struct{}, len(left))
	for _, topic := range left {
		seen[topic] = struct{}{}
	}
	if len(seen) != len(left) {
		return false
	}
	for _, topic := range right {
		if _, ok := seen[topic]; !ok {
			return false
		}
		delete(seen, topic)
	}
	return len(seen) == 0
}

func (consumer *Consumer) Run(ctx context.Context) error {
	if consumer == nil || ctx == nil {
		return ErrInvalidConfig
	}
	for {
		if _, err := consumer.RunOnce(ctx); err != nil {
			return err
		}
	}
}

func (consumer *Consumer) RunOnce(ctx context.Context) (int, error) {
	if consumer == nil || consumer.inner == nil || consumer.handler == nil || ctx == nil {
		return 0, ErrInvalidConfig
	}
	if consumer.closed.Load() {
		return 0, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := consumer.acquireOperation(ctx); err != nil {
		return 0, err
	}
	defer consumer.releaseOperation()
	if consumer.closed.Load() {
		return 0, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	runtimeContext, cancelRuntime := consumer.withLifetime(ctx)
	defer cancelRuntime()
	fetches := consumer.pendingFetches
	consumer.pendingFetches = nil
	if fetches == nil {
		fetches = consumer.inner.PollRecords(runtimeContext, consumer.maxPollRecords)
	}
	defer consumer.inner.AllowRebalance()
	if err := firstFetchError(fetches); err != nil {
		return 0, mapError(err, ctx)
	}
	records := fetches.Records()
	processed := 0
	for _, record := range records {
		if !consumer.validRecord(record) {
			return processed, ErrInvalidMessage
		}
		operationContext, cancel := context.WithTimeout(runtimeContext, consumer.handlerTimeout)
		err := consumer.handler.HandleMessage(operationContext, Message{
			Topic: record.Topic, Key: string(record.Key), Value: append([]byte(nil), record.Value...),
			Partition: record.Partition, Offset: record.Offset, Timestamp: record.Timestamp.UTC(),
		})
		operationErr := operationContext.Err()
		cancel()
		if err != nil || operationErr != nil {
			if contextErr := ctx.Err(); contextErr != nil {
				return processed, contextErr
			}
			return processed, handlerFailure{causes: []error{err, operationErr}}
		}
		commitContext, commitCancel := context.WithTimeout(runtimeContext, consumer.commitTimeout)
		err = consumer.inner.CommitRecords(commitContext, record)
		if err != nil {
			mapped := mapError(err, commitContext)
			commitCancel()
			return processed, mapped
		}
		commitCancel()
		processed++
	}
	return processed, nil
}

// VerifySubscription proves that this exact client has joined the exact group
// and currently owns at least one partition for every configured topic. It
// never invokes the handler and never commits. If the poll required to join
// returns records, they remain protected by BlockRebalanceOnPoll and are
// handed unchanged to the next RunOnce call.
func (consumer *Consumer) VerifySubscription(ctx context.Context, expected ConsumerSubscription) error {
	if consumer == nil || consumer.inner == nil || consumer.assignment == nil ||
		consumer.operation == nil || ctx == nil || !validConsumerSubscription(expected) ||
		!sameConsumerSubscription(consumer.subscription, expected) {
		return ErrInvalidConfig
	}
	if consumer.closed.Load() {
		return ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if consumer.assignment.exact(expected.Topics) {
		if consumer.closed.Load() {
			return ErrClosed
		}
		return nil
	}
	if err := consumer.acquireOperation(ctx); err != nil {
		return err
	}
	defer consumer.releaseOperation()
	if consumer.closed.Load() {
		return ErrClosed
	}
	runtimeContext, cancelRuntime := consumer.withLifetime(ctx)
	defer cancelRuntime()

	for {
		if consumer.assignment.exact(expected.Topics) {
			return nil
		}
		if err := runtimeContext.Err(); err != nil {
			return err
		}
		if consumer.pendingFetches != nil {
			if err := firstFetchError(consumer.pendingFetches); err != nil {
				return mapError(err, ctx)
			}
			return ErrUnavailable
		}

		pollContext, cancel := context.WithTimeout(runtimeContext, subscriptionProbePollTimeout)
		fetches := consumer.inner.PollRecords(pollContext, consumer.maxPollRecords)
		pollContextErr := pollContext.Err()
		cancel()
		fetchErr := firstFetchError(fetches)
		if fetches.NumRecords() > 0 {
			// Do not AllowRebalance here. RunOnce owns that release after it
			// processes (or rejects) the exact fetched records.
			consumer.pendingFetches = fetches
		} else {
			consumer.inner.AllowRebalance()
		}

		if fetchErr != nil && !probePollExpired(fetchErr, pollContextErr, runtimeContext) {
			return mapError(fetchErr, runtimeContext)
		}
		if consumer.assignment.exact(expected.Topics) {
			return nil
		}
		if consumer.pendingFetches != nil {
			return ErrUnavailable
		}
	}
}

func (consumer *Consumer) acquireOperation(ctx context.Context) error {
	select {
	case <-consumer.operation:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (consumer *Consumer) releaseOperation() { consumer.operation <- struct{}{} }

func (consumer *Consumer) withLifetime(parent context.Context) (context.Context, context.CancelFunc) {
	operationContext, cancel := context.WithCancel(parent)
	if consumer.lifetime == nil {
		return operationContext, cancel
	}
	stop := context.AfterFunc(consumer.lifetime, cancel)
	return operationContext, func() {
		stop()
		cancel()
	}
}

func probePollExpired(fetchErr, pollContextErr error, parent context.Context) bool {
	return parent.Err() == nil && pollContextErr != nil &&
		(errors.Is(fetchErr, context.Canceled) || errors.Is(fetchErr, context.DeadlineExceeded))
}

func validConsumerSubscription(subscription ConsumerSubscription) bool {
	return safeClientID(subscription.ClientID) && safeClientID(subscription.GroupID) &&
		subscription.MaxPollRecords >= 1 && subscription.MaxPollRecords <= maxConsumerPollRecords &&
		validTopics(subscription.Topics)
}

func sameConsumerSubscription(left, right ConsumerSubscription) bool {
	return left.ClientID == right.ClientID && left.GroupID == right.GroupID &&
		left.MaxPollRecords == right.MaxPollRecords && sameTopicSet(left.Topics, right.Topics)
}

type consumerAssignment struct {
	mu         sync.RWMutex
	partitions map[string]map[int32]struct{}
}

func newConsumerAssignment() *consumerAssignment {
	return &consumerAssignment{partitions: make(map[string]map[int32]struct{})}
}

func (assignment *consumerAssignment) assigned(
	_ context.Context,
	_ *kgo.Client,
	partitions map[string][]int32,
) {
	if assignment == nil {
		return
	}
	assignment.mu.Lock()
	defer assignment.mu.Unlock()
	for topic, values := range partitions {
		assigned := assignment.partitions[topic]
		if assigned == nil {
			assigned = make(map[int32]struct{}, len(values))
			assignment.partitions[topic] = assigned
		}
		for _, partition := range values {
			if partition >= 0 {
				assigned[partition] = struct{}{}
			}
		}
	}
}

func (assignment *consumerAssignment) revoked(
	_ context.Context,
	_ *kgo.Client,
	partitions map[string][]int32,
) {
	if assignment == nil {
		return
	}
	assignment.mu.Lock()
	defer assignment.mu.Unlock()
	for topic, values := range partitions {
		assigned := assignment.partitions[topic]
		for _, partition := range values {
			delete(assigned, partition)
		}
		if len(assigned) == 0 {
			delete(assignment.partitions, topic)
		}
	}
}

func (assignment *consumerAssignment) lost(context.Context, *kgo.Client, map[string][]int32) {
	if assignment == nil {
		return
	}
	assignment.mu.Lock()
	assignment.partitions = make(map[string]map[int32]struct{})
	assignment.mu.Unlock()
}

func (assignment *consumerAssignment) exact(topics []string) bool {
	if assignment == nil || len(topics) == 0 {
		return false
	}
	assignment.mu.RLock()
	defer assignment.mu.RUnlock()
	if len(assignment.partitions) != len(topics) {
		return false
	}
	for _, topic := range topics {
		if len(assignment.partitions[topic]) == 0 {
			return false
		}
	}
	return true
}

func (consumer *Consumer) validRecord(record *kgo.Record) bool {
	if record == nil || len(record.Topic) == 0 || !safeRecordKey(string(record.Key)) ||
		len(record.Value) < 2 || len(record.Topic)+len(record.Key)+len(record.Value) > MaxMessageBytes {
		return false
	}
	_, ok := consumer.allowedTopics[record.Topic]
	return ok
}

func firstFetchError(fetches kgo.Fetches) error {
	errors := fetches.Errors()
	if len(errors) == 0 {
		return nil
	}
	return errors[0].Err
}

func (consumer *Consumer) Ping(ctx context.Context) error {
	if consumer == nil || consumer.inner == nil || ctx == nil {
		return ErrInvalidConfig
	}
	if consumer.closed.Load() {
		return ErrClosed
	}
	operationContext, cancel := context.WithTimeout(ctx, consumer.pingTimeout)
	defer cancel()
	if err := consumer.inner.Ping(operationContext); err != nil {
		return mapError(err, operationContext)
	}
	return nil
}

func (consumer *Consumer) Close() error {
	if consumer == nil {
		return nil
	}
	consumer.closeOnce.Do(func() {
		consumer.closed.Store(true)
		if consumer.cancelLifetime != nil {
			consumer.cancelLifetime()
		}
		if consumer.inner != nil {
			if consumer.operation != nil {
				<-consumer.operation
				consumer.pendingFetches = nil
				consumer.inner.AllowRebalance()
				defer consumer.releaseOperation()
			}
			consumer.inner.Close()
		}
	})
	return nil
}

var _ interface {
	Run(context.Context) error
	Ping(context.Context) error
	VerifySubscription(context.Context, ConsumerSubscription) error
	Close() error
} = (*Consumer)(nil)
