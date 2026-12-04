// Package outbox publishes PostgreSQL outbox rows with bounded leases, retries,
// and DLQ handoff. Broker acknowledgement never precedes durable publication.
package outbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"time"
)

var (
	ErrInvalidConfig = errors.New("invalid outbox relay configuration")
	ErrPublish       = errors.New("outbox publish failed")
)

const MaxPayloadBytes = 1024 * 1024

type mediaFencedTopicBinding struct {
	eventType  string
	siteField  string
	epochField string
}

var mediaFencedTopics = map[string]mediaFencedTopicBinding{
	"media.action_requested.v1": {
		eventType: "media.action_requested", siteField: "site_id", epochField: "deployment_epoch",
	},
	"media.action_completed.v1": {
		eventType: "media.action_completed", siteField: "origin_site_id", epochField: "origin_epoch",
	},
	"media.asset_registered.v1": {
		eventType: "media.asset_registered", siteField: "site_id", epochField: "deployment_epoch",
	},
	"media.asset_retired.v1": {
		eventType: "media.asset_retired", siteField: "site_id", epochField: "deployment_epoch",
	},
	"media.asset_grant_issued.v1": {
		eventType: "media.asset_grant_issued", siteField: "site_id", epochField: "deployment_epoch",
	},
	"media.asset_grant_revoked.v1": {
		eventType: "media.asset_grant_revoked", siteField: "site_id", epochField: "deployment_epoch",
	},
	"media.asset_accessed.v1": {
		eventType: "media.asset_accessed", siteField: "site_id", epochField: "deployment_epoch",
	},
	"media.playback_requested.v1": {
		eventType: "media.playback_requested", siteField: "site_id", epochField: "deployment_epoch",
	},
	"media.playback_operation_requested.v1": {
		eventType: "media.playback_operation_requested", siteField: "site_id", epochField: "deployment_epoch",
	},
	"media.playback_operation_completed.v1": {
		eventType: "media.playback_operation_completed", siteField: "site_id", epochField: "deployment_epoch",
	},
	"media.playback_event_received.v1": {
		eventType: "media.playback_event_received", siteField: "site_id", epochField: "deployment_epoch",
	},
}

var mediaFencedForbiddenKeys = map[string]struct{}{
	"raw_token": {}, "grant_token": {}, "access_token": {}, "token_digest": {},
	"secret_digest": {}, "secret_digest_sha256": {}, "download_url": {},
	"signed_url": {}, "url": {}, "object_id": {}, "object_key": {}, "bucket": {},
	"storage_credential": {}, "storage_credentials": {}, "sdp": {}, "raw_sdp": {},
	"sip_header": {}, "rtp_payload": {}, "rtcp_payload": {}, "srtp_key": {},
	"srtcp_key": {}, "vendor_payload": {}, "raw_vendor_payload": {},
	"media_bytes": {}, "credential": {}, "secret": {},
}

type Record struct {
	ID              string
	TenantID        string
	AggregateID     string
	Topic           string
	PartitionKey    string
	Payload         []byte
	DeploymentEpoch uint64
	AttemptCount    int
}

type Repository interface {
	Claim(context.Context, string, int, time.Duration) ([]Record, error)
	MarkPublished(context.Context, string, string) error
	Release(context.Context, string, string) error
	Fail(context.Context, string, string, string, time.Duration, int, string) (string, error)
}

type Publisher interface {
	Publish(context.Context, string, string, []byte) error
}

type IDPort interface {
	NewID() (string, error)
}

type BackoffPort interface {
	Delay(attempt int) time.Duration
}

// PollScheduler owns the cancellation-aware wait and bounded jitter source.
// Tests inject a deterministic scheduler; production uses crypto/rand.
type PollScheduler interface {
	Wait(context.Context, time.Duration, time.Duration) error
}

type Relay struct {
	repository  Repository
	publisher   Publisher
	ids         IDPort
	backoff     BackoffPort
	scheduler   PollScheduler
	workerID    string
	lease       time.Duration
	limit       int
	maxAttempts int
	activeDelay time.Duration
	idleDelay   time.Duration
	errorBase   time.Duration
	errorMax    time.Duration
	pollJitter  time.Duration
	cleanup     time.Duration
}

type Options struct {
	WorkerID       string
	Lease          time.Duration
	Limit          int
	MaxAttempts    int
	ActiveDelay    time.Duration
	IdleDelay      time.Duration
	ErrorBase      time.Duration
	ErrorMax       time.Duration
	PollJitter     time.Duration
	CleanupTimeout time.Duration
	Scheduler      PollScheduler
}

func NewRelay(repository Repository, publisher Publisher, ids IDPort, backoff BackoffPort, options Options) (*Relay, error) {
	applyOptionDefaults(&options)
	if repository == nil || publisher == nil || ids == nil || backoff == nil || !safeName(options.WorkerID) ||
		options.Lease < time.Second || options.Lease > 5*time.Minute || options.Limit < 1 || options.Limit > 1000 ||
		options.MaxAttempts < 1 || options.MaxAttempts > 100 || options.Scheduler == nil ||
		options.ActiveDelay < time.Millisecond || options.ActiveDelay > time.Second ||
		options.IdleDelay < options.ActiveDelay || options.IdleDelay > time.Minute ||
		options.ErrorBase < options.ActiveDelay || options.ErrorBase > options.ErrorMax || options.ErrorMax > time.Minute ||
		options.PollJitter < 0 || options.PollJitter > options.IdleDelay ||
		options.CleanupTimeout < 100*time.Millisecond || options.CleanupTimeout > 10*time.Second {
		return nil, ErrInvalidConfig
	}
	return &Relay{repository: repository, publisher: publisher, ids: ids, backoff: backoff,
		scheduler: options.Scheduler, workerID: options.WorkerID, lease: options.Lease, limit: options.Limit,
		maxAttempts: options.MaxAttempts, activeDelay: options.ActiveDelay, idleDelay: options.IdleDelay,
		errorBase: options.ErrorBase, errorMax: options.ErrorMax, pollJitter: options.PollJitter,
		cleanup: options.CleanupTimeout}, nil
}

// Run continuously drains the outbox until cancellation. Every iteration
// waits at least ActiveDelay, so a full queue cannot create a CPU/DB busy loop.
// Transient repository or broker errors use a capped exponential delay.
func (relay *Relay) Run(ctx context.Context) error {
	if relay == nil || ctx == nil || relay.scheduler == nil {
		return ErrInvalidConfig
	}
	failures := 0
	for {
		count, err := relay.RunOnce(ctx)
		if contextErr := ctx.Err(); contextErr != nil {
			return contextErr
		}
		delay := relay.idleDelay
		if err != nil {
			failures++
			delay = exponentialDelay(relay.errorBase, relay.errorMax, failures)
		} else {
			failures = 0
			if count >= relay.limit {
				delay = relay.activeDelay
			}
		}
		if err := relay.scheduler.Wait(ctx, delay, relay.pollJitter); err != nil {
			return err
		}
	}
}

func (relay *Relay) RunOnce(ctx context.Context) (int, error) {
	if relay == nil || ctx == nil {
		return 0, ErrInvalidConfig
	}
	records, err := relay.repository.Claim(ctx, relay.workerID, relay.limit, relay.lease)
	if err != nil {
		return 0, err
	}
	published := 0
	for index, record := range records {
		if err := validateRecord(record); err != nil {
			if failErr := relay.fail(ctx, record, "INVALID_EVENT"); failErr != nil {
				relay.releaseRemaining(ctx, records[index+1:])
				return published, failErr
			}
			continue
		}
		if err := ctx.Err(); err != nil {
			relay.releaseRemaining(ctx, records[index:])
			return published, err
		}
		if err := relay.publisher.Publish(ctx, record.Topic, record.PartitionKey, record.Payload); err != nil {
			if failErr := relay.fail(ctx, record, "BROKER_PUBLISH_FAILED"); failErr != nil {
				relay.releaseRemaining(ctx, records[index+1:])
				return published, failErr
			}
			relay.releaseRemaining(ctx, records[index+1:])
			return published, ErrPublish
		}
		if err := relay.repository.MarkPublished(ctx, record.ID, relay.workerID); err != nil {
			// Publish may already have succeeded. Leaving the row unacknowledged is
			// deliberate: at-least-once replay plus inbox dedupe cannot lose it.
			relay.releaseRemaining(ctx, records[index+1:])
			return published, ErrPublish
		}
		published++
	}
	return published, nil
}

func (relay *Relay) fail(ctx context.Context, record Record, code string) error {
	cleanupContext, cancel := relay.cleanupContext(ctx)
	defer cancel()
	deadLetterID, err := relay.ids.NewID()
	if err != nil {
		return err
	}
	delay := relay.backoff.Delay(record.AttemptCount + 1)
	if delay < 100*time.Millisecond {
		delay = 100 * time.Millisecond
	}
	if delay > time.Hour {
		delay = time.Hour
	}
	_, err = relay.repository.Fail(cleanupContext, record.ID, relay.workerID, code, delay, relay.maxAttempts, deadLetterID)
	return err
}

func (relay *Relay) releaseRemaining(ctx context.Context, records []Record) {
	if relay == nil || len(records) == 0 {
		return
	}
	cleanupContext, cancel := relay.cleanupContext(ctx)
	defer cancel()
	for _, record := range records {
		if cleanupContext.Err() != nil {
			return
		}
		_ = relay.repository.Release(cleanupContext, record.ID, relay.workerID)
	}
}

func (relay *Relay) cleanupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	var parent context.Context = context.Background()
	if ctx != nil {
		parent = context.WithoutCancel(ctx)
	}
	return context.WithTimeout(parent, relay.cleanup)
}

func validateRecord(record Record) error {
	if record.ID == "" || record.TenantID == "" || record.AggregateID == "" || !safeName(record.Topic) ||
		record.PartitionKey != record.TenantID+":"+record.AggregateID || len(record.Payload) < 2 ||
		len(record.Payload) > MaxPayloadBytes ||
		record.AttemptCount < 0 || record.AttemptCount > 100 {
		return ErrInvalidConfig
	}
	if binding, mediaFenced := mediaFencedTopics[record.Topic]; mediaFenced {
		if record.DeploymentEpoch == 0 ||
			!validMediaFencedEnvelope(record, binding) {
			return ErrInvalidConfig
		}
		return nil
	}
	switch record.Topic {
	case "messages.dispatch.v1", "messages.priority.otp.v1":
		if record.DeploymentEpoch == 0 {
			return ErrInvalidConfig
		}
	default:
		if record.DeploymentEpoch != 0 {
			return ErrInvalidConfig
		}
	}
	return nil
}

func validMediaFencedEnvelope(record Record, binding mediaFencedTopicBinding) bool {
	var envelope struct {
		EventType   string         `json:"event_type"`
		TenantID    string         `json:"tenant_id"`
		AggregateID string         `json:"aggregate_id"`
		Payload     map[string]any `json:"payload"`
	}
	decoder := json.NewDecoder(bytes.NewReader(record.Payload))
	decoder.UseNumber()
	if binding.eventType == "" || binding.siteField == "" || binding.epochField == "" ||
		decoder.Decode(&envelope) != nil || decoder.Decode(&struct{}{}) != io.EOF ||
		envelope.EventType != binding.eventType || envelope.TenantID != record.TenantID ||
		envelope.AggregateID != record.AggregateID || envelope.Payload == nil ||
		containsMediaFencedForbiddenKey(envelope.Payload, 0) {
		return false
	}
	siteID, siteOK := envelope.Payload[binding.siteField].(string)
	epochNumber, epochOK := envelope.Payload[binding.epochField].(json.Number)
	if !siteOK || !safeMediaSiteID(siteID) || !epochOK {
		return false
	}
	epoch, err := strconv.ParseUint(epochNumber.String(), 10, 64)
	return err == nil && epoch == record.DeploymentEpoch
}

func containsMediaFencedForbiddenKey(value any, depth int) bool {
	if depth > 32 {
		return true
	}
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if _, forbidden := mediaFencedForbiddenKeys[key]; forbidden ||
				containsMediaFencedForbiddenKey(child, depth+1) {
				return true
			}
		}
	case []any:
		for _, child := range typed {
			if containsMediaFencedForbiddenKey(child, depth+1) {
				return true
			}
		}
	}
	return false
}

func safeMediaSiteID(value string) bool {
	if len(value) < 3 || len(value) > 63 || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for _, character := range value[1:] {
		if !((character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9') || character == '-') {
			return false
		}
	}
	return true
}

func safeName(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if !((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || character == '.' || character == '_' || character == ':' || character == '-') {
			return false
		}
	}
	return true
}

func applyOptionDefaults(options *Options) {
	if options.ActiveDelay == 0 {
		options.ActiveDelay = 25 * time.Millisecond
	}
	if options.IdleDelay == 0 {
		options.IdleDelay = 500 * time.Millisecond
	}
	if options.ErrorBase == 0 {
		options.ErrorBase = 250 * time.Millisecond
	}
	if options.ErrorMax == 0 {
		options.ErrorMax = 15 * time.Second
	}
	if options.PollJitter == 0 {
		options.PollJitter = 100 * time.Millisecond
	}
	if options.CleanupTimeout == 0 {
		options.CleanupTimeout = 2 * time.Second
	}
	if options.Scheduler == nil {
		options.Scheduler = timerScheduler{random: rand.Reader}
	}
}

func exponentialDelay(base, maximum time.Duration, failures int) time.Duration {
	if failures < 1 {
		return base
	}
	shift := failures - 1
	if shift > 20 {
		return maximum
	}
	delay := base << shift
	if delay <= 0 || delay > maximum {
		return maximum
	}
	return delay
}

type timerScheduler struct{ random io.Reader }

func (scheduler timerScheduler) Wait(ctx context.Context, base, jitter time.Duration) error {
	if ctx == nil || scheduler.random == nil || base <= 0 || jitter < 0 {
		return ErrInvalidConfig
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	delay := base
	if jitter > 0 {
		var value [8]byte
		if _, err := io.ReadFull(scheduler.random, value[:]); err != nil {
			return ErrInvalidConfig
		}
		span := uint64(jitter) + 1
		delay += time.Duration(binary.LittleEndian.Uint64(value[:]) % span)
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

var _ interface{ Run(context.Context) error } = (*Relay)(nil)
