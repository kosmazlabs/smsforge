package providergateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel/trace"

	messaginginbox "github.com/kosmazlabs/smsforge/internal/messaging/inbox"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
	"github.com/kosmazlabs/smsforge/internal/platform/redpanda"
)

const (
	testDeployment  = "a0000000-0000-4000-8000-000000000001"
	testTenant      = "a0000000-0000-4000-8000-000000000002"
	testMessage     = "a0000000-0000-4000-8000-000000000003"
	testEvent       = "a0000000-0000-4000-8000-000000000004"
	testCorrelation = "a0000000-0000-4000-8000-000000000005"
	testAttempt     = "a0000000-0000-4000-8000-000000000006"
	testActor       = "a0000000-0000-4000-8000-000000000007"
)

func TestDispatchHandlerPassesStableIdentityOnlyAfterStrictValidation(t *testing.T) {
	dispatcher := &captureDispatcher{}
	deadLetters := &captureDeadLetters{}
	observations := &captureDLQObservations{}
	handler, err := NewDispatchHandler(testDeployment, "telnyx", testActor, dispatcher, deadLetters, fixedClock{handlerNow})
	if err != nil {
		t.Fatal(err)
	}
	handler.observeDLQ = observations.record
	for _, test := range []struct {
		topic string
		class string
	}{
		{DispatchTopic, "transactional"},
		{OTPTopic, "otp"},
	} {
		message := dispatchMessage(t, test.topic, envelope(test.class, "telnyx"))
		if err := handler.HandleMessage(context.Background(), message); err != nil {
			t.Fatalf("%s: %v", test.topic, err)
		}
	}
	dispatcher.mu.Lock()
	defer dispatcher.mu.Unlock()
	if len(dispatcher.events) != 2 {
		t.Fatalf("dispatch count = %d", len(dispatcher.events))
	}
	for _, event := range dispatcher.events {
		if event.EventID != testEvent || event.AttemptID != testAttempt || event.DeploymentID != testDeployment ||
			event.TenantID != testTenant || event.MessageID != testMessage || event.ProviderID != "telnyx" {
			t.Fatalf("identity changed: %#v", event)
		}
	}
	if deadLetters.callCount() != 0 {
		t.Fatal("valid v1 dispatch reached dead-letter store")
	}
	if observations.callCount() != 0 {
		t.Fatal("valid v1 dispatch emitted dead-letter telemetry")
	}
}

func TestDispatchHandlerRejectsUnknownFieldsWrongScopeAndRequestProviderSelection(t *testing.T) {
	tests := []struct {
		name  string
		topic string
		key   string
		edit  func(map[string]any)
		tail  string
	}{
		{"unknown envelope field", DispatchTopic, "", func(value map[string]any) { value["provider_override"] = "attacker" }, ""},
		{"unknown payload field", DispatchTopic, "", func(value map[string]any) { value["payload"].(map[string]any)["extra"] = true }, ""},
		{"request provider", DispatchTopic, "", func(value map[string]any) { value["payload"].(map[string]any)["provider_id"] = "attacker" }, ""},
		{"deployment mismatch", DispatchTopic, "", func(value map[string]any) { value["deployment_id"] = "b0000000-0000-4000-8000-000000000001" }, ""},
		{"aggregate mismatch", DispatchTopic, "", func(value map[string]any) { value["aggregate_id"] = "b0000000-0000-4000-8000-000000000003" }, ""},
		{"wrong record key", DispatchTopic, "attacker:key", nil, ""},
		{"unapproved topic", "messages.accepted.v1", "", nil, ""},
		{"non otp on otp topic", OTPTopic, "", nil, ""},
		{"missing required nullable", DispatchTopic, "", func(value map[string]any) { delete(value, "causation_id") }, ""},
		{"bad trace", DispatchTopic, "", func(value map[string]any) { value["traceparent"] = "00-UPPER-00" }, ""},
		{"zero trace", DispatchTopic, "", func(value map[string]any) {
			value["traceparent"] = "00-00000000000000000000000000000000-0123456789abcdef-01"
		}, ""},
		{"uppercase uuid", DispatchTopic, "", func(value map[string]any) { value["event_id"] = strings.ToUpper(testEvent) }, ""},
		{"trailing json", DispatchTopic, "", nil, `{}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dispatcher := &captureDispatcher{}
			deadLetters := &captureDeadLetters{}
			observations := &captureDLQObservations{}
			handler, err := NewDispatchHandler(testDeployment, "telnyx", testActor, dispatcher, deadLetters, fixedClock{handlerNow})
			if err != nil {
				t.Fatal(err)
			}
			handler.observeDLQ = observations.record
			value := envelope("transactional", "telnyx")
			if test.edit != nil {
				test.edit(value)
			}
			message := dispatchMessage(t, test.topic, value)
			if test.key != "" {
				message.Key = test.key
			}
			message.Value = append(message.Value, test.tail...)
			if err := handler.HandleMessage(context.Background(), message); !errors.Is(err, ErrInvalidDispatchEvent) {
				t.Fatalf("got %v", err)
			}
			dispatcher.mu.Lock()
			defer dispatcher.mu.Unlock()
			if len(dispatcher.events) != 0 {
				t.Fatal("invalid event reached dispatcher")
			}
			if deadLetters.callCount() != 0 {
				t.Fatal("invalid event reached dead-letter store")
			}
			if observations.callCount() != 0 {
				t.Fatal("invalid event emitted dead-letter telemetry")
			}
		})
	}
}

func TestDispatchHandlerDurablyDeadLettersValidUnknownMajorAndReplaysExactly(t *testing.T) {
	dispatcher := &captureDispatcher{}
	deadLetters := &captureDeadLetters{}
	observations := &captureDLQObservations{}
	handler, err := NewDispatchHandler(
		testDeployment, "telnyx", testActor, dispatcher, deadLetters, fixedClock{handlerNow},
	)
	if err != nil {
		t.Fatal(err)
	}
	handler.observeDLQ = observations.record
	value := envelope("transactional", "telnyx")
	value["schema_version"] = 2
	message := dispatchMessage(t, DispatchTopic, value)
	for replay := 0; replay < 2; replay++ {
		if err := handler.HandleMessage(context.Background(), message); err != nil {
			t.Fatalf("replay %d: %v", replay, err)
		}
	}

	record, found, calls := deadLetters.snapshot("6d2ee492-ff17-527c-b272-cee594584ba6")
	if !found || calls != 2 || record.ID != dispatchDeadLetterID(testEvent) ||
		record.Scope.DeploymentID != testDeployment || record.Scope.TenantID != testTenant ||
		record.Scope.ActorID != testActor || record.Scope.RequestID != testCorrelation ||
		record.Consumer != dispatchDeadLetterConsumer || record.EventID != testEvent ||
		record.EventType != worker.MessageDispatchEventType || record.SchemaVersion != 2 ||
		record.FailureClass != unknownMajorFailureClass || !record.FailedAt.Equal(handlerNow) ||
		!bytes.Equal(record.OriginalEvent, message.Value) {
		t.Fatalf("dead letter = %#v found=%v calls=%d", record, found, calls)
	}
	dispatcher.mu.Lock()
	defer dispatcher.mu.Unlock()
	if len(dispatcher.events) != 0 {
		t.Fatal("unknown major reached dispatcher")
	}
	if got := observations.snapshot(); len(got) != 2 ||
		got[0] != (dlqObservation{"provider_dispatch", "unknown_schema_major"}) ||
		got[1] != (dlqObservation{"provider_dispatch", "unknown_schema_major"}) {
		t.Fatalf("dead-letter observations = %#v", got)
	}
}

func TestDispatchHandlerDoesNotAcknowledgeUnknownMajorPayloadConflict(t *testing.T) {
	dispatcher := &captureDispatcher{}
	deadLetters := &captureDeadLetters{}
	observations := &captureDLQObservations{}
	handler, err := NewDispatchHandler(
		testDeployment, "telnyx", testActor, dispatcher, deadLetters, fixedClock{handlerNow},
	)
	if err != nil {
		t.Fatal(err)
	}
	handler.observeDLQ = observations.record
	value := envelope("transactional", "telnyx")
	value["schema_version"] = 2
	if err := handler.HandleMessage(context.Background(), dispatchMessage(t, DispatchTopic, value)); err != nil {
		t.Fatal(err)
	}
	value["payload"].(map[string]any)["route_id"] = "tampered-route"
	err = handler.HandleMessage(context.Background(), dispatchMessage(t, DispatchTopic, value))
	if !errors.Is(err, ErrDispatchUnavailable) || err.Error() != ErrDispatchUnavailable.Error() {
		t.Fatalf("conflict error = %v", err)
	}
	_, _, calls := deadLetters.snapshot(dispatchDeadLetterID(testEvent))
	if calls != 2 {
		t.Fatalf("dead-letter calls = %d", calls)
	}
	if observations.callCount() != 1 {
		t.Fatalf("dead-letter observations = %d", observations.callCount())
	}
}

func TestDispatchHandlerUnknownMajorRequiresTrustedEnvelopeScopeAndKey(t *testing.T) {
	tests := []struct {
		name string
		edit func(map[string]any)
		key  string
	}{
		{name: "deployment", edit: func(value map[string]any) {
			value["deployment_id"] = "b0000000-0000-4000-8000-000000000001"
		}},
		{name: "tenant key", key: "b0000000-0000-4000-8000-000000000002:" + testMessage},
		{name: "event type", edit: func(value map[string]any) { value["event_type"] = "message.accepted" }},
		{name: "unbounded schema", edit: func(value map[string]any) { value["schema_version"] = 32768 }},
		{name: "non object payload", edit: func(value map[string]any) { value["payload"] = "malformed" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			deadLetters := &captureDeadLetters{}
			handler, err := NewDispatchHandler(
				testDeployment, "telnyx", testActor, &captureDispatcher{}, deadLetters, fixedClock{handlerNow},
			)
			if err != nil {
				t.Fatal(err)
			}
			value := envelope("transactional", "telnyx")
			value["schema_version"] = 2
			if test.edit != nil {
				test.edit(value)
			}
			message := dispatchMessage(t, DispatchTopic, value)
			if test.key != "" {
				message.Key = test.key
			}
			if err := handler.HandleMessage(context.Background(), message); !errors.Is(err, ErrInvalidDispatchEvent) {
				t.Fatalf("error = %v", err)
			}
			if deadLetters.callCount() != 0 {
				t.Fatal("untrusted scope reached dead-letter store")
			}
		})
	}
}

func TestDispatchHandlerDoesNotAcknowledgeUnknownMajorStoreFailure(t *testing.T) {
	sentinel := errors.New("sensitive store failure")
	deadLetters := &captureDeadLetters{err: sentinel}
	observations := &captureDLQObservations{}
	handler, err := NewDispatchHandler(
		testDeployment, "telnyx", testActor, &captureDispatcher{}, deadLetters, fixedClock{handlerNow},
	)
	if err != nil {
		t.Fatal(err)
	}
	handler.observeDLQ = observations.record
	value := envelope("transactional", "telnyx")
	value["schema_version"] = 2
	err = handler.HandleMessage(context.Background(), dispatchMessage(t, DispatchTopic, value))
	if !errors.Is(err, ErrDispatchUnavailable) || err.Error() != ErrDispatchUnavailable.Error() ||
		strings.Contains(err.Error(), sentinel.Error()) || deadLetters.callCount() != 1 {
		t.Fatalf("store failure = %v calls=%d", err, deadLetters.callCount())
	}
	if observations.callCount() != 0 {
		t.Fatal("failed dead-letter store emitted telemetry")
	}
}

func TestDispatchHandlerRequiresDurableDeadLetterPort(t *testing.T) {
	if _, err := NewDispatchHandler(
		testDeployment, "telnyx", testActor, &captureDispatcher{}, nil, fixedClock{handlerNow},
	); !errors.Is(err, ErrInvalidRuntimeConfig) {
		t.Fatalf("missing dead-letter port = %v", err)
	}
}

func TestDispatchHandlerExtractsValidatedRemoteTraceParent(t *testing.T) {
	dispatcher := &captureDispatcher{}
	handler, err := NewDispatchHandler(testDeployment, "telnyx", testActor, dispatcher, &captureDeadLetters{}, fixedClock{handlerNow})
	if err != nil {
		t.Fatal(err)
	}
	value := envelope("transactional", "telnyx")
	value["traceparent"] = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"
	if err := handler.HandleMessage(context.Background(), dispatchMessage(t, DispatchTopic, value)); err != nil {
		t.Fatal(err)
	}
	dispatcher.mu.Lock()
	defer dispatcher.mu.Unlock()
	if len(dispatcher.traceContexts) != 1 || !dispatcher.traceContexts[0].IsRemote() ||
		dispatcher.traceContexts[0].TraceID().String() != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("trace contexts=%v", dispatcher.traceContexts)
	}
}

func TestDispatchHandlerCommitsOnlyDurableDispatcherResult(t *testing.T) {
	dispatcher := &captureDispatcher{err: errors.New("sentinel database detail")}
	handler, err := NewDispatchHandler(testDeployment, "telnyx", testActor, dispatcher, &captureDeadLetters{}, fixedClock{handlerNow})
	if err != nil {
		t.Fatal(err)
	}
	message := dispatchMessage(t, DispatchTopic, envelope("transactional", "telnyx"))
	if err := handler.HandleMessage(context.Background(), message); !errors.Is(err, ErrDispatchUnavailable) {
		t.Fatalf("dispatch error = %v", err)
	} else if strings.Contains(err.Error(), "sentinel") {
		t.Fatalf("dispatcher detail leaked: %v", err)
	}
	dispatcher.err = nil
	dispatcher.resultAttempt = "b0000000-0000-4000-8000-000000000006"
	if err := handler.HandleMessage(context.Background(), message); !errors.Is(err, ErrDispatchUnavailable) {
		t.Fatalf("mismatched durable result = %v", err)
	}
}

func TestDispatchHandlerIsRaceSafeUnderConcurrentDelivery(t *testing.T) {
	dispatcher := &captureDispatcher{}
	handler, err := NewDispatchHandler(testDeployment, "telnyx", testActor, dispatcher, &captureDeadLetters{}, fixedClock{handlerNow})
	if err != nil {
		t.Fatal(err)
	}
	message := dispatchMessage(t, DispatchTopic, envelope("transactional", "telnyx"))
	var wait sync.WaitGroup
	for range 64 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if err := handler.HandleMessage(context.Background(), message); err != nil {
				t.Errorf("handle: %v", err)
			}
		}()
	}
	wait.Wait()
	dispatcher.mu.Lock()
	defer dispatcher.mu.Unlock()
	if len(dispatcher.events) != 64 {
		t.Fatalf("dispatch count = %d", len(dispatcher.events))
	}
}

var handlerNow = time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)

type fixedClock struct{ now time.Time }

func (clock fixedClock) Now() time.Time { return clock.now }

type captureDispatcher struct {
	mu            sync.Mutex
	events        []worker.DispatchEvent
	err           error
	resultAttempt string
	traceContexts []trace.SpanContext
}

type captureDeadLetters struct {
	mu      sync.Mutex
	records map[string]messaginginbox.DeadLetter
	calls   int
	err     error
}

type dlqObservation struct {
	consumer     string
	failureClass string
}

type captureDLQObservations struct {
	mu     sync.Mutex
	events []dlqObservation
}

func (capture *captureDLQObservations) record(_ context.Context, consumer, failureClass string) {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	capture.events = append(capture.events, dlqObservation{consumer: consumer, failureClass: failureClass})
}

func (capture *captureDLQObservations) callCount() int {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	return len(capture.events)
}

func (capture *captureDLQObservations) snapshot() []dlqObservation {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	return append([]dlqObservation(nil), capture.events...)
}

func (store *captureDeadLetters) StoreDeadLetter(_ context.Context, record messaginginbox.DeadLetter) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.calls++
	if store.err != nil {
		return store.err
	}
	if store.records == nil {
		store.records = make(map[string]messaginginbox.DeadLetter)
	}
	if previous, exists := store.records[record.ID]; exists {
		if previous.Scope != record.Scope || previous.Consumer != record.Consumer ||
			previous.EventID != record.EventID || previous.EventType != record.EventType ||
			previous.SchemaVersion != record.SchemaVersion || previous.FailureClass != record.FailureClass ||
			!bytes.Equal(previous.OriginalEvent, record.OriginalEvent) {
			return errors.New("dead-letter payload conflict")
		}
		return nil
	}
	record.OriginalEvent = bytes.Clone(record.OriginalEvent)
	store.records[record.ID] = record
	return nil
}

func (store *captureDeadLetters) callCount() int {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.calls
}

func (store *captureDeadLetters) snapshot(id string) (messaginginbox.DeadLetter, bool, int) {
	store.mu.Lock()
	defer store.mu.Unlock()
	record, found := store.records[id]
	record.OriginalEvent = bytes.Clone(record.OriginalEvent)
	return record, found, store.calls
}

func (dispatcher *captureDispatcher) Dispatch(ctx context.Context, event worker.DispatchEvent) (worker.DispatchResult, error) {
	dispatcher.mu.Lock()
	defer dispatcher.mu.Unlock()
	dispatcher.events = append(dispatcher.events, event)
	dispatcher.traceContexts = append(dispatcher.traceContexts, trace.SpanContextFromContext(ctx))
	attemptID := dispatcher.resultAttempt
	if attemptID == "" {
		attemptID = event.AttemptID
	}
	return worker.DispatchResult{AttemptID: attemptID, Outcome: "accepted", Applied: true}, dispatcher.err
}

func envelope(messageClass, providerID string) map[string]any {
	return map[string]any{
		"event_id": testEvent, "event_type": "message.dispatch", "schema_version": 1,
		"deployment_id": testDeployment, "tenant_id": testTenant, "aggregate_id": testMessage,
		"correlation_id": testCorrelation, "causation_id": nil, "occurred_at": handlerNow,
		"traceparent": nil,
		"payload": map[string]any{
			"message_id": testMessage, "attempt_id": testAttempt, "attempt_number": 1,
			"route_id": "route-a", "provider_id": providerID, "message_class": messageClass,
			"duplicate_policy": "prefer_no_duplicate", "request_hash": strings.Repeat("a", 64),
			"deployment_epoch": 1, "ready_at": handlerNow,
		},
	}
}

func dispatchMessage(t *testing.T, topic string, value map[string]any) redpanda.Message {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return redpanda.Message{Topic: topic, Key: testTenant + ":" + testMessage, Value: encoded, Timestamp: handlerNow}
}
