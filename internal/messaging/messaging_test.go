package messaging

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	providerport "github.com/kosmazlabs/smsforge/internal/integrations/provider"
	"github.com/kosmazlabs/smsforge/internal/smsencoding"
)

var testNow = time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)

func testAcceptCommand() AcceptCommand {
	hash := strings.Repeat("a", 64)
	return AcceptCommand{
		Scope:       IdempotencyScope{TenantID: "tenant-a", PrincipalID: "principal-a", Key: "idem-1"},
		RequestHash: hash, ExpiresAt: testNow.Add(30 * 24 * time.Hour),
		Message: MessageRecord{
			TenantID: "tenant-a", MessageID: "message-1", DestinationToken: "dst-token",
			EncryptedBodyRef: "vault-body-ref", EncryptedDestinationRef: "vault-dst-ref",
			State: MessageAccepted, RequestHash: hash, CreatedAt: testNow,
		},
		Outbox: OutboxRecord{
			ID: "outbox-1", TenantID: "tenant-a", AggregateID: "message-1",
			Topic: "messages.accepted.v1", PartitionKey: "tenant-token", Payload: []byte(`{"event_id":"event-1"}`), CreatedAt: testNow,
		},
		Response: StoredResponse{StatusCode: 202, Body: []byte(`{"message_id":"message-1"}`), ResourceID: "message-1"},
	}
}

func TestT10_DurableIdempotencyThreeSameRequestsOneMessage(t *testing.T) {
	store, err := NewMemoryStore(core.EnvironmentTest)
	if err != nil {
		t.Fatal(err)
	}
	command := testAcceptCommand()
	results := make([]AcceptResult, 3)
	for index := range results {
		results[index], err = AcceptMessage(context.Background(), store, command)
		if err != nil {
			t.Fatal(err)
		}
	}
	if results[0].Replayed || !results[1].Replayed || !results[2].Replayed {
		t.Fatalf("unexpected replay flags")
	}
	for _, result := range results {
		if result.Response.StatusCode != 202 || !bytes.Equal(result.Response.Body, command.Response.Body) {
			t.Fatalf("response is not byte-equivalent")
		}
	}
	messages, outbox, idempotency, _ := store.Counts()
	if messages != 1 || outbox != 1 || idempotency != 1 {
		t.Fatalf("counts=(%d,%d,%d)", messages, outbox, idempotency)
	}
	conflict := command
	conflict.RequestHash = strings.Repeat("b", 64)
	conflict.Message.RequestHash = conflict.RequestHash
	if _, err := AcceptMessage(context.Background(), store, conflict); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("expected conflict, got %v", err)
	}
}

func TestT23_TenantScopedRequestHashCannotBeReplayedAcrossTenant(t *testing.T) {
	body := sha256.Sum256([]byte("synthetic-non-production-body"))
	input := RequestHashInput{
		TenantID: "tenant-a", PrincipalID: "principal-a", DestinationToken: "dst-token",
		BodyDigest: hex.EncodeToString(body[:]), SenderID: "sender-a", Class: "commercial",
	}
	secret := bytes.Repeat([]byte{0x42}, 32)
	a, err := TenantRequestHash(secret, input)
	if err != nil {
		t.Fatal(err)
	}
	input.TenantID = "tenant-b"
	b, err := TenantRequestHash(secret, input)
	if err != nil || a == b {
		t.Fatalf("tenant scope missing")
	}
}

func TestT24_RedisDeletionCannotAffectDurableIdempotency(t *testing.T) {
	store, _ := NewMemoryStore(core.EnvironmentTest)
	command := testAcceptCommand()
	first, err := AcceptMessage(context.Background(), store, command)
	if err != nil || first.Replayed {
		t.Fatal(err)
	}
	// There is intentionally no Redis/cache dependency to clear.
	replay, err := AcceptMessage(context.Background(), store, command)
	if err != nil || !replay.Replayed || !bytes.Equal(first.Response.Body, replay.Response.Body) {
		t.Fatalf("durable replay failed: %v", err)
	}
}

func TestT25_OutboxPublisherCrashAfterPublishReplaysWithoutLoss(t *testing.T) {
	store, _ := NewMemoryStore(core.EnvironmentTest)
	if _, err := AcceptMessage(context.Background(), store, testAcceptCommand()); err != nil {
		t.Fatal(err)
	}
	claimed, err := store.ClaimOutbox(context.Background(), "worker-a", 10, testNow, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim failed: %v", err)
	}
	// Simulate transport success followed by process death before MarkPublished.
	reclaimed, err := store.ClaimOutbox(context.Background(), "worker-b", 10, testNow.Add(2*time.Minute), time.Minute)
	if err != nil || len(reclaimed) != 1 || reclaimed[0].ID != claimed[0].ID {
		t.Fatalf("durable row was lost: %v", err)
	}
	publisher := &recordingPublisher{}
	if err := store.ReleaseOutbox(context.Background(), reclaimed[0].ID, "worker-b"); err != nil {
		t.Fatal(err)
	}
	count, err := PublishOutboxOnce(context.Background(), store, publisher, "worker-c", testNow.Add(3*time.Minute), time.Minute, 10)
	if err != nil || count != 1 || publisher.count.Load() != 1 {
		t.Fatalf("publish=%d calls=%d err=%v", count, publisher.count.Load(), err)
	}
}

type recordingPublisher struct{ count atomic.Int32 }

func (p *recordingPublisher) Publish(ctx context.Context, topic, key string, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.count.Add(1)
	return nil
}

func TestT14_AIMDThrottleHalvesAndHundredSuccessesAddFive(t *testing.T) {
	limiter, err := NewAIMD(100, 1, 200, 5, 100)
	if err != nil {
		t.Fatal(err)
	}
	if got := limiter.Throttled(); got != 50 {
		t.Fatalf("throttled=%d", got)
	}
	for index := 0; index < 99; index++ {
		if got := limiter.Succeeded(); got != 50 {
			t.Fatalf("premature increase=%d", got)
		}
	}
	if got := limiter.Succeeded(); got != 55 {
		t.Fatalf("increased=%d", got)
	}
}

func TestT15_FiveHundredInflightCrashRequiresReconciliation(t *testing.T) {
	for index := 0; index < 500; index++ {
		decision, err := DecideSubmitCrash(CrashContext{Point: CrashAfterProviderWrite, Policy: PreferNoDuplicate})
		if err != nil || decision != CrashWaitReconciliation {
			t.Fatalf("attempt %d decision=%s err=%v", index, decision, err)
		}
	}
}

func TestT26_SubmitBeforeAndAfterCrashDecision(t *testing.T) {
	cases := []struct {
		input CrashContext
		want  CrashDecision
	}{
		{CrashContext{Point: CrashBeforeProviderWrite, Policy: PreferNoDuplicate}, CrashSafeRetry},
		{CrashContext{Point: CrashAfterProviderWrite, Policy: PreferNoDuplicate}, CrashWaitReconciliation},
		{CrashContext{Point: CrashAfterProviderWrite, Policy: PreferDelivery, ElapsedSinceAmbiguous: 8 * time.Second}, CrashOneSecondaryAttempt},
		{CrashContext{Point: CrashAfterSubmitResponse, Policy: PreferNoDuplicate, ProviderMessageID: "123"}, CrashPersistAccepted},
	}
	for _, test := range cases {
		got, err := DecideSubmitCrash(test.input)
		if err != nil || got != test.want {
			t.Fatalf("got=%s want=%s err=%v", got, test.want, err)
		}
	}
}

func TestT17_DecimalSubmitAndHexDLRProviderIDMatch(t *testing.T) {
	decimal, err := NormalizeProviderMessageID("123456789012345678901234567890", ProviderIDDecimal)
	if err != nil {
		t.Fatal(err)
	}
	integer := newBigInt(t, decimal)
	hexID := strings.ToUpper(integer.Text(16))
	normalizedHex, err := NormalizeProviderMessageID(hexID, ProviderIDHex)
	if err != nil || normalizedHex != decimal {
		t.Fatalf("decimal=%s hex-normalized=%s err=%v", decimal, normalizedHex, err)
	}
	keyA, _ := ProviderMessageKey("provider-a", decimal)
	keyB, _ := ProviderMessageKey("provider-a", normalizedHex)
	if keyA != keyB {
		t.Fatalf("provider join keys differ")
	}
}

func newBigInt(t *testing.T, value string) *big.Int {
	t.Helper()
	integer := new(big.Int)
	if _, ok := integer.SetString(value, 10); !ok {
		t.Fatal("invalid test integer")
	}
	return integer
}

func TestT27_DuplicateDLRTenTimesOneEffect(t *testing.T) {
	store, _ := NewMemoryStore(core.EnvironmentTest)
	event := DeliveryEvent{
		TenantID: "tenant-a", ProviderID: "provider-a", ProviderMessageID: "12345",
		CanonicalStatus: "DELIVERED", ProviderOccurredAt: testNow,
	}
	var effects atomic.Int32
	var wait sync.WaitGroup
	for index := 0; index < 10; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_, err := ProcessDeliveryOnce(context.Background(), store, "dlr-consumer", event, testNow.Add(time.Second), func(BusinessTx, DeliveryEvent) error {
				effects.Add(1)
				return nil
			})
			if err != nil {
				t.Errorf("process: %v", err)
			}
		}()
	}
	wait.Wait()
	if effects.Load() != 1 {
		t.Fatalf("effects=%d", effects.Load())
	}
}

func TestDuplicateMOTenTimesOneEffect(t *testing.T) {
	store, _ := NewMemoryStore(core.EnvironmentTest)
	event := InboundEvent{
		TenantID: "tenant-a", ProviderID: "provider-a", InboundID: "inbound-1",
		Action: "ret", ReceivedAt: testNow,
	}
	var effects atomic.Int32
	for index := 0; index < 10; index++ {
		processed, err := ProcessInboundOnce(context.Background(), store, "mo-consumer", event, testNow.Add(time.Second), func(BusinessTx, InboundEvent) error {
			effects.Add(1)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if (index == 0) != processed {
			t.Fatalf("iteration=%d processed=%v", index, processed)
		}
	}
	if effects.Load() != 1 {
		t.Fatalf("effects=%d", effects.Load())
	}
}

func TestT46_UnknownEventMajorGoesToDLQWithoutCrash(t *testing.T) {
	registry := NewEventRegistry()
	if err := registry.Register("message.accepted", 1, JSONPayloadDecoder[struct {
		MessageID string `json:"message_id"`
	}](nil)); err != nil {
		t.Fatal(err)
	}
	raw := validEnvelope(t, 2)
	result, err := registry.Decode(raw, testNow)
	if err != nil || result.Disposition != EventDLQ || result.DLQ.SchemaVersion != 2 || !bytes.Equal(result.DLQ.OriginalEvent, raw) {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func validEnvelope(t *testing.T, version int) []byte {
	t.Helper()
	value := map[string]any{
		"event_id": "event-1", "event_type": "message.accepted", "schema_version": version,
		"deployment_id": "deployment-1", "tenant_id": "tenant-a", "aggregate_id": "message-1",
		"correlation_id": "correlation-1", "occurred_at": testNow.Format(time.RFC3339Nano),
		"payload": map[string]any{"message_id": "message-1"},
	}
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestT22_OneOTPPerMinuteFourOfFiveRejected(t *testing.T) {
	limiter, err := NewMemoryOTPLimiter(core.EnvironmentTest)
	if err != nil {
		t.Fatal(err)
	}
	key := OTPRateKey{TenantID: "tenant-a", DestinationToken: "destination-token", IPToken: "ip-token", DeviceToken: "device-token"}
	accepted, rejected := 0, 0
	for index := 0; index < 5; index++ {
		ok, _, err := limiter.Take(context.Background(), key, ServerClassOTP, testNow, DefaultOTPRatePolicy())
		if ok && err == nil {
			accepted++
		} else if !ok && errors.Is(err, ErrRateLimited) {
			rejected++
		} else {
			t.Fatalf("unexpected result ok=%v err=%v", ok, err)
		}
	}
	if accepted != 1 || rejected != 4 {
		t.Fatalf("accepted=%d rejected=%d", accepted, rejected)
	}
}

func TestT49_ClientCannotForgeOTPClass(t *testing.T) {
	forged := ClassifyMessage(ClassificationInput{RequestedClass: "otp", Workflow: WorkflowGeneral})
	if forged == ServerClassOTP {
		t.Fatal("untrusted class hint granted OTP")
	}
	trusted := ClassifyMessage(ClassificationInput{RequestedClass: "commercial", Workflow: WorkflowOTP, VerifiedTemplateOTP: true, AuthenticatedOTPAPI: true})
	if trusted != ServerClassOTP {
		t.Fatal("trusted server classification denied")
	}
}

func TestT47_QuoteSnapshotIsImmutableAcrossPriceChange(t *testing.T) {
	policy := RouteQuotePolicy{
		RouteID: "route-a", PriceVersion: "price-v1", UnitPriceMinor: 7, Currency: "TRY",
		Limits: smsencoding.DefaultLimits(),
	}
	quote, err := RenderAndQuote(strings.Repeat("A", 161), map[string]string{}, policy)
	if err != nil || quote.Segments != 2 || quote.AmountMinor != 14 {
		t.Fatalf("quote=%+v err=%v", quote, err)
	}
	policy.PriceVersion, policy.UnitPriceMinor = "price-v2", 9
	changed, err := RenderAndQuote(strings.Repeat("A", 161), map[string]string{}, policy)
	if err != nil || changed.AmountMinor != 18 || changed.SnapshotHash == quote.SnapshotHash || quote.AmountMinor != 14 {
		t.Fatalf("snapshot mutation: old=%+v new=%+v err=%v", quote, changed, err)
	}
}

func TestStateMachinesRejectBackwardTransitions(t *testing.T) {
	if _, err := TransitionMessage(MessageDelivered, MessageSubmitting); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected message transition rejection")
	}
	if _, err := TransitionAttempt(AttemptAccepted, AttemptSubmitting); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected attempt transition rejection")
	}
	if got, err := TransitionMessage(MessageAccepted, MessageValidated); err != nil || got != MessageValidated {
		t.Fatalf("valid transition failed")
	}
}

func TestProviderAdapterFakeProductionGuardAndContract(t *testing.T) {
	clock := core.NewManualClock(testNow)
	_, err := providerport.NewMockProvider(providerport.MockConfig{
		Scenario: core.ScenarioConfig{
			Environment: core.EnvironmentProductionPrimary, ScenarioID: providerport.ScenarioImmediateDelivered,
			Clock: clock, IDs: core.NewCounterIDSource("synthetic-seed"),
		},
		CurrentDeploymentEpoch: 1,
	})
	if !errors.Is(err, core.ErrFakeAdapterForbidden) {
		t.Fatalf("production fake accepted: %v", err)
	}
}

type fixedJitter uint64

func (j fixedJitter) Uint64n(limit uint64) uint64 {
	if limit == 0 {
		return 0
	}
	return uint64(j) % limit
}

func TestDeterministicBackoffInjectedJitter(t *testing.T) {
	policy := BackoffPolicy{Base: time.Second, Maximum: time.Minute, MaxAttempts: 10, JitterBasisPoints: 1_000}
	a, err := policy.Delay(3, fixedJitter(3))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := policy.Delay(3, fixedJitter(3))
	if a != b || a < 3600*time.Millisecond || a > 4400*time.Millisecond {
		t.Fatalf("delay=%s", a)
	}
}

func FuzzEventDecoderNeverPanics(f *testing.F) {
	f.Add([]byte(`{"event_id":"event-1","event_type":"message.accepted","schema_version":1,"deployment_id":"deployment-1","tenant_id":"tenant-a","aggregate_id":"message-1","correlation_id":"correlation-1","occurred_at":"2026-08-23T12:00:00Z","payload":{"message_id":"message-1"}}`))
	f.Add([]byte(`{"schema_version":999}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		registry := NewEventRegistry()
		_ = registry.Register("message.accepted", 1, JSONPayloadDecoder[map[string]string](nil))
		_, _ = registry.Decode(raw, testNow)
	})
}

func FuzzProviderIDNormalizer(f *testing.F) {
	f.Add("123", string(ProviderIDDecimal))
	f.Add("7B", string(ProviderIDHex))
	f.Fuzz(func(t *testing.T, raw, rawFormat string) {
		_, _ = NormalizeProviderMessageID(raw, ProviderIDFormat(rawFormat))
	})
}

func FuzzTenantRequestHashIsCanonical(f *testing.F) {
	f.Add("tenant-a", "principal-a", "dst-token", "sender-a", "commercial")
	bodyDigest := strings.Repeat("a", 64)
	secret := bytes.Repeat([]byte{0x42}, 32)
	f.Fuzz(func(t *testing.T, tenant, principal, destination, sender, class string) {
		digest, err := TenantRequestHash(secret, RequestHashInput{
			TenantID: tenant, PrincipalID: principal, DestinationToken: destination,
			BodyDigest: bodyDigest, SenderID: sender, Class: class,
		})
		if err == nil {
			if len(digest) != 64 || strings.ToLower(digest) != digest {
				t.Fatal("non-canonical request hash")
			}
		}
	})
}
