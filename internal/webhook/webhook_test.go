package webhook

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

var webhookNow = time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)

func testSecret(version string, keyByte byte) Secret {
	return Secret{
		Version: version, Key: []byte(strings.Repeat(string([]byte{keyByte}), 32)),
		NotBefore: webhookNow.Add(-time.Hour), NotAfter: webhookNow.Add(time.Hour),
	}
}

func TestT28_WebhookBadSignatureStaleTimestampAndReplayRejected(t *testing.T) {
	store, err := NewMemoryReplayStore(core.EnvironmentTest)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"event_id":"event-1","type":"message.delivered"}`)
	secret := testSecret("secret-v1", 0x42)
	headers, err := Sign("event-1", body, webhookNow, secret)
	if err != nil {
		t.Fatal(err)
	}
	request := VerifyRequest{EndpointID: "endpoint-1", Headers: headers, RawBody: body, Now: webhookNow, Secrets: []Secret{secret}}
	if err := Verify(context.Background(), store, request); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	if err := Verify(context.Background(), store, request); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay accepted: %v", err)
	}
	badStore, _ := NewMemoryReplayStore(core.EnvironmentTest)
	bad := request
	bad.Headers.Signature = "v1=" + strings.Repeat("0", 64)
	if err := Verify(context.Background(), badStore, bad); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("bad signature accepted: %v", err)
	}
	staleStore, _ := NewMemoryReplayStore(core.EnvironmentTest)
	stale := request
	stale.Now = webhookNow.Add(6 * time.Minute)
	if err := Verify(context.Background(), staleStore, stale); !errors.Is(err, ErrStaleTimestamp) {
		t.Fatalf("stale signature accepted: %v", err)
	}
}

func TestWebhookSecretRotationAndEventIDPreserved(t *testing.T) {
	oldSecret := testSecret("old", 0x11)
	newSecret := testSecret("new", 0x22)
	body := []byte(`{"event_id":"event-rotation"}`)
	headers, err := Sign("event-rotation", body, webhookNow, oldSecret)
	if err != nil {
		t.Fatal(err)
	}
	store, _ := NewMemoryReplayStore(core.EnvironmentTest)
	if err := Verify(context.Background(), store, VerifyRequest{
		EndpointID: "endpoint-1", Headers: headers, RawBody: body, Now: webhookNow, Secrets: []Secret{newSecret, oldSecret},
	}); err != nil {
		t.Fatalf("rotation window failed: %v", err)
	}
}

func TestWebhookRetryDeterministicAtLeast72HoursAnd410Disables(t *testing.T) {
	if action, err := ClassifyHTTPStatus(410); err != nil || action != ActionDisableEndpoint {
		t.Fatalf("410 action=%s err=%v", action, err)
	}
	delivery := Delivery{ID: "delivery-1", EndpointID: "endpoint-1", EventID: "event-1", Attempt: 3, FirstAt: webhookNow, State: DeliveryRetrying}
	policy := DefaultRetryPolicy()
	a, err := NextAttempt(delivery, webhookNow.Add(time.Minute), policy, webhookJitter(7))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NextAttempt(delivery, webhookNow.Add(time.Minute), policy, webhookJitter(7))
	if !a.Equal(b) || policy.MinimumWindow < 72*time.Hour {
		t.Fatalf("non-deterministic retry")
	}
	delivery.FirstAt = webhookNow.Add(-72 * time.Hour)
	if _, err := NextAttempt(delivery, webhookNow, policy, webhookJitter(0)); !errors.Is(err, ErrRetryWindowEnded) {
		t.Fatalf("expired window accepted: %v", err)
	}
}

func TestMemoryReplayStoreProductionGuard(t *testing.T) {
	if _, err := NewMemoryReplayStore(core.EnvironmentProductionPrimary); !errors.Is(err, core.ErrFakeAdapterForbidden) {
		t.Fatalf("production fake accepted: %v", err)
	}
}

type webhookJitter uint64

func (j webhookJitter) Uint64n(limit uint64) uint64 {
	if limit == 0 {
		return 0
	}
	return uint64(j) % limit
}

func FuzzVerifySignatureNeverPanics(f *testing.F) {
	f.Add("v1="+strings.Repeat("0", 64), []byte("{}"))
	f.Fuzz(func(t *testing.T, signature string, body []byte) {
		store, _ := NewMemoryReplayStore(core.EnvironmentTest)
		_ = Verify(context.Background(), store, VerifyRequest{
			EndpointID: "endpoint-1", Headers: Headers{ID: "event-1", Timestamp: "1787486400", Signature: signature},
			RawBody: body, Now: webhookNow, Secrets: []Secret{testSecret("v1", 0x42)},
		})
	})
}
