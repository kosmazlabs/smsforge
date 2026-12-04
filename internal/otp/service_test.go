package otp

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/messaging"
)

const (
	otpDeployment = "10000000-0000-4000-8000-000000000001"
	otpTenant     = "20000000-0000-4000-8000-000000000001"
	otpActor      = "30000000-0000-4000-8000-000000000001"
	otpRequest    = "40000000-0000-4000-8000-000000000001"
	otpTemplate   = "50000000-0000-4000-8000-000000000001"
	otpVersion    = "50000000-0000-4000-8000-000000000002"
	otpHeader     = "60000000-0000-4000-8000-000000000001"
	otpBrand      = "70000000-0000-4000-8000-000000000001"
)

type testKeys struct{ value []byte }

func (keys testKeys) CurrentHMACKey(context.Context) (int, []byte, error) {
	return 3, append([]byte(nil), keys.value...), nil
}
func (keys testKeys) HMACKey(context.Context, int) ([]byte, error) {
	return append([]byte(nil), keys.value...), nil
}

type testPolicies struct{}

func (testPolicies) Current(context.Context, Identity) (Policy, error) {
	return Policy{
		Version: 4, CodeLength: 6, TTL: 5 * time.Minute, MaxAttempts: 5,
		Rate: messaging.DefaultOTPRatePolicy(), ServerClassificationRequired: true,
	}, nil
}

type testRenderer struct {
	mu       sync.Mutex
	lastCode []byte
}

func (renderer *testRenderer) RenderVerifiedOTP(
	_ context.Context, _ Identity, templateID, headerID string, code *Secret,
) (RenderedTemplate, error) {
	value, err := code.Reveal()
	if err != nil {
		return RenderedTemplate{}, err
	}
	renderer.mu.Lock()
	renderer.lastCode = append([]byte(nil), value...)
	renderer.mu.Unlock()
	body := append([]byte("Doğrulama kodunuz: "), value...)
	clear(value)
	return RenderedTemplate{
		TemplateID: templateID, TemplateVersionID: otpVersion,
		BrandID: otpBrand, HeaderID: headerID,
		MessageClass: messaging.ServerClassOTP, Body: NewSecret(body),
	}, nil
}

type testIDs struct {
	mu      sync.Mutex
	counter byte
}

func (ids *testIDs) NewID() (string, error) {
	ids.mu.Lock()
	defer ids.mu.Unlock()
	ids.counter++
	return fmt.Sprintf("80000000-0000-4000-8000-%012x", ids.counter), nil
}

type testClock struct{ at time.Time }

func (clock testClock) Now() time.Time { return clock.at }

type rateStore struct {
	mu       sync.Mutex
	seen     map[string][]time.Time
	issues   []IssueCommand
	digests  map[string][sha256.Size]byte
	salts    map[string][16]byte
	codes    map[string][]byte
	pepper   []byte
	verified map[string]bool
}

type idempotencyStore struct {
	mu     sync.Mutex
	issued bool
	hash   [sha256.Size]byte
	result IssueResult
}

func (store *idempotencyStore) Issue(_ context.Context, command IssueCommand) (IssueResult, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.issued {
		if store.hash != command.RequestHash {
			return IssueResult{}, ErrIdempotencyConflict
		}
		replay := store.result
		replay.Replayed = true
		return replay, nil
	}
	store.issued = true
	store.hash = command.RequestHash
	store.result = IssueResult{ChallengeID: command.ChallengeID, ExpiresAt: command.ExpiresAt}
	return store.result, nil
}

func (*idempotencyStore) Verify(context.Context, VerifyCommand) (VerifyResult, error) {
	return VerifyResult{Outcome: VerifyRejected}, nil
}

func newRateStore(pepper []byte) *rateStore {
	return &rateStore{
		seen: make(map[string][]time.Time), digests: make(map[string][sha256.Size]byte),
		salts: make(map[string][16]byte), codes: make(map[string][]byte),
		pepper: append([]byte(nil), pepper...), verified: make(map[string]bool),
	}
}

func (store *rateStore) Issue(_ context.Context, command IssueCommand) (IssueResult, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	key := string(command.DestinationToken[:])
	now := command.ExpiresAt.Add(-5 * time.Minute)
	if len(store.seen[key]) >= int(command.Rate.PerMinute) {
		return IssueResult{RetryAt: store.seen[key][0].Add(time.Minute)}, ErrRateLimited
	}
	body, bodyErr := command.RenderedBody.Reveal()
	recipient, recipientErr := command.Recipient.Reveal()
	defer clear(body)
	defer clear(recipient)
	if bodyErr != nil || recipientErr != nil || !bytes.Contains(body, []byte("Doğrulama kodunuz")) ||
		command.ServerMessageClass != messaging.ServerClassOTP || command.RequiredDispatchTopic != PriorityTopic {
		return IssueResult{}, ErrUnavailable
	}
	store.seen[key] = append(store.seen[key], now)
	store.issues = append(store.issues, command)
	store.digests[command.ChallengeID] = command.CodeDigest
	store.salts[command.ChallengeID] = command.Salt
	return IssueResult{ChallengeID: command.ChallengeID, ExpiresAt: command.ExpiresAt}, nil
}

func (store *rateStore) Verify(_ context.Context, command VerifyCommand) (VerifyResult, error) {
	code, err := command.Code.Reveal()
	if err != nil {
		return VerifyResult{}, err
	}
	defer clear(code)
	remoteIP, ipErr := command.RemoteIP.Reveal()
	deviceID, deviceErr := command.DeviceID.Reveal()
	defer clear(remoteIP)
	defer clear(deviceID)
	if ipErr != nil || deviceErr != nil || len(remoteIP) == 0 || len(deviceID) == 0 {
		return VerifyResult{}, ErrUnavailable
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	digest, exists := store.digests[command.ChallengeID]
	salt := store.salts[command.ChallengeID]
	attempt := keyedDigest(store.pepper, digestDomain,
		[]byte(command.Identity.TenantID), []byte(command.ChallengeID), salt[:], code)
	if !exists || store.verified[command.ChallengeID] || !hmac.Equal(digest[:], attempt[:]) {
		return VerifyResult{Outcome: VerifyRejected}, nil
	}
	store.verified[command.ChallengeID] = true
	return VerifyResult{Outcome: VerifySucceeded, VerifiedAt: command.AttemptedAt}, nil
}

func TestT22FiveSameRecipientIssuesExactlyOne(t *testing.T) {
	t.Parallel()
	pepper := []byte("0123456789abcdef0123456789abcdef")
	store := newRateStore(pepper)
	renderer := &testRenderer{}
	service := newTestService(t, pepper, store, renderer)
	base := SendInput{
		Identity: testIdentity(), TemplateID: otpTemplate, HeaderID: otpHeader,
		Recipient: "+905551112233", Purpose: "login", DeviceID: "device-fixture-01",
		RemoteIP: netip.MustParseAddr("192.0.2.10"),
	}
	accepted, limited := 0, 0
	var challenge string
	for index := 0; index < 5; index++ {
		input := base
		input.IdempotencyKey = fmt.Sprintf("otp-t22-key-%08d", index)
		result, err := service.Send(context.Background(), input)
		switch {
		case err == nil:
			accepted++
			challenge = result.ChallengeID
		case errors.Is(err, ErrRateLimited):
			limited++
		default:
			t.Fatalf("send %d: result=%+v err=%v", index, result, err)
		}
	}
	if accepted != 1 || limited != 4 {
		t.Fatalf("accepted=%d limited=%d", accepted, limited)
	}
	store.mu.Lock()
	if len(store.issues) != 1 {
		t.Fatalf("issues=%d first=%+v", len(store.issues), store.issues)
	}
	issued := store.issues[0]
	store.mu.Unlock()
	zeroToken := [sha256.Size]byte{}
	if issued.DestinationToken == zeroToken || issued.IPToken == zeroToken || issued.DeviceToken == zeroToken ||
		issued.DestinationToken == issued.IPToken || issued.DestinationToken == issued.DeviceToken ||
		issued.IPToken == issued.DeviceToken {
		t.Fatalf("rate tokens must be nonzero and domain-separated")
	}
	if issued.HMACKeyVersion != 3 || issued.PolicyVersion != 4 || issued.MaxAttempts != 5 ||
		issued.RequiredDispatchTopic != PriorityTopic || issued.ServerMessageClass != messaging.ServerClassOTP {
		t.Fatalf("unsafe issue provenance: key=%d policy=%d attempts=%d topic=%q class=%q",
			issued.HMACKeyVersion, issued.PolicyVersion, issued.MaxAttempts,
			issued.RequiredDispatchTopic, issued.ServerMessageClass)
	}
	acceptedInput := base
	acceptedInput.IdempotencyKey = "otp-t22-key-00000000"
	expectedHash := sendRequestHash(acceptedInput, issued.DestinationToken)
	if issued.RequestHash != expectedHash || sendRequestHash(acceptedInput, issued.DestinationToken) != expectedHash {
		t.Fatal("canonical idempotency request hash is not stable")
	}
	changedInput := acceptedInput
	changedInput.Purpose = "transaction"
	if sendRequestHash(changedInput, issued.DestinationToken) == expectedHash {
		t.Fatal("security-relevant input change did not change idempotency request hash")
	}
	renderer.mu.Lock()
	code := append([]byte(nil), renderer.lastCode...)
	renderer.mu.Unlock()
	verification, err := service.Verify(context.Background(), VerifyInput{
		Identity: testIdentity(), ChallengeID: challenge, Purpose: "login",
		Code: NewSecret(code), DeviceID: base.DeviceID, RemoteIP: base.RemoteIP,
	})
	clear(code)
	if err != nil || verification.Status != "verified" {
		t.Fatalf("verification=%+v err=%v", verification, err)
	}
	replay, err := service.Verify(context.Background(), VerifyInput{
		Identity: testIdentity(), ChallengeID: challenge, Purpose: "login",
		Code: NewSecret([]byte("000000")), DeviceID: base.DeviceID, RemoteIP: base.RemoteIP,
	})
	if !errors.Is(err, ErrVerificationFailed) || replay.Status != "" {
		t.Fatalf("consumed challenge replay=%+v err=%v", replay, err)
	}
}

func TestIdempotencyReplaysStableHashAndRejectsChangedInput(t *testing.T) {
	t.Parallel()
	pepper := []byte("0123456789abcdef0123456789abcdef")
	store := &idempotencyStore{}
	service := newTestService(t, pepper, store, &testRenderer{})
	input := SendInput{
		Identity: testIdentity(), IdempotencyKey: "otp-stable-request-0001",
		TemplateID: otpTemplate, HeaderID: otpHeader, Recipient: "+905551112233",
		Purpose: "login", DeviceID: "device-fixture-01", RemoteIP: netip.MustParseAddr("192.0.2.10"),
	}
	first, err := service.Send(context.Background(), input)
	if err != nil || first.Replayed {
		t.Fatalf("first issue=%+v err=%v", first, err)
	}
	replay, err := service.Send(context.Background(), input)
	if err != nil || !replay.Replayed || replay.ChallengeID != first.ChallengeID || !replay.ExpiresAt.Equal(first.ExpiresAt) {
		t.Fatalf("stable replay=%+v first=%+v err=%v", replay, first, err)
	}
	changed := input
	changed.Purpose = "transaction"
	conflict, err := service.Send(context.Background(), changed)
	if !errors.Is(err, ErrIdempotencyConflict) || conflict.ChallengeID != "" {
		t.Fatalf("changed input did not conflict: result=%+v err=%v", conflict, err)
	}
}

func TestSecretsAreRevealOnceAndAlwaysRedacted(t *testing.T) {
	t.Parallel()
	secret := NewSecret([]byte("123456"))
	if formatted := fmt.Sprintf("%v %#v", secret, secret); strings.Contains(formatted, "123456") ||
		strings.Count(formatted, "[REDACTED]") != 2 {
		t.Fatalf("formatted secret=%q", formatted)
	}
	value, err := secret.Reveal()
	if err != nil || string(value) != "123456" {
		t.Fatalf("reveal=%q err=%v", value, err)
	}
	clear(value)
	if _, err = secret.Reveal(); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("second reveal err=%v", err)
	}
}

func TestGeneralClassificationStillCannotForgeOTP(t *testing.T) {
	t.Parallel()
	if class := messaging.ClassifyMessage(messaging.ClassificationInput{
		RequestedClass: "otp", Workflow: messaging.WorkflowGeneral,
	}); class == messaging.ServerClassOTP {
		t.Fatal("general workflow forged OTP class")
	}
}

func newTestService(t *testing.T, pepper []byte, store Store, renderer TemplateRenderer) *Service {
	t.Helper()
	service, err := New(Config{
		Keys: testKeys{value: pepper}, Policies: testPolicies{}, Renderer: renderer,
		Store: store, IDs: &testIDs{}, Clock: testClock{at: time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)},
		Random: bytes.NewReader(bytes.Repeat([]byte{7}, 4096)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func testIdentity() Identity {
	return Identity{DeploymentID: otpDeployment, TenantID: otpTenant, PrincipalID: otpActor, RequestID: otpRequest}
}
