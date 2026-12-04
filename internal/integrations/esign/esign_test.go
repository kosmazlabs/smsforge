package esign

import (
	"context"
	"errors"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

var esignNow = time.Date(2026, 8, 23, 10, 0, 0, 0, time.UTC)

func TestValidSignatureEvidenceBindsEveryDimension(t *testing.T) {
	t.Parallel()
	fake := newESign(t, ScenarioValid)
	challenge := createChallenge(t, fake, "challenge-valid")
	request := verifyRequest(challenge, "verify-valid", "verify-key")
	evidence, err := fake.Verify(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if evidence.ChallengeID != challenge.ChallengeID || evidence.TenantID != challenge.TenantID ||
		evidence.PrincipalID != challenge.PrincipalID || evidence.Purpose != challenge.Purpose ||
		evidence.PayloadHash != challenge.PayloadHash || evidence.EvidenceRef == "" || evidence.CertificateHash == "" || evidence.TimestampHash == "" {
		t.Fatalf("verification evidence is incompletely bound: %#v", evidence)
	}
}

func TestSignatureFailureScenarios(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		scenario string
		code     string
		retry    bool
	}{
		{ScenarioExpired, CodeSignatureExpired, false},
		{ScenarioRevoked, CodeCertificateRevoked, false},
		{ScenarioSignerMismatch, CodeSignerMismatch, false},
		{ScenarioTSAUnavailable, CodeTSAUnavailable, true},
		{ScenarioOCSPUnavailable, CodeOCSPUnavailable, true},
		{ScenarioReplayedChallenge, core.CodeReplayDetected, false},
	} {
		t.Run(test.scenario, func(t *testing.T) {
			fake := newESign(t, test.scenario)
			challenge := createChallenge(t, fake, "challenge-"+test.scenario)
			_, err := fake.Verify(context.Background(), verifyRequest(challenge, "verify-"+test.scenario, "key-"+test.scenario))
			adapterErr := assertESignError(t, err, test.code)
			if adapterErr.Retryable != test.retry {
				t.Fatalf("unexpected retry classification: %#v", adapterErr)
			}
		})
	}
}

func TestChallengeBindingMismatchFails(t *testing.T) {
	t.Parallel()
	fake := newESign(t, ScenarioValid)
	challenge := createChallenge(t, fake, "challenge-binding")
	request := verifyRequest(challenge, "verify-binding", "binding-key")
	request.Purpose = "different-purpose"
	request.Meta.RequestHash = core.HashCanonical("verify", request.ChallengeID, request.Purpose)
	_, err := fake.Verify(context.Background(), request)
	assertESignError(t, err, core.CodeInvalidRequest)
}

func TestConsumedChallengeCannotBeReusedWithNewIdempotencyKey(t *testing.T) {
	t.Parallel()
	fake := newESign(t, ScenarioValid)
	challenge := createChallenge(t, fake, "challenge-replay")
	first := verifyRequest(challenge, "verify-replay-1", "verify-key-1")
	if _, err := fake.Verify(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	second := verifyRequest(challenge, "verify-replay-2", "verify-key-2")
	_, err := fake.Verify(context.Background(), second)
	assertESignError(t, err, core.CodeReplayDetected)
}

func TestSameVerificationIdempotencyReturnsImmutableEvidence(t *testing.T) {
	t.Parallel()
	fake := newESign(t, ScenarioValid)
	challenge := createChallenge(t, fake, "challenge-idem")
	request := verifyRequest(challenge, "verify-idem", "verify-idem-key")
	first, err := fake.Verify(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	second, err := fake.Verify(context.Background(), request)
	if err != nil || second != first {
		t.Fatalf("verification replay changed evidence: first=%#v second=%#v err=%v", first, second, err)
	}
	request.Meta.RequestHash = core.HashCanonical("different signature")
	_, err = fake.Verify(context.Background(), request)
	assertESignError(t, err, core.CodeIdempotencyConflict)
}

func TestAfterCommitTimeoutReconcilesChallengeAndEvidence(t *testing.T) {
	t.Parallel()
	fake := newESign(t, ScenarioTimeoutAfterCommit)
	request := challengeRequest("after-challenge", "after-challenge-key")
	challenge, err := fake.CreateChallenge(context.Background(), request)
	adapterErr := assertESignError(t, err, core.CodeOutcomeUnknown)
	if !adapterErr.Committed || challenge.ChallengeID == "" {
		t.Fatalf("challenge effect missing after ambiguous timeout: %#v %#v", challenge, adapterErr)
	}
	replayedChallenge, err := fake.CreateChallenge(context.Background(), request)
	if err != nil || replayedChallenge != challenge {
		t.Fatalf("challenge did not reconcile: %#v %v", replayedChallenge, err)
	}
	verify := verifyRequest(challenge, "after-verify", "after-verify-key")
	evidence, err := fake.Verify(context.Background(), verify)
	adapterErr = assertESignError(t, err, core.CodeOutcomeUnknown)
	if !adapterErr.Committed || evidence.EvidenceID == "" {
		t.Fatalf("evidence effect missing after ambiguous timeout: %#v %#v", evidence, adapterErr)
	}
	replayedEvidence, err := fake.Verify(context.Background(), verify)
	if err != nil || replayedEvidence != evidence {
		t.Fatalf("evidence did not reconcile: %#v %v", replayedEvidence, err)
	}
}

func newESign(t *testing.T, scenario string) *FakeESign {
	t.Helper()
	fake, err := NewFakeESign(core.ScenarioConfig{Environment: core.EnvironmentTest, ScenarioID: scenario,
		Clock: core.NewManualClock(esignNow), IDs: core.NewCounterIDSource("esign-" + scenario)})
	if err != nil {
		t.Fatal(err)
	}
	return fake
}

func createChallenge(t *testing.T, fake *FakeESign, aggregate string) Challenge {
	t.Helper()
	challenge, err := fake.CreateChallenge(context.Background(), challengeRequest(aggregate, aggregate+"-key"))
	if err != nil {
		t.Fatal(err)
	}
	return challenge
}

func challengeRequest(aggregate, key string) ChallengeRequest {
	payloadHash := core.HashCanonical("synthetic payload")
	return ChallengeRequest{Meta: core.RequestMeta{TenantID: "tenant_synthetic", AggregateID: aggregate,
		IdempotencyKey: key, RequestHash: core.HashCanonical(aggregate, key, payloadHash)},
		PrincipalID: "principal_synthetic", Purpose: "send_authorization", PayloadHash: payloadHash, TTL: 5 * time.Minute}
}

func verifyRequest(challenge Challenge, aggregate, key string) VerificationRequest {
	return VerificationRequest{Meta: core.RequestMeta{TenantID: challenge.TenantID, AggregateID: aggregate,
		IdempotencyKey: key, RequestHash: core.HashCanonical("verify", challenge.ChallengeID, key)},
		ChallengeID: challenge.ChallengeID, PrincipalID: challenge.PrincipalID, Purpose: challenge.Purpose,
		PayloadHash: challenge.PayloadHash, SignatureObjectRef: "objects/signature-synthetic",
		SignerToken: "signer_token", ExpectedSignerToken: "signer_token"}
}

func assertESignError(t *testing.T, err error, code string) *core.AdapterError {
	t.Helper()
	var adapterErr *core.AdapterError
	if !errors.As(err, &adapterErr) || adapterErr.Code != code {
		t.Fatalf("expected adapter error %q, got %v", code, err)
	}
	return adapterErr
}

func TestESignRateLimitIsTypedAndBounded(t *testing.T) {
	t.Parallel()
	fake := newESign(t, ScenarioRateLimited)
	_, err := fake.CreateChallenge(context.Background(), challengeRequest("rate", "rate-key"))
	adapterErr := assertESignError(t, err, core.CodeRateLimited)
	if adapterErr.Kind != core.ErrorRateLimit || !adapterErr.Retryable || adapterErr.RetryAfter <= 0 {
		t.Fatalf("invalid rate-limit classification: %#v", adapterErr)
	}
}
