package compliance

import (
	"context"
	"errors"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/esign"
	"github.com/kosmazlabs/smsforge/internal/integrations/iys"
)

var complianceNow = time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)

type memoryAudit struct{ events []AuditEvent }

func (audit *memoryAudit) Record(event AuditEvent) error {
	audit.events = append(audit.events, event)
	return nil
}

func TestT1_PasswordOnlySessionCannotSendInTR(t *testing.T) {
	t.Parallel()
	_, err := AuthorizeSend(context.Background(), nil, AuthorizationRequest{TenantID: "tenant_a", PrincipalID: "user_a",
		AuthSessionID: "auth_session_a", PayloadHash: core.HashCanonical("send command"), Jurisdiction: JurisdictionTR, Now: complianceNow})
	assertPolicyCode(t, err, CodeESignRequired)
}

func TestTRHardGatesCannotBeDisabledAndUnknownProfileFailsClosed(t *testing.T) {
	t.Parallel()
	assertPolicyCode(t, AssertNoTRBypass(JurisdictionTR, []string{"iys"}), CodeTRHardGateImmutable)
	_, err := ResolveJurisdiction("")
	assertPolicyCode(t, err, CodeJurisdictionUnknown)
}

func TestFakeESignEvidenceBecomesRevocableDurableAuthorization(t *testing.T) {
	t.Parallel()
	clock := core.NewManualClock(complianceNow)
	fake, err := esign.NewFakeESign(core.ScenarioConfig{Environment: core.EnvironmentTest, ScenarioID: esign.ScenarioValid,
		Clock: clock, IDs: core.NewCounterIDSource("phase4-esign")})
	if err != nil {
		t.Fatal(err)
	}
	payloadHash := core.HashCanonical("campaign send payload")
	challengeMeta := core.RequestMeta{TenantID: "tenant_a", AggregateID: "campaign_a", IdempotencyKey: "challenge_1",
		RequestHash: core.HashCanonical("challenge request")}
	challenge, err := fake.CreateChallenge(context.Background(), esign.ChallengeRequest{Meta: challengeMeta,
		PrincipalID: "user_a", Purpose: "campaign_send", PayloadHash: payloadHash, TTL: 10 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	verifyMeta := core.RequestMeta{TenantID: "tenant_a", AggregateID: "campaign_a", IdempotencyKey: "verify_1",
		RequestHash: core.HashCanonical("verification request")}
	verified, err := fake.Verify(context.Background(), esign.VerificationRequest{Meta: verifyMeta, ChallengeID: challenge.ChallengeID,
		PrincipalID: "user_a", Purpose: "campaign_send", PayloadHash: payloadHash, SignatureObjectRef: "objects/signature",
		SignerToken: "signer_token", ExpectedSignerToken: "signer_token"})
	if err != nil {
		t.Fatal(err)
	}
	port, err := NewMemoryAuthorizationPort(core.EnvironmentTest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := port.GrantVerified(verified, "auth_session_a", "campaign_send"); err != nil {
		t.Fatal(err)
	}
	request := AuthorizationRequest{TenantID: "tenant_a", PrincipalID: "user_a", AuthSessionID: "auth_session_a",
		PayloadHash: payloadHash, Jurisdiction: JurisdictionTR, Now: complianceNow}
	if _, err := AuthorizeSend(context.Background(), port, request); err != nil {
		t.Fatalf("verified e-sign evidence was rejected: %v", err)
	}
	if err := port.Revoke("tenant_a", "user_a", "auth_session_a", payloadHash, complianceNow.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	_, err = AuthorizeSend(context.Background(), port, request)
	assertPolicyCode(t, err, CodeESignRequired)
	if _, err := NewMemoryAuthorizationPort(core.EnvironmentProductionPrimary); !errors.Is(err, core.ErrFakeAdapterForbidden) {
		t.Fatalf("production selected memory authorization port: %v", err)
	}
}

func TestT3_CommercialRETIsDeniedWithoutCharge(t *testing.T) {
	t.Parallel()
	engine := consentEngine(t, iys.ScenarioRET, &memoryAudit{})
	outcome, err := engine.Check(context.Background(), consentRequest(ClassCommercial))
	assertPolicyCode(t, err, CodeConsentDenied)
	if outcome.Allowed || outcome.ChargeAllowed {
		t.Fatalf("RET decision authorized send/charge: %#v", outcome)
	}
}

func TestT4_CommercialIYSTimeoutFailsClosed(t *testing.T) {
	t.Parallel()
	engine := consentEngine(t, iys.ScenarioTimeout, &memoryAudit{})
	engine.Timeout = 10 * time.Second
	outcome, err := engine.Check(context.Background(), consentRequest(ClassCommercial))
	assertPolicyCode(t, err, CodeIYSUnavailable)
	if outcome.Allowed || outcome.ChargeAllowed {
		t.Fatalf("IYS timeout authorized send/charge: %#v", outcome)
	}
}

func TestT5_IYSTimeoutDoesNotMisclassifyOTPAndIsAudited(t *testing.T) {
	t.Parallel()
	audit := &memoryAudit{}
	engine := consentEngine(t, iys.ScenarioTimeout, audit)
	outcome, err := engine.Check(context.Background(), consentRequest(ClassOTP))
	if err != nil || !outcome.Allowed || !outcome.ChargeAllowed {
		t.Fatalf("trusted OTP was blocked by irrelevant IYS outage: %#v %v", outcome, err)
	}
	if len(audit.events) != 1 || audit.events[0].EventType != "compliance.iys_not_required" || audit.events[0].ReasonCode != "otp" {
		t.Fatalf("OTP bypass decision lacks audit evidence: %#v", audit.events)
	}
}

func TestT11_TRShortenerIsBlocked(t *testing.T) {
	t.Parallel()
	policy := URLPolicy{Version: "tr-content-1", Shorteners: map[string]struct{}{"bit.ly": {}},
		VerifiedDomains: map[string]struct{}{"example.test": {}}}
	_, err := policy.Evaluate("Fırsat: https://bit.ly/test", JurisdictionTR)
	assertPolicyCode(t, err, CodeContentPolicyViolation)
}

func TestT12_UnverifiedDomainRequiresReview(t *testing.T) {
	t.Parallel()
	policy := URLPolicy{Version: "tr-content-1", VerifiedDomains: map[string]struct{}{"verified.test": {}}}
	decision, err := policy.Evaluate("Detay https://unknown.test/path", JurisdictionTR)
	assertPolicyCode(t, err, CodeContentReviewRequired)
	if !decision.Review {
		t.Fatal("unverified domain was not routed to review")
	}
}

func TestUnicodeDomainIsPunycodeNormalized(t *testing.T) {
	t.Parallel()
	host, err := asciiDomain("BÜCHER.example.")
	if err != nil || host != "xn--bcher-kva.example" {
		t.Fatalf("unexpected IDNA-safe normalization: %q %v", host, err)
	}
}

func TestT13_MORetAtomicallySuppressesCancelsAndEnqueuesEffects(t *testing.T) {
	t.Parallel()
	repository := NewMemoryOptOutRepository()
	service := OptOutService{Repository: repository, Now: func() time.Time { return complianceNow }}
	result, recognized, err := service.HandleMO(context.Background(), OptOutCommand{TenantID: "tenant_a", BrandToken: "brand_a",
		RecipientToken: "recipient_token", SourceEventID: "mo_event_1", NonterminalJobs: []string{"job_b", "job_a", "job_b"}}, " İPTAL! ")
	if err != nil || !recognized || !result.SuppressionCreated || len(result.CancelledJobs) != 2 ||
		!result.IYSWriteEnqueued || !result.WebhookEnqueued || !result.EvidenceEnqueued {
		t.Fatalf("RET transaction incomplete: %#v recognized=%v err=%v", result, recognized, err)
	}
	if result.CancelledJobs[0] != "job_a" || result.CancelledJobs[1] != "job_b" {
		t.Fatalf("cancel decisions are not deterministic: %#v", result.CancelledJobs)
	}
	if result.CommittedAt.Sub(complianceNow) >= time.Minute {
		t.Fatalf("RET exceeded 60-second blocking target: %s", result.CommittedAt.Sub(complianceNow))
	}
	assertPolicyCode(t, service.CanDispatch(context.Background(), "tenant_a", "brand_a", "recipient_token"), CodeSuppressed)
	second, _, err := service.HandleMO(context.Background(), OptOutCommand{TenantID: "tenant_a", BrandToken: "brand_a",
		RecipientToken: "recipient_token", SourceEventID: "mo_event_1"}, "RET")
	if err != nil || second.CommittedAt != result.CommittedAt {
		t.Fatalf("RET replay was not idempotent: %#v %v", second, err)
	}
}

func TestIYSWriteWorkerCanOnlyFlushDurableRET(t *testing.T) {
	t.Parallel()
	fake, err := iys.NewFakeIYS(core.ScenarioConfig{Environment: core.EnvironmentTest, ScenarioID: iys.ScenarioONAY,
		Clock: core.NewManualClock(complianceNow), IDs: core.NewCounterIDSource("phase4-iys-write")})
	if err != nil {
		t.Fatal(err)
	}
	meta := core.RequestMeta{TenantID: "tenant_a", AggregateID: "optout_a", IdempotencyKey: "iys_write_1",
		RequestHash: core.HashCanonical("iys ret write")}
	receipt, err := WriteRET(context.Background(), fake, time.Second, IYSRETWrite{Meta: meta, BrandToken: "brand_a",
		RecipientToken: "recipient_a", OccurredAt: complianceNow, Source: "mo"})
	if err != nil || receipt.Status != iys.StatusRET {
		t.Fatalf("durable RET was not flushed to IYS port: %#v %v", receipt, err)
	}
}

func TestT49_ClientCannotForgeOTPOrTransactionalClass(t *testing.T) {
	t.Parallel()
	decision, err := Classify(ClassificationRequest{ClaimedClass: ClassOTP, TrustedPurpose: ClassCommercial,
		Body: "Kampanya fırsatı için hemen al"})
	assertPolicyCode(t, err, CodeClassMismatch)
	if decision.Class != ClassCommercial || !decision.Review {
		t.Fatalf("forged class did not become server-side commercial review: %#v", decision)
	}
}

func TestRETAlwaysWinsOverNewerONAYCacheWrite(t *testing.T) {
	t.Parallel()
	cache := NewMemoryConsentCache()
	base := ConsentRecord{TenantID: "tenant_a", BrandToken: "brand_a", RecipientToken: "recipient_a",
		ObservedAt: complianceNow, ExpiresAt: complianceNow.Add(time.Hour), Source: "local_ret", Status: iys.StatusRET}
	if err := cache.Put(context.Background(), base); err != nil {
		t.Fatal(err)
	}
	base.Status, base.Source, base.ObservedAt = iys.StatusONAY, "stale_pull", complianceNow.Add(time.Minute)
	if err := cache.Put(context.Background(), base); err != nil {
		t.Fatal(err)
	}
	stored, found, err := cache.Lookup(context.Background(), "tenant_a", "brand_a", "recipient_a")
	if err != nil || !found || stored.Status != iys.StatusRET {
		t.Fatalf("ONAY overwrote RET: %#v found=%v err=%v", stored, found, err)
	}
}

func consentEngine(t *testing.T, scenario string, audit AuditSink) ConsentEngine {
	t.Helper()
	fake, err := iys.NewFakeIYS(core.ScenarioConfig{Environment: core.EnvironmentTest, ScenarioID: scenario,
		Clock: core.NewManualClock(complianceNow), IDs: core.NewCounterIDSource("phase4-" + scenario)})
	if err != nil {
		t.Fatal(err)
	}
	return ConsentEngine{Persistent: NewMemoryConsentCache(), Hot: NewMemoryConsentCache(), Adapter: fake, Audit: audit,
		Now: func() time.Time { return complianceNow }, Timeout: MaxIYSQueryTimeout}
}

func consentRequest(class MessageClass) ConsentCheck {
	return ConsentCheck{Meta: core.RequestMeta{TenantID: "tenant_a", AggregateID: "message_a",
		RequestHash: core.HashCanonical("phase4 consent check")}, BrandToken: "brand_a", RecipientToken: "recipient_a",
		Class: class, LastSuccessfulPull: complianceNow.Add(-time.Minute)}
}

func assertPolicyCode(t *testing.T, err error, code string) {
	t.Helper()
	var policyErr *PolicyError
	if !errors.As(err, &policyErr) || policyErr.Code != code {
		t.Fatalf("expected policy code %q, got %v", code, err)
	}
}
