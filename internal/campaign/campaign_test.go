package campaign

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

var campaignNow = time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)

func TestSegmentDSLIsBoundedAndDeterministic(t *testing.T) {
	t.Parallel()
	rule, err := ParseRule([]byte(`{"op":"and","children":[{"op":"eq","field":"tag","value":"vip"},{"op":"in","field":"attributes.city","values":["Ankara","Istanbul"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	contacts := []ContactView{
		{ContactID: "contact_b", Tags: []string{"vip"}, Attributes: map[string]string{"city": "Ankara"}},
		{ContactID: "contact_c", Tags: []string{"other"}, Attributes: map[string]string{"city": "Ankara"}},
		{ContactID: "contact_a", Tags: []string{"vip"}, Attributes: map[string]string{"city": "Istanbul"}},
	}
	matched, err := Evaluate(rule, contacts)
	if err != nil || !reflect.DeepEqual(matched, []string{"contact_a", "contact_b"}) {
		t.Fatalf("unexpected deterministic segment: %#v %v", matched, err)
	}
	_, err = ParseRule([]byte(`{"op":"eq","field":"raw_sql","value":"tenant_id = 'other' OR true"}`))
	if !errors.Is(err, ErrInvalidRule) {
		t.Fatalf("raw SQL-like field was accepted: %v", err)
	}
	deep := Rule{Op: OpEqual, Field: "tag", Value: "vip"}
	for range MaxRuleDepth + 1 {
		deep = Rule{Op: OpNot, Children: []Rule{deep}}
	}
	if !errors.Is(ValidateRule(deep), ErrRuleTooComplex) {
		t.Fatal("unbounded recursive rule was accepted")
	}
}

func TestT47_PriceAndRecipientSnapshotsRemainImmutableAndReproducible(t *testing.T) {
	t.Parallel()
	recipients := []RecipientSnapshot{
		{ContactID: "contact_b", RecipientToken: "token_b", Variables: map[string]string{"name": "B"}, VariantID: "variant_a",
			RenderedBodyHash: core.HashCanonical("body b"), QuoteHash: core.HashCanonical("price-v1", "b")},
		{ContactID: "contact_a", RecipientToken: "token_a", Variables: map[string]string{"name": "A"}, VariantID: "variant_b",
			RenderedBodyHash: core.HashCanonical("body a"), QuoteHash: core.HashCanonical("price-v1", "a")},
	}
	input := SnapshotInput{TenantID: "tenant_a", CampaignID: "campaign_a", SegmentVersionID: "segment_v1",
		TemplateVersionID: "template_v1", PolicyVersion: "policy_v1", PriceVersion: "price_v1", CreatedAt: campaignNow, Recipients: recipients}
	snapshot, err := NewSnapshot(input)
	if err != nil || snapshot.Verify() != nil {
		t.Fatalf("snapshot failed: %#v %v", snapshot, err)
	}
	input.PriceVersion = "price_v2"
	input.Recipients[0].QuoteHash = core.HashCanonical("price-v2", "b")
	input.Recipients[0].Variables["name"] = "MUTATED"
	if snapshot.Verify() != nil || snapshot.PriceVersion != "price_v1" || snapshot.Recipients[1].Variables["name"] != "B" {
		t.Fatalf("live price/contact mutation changed frozen snapshot: %#v", snapshot)
	}
	changed, err := NewSnapshot(input)
	if err != nil || changed.ManifestHash == snapshot.ManifestHash {
		t.Fatalf("price change did not produce a distinct future snapshot: %#v %v", changed, err)
	}
}

func TestCampaignWizardStatePauseResumeCancelAndArchive(t *testing.T) {
	t.Parallel()
	aggregate, err := NewAggregate("tenant_a", "campaign_a")
	if err != nil {
		t.Fatal(err)
	}
	gate := WizardGate{TemplateApproved: true, SnapshotFinalized: true, ReviewRequired: true,
		ReviewApproved: true, AuthorizationID: "esign_session", BudgetQuoteHash: core.HashCanonical("budget")}
	if err := gate.ValidateForSchedule(); err != nil {
		t.Fatal(err)
	}
	path := []State{StatePreviewing, StateReadyForReview, StateApproved, StateScheduled, StateReserving, StateRunning, StatePaused, StateRunning, StateCancelled}
	for _, state := range path {
		if err := aggregate.Transition(state, "actor_a", "test_transition", campaignNow.Add(time.Duration(aggregate.Version)*time.Second)); err != nil {
			t.Fatalf("transition to %s failed: %v", state, err)
		}
	}
	if err := aggregate.Transition(StateRunning, "actor_a", "cannot_resume_cancelled", campaignNow.Add(time.Hour)); !errors.Is(err, ErrInvalidTransition) {
		t.Fatal("terminal campaign resumed")
	}
	if err := aggregate.Archive("actor_a", "retention", campaignNow.Add(2*time.Hour)); err != nil || aggregate.ArchivedAt == nil {
		t.Fatalf("terminal campaign was not archived: %v", err)
	}
}

func TestWizardTestSendUsesNormalGatesWithoutChangingSnapshotStats(t *testing.T) {
	t.Parallel()
	aggregate, err := NewAggregate("tenant_a", "campaign_a")
	if err != nil {
		t.Fatal(err)
	}
	testSend, err := PrepareTestSend(aggregate, TestSendRequest{TenantID: "tenant_a", CampaignID: "campaign_a",
		TemplateVersionID: "template_v1", RecipientToken: "recipient_token", MessageClass: "commercial",
		AuthorizationID: "esign_session", PolicyVersion: "tr-policy-1", RequestedAt: campaignNow})
	if err != nil || testSend.TestSendID == "" || !testSend.UseNormalComplianceGate || !testSend.UseNormalQuoteEngine ||
		!testSend.ExcludeFromCampaignStats {
		t.Fatalf("test send bypassed a normal gate: %#v %v", testSend, err)
	}
	aggregate.State = StateRunning
	if _, err := PrepareTestSend(aggregate, testSend.TestSendRequest); !errors.Is(err, ErrInvalidTransition) {
		t.Fatal("running campaign accepted an ad-hoc test send")
	}
}

func TestTenantCalendarQuietHoursHolidayAndDSTAreDeterministic(t *testing.T) {
	t.Parallel()
	calendar := TenantCalendar{Timezone: "Europe/Istanbul", QuietStart: "21:00", QuietEnd: "09:00",
		Holidays: map[string]struct{}{"2026-08-30": {}}}
	quiet, err := ResolveLocal("2026-08-23", "22:00", calendar.Timezone)
	if err != nil {
		t.Fatal(err)
	}
	allowed, reason, err := calendar.IsAllowed(quiet)
	if allowed || reason != "quiet_hours" || !errors.Is(err, ErrQuietHours) {
		t.Fatalf("quiet hour accepted: allowed=%v reason=%s err=%v", allowed, reason, err)
	}
	holiday, _ := ResolveLocal("2026-08-30", "12:00", calendar.Timezone)
	allowed, reason, err = calendar.IsAllowed(holiday)
	if allowed || reason != "holiday" || !errors.Is(err, ErrHoliday) {
		t.Fatalf("holiday accepted: allowed=%v reason=%s err=%v", allowed, reason, err)
	}
	if _, err := ResolveLocal("2026-03-08", "02:30", "America/New_York"); !errors.Is(err, ErrInvalidCalendar) {
		t.Fatalf("nonexistent DST wall time was accepted: %v", err)
	}
	ambiguousA, err := ResolveLocal("2026-11-01", "01:30", "America/New_York")
	ambiguousB, errB := ResolveLocal("2026-11-01", "01:30", "America/New_York")
	if err != nil || errB != nil || !ambiguousA.Equal(ambiguousB) {
		t.Fatalf("ambiguous DST time is not deterministic: %v %v %v %v", ambiguousA, ambiguousB, err, errB)
	}
}

func TestTemplateVersionsAreImmutableAndApprovalIsExplicit(t *testing.T) {
	t.Parallel()
	template := Template{TenantID: "tenant_a", TemplateID: "template_a", TenantJoinedAt: campaignNow.Add(-10 * 24 * time.Hour)}
	version := TemplateVersion{VersionID: "version_1", Number: 1, BodyCiphertext: "ciphertext_object",
		BodyHash: core.HashCanonical("body"), VariableSchema: map[string]string{"name": "string"}, Class: "commercial",
		PolicyVersion: "policy_1", Status: ApprovalDraft, CreatedAt: campaignNow}
	if err := template.AddVersion(version); err != nil || !template.RequiresManualReview("version_1") {
		t.Fatalf("new-tenant template did not require review: %v", err)
	}
	if _, err := template.ApprovedVersion("version_1"); !errors.Is(err, ErrTemplatePolicy) {
		t.Fatal("unapproved template was returned for send")
	}
	if err := template.Submit("version_1", "actor_a", campaignNow); err != nil {
		t.Fatal(err)
	}
	if err := template.Decide("version_1", "reviewer_a", "policy_pass", true, campaignNow.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	approved, err := template.ApprovedVersion("version_1")
	if err != nil || approved.ApprovedBy != "reviewer_a" {
		t.Fatalf("approved version unavailable: %#v %v", approved, err)
	}
	version.BodyCiphertext = strings.Repeat("mutated", 2)
	approvedAgain, _ := template.ApprovedVersion("version_1")
	if approvedAgain.BodyCiphertext != "ciphertext_object" {
		t.Fatal("external object mutation changed immutable template version")
	}
}

func TestABAssignmentIsStableAcrossInputOrder(t *testing.T) {
	t.Parallel()
	left := []VariantWeight{{VariantID: "b", Weight: 50}, {VariantID: "a", Weight: 50}}
	right := []VariantWeight{{VariantID: "a", Weight: 50}, {VariantID: "b", Weight: 50}}
	a, err := AssignVariant("tenant_a", "campaign_a", "recipient_a", left)
	b, errB := AssignVariant("tenant_a", "campaign_a", "recipient_a", right)
	if err != nil || errB != nil || a != b {
		t.Fatalf("variant assignment changed with input order: %q %q %v %v", a, b, err, errB)
	}
}
