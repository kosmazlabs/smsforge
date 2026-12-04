package onboarding

import (
	"errors"
	"testing"
	"time"
)

func TestApplyReviewRequiresTenantActorReasonAndValidTransition(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 23, 10, 0, 0, 0, time.UTC)
	application := Application{ID: "app-a", TenantID: "tenant-a", Status: ApplicationUnderReview}
	review := Review{
		ID: "review-a", TenantID: "tenant-a", ApplicationID: "app-a",
		ActorID: "operator-a", ReasonCode: "documents_verified",
		ReasonText: "Synthetic fixture accepted.", PolicyVersion: "tr-2026-08",
		RequestID: "request-a", Decision: ReviewApprove,
	}
	approved, err := ApplyReview(application, review, now)
	if err != nil || approved.Status != ApplicationApproved || !approved.DecidedAt.Equal(now) {
		t.Fatalf("unexpected approval: %#v %v", approved, err)
	}

	review.TenantID = "tenant-b"
	if _, err := ApplyReview(application, review, now); !errors.Is(err, ErrTenantMismatch) {
		t.Fatalf("expected tenant mismatch, got %v", err)
	}
	review.TenantID, review.ActorID = "tenant-a", ""
	if _, err := ApplyReview(application, review, now); !errors.Is(err, ErrActorRequired) {
		t.Fatalf("expected actor error, got %v", err)
	}
}

func TestSendGateRejectsCrossTenantApprovedHeaderAsUnapprovedT2(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 23, 10, 0, 0, 0, time.UTC)
	input := validGate(now)
	input.Header.TenantID = "tenant-b"
	decision := EvaluateSendGate(input)
	if decision.Allowed || decision.Code != CodeHeaderNotApproved {
		t.Fatalf("T2 expected header_not_approved, got %#v", decision)
	}
}

func TestSendGateFailsClosedInDependencyOrder(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 23, 10, 0, 0, 0, time.UTC)
	tests := []struct {
		name string
		edit func(*SendGateInput)
		code string
	}{
		{"onboarding", func(v *SendGateInput) { v.Application.Status = ApplicationSubmitted }, CodeOnboardingIncomplete},
		{"contract", func(v *SendGateInput) { v.Contract.ValidTo = now }, CodeContractInactive},
		{"header", func(v *SendGateInput) { v.Header.Status = ApprovalSubmitted }, CodeHeaderNotApproved},
		{"domain", func(v *SendGateInput) { v.Domain.VerificationStatus = "pending" }, CodeDomainNotVerified},
		{"esign", func(v *SendGateInput) { v.ESignAuthorized = false }, CodeESignRequired},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			input := validGate(now)
			test.edit(&input)
			if got := EvaluateSendGate(input); got.Allowed || got.Code != test.code {
				t.Fatalf("expected %q, got %#v", test.code, got)
			}
		})
	}
}

func TestHeaderAndDomainApprovalRequireOperatorReasonAndVerification(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 23, 10, 0, 0, 0, time.UTC)
	review := ApprovalReview{
		TenantID: "tenant-a", TargetID: "target-a", ActorID: "operator-a",
		ReasonCode: "evidence_verified", ReasonText: "Synthetic evidence accepted.",
		PolicyVersion: "tr-2026-08", RequestID: "request-a", Decision: ApprovalAccept,
	}
	header, err := ApplyApprovalReview(ApprovalRecord{
		ID: "target-a", TenantID: "tenant-a", Kind: ApprovalSenderHeader,
		Status: ApprovalUnderReview,
	}, review, now)
	if err != nil || header.Status != ApprovalApproved {
		t.Fatalf("header approval failed: %#v %v", header, err)
	}
	domain := ApprovalRecord{
		ID: "target-a", TenantID: "tenant-a", Kind: ApprovalDomain,
		Status: ApprovalUnderReview, IsVerified: false,
	}
	if _, err := ApplyApprovalReview(domain, review, now); !errors.Is(err, ErrInvalidDecision) {
		t.Fatalf("unverified domain approval should fail, got %v", err)
	}
	domain.IsVerified = true
	approved, err := ApplyApprovalReview(domain, review, now)
	if err != nil || approved.Status != ApprovalApproved {
		t.Fatalf("verified domain approval failed: %#v %v", approved, err)
	}
}

func FuzzApplicationTransitionNeverLeavesTerminalState(f *testing.F) {
	f.Add(string(ApplicationApproved), string(ApplicationSubmitted))
	f.Add(string(ApplicationUnderReview), string(ApplicationApproved))
	f.Fuzz(func(t *testing.T, fromRaw, toRaw string) {
		from, to := ApplicationStatus(fromRaw), ApplicationStatus(toRaw)
		if (from == ApplicationApproved || from == ApplicationRejected || from == ApplicationCancelled) &&
			to != from && CanTransition(from, to) {
			t.Fatalf("terminal transition unexpectedly allowed: %q -> %q", from, to)
		}
	})
}

func validGate(now time.Time) SendGateInput {
	domain := &VerifiedDomain{
		ID: "domain-a", TenantID: "tenant-a", Status: ApprovalApproved,
		VerificationStatus: "verified",
	}
	return SendGateInput{
		TenantID: "tenant-a", TenantStatus: "active",
		Application: Application{ID: "app-a", TenantID: "tenant-a", Status: ApplicationApproved},
		Contract:    Contract{TenantID: "tenant-a", Status: "active", ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour)},
		Header:      SenderHeader{ID: "header-a", TenantID: "tenant-a", Status: ApprovalApproved},
		Domain:      domain, EvaluatedAt: now, ESignAuthorized: true,
	}
}
