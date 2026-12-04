package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

type fixedClock struct{ now time.Time }

func (c fixedClock) Now() time.Time { return c.now }

type resolverFunc func(context.Context, string, string, time.Time) (Membership, error)

func (f resolverFunc) ResolveActiveMembership(ctx context.Context, subject, tenant string, at time.Time) (Membership, error) {
	return f(ctx, subject, tenant, at)
}

func TestMembershipAuthorizerResolvesCurrentMembership(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)
	var calls int
	authorizer, err := NewMembershipAuthorizer(resolverFunc(func(_ context.Context, subject, tenant string, at time.Time) (Membership, error) {
		calls++
		if subject != "user-a" || tenant != "tenant-a" || !at.Equal(now) {
			t.Fatalf("unexpected resolver input: %q %q %v", subject, tenant, at)
		}
		return Membership{
			MembershipID: "membership-a",
			SubjectID:    "user-a",
			TenantID:     "tenant-a",
			RoleID:       "sender",
			Permissions:  []string{"campaign.read", "campaign.send"},
		}, nil
	}), fixedClock{now: now})
	if err != nil {
		t.Fatal(err)
	}

	principal := Principal{SubjectID: "user-a", Kind: PrincipalUser, Issuer: "https://auth.local"}
	decision, err := authorizer.Authorize(context.Background(), principal, "tenant-a", "campaign.send")
	if err != nil {
		t.Fatal(err)
	}
	if decision.TenantID != "tenant-a" || decision.Principal.SubjectID != "user-a" || calls != 1 {
		t.Fatalf("unexpected decision: %#v, calls=%d", decision, calls)
	}
}

func TestMembershipAuthorizerRejectsCrossTenantAndStaleData(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name     string
		resolved Membership
		err      error
	}{
		{name: "resolver denies cross tenant", err: errors.New("not found")},
		{name: "resolver returns different tenant", resolved: Membership{MembershipID: "m", SubjectID: "user-a", TenantID: "tenant-a", RoleID: "role", Permissions: []string{"campaign.send"}}},
		{name: "resolver returns different subject", resolved: Membership{MembershipID: "m", SubjectID: "user-b", TenantID: "tenant-b", RoleID: "role", Permissions: []string{"campaign.send"}}},
		{name: "permission wildcard is not accepted", resolved: Membership{MembershipID: "m", SubjectID: "user-a", TenantID: "tenant-b", RoleID: "role", Permissions: []string{"campaign.*"}}},
		{name: "expired membership", resolved: Membership{MembershipID: "m", SubjectID: "user-a", TenantID: "tenant-b", RoleID: "role", Permissions: []string{"campaign.send"}, ValidUntil: ptrTime(now)}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			authorizer, err := NewMembershipAuthorizer(resolverFunc(func(context.Context, string, string, time.Time) (Membership, error) {
				return test.resolved, test.err
			}), fixedClock{now: now})
			if err != nil {
				t.Fatal(err)
			}
			_, err = authorizer.Authorize(context.Background(), Principal{SubjectID: "user-a", Kind: PrincipalUser}, "tenant-b", "campaign.send")
			if !errors.Is(err, ErrForbidden) {
				t.Fatalf("expected forbidden, got %v", err)
			}
		})
	}
}

func TestMembershipAuthorizerDoesNotCacheRevokedMembership(t *testing.T) {
	t.Parallel()
	active := true
	resolver := resolverFunc(func(context.Context, string, string, time.Time) (Membership, error) {
		if !active {
			return Membership{}, errors.New("revoked")
		}
		return Membership{MembershipID: "m", SubjectID: "user-a", TenantID: "tenant-a", RoleID: "role", Permissions: []string{"contacts.read"}}, nil
	})
	authorizer, err := NewMembershipAuthorizer(resolver, fixedClock{now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	principal := Principal{SubjectID: "user-a", Kind: PrincipalUser}
	if _, err := authorizer.Authorize(context.Background(), principal, "tenant-a", "contacts.read"); err != nil {
		t.Fatal(err)
	}
	active = false
	if _, err := authorizer.Authorize(context.Background(), principal, "tenant-a", "contacts.read"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected immediate revoke, got %v", err)
	}
}

func ptrTime(value time.Time) *time.Time { return &value }

func FuzzMembershipAuthorizerRejectsUntrustedTenant(f *testing.F) {
	f.Add("tenant-b")
	f.Add("tenant-a\x00tenant-b")
	authorizer, err := NewMembershipAuthorizer(resolverFunc(func(context.Context, string, string, time.Time) (Membership, error) {
		return Membership{}, errors.New("not a member")
	}), fixedClock{now: time.Unix(1, 0)})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, tenant string) {
		_, got := authorizer.Authorize(context.Background(), Principal{SubjectID: "user-a", Kind: PrincipalUser}, tenant, "contacts.read")
		if got == nil {
			t.Fatal("untrusted tenant was authorized")
		}
	})
}
