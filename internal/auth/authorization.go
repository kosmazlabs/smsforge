package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrInvalidPrincipal = errors.New("invalid principal")
	ErrInvalidRequest   = errors.New("invalid authorization request")
	ErrUnauthenticated  = errors.New("unauthenticated")
	ErrForbidden        = errors.New("forbidden")
)

// PrincipalKind identifies the server-verified authentication mechanism.
type PrincipalKind string

const (
	PrincipalUser           PrincipalKind = "user"
	PrincipalServiceAccount PrincipalKind = "service_account"
)

// Principal is established by a verifier. It deliberately carries no tenant
// or permission claims: those are mutable authorization data and must be read
// from the authoritative membership store for every decision.
type Principal struct {
	SubjectID       string
	Kind            PrincipalKind
	Issuer          string
	AuthSessionID   string
	AuthenticatedAt time.Time
}

func (p Principal) Validate() error {
	if !validOpaqueID(p.SubjectID) {
		return fmt.Errorf("%w: invalid subject", ErrInvalidPrincipal)
	}
	if p.Kind != PrincipalUser && p.Kind != PrincipalServiceAccount {
		return fmt.Errorf("%w: invalid kind", ErrInvalidPrincipal)
	}
	if len(p.Issuer) > 2048 || strings.ContainsAny(p.Issuer, "\r\n") {
		return fmt.Errorf("%w: invalid issuer", ErrInvalidPrincipal)
	}
	if len(p.AuthSessionID) > 256 || strings.ContainsAny(p.AuthSessionID, "\r\n\x00") {
		return fmt.Errorf("%w: invalid auth session", ErrInvalidPrincipal)
	}
	return nil
}

// Membership is the minimum authoritative authorization projection. Resolver
// implementations must return only active, in-window memberships belonging to
// an active tenant and must reflect revocations immediately.
type Membership struct {
	MembershipID string
	SubjectID    string
	TenantID     string
	RoleID       string
	Permissions  []string
	ValidUntil   *time.Time
}

// MembershipResolver is implemented by the IAM persistence adapter. The
// requested tenant is only a resource selector; an implementation must never
// synthesize membership from it or from caller/JWT metadata.
type MembershipResolver interface {
	ResolveActiveMembership(ctx context.Context, subjectID, requestedTenantID string, at time.Time) (Membership, error)
}

// Authorizer is the application boundary used before tenant-scoped work.
type Authorizer interface {
	Authorize(ctx context.Context, principal Principal, requestedTenantID, requiredPermission string) (Authorization, error)
}

// Authorization is safe to pass down after a successful current-membership
// lookup. TenantID is copied from the resolved membership, not request input.
type Authorization struct {
	Principal    Principal
	TenantID     string
	MembershipID string
	RoleID       string
	Permission   string
}

type Clock interface {
	Now() time.Time
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

// MembershipAuthorizer performs a fresh resolver call for each decision. It
// intentionally has no positive authorization cache so a suspended membership
// or tenant cannot remain usable.
type MembershipAuthorizer struct {
	resolver MembershipResolver
	clock    Clock
}

func NewMembershipAuthorizer(resolver MembershipResolver, clock Clock) (*MembershipAuthorizer, error) {
	if resolver == nil {
		return nil, fmt.Errorf("%w: nil membership resolver", ErrInvalidRequest)
	}
	if clock == nil {
		clock = systemClock{}
	}
	return &MembershipAuthorizer{resolver: resolver, clock: clock}, nil
}

func (a *MembershipAuthorizer) Authorize(
	ctx context.Context,
	principal Principal,
	requestedTenantID string,
	requiredPermission string,
) (Authorization, error) {
	if err := principal.Validate(); err != nil {
		return Authorization{}, errors.Join(ErrUnauthenticated, err)
	}
	if principal.Kind != PrincipalUser {
		return Authorization{}, fmt.Errorf("%w: membership authorization requires a user principal", ErrForbidden)
	}
	if !validOpaqueID(requestedTenantID) || !validPermission(requiredPermission) {
		return Authorization{}, ErrInvalidRequest
	}

	now := a.clock.Now().UTC()
	membership, err := a.resolver.ResolveActiveMembership(ctx, principal.SubjectID, requestedTenantID, now)
	if err != nil {
		// Do not expose store existence/state distinctions at this boundary.
		return Authorization{}, ErrForbidden
	}
	if membership.SubjectID != principal.SubjectID || membership.TenantID != requestedTenantID {
		return Authorization{}, ErrForbidden
	}
	if !validOpaqueID(membership.MembershipID) || !validOpaqueID(membership.RoleID) {
		return Authorization{}, ErrForbidden
	}
	if membership.ValidUntil != nil && !now.Before(membership.ValidUntil.UTC()) {
		return Authorization{}, ErrForbidden
	}
	if !hasExactPermission(membership.Permissions, requiredPermission) {
		return Authorization{}, ErrForbidden
	}

	return Authorization{
		Principal:    principal,
		TenantID:     membership.TenantID,
		MembershipID: membership.MembershipID,
		RoleID:       membership.RoleID,
		Permission:   requiredPermission,
	}, nil
}

func hasExactPermission(granted []string, required string) bool {
	for _, permission := range granted {
		if permission == required {
			return true
		}
	}
	return false
}

func validOpaqueID(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	return !strings.ContainsAny(value, "\x00\r\n\t ")
}

func validPermission(value string) bool {
	if len(value) < 3 || len(value) > 128 || value[0] == '.' || value[len(value)-1] == '.' {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '.' || character == '_' || character == '-' {
			continue
		}
		return false
	}
	return true
}
