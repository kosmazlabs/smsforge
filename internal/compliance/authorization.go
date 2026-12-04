package compliance

import (
	"context"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

type SendAuthorization struct {
	TenantID       string
	PrincipalID    string
	AuthSessionID  string
	ESignSessionID string
	Purpose        string
	PayloadHash    string
	VerifiedAt     time.Time
	ExpiresAt      time.Time
	RevokedAt      *time.Time
}

type SendAuthorizationPort interface {
	ActiveAuthorization(context.Context, string, string, string, string, time.Time) (SendAuthorization, error)
}

type AuthorizationRequest struct {
	TenantID      string
	PrincipalID   string
	AuthSessionID string
	PayloadHash   string
	Jurisdiction  Jurisdiction
	Now           time.Time
}

// AuthorizeSend checks durable e-sign state for every TR send command. A login
// session flag or caller-provided boolean is never accepted as authority.
func AuthorizeSend(ctx context.Context, port SendAuthorizationPort, request AuthorizationRequest) (SendAuthorization, error) {
	if request.TenantID == "" || request.PrincipalID == "" || request.AuthSessionID == "" || !core.IsSHA256(request.PayloadHash) || request.Now.IsZero() {
		return SendAuthorization{}, ErrInvalidRequest
	}
	policy, err := ResolveJurisdiction(string(request.Jurisdiction))
	if err != nil {
		return SendAuthorization{}, err
	}
	if !policy.RequireESign {
		return SendAuthorization{TenantID: request.TenantID, PrincipalID: request.PrincipalID, AuthSessionID: request.AuthSessionID}, nil
	}
	if port == nil {
		return SendAuthorization{}, deny(CodeESignRequired, ErrESignRequired)
	}
	authorization, lookupErr := port.ActiveAuthorization(ctx, request.TenantID, request.PrincipalID, request.AuthSessionID, request.PayloadHash, request.Now.UTC())
	if lookupErr != nil || authorization.TenantID != request.TenantID || authorization.PrincipalID != request.PrincipalID ||
		authorization.AuthSessionID != request.AuthSessionID || authorization.PayloadHash != request.PayloadHash ||
		authorization.RevokedAt != nil || !authorization.ExpiresAt.After(request.Now.UTC()) || authorization.VerifiedAt.After(request.Now.UTC()) ||
		authorization.ExpiresAt.Sub(authorization.VerifiedAt) > 8*time.Hour {
		return SendAuthorization{}, deny(CodeESignRequired, ErrESignRequired)
	}
	return authorization, nil
}
