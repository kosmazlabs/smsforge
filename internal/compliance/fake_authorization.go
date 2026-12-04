package compliance

import (
	"context"
	"errors"
	"sync"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/esign"
)

type MemoryAuthorizationPort struct {
	mu      sync.RWMutex
	records map[string]SendAuthorization
}

func NewMemoryAuthorizationPort(environment core.Environment) (*MemoryAuthorizationPort, error) {
	if err := core.ValidateFakeEnvironment(environment); err != nil {
		return nil, err
	}
	return &MemoryAuthorizationPort{records: make(map[string]SendAuthorization)}, nil
}

// GrantVerified persists only the binding emitted by the existing e-sign adapter.
// It cannot manufacture authority from a password/login session.
func (port *MemoryAuthorizationPort) GrantVerified(evidence esign.VerificationEvidence, authSessionID, purpose string) (SendAuthorization, error) {
	if port == nil || evidence.EvidenceID == "" || evidence.TenantID == "" || evidence.PrincipalID == "" ||
		authSessionID == "" || purpose == "" || !core.IsSHA256(evidence.PayloadHash) || evidence.VerifiedAt.IsZero() ||
		evidence.ValidUntil.IsZero() || !evidence.ValidUntil.After(evidence.VerifiedAt) ||
		evidence.ValidUntil.Sub(evidence.VerifiedAt) > 8*time.Hour {
		return SendAuthorization{}, ErrInvalidRequest
	}
	authorization := SendAuthorization{TenantID: evidence.TenantID, PrincipalID: evidence.PrincipalID,
		AuthSessionID: authSessionID, ESignSessionID: evidence.EvidenceID, Purpose: purpose,
		PayloadHash: evidence.PayloadHash, VerifiedAt: evidence.VerifiedAt.UTC(), ExpiresAt: evidence.ValidUntil.UTC()}
	port.mu.Lock()
	defer port.mu.Unlock()
	key := authorizationKey(authorization.TenantID, authorization.PrincipalID, authorization.AuthSessionID, authorization.PayloadHash)
	if existing, found := port.records[key]; found && existing != authorization {
		return SendAuthorization{}, errors.New("compliance: authorization binding conflict")
	}
	port.records[key] = authorization
	return authorization, nil
}

func (port *MemoryAuthorizationPort) ActiveAuthorization(_ context.Context, tenantID, principalID, authSessionID, payloadHash string, now time.Time) (SendAuthorization, error) {
	if port == nil {
		return SendAuthorization{}, ErrESignRequired
	}
	port.mu.RLock()
	defer port.mu.RUnlock()
	authorization, found := port.records[authorizationKey(tenantID, principalID, authSessionID, payloadHash)]
	if !found || authorization.RevokedAt != nil || !authorization.ExpiresAt.After(now.UTC()) {
		return SendAuthorization{}, ErrESignRequired
	}
	return authorization, nil
}

func (port *MemoryAuthorizationPort) Revoke(tenantID, principalID, authSessionID, payloadHash string, at time.Time) error {
	if port == nil || at.IsZero() {
		return ErrInvalidRequest
	}
	port.mu.Lock()
	defer port.mu.Unlock()
	key := authorizationKey(tenantID, principalID, authSessionID, payloadHash)
	authorization, found := port.records[key]
	if !found {
		return ErrESignRequired
	}
	revokedAt := at.UTC()
	authorization.RevokedAt = &revokedAt
	port.records[key] = authorization
	return nil
}

func authorizationKey(tenantID, principalID, authSessionID, payloadHash string) string {
	return core.HashCanonical(tenantID, principalID, authSessionID, payloadHash)
}
