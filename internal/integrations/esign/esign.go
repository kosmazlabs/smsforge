// Package esign defines the signature-verification port and deterministic FakeESign.
// Verification binds the challenge to principal, tenant, purpose, payload hash and
// expiry; it never promotes a mutable login/session flag to sending authority.
package esign

import (
	"context"
	"sync"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

const (
	ScenarioValid               = "valid"
	ScenarioExpired             = "expired"
	ScenarioRevoked             = "revoked"
	ScenarioSignerMismatch      = "signer_mismatch"
	ScenarioTSAUnavailable      = "tsa_unavailable"
	ScenarioOCSPUnavailable     = "ocsp_unavailable"
	ScenarioReplayedChallenge   = "replayed_challenge"
	ScenarioValidationReject    = "validation_rejection"
	ScenarioTimeoutBeforeCommit = "timeout_before_commit"
	ScenarioTimeoutAfterCommit  = "timeout_after_commit"
	ScenarioTransientFailure    = "transient_failure"
	ScenarioPermanentFailure    = "permanent_failure"
	ScenarioRateLimited         = "rate_limited"
	ScenarioMalformedResponse   = "malformed_response"
)

const (
	CodeSignatureExpired   = "signature_expired"
	CodeCertificateRevoked = "certificate_revoked"
	CodeSignerMismatch     = "signature_signer_mismatch"
	CodeTSAUnavailable     = "tsa_unavailable"
	CodeOCSPUnavailable    = "ocsp_unavailable"
)

type ChallengeRequest struct {
	Meta        core.RequestMeta
	PrincipalID string
	Purpose     string
	PayloadHash string
	TTL         time.Duration
}

type Challenge struct {
	ChallengeID string
	TenantID    string
	PrincipalID string
	Purpose     string
	PayloadHash string
	NonceToken  string
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

type VerificationRequest struct {
	Meta                core.RequestMeta
	ChallengeID         string
	PrincipalID         string
	Purpose             string
	PayloadHash         string
	SignatureObjectRef  string
	SignerToken         string
	ExpectedSignerToken string
}

type VerificationEvidence struct {
	EvidenceID      string
	ChallengeID     string
	TenantID        string
	PrincipalID     string
	Purpose         string
	PayloadHash     string
	SignerToken     string
	CertificateHash string
	TimestampHash   string
	VerifiedAt      time.Time
	ValidUntil      time.Time
	EvidenceRef     string
}

type SignatureAdapter interface {
	CreateChallenge(context.Context, ChallengeRequest) (Challenge, error)
	Verify(context.Context, VerificationRequest) (VerificationEvidence, error)
}

type FakeESign struct {
	runtime       *core.Runtime
	challenges    *core.IdempotencyStore[Challenge]
	verifications *core.IdempotencyStore[VerificationEvidence]

	mu       sync.Mutex
	issued   map[string]Challenge
	consumed map[string]string
}

var _ SignatureAdapter = (*FakeESign)(nil)

func NewFakeESign(config core.ScenarioConfig) (*FakeESign, error) {
	runtime, err := core.NewRuntime("fake_esign", config, esignScenarios())
	if err != nil {
		return nil, err
	}
	return &FakeESign{runtime: runtime, challenges: core.NewIdempotencyStore[Challenge](),
		verifications: core.NewIdempotencyStore[VerificationEvidence](),
		issued:        make(map[string]Challenge), consumed: make(map[string]string)}, nil
}

func esignScenarios() map[string]struct{} {
	return map[string]struct{}{
		ScenarioValid: {}, ScenarioExpired: {}, ScenarioRevoked: {}, ScenarioSignerMismatch: {},
		ScenarioTSAUnavailable: {}, ScenarioOCSPUnavailable: {}, ScenarioReplayedChallenge: {},
		ScenarioValidationReject: {}, ScenarioTimeoutBeforeCommit: {}, ScenarioTimeoutAfterCommit: {},
		ScenarioTransientFailure: {}, ScenarioPermanentFailure: {}, ScenarioRateLimited: {},
		ScenarioMalformedResponse: {},
	}
}

func (f *FakeESign) Records() []core.CallRecord { return f.runtime.Records() }

func (f *FakeESign) CreateChallenge(ctx context.Context, request ChallengeRequest) (Challenge, error) {
	call, err := f.runtime.Begin(request.Meta, true)
	if err != nil {
		return Challenge{}, err
	}
	if adapterErr := esignContextError(ctx); adapterErr != nil {
		call.Finish("timeout", adapterErr, 0)
		return Challenge{}, adapterErr
	}
	if request.PrincipalID == "" || request.Purpose == "" || !core.IsSHA256(request.PayloadHash) || request.TTL <= 0 || request.TTL > 15*time.Minute {
		adapterErr := core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
		call.Finish("rejected", adapterErr, 0)
		return Challenge{}, adapterErr
	}
	challenge, adapterErr, replayed := f.challenges.Execute(core.ScopedIdempotencyKey(request.Meta), request.Meta.RequestHash,
		func() (Challenge, *core.AdapterError, *core.AdapterError) { return f.firstChallenge(request) })
	outcome := "created"
	if replayed {
		outcome = "replayed"
	}
	if adapterErr != nil {
		outcome = "failed"
	}
	call.Finish(outcome, adapterErr, 0)
	if adapterErr != nil {
		return challenge, adapterErr
	}
	return challenge, nil
}

func (f *FakeESign) firstChallenge(request ChallengeRequest) (Challenge, *core.AdapterError, *core.AdapterError) {
	if adapterErr := f.preCommitScenarioError(); adapterErr != nil {
		return Challenge{}, adapterErr, nil
	}
	now := f.runtime.Now()
	challengeID := "challenge_" + core.HashCanonical(request.Meta.TenantID, request.PrincipalID, request.Purpose,
		request.PayloadHash, request.Meta.IdempotencyKey)[:24]
	challenge := Challenge{ChallengeID: challengeID, TenantID: request.Meta.TenantID,
		PrincipalID: request.PrincipalID, Purpose: request.Purpose, PayloadHash: request.PayloadHash,
		NonceToken: "nonce_" + core.HashCanonical(challengeID, "nonce")[:24], CreatedAt: now, ExpiresAt: now.Add(request.TTL)}
	if f.runtime.Scenario() == ScenarioExpired {
		challenge.ExpiresAt = now.Add(-time.Second)
	}
	f.mu.Lock()
	f.issued[challengeID] = challenge
	f.mu.Unlock()
	if f.runtime.Scenario() == ScenarioTimeoutAfterCommit {
		adapterErr := core.NewAdapterError(core.CodeOutcomeUnknown, core.ErrorAmbiguous)
		adapterErr.Ambiguous, adapterErr.Committed = true, true
		return challenge, nil, adapterErr
	}
	return challenge, nil, nil
}

func (f *FakeESign) Verify(ctx context.Context, request VerificationRequest) (VerificationEvidence, error) {
	call, err := f.runtime.Begin(request.Meta, true)
	if err != nil {
		return VerificationEvidence{}, err
	}
	if adapterErr := esignContextError(ctx); adapterErr != nil {
		call.Finish("timeout", adapterErr, 0)
		return VerificationEvidence{}, adapterErr
	}
	if request.ChallengeID == "" || request.PrincipalID == "" || request.Purpose == "" ||
		!core.IsSHA256(request.PayloadHash) || request.SignatureObjectRef == "" || request.SignerToken == "" || request.ExpectedSignerToken == "" {
		adapterErr := core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
		call.Finish("rejected", adapterErr, 0)
		return VerificationEvidence{}, adapterErr
	}
	evidence, adapterErr, replayed := f.verifications.Execute(core.ScopedIdempotencyKey(request.Meta), request.Meta.RequestHash,
		func() (VerificationEvidence, *core.AdapterError, *core.AdapterError) { return f.firstVerify(request) })
	outcome := "verified"
	if replayed {
		outcome = "idempotent_replay"
	}
	if adapterErr != nil {
		outcome = "rejected"
	}
	call.Finish(outcome, adapterErr, 0)
	if adapterErr != nil {
		return evidence, adapterErr
	}
	return evidence, nil
}

func (f *FakeESign) firstVerify(request VerificationRequest) (VerificationEvidence, *core.AdapterError, *core.AdapterError) {
	if adapterErr := f.preCommitScenarioError(); adapterErr != nil {
		return VerificationEvidence{}, adapterErr, nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	challenge, exists := f.issued[request.ChallengeID]
	if !exists || challenge.TenantID != request.Meta.TenantID || challenge.PrincipalID != request.PrincipalID ||
		challenge.Purpose != request.Purpose || challenge.PayloadHash != request.PayloadHash {
		adapterErr := core.NewAdapterError(core.CodeInvalidRequest, core.ErrorValidation)
		return VerificationEvidence{}, adapterErr, nil
	}
	if f.runtime.Scenario() == ScenarioReplayedChallenge {
		adapterErr := core.NewAdapterError(core.CodeReplayDetected, core.ErrorSecurity)
		return VerificationEvidence{}, adapterErr, nil
	}
	if _, consumed := f.consumed[request.ChallengeID]; consumed {
		adapterErr := core.NewAdapterError(core.CodeReplayDetected, core.ErrorSecurity)
		return VerificationEvidence{}, adapterErr, nil
	}
	if f.runtime.Now().After(challenge.ExpiresAt) || f.runtime.Scenario() == ScenarioExpired {
		adapterErr := core.NewAdapterError(CodeSignatureExpired, core.ErrorPermanent)
		return VerificationEvidence{}, adapterErr, nil
	}
	switch f.runtime.Scenario() {
	case ScenarioRevoked:
		adapterErr := core.NewAdapterError(CodeCertificateRevoked, core.ErrorPermanent)
		return VerificationEvidence{}, adapterErr, nil
	case ScenarioSignerMismatch:
		adapterErr := core.NewAdapterError(CodeSignerMismatch, core.ErrorSecurity)
		return VerificationEvidence{}, adapterErr, nil
	case ScenarioTSAUnavailable:
		adapterErr := core.NewAdapterError(CodeTSAUnavailable, core.ErrorTransient)
		adapterErr.Retryable = true
		return VerificationEvidence{}, adapterErr, nil
	case ScenarioOCSPUnavailable:
		adapterErr := core.NewAdapterError(CodeOCSPUnavailable, core.ErrorTransient)
		adapterErr.Retryable = true
		return VerificationEvidence{}, adapterErr, nil
	}
	if request.SignerToken != request.ExpectedSignerToken {
		adapterErr := core.NewAdapterError(CodeSignerMismatch, core.ErrorSecurity)
		return VerificationEvidence{}, adapterErr, nil
	}
	now := f.runtime.Now()
	evidenceID := "esign_evidence_" + core.HashCanonical(request.ChallengeID, request.SignerToken, request.PayloadHash)[:24]
	evidence := VerificationEvidence{EvidenceID: evidenceID, ChallengeID: request.ChallengeID,
		TenantID: request.Meta.TenantID, PrincipalID: request.PrincipalID, Purpose: request.Purpose,
		PayloadHash: request.PayloadHash, SignerToken: request.SignerToken,
		CertificateHash: core.HashCanonical("synthetic certificate", request.SignerToken),
		TimestampHash:   core.HashCanonical("synthetic timestamp", evidenceID), VerifiedAt: now,
		ValidUntil: challenge.ExpiresAt, EvidenceRef: "evidence_" + core.HashCanonical(evidenceID)[:24]}
	f.consumed[request.ChallengeID] = evidenceID
	if f.runtime.Scenario() == ScenarioTimeoutAfterCommit {
		adapterErr := core.NewAdapterError(core.CodeOutcomeUnknown, core.ErrorAmbiguous)
		adapterErr.Ambiguous, adapterErr.Committed = true, true
		return evidence, nil, adapterErr
	}
	return evidence, nil, nil
}

func (f *FakeESign) preCommitScenarioError() *core.AdapterError {
	switch f.runtime.Scenario() {
	case ScenarioTimeoutBeforeCommit:
		adapterErr := core.NewAdapterError(core.CodeTimeout, core.ErrorTimeout)
		adapterErr.Retryable = true
		return adapterErr
	case ScenarioTransientFailure:
		adapterErr := core.NewAdapterError(core.CodeTemporaryUnavailable, core.ErrorTransient)
		adapterErr.Retryable = true
		return adapterErr
	case ScenarioRateLimited:
		adapterErr := core.NewAdapterError(core.CodeRateLimited, core.ErrorRateLimit)
		adapterErr.Retryable, adapterErr.RetryAfter = true, 2*time.Second
		return adapterErr
	case ScenarioPermanentFailure, ScenarioValidationReject:
		return core.NewAdapterError(core.CodePermanentRejection, core.ErrorPermanent)
	case ScenarioMalformedResponse:
		return core.NewAdapterError(core.CodeMalformedResponse, core.ErrorMalformed)
	default:
		return nil
	}
}

func esignContextError(ctx context.Context) *core.AdapterError {
	select {
	case <-ctx.Done():
		adapterErr := core.NewAdapterError(core.CodeTimeout, core.ErrorTimeout)
		adapterErr.Retryable = true
		return adapterErr
	default:
		return nil
	}
}
