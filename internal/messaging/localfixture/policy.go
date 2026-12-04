// Package localfixture provides one deterministic message policy edge for
// local/CI REST and SMPP acceptance. It must never be constructed elsewhere.
package localfixture

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/kosmazlabs/smsforge/internal/messaging"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
	"github.com/kosmazlabs/smsforge/internal/smsencoding"
)

const (
	// LocalTenantID, LocalBrandID and LocalApprovedHeaderID mirror the only
	// approved sender tuple in the synthetic local seed set.
	LocalDeploymentID     = "30000000-0000-4000-8000-000000000001"
	LocalTenantID         = "40000000-0000-4000-8000-00000000000a"
	LocalBrandID          = "80000000-0000-4000-8000-000000000001"
	LocalApprovedHeaderID = "81000000-0000-4000-8000-000000000001"
	LocalRejectedHeaderID = "81000000-0000-4000-8000-000000000002"
	// InsufficientTenantID is the deterministic second-tenant negative fixture.
	InsufficientTenantID = "40000000-0000-4000-8000-00000000000b"
	blockedSuffix        = "0002"
	retSuffix            = "0003"
)

var ErrInvalidConfig = errors.New("local message fixture: invalid configuration")

// Ports is the shared acceptance policy graph used by both local transports.
type Ports struct {
	SendGate   worker.SendGatePort
	Consent    worker.ConsentPort
	Quotes     worker.QuotePort
	Balance    worker.BalancePort
	Protection worker.ProtectionPort
}

// New constructs synthetic ports from local-only secret material. Environment
// authorization stays with the composition root so this package cannot decide
// that staging or production is safe.
func New(deploymentID, apiSecret string) (Ports, error) {
	if !validID(deploymentID) || len(apiSecret) < 32 || len(apiSecret) > 4096 ||
		strings.ContainsAny(apiSecret, "\x00\r\n") {
		return Ports{}, ErrInvalidConfig
	}
	key := sha256.Sum256([]byte("sms/local-message/policy/v1\x00" + deploymentID + "\x00" + apiSecret))
	return Ports{
		SendGate: sendGate{deploymentID: deploymentID}, Consent: consent{}, Quotes: quotes{},
		Balance: balance{}, Protection: protection{key: key},
	}, nil
}

type sendGate struct{ deploymentID string }

func (gate sendGate) Authorize(ctx context.Context, request worker.SendGateRequest) error {
	if ctx == nil || ctx.Err() != nil || !validID(gate.deploymentID) ||
		!validID(request.Identity.DeploymentID) || !validID(request.Identity.TenantID) ||
		!validID(request.Identity.PrincipalID) || !validID(request.BrandID) || !validID(request.HeaderID) ||
		(request.Class != messaging.ServerClassCommercial && request.Class != messaging.ServerClassTransactional &&
			request.Class != messaging.ServerClassOTP) {
		return worker.ErrSendGateUnavailable
	}
	if gate.deploymentID != LocalDeploymentID || request.Identity.DeploymentID != gate.deploymentID ||
		request.Identity.TenantID != LocalTenantID ||
		request.BrandID != LocalBrandID || request.HeaderID != LocalApprovedHeaderID {
		return worker.ErrHeaderNotApproved
	}
	return nil
}

type consent struct{}

func (consent) Check(ctx context.Context, _ worker.Identity, destination string, class messaging.ServerMessageClass) (worker.ConsentDisposition, error) {
	if ctx == nil || ctx.Err() != nil || destination == "" {
		return "", ErrInvalidConfig
	}
	if strings.HasSuffix(destination, retSuffix) {
		return worker.ConsentRET, nil
	}
	if class == messaging.ServerClassCommercial && strings.HasSuffix(destination, blockedSuffix) {
		return worker.ConsentBlocked, nil
	}
	return worker.ConsentAllowed, nil
}

type quotes struct{}

func (quotes) Quote(ctx context.Context, _ worker.Identity, body string, variables map[string]string, _ messaging.ServerMessageClass) (messaging.Quote, error) {
	if ctx == nil || ctx.Err() != nil {
		return messaging.Quote{}, ErrInvalidConfig
	}
	limits := smsencoding.DefaultLimits()
	return messaging.RenderAndQuote(body, variables, messaging.RouteQuotePolicy{
		RouteID: "local-mock-tr", PriceVersion: "local-try-v1", UnitPriceMinor: 1,
		Currency: "TRY", Limits: limits,
		Suffix: smsencoding.SuffixPolicy{
			Mode: smsencoding.SuffixProviderAppended, Text: " B001", ReservedChars: 5,
		},
	})
}

type balance struct{}

func (balance) Authorize(ctx context.Context, identity worker.Identity, amount int64, currency, quoteHash string) (bool, error) {
	if ctx == nil || ctx.Err() != nil || !validID(identity.TenantID) || amount <= 0 ||
		currency != "TRY" || len(quoteHash) != sha256.Size*2 {
		return false, ErrInvalidConfig
	}
	return identity.TenantID != InsufficientTenantID, nil
}

type protection struct{ key [sha256.Size]byte }

func (value protection) Protect(ctx context.Context, _ worker.Identity, destination, body string) (worker.ProtectedPayload, error) {
	if ctx == nil || ctx.Err() != nil || value.key == ([sha256.Size]byte{}) || destination == "" || body == "" {
		return worker.ProtectedPayload{}, ErrInvalidConfig
	}
	destinationDigest := keyedDigest(value.key[:], "destination", destination)
	bodyDigest := keyedDigest(value.key[:], "body", body)
	return worker.ProtectedPayload{
		DestinationToken:        destinationDigest,
		EncryptedDestinationRef: "enc://local/message/destination/" + hex.EncodeToString(destinationDigest[:]),
		EncryptedBodyRef:        "enc://local/message/body/" + hex.EncodeToString(bodyDigest[:]),
	}, nil
}

func keyedDigest(key []byte, purpose, plaintext string) [sha256.Size]byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(purpose))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(plaintext))
	var result [sha256.Size]byte
	copy(result[:], mac.Sum(nil))
	return result
}

func validID(value string) bool {
	return value != "" && len(value) <= 128 && !strings.ContainsAny(value, "\x00\r\n\t ")
}
