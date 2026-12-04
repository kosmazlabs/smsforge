package messaging

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

type RequestHashInput struct {
	TenantID         string
	PrincipalID      string
	DestinationToken string
	BodyDigest       string
	SenderID         string
	Class            string
	ClientReference  string
}

// TenantRequestHash is keyed and tenant-scoped. Callers pass only a destination
// token and body digest, never plaintext PII. The key must come from secret storage.
func TenantRequestHash(secret []byte, input RequestHashInput) (string, error) {
	if len(secret) < 32 || !safeID(input.TenantID) || !safeID(input.PrincipalID) || !safeID(input.DestinationToken) ||
		len(input.BodyDigest) != sha256.Size*2 || !safeID(input.SenderID) || !safeID(input.Class) || len(input.ClientReference) > MaxIdentifierBytes {
		return "", ErrInvalidInput
	}
	if _, err := hex.DecodeString(input.BodyDigest); err != nil {
		return "", ErrInvalidInput
	}
	canonical := canonicalHash(input.TenantID, input.PrincipalID, input.DestinationToken, input.BodyDigest, input.SenderID, input.Class, input.ClientReference)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil)), nil
}
