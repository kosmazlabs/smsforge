package reporting

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"time"

	"github.com/kosmazlabs/smsforge/internal/integrations"
)

type LocalTokenIssuer struct{ key []byte }

func NewLocalTokenIssuer(environment integrations.Environment, key []byte) (*LocalTokenIssuer, error) {
	if integrations.ValidateFakeEnvironment(environment) != nil || len(key) < 32 || len(key) > 4096 {
		return nil, ErrWorkerConfiguration
	}
	return &LocalTokenIssuer{key: append([]byte(nil), key...)}, nil
}

func (issuer *LocalTokenIssuer) Issue(
	ctx context.Context, tenantID, jobID, objectID string, expiresAt time.Time,
) (SignedDeliveryToken, error) {
	if issuer == nil || len(issuer.key) < 32 || ctx == nil || ctx.Err() != nil ||
		!validUUID(tenantID) || !validUUID(jobID) || !validUUID(objectID) ||
		expiresAt.IsZero() || expiresAt.Nanosecond() != 0 {
		return SignedDeliveryToken{}, ErrWorkerConfiguration
	}
	payload := strings.Join([]string{tenantID, jobID, objectID, expiresAt.UTC().Format(time.RFC3339)}, "\n")
	encoded := base64.RawURLEncoding.EncodeToString([]byte(payload))
	mac := hmac.New(sha256.New, issuer.key)
	_, _ = mac.Write([]byte(encoded))
	value := []byte(encoded + "." + hex.EncodeToString(mac.Sum(nil)))
	return SignedDeliveryToken{Value: value, Hash: sha256.Sum256(value)}, nil
}

func (issuer *LocalTokenIssuer) Ping(ctx context.Context) error {
	if issuer == nil || len(issuer.key) < 32 || ctx == nil || ctx.Err() != nil {
		return ErrWorkerDependency
	}
	return nil
}

func (issuer *LocalTokenIssuer) Close() {
	if issuer != nil {
		clear(issuer.key)
		issuer.key = nil
	}
}
