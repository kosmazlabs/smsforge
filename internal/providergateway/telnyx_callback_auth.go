package providergateway

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/kosmazlabs/smsforge/internal/provideringest"
)

const (
	telnyxSignatureHeader          = "telnyx-signature-ed25519"
	telnyxTimestampHeader          = "telnyx-timestamp"
	telnyxCallbackMaximumBody      = 128 << 10
	telnyxCallbackDefaultTolerance = 5 * time.Minute
)

type telnyxCallbackAuthenticator struct {
	profileTenants      map[string]string
	providerID          string
	credentialReference string
	credentials         CredentialBackend
	tolerance           time.Duration
}

func newTelnyxCallbackAuthenticator(runtime RuntimeConfig, credentials CredentialBackend) (provideringest.CallbackAuthenticator, error) {
	profileTenants, err := resolveTelnyxProfileTenants(runtime)
	if err != nil || !safeIdentifier(runtime.ProviderID, 128) ||
		!approvedSecretReference(runtime.ProviderCredentialRef) || credentials == nil {
		return nil, ErrCallbackAuthentication
	}
	return telnyxCallbackAuthenticator{
		profileTenants: profileTenants, providerID: runtime.ProviderID,
		credentialReference: runtime.ProviderCredentialRef, credentials: credentials,
		tolerance: telnyxCallbackDefaultTolerance,
	}, nil
}

func (authenticator telnyxCallbackAuthenticator) Authenticate(
	ctx context.Context, kind provideringest.CallbackKind, headers http.Header,
	body []byte, now time.Time,
) (provideringest.Principal, error) {
	if ctx == nil || ctx.Err() != nil || authenticator.credentials == nil ||
		len(authenticator.profileTenants) == 0 || !safeIdentifier(authenticator.providerID, 128) ||
		!approvedSecretReference(authenticator.credentialReference) || now.IsZero() ||
		(kind != provideringest.CallbackDelivery && kind != provideringest.CallbackInbound) ||
		len(body) < 2 || len(body) > telnyxCallbackMaximumBody {
		return provideringest.Principal{}, provideringest.ErrUnauthorized
	}
	timestampValues := headers.Values(telnyxTimestampHeader)
	signatureValues := headers.Values(telnyxSignatureHeader)
	if len(timestampValues) != 1 || len(signatureValues) != 1 {
		return provideringest.Principal{}, provideringest.ErrUnauthorized
	}
	timestamp := timestampValues[0]
	seconds, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || strconv.FormatInt(seconds, 10) != timestamp {
		return provideringest.Principal{}, provideringest.ErrUnauthorized
	}
	signedAt := time.Unix(seconds, 0).UTC()
	tolerance := authenticator.tolerance
	if tolerance != telnyxCallbackDefaultTolerance || now.UTC().Sub(signedAt) > tolerance || signedAt.Sub(now.UTC()) > tolerance {
		return provideringest.Principal{}, provideringest.ErrUnauthorized
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(signatureValues[0])
	if err != nil || len(signature) != ed25519.SignatureSize {
		zero(signature)
		return provideringest.Principal{}, provideringest.ErrUnauthorized
	}
	defer zero(signature)
	encodedKey, err := authenticator.credentials.ReadCredential(ctx, authenticator.credentialReference, CredentialTelnyxPublicKey)
	if err != nil || !validCredential(CredentialTelnyxPublicKey, encodedKey) {
		zero(encodedKey)
		return provideringest.Principal{}, provideringest.ErrUnauthorized
	}
	publicKey, err := base64.StdEncoding.Strict().DecodeString(string(encodedKey))
	zero(encodedKey)
	if err != nil || len(publicKey) != ed25519.PublicKeySize {
		zero(publicKey)
		return provideringest.Principal{}, provideringest.ErrUnauthorized
	}
	defer zero(publicKey)
	signed := make([]byte, 0, len(timestamp)+1+len(body))
	signed = append(signed, timestamp...)
	signed = append(signed, '|')
	signed = append(signed, body...)
	verified := ed25519.Verify(ed25519.PublicKey(publicKey), signed, signature)
	zero(signed)
	if !verified {
		return provideringest.Principal{}, provideringest.ErrUnauthorized
	}
	// Resolve the tenant exclusively from the Ed25519-verified messaging_profile_id
	// using the operator-configured 1-to-1 profile->tenant map. Fail closed on
	// any unmapped or missing profile so callbacks can never be misrouted across tenants.
	profileID, ok := extractSignedTelnyxProfileID(body)
	if !ok {
		return provideringest.Principal{}, provideringest.ErrUnauthorized
	}
	tenantID, ok := authenticator.profileTenants[profileID]
	if !ok || !validUUID(tenantID) {
		return provideringest.Principal{}, provideringest.ErrUnauthorized
	}
	return provideringest.Principal{TenantID: tenantID, ProviderID: authenticator.providerID}, nil
}

func extractSignedTelnyxProfileID(body []byte) (string, bool) {
	var envelope struct {
		Data struct {
			Payload struct {
				MessagingProfileID string `json:"messaging_profile_id"`
			} `json:"payload"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return "", false
	}
	if !validUUID(envelope.Data.Payload.MessagingProfileID) {
		return "", false
	}
	return envelope.Data.Payload.MessagingProfileID, true
}

var _ provideringest.CallbackAuthenticator = telnyxCallbackAuthenticator{}
