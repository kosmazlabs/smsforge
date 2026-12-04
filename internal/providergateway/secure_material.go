package providergateway

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
)

func readPayloadKey(ctx context.Context, credentials CredentialBackend, keyRef string) ([]byte, error) {
	if ctx == nil || credentials == nil || !approvedSecretReference(keyRef) {
		return nil, ErrProviderPayloadMaterial
	}
	encoded, err := credentials.ReadCredential(ctx, keyRef, CredentialPayloadAEADKey)
	if err != nil || !validCredential(CredentialPayloadAEADKey, encoded) {
		zero(encoded)
		return nil, ErrProviderPayloadMaterial
	}
	key, err := base64.StdEncoding.Strict().DecodeString(string(encoded))
	zero(encoded)
	if err != nil || len(key) != 32 {
		zero(key)
		return nil, ErrProviderPayloadMaterial
	}
	return key, nil
}

func providerSourceToken(
	ctx context.Context,
	credentials CredentialBackend,
	keyRef, tenantID string,
	source []byte,
) ([sha256.Size]byte, error) {
	var result [sha256.Size]byte
	if !validUUID(tenantID) || len(source) < 1 || len(source) > 64 {
		return result, ErrProviderPayloadMaterial
	}
	key, err := readPayloadKey(ctx, credentials, keyRef)
	if err != nil {
		return result, err
	}
	defer zero(key)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("sms-platform/source-token/v1\x00"))
	_, _ = mac.Write([]byte(tenantID))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write(source)
	copy(result[:], mac.Sum(nil))
	return result, nil
}

func sealProviderBlob(
	ctx context.Context,
	credentials CredentialBackend,
	keyRef, deploymentID, tenantID, providerID, kind, blobID, eventKey string,
	plaintext []byte,
) ([]byte, []byte, error) {
	if !validUUID(deploymentID) || !validUUID(tenantID) || !validUUID(blobID) || !safeIdentifier(providerID, 128) ||
		!safeIdentifier(kind, 64) || !safeIdentifier(eventKey, 200) || len(plaintext) < 1 || len(plaintext) > 256<<10 {
		return nil, nil, ErrProviderPayloadMaterial
	}
	key, err := readPayloadKey(ctx, credentials, keyRef)
	if err != nil {
		return nil, nil, err
	}
	defer zero(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, ErrProviderPayloadMaterial
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, ErrProviderPayloadMaterial
	}
	associated := providerPayloadAAD(deploymentID, tenantID, providerID, kind, blobID, eventKey)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(associated)
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write(plaintext)
	sum := mac.Sum(nil)
	nonce := append([]byte(nil), sum[:aead.NonceSize()]...)
	zero(sum)
	ciphertext := aead.Seal(nil, nonce, plaintext, associated)
	zero(associated)
	return nonce, ciphertext, nil
}
