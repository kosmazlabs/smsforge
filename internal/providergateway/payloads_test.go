package providergateway

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"errors"
	"sync"
	"testing"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
	messagingpostgres "github.com/kosmazlabs/smsforge/internal/messaging/postgres"
)

type providerPayloadMemoryStore struct {
	mu       sync.Mutex
	material messagingpostgres.ProviderPayloadMaterial
	query    messagingpostgres.ProviderPayloadQuery
	part     messagingpostgres.ProviderPartInput
	err      error
}

func (store *providerPayloadMemoryStore) ResolveProviderPayload(_ context.Context, query messagingpostgres.ProviderPayloadQuery) (messagingpostgres.ProviderPayloadMaterial, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.query = query
	if store.err != nil {
		return messagingpostgres.ProviderPayloadMaterial{}, store.err
	}
	result := store.material
	result.Nonce = append([]byte(nil), store.material.Nonce...)
	result.Ciphertext = append([]byte(nil), store.material.Ciphertext...)
	return result, nil
}

func (store *providerPayloadMemoryStore) RecordProviderPart(_ context.Context, input messagingpostgres.ProviderPartInput) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.part = input
	return store.err
}

func TestPostgresPayloadResolverOpensOnlyAttemptBoundAuthenticatedMaterial(t *testing.T) {
	const (
		deployment = "a0000000-0000-4000-8000-000000000001"
		tenant     = "a0000000-0000-4000-8000-000000000002"
		message    = "a0000000-0000-4000-8000-000000000003"
		attemptID  = "a0000000-0000-4000-8000-000000000004"
		providerID = "telnyx"
		keyRef     = "vault://secret/providers/telnyx"
		destRef    = "enc://messages/destination-a"
		bodyRef    = "enc://messages/body-a"
	)
	key := make([]byte, 32)
	for index := range key {
		key[index] = byte(index + 1)
	}
	credentials := &recordingCredentials{values: map[CredentialField][]byte{
		CredentialPayloadAEADKey: []byte(base64.StdEncoding.EncodeToString(key)),
	}}
	attempt := provider.DispatchAttempt{
		Meta: core.RequestMeta{TenantID: tenant}, DeploymentID: deployment,
		MessageID: message, AttemptID: attemptID, ProviderID: providerID,
		Message: provider.NormalizedMessage{MessageID: message, EncryptedDestinationRef: destRef, EncryptedBodyRef: bodyRef},
	}
	store := &providerPayloadMemoryStore{}
	store.material = sealPayloadMaterial(t, key, keyRef, "telnyx_rest_v1",
		providerPayloadAAD(deployment, tenant, message, providerID, "telnyx_rest_v1", keyRef, destRef, bodyRef),
		[]byte(`{"version":1,"to":"+905551112233","from":"SmsBrand","text":"fixture body"}`))
	zero(key)
	resolver, err := newPostgresPayloadResolver(ModeTelnyxREST, deployment, store, credentials)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := resolver.Resolve(context.Background(), attempt)
	if err != nil || payload.To != "+905551112233" || payload.From != "SmsBrand" || payload.Text != "fixture body" {
		t.Fatalf("payload=%+v err=%v", payload, err)
	}
	if store.query.AttemptID != attemptID || store.query.MessageID != message || store.query.TenantID != tenant ||
		store.query.EncryptedDestinationRef != destRef || store.query.EncryptedBodyRef != bodyRef {
		t.Fatalf("query=%+v", store.query)
	}

	wrong := attempt
	wrong.Meta.TenantID = "a0000000-0000-4000-8000-000000000009"
	if _, err := resolver.Resolve(context.Background(), wrong); !errors.Is(err, ErrProviderPayloadMaterial) {
		t.Fatalf("cross-tenant error=%v", err)
	}
	store.mu.Lock()
	store.material.Ciphertext[len(store.material.Ciphertext)-1] ^= 1
	store.mu.Unlock()
	if _, err := resolver.Resolve(context.Background(), attempt); !errors.Is(err, ErrProviderPayloadMaterial) {
		t.Fatalf("tamper error=%v", err)
	}
}

func TestPostgresPayloadResolverStrictSMPPAndMultipartRecorder(t *testing.T) {
	const (
		deployment = "a0000000-0000-4000-8000-000000000001"
		tenant     = "a0000000-0000-4000-8000-000000000002"
		message    = "a0000000-0000-4000-8000-000000000003"
		attemptID  = "a0000000-0000-4000-8000-000000000004"
		providerID = "carrier_a"
		keyRef     = "kms://providers/carrier-a"
		destRef    = "vault://messages/destination-a"
		bodyRef    = "vault://messages/body-a"
	)
	key := make([]byte, 32)
	for index := range key {
		key[index] = byte(200 - index)
	}
	credentials := &recordingCredentials{values: map[CredentialField][]byte{
		CredentialPayloadAEADKey: []byte(base64.StdEncoding.EncodeToString(key)),
	}}
	store := &providerPayloadMemoryStore{}
	store.material = sealPayloadMaterial(t, key, keyRef, "smpp_v1",
		providerPayloadAAD(deployment, tenant, message, providerID, "smpp_v1", keyRef, destRef, bodyRef),
		[]byte(`{"version":1,"source_address":"U21zQnJhbmQ=","destination_address":"OTA1NTUxMTEyMjMz","parts":[{"body":"Zml4dHVyZQ==","data_coding":0,"esm_class":0,"sar_reference":0,"sar_total":0,"sar_sequence":0}]}`))
	zero(key)
	resolver, err := newPostgresPayloadResolver(ModeGenericSMPP, deployment, store, credentials)
	if err != nil {
		t.Fatal(err)
	}
	attempt := provider.DispatchAttempt{
		Meta: core.RequestMeta{TenantID: tenant}, DeploymentID: deployment,
		MessageID: message, AttemptID: attemptID, ProviderID: providerID,
		Message: provider.NormalizedMessage{MessageID: message, EncryptedDestinationRef: destRef, EncryptedBodyRef: bodyRef},
	}
	payload, err := resolver.ResolveSMPP(context.Background(), attempt)
	if err != nil || string(payload.SourceAddress) != "SmsBrand" || string(payload.DestinationAddress) != "905551112233" ||
		len(payload.Parts) != 1 || string(payload.Parts[0].Body) != "fixture" {
		t.Fatalf("payload=%+v err=%v", payload, err)
	}
	zeroSMPPPayload(&payload)
	recorder := postgresPartRecorder{store: store}
	if err := recorder.RecordProviderPart(context.Background(), attempt, 1, 2, "000042", "42"); err != nil {
		t.Fatal(err)
	}
	if store.part.PartNumber != 1 || store.part.TotalParts != 2 || store.part.ProviderMessageIDRaw != "000042" ||
		store.part.ProviderMessageIDNormalized != "42" || store.part.AttemptID != attemptID {
		t.Fatalf("part=%+v", store.part)
	}
}

func sealPayloadMaterial(t *testing.T, key []byte, keyRef, format string, aad, plaintext []byte) messagingpostgres.ProviderPayloadMaterial {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	for index := range nonce {
		nonce[index] = byte(index + 31)
	}
	return messagingpostgres.ProviderPayloadMaterial{
		Format: format, KeyRef: keyRef, Nonce: nonce, Ciphertext: aead.Seal(nil, nonce, plaintext, aad),
	}
}

var _ providerPayloadStore = (*providerPayloadMemoryStore)(nil)
