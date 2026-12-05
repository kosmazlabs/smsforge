package providergateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/provideringest"
)

type capturedIngestBlob struct {
	input provideringest.SecureBlobInput
}

type captureProviderIngestStore struct {
	mu    sync.Mutex
	blobs map[string]capturedIngestBlob
	err   error
}

func (store *captureProviderIngestStore) ApplyDelivery(context.Context, provideringest.DeliveryCommand) (provideringest.ApplyResult, error) {
	return provideringest.ApplyResult{}, errors.New("unexpected delivery apply")
}

func (store *captureProviderIngestStore) ApplyInbound(context.Context, provideringest.InboundCommand) (provideringest.ApplyResult, error) {
	return provideringest.ApplyResult{}, errors.New("unexpected inbound apply")
}

func (store *captureProviderIngestStore) StoreSecureBlob(_ context.Context, input provideringest.SecureBlobInput) (string, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.err != nil {
		return "", store.err
	}
	if store.blobs == nil {
		store.blobs = make(map[string]capturedIngestBlob)
	}
	copyInput := input
	copyInput.Nonce = append([]byte(nil), input.Nonce...)
	copyInput.Ciphertext = append([]byte(nil), input.Ciphertext...)
	if previous, exists := store.blobs[input.ID]; exists {
		if previous.input.ProviderEventKey != copyInput.ProviderEventKey ||
			!bytes.Equal(previous.input.Nonce, copyInput.Nonce) ||
			!bytes.Equal(previous.input.Ciphertext, copyInput.Ciphertext) ||
			previous.input.CiphertextHash != copyInput.CiphertextHash {
			return "", provideringest.ErrConflict
		}
		return "replay", nil
	}
	store.blobs[input.ID] = capturedIngestBlob{input: copyInput}
	return "stored", nil
}

func TestTelnyxCallbackDecoderNormalizesAndPersistsEncryptedRawEvidence(t *testing.T) {
	const (
		deployment = "a0000000-0000-4000-8000-000000000001"
		tenant     = "a0000000-0000-4000-8000-000000000002"
		actor      = "a0000000-0000-4000-8000-000000000003"
		profile    = "a0000000-0000-4000-8000-000000000004"
		keyRef     = "vault://secret/providers/telnyx"
	)
	key := make([]byte, 32)
	for index := range key {
		key[index] = byte(index + 11)
	}
	credentials := &recordingCredentials{values: map[CredentialField][]byte{
		CredentialPayloadAEADKey: []byte(base64.StdEncoding.EncodeToString(key)),
	}}
	zero(key)
	store := &captureProviderIngestStore{}
	runtime := RuntimeConfig{
		Mode: ModeTelnyxREST, CallbackTenantID: tenant, ActorID: actor, ProviderID: "telnyx",
		ProviderCredentialRef: keyRef, TelnyxMessagingProfileID: profile,
	}
	decoder, err := newTelnyxCallbackDecoder(deployment, runtime, credentials, store)
	if err != nil {
		t.Fatal(err)
	}
	principal := provideringest.Principal{TenantID: tenant, ProviderID: "telnyx"}
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	deliveryRaw := []byte(`{"data":{"record_type":"event","id":"b0000000-0000-4000-8000-000000000001","event_type":"message.finalized","occurred_at":"2026-08-24T11:59:58Z","payload":{"record_type":"message","direction":"outbound","id":"c0000000-0000-4000-8000-000000000001","messaging_profile_id":"a0000000-0000-4000-8000-000000000004","to":[{"phone_number":"+905551112233","status":"delivered"}]}},"meta":{"attempt":1}}`)
	delivery, err := decoder.DecodeDelivery(context.Background(), principal, deliveryRaw, now)
	if err != nil {
		t.Fatal(err)
	}
	if delivery.ProviderEventID != "b0000000-0000-4000-8000-000000000001" ||
		delivery.ProviderMessageIDRaw != "c0000000-0000-4000-8000-000000000001" ||
		delivery.RawStatus != "delivered" || delivery.EvidenceRef == "" {
		t.Fatalf("delivery=%+v", delivery)
	}
	// Exact provider retry must derive the same nonce/ciphertext and return the
	// same opaque reference, so the database can distinguish replay from conflict.
	replay, err := decoder.DecodeDelivery(context.Background(), principal, deliveryRaw, now.Add(time.Second))
	if err != nil || replay.EvidenceRef != delivery.EvidenceRef {
		t.Fatalf("replay=%+v err=%v", replay, err)
	}

	inboundRaw := []byte(`{"data":{"record_type":"event","id":"b0000000-0000-4000-8000-000000000002","event_type":"message.received","occurred_at":"2026-08-24T11:59:59Z","payload":{"record_type":"message","direction":"inbound","id":"c0000000-0000-4000-8000-000000000002","type":"SMS","messaging_profile_id":"a0000000-0000-4000-8000-000000000004","from":{"phone_number":"+905559998877"},"to":[{"phone_number":"+908503001001"}],"text":"STOP","received_at":"2026-08-24T11:59:59Z","media":[]}},"meta":{}}`)
	inbound, err := decoder.DecodeInbound(context.Background(), principal, inboundRaw, now)
	if err != nil {
		t.Fatal(err)
	}
	if inbound.ProviderInboundID != "c0000000-0000-4000-8000-000000000002" ||
		inbound.ShortCode != "908503001001" || inbound.RawAction != "STOP" || len(inbound.SourceToken) != 64 ||
		inbound.EncryptedBodyRef == "" || inbound.EncryptedSourceRef == "" {
		t.Fatalf("inbound=%+v", inbound)
	}

	store.mu.Lock()
	if len(store.blobs) != 2 {
		store.mu.Unlock()
		t.Fatalf("blob count=%d", len(store.blobs))
	}
	for _, blob := range store.blobs {
		if len(blob.input.Nonce) != 12 || len(blob.input.Ciphertext) <= 16 ||
			blob.input.CiphertextHash != sha256.Sum256(blob.input.Ciphertext) ||
			bytes.Contains(blob.input.Ciphertext, []byte("+905559998877")) ||
			bytes.Contains(blob.input.Ciphertext, []byte("STOP")) ||
			bytes.Contains(blob.input.Ciphertext, []byte("delivered")) {
			store.mu.Unlock()
			t.Fatal("raw provider data was not stored as bounded authenticated ciphertext")
		}
	}
	store.mu.Unlock()

	secondRuntime := runtime
	secondRuntime.CallbackTenantID = "a0000000-0000-4000-8000-000000000005"
	second, err := newTelnyxCallbackDecoder(deployment, secondRuntime, credentials, &captureProviderIngestStore{})
	if err != nil {
		t.Fatal(err)
	}
	otherInbound, err := second.DecodeInbound(context.Background(), provideringest.Principal{
		TenantID: secondRuntime.CallbackTenantID, ProviderID: "telnyx",
	}, inboundRaw, now)
	if err != nil {
		t.Fatal(err)
	}
	if otherInbound.SourceToken == inbound.SourceToken {
		t.Fatal("source token was not tenant-specific")
	}
}

func TestTelnyxCallbackDecoderFailsClosedOnScopeSchemaAndPersistence(t *testing.T) {
	key := make([]byte, 32)
	credentials := &recordingCredentials{values: map[CredentialField][]byte{
		CredentialPayloadAEADKey: []byte(base64.StdEncoding.EncodeToString(key)),
	}}
	zero(key)
	store := &captureProviderIngestStore{}
	runtime := RuntimeConfig{
		Mode:             ModeTelnyxREST,
		CallbackTenantID: "a0000000-0000-4000-8000-000000000002",
		ActorID:          "a0000000-0000-4000-8000-000000000003", ProviderID: "telnyx",
		ProviderCredentialRef:    "vault://secret/providers/telnyx",
		TelnyxMessagingProfileID: "a0000000-0000-4000-8000-000000000004",
	}
	decoder, err := newTelnyxCallbackDecoder("a0000000-0000-4000-8000-000000000001", runtime, credentials, store)
	if err != nil {
		t.Fatal(err)
	}
	principal := provideringest.Principal{TenantID: runtime.CallbackTenantID, ProviderID: runtime.ProviderID}
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	raw := []byte(`{"data":{"record_type":"event","id":"b0000000-0000-4000-8000-000000000001","event_type":"message.finalized","occurred_at":"2026-08-24T11:59:58Z","payload":{"record_type":"message","direction":"outbound","id":"c0000000-0000-4000-8000-000000000001","messaging_profile_id":"a0000000-0000-4000-8000-000000000004","to":[{"status":"delivered"}]}},"meta":{}}`)
	wrong := principal
	wrong.TenantID = "a0000000-0000-4000-8000-000000000009"
	if _, err := decoder.DecodeDelivery(context.Background(), wrong, raw, now); !errors.Is(err, provideringest.ErrInvalidCallback) {
		t.Fatalf("cross-tenant error=%v", err)
	}
	unknown := append([]byte(`{"unexpected":true,`), raw[1:]...)
	if _, err := decoder.DecodeDelivery(context.Background(), principal, unknown, now); !errors.Is(err, provideringest.ErrInvalidCallback) {
		t.Fatalf("unknown envelope error=%v", err)
	}
	store.err = errors.New("database unavailable sentinel")
	if _, err := decoder.DecodeDelivery(context.Background(), principal, raw, now); !errors.Is(err, provideringest.ErrUnavailable) ||
		bytes.Contains([]byte(err.Error()), []byte("sentinel")) {
		t.Fatalf("persistence error=%v", err)
	}
}

func TestTelnyxCallbackDecoderRoutesMultiTenantDeliveryAndInboundIsolated(t *testing.T) {
	const (
		deployment = "a0000000-0000-4000-8000-000000000001"
		tenantA    = "a0000000-0000-4000-8000-00000000000a"
		tenantB    = "a0000000-0000-4000-8000-00000000000b"
		profileA   = "b0000000-0000-4000-8000-00000000000a"
		profileB   = "b0000000-0000-4000-8000-00000000000b"
		actor      = "a0000000-0000-4000-8000-000000000003"
		keyRef     = "vault://secret/providers/telnyx"
	)
	key := make([]byte, 32)
	for index := range key {
		key[index] = byte(index + 33)
	}
	credentials := &recordingCredentials{values: map[CredentialField][]byte{
		CredentialPayloadAEADKey: []byte(base64.StdEncoding.EncodeToString(key)),
	}}
	zero(key)
	store := &captureProviderIngestStore{}
	decoder, err := newTelnyxCallbackDecoder(deployment, RuntimeConfig{
		Mode: ModeTelnyxREST, ActorID: actor, ProviderID: "telnyx",
		ProviderCredentialRef: keyRef,
		TelnyxTenantProfiles:  map[string]string{profileA: tenantA, profileB: tenantB},
	}, credentials, store)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	principalA := provideringest.Principal{TenantID: tenantA, ProviderID: "telnyx"}
	principalB := provideringest.Principal{TenantID: tenantB, ProviderID: "telnyx"}

	inboundB := []byte(`{"data":{"record_type":"event","id":"b0000000-0000-4000-8000-000000000012","event_type":"message.received","occurred_at":"2026-08-24T11:59:59Z","payload":{"record_type":"message","direction":"inbound","id":"c0000000-0000-4000-8000-000000000012","type":"SMS","messaging_profile_id":"` + profileB + `","from":{"phone_number":"+15550100199"},"to":[{"phone_number":"+15550100200"}],"text":"STOP","received_at":"2026-08-24T11:59:59Z","media":[]}},"meta":{}}`)
	// Principal A must not decode Tenant B's profile event
	if _, err := decoder.DecodeInbound(context.Background(), principalA, inboundB, now); !errors.Is(err, provideringest.ErrInvalidCallback) {
		t.Fatalf("cross-tenant profile mismatch error=%v", err)
	}
	// Principal B decodes Tenant B's opt-out cleanly under Tenant B's tenant ID
	resB, err := decoder.DecodeInbound(context.Background(), principalB, inboundB, now)
	if err != nil || resB.RawAction != "STOP" {
		t.Fatalf("tenantB inbound=%+v err=%v", resB, err)
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if len(store.blobs) != 1 {
		t.Fatalf("expected 1 blob, got %d", len(store.blobs))
	}
	for _, blob := range store.blobs {
		if blob.input.TenantID != tenantB {
			t.Fatalf("blob stored under wrong tenant: got=%s want=%s", blob.input.TenantID, tenantB)
		}
	}
}

var _ providerIngestStore = (*captureProviderIngestStore)(nil)
