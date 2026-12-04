package providergateway

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"

	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider/genericsmpp"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider/smppclient"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider/telnyxrest"
	messagingpostgres "github.com/kosmazlabs/smsforge/internal/messaging/postgres"
)

var ErrProviderPayloadMaterial = errors.New("provider gateway: provider payload material unavailable")

type providerPayloadStore interface {
	ResolveProviderPayload(context.Context, messagingpostgres.ProviderPayloadQuery) (messagingpostgres.ProviderPayloadMaterial, error)
	RecordProviderPart(context.Context, messagingpostgres.ProviderPartInput) error
}

type postgresPayloadResolver struct {
	mode         string
	deploymentID string
	store        providerPayloadStore
	credentials  CredentialBackend
}

func newPostgresPayloadResolver(mode, deploymentID string, store providerPayloadStore, credentials CredentialBackend) (*postgresPayloadResolver, error) {
	if (mode != ModeTelnyxREST && mode != ModeTelnyxSMPP && mode != ModeGenericSMPP) ||
		!validUUID(deploymentID) || store == nil || credentials == nil {
		return nil, ErrProviderPayloadMaterial
	}
	return &postgresPayloadResolver{mode: mode, deploymentID: deploymentID, store: store, credentials: credentials}, nil
}

func (resolver *postgresPayloadResolver) Resolve(ctx context.Context, attempt provider.DispatchAttempt) (telnyxrest.Payload, error) {
	plaintext, format, err := resolver.open(ctx, attempt)
	if err != nil || format != "telnyx_rest_v1" {
		zero(plaintext)
		return telnyxrest.Payload{}, ErrProviderPayloadMaterial
	}
	defer zero(plaintext)
	var envelope struct {
		Version int    `json:"version"`
		To      string `json:"to"`
		From    string `json:"from"`
		Text    string `json:"text"`
	}
	if decodeProviderPayload(plaintext, &envelope) != nil || envelope.Version != 1 {
		return telnyxrest.Payload{}, ErrProviderPayloadMaterial
	}
	return telnyxrest.Payload{To: envelope.To, From: envelope.From, Text: envelope.Text}, nil
}

func (resolver *postgresPayloadResolver) ResolveSMPP(ctx context.Context, attempt provider.DispatchAttempt) (genericsmpp.Payload, error) {
	plaintext, format, err := resolver.open(ctx, attempt)
	if err != nil || format != "smpp_v1" {
		zero(plaintext)
		return genericsmpp.Payload{}, ErrProviderPayloadMaterial
	}
	defer zero(plaintext)
	var envelope struct {
		Version            int    `json:"version"`
		SourceAddress      string `json:"source_address"`
		DestinationAddress string `json:"destination_address"`
		Parts              []struct {
			Body         string `json:"body"`
			DataCoding   uint8  `json:"data_coding"`
			ESMClass     uint8  `json:"esm_class"`
			SARReference uint16 `json:"sar_reference"`
			SARTotal     uint8  `json:"sar_total"`
			SARSequence  uint8  `json:"sar_sequence"`
		} `json:"parts"`
	}
	if decodeProviderPayload(plaintext, &envelope) != nil || envelope.Version != 1 || len(envelope.Parts) < 1 || len(envelope.Parts) > 255 {
		return genericsmpp.Payload{}, ErrProviderPayloadMaterial
	}
	source, err := decodeProviderBytes(envelope.SourceAddress, 20)
	if err != nil {
		return genericsmpp.Payload{}, ErrProviderPayloadMaterial
	}
	destination, err := decodeProviderBytes(envelope.DestinationAddress, 20)
	if err != nil {
		zero(source)
		return genericsmpp.Payload{}, ErrProviderPayloadMaterial
	}
	result := genericsmpp.Payload{SourceAddress: source, DestinationAddress: destination, Parts: make([]smppclient.SubmitPart, 0, len(envelope.Parts))}
	for _, encoded := range envelope.Parts {
		body, decodeErr := decodeProviderBytes(encoded.Body, 32<<10)
		if decodeErr != nil || len(body) == 0 {
			zero(body)
			zeroSMPPPayload(&result)
			return genericsmpp.Payload{}, ErrProviderPayloadMaterial
		}
		result.Parts = append(result.Parts, smppclient.SubmitPart{Body: body, DataCoding: encoded.DataCoding,
			ESMClass: encoded.ESMClass, SARReference: encoded.SARReference,
			SARTotal: encoded.SARTotal, SARSequence: encoded.SARSequence})
	}
	return result, nil
}

func (resolver *postgresPayloadResolver) open(ctx context.Context, attempt provider.DispatchAttempt) ([]byte, string, error) {
	if resolver == nil || resolver.store == nil || resolver.credentials == nil || ctx == nil || ctx.Err() != nil ||
		attempt.DeploymentID != resolver.deploymentID || !validUUID(attempt.Meta.TenantID) || !validUUID(attempt.AttemptID) ||
		!validUUID(attempt.MessageID) || attempt.Message.MessageID != attempt.MessageID || !safeIdentifier(attempt.ProviderID, 128) {
		return nil, "", ErrProviderPayloadMaterial
	}
	material, err := resolver.store.ResolveProviderPayload(ctx, messagingpostgres.ProviderPayloadQuery{
		TenantID: attempt.Meta.TenantID, AttemptID: attempt.AttemptID, MessageID: attempt.MessageID,
		ProviderID: attempt.ProviderID, EncryptedDestinationRef: attempt.Message.EncryptedDestinationRef,
		EncryptedBodyRef: attempt.Message.EncryptedBodyRef,
	})
	if err != nil {
		return nil, "", ErrProviderPayloadMaterial
	}
	defer zeroMaterial(&material)
	expected := "smpp_v1"
	if resolver.mode == ModeTelnyxREST {
		expected = "telnyx_rest_v1"
	}
	if material.Format != expected || !approvedSecretReference(material.KeyRef) {
		return nil, "", ErrProviderPayloadMaterial
	}
	encodedKey, err := resolver.credentials.ReadCredential(ctx, material.KeyRef, CredentialPayloadAEADKey)
	if err != nil || !validCredential(CredentialPayloadAEADKey, encodedKey) {
		zero(encodedKey)
		return nil, "", ErrProviderPayloadMaterial
	}
	key, err := base64.StdEncoding.Strict().DecodeString(string(encodedKey))
	zero(encodedKey)
	if err != nil || len(key) != 32 {
		zero(key)
		return nil, "", ErrProviderPayloadMaterial
	}
	defer zero(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, "", ErrProviderPayloadMaterial
	}
	aead, err := cipher.NewGCM(block)
	if err != nil || len(material.Nonce) != aead.NonceSize() {
		return nil, "", ErrProviderPayloadMaterial
	}
	associated := providerPayloadAAD(resolver.deploymentID, attempt.Meta.TenantID, attempt.MessageID,
		attempt.ProviderID, material.Format, material.KeyRef,
		attempt.Message.EncryptedDestinationRef, attempt.Message.EncryptedBodyRef)
	plaintext, err := aead.Open(nil, material.Nonce, material.Ciphertext, associated)
	zero(associated)
	if err != nil || len(plaintext) < 2 || len(plaintext) > 256<<10 {
		zero(plaintext)
		return nil, "", ErrProviderPayloadMaterial
	}
	return plaintext, material.Format, nil
}

type postgresPartRecorder struct{ store providerPayloadStore }

func (recorder postgresPartRecorder) RecordProviderPart(ctx context.Context, attempt provider.DispatchAttempt, partNumber, totalParts uint32, rawID, normalizedID string) error {
	if recorder.store == nil {
		return ErrProviderPayloadMaterial
	}
	if err := recorder.store.RecordProviderPart(ctx, messagingpostgres.ProviderPartInput{TenantID: attempt.Meta.TenantID,
		AttemptID: attempt.AttemptID, MessageID: attempt.MessageID, ProviderID: attempt.ProviderID,
		PartNumber: partNumber, TotalParts: totalParts, ProviderMessageIDRaw: rawID,
		ProviderMessageIDNormalized: normalizedID}); err != nil {
		return ErrProviderPayloadMaterial
	}
	return nil
}

func providerPayloadAAD(parts ...string) []byte {
	var buffer bytes.Buffer
	buffer.WriteString("sms-platform/provider-payload/v1")
	for _, part := range parts {
		_ = binary.Write(&buffer, binary.BigEndian, uint32(len(part)))
		buffer.WriteString(part)
	}
	return buffer.Bytes()
}

func decodeProviderPayload(raw []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return ErrProviderPayloadMaterial
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ErrProviderPayloadMaterial
	}
	return nil
}

func decodeProviderBytes(value string, maximum int) ([]byte, error) {
	decoded, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) < 1 || len(decoded) > maximum {
		zero(decoded)
		return nil, ErrProviderPayloadMaterial
	}
	return decoded, nil
}

func zeroMaterial(material *messagingpostgres.ProviderPayloadMaterial) {
	if material == nil {
		return
	}
	zero(material.Nonce)
	zero(material.Ciphertext)
}

func zeroSMPPPayload(payload *genericsmpp.Payload) {
	if payload == nil {
		return
	}
	zero(payload.SourceAddress)
	zero(payload.DestinationAddress)
	for index := range payload.Parts {
		zero(payload.Parts[index].Body)
	}
}

type smppPayloadResolver struct{ next *postgresPayloadResolver }

func (resolver smppPayloadResolver) Resolve(ctx context.Context, attempt provider.DispatchAttempt) (genericsmpp.Payload, error) {
	if resolver.next == nil {
		return genericsmpp.Payload{}, ErrProviderPayloadMaterial
	}
	return resolver.next.ResolveSMPP(ctx, attempt)
}

var _ telnyxrest.PayloadResolver = (*postgresPayloadResolver)(nil)
var _ genericsmpp.PayloadResolver = smppPayloadResolver{}
var _ genericsmpp.PartRecorder = postgresPartRecorder{}
