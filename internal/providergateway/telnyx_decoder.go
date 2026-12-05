package providergateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/kosmazlabs/smsforge/internal/provideringest"
)

type providerIngestStore interface {
	provideringest.Repository
	StoreSecureBlob(context.Context, provideringest.SecureBlobInput) (string, error)
}

type telnyxCallbackDecoder struct {
	deploymentID   string
	profileTenants map[string]string
	providerID     string
	keyRef         string
	credentials    CredentialBackend
	repository     providerIngestStore
}

func newTelnyxCallbackDecoder(
	deploymentID string,
	runtime RuntimeConfig,
	credentials CredentialBackend,
	repository providerIngestStore,
) (provideringest.CallbackDecoder, error) {
	profileTenants, err := resolveTelnyxProfileTenants(runtime)
	if err != nil || !validUUID(deploymentID) || !validUUID(runtime.ActorID) ||
		runtime.Mode != ModeTelnyxREST || !safeIdentifier(runtime.ProviderID, 128) ||
		!approvedSecretReference(runtime.ProviderCredentialRef) ||
		credentials == nil || repository == nil {
		return nil, ErrCallbackAuthentication
	}
	return &telnyxCallbackDecoder{
		deploymentID: deploymentID, profileTenants: profileTenants, providerID: runtime.ProviderID,
		keyRef: runtime.ProviderCredentialRef, credentials: credentials, repository: repository,
	}, nil
}

type telnyxEventData struct {
	RecordType string          `json:"record_type"`
	ID         string          `json:"id"`
	EventType  string          `json:"event_type"`
	OccurredAt time.Time       `json:"occurred_at"`
	Payload    json.RawMessage `json:"payload"`
}

type telnyxEndpoint struct {
	PhoneNumber string `json:"phone_number"`
	Status      string `json:"status"`
}

type telnyxMessagePayload struct {
	RecordType         string            `json:"record_type"`
	Direction          string            `json:"direction"`
	ID                 string            `json:"id"`
	Type               string            `json:"type"`
	MessagingProfileID string            `json:"messaging_profile_id"`
	From               telnyxEndpoint    `json:"from"`
	To                 []telnyxEndpoint  `json:"to"`
	Text               string            `json:"text"`
	ReceivedAt         time.Time         `json:"received_at"`
	Media              []json.RawMessage `json:"media"`
}

func (decoder *telnyxCallbackDecoder) DecodeDelivery(
	ctx context.Context,
	principal provideringest.Principal,
	raw []byte,
	now time.Time,
) (provideringest.DeliveryCallback, error) {
	data, err := decodeTelnyxEvent(raw)
	if err != nil || data.EventType != "message.finalized" ||
		data.RecordType != "event" || !validUUID(data.ID) || data.OccurredAt.IsZero() {
		return provideringest.DeliveryCallback{}, provideringest.ErrInvalidCallback
	}
	var payload telnyxMessagePayload
	if json.Unmarshal(data.Payload, &payload) != nil || payload.RecordType != "message" ||
		payload.Direction != "outbound" || !validUUID(payload.ID) ||
		!decoder.matchesPrincipal(principal, payload.MessagingProfileID) ||
		len(payload.To) != 1 || !safeIdentifier(payload.To[0].Status, 64) {
		return provideringest.DeliveryCallback{}, provideringest.ErrInvalidCallback
	}
	reference, err := decoder.persist(ctx, principal.TenantID, data.ID, raw)
	if err != nil {
		return provideringest.DeliveryCallback{}, provideringest.ErrUnavailable
	}
	return provideringest.DeliveryCallback{
		ProviderEventID: data.ID, ProviderMessageIDRaw: payload.ID, RawStatus: payload.To[0].Status,
		ProviderOccurredAt: data.OccurredAt.UTC(), ReceivedAt: now.UTC(), EvidenceRef: reference,
	}, nil
}

func (decoder *telnyxCallbackDecoder) DecodeInbound(
	ctx context.Context,
	principal provideringest.Principal,
	raw []byte,
	now time.Time,
) (provideringest.InboundCallback, error) {
	data, err := decodeTelnyxEvent(raw)
	if err != nil || data.EventType != "message.received" ||
		data.RecordType != "event" || !validUUID(data.ID) || data.OccurredAt.IsZero() {
		return provideringest.InboundCallback{}, provideringest.ErrInvalidCallback
	}
	var payload telnyxMessagePayload
	if json.Unmarshal(data.Payload, &payload) != nil || payload.RecordType != "message" ||
		payload.Direction != "inbound" || payload.Type != "SMS" || !validUUID(payload.ID) ||
		!decoder.matchesPrincipal(principal, payload.MessagingProfileID) || !validTelnyxPhone(payload.From.PhoneNumber) ||
		len(payload.To) != 1 || !validTelnyxPhone(payload.To[0].PhoneNumber) || payload.Text == "" ||
		len(payload.Text) > 4096 || payload.ReceivedAt.IsZero() || len(payload.Media) != 0 {
		return provideringest.InboundCallback{}, provideringest.ErrInvalidCallback
	}
	source := []byte(payload.From.PhoneNumber)
	token, err := providerSourceToken(ctx, decoder.credentials, decoder.keyRef, principal.TenantID, source)
	zero(source)
	if err != nil {
		return provideringest.InboundCallback{}, provideringest.ErrUnavailable
	}
	reference, err := decoder.persist(ctx, principal.TenantID, data.ID, raw)
	if err != nil {
		return provideringest.InboundCallback{}, provideringest.ErrUnavailable
	}
	return provideringest.InboundCallback{
		ProviderInboundID: payload.ID, ShortCode: strings.TrimPrefix(payload.To[0].PhoneNumber, "+"),
		SourceToken: hex.EncodeToString(token[:]), EncryptedSourceRef: reference + "/source",
		EncryptedBodyRef: reference + "/body", RawAction: telnyxInboundAction(payload.Text),
		ReceivedAt: payload.ReceivedAt.UTC(),
	}, nil
}

func (decoder *telnyxCallbackDecoder) persist(ctx context.Context, tenantID, eventID string, raw []byte) (string, error) {
	blobID := provideringest.StableUUID(decoder.deploymentID, tenantID, decoder.providerID, "telnyx-blob", eventID)
	nonce, ciphertext, err := sealProviderBlob(
		ctx, decoder.credentials, decoder.keyRef, decoder.deploymentID, tenantID, decoder.providerID,
		"telnyx-callback-v1", blobID, eventID, raw,
	)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(ciphertext)
	_, err = decoder.repository.StoreSecureBlob(ctx, provideringest.SecureBlobInput{
		TenantID: tenantID, ID: blobID, ProviderID: decoder.providerID, ProviderEventKey: eventID,
		KeyRef: decoder.keyRef, Nonce: nonce, Ciphertext: ciphertext, CiphertextHash: digest,
	})
	zero(nonce)
	zero(ciphertext)
	if err != nil {
		return "", err
	}
	return "enc://provider-ingest/" + blobID, nil
}

func (decoder *telnyxCallbackDecoder) matchesPrincipal(value provideringest.Principal, profileID string) bool {
	if decoder == nil || value.ProviderID != decoder.providerID {
		return false
	}
	expectedTenant, ok := decoder.profileTenants[profileID]
	return ok && value.TenantID == expectedTenant
}

func decodeTelnyxEvent(raw []byte) (telnyxEventData, error) {
	if len(raw) < 2 || len(raw) > 128<<10 {
		return telnyxEventData{}, provideringest.ErrInvalidCallback
	}
	var envelope struct {
		Data json.RawMessage `json:"data"`
		Meta json.RawMessage `json:"meta"`
	}
	if decodeTelnyxStrict(raw, &envelope) != nil || len(envelope.Data) < 2 || len(envelope.Meta) < 2 ||
		bytes.TrimSpace(envelope.Meta)[0] != '{' {
		return telnyxEventData{}, provideringest.ErrInvalidCallback
	}
	var data telnyxEventData
	if decodeTelnyxStrict(envelope.Data, &data) != nil || len(data.Payload) < 2 || bytes.TrimSpace(data.Payload)[0] != '{' {
		return telnyxEventData{}, provideringest.ErrInvalidCallback
	}
	return data, nil
}

func decodeTelnyxStrict(raw []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return provideringest.ErrInvalidCallback
	}
	return nil
}

func validTelnyxPhone(value string) bool {
	if len(value) < 9 || len(value) > 16 || value[0] != '+' || value[1] == '0' {
		return false
	}
	for _, character := range value[1:] {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func telnyxInboundAction(text string) string {
	normalized := strings.ToUpper(strings.TrimSpace(text))
	switch normalized {
	case "RET", "STOP", "IPTAL", "İPTAL", "CIKIS", "ÇIKIŞ":
		return normalized
	default:
		return "MESSAGE"
	}
}

var _ provideringest.CallbackDecoder = (*telnyxCallbackDecoder)(nil)
