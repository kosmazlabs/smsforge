package providergateway

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"unicode/utf8"

	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
	"github.com/kosmazlabs/smsforge/internal/messaging/pipeline"
	messagingpostgres "github.com/kosmazlabs/smsforge/internal/messaging/postgres"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
)

const protectedPayloadFormat = "message_source_v1"

type protectedPayloadSourceStore interface {
	ResolveProtectedPayload(context.Context, messagingpostgres.ProtectedPayloadQuery) (messagingpostgres.ProtectedPayloadSource, error)
}

type RoutingPayloadWriterConfig struct {
	Mode         string
	DeploymentID string
	ProviderID   string
	KeyRef       string
	ConcatMode   provider.ConcatMode
}

type RoutingPayloadProtection struct {
	deploymentID string
	keyRef       string
	credentials  CredentialBackend
}

type RoutingPayloadWriter struct {
	config      RoutingPayloadWriterConfig
	store       protectedPayloadSourceStore
	credentials CredentialBackend
}

type protectedSourceEnvelope struct {
	Version     int    `json:"version"`
	Destination []byte `json:"destination"`
	Body        []byte `json:"body"`
}

func NewRoutingPayloadProtection(ctx context.Context, deploymentID, keyRef string, credentials CredentialBackend) (*RoutingPayloadProtection, error) {
	if ctx == nil || ctx.Err() != nil || !validUUID(deploymentID) || !approvedSecretReference(keyRef) || credentials == nil {
		return nil, ErrProviderPayloadMaterial
	}
	key, err := readPayloadKey(ctx, credentials, keyRef)
	zero(key)
	if err != nil {
		return nil, ErrProviderPayloadMaterial
	}
	return &RoutingPayloadProtection{deploymentID: deploymentID, keyRef: keyRef, credentials: credentials}, nil
}

func (protection *RoutingPayloadProtection) Protect(context.Context, worker.Identity, string, string) (worker.ProtectedPayload, error) {
	return worker.ProtectedPayload{}, ErrProviderPayloadMaterial
}

func (protection *RoutingPayloadProtection) ProtectMessage(ctx context.Context, identity worker.Identity, messageID, destination, body string) (worker.ProtectedPayload, error) {
	if protection == nil || protection.credentials == nil || ctx == nil || ctx.Err() != nil ||
		identity.DeploymentID != protection.deploymentID || !validUUID(identity.TenantID) ||
		!validUUID(identity.PrincipalID) || !validUUID(identity.RequestID) || !validUUID(messageID) ||
		!validDestination(destination) || body == "" || len(body) > 64<<10 || !utf8.ValidString(body) {
		return worker.ProtectedPayload{}, ErrProviderPayloadMaterial
	}
	key, err := readPayloadKey(ctx, protection.credentials, protection.keyRef)
	if err != nil {
		return worker.ProtectedPayload{}, ErrProviderPayloadMaterial
	}
	defer zero(key)
	destinationBytes, bodyBytes := []byte(destination), []byte(body)
	defer zero(destinationBytes)
	defer zero(bodyBytes)
	destinationToken := routingMAC(key, "destination-token", identity.TenantID, destinationBytes)
	destinationRefHash := routingMAC(key, "destination-ref", protection.deploymentID+"\x00"+identity.TenantID+"\x00"+messageID, destinationBytes)
	bodyRefHash := routingMAC(key, "body-ref", protection.deploymentID+"\x00"+identity.TenantID+"\x00"+messageID, bodyBytes)
	destinationRef := "enc://message/destination/" + hex.EncodeToString(destinationRefHash[:])
	bodyRef := "enc://message/body/" + hex.EncodeToString(bodyRefHash[:])
	plaintext, err := json.Marshal(protectedSourceEnvelope{Version: 1, Destination: destinationBytes, Body: bodyBytes})
	if err != nil {
		return worker.ProtectedPayload{}, ErrProviderPayloadMaterial
	}
	defer zero(plaintext)
	aad := protectedPayloadAAD(protection.deploymentID, identity.TenantID, messageID,
		protection.keyRef, destinationRef, bodyRef)
	nonce, ciphertext, err := sealRoutingMaterial(key, aad, plaintext)
	zero(aad)
	if err != nil {
		return worker.ProtectedPayload{}, ErrProviderPayloadMaterial
	}
	hash := sha256.Sum256(ciphertext)
	return worker.ProtectedPayload{
		DestinationToken: destinationToken, EncryptedDestinationRef: destinationRef, EncryptedBodyRef: bodyRef,
		Material: &worker.ProtectedPayloadMaterial{
			Format: protectedPayloadFormat, KeyRef: protection.keyRef,
			Nonce: nonce, Ciphertext: ciphertext, CiphertextHash: hash,
		},
	}, nil
}

func NewRoutingPayloadWriter(ctx context.Context, config RoutingPayloadWriterConfig, store protectedPayloadSourceStore, credentials CredentialBackend) (*RoutingPayloadWriter, error) {
	if ctx == nil || ctx.Err() != nil ||
		(config.Mode != ModeTelnyxREST && config.Mode != ModeTelnyxSMPP && config.Mode != ModeGenericSMPP) ||
		!validUUID(config.DeploymentID) || !safeIdentifier(config.ProviderID, 128) ||
		!approvedSecretReference(config.KeyRef) || store == nil || credentials == nil ||
		(config.Mode != ModeTelnyxREST && config.ConcatMode != provider.ConcatUDH &&
			config.ConcatMode != provider.ConcatSARTLV && config.ConcatMode != provider.ConcatProviderManaged) {
		return nil, ErrProviderPayloadMaterial
	}
	key, err := readPayloadKey(ctx, credentials, config.KeyRef)
	zero(key)
	if err != nil {
		return nil, ErrProviderPayloadMaterial
	}
	return &RoutingPayloadWriter{config: config, store: store, credentials: credentials}, nil
}

func (writer *RoutingPayloadWriter) Prepare(ctx context.Context, request pipeline.ProviderPayloadRequest) (pipeline.ProviderPayloadMaterial, error) {
	if writer == nil || writer.store == nil || writer.credentials == nil || ctx == nil || ctx.Err() != nil ||
		request.ProviderID != writer.config.ProviderID || !validUUID(request.Scope.TenantID) ||
		!validUUID(request.Scope.ActorID) || !validUUID(request.Scope.RequestID) || !validUUID(request.MessageID) ||
		!validEncryptedProviderRefValue(request.EncryptedDestinationRef) || !validEncryptedProviderRefValue(request.EncryptedBodyRef) {
		return pipeline.ProviderPayloadMaterial{}, ErrProviderPayloadMaterial
	}
	source, err := writer.store.ResolveProtectedPayload(ctx, messagingpostgres.ProtectedPayloadQuery{
		Scope: request.Scope, MessageID: request.MessageID, ProviderID: request.ProviderID,
		EncryptedDestinationRef: request.EncryptedDestinationRef, EncryptedBodyRef: request.EncryptedBodyRef,
	})
	if err != nil {
		return pipeline.ProviderPayloadMaterial{}, ErrProviderPayloadMaterial
	}
	defer zeroRoutingSource(&source)
	plaintext, err := writer.openSource(ctx, request, source)
	if err != nil {
		return pipeline.ProviderPayloadMaterial{}, ErrProviderPayloadMaterial
	}
	defer zero(plaintext)
	var protected protectedSourceEnvelope
	if decodeProviderPayload(plaintext, &protected) != nil || protected.Version != 1 ||
		!validDestinationBytes(protected.Destination) || len(protected.Body) < 1 ||
		len(protected.Body) > 64<<10 || !utf8.Valid(protected.Body) {
		zero(protected.Destination)
		zero(protected.Body)
		return pipeline.ProviderPayloadMaterial{}, ErrProviderPayloadMaterial
	}
	defer zero(protected.Destination)
	defer zero(protected.Body)

	format := "smpp_v1"
	var providerPlaintext []byte
	if writer.config.Mode == ModeTelnyxREST {
		format = "telnyx_rest_v1"
		providerPlaintext, err = json.Marshal(struct {
			Version int    `json:"version"`
			To      string `json:"to"`
			From    string `json:"from"`
			Text    string `json:"text"`
		}{1, string(protected.Destination), source.SourceAddress, string(protected.Body)})
	} else {
		providerPlaintext, err = marshalSMPPRoutingPayload(writer.config, request.MessageID, source, protected.Destination, protected.Body)
	}
	if err != nil || len(providerPlaintext) < 2 || len(providerPlaintext) > 256<<10 {
		zero(providerPlaintext)
		return pipeline.ProviderPayloadMaterial{}, ErrProviderPayloadMaterial
	}
	defer zero(providerPlaintext)
	key, err := readPayloadKey(ctx, writer.credentials, writer.config.KeyRef)
	if err != nil {
		return pipeline.ProviderPayloadMaterial{}, ErrProviderPayloadMaterial
	}
	defer zero(key)
	aad := providerPayloadAAD(writer.config.DeploymentID, request.Scope.TenantID, request.MessageID,
		request.ProviderID, format, writer.config.KeyRef,
		request.EncryptedDestinationRef, request.EncryptedBodyRef)
	nonce, ciphertext, err := sealRoutingMaterial(key, aad, providerPlaintext)
	zero(aad)
	if err != nil {
		return pipeline.ProviderPayloadMaterial{}, ErrProviderPayloadMaterial
	}
	return pipeline.ProviderPayloadMaterial{
		ProviderID: request.ProviderID, EncryptedDestinationRef: request.EncryptedDestinationRef,
		EncryptedBodyRef: request.EncryptedBodyRef, Format: format, KeyRef: writer.config.KeyRef,
		Nonce: nonce, Ciphertext: ciphertext, CiphertextHash: sha256.Sum256(ciphertext),
	}, nil
}

func (writer *RoutingPayloadWriter) openSource(ctx context.Context, request pipeline.ProviderPayloadRequest, source messagingpostgres.ProtectedPayloadSource) ([]byte, error) {
	if source.Format != protectedPayloadFormat || !approvedSecretReference(source.KeyRef) || len(source.Nonce) != 12 {
		return nil, ErrProviderPayloadMaterial
	}
	key, err := readPayloadKey(ctx, writer.credentials, source.KeyRef)
	if err != nil {
		return nil, ErrProviderPayloadMaterial
	}
	defer zero(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrProviderPayloadMaterial
	}
	aead, err := cipher.NewGCM(block)
	if err != nil || len(source.Nonce) != aead.NonceSize() {
		return nil, ErrProviderPayloadMaterial
	}
	aad := protectedPayloadAAD(writer.config.DeploymentID, request.Scope.TenantID, request.MessageID,
		source.KeyRef, request.EncryptedDestinationRef, request.EncryptedBodyRef)
	plaintext, err := aead.Open(nil, source.Nonce, source.Ciphertext, aad)
	zero(aad)
	if err != nil || len(plaintext) < 2 || len(plaintext) > 256<<10 {
		zero(plaintext)
		return nil, ErrProviderPayloadMaterial
	}
	return plaintext, nil
}

func protectedPayloadAAD(deploymentID, tenantID, messageID, keyRef, destinationRef, bodyRef string) []byte {
	return providerPayloadAAD(deploymentID, tenantID, messageID, protectedPayloadFormat,
		keyRef, destinationRef, bodyRef)
}

func sealRoutingMaterial(key, aad, plaintext []byte) ([]byte, []byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, ErrProviderPayloadMaterial
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, ErrProviderPayloadMaterial
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("sms-platform/routing-material-nonce/v1\x00"))
	_, _ = mac.Write(aad)
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write(plaintext)
	sum := mac.Sum(nil)
	nonce := append([]byte(nil), sum[:aead.NonceSize()]...)
	zero(sum)
	return nonce, aead.Seal(nil, nonce, plaintext, aad), nil
}

func routingMAC(key []byte, purpose, scope string, plaintext []byte) [sha256.Size]byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("sms-platform/routing-material/v1\x00"))
	_, _ = mac.Write([]byte(purpose))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(scope))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write(plaintext)
	var result [sha256.Size]byte
	copy(result[:], mac.Sum(nil))
	return result
}

func validDestination(value string) bool { return validDestinationBytes([]byte(value)) }

func validDestinationBytes(value []byte) bool {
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

func validEncryptedProviderRefValue(value string) bool {
	if len(value) < 9 || len(value) > 512 {
		return false
	}
	for _, character := range value {
		if character <= 0x20 || character == 0x7f {
			return false
		}
	}
	return len(value) > 6 && (value[:6] == "enc://" || len(value) > 8 && value[:8] == "vault://")
}

func zeroRoutingSource(source *messagingpostgres.ProtectedPayloadSource) {
	if source == nil {
		return
	}
	zero(source.Nonce)
	zero(source.Ciphertext)
}

var _ worker.ProtectionPort = (*RoutingPayloadProtection)(nil)
var _ worker.MessageProtectionPort = (*RoutingPayloadProtection)(nil)
var _ pipeline.ProviderPayloadWriter = (*RoutingPayloadWriter)(nil)
