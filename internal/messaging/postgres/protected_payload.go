package postgres

import (
	"context"
	"strings"

	"github.com/kosmazlabs/smsforge/internal/messaging/pipeline"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

type ProtectedPayloadQuery struct {
	Scope                   pipeline.Scope
	MessageID               string
	ProviderID              string
	EncryptedDestinationRef string
	EncryptedBodyRef        string
}

type ProtectedPayloadSource struct {
	Format        string
	KeyRef        string
	Nonce         []byte
	Ciphertext    []byte
	SourceAddress string
	Encoding      string
	EncodedUnits  uint32
	Segments      uint32
}

type ProtectedPayloadRepository struct {
	runner       scopedRunner
	deploymentID string
}

func NewProtectedPayloadRepository(pool *platformpostgres.Pool, deploymentID string) (*ProtectedPayloadRepository, error) {
	runner, err := newRunner(pool, deploymentID)
	if err != nil {
		return nil, err
	}
	if !validUUID(deploymentID) {
		return nil, ErrInvalidConfig
	}
	return &ProtectedPayloadRepository{runner: runner, deploymentID: deploymentID}, nil
}

func (repository *ProtectedPayloadRepository) ResolveProtectedPayload(ctx context.Context, query ProtectedPayloadQuery) (ProtectedPayloadSource, error) {
	if repository == nil || repository.runner == nil || !validUUID(repository.deploymentID) ||
		!validUUID(query.Scope.TenantID) || !validUUID(query.Scope.ActorID) || !validUUID(query.Scope.RequestID) ||
		!validUUID(query.MessageID) || !validProviderOpaque(query.ProviderID, 128) ||
		!validEncryptedProviderRef(query.EncryptedDestinationRef) || !validEncryptedProviderRef(query.EncryptedBodyRef) {
		return ProtectedPayloadSource{}, ErrInvalidScope
	}
	scope := platformpostgres.Scope{
		DeploymentID: repository.deploymentID, TenantID: query.Scope.TenantID,
		ActorID: query.Scope.ActorID, RequestID: query.Scope.RequestID,
	}
	var source ProtectedPayloadSource
	err := repository.runner.WithinTenant(ctx, scope, func(tx transaction) error {
		return tx.QueryRow(ctx, `
			SELECT payload_format,key_ref,nonce,ciphertext,source_address,encoding,encoded_units,segments
			  FROM messaging.resolve_protected_payload_v1($1,$2,$3,$4,$5,$6)
		`, query.Scope.TenantID, query.MessageID, query.ProviderID,
			query.EncryptedDestinationRef, query.EncryptedBodyRef, query.Scope.ActorID).Scan(
			&source.Format, &source.KeyRef, &source.Nonce, &source.Ciphertext,
			&source.SourceAddress, &source.Encoding, &source.EncodedUnits, &source.Segments)
	})
	if err != nil {
		zeroProtectedSource(&source)
		return ProtectedPayloadSource{}, mapPipelineError(err)
	}
	if source.Format != "message_source_v1" || !validProviderSecretRef(source.KeyRef) ||
		len(source.Nonce) != 12 || len(source.Ciphertext) < 18 || len(source.Ciphertext) > maximumProviderCiphertext ||
		!validSourceAddress(source.SourceAddress) ||
		(source.Encoding != "gsm7" && source.Encoding != "gsm7_tr_nli" && source.Encoding != "ucs2") ||
		source.EncodedUnits == 0 || source.Segments == 0 || source.Segments > 255 {
		zeroProtectedSource(&source)
		return ProtectedPayloadSource{}, ErrCorruptRecord
	}
	return source, nil
}

func validSourceAddress(value string) bool {
	if len(value) < 3 || len(value) > 11 || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if !((character >= 'A' && character <= 'Z') || (character >= '0' && character <= '9')) {
			return false
		}
	}
	return true
}

func zeroProtectedSource(source *ProtectedPayloadSource) {
	if source == nil {
		return
	}
	for index := range source.Nonce {
		source.Nonce[index] = 0
	}
	for index := range source.Ciphertext {
		source.Ciphertext[index] = 0
	}
}
