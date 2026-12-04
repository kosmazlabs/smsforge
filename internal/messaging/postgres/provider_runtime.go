package postgres

import (
	"context"
	"strings"

	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const maximumProviderCiphertext = 256 << 10

type ProviderPayloadQuery struct {
	TenantID                string
	AttemptID               string
	MessageID               string
	ProviderID              string
	EncryptedDestinationRef string
	EncryptedBodyRef        string
}

type ProviderPayloadMaterial struct {
	Format     string
	KeyRef     string
	Nonce      []byte
	Ciphertext []byte
}

type ProviderPartInput struct {
	TenantID                    string
	AttemptID                   string
	MessageID                   string
	ProviderID                  string
	PartNumber                  uint32
	TotalParts                  uint32
	ProviderMessageIDRaw        string
	ProviderMessageIDNormalized string
}

type ProviderRuntimeRepository struct {
	runner       scopedRunner
	deploymentID string
}

func NewProviderRuntimeRepository(pool *platformpostgres.Pool, deploymentID string) (*ProviderRuntimeRepository, error) {
	runner, err := newRunner(pool, deploymentID)
	if err != nil {
		return nil, err
	}
	return newProviderRuntimeRepository(runner, deploymentID)
}

func newProviderRuntimeRepository(runner scopedRunner, deploymentID string) (*ProviderRuntimeRepository, error) {
	if runner == nil || !validUUID(deploymentID) {
		return nil, ErrInvalidConfig
	}
	return &ProviderRuntimeRepository{runner: runner, deploymentID: deploymentID}, nil
}

func (repository *ProviderRuntimeRepository) ResolveProviderPayload(ctx context.Context, query ProviderPayloadQuery) (ProviderPayloadMaterial, error) {
	if repository == nil || !validProviderPayloadQuery(query) {
		return ProviderPayloadMaterial{}, ErrInvalidScope
	}
	scope, err := tenantScope(ctx, repository.deploymentID, query.TenantID)
	if err != nil {
		return ProviderPayloadMaterial{}, err
	}
	var material ProviderPayloadMaterial
	err = repository.runner.WithinTenant(ctx, scope, func(tx transaction) error {
		return tx.QueryRow(ctx, `
			SELECT payload_format,key_ref,nonce,ciphertext
			  FROM messaging.resolve_provider_payload_v1($1,$2,$3,$4,$5,$6)
		`, query.TenantID, query.AttemptID, query.MessageID, query.ProviderID,
			query.EncryptedDestinationRef, query.EncryptedBodyRef).Scan(
			&material.Format, &material.KeyRef, &material.Nonce, &material.Ciphertext)
	})
	if err != nil {
		zeroProviderMaterial(&material)
		return ProviderPayloadMaterial{}, mapError(err)
	}
	if (material.Format != "telnyx_rest_v1" && material.Format != "smpp_v1") ||
		!validProviderSecretRef(material.KeyRef) || len(material.Nonce) != 12 ||
		len(material.Ciphertext) < 18 || len(material.Ciphertext) > maximumProviderCiphertext {
		zeroProviderMaterial(&material)
		return ProviderPayloadMaterial{}, ErrCorruptRecord
	}
	return material, nil
}

func (repository *ProviderRuntimeRepository) RecordProviderPart(ctx context.Context, input ProviderPartInput) error {
	if repository == nil || !validProviderPartInput(input) {
		return ErrInvalidScope
	}
	scope, err := tenantScope(ctx, repository.deploymentID, input.TenantID)
	if err != nil {
		return err
	}
	var decision string
	err = repository.runner.WithinTenant(ctx, scope, func(tx transaction) error {
		return tx.QueryRow(ctx, `
			SELECT messaging.record_provider_part_v1($1,$2,$3,$4,$5,$6,$7,$8)
		`, input.TenantID, input.AttemptID, input.MessageID, input.ProviderID,
			input.PartNumber, input.TotalParts, input.ProviderMessageIDRaw,
			input.ProviderMessageIDNormalized).Scan(&decision)
	})
	if err != nil {
		return mapError(err)
	}
	if decision != "recorded" && decision != "replay" {
		return ErrCorruptRecord
	}
	return nil
}

func validProviderPayloadQuery(query ProviderPayloadQuery) bool {
	return validUUID(query.TenantID) && validUUID(query.AttemptID) && validUUID(query.MessageID) &&
		validProviderOpaque(query.ProviderID, 128) && validEncryptedProviderRef(query.EncryptedDestinationRef) &&
		validEncryptedProviderRef(query.EncryptedBodyRef)
}

func validProviderPartInput(input ProviderPartInput) bool {
	return validUUID(input.TenantID) && validUUID(input.AttemptID) && validUUID(input.MessageID) &&
		validProviderOpaque(input.ProviderID, 128) && input.TotalParts >= 2 && input.TotalParts <= 255 &&
		input.PartNumber >= 1 && input.PartNumber <= input.TotalParts &&
		validProviderOpaque(input.ProviderMessageIDRaw, 128) && validProviderOpaque(input.ProviderMessageIDNormalized, 128)
}

func validProviderOpaque(value string, maximum int) bool {
	if value == "" || len(value) > maximum || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if !((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("._:-", character)) {
			return false
		}
	}
	return true
}

func validEncryptedProviderRef(value string) bool {
	if len(value) < 9 || len(value) > 512 || strings.ContainsAny(value, "\x00\r\n\t ") {
		return false
	}
	return strings.HasPrefix(value, "enc://") || strings.HasPrefix(value, "vault://")
}

func validProviderSecretRef(value string) bool {
	if len(value) < 9 || len(value) > 512 || strings.ContainsAny(value, "\x00\r\n\t *?") {
		return false
	}
	return strings.HasPrefix(value, "vault://") || strings.HasPrefix(value, "kms://")
}

func zeroProviderMaterial(material *ProviderPayloadMaterial) {
	if material == nil {
		return
	}
	for index := range material.Nonce {
		material.Nonce[index] = 0
	}
	for index := range material.Ciphertext {
		material.Ciphertext[index] = 0
	}
	material.Nonce, material.Ciphertext = nil, nil
}
