package postgres

import (
	"context"
	"crypto/sha256"
	"time"

	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

type SubmitOutcomeInput struct {
	TenantID                    string
	AttemptID                   string
	Outcome                     string
	ProviderMessageIDRaw        *string
	ProviderMessageIDNormalized *string
	CanonicalError              *string
	RespondedAt                 time.Time
	RetryAt                     *time.Time
	ReconciliationAfter         *time.Time
	ReconciliationID            *string
	EventID                     string
}

type DeliveryInput struct {
	TenantID                    string
	EventID                     string
	ProviderID                  string
	ProviderMessageIDRaw        string
	ProviderMessageIDNormalized string
	CanonicalStatus             string
	ProviderOccurredAt          time.Time
	ReceivedAt                  time.Time
	EvidenceRef                 string
	OutboxID                    string
	OutboxPayload               []byte
}

type InboundInput struct {
	TenantID           string
	ID                 string
	ProviderID         string
	ProviderInboundID  string
	ShortCode          string
	SourceToken        [sha256.Size]byte
	EncryptedSourceRef string
	EncryptedBodyRef   string
	Action             string
	ReceivedAt         time.Time
	OutboxID           string
	OutboxPayload      []byte
}

type ProviderRepository struct {
	runner       scopedRunner
	deploymentID string
}

func NewProviderRepository(pool *platformpostgres.Pool, deploymentID string) (*ProviderRepository, error) {
	runner, err := newRunner(pool, deploymentID)
	if err != nil {
		return nil, err
	}
	return newProviderRepository(runner, deploymentID)
}

func newProviderRepository(runner scopedRunner, deploymentID string) (*ProviderRepository, error) {
	if runner == nil || !validUUID(deploymentID) {
		return nil, ErrInvalidConfig
	}
	return &ProviderRepository{runner: runner, deploymentID: deploymentID}, nil
}

func (repository *ProviderRepository) RecordSubmitOutcome(ctx context.Context, input SubmitOutcomeInput) (string, error) {
	if !validUUID(input.TenantID) || !validUUID(input.AttemptID) || !validUUID(input.EventID) || input.RespondedAt.IsZero() {
		return "", ErrInvalidScope
	}
	scope, err := tenantScope(ctx, repository.deploymentID, input.TenantID)
	if err != nil {
		return "", err
	}
	var decision string
	err = repository.runner.WithinTenant(ctx, scope, func(tx transaction) error {
		return tx.QueryRow(ctx, `
			SELECT messaging.record_submit_outcome($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		`, input.TenantID, input.AttemptID, input.Outcome, input.ProviderMessageIDRaw,
			input.ProviderMessageIDNormalized, input.CanonicalError, input.RespondedAt.UTC(),
			input.RetryAt, input.ReconciliationAfter, input.ReconciliationID, input.EventID).Scan(&decision)
	})
	if err != nil {
		return "", mapError(err)
	}
	if decision != "ACCEPTED" && decision != "REJECTED" && decision != "RETRY_PENDING" && decision != "AMBIGUOUS" && decision != "not_applied" {
		return "", ErrCorruptRecord
	}
	return decision, nil
}

func (repository *ProviderRepository) RecordDelivery(ctx context.Context, input DeliveryInput) (bool, error) {
	if !validDelivery(input) {
		return false, ErrInvalidScope
	}
	return repository.tenantBool(ctx, input.TenantID, `
		SELECT messaging.record_delivery($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
	`, input.TenantID, input.EventID, input.ProviderID, input.ProviderMessageIDRaw,
		input.ProviderMessageIDNormalized, input.CanonicalStatus, input.ProviderOccurredAt.UTC(),
		input.ReceivedAt.UTC(), input.EvidenceRef, input.OutboxID, input.OutboxPayload)
}

func (repository *ProviderRepository) RecordInbound(ctx context.Context, input InboundInput) (bool, error) {
	if !validInbound(input) {
		return false, ErrInvalidScope
	}
	return repository.tenantBool(ctx, input.TenantID, `
		SELECT messaging.record_inbound($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
	`, input.TenantID, input.ID, input.ProviderID, input.ProviderInboundID, input.ShortCode,
		input.SourceToken[:], input.EncryptedSourceRef, input.EncryptedBodyRef, input.Action,
		input.ReceivedAt.UTC(), input.OutboxID, input.OutboxPayload)
}

func (repository *ProviderRepository) tenantBool(ctx context.Context, tenantID, query string, args ...any) (bool, error) {
	scope, err := tenantScope(ctx, repository.deploymentID, tenantID)
	if err != nil {
		return false, err
	}
	var applied bool
	err = repository.runner.WithinTenant(ctx, scope, func(tx transaction) error {
		return tx.QueryRow(ctx, query, args...).Scan(&applied)
	})
	if err != nil {
		return false, mapError(err)
	}
	return applied, nil
}

func validDelivery(input DeliveryInput) bool {
	if !validUUID(input.TenantID) || !validUUID(input.EventID) || !validUUID(input.OutboxID) ||
		input.ProviderID == "" || input.ProviderMessageIDRaw == "" || input.ProviderMessageIDNormalized == "" ||
		input.ProviderOccurredAt.IsZero() || input.ReceivedAt.IsZero() || input.EvidenceRef == "" ||
		len(input.OutboxPayload) < 2 || len(input.OutboxPayload) > 1024*1024 {
		return false
	}
	switch input.CanonicalStatus {
	case "DELIVERED", "UNDELIVERED", "EXPIRED", "REJECTED_BY_PROVIDER":
		return true
	default:
		return false
	}
}

func validInbound(input InboundInput) bool {
	return validUUID(input.TenantID) && validUUID(input.ID) && validUUID(input.OutboxID) &&
		input.SourceToken != ([sha256.Size]byte{}) && input.ProviderID != "" && input.ProviderInboundID != "" &&
		input.ShortCode != "" && input.EncryptedSourceRef != "" && input.EncryptedBodyRef != "" &&
		(input.Action == "message" || input.Action == "ret") && !input.ReceivedAt.IsZero() &&
		len(input.OutboxPayload) >= 2 && len(input.OutboxPayload) <= 1024*1024
}
