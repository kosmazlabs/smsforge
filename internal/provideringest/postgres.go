package provideringest

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

type RequestScope struct {
	TenantID  string
	ActorID   string
	RequestID string
}

type requestScopeKey struct{}

func WithRequestScope(ctx context.Context, scope RequestScope) (context.Context, error) {
	if ctx == nil || !validUUID(scope.TenantID) || !validUUID(scope.ActorID) || !validUUID(scope.RequestID) {
		return nil, ErrInvalidCallback
	}
	return context.WithValue(ctx, requestScopeKey{}, scope), nil
}

type PostgresRepository struct {
	runner       tenantTxRunner
	deploymentID string
}

type queryRowTx interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

type tenantTxRunner interface {
	WithinSerializableTenantTx(context.Context, platformpostgres.Scope, func(queryRowTx) error) error
}

type postgresTenantTxRunner struct{ pool *platformpostgres.Pool }

func (runner postgresTenantTxRunner) WithinSerializableTenantTx(
	ctx context.Context,
	scope platformpostgres.Scope,
	operation func(queryRowTx) error,
) error {
	return runner.pool.WithinSerializableTenantTx(ctx, scope, func(tx pgx.Tx) error {
		return operation(tx)
	})
}

type SecureBlobInput struct {
	TenantID         string
	ID               string
	ProviderID       string
	ProviderEventKey string
	KeyRef           string
	Nonce            []byte
	Ciphertext       []byte
	CiphertextHash   [sha256.Size]byte
}

type SecureBlobObservation struct {
	Decision   string
	ObservedAt time.Time
}
type SecureBlobIdentity struct {
	TenantID         string
	ID               string
	ProviderID       string
	ProviderEventKey string
}

const (
	QuarantineReasonUnknownDLRStatus         = "UNKNOWN_DLR_STATUS"
	QuarantineReasonUnsupportedMODataCoding  = "UNSUPPORTED_MO_DATA_CODING"
	QuarantineReasonInvalidProviderSemantics = "INVALID_PROVIDER_SEMANTICS"
)

type QuarantineInput struct {
	TenantID         string
	ID               string
	ProviderID       string
	CallbackKind     string
	ProviderEventKey string
	BlobID           string
	ReasonCode       string
	ObservedAt       time.Time
	RequestHash      [sha256.Size]byte
	OutboxID         string
}

type QuarantineObservation struct {
	Decision      string
	ResourceID    string
	ObservedAt    time.Time
	QuarantinedAt time.Time
}

func (repository *PostgresRepository) StoreSecureBlob(ctx context.Context, input SecureBlobInput) (string, error) {
	if repository == nil || repository.runner == nil || !validSecureBlob(input) || ctx == nil {
		return "", ErrInvalidCallback
	}
	scope, ok := ctx.Value(requestScopeKey{}).(RequestScope)
	if !ok || scope.TenantID != input.TenantID || !validUUID(scope.ActorID) || !validUUID(scope.RequestID) {
		return "", ErrInvalidCallback
	}
	decision := ""
	err := repository.runner.WithinSerializableTenantTx(ctx, platformpostgres.Scope{
		DeploymentID: repository.deploymentID, TenantID: input.TenantID,
		ActorID: scope.ActorID, RequestID: scope.RequestID,
	}, func(tx queryRowTx) error {
		return tx.QueryRow(ctx, `SELECT messaging.store_provider_ingest_blob_v1($1,$2,$3,$4,$5,$6,$7,$8)`,
			input.TenantID, input.ID, input.ProviderID, input.ProviderEventKey, input.KeyRef,
			input.Nonce, input.Ciphertext, input.CiphertextHash[:]).Scan(&decision)
	})
	if err != nil {
		return "", mapPostgresError(err)
	}
	if decision != "stored" && decision != "replay" {
		return "", ErrUnavailable
	}
	return decision, nil
}

func validSecureBlob(input SecureBlobInput) bool {
	return validUUID(input.TenantID) && validUUID(input.ID) && safeOpaque(input.ProviderID, 128) &&
		safeOpaque(input.ProviderEventKey, 200) && secretReference(input.KeyRef) && len(input.Nonce) == 12 &&
		len(input.Ciphertext) >= 18 && len(input.Ciphertext) <= 256<<10 &&
		input.CiphertextHash != ([sha256.Size]byte{})
}

func (repository *PostgresRepository) StoreSecureBlobObserved(
	ctx context.Context,
	input SecureBlobInput,
) (SecureBlobObservation, error) {
	if repository == nil || repository.runner == nil || !validSecureBlob(input) || ctx == nil || ctx.Err() != nil {
		return SecureBlobObservation{}, ErrInvalidCallback
	}
	scope, ok := ctx.Value(requestScopeKey{}).(RequestScope)
	if !ok || scope.TenantID != input.TenantID || !validUUID(scope.ActorID) || !validUUID(scope.RequestID) {
		return SecureBlobObservation{}, ErrInvalidCallback
	}
	var observation SecureBlobObservation
	err := repository.runner.WithinSerializableTenantTx(ctx, platformpostgres.Scope{
		DeploymentID: repository.deploymentID, TenantID: input.TenantID,
		ActorID: scope.ActorID, RequestID: scope.RequestID,
	}, func(tx queryRowTx) error {
		return tx.QueryRow(ctx, `
			SELECT decision, observed_at
			  FROM messaging.store_provider_ingest_blob_v2($1,$2,$3,$4,$5,$6,$7,$8)
		`, input.TenantID, input.ID, input.ProviderID, input.ProviderEventKey, input.KeyRef,
			input.Nonce, input.Ciphertext, input.CiphertextHash[:]).Scan(
			&observation.Decision, &observation.ObservedAt,
		)
	})
	if err != nil {
		return SecureBlobObservation{}, mapPostgresError(err)
	}
	if (observation.Decision != "stored" && observation.Decision != "replay") || observation.ObservedAt.IsZero() {
		return SecureBlobObservation{}, ErrUnavailable
	}
	observation.ObservedAt = observation.ObservedAt.UTC()
	return observation, nil
}

func (repository *PostgresRepository) LookupSecureBlobObservation(
	ctx context.Context,
	identity SecureBlobIdentity,
) (SecureBlobObservation, bool, error) {
	if repository == nil || repository.runner == nil || ctx == nil || ctx.Err() != nil ||
		!validUUID(identity.TenantID) || !validUUID(identity.ID) ||
		!safeProviderMessageID(identity.ProviderID) || !safeOpaque(identity.ProviderEventKey, 200) {
		return SecureBlobObservation{}, false, ErrInvalidCallback
	}
	scope, ok := ctx.Value(requestScopeKey{}).(RequestScope)
	if !ok || scope.TenantID != identity.TenantID || !validUUID(scope.ActorID) || !validUUID(scope.RequestID) {
		return SecureBlobObservation{}, false, ErrInvalidCallback
	}
	var observation SecureBlobObservation
	err := repository.runner.WithinSerializableTenantTx(ctx, platformpostgres.Scope{
		DeploymentID: repository.deploymentID, TenantID: identity.TenantID,
		ActorID: scope.ActorID, RequestID: scope.RequestID,
	}, func(tx queryRowTx) error {
		return tx.QueryRow(ctx, `
			SELECT decision, observed_at
			  FROM messaging.lookup_provider_ingest_blob_observation_v1($1,$2,$3,$4)
		`, identity.TenantID, identity.ID, identity.ProviderID, identity.ProviderEventKey).Scan(
			&observation.Decision, &observation.ObservedAt,
		)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return SecureBlobObservation{}, false, nil
	}
	if err != nil {
		return SecureBlobObservation{}, false, mapPostgresError(err)
	}
	if observation.Decision != "replay" || observation.ObservedAt.IsZero() {
		return SecureBlobObservation{}, false, ErrUnavailable
	}
	observation.ObservedAt = observation.ObservedAt.UTC()
	return observation, true, nil
}

// StoreQuarantine atomically binds a canonical semantic failure to the exact
// encrypted ingest blob and a PII-free durable outbox notification. It is a
// standalone PostgresRepository capability so the base provider-ingest
// Repository contract and its unrelated test doubles remain unchanged.
func (repository *PostgresRepository) StoreQuarantine(
	ctx context.Context,
	input QuarantineInput,
) (QuarantineObservation, error) {
	if repository == nil || repository.runner == nil || ctx == nil || ctx.Err() != nil ||
		!validQuarantineInput(input) {
		return QuarantineObservation{}, ErrInvalidCallback
	}
	scope, ok := ctx.Value(requestScopeKey{}).(RequestScope)
	if !ok || scope.TenantID != input.TenantID || !validUUID(scope.ActorID) || !validUUID(scope.RequestID) {
		return QuarantineObservation{}, ErrInvalidCallback
	}

	var observation QuarantineObservation
	err := repository.runner.WithinSerializableTenantTx(ctx, platformpostgres.Scope{
		DeploymentID: repository.deploymentID, TenantID: input.TenantID,
		ActorID: scope.ActorID, RequestID: scope.RequestID,
	}, func(tx queryRowTx) error {
		return tx.QueryRow(ctx, `
			SELECT decision, resource_id, observed_at, quarantined_at
			  FROM messaging.store_provider_ingest_quarantine_v1(
			       $1,$2,$3,$4,$5,$6,$7,$8,$9,$10
			  )
		`, input.TenantID, input.ID, input.ProviderID, input.CallbackKind,
			input.ProviderEventKey, input.BlobID, input.ReasonCode, input.ObservedAt.UTC(),
			input.RequestHash[:], input.OutboxID).Scan(
			&observation.Decision, &observation.ResourceID,
			&observation.ObservedAt, &observation.QuarantinedAt,
		)
	})
	if err != nil {
		return QuarantineObservation{}, mapPostgresError(err)
	}
	if (observation.Decision != "stored" && observation.Decision != "replay") ||
		observation.ResourceID != input.ID || observation.ObservedAt.IsZero() ||
		!observation.ObservedAt.Equal(input.ObservedAt) || observation.QuarantinedAt.IsZero() ||
		observation.QuarantinedAt.Before(observation.ObservedAt) {
		return QuarantineObservation{}, ErrUnavailable
	}
	observation.ObservedAt = observation.ObservedAt.UTC()
	observation.QuarantinedAt = observation.QuarantinedAt.UTC()
	return observation, nil
}

func validQuarantineInput(input QuarantineInput) bool {
	if !validUUID(input.TenantID) || !validUUID(input.ID) || !validUUID(input.BlobID) ||
		!validUUID(input.OutboxID) || input.ID == input.BlobID || input.ID == input.OutboxID ||
		input.BlobID == input.OutboxID || !safeProviderMessageID(input.ProviderID) ||
		!safeOpaque(input.ProviderEventKey, 200) || input.ObservedAt.IsZero() ||
		input.RequestHash == ([sha256.Size]byte{}) {
		return false
	}
	switch input.ReasonCode {
	case QuarantineReasonUnknownDLRStatus:
		return input.CallbackKind == "delivery"
	case QuarantineReasonUnsupportedMODataCoding:
		return input.CallbackKind == "inbound"
	case QuarantineReasonInvalidProviderSemantics:
		return input.CallbackKind == "delivery" || input.CallbackKind == "inbound"
	default:
		return false
	}
}

func (repository *PostgresRepository) ProviderMessageBindingExists(
	ctx context.Context,
	tenantID, providerID, normalizedID string,
) (bool, error) {
	if repository == nil || repository.runner == nil || ctx == nil || ctx.Err() != nil || !validUUID(tenantID) ||
		!safeProviderMessageID(providerID) || !safeProviderMessageID(normalizedID) {
		return false, ErrInvalidCallback
	}
	scope, ok := ctx.Value(requestScopeKey{}).(RequestScope)
	if !ok || scope.TenantID != tenantID || !validUUID(scope.ActorID) || !validUUID(scope.RequestID) {
		return false, ErrInvalidCallback
	}
	found := false
	err := repository.runner.WithinSerializableTenantTx(ctx, platformpostgres.Scope{
		DeploymentID: repository.deploymentID, TenantID: tenantID,
		ActorID: scope.ActorID, RequestID: scope.RequestID,
	}, func(tx queryRowTx) error {
		return tx.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1
				  FROM messaging.provider_message_ids AS binding
				 WHERE binding.deployment_id = $1
				   AND binding.tenant_id = $2
				   AND binding.provider_id = $3
				   AND binding.normalized_id = $4
			)
		`, repository.deploymentID, tenantID, providerID, normalizedID).Scan(&found)
	})
	if err != nil {
		return false, mapPostgresError(err)
	}
	return found, nil
}
func NewPostgresRepository(pool *platformpostgres.Pool, deploymentID string) (*PostgresRepository, error) {
	if pool == nil || !validUUID(deploymentID) {
		return nil, ErrInvalidConfig
	}
	return &PostgresRepository{runner: postgresTenantTxRunner{pool: pool}, deploymentID: deploymentID}, nil
}

func (repository *PostgresRepository) ApplyDelivery(ctx context.Context, command DeliveryCommand) (ApplyResult, error) {
	if repository == nil || !validDeliveryCommand(command) {
		return ApplyResult{}, ErrInvalidCallback
	}
	return repository.apply(ctx, command.TenantID, func(tx queryRowTx) (ApplyResult, error) {
		var result ApplyResult
		err := tx.QueryRow(ctx, `
			SELECT outcome, resource_id
			  FROM messaging.apply_provider_delivery_v1(
			       $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13
			  )
		`, command.TenantID, command.EventID, command.ProviderEventID, command.ProviderID,
			command.ProviderMessageIDRaw, command.ProviderMessageIDNormalized, command.ProviderMessageToken,
			command.CanonicalStatus, command.ProviderOccurredAt.UTC(), command.ReceivedAt.UTC(),
			command.EvidenceRef, command.RequestHash[:], command.DeliveryOutboxID).Scan(&result.Outcome, &result.ResourceID)
		return result, err
	})
}

func (repository *PostgresRepository) ApplyInbound(ctx context.Context, command InboundCommand) (ApplyResult, error) {
	if repository == nil || !validInboundCommand(command) {
		return ApplyResult{}, ErrInvalidCallback
	}
	return repository.apply(ctx, command.TenantID, func(tx queryRowTx) (ApplyResult, error) {
		var result ApplyResult
		err := tx.QueryRow(ctx, `
			SELECT outcome, resource_id
			  FROM messaging.apply_provider_inbound_v1(
			       $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13
			  )
		`, command.TenantID, command.ID, command.ProviderID, command.ProviderInboundID,
			command.ShortCode, command.ShortCodeID, command.SourceToken[:], command.EncryptedSourceRef,
			command.EncryptedBodyRef, command.Action, command.ReceivedAt.UTC(), command.RequestHash[:],
			command.InboundOutboxID).Scan(&result.Outcome, &result.ResourceID)
		return result, err
	})
}

func (repository *PostgresRepository) apply(
	ctx context.Context,
	tenantID string,
	operation func(queryRowTx) (ApplyResult, error),
) (ApplyResult, error) {
	if repository == nil || repository.runner == nil || ctx == nil || operation == nil {
		return ApplyResult{}, ErrUnavailable
	}
	scope, ok := ctx.Value(requestScopeKey{}).(RequestScope)
	if !ok || scope.TenantID != tenantID || !validUUID(scope.ActorID) || !validUUID(scope.RequestID) {
		return ApplyResult{}, ErrInvalidCallback
	}
	var result ApplyResult
	err := repository.runner.WithinSerializableTenantTx(ctx, platformpostgres.Scope{
		DeploymentID: repository.deploymentID, TenantID: tenantID,
		ActorID: scope.ActorID, RequestID: scope.RequestID,
	}, func(tx queryRowTx) error {
		var operationErr error
		result, operationErr = operation(tx)
		return operationErr
	})
	if err != nil {
		return ApplyResult{}, mapPostgresError(err)
	}
	if !validUUID(result.ResourceID) || (result.Outcome != OutcomeApplied && result.Outcome != OutcomeReplay &&
		result.Outcome != OutcomeStale && result.Outcome != OutcomeUnmatched) {
		return ApplyResult{}, ErrUnavailable
	}
	return result, nil
}

func mapPostgresError(err error) error {
	if err == nil || errors.Is(err, ErrInvalidCallback) || errors.Is(err, ErrConflict) {
		return err
	}
	var databaseError *pgconn.PgError
	if errors.As(err, &databaseError) && (databaseError.Code == "23505" || databaseError.Code == "23514") {
		return ErrConflict
	}
	return ErrUnavailable
}

func validDeliveryCommand(command DeliveryCommand) bool {
	if !validUUID(command.TenantID) || !validUUID(command.EventID) || !validUUID(command.DeliveryOutboxID) ||
		!safeOpaque(command.ProviderEventID, 200) || !safeOpaque(command.ProviderID, 128) ||
		!safeOpaque(command.ProviderMessageIDRaw, 128) || !safeProviderMessageID(command.ProviderMessageIDNormalized) ||
		len(command.ProviderMessageToken) != 64 || command.RequestHash == ([32]byte{}) ||
		command.ProviderOccurredAt.IsZero() || command.ReceivedAt.IsZero() || !evidenceReference(command.EvidenceRef) {
		return false
	}
	switch command.CanonicalStatus {
	case "DELIVERED", "UNDELIVERED", "EXPIRED", "REJECTED_BY_PROVIDER":
		return true
	default:
		return false
	}
}

func validInboundCommand(command InboundCommand) bool {
	return validUUID(command.TenantID) && validUUID(command.ID) && validUUID(command.ShortCodeID) &&
		validUUID(command.InboundOutboxID) && safeOpaque(command.ProviderID, 128) &&
		safeOpaque(command.ProviderInboundID, 128) && validShortCode(command.ShortCode) &&
		command.SourceToken != ([32]byte{}) && encryptedReference(command.EncryptedSourceRef) &&
		encryptedReference(command.EncryptedBodyRef) && (command.Action == "message" || command.Action == "ret") &&
		!command.ReceivedAt.IsZero() && command.RequestHash != ([32]byte{})
}

func safeProviderMessageID(value string) bool {
	if value == "" || len(value) > 128 || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if !((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || character == '.' || character == '_' || character == ':' || character == '-') {
			return false
		}
	}
	return true
}

var _ Repository = (*PostgresRepository)(nil)
