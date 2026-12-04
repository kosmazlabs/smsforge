package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	messageinbox "github.com/kosmazlabs/smsforge/internal/messaging/inbox"
	"github.com/kosmazlabs/smsforge/internal/messaging/pipeline"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

type PipelineRepository struct {
	runner       scopedRunner
	deploymentID string
	inbox        *InboxRepository
}

func NewPipelineRepository(pool *platformpostgres.Pool, deploymentID string) (*PipelineRepository, error) {
	runner, err := newRunner(pool, deploymentID)
	if err != nil {
		return nil, err
	}
	inbox, err := newInboxRepository(runner, deploymentID)
	if err != nil {
		return nil, err
	}
	return newPipelineRepository(runner, inbox, deploymentID)
}

func newPipelineRepository(runner scopedRunner, inbox *InboxRepository, deploymentID string) (*PipelineRepository, error) {
	if runner == nil || inbox == nil || !validUUID(deploymentID) {
		return nil, ErrInvalidConfig
	}
	return &PipelineRepository{runner: runner, inbox: inbox, deploymentID: deploymentID}, nil
}

func (repository *PipelineRepository) Replayed(
	ctx context.Context,
	scope pipeline.Scope,
	stage string,
	eventID string,
	payloadHash [sha256.Size]byte,
) (bool, error) {
	dbScope, err := repository.scope(scope)
	if err != nil || !validPipelineStage(stage) || !validUUID(eventID) || payloadHash == ([sha256.Size]byte{}) {
		return false, pipeline.ErrStageConflict
	}
	var replayed bool
	err = repository.runner.WithinTenant(ctx, dbScope, func(tx transaction) error {
		return tx.QueryRow(ctx,
			"SELECT messaging."+pipelineReplayFunction(stage)+"($1,$2,$3)",
			scope.TenantID, eventID, payloadHash[:]).Scan(&replayed)
	})
	if err != nil {
		return false, mapPipelineError(err)
	}
	return replayed, nil
}

func (repository *PipelineRepository) Snapshot(
	ctx context.Context,
	scope pipeline.Scope,
	messageID string,
) (pipeline.MessageSnapshot, error) {
	dbScope, err := repository.scope(scope)
	if err != nil || !validUUID(messageID) {
		return pipeline.MessageSnapshot{}, pipeline.ErrStageConflict
	}
	var result pipeline.MessageSnapshot
	var quoteExpiresAt string
	err = repository.runner.WithinTenant(ctx, dbScope, func(tx transaction) error {
		return tx.QueryRow(ctx, `
			SELECT message.id, message.batch_id, message.state, message.message_class,
			       message.duplicate_policy, message.accepted_at,
			       COALESCE(message.route_id, ''), COALESCE(message.provider_id, ''),
			       COALESCE(message.encoding, ''), COALESCE(message.segments, 0),
			       COALESCE(message.encoded_units, 0),
			       message.encrypted_destination_ref, message.encrypted_body_ref,
			       COALESCE(message.quoted_amount_minor, -1), COALESCE(message.quoted_currency, ''),
			       COALESCE(message.quote_snapshot_hash, ''::bytea), message.request_hash,
			       COALESCE(history.metadata ->> 'snapshot_id', ''),
			       COALESCE(history.metadata ->> 'policy_version', ''),
			       COALESCE(quote_history.metadata ->> 'quote_id', ''),
			       COALESCE(quote_history.metadata ->> 'expires_at', '')
			  FROM messaging.messages AS message
			  LEFT JOIN LATERAL (
			      SELECT candidate.metadata
			        FROM messaging.message_status_history AS candidate
			       WHERE candidate.deployment_id = message.deployment_id
			         AND candidate.tenant_id = message.tenant_id
			         AND candidate.message_id = message.id
			         AND candidate.to_state = 'CLEARED'
			       ORDER BY candidate.state_version DESC
			       LIMIT 1
			  ) AS history ON true
			  LEFT JOIN LATERAL (
			      SELECT candidate.metadata
			        FROM messaging.message_status_history AS candidate
			       WHERE candidate.deployment_id = message.deployment_id
			         AND candidate.tenant_id = message.tenant_id
			         AND candidate.message_id = message.id
			         AND candidate.to_state = 'QUOTED'
			       ORDER BY candidate.state_version DESC
			       LIMIT 1
			  ) AS quote_history ON true
			 WHERE message.deployment_id = $1 AND message.tenant_id = $2 AND message.id = $3
		`, repository.deploymentID, scope.TenantID, messageID).Scan(
			&result.MessageID, &result.BatchID, &result.State, &result.MessageClass,
			&result.DuplicatePolicy, &result.AcceptedAt, &result.RouteID, &result.ProviderID,
			&result.Encoding, &result.Segments, &result.EncodedUnits,
			&result.EncryptedDestinationRef, &result.EncryptedBodyRef, &result.QuotedAmountMinor,
			&result.QuotedCurrency, &result.QuoteSnapshotHash, &result.RequestHash,
			&result.ComplianceSnapshotID, &result.CompliancePolicyVersion,
			&result.QuoteID, &quoteExpiresAt,
		)
	})
	if err != nil {
		return pipeline.MessageSnapshot{}, mapPipelineError(err)
	}
	if result.MessageID != messageID || len(result.RequestHash) != sha256.Size {
		return pipeline.MessageSnapshot{}, pipeline.ErrCorruptSnapshot
	}
	result.AcceptedAt = result.AcceptedAt.UTC()
	if quoteExpiresAt != "" {
		parsed, parseErr := time.Parse(time.RFC3339Nano, quoteExpiresAt)
		if parseErr != nil {
			return pipeline.MessageSnapshot{}, pipeline.ErrCorruptSnapshot
		}
		result.QuoteExpiresAt = parsed.UTC()
	}
	return result, nil
}

func (repository *PipelineRepository) ComplianceDecision(
	ctx context.Context,
	scope pipeline.Scope,
	messageID string,
) (pipeline.ComplianceDecision, error) {
	dbScope, err := repository.scope(scope)
	if err != nil || !validUUID(messageID) {
		return pipeline.ComplianceDecision{}, pipeline.ErrStageConflict
	}
	var result pipeline.ComplianceDecision
	err = repository.runner.WithinTenant(ctx, dbScope, func(tx transaction) error {
		rows, queryErr := tx.Query(ctx, `
			SELECT snapshot_id, decision, reason_code, policy_version, decided_at
			  FROM compliance.pipeline_message_decision_v1($1,$2)
		`, scope.TenantID, messageID)
		if queryErr != nil {
			return queryErr
		}
		defer rows.Close()
		if !rows.Next() {
			return rows.Err()
		}
		if scanErr := rows.Scan(&result.SnapshotID, &result.Decision, &result.ReasonCode,
			&result.PolicyVersion, &result.DecidedAt); scanErr != nil {
			return scanErr
		}
		result.Found = true
		if rows.Next() {
			return pipeline.ErrCorruptSnapshot
		}
		return rows.Err()
	})
	if err != nil {
		return pipeline.ComplianceDecision{}, mapPipelineError(err)
	}
	if result.Found {
		result.DecidedAt = result.DecidedAt.UTC()
		if !validUUID(result.SnapshotID) || result.PolicyVersion == "" ||
			(result.Decision != "allow" && result.Decision != "block" && result.Decision != "review") {
			return pipeline.ComplianceDecision{}, pipeline.ErrCorruptSnapshot
		}
	}
	return result, nil
}

// EvaluateComplianceDecision evaluates authoritative tenant/header/suppression/consent
// state inside PostgreSQL and persists an immutable compliance.dispatch_decisions row.
func (repository *PipelineRepository) EvaluateComplianceDecision(
	ctx context.Context,
	scope pipeline.Scope,
	messageID string,
) (pipeline.ComplianceDecision, error) {
	dbScope, err := repository.scope(scope)
	if err != nil || !validUUID(messageID) {
		return pipeline.ComplianceDecision{}, pipeline.ErrStageConflict
	}
	var result pipeline.ComplianceDecision
	err = repository.runner.WithinTenant(ctx, dbScope, func(tx transaction) error {
		rows, queryErr := tx.Query(ctx, `
			SELECT snapshot_id, decision, reason_code, policy_version, decided_at
			  FROM compliance.pipeline_evaluate_message_decision_v1($1,$2)
		`, scope.TenantID, messageID)
		if queryErr != nil {
			return queryErr
		}
		defer rows.Close()
		if !rows.Next() {
			return rows.Err()
		}
		if scanErr := rows.Scan(&result.SnapshotID, &result.Decision, &result.ReasonCode,
			&result.PolicyVersion, &result.DecidedAt); scanErr != nil {
			return scanErr
		}
		result.Found = true
		if rows.Next() {
			return pipeline.ErrCorruptSnapshot
		}
		return rows.Err()
	})
	if err != nil {
		return pipeline.ComplianceDecision{}, mapPipelineError(err)
	}
	if result.Found {
		result.DecidedAt = result.DecidedAt.UTC()
		if !validUUID(result.SnapshotID) || result.PolicyVersion == "" ||
			(result.Decision != "allow" && result.Decision != "block" && result.Decision != "review") {
			return pipeline.ComplianceDecision{}, pipeline.ErrCorruptSnapshot
		}
	}
	return result, nil
}

func (repository *PipelineRepository) Apply(ctx context.Context, command pipeline.ApplyCommand) (string, error) {
	dbScope, err := repository.scope(command.Scope)
	if err != nil || !validPipelineStage(command.Stage) || !validUUID(command.EventID) ||
		!validUUID(command.MessageID) || command.SchemaVersion != 1 ||
		command.EventPayloadHash == ([sha256.Size]byte{}) || command.Result == nil {
		return "", pipeline.ErrStageConflict
	}
	if command.Stage != pipeline.StageRouting && command.ProviderPayload != nil {
		return "", pipeline.ErrStageConflict
	}
	if command.ProviderPayload != nil && !validRoutingProviderPayload(command.ProviderPayload) {
		return "", pipeline.ErrStageConflict
	}
	resultJSON, err := json.Marshal(command.Result)
	if err != nil || len(resultJSON) < 2 || len(resultJSON) > 16*1024 {
		return "", pipeline.ErrStageConflict
	}
	var outboxID any
	var outboxTopic any
	var outboxPayload any
	if command.OutboxID != "" || command.OutboxTopic != "" || command.OutboxPayload != nil {
		if !validUUID(command.OutboxID) || command.OutboxTopic == "" || len(command.OutboxPayload) < 2 {
			return "", pipeline.ErrStageConflict
		}
		outboxID, outboxTopic, outboxPayload = command.OutboxID, command.OutboxTopic, command.OutboxPayload
	}
	var decision string
	err = repository.runner.WithinSerializableTenant(ctx, dbScope, func(tx transaction) error {
		if command.ProviderPayload != nil {
			material := command.ProviderPayload
			return tx.QueryRow(ctx, `
				SELECT messaging.apply_pipeline_routing_with_provider_payload_v1(
					$1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10,
					$11,$12,$13,$14,$15,$16,$17,$18,$19
				)
			`, command.Scope.TenantID, command.EventID, command.EventType,
				command.SchemaVersion, command.MessageID, command.EventPayloadHash[:], resultJSON,
				outboxID, outboxTopic, outboxPayload,
				material.ProviderID, material.EncryptedDestinationRef, material.EncryptedBodyRef,
				material.Format, material.KeyRef, material.Nonce, material.Ciphertext,
				material.CiphertextHash[:], command.Scope.ActorID).Scan(&decision)
		}
		return tx.QueryRow(ctx,
			"SELECT messaging."+pipelineApplyFunction(command.Stage)+"("+
				"$1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10)",
			command.Scope.TenantID, command.EventID, command.EventType,
			command.SchemaVersion, command.MessageID, command.EventPayloadHash[:], resultJSON,
			outboxID, outboxTopic, outboxPayload).Scan(&decision)
	})
	if err != nil {
		return "", mapPipelineError(err)
	}
	return decision, nil
}

func (repository *PipelineRepository) StoreDeadLetter(ctx context.Context, record pipeline.DeadLetter) error {
	if repository == nil || record.Scope.TenantID == "" {
		return pipeline.ErrStageConflict
	}
	err := repository.inbox.StoreDeadLetter(ctx, messageinbox.DeadLetter{
		Scope: messageinbox.Scope{
			DeploymentID: repository.deploymentID, TenantID: record.Scope.TenantID,
			ActorID: record.Scope.ActorID, RequestID: record.Scope.RequestID,
		},
		ID: record.ID, Consumer: "pipeline.dead-letter.v1", EventID: record.EventID,
		EventType: record.EventType, SchemaVersion: record.SchemaVersion,
		FailureClass: record.FailureClass, OriginalEvent: record.OriginalEvent,
		FailedAt: record.FailedAt,
	})
	if err != nil {
		return mapPipelineError(err)
	}
	return nil
}

func (repository *PipelineRepository) scope(input pipeline.Scope) (platformpostgres.Scope, error) {
	if repository == nil || !validUUID(repository.deploymentID) || !validUUID(input.TenantID) ||
		!validUUID(input.ActorID) || !validUUID(input.RequestID) {
		return platformpostgres.Scope{}, ErrInvalidScope
	}
	return platformpostgres.Scope{
		DeploymentID: repository.deploymentID, TenantID: input.TenantID,
		ActorID: input.ActorID, RequestID: input.RequestID,
	}, nil
}

func validRoutingProviderPayload(material *pipeline.ProviderPayloadMaterial) bool {
	if material == nil || !validProviderOpaque(material.ProviderID, 128) ||
		!validEncryptedProviderRef(material.EncryptedDestinationRef) ||
		!validEncryptedProviderRef(material.EncryptedBodyRef) ||
		(material.Format != "telnyx_rest_v1" && material.Format != "smpp_v1") ||
		!validProviderSecretRef(material.KeyRef) || len(material.Nonce) != 12 ||
		len(material.Ciphertext) < 18 || len(material.Ciphertext) > maximumProviderCiphertext {
		return false
	}
	return sha256.Sum256(material.Ciphertext) == material.CiphertextHash
}

func validPipelineStage(stage string) bool {
	return stage == pipeline.StageCompliance || stage == pipeline.StageQuote ||
		stage == pipeline.StageBilling || stage == pipeline.StageRouting
}

func pipelineReplayFunction(stage string) string {
	switch stage {
	case pipeline.StageCompliance:
		return "pipeline_compliance_replayed_v1"
	case pipeline.StageQuote:
		return "pipeline_quote_replayed_v1"
	case pipeline.StageBilling:
		return "pipeline_billing_replayed_v1"
	case pipeline.StageRouting:
		return "pipeline_routing_replayed_v1"
	default:
		return ""
	}
}

func pipelineApplyFunction(stage string) string {
	switch stage {
	case pipeline.StageCompliance:
		return "apply_pipeline_compliance_v1"
	case pipeline.StageQuote:
		return "apply_pipeline_quote_v1"
	case pipeline.StageBilling:
		return "apply_pipeline_billing_v1"
	case pipeline.StageRouting:
		return "apply_pipeline_routing_v1"
	default:
		return ""
	}
}

func mapPipelineError(err error) error {
	if err == nil || errors.Is(err, pipeline.ErrStageConflict) || errors.Is(err, pipeline.ErrCorruptSnapshot) {
		return err
	}
	var databaseError *pgconn.PgError
	if errors.As(err, &databaseError) {
		switch databaseError.Code {
		case "22023", "23514", "42501", "55000":
			return pipeline.ErrStageConflict
		}
	}
	return errors.Join(pipeline.ErrRetryable, ErrUnavailable)
}

var _ pipeline.Repository = (*PipelineRepository)(nil)
