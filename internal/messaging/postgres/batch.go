package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"

	"github.com/kosmazlabs/smsforge/internal/messaging"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

type BatchRepository struct {
	runner       scopedRunner
	deploymentID string
}

func NewBatchRepository(pool *platformpostgres.Pool, deploymentID string) (*BatchRepository, error) {
	runner, err := newRunner(pool, deploymentID)
	if err != nil {
		return nil, err
	}
	return newBatchRepository(runner, deploymentID)
}

func newBatchRepository(runner scopedRunner, deploymentID string) (*BatchRepository, error) {
	if runner == nil || !validUUID(deploymentID) {
		return nil, ErrInvalidConfig
	}
	return &BatchRepository{runner: runner, deploymentID: deploymentID}, nil
}

func (repository *BatchRepository) Accept(ctx context.Context, command worker.PersistCommand) (worker.Response, bool, error) {
	if err := validatePersistCommand(repository.deploymentID, command); err != nil {
		return worker.Response{}, false, err
	}
	scope, err := tenantScope(ctx, repository.deploymentID, command.Identity.TenantID)
	if err != nil || scope.ActorID != command.Identity.PrincipalID || scope.RequestID != command.Identity.RequestID {
		return worker.Response{}, false, ErrInvalidScope
	}
	keyHash := sha256.Sum256([]byte(command.IdempotencyKey))
	var result worker.Response
	var replayed bool
	err = repository.runner.WithinSerializableTenant(ctx, scope, func(tx transaction) error {
		var decision string
		var responseCode *int
		var responseBody []byte
		var resourceID *string
		if scanErr := tx.QueryRow(ctx, `
			SELECT decision, response_code, response_body, resource_id
			  FROM messaging.claim_idempotency($1, $2, $3, $4, $5, $6)
		`, command.Identity.TenantID, command.Endpoint, keyHash[:], command.Identity.PrincipalID,
			command.RequestHash[:], command.ExpiresAt.UTC()).Scan(&decision, &responseCode, &responseBody, &resourceID); scanErr != nil {
			return scanErr
		}
		switch decision {
		case string(messaging.IdempotencyReplay):
			if responseCode == nil || *responseCode != 202 || resourceID == nil || !validUUID(*resourceID) || len(responseBody) == 0 || len(responseBody) > messaging.MaxResponseBytes {
				return ErrCorruptRecord
			}
			decoder := json.NewDecoder(bytes.NewReader(responseBody))
			decoder.DisallowUnknownFields()
			if decodeErr := decoder.Decode(&result); decodeErr != nil || validateStoredResponse(result, *resourceID) != nil {
				return ErrCorruptRecord
			}
			var trailing any
			if decodeErr := decoder.Decode(&trailing); decodeErr == nil {
				return ErrCorruptRecord
			}
			replayed = true
			return nil
		case string(messaging.IdempotencyConflict):
			return messaging.ErrIdempotencyConflict
		case string(messaging.IdempotencyPending):
			return messaging.ErrIdempotencyPending
		case string(messaging.IdempotencyNew):
		default:
			return ErrCorruptRecord
		}
		accepted := 0
		for _, recipient := range command.Recipients {
			if recipient.Outcome == "accepted" {
				accepted++
			}
		}
		if _, execErr := tx.Exec(ctx, `
			INSERT INTO messaging.batches (
				deployment_id, tenant_id, id, endpoint, principal_id, request_hash,
				brand_id, sender_header_id, message_class, duplicate_policy,
				total_count, accepted_count, rejected_count, total_segments,
				quoted_amount_minor, quoted_currency
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
		`, repository.deploymentID, command.Identity.TenantID, command.BatchID, command.Endpoint,
			command.Identity.PrincipalID, command.RequestHash[:], command.BrandID, command.HeaderID,
			command.MessageClass, command.DuplicatePolicy, len(command.Recipients), accepted,
			len(command.Recipients)-accepted, command.TotalSegments, command.TotalMinor, command.Currency); execErr != nil {
			return execErr
		}
		for _, recipient := range command.Recipients {
			if recipient.Outcome == "accepted" {
				if err := insertAccepted(ctx, tx, repository.deploymentID, command, recipient); err != nil {
					return err
				}
			}
			if err := insertRecipient(ctx, tx, repository.deploymentID, command, recipient); err != nil {
				return err
			}
		}
		encoded, encodeErr := json.Marshal(command.Response)
		if encodeErr != nil || len(encoded) > messaging.MaxResponseBytes {
			return ErrCorruptRecord
		}
		var completed bool
		if scanErr := tx.QueryRow(ctx, `
			SELECT messaging.complete_idempotency($1,$2,$3,$4,$5,$6,$7,$8)
		`, command.Identity.TenantID, command.Endpoint, keyHash[:], command.Identity.PrincipalID,
			command.RequestHash[:], 202, encoded, command.BatchID).Scan(&completed); scanErr != nil {
			return scanErr
		}
		if !completed {
			return ErrCorruptRecord
		}
		result = command.Response
		return nil
	})
	if errors.Is(err, messaging.ErrIdempotencyConflict) || errors.Is(err, messaging.ErrIdempotencyPending) {
		return worker.Response{}, false, err
	}
	if err != nil {
		return worker.Response{}, false, mapError(err)
	}
	return result, replayed, nil
}

func insertAccepted(ctx context.Context, tx transaction, deploymentID string, command worker.PersistCommand, recipient worker.PersistRecipient) error {
	if _, err := tx.Exec(ctx, `
		INSERT INTO messaging.messages (
			deployment_id, tenant_id, id, batch_id, recipient_position,
			sender_header_id, brand_id, destination_token, encrypted_destination_ref,
			encrypted_body_ref, message_class, encoding, encoded_units, segments,
			state, duplicate_policy, request_hash, client_reference, route_id,
			price_version, quote_snapshot_hash, quoted_amount_minor, quoted_currency,
			scheduled_at
		) VALUES (
			$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,
			'ACCEPTED',$15,$16,$17,$18,$19,$20,$21,$22,$23
		)
	`, deploymentID, command.Identity.TenantID, recipient.MessageID, command.BatchID,
		recipient.Position, command.HeaderID, command.BrandID, recipient.DestinationToken,
		recipient.EncryptedDestRef, recipient.EncryptedBodyRef, command.MessageClass,
		recipient.Encoding, recipient.EncodedUnits, recipient.Segments, command.DuplicatePolicy,
		command.RequestHash[:], nullableString(recipient.ExternalID), recipient.RouteID,
		recipient.PriceVersion, recipient.QuoteSnapshotHash, recipient.QuotedAmountMinor,
		recipient.QuotedCurrency, command.ScheduledAt); err != nil {
		return err
	}
	if recipient.ProtectedMaterial != nil {
		material := recipient.ProtectedMaterial
		var decision string
		if err := tx.QueryRow(ctx, `
			SELECT messaging.store_protected_payload_v1($1,$2,$3,$4,$5,$6,$7,$8)
		`, command.Identity.TenantID, recipient.MessageID, material.Format, material.KeyRef,
			material.Nonce, material.Ciphertext, material.CiphertextHash[:], command.Identity.PrincipalID).Scan(&decision); err != nil {
			return err
		}
		if decision != "stored" && decision != "replay" {
			return ErrCorruptRecord
		}
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO messaging.message_lookup (deployment_id, tenant_id, message_id, accepted_date)
		VALUES ($1,$2,$3,statement_timestamp()::date)
	`, deploymentID, command.Identity.TenantID, recipient.MessageID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO messaging.outbox (
			deployment_id, tenant_id, id, aggregate_type, aggregate_id,
			topic, partition_key, payload
		) VALUES ($1::uuid,$2::uuid,$3::uuid,'message',$4::uuid,'messages.accepted.v1',($2::uuid)::text || ':' || ($4::uuid)::text,$5)
	`, deploymentID, command.Identity.TenantID, recipient.OutboxID, recipient.MessageID, recipient.OutboxPayload)
	return err
}

func insertRecipient(ctx context.Context, tx transaction, deploymentID string, command worker.PersistCommand, recipient worker.PersistRecipient) error {
	var messageID *string
	var token []byte
	var reason *string
	if recipient.Outcome == "accepted" {
		copy := recipient.MessageID
		messageID = &copy
		token = recipient.DestinationToken
	} else {
		copy := recipient.ReasonCode
		reason = &copy
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO messaging.recipients (
			deployment_id, tenant_id, id, batch_id, position, message_id,
			destination_token, external_reference, outcome, reason_code
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
	`, deploymentID, command.Identity.TenantID, recipient.ID, command.BatchID,
		recipient.Position, messageID, token, nullableString(recipient.ExternalID), recipient.Outcome, reason)
	return err
}

func validatePersistCommand(deploymentID string, command worker.PersistCommand) error {
	if command.Identity.DeploymentID != deploymentID || !validUUID(command.Identity.TenantID) ||
		!validUUID(command.Identity.PrincipalID) || !validUUID(command.Identity.RequestID) ||
		!validUUID(command.BatchID) || !validUUID(command.BrandID) || !validUUID(command.HeaderID) ||
		(command.Endpoint != "/v1/messages" && command.Endpoint != "/smpp/submit_sm") || len(command.IdempotencyKey) < 1 ||
		len(command.IdempotencyKey) > messaging.MaxIdempotencyBytes || strings.ContainsAny(command.IdempotencyKey, "\x00\r\n") ||
		command.RequestHash == ([sha256.Size]byte{}) || command.ExpiresAt.IsZero() ||
		(command.MessageClass != "commercial" && command.MessageClass != "informational" &&
			command.MessageClass != "transactional" && command.MessageClass != "otp") ||
		(command.DuplicatePolicy != string(messaging.PreferNoDuplicate) && command.DuplicatePolicy != string(messaging.PreferDelivery)) ||
		len(command.Recipients) < 1 || len(command.Recipients) > 1000 || command.TotalSegments < 1 ||
		command.TotalMinor < 0 || len(command.Currency) != 3 || validateStoredResponse(command.Response, command.BatchID) != nil {
		return ErrInvalidScope
	}
	positions := make(map[int]struct{}, len(command.Recipients))
	accepted := 0
	for _, recipient := range command.Recipients {
		if !validUUID(recipient.ID) || recipient.Position < 0 || recipient.Position >= len(command.Recipients) {
			return ErrInvalidScope
		}
		if _, exists := positions[recipient.Position]; exists {
			return ErrInvalidScope
		}
		positions[recipient.Position] = struct{}{}
		if recipient.Outcome == "accepted" {
			accepted++
			if !validUUID(recipient.MessageID) || !validUUID(recipient.OutboxID) || len(recipient.DestinationToken) != sha256.Size ||
				len(recipient.QuoteSnapshotHash) != sha256.Size || len(recipient.RenderedBodyHash) != sha256.Size ||
				len(recipient.OutboxPayload) < 2 || len(recipient.OutboxPayload) > messaging.MaxEventBytes ||
				recipient.Segments < 1 || recipient.QuotedAmountMinor < 0 || recipient.QuotedCurrency != command.Currency {
				return ErrInvalidScope
			}
			if recipient.ProtectedMaterial != nil && !validProtectedMaterial(recipient.ProtectedMaterial) {
				return ErrInvalidScope
			}
		} else if recipient.Outcome != "invalid" && recipient.Outcome != "ret" && recipient.Outcome != "blocked" {
			return ErrInvalidScope
		}
	}
	if accepted != command.Response.AcceptedCount || accepted < 1 {
		return ErrInvalidScope
	}
	return nil
}

func validProtectedMaterial(material *worker.ProtectedPayloadMaterial) bool {
	if material == nil || material.Format != "message_source_v1" || !validProviderSecretRef(material.KeyRef) ||
		len(material.Nonce) != 12 || len(material.Ciphertext) < 18 || len(material.Ciphertext) > maximumProviderCiphertext {
		return false
	}
	return sha256.Sum256(material.Ciphertext) == material.CiphertextHash
}

func validateStoredResponse(response worker.Response, resourceID string) error {
	if response.BatchID != resourceID || !validUUID(response.BatchID) || response.AcceptedCount < 1 ||
		response.RejectedCount < 0 || len(response.Items) != response.AcceptedCount+response.RejectedCount ||
		response.EstimatedTotal.Currency == "" {
		return ErrCorruptRecord
	}
	return nil
}

func nullableString(value string) *string {
	if value == "" {
		return nil
	}
	copy := value
	return &copy
}

var _ worker.Repository = (*BatchRepository)(nil)
