package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/kosmazlabs/smsforge/internal/messaging"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

// UnitOfWork adapts the original single-message messaging port to PostgreSQL.
// New batch acceptance uses BatchRepository, but event consumers still use this
// boundary to claim inbox and append effects in one database transaction.
type UnitOfWork struct {
	runner       scopedRunner
	deploymentID string
	endpoint     string
	messageClass string
}

func NewUnitOfWork(pool *platformpostgres.Pool, deploymentID, endpoint, messageClass string) (*UnitOfWork, error) {
	runner, err := newRunner(pool, deploymentID)
	if err != nil {
		return nil, err
	}
	return newUnitOfWork(runner, deploymentID, endpoint, messageClass)
}

func newUnitOfWork(runner scopedRunner, deploymentID, endpoint, messageClass string) (*UnitOfWork, error) {
	if runner == nil || !validUUID(deploymentID) || endpoint == "" || len(endpoint) > 128 ||
		(messageClass != "commercial" && messageClass != "transactional" && messageClass != "otp") {
		return nil, ErrInvalidConfig
	}
	return &UnitOfWork{runner: runner, deploymentID: deploymentID, endpoint: endpoint, messageClass: messageClass}, nil
}

func (store *UnitOfWork) WithinTransaction(ctx context.Context, callback func(messaging.BusinessTx) error) error {
	if ctx == nil || callback == nil {
		return ErrInvalidScope
	}
	metadata, ok := ctx.Value(requestScopeKey{}).(RequestScope)
	if !ok {
		return ErrInvalidScope
	}
	scope, err := tenantScope(ctx, store.deploymentID, metadata.TenantID)
	if err != nil {
		return err
	}
	err = store.runner.WithinSerializableTenant(ctx, scope, func(tx transaction) error {
		return callback(&businessTx{ctx: ctx, tx: tx, deploymentID: store.deploymentID, scope: metadata, endpoint: store.endpoint, messageClass: store.messageClass})
	})
	if errors.Is(err, messaging.ErrIdempotencyConflict) || errors.Is(err, messaging.ErrIdempotencyPending) {
		return err
	}
	return mapError(err)
}

type businessTx struct {
	ctx          context.Context
	tx           transaction
	deploymentID string
	scope        RequestScope
	endpoint     string
	messageClass string
}

func (tx *businessTx) ClaimIdempotency(scope messaging.IdempotencyScope, requestHash string, expiresAt time.Time) (messaging.IdempotencyResult, messaging.StoredResponse, error) {
	if scope.TenantID != tx.scope.TenantID || scope.PrincipalID != tx.scope.ActorID || expiresAt.IsZero() {
		return "", messaging.StoredResponse{}, ErrInvalidScope
	}
	requestDigest, err := hex.DecodeString(requestHash)
	if err != nil || len(requestDigest) != sha256.Size {
		return "", messaging.StoredResponse{}, ErrInvalidScope
	}
	keyDigest := sha256.Sum256([]byte(scope.Key))
	var decision string
	var responseCode *int
	var responseBody []byte
	var resourceID *string
	if err := tx.tx.QueryRow(tx.ctx, `
		SELECT decision, response_code, response_body, resource_id
		  FROM messaging.claim_idempotency($1,$2,$3,$4,$5,$6)
	`, scope.TenantID, tx.endpoint, keyDigest[:], scope.PrincipalID, requestDigest, expiresAt.UTC()).Scan(
		&decision, &responseCode, &responseBody, &resourceID,
	); err != nil {
		return "", messaging.StoredResponse{}, err
	}
	result := messaging.IdempotencyResult(decision)
	if result != messaging.IdempotencyNew && result != messaging.IdempotencyPending && result != messaging.IdempotencyConflict && result != messaging.IdempotencyReplay {
		return "", messaging.StoredResponse{}, ErrCorruptRecord
	}
	stored := messaging.StoredResponse{}
	if result == messaging.IdempotencyReplay {
		if responseCode == nil || resourceID == nil || !validUUID(*resourceID) || len(responseBody) > messaging.MaxResponseBytes {
			return "", messaging.StoredResponse{}, ErrCorruptRecord
		}
		stored = messaging.StoredResponse{StatusCode: *responseCode, Body: append([]byte(nil), responseBody...), ResourceID: *resourceID}
	}
	return result, stored, nil
}

func (tx *businessTx) CompleteIdempotency(scope messaging.IdempotencyScope, requestHash string, response messaging.StoredResponse) error {
	requestDigest, err := hex.DecodeString(requestHash)
	if err != nil || len(requestDigest) != sha256.Size || scope.TenantID != tx.scope.TenantID ||
		scope.PrincipalID != tx.scope.ActorID || response.StatusCode < 200 || response.StatusCode > 599 ||
		len(response.Body) > messaging.MaxResponseBytes || !validUUID(response.ResourceID) {
		return ErrInvalidScope
	}
	keyDigest := sha256.Sum256([]byte(scope.Key))
	var completed bool
	if err := tx.tx.QueryRow(tx.ctx, `
		SELECT messaging.complete_idempotency($1,$2,$3,$4,$5,$6,$7,$8)
	`, scope.TenantID, tx.endpoint, keyDigest[:], scope.PrincipalID, requestDigest,
		response.StatusCode, response.Body, response.ResourceID).Scan(&completed); err != nil {
		return err
	}
	if !completed {
		return ErrCorruptRecord
	}
	return nil
}

func (tx *businessTx) InsertMessage(record messaging.MessageRecord) error {
	if record.TenantID != tx.scope.TenantID || !validUUID(record.MessageID) || record.State != messaging.MessageAccepted {
		return ErrInvalidScope
	}
	destination, err := hex.DecodeString(record.DestinationToken)
	requestHash, hashErr := hex.DecodeString(record.RequestHash)
	if err != nil || hashErr != nil || len(destination) != sha256.Size || len(requestHash) != sha256.Size {
		return ErrInvalidScope
	}
	_, err = tx.tx.Exec(tx.ctx, `
		INSERT INTO messaging.messages (
			deployment_id, tenant_id, id, destination_token,
			encrypted_destination_ref, encrypted_body_ref, message_class,
			state, duplicate_policy, request_hash, accepted_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,'ACCEPTED','prefer_no_duplicate',$8,$9)
	`, tx.deploymentID, record.TenantID, record.MessageID, destination,
		record.EncryptedDestinationRef, record.EncryptedBodyRef, tx.messageClass,
		requestHash, record.CreatedAt.UTC())
	return err
}

func (tx *businessTx) AppendOutbox(record messaging.OutboxRecord) error {
	if record.TenantID != tx.scope.TenantID || !validUUID(record.ID) || !validUUID(record.AggregateID) ||
		len(record.Payload) < 2 || len(record.Payload) > messaging.MaxEventBytes {
		return ErrInvalidScope
	}
	_, err := tx.tx.Exec(tx.ctx, `
		INSERT INTO messaging.outbox (
			deployment_id, tenant_id, id, aggregate_type, aggregate_id,
			topic, partition_key, payload, created_at
		) VALUES ($1,$2,$3,'message',$4,$5,$6,$7,$8)
	`, tx.deploymentID, record.TenantID, record.ID, record.AggregateID,
		record.Topic, record.PartitionKey, record.Payload, record.CreatedAt.UTC())
	return err
}

func (tx *businessTx) ClaimInbox(consumer, eventID string, _ time.Time) (bool, error) {
	if consumer == "" || eventID == "" {
		return false, ErrInvalidScope
	}
	digest := sha256.Sum256([]byte(eventID))
	eventUUID := digestUUID(digest)
	var claimed bool
	err := tx.tx.QueryRow(tx.ctx, `
		SELECT messaging.claim_inbox($1,$2,$3,'legacy.event',1,$3,$4)
	`, tx.scope.TenantID, consumer, eventUUID, digest[:]).Scan(&claimed)
	return claimed, err
}

func digestUUID(digest [sha256.Size]byte) string {
	bytes := digest[:16]
	bytes[6] = (bytes[6] & 0x0f) | 0x80
	bytes[8] = (bytes[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		bytes[0:4], bytes[4:6], bytes[6:8], bytes[8:10], bytes[10:16])
}

var _ messaging.UnitOfWork = (*UnitOfWork)(nil)
var _ messaging.BusinessTx = (*businessTx)(nil)
