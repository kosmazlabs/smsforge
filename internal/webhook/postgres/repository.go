package postgres

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
	"github.com/kosmazlabs/smsforge/internal/webhook"
)

var (
	ErrInvalidConfig = errors.New("webhook postgres: invalid configuration")
	ErrUnavailable   = errors.New("webhook postgres: unavailable")
)

type Repository struct {
	runner       scopedRunner
	deploymentID string
}

type row interface{ Scan(...any) error }
type transaction interface {
	QueryRow(context.Context, string, ...any) row
}
type scopedRunner interface {
	WithinSerializableTenant(context.Context, platformpostgres.Scope, func(transaction) error) error
}
type poolRunner struct{ pool *platformpostgres.Pool }

func (runner poolRunner) WithinSerializableTenant(ctx context.Context, scope platformpostgres.Scope, callback func(transaction) error) error {
	return runner.pool.WithinSerializableTenantTx(ctx, scope, func(tx pgx.Tx) error { return callback(pgxTransaction{tx}) })
}

type pgxTransaction struct{ pgx.Tx }

func (tx pgxTransaction) QueryRow(ctx context.Context, query string, args ...any) row {
	return tx.Tx.QueryRow(ctx, query, args...)
}

func NewRepository(pool *platformpostgres.Pool, deploymentID string) (*Repository, error) {
	if pool == nil || !validUUID(deploymentID) {
		return nil, ErrInvalidConfig
	}
	return newRepository(poolRunner{pool: pool}, deploymentID)
}

func newRepository(runner scopedRunner, deploymentID string) (*Repository, error) {
	if runner == nil || !validUUID(deploymentID) {
		return nil, ErrInvalidConfig
	}
	return &Repository{runner: runner, deploymentID: deploymentID}, nil
}

func (repository *Repository) Claim(ctx context.Context, request webhook.ClaimRequest) (webhook.Task, bool, error) {
	if repository == nil || repository.runner == nil || ctx == nil || ctx.Err() != nil || request.DeploymentID != repository.deploymentID || !validClaim(request) {
		return webhook.Task{}, false, ErrUnavailable
	}
	var task webhook.Task
	var found bool
	var deliveryID, endpointID, eventID, eventType, resourceID, endpointURL, secretRef, siteID *string
	var body []byte
	var epoch *int64
	var attempt *int32
	var firstAt *time.Time
	err := repository.runner.WithinSerializableTenant(ctx, platformpostgres.Scope{
		DeploymentID: repository.deploymentID, TenantID: request.TenantID,
		ActorID: request.ActorID, RequestID: request.RequestID,
	}, func(tx transaction) error {
		return tx.QueryRow(ctx, `
			SELECT found, delivery_id, endpoint_id, webhook_event_id,
			       customer_event_type, resource_id, endpoint_url, secret_ref,
			       payload, site_id, deployment_epoch, attempt_number, first_attempt_at
			  FROM messaging.claim_webhook_delivery_v1($1,$2,$3,$4,$5,$6,$7)
		`, request.TenantID, request.EventID, request.WebhookEventID, request.EndpointID,
			request.CustomerEventType, request.PayloadRef, request.EventHash[:]).Scan(
			&found, &deliveryID, &endpointID, &eventID, &eventType, &resourceID,
			&endpointURL, &secretRef, &body, &siteID, &epoch, &attempt, &firstAt,
		)
	})
	if err != nil {
		return webhook.Task{}, false, mapError(err)
	}
	if !found {
		if deliveryID != nil || endpointID != nil || eventID != nil || len(body) != 0 {
			return webhook.Task{}, false, ErrUnavailable
		}
		return webhook.Task{}, false, nil
	}
	if deliveryID == nil || endpointID == nil || eventID == nil || eventType == nil || resourceID == nil || endpointURL == nil || secretRef == nil || siteID == nil || epoch == nil || attempt == nil || firstAt == nil || *epoch < 1 || *attempt < 1 || len(body) < 2 {
		zero(body)
		return webhook.Task{}, false, ErrUnavailable
	}
	task = webhook.Task{DeploymentID: repository.deploymentID, TenantID: request.TenantID,
		DeliveryID: *deliveryID, EndpointID: *endpointID, CustomerEventID: *eventID,
		CustomerEventType: *eventType, ResourceID: *resourceID, URL: *endpointURL,
		SecretRef: *secretRef, SiteID: *siteID, Body: append([]byte(nil), body...),
		DeploymentEpoch: uint64(*epoch), Attempt: uint32(*attempt), FirstAttemptAt: firstAt.UTC()}
	zero(body)
	return task, true, nil
}

func (repository *Repository) Settle(ctx context.Context, settlement webhook.Settlement) error {
	if repository == nil || repository.runner == nil || ctx == nil || ctx.Err() != nil || settlement.DeploymentID != repository.deploymentID || !validSettlement(settlement) {
		return ErrUnavailable
	}
	var settled bool
	err := repository.runner.WithinSerializableTenant(ctx, platformpostgres.Scope{
		DeploymentID: repository.deploymentID, TenantID: settlement.TenantID,
		ActorID: settlement.ActorID, RequestID: settlement.RequestID,
	}, func(tx transaction) error {
		status := any(nil)
		if settlement.HTTPStatus != 0 {
			status = settlement.HTTPStatus
		}
		next := any(nil)
		if !settlement.NextAttemptAt.IsZero() {
			next = settlement.NextAttemptAt.UTC()
		}
		return tx.QueryRow(ctx, `SELECT messaging.settle_webhook_delivery_v1(
			$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14
		)`, settlement.TenantID, settlement.DeliveryID, settlement.EndpointID,
			settlement.CustomerEventID, int32(settlement.Attempt), string(settlement.Action),
			status, settlement.ResponseHash[:], nullable(settlement.ErrorCode), settlement.FinishedAt.UTC(), next,
			nullable(settlement.RetryEventID), nullable(settlement.RetryOutboxID),
			nullablePair(settlement.DeadLetterID, settlement.AuditID)).Scan(&settled)
	})
	if err != nil || !settled {
		if err == nil {
			return ErrUnavailable
		}
		return mapError(err)
	}
	return nil
}

// nullablePair keeps the RPC at fourteen bounded arguments; DLQ/audit IDs are
// encoded only as two UUIDs separated by a colon and are parsed strictly in SQL.
func nullablePair(left, right string) any {
	if left == "" && right == "" {
		return nil
	}
	return left + ":" + right
}
func nullable(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func validClaim(value webhook.ClaimRequest) bool {
	return validUUID(value.DeploymentID) && validUUID(value.TenantID) && validUUID(value.ActorID) && validUUID(value.RequestID) && validUUID(value.EventID) && validUUID(value.WebhookEventID) && validUUID(value.EndpointID) && value.CustomerEventType != "" && strings.HasPrefix(value.PayloadRef, "db://webhook-deliveries/") && value.EventHash != ([32]byte{})
}
func validSettlement(value webhook.Settlement) bool {
	if !validUUID(value.DeploymentID) || !validUUID(value.TenantID) || !validUUID(value.ActorID) || !validUUID(value.RequestID) || !validUUID(value.DeliveryID) || !validUUID(value.EndpointID) || !validUUID(value.CustomerEventID) || value.Attempt < 1 || value.Attempt > 1000 || value.FinishedAt.IsZero() {
		return false
	}
	switch value.Action {
	case webhook.ActionSuccess:
		return value.NextAttemptAt.IsZero() && value.RetryEventID == "" && value.RetryOutboxID == "" && value.DeadLetterID == "" && value.AuditID == ""
	case webhook.ActionDisableEndpoint:
		return validUUID(value.AuditID) && value.NextAttemptAt.IsZero() && value.RetryEventID == "" && value.RetryOutboxID == "" && value.DeadLetterID == ""
	case webhook.ActionRetry:
		return !value.NextAttemptAt.IsZero() && validUUID(value.RetryEventID) && value.RetryOutboxID == value.RetryEventID && value.DeadLetterID == "" && value.AuditID == ""
	case webhook.ResponseAction("dlq"):
		return validUUID(value.DeadLetterID) && validUUID(value.AuditID) && value.NextAttemptAt.IsZero() && value.RetryEventID == "" && value.RetryOutboxID == ""
	default:
		return false
	}
}
func mapError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && (pgErr.Code == "23514" || pgErr.Code == "23505") {
		return webhook.ErrInvalidDeliveryEvent
	}
	return ErrUnavailable
}
func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return value[14] >= '1' && value[14] <= '8' && strings.ContainsRune("89ab", rune(value[19]))
}
func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

var _ webhook.DeliveryStore = (*Repository)(nil)
