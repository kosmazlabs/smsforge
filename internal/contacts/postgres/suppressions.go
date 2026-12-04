package postgres

import (
	"context"
	"regexp"
	"time"

	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

var reasonPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{1,62}$`)

type Suppression struct {
	ID             string     `json:"id"`
	ReasonCode     string     `json:"reason_code"`
	Source         string     `json:"source"`
	StartsAt       time.Time  `json:"starts_at"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	LiftedAt       *time.Time `json:"lifted_at,omitempty"`
	LiftReasonCode *string    `json:"lift_reason_code,omitempty"`
	Status         string     `json:"status"`
	CreatedAt      time.Time  `json:"created_at"`
}

type SuppressionPage struct {
	Items      []Suppression `json:"items"`
	NextCursor string        `json:"next_cursor,omitempty"`
}

type CreateSuppression struct {
	ID               string
	MSISDNToken      [32]byte
	ReasonCode       string
	Source           string
	EvidenceObjectID string
	ExpiresAt        *time.Time
}

func (repository *Repository) CreateSuppression(
	ctx context.Context,
	scope platformpostgres.Scope,
	input CreateSuppression,
) (Suppression, error) {
	if repository == nil || !validActorScope(scope) || !validUUID(input.ID) ||
		!nonzeroToken(input.MSISDNToken) || !reasonPattern.MatchString(input.ReasonCode) ||
		!validSuppressionSource(input.Source) ||
		(input.EvidenceObjectID != "" && !validUUID(input.EvidenceObjectID)) ||
		(input.ExpiresAt != nil && !input.ExpiresAt.After(time.Now().UTC())) {
		return Suppression{}, ErrInvalidInput
	}
	var result Suppression
	err := repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		return scanSuppression(database.QueryRow(ctx, `
			INSERT INTO contacts.suppressions (
				id, deployment_id, tenant_id, msisdn_token, reason_code,
				source, evidence_object_id, expires_at, created_by
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			RETURNING id, reason_code, source, starts_at, expires_at, lifted_at,
				lift_reason_code,
				CASE
					WHEN lifted_at IS NOT NULL THEN 'lifted'
					WHEN expires_at IS NOT NULL AND expires_at <= statement_timestamp()
						THEN 'expired'
					ELSE 'active'
				END,
				created_at
		`, input.ID, scope.DeploymentID, scope.TenantID, input.MSISDNToken[:],
			input.ReasonCode, input.Source, nullableString(input.EvidenceObjectID),
			input.ExpiresAt, scope.ActorID), &result)
	})
	if err != nil {
		return Suppression{}, classify(err)
	}
	return result, nil
}

func (repository *Repository) LiftSuppression(
	ctx context.Context,
	scope platformpostgres.Scope,
	id, reasonCode string,
) (Suppression, error) {
	if repository == nil || !validActorScope(scope) || !validUUID(id) ||
		!reasonPattern.MatchString(reasonCode) {
		return Suppression{}, ErrInvalidInput
	}
	var result Suppression
	err := repository.transactions.WithinSerializableTenantTx(ctx, scope, func(database DBTX) error {
		return scanSuppression(database.QueryRow(ctx, `
			UPDATE contacts.suppressions
			   SET lifted_at = statement_timestamp(),
			       lifted_by = $3,
			       lift_reason_code = $4
			 WHERE tenant_id = $1 AND id = $2 AND lifted_at IS NULL
			RETURNING id, reason_code, source, starts_at, expires_at, lifted_at,
				lift_reason_code, 'lifted'::text, created_at
		`, scope.TenantID, id, scope.ActorID, reasonCode), &result)
	})
	if err != nil {
		return Suppression{}, classify(err)
	}
	return result, nil
}

func (repository *Repository) ListSuppressions(
	ctx context.Context,
	scope platformpostgres.Scope,
	page PageRequest,
) (SuppressionPage, error) {
	if repository == nil || !validReadScope(scope) {
		return SuppressionPage{}, ErrInvalidInput
	}
	limit, cursor, err := repository.cursors.parse(page)
	if err != nil {
		return SuppressionPage{}, err
	}
	result := SuppressionPage{Items: make([]Suppression, 0, limit)}
	err = repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		projection := `
			id, reason_code, source, starts_at, expires_at, lifted_at,
			lift_reason_code,
			CASE
				WHEN lifted_at IS NOT NULL THEN 'lifted'
				WHEN expires_at IS NOT NULL AND expires_at <= statement_timestamp()
					THEN 'expired'
				ELSE 'active'
			END,
			created_at`
		query := "SELECT " + projection + `
			  FROM contacts.suppressions
			 WHERE tenant_id = $1
			 ORDER BY created_at DESC, id DESC LIMIT $2`
		arguments := []any{scope.TenantID, limit + 1}
		if cursor != nil {
			query = "SELECT " + projection + `
				  FROM contacts.suppressions
				 WHERE tenant_id = $1 AND (created_at, id) < ($2, $3)
				 ORDER BY created_at DESC, id DESC LIMIT $4`
			arguments = []any{scope.TenantID, cursor.At, cursor.ID, limit + 1}
		}
		rows, err := database.Query(ctx, query, arguments...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item Suppression
			if err := scanSuppression(rows, &item); err != nil {
				return err
			}
			result.Items = append(result.Items, item)
		}
		if rows.Err() != nil {
			return rows.Err()
		}
		if len(result.Items) > limit {
			result.Items = result.Items[:limit]
			last := result.Items[len(result.Items)-1]
			result.NextCursor = repository.cursors.encode(last.CreatedAt, last.ID)
		}
		return nil
	})
	if err != nil {
		return SuppressionPage{}, classify(err)
	}
	return result, nil
}

func scanSuppression(row Row, target *Suppression) error {
	return row.Scan(
		&target.ID, &target.ReasonCode, &target.Source, &target.StartsAt,
		&target.ExpiresAt, &target.LiftedAt, &target.LiftReasonCode,
		&target.Status, &target.CreatedAt,
	)
}

func validSuppressionSource(value string) bool {
	switch value {
	case "manual", "ret", "iys", "complaint", "import", "system":
		return true
	default:
		return false
	}
}
