package postgres

import (
	"context"
	"time"

	"github.com/kosmazlabs/smsforge/internal/onboarding"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

type Application struct {
	ID                string                       `json:"id"`
	Source            string                       `json:"source"`
	RequestedServices []string                     `json:"requested_services"`
	RiskScore         float64                      `json:"risk_score"`
	Status            onboarding.ApplicationStatus `json:"status"`
	SubmittedAt       *time.Time                   `json:"submitted_at,omitempty"`
	DecidedAt         *time.Time                   `json:"decided_at,omitempty"`
	CreatedAt         time.Time                    `json:"created_at"`
	UpdatedAt         time.Time                    `json:"updated_at"`
}

type ApplicationPage struct {
	Items      []Application `json:"items"`
	NextCursor string        `json:"next_cursor,omitempty"`
}

type CreateApplication struct {
	ID                   string
	Source               string
	CompanyIdentityToken [32]byte
	RequestedServices    []string
}

func (repository *Repository) CreateApplication(
	ctx context.Context,
	scope platformpostgres.Scope,
	input CreateApplication,
) (Application, error) {
	if repository == nil || !validUUID(input.ID) || !validActorScope(scope) ||
		(input.Source != "portal" && input.Source != "kep" && input.Source != "operator") ||
		!validServices(input.RequestedServices) ||
		!nonzeroHash(input.CompanyIdentityToken) {
		return Application{}, ErrInvalidInput
	}
	var result Application
	err := repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		return scanApplication(database.QueryRow(ctx, `
			INSERT INTO onboarding.applications (
				id, deployment_id, tenant_id, source, company_identity_token,
				requested_services, created_by
			) VALUES ($1, $2, $3, $4, $5, $6, $7)
			RETURNING id, source, requested_services, risk_score, status,
				submitted_at, decided_at, created_at, updated_at
		`, input.ID, scope.DeploymentID, scope.TenantID, input.Source,
			input.CompanyIdentityToken[:], input.RequestedServices, scope.ActorID), &result)
	})
	if err != nil {
		return Application{}, classify(err)
	}
	return result, nil
}

func (repository *Repository) GetApplication(
	ctx context.Context,
	scope platformpostgres.Scope,
	id string,
) (Application, error) {
	if repository == nil || !validUUID(id) || !validReadScope(scope) {
		return Application{}, ErrInvalidInput
	}
	var result Application
	err := repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		return scanApplication(database.QueryRow(ctx, `
			SELECT id, source, requested_services, risk_score, status,
				submitted_at, decided_at, created_at, updated_at
			  FROM onboarding.applications
			 WHERE tenant_id = $1 AND id = $2
		`, scope.TenantID, id), &result)
	})
	if err != nil {
		return Application{}, classify(err)
	}
	return result, nil
}

func (repository *Repository) ListApplications(
	ctx context.Context,
	scope platformpostgres.Scope,
	page PageRequest,
) (ApplicationPage, error) {
	if repository == nil || !validReadScope(scope) {
		return ApplicationPage{}, ErrInvalidInput
	}
	limit, cursor, err := repository.cursors.parsePage(page)
	if err != nil {
		return ApplicationPage{}, err
	}
	result := ApplicationPage{Items: make([]Application, 0, limit)}
	err = repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		query := `
			SELECT id, source, requested_services, risk_score, status,
				submitted_at, decided_at, created_at, updated_at
			  FROM onboarding.applications
			 WHERE tenant_id = $1
			 ORDER BY updated_at DESC, id DESC LIMIT $2`
		arguments := []any{scope.TenantID, limit + 1}
		if cursor != nil {
			query = `
				SELECT id, source, requested_services, risk_score, status,
					submitted_at, decided_at, created_at, updated_at
				  FROM onboarding.applications
				 WHERE tenant_id = $1 AND (updated_at, id) < ($2, $3)
				 ORDER BY updated_at DESC, id DESC LIMIT $4`
			arguments = []any{scope.TenantID, cursor.At, cursor.ID, limit + 1}
		}
		rows, queryErr := database.Query(ctx, query, arguments...)
		if queryErr != nil {
			return queryErr
		}
		defer rows.Close()
		for rows.Next() {
			var item Application
			if err := scanApplication(rows, &item); err != nil {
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
			result.NextCursor = repository.cursors.encode(last.UpdatedAt, last.ID)
		}
		return nil
	})
	if err != nil {
		return ApplicationPage{}, classify(err)
	}
	return result, nil
}

func (repository *Repository) SubmitApplication(
	ctx context.Context,
	scope platformpostgres.Scope,
	id string,
) (Application, error) {
	if repository == nil || !validUUID(id) || !validActorScope(scope) {
		return Application{}, ErrInvalidInput
	}
	var result Application
	err := repository.transactions.WithinSerializableTenantTx(ctx, scope, func(database DBTX) error {
		return scanApplication(database.QueryRow(ctx, `
			UPDATE onboarding.applications
			   SET status = 'submitted', submitted_at = statement_timestamp()
			 WHERE tenant_id = $1 AND id = $2
			   AND status IN ('draft', 'correction_required')
			RETURNING id, source, requested_services, risk_score, status,
				submitted_at, decided_at, created_at, updated_at
		`, scope.TenantID, id), &result)
	})
	if err != nil {
		return Application{}, classify(err)
	}
	return result, nil
}

type Document struct {
	ID            string    `json:"id"`
	ApplicationID string    `json:"application_id"`
	ObjectID      string    `json:"object_id"`
	DocumentType  string    `json:"document_type"`
	ContentSHA256 string    `json:"content_sha256"`
	DetectedMIME  string    `json:"detected_mime"`
	ScanStatus    string    `json:"scan_status"`
	CreatedAt     time.Time `json:"created_at"`
}

func (repository *Repository) AddApplicationDocument(
	ctx context.Context,
	scope platformpostgres.Scope,
	id, applicationID, objectID, documentType string,
) (Document, error) {
	if repository == nil || !validActorScope(scope) || !validUUID(id) ||
		!validUUID(applicationID) || !validUUID(objectID) {
		return Document{}, ErrInvalidInput
	}
	if _, ok := allowedDocumentTypes[documentType]; !ok {
		return Document{}, ErrInvalidInput
	}
	var result Document
	err := repository.transactions.WithinSerializableTenantTx(ctx, scope, func(database DBTX) error {
		return database.QueryRow(ctx, `
			INSERT INTO onboarding.application_documents (
				id, deployment_id, tenant_id, application_id, object_id,
				document_type, content_sha256, detected_mime, scan_status, created_by
			)
			SELECT $1, $2, $3, $4, object.id, $6,
				object.content_sha256, object.detected_mime, object.scan_status, $7
			  FROM objectstore.objects AS object
			 WHERE object.tenant_id = $3 AND object.id = $5
			   AND object.state = 'available' AND object.scan_status = 'clean'
			   AND object.content_sha256 IS NOT NULL
			   AND object.detected_mime IS NOT NULL
			RETURNING id, application_id, object_id, document_type,
				encode(content_sha256, 'hex'), detected_mime, scan_status, created_at
		`, id, scope.DeploymentID, scope.TenantID, applicationID, objectID,
			documentType, scope.ActorID).Scan(
			&result.ID, &result.ApplicationID, &result.ObjectID, &result.DocumentType,
			&result.ContentSHA256, &result.DetectedMIME, &result.ScanStatus,
			&result.CreatedAt,
		)
	})
	if err != nil {
		return Document{}, classify(err)
	}
	return result, nil
}

type Review struct {
	ID            string    `json:"id"`
	TargetID      string    `json:"target_id"`
	ActorID       string    `json:"actor_id"`
	Decision      string    `json:"decision"`
	ReasonCode    string    `json:"reason_code"`
	ReasonText    string    `json:"reason_text"`
	PolicyVersion string    `json:"policy_version"`
	RequestID     string    `json:"request_id"`
	CreatedAt     time.Time `json:"created_at"`
}

func (repository *Repository) ListApplicationReviews(
	ctx context.Context,
	scope platformpostgres.Scope,
	applicationID string,
) ([]Review, error) {
	if repository == nil || !validReadScope(scope) || !validUUID(applicationID) {
		return nil, ErrInvalidInput
	}
	result := make([]Review, 0)
	err := repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		rows, err := database.Query(ctx, `
			SELECT id, application_id, reviewer_actor_id, decision, reason_code,
				reason_text, policy_version, request_id, created_at
			  FROM onboarding.reviews
			 WHERE tenant_id = $1 AND application_id = $2
			 ORDER BY created_at DESC, id DESC LIMIT 200
		`, scope.TenantID, applicationID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item Review
			if err := rows.Scan(
				&item.ID, &item.TargetID, &item.ActorID, &item.Decision,
				&item.ReasonCode, &item.ReasonText, &item.PolicyVersion,
				&item.RequestID, &item.CreatedAt,
			); err != nil {
				return err
			}
			result = append(result, item)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, classify(err)
	}
	return result, nil
}

func scanApplication(row Row, target *Application) error {
	return row.Scan(
		&target.ID, &target.Source, &target.RequestedServices, &target.RiskScore,
		&target.Status, &target.SubmittedAt, &target.DecidedAt,
		&target.CreatedAt, &target.UpdatedAt,
	)
}
