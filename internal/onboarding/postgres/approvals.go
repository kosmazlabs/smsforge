package postgres

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/kosmazlabs/smsforge/internal/onboarding"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

var headerPattern = regexp.MustCompile(`^[A-Z0-9]{3,11}$`)

type Header struct {
	ID               string                    `json:"id"`
	DisplayValue     string                    `json:"display_value"`
	EvidenceObjectID *string                   `json:"evidence_object_id,omitempty"`
	Status           onboarding.ApprovalStatus `json:"status"`
	SubmittedAt      *time.Time                `json:"submitted_at,omitempty"`
	DecidedAt        *time.Time                `json:"decided_at,omitempty"`
	CreatedAt        time.Time                 `json:"created_at"`
	UpdatedAt        time.Time                 `json:"updated_at"`
}

type HeaderPage struct {
	Items      []Header `json:"items"`
	NextCursor string   `json:"next_cursor,omitempty"`
}

func (repository *Repository) CreateHeader(
	ctx context.Context,
	scope platformpostgres.Scope,
	id, displayValue string,
) (Header, error) {
	normalized := strings.ToUpper(strings.TrimSpace(displayValue))
	if repository == nil || !validActorScope(scope) || !validUUID(id) ||
		!headerPattern.MatchString(normalized) {
		return Header{}, ErrInvalidInput
	}
	var result Header
	err := repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		return scanHeader(database.QueryRow(ctx, `
			INSERT INTO compliance.sender_headers (
				id, deployment_id, tenant_id, normalized_value, display_value, created_by
			) VALUES ($1, $2, $3, $4, $5, $6)
			RETURNING id, display_value, evidence_object_id, status,
				submitted_at, decided_at, created_at, updated_at
		`, id, scope.DeploymentID, scope.TenantID, normalized,
			strings.TrimSpace(displayValue), scope.ActorID), &result)
	})
	if err != nil {
		return Header{}, classify(err)
	}
	return result, nil
}

func (repository *Repository) ListHeaders(
	ctx context.Context,
	scope platformpostgres.Scope,
	page PageRequest,
) (HeaderPage, error) {
	if repository == nil || !validReadScope(scope) {
		return HeaderPage{}, ErrInvalidInput
	}
	limit, cursor, err := repository.cursors.parsePage(page)
	if err != nil {
		return HeaderPage{}, err
	}
	result := HeaderPage{Items: make([]Header, 0, limit)}
	err = repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		query := `
			SELECT id, display_value, evidence_object_id, status,
				submitted_at, decided_at, created_at, updated_at
			  FROM compliance.sender_headers
			 WHERE tenant_id = $1
			 ORDER BY updated_at DESC, id DESC LIMIT $2`
		arguments := []any{scope.TenantID, limit + 1}
		if cursor != nil {
			query = `
				SELECT id, display_value, evidence_object_id, status,
					submitted_at, decided_at, created_at, updated_at
				  FROM compliance.sender_headers
				 WHERE tenant_id = $1 AND (updated_at, id) < ($2, $3)
				 ORDER BY updated_at DESC, id DESC LIMIT $4`
			arguments = []any{scope.TenantID, cursor.At, cursor.ID, limit + 1}
		}
		rows, err := database.Query(ctx, query, arguments...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item Header
			if err := scanHeader(rows, &item); err != nil {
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
		return HeaderPage{}, classify(err)
	}
	return result, nil
}

func (repository *Repository) AttachHeaderEvidence(
	ctx context.Context,
	scope platformpostgres.Scope,
	headerID, objectID string,
) (Header, error) {
	if repository == nil || !validActorScope(scope) ||
		!validUUID(headerID) || !validUUID(objectID) {
		return Header{}, ErrInvalidInput
	}
	var result Header
	err := repository.transactions.WithinSerializableTenantTx(ctx, scope, func(database DBTX) error {
		return scanHeader(database.QueryRow(ctx, `
			UPDATE compliance.sender_headers AS header
			   SET evidence_object_id = object.id
			  FROM objectstore.objects AS object
			 WHERE header.tenant_id = $1 AND header.id = $2
			   AND header.status IN ('draft', 'correction_required')
			   AND object.tenant_id = $1 AND object.id = $3
			   AND object.state = 'available' AND object.scan_status = 'clean'
			RETURNING header.id, header.display_value, header.evidence_object_id,
				header.status, header.submitted_at, header.decided_at,
				header.created_at, header.updated_at
		`, scope.TenantID, headerID, objectID), &result)
	})
	if err != nil {
		return Header{}, classify(err)
	}
	return result, nil
}

func (repository *Repository) SubmitHeader(
	ctx context.Context,
	scope platformpostgres.Scope,
	id string,
) (Header, error) {
	if repository == nil || !validActorScope(scope) || !validUUID(id) {
		return Header{}, ErrInvalidInput
	}
	var result Header
	err := repository.transactions.WithinSerializableTenantTx(ctx, scope, func(database DBTX) error {
		return scanHeader(database.QueryRow(ctx, `
			UPDATE compliance.sender_headers
			   SET status = 'submitted', submitted_at = statement_timestamp()
			 WHERE tenant_id = $1 AND id = $2
			   AND status IN ('draft', 'correction_required')
			   AND evidence_object_id IS NOT NULL
			RETURNING id, display_value, evidence_object_id, status,
				submitted_at, decided_at, created_at, updated_at
		`, scope.TenantID, id), &result)
	})
	if err != nil {
		return Header{}, classify(err)
	}
	return result, nil
}

type Domain struct {
	ID                 string                    `json:"id"`
	Domain             string                    `json:"domain"`
	VerificationMethod string                    `json:"verification_method"`
	VerificationStatus string                    `json:"verification_status"`
	Status             onboarding.ApprovalStatus `json:"status"`
	VerifiedAt         *time.Time                `json:"verified_at,omitempty"`
	SubmittedAt        *time.Time                `json:"submitted_at,omitempty"`
	DecidedAt          *time.Time                `json:"decided_at,omitempty"`
	CreatedAt          time.Time                 `json:"created_at"`
	UpdatedAt          time.Time                 `json:"updated_at"`
}

type DomainPage struct {
	Items      []Domain `json:"items"`
	NextCursor string   `json:"next_cursor,omitempty"`
}

func (repository *Repository) CreateDomain(
	ctx context.Context,
	scope platformpostgres.Scope,
	id, domain, method string,
	challengeHash [32]byte,
) (Domain, error) {
	normalized := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if repository == nil || !validActorScope(scope) || !validUUID(id) ||
		!validDNSName(normalized) || !nonzeroHash(challengeHash) ||
		(method != "dns_txt" && method != "well_known_file") {
		return Domain{}, ErrInvalidInput
	}
	var result Domain
	err := repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		return scanDomain(database.QueryRow(ctx, `
			INSERT INTO compliance.verified_domains (
				id, deployment_id, tenant_id, normalized_domain,
				verification_method, challenge_token_hash, created_by
			) VALUES ($1, $2, $3, $4, $5, $6, $7)
			RETURNING id, normalized_domain, verification_method,
				verification_status, status, verified_at, submitted_at,
				decided_at, created_at, updated_at
		`, id, scope.DeploymentID, scope.TenantID, normalized, method,
			challengeHash[:], scope.ActorID), &result)
	})
	if err != nil {
		return Domain{}, classify(err)
	}
	return result, nil
}

func (repository *Repository) ListDomains(
	ctx context.Context,
	scope platformpostgres.Scope,
	page PageRequest,
) (DomainPage, error) {
	if repository == nil || !validReadScope(scope) {
		return DomainPage{}, ErrInvalidInput
	}
	limit, cursor, err := repository.cursors.parsePage(page)
	if err != nil {
		return DomainPage{}, err
	}
	result := DomainPage{Items: make([]Domain, 0, limit)}
	err = repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		query := `
			SELECT id, normalized_domain, verification_method,
				verification_status, status, verified_at, submitted_at,
				decided_at, created_at, updated_at
			  FROM compliance.verified_domains
			 WHERE tenant_id = $1
			 ORDER BY updated_at DESC, id DESC LIMIT $2`
		arguments := []any{scope.TenantID, limit + 1}
		if cursor != nil {
			query = `
				SELECT id, normalized_domain, verification_method,
					verification_status, status, verified_at, submitted_at,
					decided_at, created_at, updated_at
				  FROM compliance.verified_domains
				 WHERE tenant_id = $1 AND (updated_at, id) < ($2, $3)
				 ORDER BY updated_at DESC, id DESC LIMIT $4`
			arguments = []any{scope.TenantID, cursor.At, cursor.ID, limit + 1}
		}
		rows, err := database.Query(ctx, query, arguments...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item Domain
			if err := scanDomain(rows, &item); err != nil {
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
		return DomainPage{}, classify(err)
	}
	return result, nil
}

func (repository *Repository) SubmitDomain(
	ctx context.Context,
	scope platformpostgres.Scope,
	id string,
) (Domain, error) {
	if repository == nil || !validActorScope(scope) || !validUUID(id) {
		return Domain{}, ErrInvalidInput
	}
	var result Domain
	err := repository.transactions.WithinSerializableTenantTx(ctx, scope, func(database DBTX) error {
		return scanDomain(database.QueryRow(ctx, `
			UPDATE compliance.verified_domains
			   SET status = 'submitted', submitted_at = statement_timestamp()
			 WHERE tenant_id = $1 AND id = $2
			   AND status IN ('draft', 'correction_required')
			RETURNING id, normalized_domain, verification_method,
				verification_status, status, verified_at, submitted_at,
				decided_at, created_at, updated_at
		`, scope.TenantID, id), &result)
	})
	if err != nil {
		return Domain{}, classify(err)
	}
	return result, nil
}

func scanHeader(row Row, target *Header) error {
	return row.Scan(
		&target.ID, &target.DisplayValue, &target.EvidenceObjectID, &target.Status,
		&target.SubmittedAt, &target.DecidedAt, &target.CreatedAt, &target.UpdatedAt,
	)
}

func scanDomain(row Row, target *Domain) error {
	return row.Scan(
		&target.ID, &target.Domain, &target.VerificationMethod,
		&target.VerificationStatus, &target.Status, &target.VerifiedAt,
		&target.SubmittedAt, &target.DecidedAt, &target.CreatedAt, &target.UpdatedAt,
	)
}
