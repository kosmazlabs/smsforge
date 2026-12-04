package postgres

import (
	"context"
	"encoding/json"
	"time"

	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	maxCiphertextBytes = 64 * 1024
	maxAttributesBytes = 256 * 1024
)

type ProtectedContact struct {
	ID                   string
	MSISDNCiphertext     json.RawMessage
	MSISDNToken          [32]byte
	FirstNameCiphertext  json.RawMessage
	LastNameCiphertext   json.RawMessage
	AttributesCiphertext json.RawMessage
	Source               string
}

// Contact deliberately omits ciphertext and deterministic tokens. Decryption
// belongs to an explicit PII port and full MSISDN values are never list output.
type Contact struct {
	ID        string    `json:"id"`
	Source    string    `json:"source"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type ContactPage struct {
	Items      []Contact `json:"items"`
	NextCursor string    `json:"next_cursor,omitempty"`
}

func (repository *Repository) CreateContact(
	ctx context.Context,
	scope platformpostgres.Scope,
	input ProtectedContact,
) (Contact, error) {
	if repository == nil || !validActorScope(scope) || !validUUID(input.ID) ||
		!nonzeroToken(input.MSISDNToken) ||
		!validJSONObject(input.MSISDNCiphertext, maxCiphertextBytes, false) ||
		!validJSONObject(input.FirstNameCiphertext, maxCiphertextBytes, true) ||
		!validJSONObject(input.LastNameCiphertext, maxCiphertextBytes, true) ||
		!validJSONObject(input.AttributesCiphertext, maxAttributesBytes, false) ||
		!validContactSource(input.Source) {
		return Contact{}, ErrInvalidInput
	}
	var result Contact
	err := repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		return database.QueryRow(ctx, `
			INSERT INTO contacts.contacts (
				id, deployment_id, tenant_id, msisdn_ciphertext, msisdn_token,
				first_name_ciphertext, last_name_ciphertext,
				attributes_ciphertext, source, created_by
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			RETURNING id, source, status, created_at, updated_at
		`, input.ID, scope.DeploymentID, scope.TenantID,
			input.MSISDNCiphertext, input.MSISDNToken[:],
			nullableJSON(input.FirstNameCiphertext),
			nullableJSON(input.LastNameCiphertext),
			input.AttributesCiphertext, input.Source, scope.ActorID,
		).Scan(
			&result.ID, &result.Source, &result.Status,
			&result.CreatedAt, &result.UpdatedAt,
		)
	})
	if err != nil {
		return Contact{}, classify(err)
	}
	return result, nil
}

func (repository *Repository) ListContacts(
	ctx context.Context,
	scope platformpostgres.Scope,
	page PageRequest,
) (ContactPage, error) {
	if repository == nil || !validReadScope(scope) {
		return ContactPage{}, ErrInvalidInput
	}
	limit, cursor, err := repository.cursors.parse(page)
	if err != nil {
		return ContactPage{}, err
	}
	result := ContactPage{Items: make([]Contact, 0, limit)}
	err = repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		query := `
			SELECT id, source, status, created_at, updated_at
			  FROM contacts.contacts
			 WHERE tenant_id = $1 AND status <> 'deleted'
			 ORDER BY updated_at DESC, id DESC LIMIT $2`
		arguments := []any{scope.TenantID, limit + 1}
		if cursor != nil {
			query = `
				SELECT id, source, status, created_at, updated_at
				  FROM contacts.contacts
				 WHERE tenant_id = $1 AND status <> 'deleted'
				   AND (updated_at, id) < ($2, $3)
				 ORDER BY updated_at DESC, id DESC LIMIT $4`
			arguments = []any{scope.TenantID, cursor.At, cursor.ID, limit + 1}
		}
		rows, err := database.Query(ctx, query, arguments...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item Contact
			if err := rows.Scan(
				&item.ID, &item.Source, &item.Status,
				&item.CreatedAt, &item.UpdatedAt,
			); err != nil {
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
		return ContactPage{}, classify(err)
	}
	return result, nil
}

func validJSONObject(value json.RawMessage, maximum int, nullable bool) bool {
	if len(value) == 0 {
		return nullable
	}
	if len(value) > maximum {
		return false
	}
	var object map[string]any
	return json.Unmarshal(value, &object) == nil && object != nil
}

func nullableJSON(value json.RawMessage) any {
	if len(value) == 0 {
		return nil
	}
	return value
}

func nonzeroToken(value [32]byte) bool {
	var zero [32]byte
	return value != zero
}

func validContactSource(value string) bool {
	switch value {
	case "manual", "csv", "xlsx", "api", "sync":
		return true
	default:
		return false
	}
}
