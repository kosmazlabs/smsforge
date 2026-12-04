package postgres

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

var (
	fieldKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{1,62}$`)
	colorPattern    = regexp.MustCompile(`^#[0-9A-Fa-f]{6}$`)
)

type NamedRecord struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Color       string    `json:"color,omitempty"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type NamedPage struct {
	Items      []NamedRecord `json:"items"`
	NextCursor string        `json:"next_cursor,omitempty"`
}

func (repository *Repository) CreateList(
	ctx context.Context,
	scope platformpostgres.Scope,
	id, name, description string,
) (NamedRecord, error) {
	name = strings.TrimSpace(name)
	if repository == nil || !validActorScope(scope) || !validUUID(id) ||
		len(name) < 1 || len(name) > 200 || len(description) > 1000 {
		return NamedRecord{}, ErrInvalidInput
	}
	var result NamedRecord
	err := repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		return database.QueryRow(ctx, `
			INSERT INTO contacts.lists (
				id, deployment_id, tenant_id, name, name_normalized,
				description, created_by
			) VALUES ($1, $2, $3, $4, $5, $6, $7)
			RETURNING id, name, coalesce(description, ''), ''::text,
				status, created_at, updated_at
		`, id, scope.DeploymentID, scope.TenantID, name,
			strings.ToLower(name), nullableString(description), scope.ActorID,
		).Scan(
			&result.ID, &result.Name, &result.Description, &result.Color,
			&result.Status, &result.CreatedAt, &result.UpdatedAt,
		)
	})
	if err != nil {
		return NamedRecord{}, classify(err)
	}
	return result, nil
}

func (repository *Repository) ListLists(
	ctx context.Context,
	scope platformpostgres.Scope,
	page PageRequest,
) (NamedPage, error) {
	return repository.listNamed(ctx, scope, page, "lists")
}

func (repository *Repository) CreateTag(
	ctx context.Context,
	scope platformpostgres.Scope,
	id, name, color string,
) (NamedRecord, error) {
	name = strings.TrimSpace(name)
	if repository == nil || !validActorScope(scope) || !validUUID(id) ||
		len(name) < 1 || len(name) > 200 ||
		(color != "" && !colorPattern.MatchString(color)) {
		return NamedRecord{}, ErrInvalidInput
	}
	var result NamedRecord
	err := repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		return database.QueryRow(ctx, `
			INSERT INTO contacts.tags (
				id, deployment_id, tenant_id, name, name_normalized,
				color, created_by
			) VALUES ($1, $2, $3, $4, $5, $6, $7)
			RETURNING id, name, ''::text, coalesce(color, ''),
				status, created_at, updated_at
		`, id, scope.DeploymentID, scope.TenantID, name,
			strings.ToLower(name), nullableString(color), scope.ActorID,
		).Scan(
			&result.ID, &result.Name, &result.Description, &result.Color,
			&result.Status, &result.CreatedAt, &result.UpdatedAt,
		)
	})
	if err != nil {
		return NamedRecord{}, classify(err)
	}
	return result, nil
}

func (repository *Repository) ListTags(
	ctx context.Context,
	scope platformpostgres.Scope,
	page PageRequest,
) (NamedPage, error) {
	return repository.listNamed(ctx, scope, page, "tags")
}

func (repository *Repository) listNamed(
	ctx context.Context,
	scope platformpostgres.Scope,
	page PageRequest,
	kind string,
) (NamedPage, error) {
	if repository == nil || !validReadScope(scope) {
		return NamedPage{}, ErrInvalidInput
	}
	limit, cursor, err := repository.cursors.parse(page)
	if err != nil {
		return NamedPage{}, err
	}
	var table, projection string
	switch kind {
	case "lists":
		table = "contacts.lists"
		projection = "id, name, coalesce(description, ''), ''::text, status, created_at, updated_at"
	case "tags":
		table = "contacts.tags"
		projection = "id, name, ''::text, coalesce(color, ''), status, created_at, updated_at"
	default:
		return NamedPage{}, ErrInvalidInput
	}
	result := NamedPage{Items: make([]NamedRecord, 0, limit)}
	err = repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		query := "SELECT " + projection + " FROM " + table +
			" WHERE tenant_id = $1 ORDER BY updated_at DESC, id DESC LIMIT $2"
		arguments := []any{scope.TenantID, limit + 1}
		if cursor != nil {
			query = "SELECT " + projection + " FROM " + table +
				" WHERE tenant_id = $1 AND (updated_at, id) < ($2, $3)" +
				" ORDER BY updated_at DESC, id DESC LIMIT $4"
			arguments = []any{scope.TenantID, cursor.At, cursor.ID, limit + 1}
		}
		rows, err := database.Query(ctx, query, arguments...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item NamedRecord
			if err := rows.Scan(
				&item.ID, &item.Name, &item.Description, &item.Color,
				&item.Status, &item.CreatedAt, &item.UpdatedAt,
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
		return NamedPage{}, classify(err)
	}
	return result, nil
}

type CustomField struct {
	ID              string          `json:"id"`
	FieldKey        string          `json:"field_key"`
	DisplayName     string          `json:"display_name"`
	DataType        string          `json:"data_type"`
	ValidationRules json.RawMessage `json:"validation_rules"`
	Status          string          `json:"status"`
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
}

func (repository *Repository) CreateCustomField(
	ctx context.Context,
	scope platformpostgres.Scope,
	field CustomField,
) (CustomField, error) {
	field.DisplayName = strings.TrimSpace(field.DisplayName)
	if repository == nil || !validActorScope(scope) || !validUUID(field.ID) ||
		!fieldKeyPattern.MatchString(field.FieldKey) ||
		len(field.DisplayName) < 1 || len(field.DisplayName) > 200 ||
		!validFieldType(field.DataType) ||
		!validCustomFieldRules(field.ValidationRules) {
		return CustomField{}, ErrInvalidInput
	}
	var result CustomField
	err := repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		return database.QueryRow(ctx, `
			INSERT INTO contacts.custom_field_definitions (
				id, deployment_id, tenant_id, field_key, display_name,
				data_type, validation_rules, created_by
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			RETURNING id, field_key, display_name, data_type,
				validation_rules, status, created_at, updated_at
		`, field.ID, scope.DeploymentID, scope.TenantID, field.FieldKey,
			field.DisplayName, field.DataType, field.ValidationRules, scope.ActorID,
		).Scan(
			&result.ID, &result.FieldKey, &result.DisplayName, &result.DataType,
			&result.ValidationRules, &result.Status, &result.CreatedAt,
			&result.UpdatedAt,
		)
	})
	if err != nil {
		return CustomField{}, classify(err)
	}
	return result, nil
}

func validCustomFieldRules(value json.RawMessage) bool {
	if len(value) == 0 || len(value) > 16*1024 {
		return false
	}
	var object map[string]any
	return json.Unmarshal(value, &object) == nil && object != nil && len(object) <= 64
}

func (repository *Repository) AddListMember(
	ctx context.Context,
	scope platformpostgres.Scope,
	id, listID, contactID string,
) error {
	return repository.insertRelation(ctx, scope, "list", id, listID, contactID)
}

func (repository *Repository) AddContactTag(
	ctx context.Context,
	scope platformpostgres.Scope,
	id, contactID, tagID string,
) error {
	return repository.insertRelation(ctx, scope, "tag", id, contactID, tagID)
}

func (repository *Repository) insertRelation(
	ctx context.Context,
	scope platformpostgres.Scope,
	kind, id, leftID, rightID string,
) error {
	if repository == nil || !validActorScope(scope) || !validUUID(id) ||
		!validUUID(leftID) || !validUUID(rightID) {
		return ErrInvalidInput
	}
	var query string
	switch kind {
	case "list":
		query = `
			INSERT INTO contacts.list_members (
				id, deployment_id, tenant_id, list_id, contact_id, added_by
			) VALUES ($1, $2, $3, $4, $5, $6)`
	case "tag":
		query = `
			INSERT INTO contacts.contact_tags (
				id, deployment_id, tenant_id, contact_id, tag_id, added_by
			) VALUES ($1, $2, $3, $4, $5, $6)`
	default:
		return ErrInvalidInput
	}
	err := repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		_, err := database.Exec(ctx, query, id, scope.DeploymentID,
			scope.TenantID, leftID, rightID, scope.ActorID)
		return err
	})
	return classify(err)
}

func (repository *Repository) RemoveListMember(
	ctx context.Context,
	scope platformpostgres.Scope,
	listID, contactID string,
) error {
	if repository == nil || !validActorScope(scope) ||
		!validUUID(listID) || !validUUID(contactID) {
		return ErrInvalidInput
	}
	err := repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		affected, err := database.Exec(ctx, `
			DELETE FROM contacts.list_members
			 WHERE tenant_id = $1 AND list_id = $2 AND contact_id = $3
		`, scope.TenantID, listID, contactID)
		if err != nil {
			return err
		}
		if affected != 1 {
			return ErrNotFound
		}
		return nil
	})
	if errorsIsDomain(err) {
		return err
	}
	return classify(err)
}

func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func validFieldType(value string) bool {
	switch value {
	case "text", "number", "boolean", "date", "enum":
		return true
	default:
		return false
	}
}

func errorsIsDomain(err error) bool {
	return err == ErrNotFound || err == ErrInvalidInput
}
