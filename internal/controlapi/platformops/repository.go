package platformops

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

type PostgresRepository struct {
	pool         *platformpg.Pool
	deploymentID string
	cursors      cursorCodec
}

func NewRepository(
	pool *platformpg.Pool,
	deploymentID string,
	cursorKey []byte,
) (*PostgresRepository, error) {
	if pool == nil || !validUUID(deploymentID) || len(cursorKey) < 32 {
		return nil, ErrInvalidConfig
	}
	return &PostgresRepository{
		pool: pool, deploymentID: deploymentID,
		cursors: cursorCodec{key: append([]byte(nil), cursorKey...)},
	}, nil
}

func (repository *PostgresRepository) Session(
	ctx context.Context,
	scope platformpg.Scope,
	at time.Time,
) (Session, error) {
	if !repository.validScope(ctx, scope) || at.IsZero() {
		return Session{}, ErrInvalidRequest
	}
	result := Session{Roles: []SessionRole{}, Permissions: []string{}}
	permissionSet := make(map[string]struct{})
	err := repository.pool.WithinDeploymentTx(ctx, scope, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT membership_id::text, role_code, permissions, valid_until
			  FROM platform.control_platform_session_v1($1,$2,$3,$4)
		`, scope.DeploymentID, scope.ActorID, scope.RequestID, at.UTC())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var role SessionRole
			if err := rows.Scan(
				&role.MembershipID, &role.RoleCode,
				&role.Permissions, &role.ValidUntil,
			); err != nil {
				return err
			}
			if !validUUID(role.MembershipID) || !validRoleCode(role.RoleCode) ||
				len(role.Permissions) > 128 {
				return ErrUnavailable
			}
			for _, permission := range role.Permissions {
				if !validPermission(permission) {
					return ErrUnavailable
				}
				permissionSet[permission] = struct{}{}
			}
			result.Roles = append(result.Roles, role)
		}
		return rows.Err()
	})
	if err != nil {
		return Session{}, classify(err)
	}
	if len(result.Roles) == 0 {
		return Session{}, ErrForbidden
	}
	for _, role := range result.Roles {
		for _, permission := range role.Permissions {
			if _, exists := permissionSet[permission]; !exists {
				continue
			}
			result.Permissions = append(result.Permissions, permission)
			delete(permissionSet, permission)
		}
	}
	return result, nil
}

func (repository *PostgresRepository) Page(
	ctx context.Context,
	scope platformpg.Scope,
	request PageRequest,
) (Page, error) {
	if !repository.validScope(ctx, scope) || !ValidResource(request.Resource) ||
		(request.TenantID != "" && !validUUID(request.TenantID)) {
		return Page{}, ErrInvalidRequest
	}
	limit, cursor, err := repository.cursors.parse(request)
	if err != nil {
		return Page{}, err
	}
	var tenantFilter any
	if request.TenantID != "" {
		tenantFilter = request.TenantID
	}
	var cursorAt, cursorID any
	if cursor != nil {
		cursorAt, cursorID = cursor.At.UTC(), cursor.ID
	}
	result := Page{Resource: request.Resource, Items: []Item{}}
	err = repository.pool.WithinDeploymentTx(ctx, scope, func(tx pgx.Tx) error {
		rows, queryErr := tx.Query(ctx, `
			SELECT id::text, COALESCE(tenant_id::text, ''), title, status,
			       summary, occurred_at, facts
			  FROM platform.control_ops_page_v1(
			       $1,$2,$3,$4,$5,$6,$7,$8
			  )
		`, scope.DeploymentID, scope.ActorID, scope.RequestID,
			string(request.Resource), tenantFilter, cursorAt, cursorID, limit+1)
		if queryErr != nil {
			return queryErr
		}
		defer rows.Close()
		for rows.Next() {
			var item Item
			var facts []byte
			if scanErr := rows.Scan(
				&item.ID, &item.TenantID, &item.Title, &item.Status,
				&item.Summary, &item.OccurredAt, &facts,
			); scanErr != nil {
				return scanErr
			}
			if !validItem(item, facts) {
				clear(facts)
				return ErrUnavailable
			}
			item.Facts = append(json.RawMessage(nil), facts...)
			clear(facts)
			result.Items = append(result.Items, item)
		}
		return rows.Err()
	})
	if err != nil {
		return Page{}, classify(err)
	}
	if len(result.Items) > limit {
		result.Items = result.Items[:limit]
		marker := result.Items[len(result.Items)-1]
		result.NextCursor = repository.cursors.encode(
			request.Resource, request.TenantID, marker.OccurredAt, marker.ID,
		)
	}
	return result, nil
}

func (repository *PostgresRepository) Review(
	ctx context.Context,
	scope platformpg.Scope,
	input ReviewInput,
) (ReviewResult, error) {
	if !repository.validScope(ctx, scope) || !validReview(input) {
		return ReviewResult{}, ErrInvalidRequest
	}
	reviewID := deterministicReviewID(scope.ActorID, input)
	var result ReviewResult
	err := repository.pool.WithinDeploymentTx(ctx, scope, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT review_id::text, target_id::text, request_id::text,
			       replayed, created_at
			  FROM platform.control_apply_review_v1(
			       $1,$2,$3,$4,$5,$6,$7,$8,$9,$10
			  )
		`, scope.DeploymentID, scope.ActorID, scope.RequestID,
			reviewID, input.Kind, input.TargetID, input.Decision,
			input.ReasonCode, input.ReasonText, input.PolicyVersion,
		).Scan(
			&result.ReviewID, &result.TargetID, &result.RequestID,
			&result.Replayed, &result.CreatedAt,
		)
	})
	if err != nil {
		return ReviewResult{}, classify(err)
	}
	if !validUUID(result.ReviewID) || result.ReviewID != reviewID ||
		result.TargetID != input.TargetID || !validUUID(result.RequestID) ||
		result.CreatedAt.IsZero() {
		return ReviewResult{}, ErrUnavailable
	}
	return result, nil
}

func (repository *PostgresRepository) validScope(
	ctx context.Context,
	scope platformpg.Scope,
) bool {
	return repository != nil && repository.pool != nil && ctx != nil &&
		scope.DeploymentID == repository.deploymentID &&
		validUUID(scope.DeploymentID) && scope.TenantID == "" &&
		validUUID(scope.ActorID) && validUUID(scope.RequestID)
}

type cursorValue struct {
	Resource Resource  `json:"resource"`
	TenantID string    `json:"tenant_id,omitempty"`
	At       time.Time `json:"at"`
	ID       string    `json:"id"`
}

type cursorCodec struct{ key []byte }

func (codec cursorCodec) parse(request PageRequest) (int, *cursorValue, error) {
	limit := request.Limit
	if limit == 0 {
		limit = DefaultPageSize
	}
	if limit < 1 || limit > MaxPageSize {
		return 0, nil, ErrInvalidRequest
	}
	if request.Cursor == "" {
		return limit, nil, nil
	}
	value, err := codec.decode(request.Cursor)
	if err != nil || value.Resource != request.Resource || value.TenantID != request.TenantID {
		return 0, nil, ErrInvalidCursor
	}
	return limit, &value, nil
}

func (codec cursorCodec) encode(
	resource Resource,
	tenantID string,
	at time.Time,
	id string,
) string {
	payload, _ := json.Marshal(cursorValue{
		Resource: resource, TenantID: tenantID, At: at.UTC(), ID: id,
	})
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, codec.key)
	_, _ = mac.Write([]byte(encoded))
	return encoded + "." + hex.EncodeToString(mac.Sum(nil))
}

func (codec cursorCodec) decode(raw string) (cursorValue, error) {
	if len(raw) < 65 || len(raw) > 768 {
		return cursorValue{}, ErrInvalidCursor
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 2 || len(parts[1]) != 64 {
		return cursorValue{}, ErrInvalidCursor
	}
	signature, err := hex.DecodeString(parts[1])
	if err != nil {
		return cursorValue{}, ErrInvalidCursor
	}
	mac := hmac.New(sha256.New, codec.key)
	_, _ = mac.Write([]byte(parts[0]))
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return cursorValue{}, ErrInvalidCursor
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(payload) > 512 {
		return cursorValue{}, ErrInvalidCursor
	}
	var value cursorValue
	if json.Unmarshal(payload, &value) != nil || !ValidResource(value.Resource) ||
		value.At.IsZero() || !validUUID(value.ID) ||
		(value.TenantID != "" && !validUUID(value.TenantID)) {
		return cursorValue{}, ErrInvalidCursor
	}
	return value, nil
}

func deterministicReviewID(actorID string, input ReviewInput) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte("sms/platform-review/idempotency/v1\x00"))
	for _, value := range []string{
		actorID, input.Kind, input.TargetID, input.IdempotencyKey,
	} {
		_, _ = hash.Write([]byte(value))
		_, _ = hash.Write([]byte{0})
	}
	raw := hash.Sum(nil)[:16]
	raw[6], raw[8] = (raw[6]&0x0f)|0x50, (raw[8]&0x3f)|0x80
	encoded := hex.EncodeToString(raw)
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		encoded[:8], encoded[8:12], encoded[12:16], encoded[16:20], encoded[20:],
	)
}

func classify(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrInvalidRequest) || errors.Is(err, ErrUnavailable) {
		return err
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var databaseError *pgconn.PgError
	if errors.As(err, &databaseError) {
		switch databaseError.Code {
		case "P0002":
			return ErrNotFound
		case "22023":
			return ErrInvalidRequest
		case "23505":
			return ErrConflict
		case "42501":
			return ErrForbidden
		case "40001", "40P01":
			return ErrUnavailable
		}
	}
	if errors.Is(err, platformpg.ErrInvalidScope) {
		return ErrForbidden
	}
	return ErrUnavailable
}

func validReview(input ReviewInput) bool {
	if !validUUID(input.TargetID) ||
		(input.Kind != "application" && input.Kind != "header" && input.Kind != "domain") ||
		len(input.ReasonText) < 1 || len(input.ReasonText) > 1000 ||
		strings.TrimSpace(input.ReasonText) == "" ||
		len(input.PolicyVersion) < 1 || len(input.PolicyVersion) > 128 ||
		strings.TrimSpace(input.PolicyVersion) != input.PolicyVersion ||
		strings.ContainsAny(input.PolicyVersion, "\x00\r\n\t") ||
		!validReason(input.ReasonCode) || !validIdempotencyKey(input.IdempotencyKey) {
		return false
	}
	allowed := map[string]struct{}{
		"start_review": {}, "request_correction": {}, "approve": {}, "reject": {},
	}
	if input.Kind != "application" {
		allowed["suspend"] = struct{}{}
	}
	_, ok := allowed[input.Decision]
	return ok
}

func validItem(item Item, facts []byte) bool {
	trimmed := strings.TrimSpace(string(facts))
	return validUUID(item.ID) && (item.TenantID == "" || validUUID(item.TenantID)) &&
		item.Title != "" && item.Status != "" && item.Summary != "" &&
		!item.OccurredAt.IsZero() && len(facts) >= 2 && len(facts) <= MaxJSONBytes &&
		json.Valid(facts) && strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}")
}

func validRoleCode(value string) bool {
	return len(value) >= 3 && len(value) <= 64 && validIdentifier(value)
}

func validPermission(value string) bool {
	if len(value) < 3 || len(value) > 128 || strings.HasPrefix(value, ".") ||
		strings.HasSuffix(value, ".") || !strings.Contains(value, ".") {
		return false
	}
	for _, part := range strings.Split(value, ".") {
		if !validIdentifier(part) {
			return false
		}
	}
	return true
}

func validIdentifier(value string) bool {
	if value == "" || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for _, character := range value[1:] {
		if (character < 'a' || character > 'z') &&
			(character < '0' || character > '9') && character != '_' {
			return false
		}
	}
	return true
}

func validReason(value string) bool {
	return len(value) >= 2 && len(value) <= 63 && validIdentifier(value)
}

func validIdempotencyKey(value string) bool {
	if len(value) < 16 || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if (character < 'a' || character > 'z') &&
			(character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') &&
			!strings.ContainsRune("._:-", character) {
			return false
		}
	}
	return true
}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' ||
		value[18] != '-' || value[23] != '-' {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !((character >= '0' && character <= '9') ||
			(character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return value[14] >= '1' && value[14] <= '8' &&
		strings.ContainsRune("89ab", rune(value[19]))
}
