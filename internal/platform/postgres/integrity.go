package postgres

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/kosmazlabs/smsforge/internal/platform/config"
)

const runtimeIntegrityQuery = `
	SELECT applied_migration_version, rls_migration_checksum
	FROM platform.runtime_integrity()
`

type rowQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// RuntimeIntegritySource reads release evidence through one bounded database
// function. It never trusts environment variables or grants application roles
// direct access to the migration ledger.
type RuntimeIntegritySource struct {
	queryer rowQueryer
}

func NewRuntimeIntegritySource(pool *Pool) (*RuntimeIntegritySource, error) {
	if pool == nil || pool.inner == nil {
		return nil, ErrInvalidConfig
	}
	return newRuntimeIntegritySource(pool.inner)
}

func newRuntimeIntegritySource(queryer rowQueryer) (*RuntimeIntegritySource, error) {
	if queryer == nil {
		return nil, ErrInvalidConfig
	}
	return &RuntimeIntegritySource{queryer: queryer}, nil
}

func (source *RuntimeIntegritySource) Current(ctx context.Context) (config.RuntimeIntegrity, error) {
	if source == nil || source.queryer == nil || ctx == nil {
		return config.RuntimeIntegrity{}, ErrUnavailable
	}
	var result config.RuntimeIntegrity
	if err := source.queryer.QueryRow(ctx, runtimeIntegrityQuery).Scan(
		&result.AppliedMigrationVersion,
		&result.RLSMigrationChecksum,
	); err != nil {
		return config.RuntimeIntegrity{}, ErrUnavailable
	}
	if !validMigrationVersion(result.AppliedMigrationVersion) ||
		!validSHA256Digest(result.RLSMigrationChecksum) {
		return config.RuntimeIntegrity{}, ErrUnavailable
	}
	return result, nil
}

func validMigrationVersion(value string) bool {
	if len(value) != 14 {
		return false
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func validSHA256Digest(value string) bool {
	if len(value) != len("sha256:")+64 || !strings.HasPrefix(value, "sha256:") {
		return false
	}
	for _, character := range value[len("sha256:"):] {
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return true
}
