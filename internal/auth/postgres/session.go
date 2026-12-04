package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/kosmazlabs/smsforge/internal/auth/session"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const maximumSessionTTL = 24 * time.Hour

type SessionRepository struct {
	runner       scopedRunner
	deploymentID string
}

// NewSessionRepository wires the production transaction-scoped platform Pool.
// Repository methods never expose the underlying pgx pool and can access the
// database only through deployment-scoped transactions.
func NewSessionRepository(pool *platformpostgres.Pool, deploymentID string) (*SessionRepository, error) {
	runner, err := newRunner(pool, deploymentID)
	if err != nil {
		return nil, err
	}
	return newSessionRepository(runner, deploymentID)
}

func newSessionRepository(runner scopedRunner, deploymentID string) (*SessionRepository, error) {
	if runner == nil || !validUUID(deploymentID) {
		return nil, ErrInvalidConfig
	}
	return &SessionRepository{runner: runner, deploymentID: deploymentID}, nil
}

func (repository *SessionRepository) Create(ctx context.Context, record session.Record) error {
	if err := validateSessionRecord(record); err != nil {
		return err
	}
	scope, err := transactionScope(ctx, repository.deploymentID, record.SubjectID, true)
	if err != nil {
		return err
	}
	return mapStoreError(repository.runner.WithinDeployment(ctx, scope, func(tx transaction) error {
		var created bool
		err := tx.QueryRow(ctx, `
			SELECT iam.control_bff_session_create_v2($1, $2, $3, $4, $5, $6)
		`, record.SessionHash[:], record.CSRFHash[:], record.SubjectID,
			record.AuthSessionID, record.CreatedAt.UTC(), record.ExpiresAt.UTC()).Scan(&created)
		if err != nil {
			return err
		}
		if !created {
			return ErrUnavailable
		}
		return nil
	}))
}

func (repository *SessionRepository) FindBySessionHash(
	ctx context.Context,
	hash [sha256.Size]byte,
) (session.Record, error) {
	scope, err := transactionScope(ctx, repository.deploymentID, "", false)
	if err != nil {
		return session.Record{}, err
	}
	var record session.Record
	err = repository.runner.WithinDeployment(ctx, scope, func(tx transaction) error {
		var sessionHash, csrfHash []byte
		err := tx.QueryRow(ctx, `
			SELECT session_hash, csrf_hash, subject_id, auth_session_id,
			       issued_at, expires_at, revoked_at
			  FROM iam.control_bff_session_find_v2($1)
		`, hash[:]).Scan(
			&sessionHash, &csrfHash, &record.SubjectID, &record.AuthSessionID,
			&record.CreatedAt, &record.ExpiresAt, &record.RevokedAt,
		)
		if err != nil {
			return err
		}
		if len(sessionHash) != sha256.Size || len(csrfHash) != sha256.Size {
			return ErrUnavailable
		}
		copy(record.SessionHash[:], sessionHash)
		copy(record.CSRFHash[:], csrfHash)
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, ErrNotFound) {
		return session.Record{}, session.ErrNotFound
	}
	if err != nil {
		return session.Record{}, mapStoreError(err)
	}
	if err := validateSessionRecord(record); err != nil || record.SessionHash != hash {
		return session.Record{}, ErrUnavailable
	}
	return record, nil
}

func (repository *SessionRepository) Rotate(
	ctx context.Context,
	oldHash [sha256.Size]byte,
	replacement session.Record,
) error {
	if err := validateSessionRecord(replacement); err != nil {
		return err
	}
	scope, err := transactionScope(ctx, repository.deploymentID, "", false)
	if err != nil {
		return err
	}
	err = repository.runner.WithinDeployment(ctx, scope, func(tx transaction) error {
		var rotated bool
		if err := tx.QueryRow(ctx, `
			SELECT iam.control_bff_session_rotate_v2($1, $2, $3, $4, $5)
		`, oldHash[:], replacement.SessionHash[:], replacement.CSRFHash[:],
			replacement.CreatedAt.UTC(), replacement.ExpiresAt.UTC()).Scan(&rotated); err != nil {
			return err
		}
		if !rotated {
			return session.ErrNotFound
		}
		return nil
	})
	if errors.Is(err, session.ErrNotFound) {
		return session.ErrNotFound
	}
	return mapStoreError(err)
}

func (repository *SessionRepository) Revoke(
	ctx context.Context,
	hash [sha256.Size]byte,
	revokedAt time.Time,
	reason string,
) error {
	scope, err := transactionScope(ctx, repository.deploymentID, "", false)
	if err != nil {
		return err
	}
	err = repository.runner.WithinDeployment(ctx, scope, func(tx transaction) error {
		var revoked bool
		if err := tx.QueryRow(ctx, `
			SELECT iam.control_bff_session_revoke_v2($1, $2, $3)
		`, hash[:], revokedAt.UTC(), reason).Scan(&revoked); err != nil {
			return err
		}
		if !revoked {
			return session.ErrNotFound
		}
		return nil
	})
	if errors.Is(err, session.ErrNotFound) {
		return session.ErrNotFound
	}
	return mapStoreError(err)
}

func (repository *SessionRepository) RevokeSubject(
	ctx context.Context,
	subjectID string,
	revokedAt time.Time,
	reason string,
) error {
	if !validUUID(subjectID) {
		return ErrInvalidScope
	}
	scope, err := transactionScope(ctx, repository.deploymentID, subjectID, true)
	if err != nil {
		return err
	}
	return mapStoreError(repository.runner.WithinDeployment(ctx, scope, func(tx transaction) error {
		var affected int64
		return tx.QueryRow(ctx, `
			SELECT iam.control_bff_session_revoke_subject_v2($1, $2, $3)
		`, subjectID, revokedAt.UTC(), reason).Scan(&affected)
	}))
}

func validateSessionRecord(record session.Record) error {
	if !validUUID(record.SubjectID) || !validUUID(record.AuthSessionID) ||
		record.SessionHash == ([sha256.Size]byte{}) || record.CSRFHash == ([sha256.Size]byte{}) ||
		record.SessionHash == record.CSRFHash || record.CreatedAt.IsZero() ||
		!record.ExpiresAt.After(record.CreatedAt) ||
		record.ExpiresAt.Sub(record.CreatedAt) > maximumSessionTTL {
		return ErrInvalidScope
	}
	return nil
}

var _ session.Repository = (*SessionRepository)(nil)
