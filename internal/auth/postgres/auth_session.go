package postgres

import (
	"context"
	"errors"
	"time"

	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
	"github.com/jackc/pgx/v5"
)

type AuthSessionReader struct {
	runner       scopedRunner
	deploymentID string
}

func NewAuthSessionReader(pool *platformpostgres.Pool, deploymentID string) (*AuthSessionReader, error) {
	runner, err := newRunner(pool, deploymentID)
	if err != nil {
		return nil, err
	}
	return &AuthSessionReader{runner: runner, deploymentID: deploymentID}, nil
}

func (reader *AuthSessionReader) ReadAuthSession(ctx context.Context, subjectID, sessionID string, at time.Time) (authhttp.AuthSessionState, error) {
	if reader == nil || reader.runner == nil || !validUUID(subjectID) || !validUUID(sessionID) || at.IsZero() {
		return authhttp.AuthSessionState{}, ErrInvalidScope
	}
	scope, err := transactionScope(ctx, reader.deploymentID, subjectID, true)
	if err != nil {
		return authhttp.AuthSessionState{}, err
	}
	var state authhttp.AuthSessionState
	err = reader.runner.WithinDeployment(ctx, scope, func(tx transaction) error {
		return tx.QueryRow(ctx, `
			SELECT subject_id,auth_session_id,assurance_level,password_change_required,valid_until
			  FROM iam.control_auth_session_state_v1($1,$2,$3)
		`, subjectID, sessionID, at.UTC()).Scan(&state.SubjectID, &state.SessionID, &state.AssuranceLevel, &state.PasswordChangeRequired, &state.ValidUntil)
	})
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, ErrNotFound) {
		return authhttp.AuthSessionState{}, authhttp.ErrUnauthorized
	}
	if err != nil {
		return authhttp.AuthSessionState{}, mapStoreError(err)
	}
	if state.SubjectID != subjectID || state.SessionID != sessionID ||
		(state.AssuranceLevel != "aal1" && state.AssuranceLevel != "aal2") ||
		!state.ValidUntil.After(at) || state.ValidUntil.After(at.Add(24*time.Hour+30*time.Second)) {
		return authhttp.AuthSessionState{}, authhttp.ErrUnauthorized
	}
	return state, nil
}

var _ authhttp.AuthSessionReader = (*AuthSessionReader)(nil)
