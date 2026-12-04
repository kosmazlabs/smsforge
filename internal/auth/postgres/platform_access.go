package postgres

import (
	"context"
	"time"

	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

// PlatformAccessChecker enables a platform-only operator to bootstrap a BFF
// session without inventing a tenant membership. The RPC performs the active
// profile, membership window and platform-role checks atomically.
type PlatformAccessChecker struct {
	runner       scopedRunner
	deploymentID string
}

func NewPlatformAccessChecker(
	pool *platformpg.Pool,
	deploymentID string,
) (*PlatformAccessChecker, error) {
	runner, err := newRunner(pool, deploymentID)
	if err != nil {
		return nil, err
	}
	return &PlatformAccessChecker{runner: runner, deploymentID: deploymentID}, nil
}

func (checker *PlatformAccessChecker) HasActivePlatformAccess(
	ctx context.Context,
	subjectID string,
	requestID string,
	at time.Time,
) (bool, error) {
	if checker == nil || checker.runner == nil || ctx == nil || at.IsZero() ||
		!validUUID(checker.deploymentID) || !validUUID(subjectID) || !validUUID(requestID) {
		return false, ErrInvalidScope
	}
	scope := platformpg.Scope{
		DeploymentID: checker.deploymentID, ActorID: subjectID, RequestID: requestID,
	}
	var allowed bool
	err := checker.runner.WithinDeployment(ctx, scope, func(tx transaction) error {
		return tx.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1
				  FROM platform.control_platform_session_v1($1,$2,$3,$4)
			)
		`, checker.deploymentID, subjectID, requestID, at.UTC()).Scan(&allowed)
	})
	if err != nil {
		return false, mapStoreError(err)
	}
	return allowed, nil
}

var _ authhttp.PlatformAccessChecker = (*PlatformAccessChecker)(nil)
