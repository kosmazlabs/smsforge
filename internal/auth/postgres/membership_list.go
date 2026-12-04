package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

type queryTransaction interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

// MembershipLister uses only the bounded SECURITY DEFINER RPC expected from
// the pending IAM v2 runtime surface. It never receives SELECT on IAM tables.
type MembershipLister struct {
	runner       scopedRunner
	deploymentID string
}

func NewMembershipLister(pool *platformpostgres.Pool, deploymentID string) (*MembershipLister, error) {
	runner, err := newRunner(pool, deploymentID)
	if err != nil {
		return nil, err
	}
	return newMembershipLister(runner, deploymentID)
}

func newMembershipLister(runner scopedRunner, deploymentID string) (*MembershipLister, error) {
	if runner == nil || !validUUID(deploymentID) {
		return nil, ErrInvalidConfig
	}
	return &MembershipLister{runner: runner, deploymentID: deploymentID}, nil
}

func (lister *MembershipLister) ListActiveMemberships(
	ctx context.Context,
	subjectID string,
	at time.Time,
) ([]authhttp.MembershipSummary, error) {
	if lister == nil || !validUUID(subjectID) || at.IsZero() {
		return nil, ErrInvalidScope
	}
	scope, err := transactionScope(ctx, lister.deploymentID, subjectID, true)
	if err != nil {
		return nil, err
	}
	result := make([]authhttp.MembershipSummary, 0, 8)
	err = lister.runner.WithinDeployment(ctx, scope, func(tx transaction) error {
		queryable, ok := tx.(queryTransaction)
		if !ok {
			return ErrUnavailable
		}
		rows, queryErr := queryable.Query(ctx, `
			SELECT membership_id, tenant_id, role_id, permissions, valid_until
			  FROM iam.control_list_active_memberships_v2($1, $2)
			 ORDER BY tenant_id, membership_id
			 LIMIT 201
		`, subjectID, at.UTC())
		if queryErr != nil {
			return queryErr
		}
		defer rows.Close()
		for rows.Next() {
			var membership authhttp.MembershipSummary
			if scanErr := rows.Scan(
				&membership.MembershipID, &membership.TenantID, &membership.RoleID,
				&membership.Permissions, &membership.ValidUntil,
			); scanErr != nil {
				return scanErr
			}
			if !validUUID(membership.MembershipID) || !validUUID(membership.TenantID) ||
				!validUUID(membership.RoleID) || len(membership.Permissions) > 64 ||
				(membership.ValidUntil != nil && !at.Before(membership.ValidUntil.UTC())) {
				return ErrUnavailable
			}
			membership.Permissions = append([]string(nil), membership.Permissions...)
			result = append(result, membership)
		}
		if rows.Err() != nil || len(result) > 200 {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrInvalidScope) {
			return nil, err
		}
		return nil, mapStoreError(err)
	}
	return result, nil
}

var _ authhttp.MembershipLister = (*MembershipLister)(nil)
