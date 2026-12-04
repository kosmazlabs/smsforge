package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

type MembershipResolver struct {
	runner       scopedRunner
	deploymentID string
}

func NewMembershipResolver(pool *platformpostgres.Pool, deploymentID string) (*MembershipResolver, error) {
	runner, err := newRunner(pool, deploymentID)
	if err != nil {
		return nil, err
	}
	return newMembershipResolver(runner, deploymentID)
}

func newMembershipResolver(runner scopedRunner, deploymentID string) (*MembershipResolver, error) {
	if runner == nil || !validUUID(deploymentID) {
		return nil, ErrInvalidConfig
	}
	return &MembershipResolver{runner: runner, deploymentID: deploymentID}, nil
}

func (resolver *MembershipResolver) ResolveActiveMembership(
	ctx context.Context,
	subjectID string,
	requestedTenantID string,
	at time.Time,
) (platformauth.Membership, error) {
	if !validUUID(subjectID) || !validUUID(requestedTenantID) || at.IsZero() {
		return platformauth.Membership{}, ErrInvalidScope
	}
	scope, err := transactionScope(ctx, resolver.deploymentID, subjectID, true)
	if err != nil {
		return platformauth.Membership{}, err
	}
	var membership platformauth.Membership
	err = resolver.runner.WithinDeployment(ctx, scope, func(tx transaction) error {
		return tx.QueryRow(ctx, `
			SELECT membership_id, subject_id, tenant_id, role_id, permissions, valid_until
			  FROM iam.control_resolve_active_membership_v2($1, $2, $3)
		`, subjectID, requestedTenantID, at.UTC()).Scan(
			&membership.MembershipID, &membership.SubjectID, &membership.TenantID,
			&membership.RoleID, &membership.Permissions, &membership.ValidUntil,
		)
	})
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, ErrNotFound) {
		return platformauth.Membership{}, ErrNotFound
	}
	if err != nil {
		return platformauth.Membership{}, mapStoreError(err)
	}
	if !validUUID(membership.MembershipID) || !validUUID(membership.RoleID) ||
		membership.SubjectID != subjectID || membership.TenantID != requestedTenantID ||
		(membership.ValidUntil != nil && !at.Before(membership.ValidUntil.UTC())) {
		return platformauth.Membership{}, ErrUnavailable
	}
	membership.Permissions = append([]string(nil), membership.Permissions...)
	return membership, nil
}

var _ platformauth.MembershipResolver = (*MembershipResolver)(nil)
