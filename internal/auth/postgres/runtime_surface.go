package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

var ErrRuntimeSurfaceUnavailable = errors.New("Auth PostgreSQL v2 runtime surface unavailable")

// RequiredRuntimeFunctions is the exact narrow IAM surface called by the Go
// repositories. Migration ownership is deliberately separate; readiness must
// fail until every signature exists and is executable by the process role.
var RequiredRuntimeFunctions = []string{
	"iam.control_auth_session_state_v1(uuid,uuid,timestamptz)",
	"iam.control_bff_session_create_v2(bytea,bytea,uuid,uuid,timestamptz,timestamptz)",
	"iam.control_bff_session_find_v2(bytea)",
	"iam.control_bff_session_rotate_v2(bytea,bytea,bytea,timestamptz,timestamptz)",
	"iam.control_bff_session_revoke_v2(bytea,timestamptz,text)",
	"iam.control_bff_session_revoke_subject_v2(uuid,timestamptz,text)",
	"iam.control_api_key_create_v2(uuid,uuid,uuid,text,bytea,integer,text[],text[],uuid,timestamptz,timestamptz,timestamptz)",
	"iam.control_api_key_find_v2(text)",
	"iam.control_api_key_mark_last_used_v2(uuid,timestamptz,inet)",
	"iam.control_api_key_revoke(uuid,timestamptz)",
	"iam.control_resolve_active_membership_v2(uuid,uuid,timestamptz)",
	"iam.control_list_active_memberships_v2(uuid,timestamptz)",
}

// RequiredIngestRuntimeFunctions is the minimal read/verify IAM surface needed by
// message-api (svc_ingest) without granting BFF mint/rotate/revoke or API-key creation.
var RequiredIngestRuntimeFunctions = []string{
	"iam.control_auth_session_state_v1(uuid,uuid,timestamptz)",
	"iam.control_bff_session_find_v2(bytea)",
	"iam.control_api_key_find_v2(text)",
	"iam.control_api_key_mark_last_used_v2(uuid,timestamptz,inet)",
	"iam.control_resolve_active_membership_v2(uuid,uuid,timestamptz)",
}

func VerifyRuntimeSurface(ctx context.Context, pool *platformpostgres.Pool, deploymentID string) error {
	return verifyFunctions(ctx, pool, deploymentID, RequiredRuntimeFunctions)
}

func VerifyIngestRuntimeSurface(ctx context.Context, pool *platformpostgres.Pool, deploymentID string) error {
	return verifyFunctions(ctx, pool, deploymentID, RequiredIngestRuntimeFunctions)
}

func verifyFunctions(ctx context.Context, pool *platformpostgres.Pool, deploymentID string, fns []string) error {
	if ctx == nil || pool == nil || !validUUID(deploymentID) {
		return ErrRuntimeSurfaceUnavailable
	}
	return pool.WithinDeploymentTx(ctx, platformpostgres.Scope{DeploymentID: deploymentID}, func(tx pgx.Tx) error {
		var valid bool
		if err := tx.QueryRow(ctx, `
			SELECT count(*) = cardinality($1::text[])
			  FROM unnest($1::text[]) AS expected(signature)
			 WHERE to_regprocedure(expected.signature) IS NOT NULL
			   AND has_function_privilege(current_user, expected.signature, 'EXECUTE')
		`, append([]string(nil), fns...)).Scan(&valid); err != nil || !valid {
			return ErrRuntimeSurfaceUnavailable
		}
		return nil
	})
}
