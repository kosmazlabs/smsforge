BEGIN;

-- owner_api owns the exposed schema but is neither a table owner nor a bypass
-- role.  FORCE RLS therefore remains effective for views it owns.
GRANT SELECT ON iam.profiles TO owner_api;
GRANT EXECUTE ON FUNCTION auth.uid() TO owner_api;

SET LOCAL ROLE owner_api;
CREATE VIEW api.my_profile
WITH (security_barrier = true)
AS
SELECT
    profile.id,
    profile.display_name_ciphertext,
    profile.email_masked,
    profile.phone_masked,
    profile.locale,
    profile.status,
    profile.created_at,
    profile.updated_at
FROM iam.profiles AS profile
WHERE profile.id = auth.uid();
RESET ROLE;

-- The three RPCs are small, input-bounded, and filter exclusively on auth.uid().
-- Temporary CREATE is revoked after the fixed non-login owner receives them.
GRANT USAGE, CREATE ON SCHEMA api TO app_authz_definer;

SET LOCAL ROLE app_authz_definer;
CREATE FUNCTION api.has_permission(p_tenant_id uuid, p_permission_code text)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
    SELECT iam.has_permission(auth.uid(), p_tenant_id, p_permission_code)
$$;

CREATE FUNCTION api.my_memberships()
RETURNS TABLE (
    membership_id uuid,
    tenant_id uuid,
    tenant_code text,
    tenant_trade_name text,
    role_id uuid,
    role_code text,
    membership_status text,
    valid_until timestamptz
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
    SELECT
        membership.id,
        membership.tenant_id,
        tenant.tenant_code,
        tenant.trade_name,
        role.id,
        role.code,
        membership.status,
        membership.valid_until
    FROM iam.memberships AS membership
    JOIN iam.roles AS role
      ON role.id = membership.role_id
     AND role.status = 'active'
     AND role.scope = 'tenant'
     AND (role.tenant_id IS NULL OR role.tenant_id = membership.tenant_id)
    JOIN platform.tenants AS tenant
      ON tenant.id = membership.tenant_id
     AND tenant.status = 'active'
    JOIN iam.profiles AS profile
      ON profile.id = membership.user_id
     AND profile.status = 'active'
    WHERE membership.user_id = auth.uid()
      AND membership.status = 'active'
      AND membership.valid_from <= statement_timestamp()
      AND (membership.valid_until IS NULL OR membership.valid_until > statement_timestamp())
    ORDER BY tenant.tenant_code, role.code, membership.id
$$;

CREATE FUNCTION api.my_permissions(p_tenant_id uuid)
RETURNS TABLE (permission_code text)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
    SELECT DISTINCT permission.code
    FROM iam.memberships AS membership
    JOIN iam.profiles AS profile
      ON profile.id = membership.user_id
     AND profile.status = 'active'
    JOIN iam.roles AS role
      ON role.id = membership.role_id
     AND role.status = 'active'
     AND role.scope = 'tenant'
     AND (role.tenant_id IS NULL OR role.tenant_id = membership.tenant_id)
    JOIN iam.role_permissions AS role_permission ON role_permission.role_id = role.id
    JOIN iam.permissions AS permission
      ON permission.id = role_permission.permission_id
     AND permission.scope = 'tenant'
    JOIN platform.tenants AS tenant
      ON tenant.id = membership.tenant_id
     AND tenant.status = 'active'
    WHERE membership.user_id = auth.uid()
      AND membership.tenant_id = p_tenant_id
      AND membership.status = 'active'
      AND membership.valid_from <= statement_timestamp()
      AND (membership.valid_until IS NULL OR membership.valid_until > statement_timestamp())
    ORDER BY permission.code
$$;
RESET ROLE;

REVOKE CREATE ON SCHEMA api FROM app_authz_definer;

REVOKE ALL ON api.my_profile FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION api.has_permission(uuid, text) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION api.my_memberships() FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION api.my_permissions(uuid) FROM PUBLIC, anon, authenticated, service_role;

GRANT USAGE ON SCHEMA api TO authenticated, svc_control_api;
GRANT SELECT ON api.my_profile TO authenticated, svc_control_api;
GRANT EXECUTE ON FUNCTION api.has_permission(uuid, text) TO authenticated, svc_control_api;
GRANT EXECUTE ON FUNCTION api.my_memberships() TO authenticated, svc_control_api;
GRANT EXECUTE ON FUNCTION api.my_permissions(uuid) TO authenticated, svc_control_api;

COMMENT ON VIEW api.my_profile IS 'The only Phase 1 profile view; RLS and auth.uid() restrict it to the current user';
COMMENT ON FUNCTION api.has_permission(uuid, text) IS 'Returns authorization for the current JWT subject only';
COMMENT ON FUNCTION api.my_memberships() IS 'Returns active memberships for the current JWT subject only';
COMMENT ON FUNCTION api.my_permissions(uuid) IS 'Returns effective tenant permissions for the current JWT subject only';

COMMIT;
