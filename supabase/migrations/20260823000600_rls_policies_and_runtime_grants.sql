BEGIN;

SET LOCAL ROLE owner_private;
CREATE FUNCTION private.reject_tenant_reassignment()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SET search_path = ''
AS $$
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'tenant ownership is immutable';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION private.reject_deployment_reassignment()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SET search_path = ''
AS $$
BEGIN
    IF NEW.deployment_id IS DISTINCT FROM OLD.deployment_id THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'deployment ownership is immutable';
    END IF;
    RETURN NEW;
END;
$$;
RESET ROLE;

REVOKE ALL ON FUNCTION private.reject_tenant_reassignment() FROM PUBLIC;
REVOKE ALL ON FUNCTION private.reject_deployment_reassignment() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION private.reject_tenant_reassignment() TO owner_iam;
GRANT EXECUTE ON FUNCTION private.reject_deployment_reassignment() TO owner_platform;

SET LOCAL ROLE owner_platform;
CREATE TRIGGER tenants_reject_deployment_reassignment
BEFORE UPDATE OF deployment_id ON platform.tenants
FOR EACH ROW EXECUTE FUNCTION private.reject_deployment_reassignment();

CREATE POLICY tenants_select_authorized
ON platform.tenants
FOR SELECT
TO owner_api, authenticated
USING (iam.has_permission(auth.uid(), id, 'tenant.read'));

CREATE POLICY tenants_update_authorized
ON platform.tenants
FOR UPDATE
TO authenticated
USING (iam.has_permission(auth.uid(), id, 'tenant.manage'))
WITH CHECK (iam.has_permission(auth.uid(), id, 'tenant.manage'));
RESET ROLE;

SET LOCAL ROLE owner_iam;

CREATE TRIGGER roles_reject_tenant_reassignment
BEFORE UPDATE OF tenant_id ON iam.roles
FOR EACH ROW EXECUTE FUNCTION private.reject_tenant_reassignment();
CREATE TRIGGER memberships_reject_tenant_reassignment
BEFORE UPDATE OF tenant_id ON iam.memberships
FOR EACH ROW EXECUTE FUNCTION private.reject_tenant_reassignment();
CREATE TRIGGER service_accounts_reject_tenant_reassignment
BEFORE UPDATE OF tenant_id ON iam.service_accounts
FOR EACH ROW EXECUTE FUNCTION private.reject_tenant_reassignment();
CREATE TRIGGER api_keys_reject_tenant_reassignment
BEFORE UPDATE OF tenant_id ON iam.api_keys
FOR EACH ROW EXECUTE FUNCTION private.reject_tenant_reassignment();

CREATE POLICY profiles_select_self
ON iam.profiles
FOR SELECT
TO owner_api, authenticated
USING (id = auth.uid());

CREATE POLICY memberships_select_authorized
ON iam.memberships
FOR SELECT
TO owner_api, authenticated
USING (
    user_id = auth.uid()
    OR iam.has_permission(auth.uid(), tenant_id, 'iam.membership.read')
);

CREATE POLICY memberships_insert_authorized
ON iam.memberships
FOR INSERT
TO authenticated
WITH CHECK (
    iam.has_permission(auth.uid(), tenant_id, 'iam.membership.manage')
    AND invited_by = auth.uid()
);

CREATE POLICY memberships_update_authorized
ON iam.memberships
FOR UPDATE
TO authenticated
USING (iam.has_permission(auth.uid(), tenant_id, 'iam.membership.manage'))
WITH CHECK (
    iam.has_permission(auth.uid(), tenant_id, 'iam.membership.manage')
    AND modified_by = auth.uid()
);

CREATE POLICY memberships_delete_authorized
ON iam.memberships
FOR DELETE
TO authenticated
USING (iam.has_permission(auth.uid(), tenant_id, 'iam.membership.manage'));

CREATE POLICY roles_select_authorized
ON iam.roles
FOR SELECT
TO owner_api, authenticated
USING (
    (tenant_id IS NULL AND scope = 'tenant' AND iam.has_any_active_membership(auth.uid()))
    OR (tenant_id IS NOT NULL AND iam.is_active_member(auth.uid(), tenant_id))
);

CREATE POLICY roles_insert_authorized
ON iam.roles
FOR INSERT
TO authenticated
WITH CHECK (
    tenant_id IS NOT NULL
    AND NOT is_system
    AND scope = 'tenant'
    AND iam.has_permission(auth.uid(), tenant_id, 'iam.role.manage')
);

CREATE POLICY roles_update_authorized
ON iam.roles
FOR UPDATE
TO authenticated
USING (
    tenant_id IS NOT NULL
    AND NOT is_system
    AND iam.has_permission(auth.uid(), tenant_id, 'iam.role.manage')
)
WITH CHECK (
    tenant_id IS NOT NULL
    AND NOT is_system
    AND scope = 'tenant'
    AND iam.has_permission(auth.uid(), tenant_id, 'iam.role.manage')
);

CREATE POLICY roles_delete_authorized
ON iam.roles
FOR DELETE
TO authenticated
USING (
    tenant_id IS NOT NULL
    AND NOT is_system
    AND iam.has_permission(auth.uid(), tenant_id, 'iam.role.manage')
);

CREATE POLICY permissions_select_member
ON iam.permissions
FOR SELECT
TO owner_api, authenticated
USING (scope = 'tenant' AND iam.has_any_active_membership(auth.uid()));

CREATE POLICY role_permissions_select_authorized
ON iam.role_permissions
FOR SELECT
TO owner_api, authenticated
USING (
    EXISTS (
        SELECT 1
        FROM iam.roles AS role
        WHERE role.id = role_id
          AND (
              (role.tenant_id IS NULL AND role.scope = 'tenant' AND iam.has_any_active_membership(auth.uid()))
              OR (role.tenant_id IS NOT NULL AND iam.is_active_member(auth.uid(), role.tenant_id))
          )
    )
);

CREATE POLICY role_permissions_insert_authorized
ON iam.role_permissions
FOR INSERT
TO authenticated
WITH CHECK (
    EXISTS (
        SELECT 1
        FROM iam.roles AS role
        WHERE role.id = role_id
          AND role.tenant_id IS NOT NULL
          AND NOT role.is_system
          AND iam.has_permission(auth.uid(), role.tenant_id, 'iam.role.manage')
    )
);

CREATE POLICY role_permissions_delete_authorized
ON iam.role_permissions
FOR DELETE
TO authenticated
USING (
    EXISTS (
        SELECT 1
        FROM iam.roles AS role
        WHERE role.id = role_id
          AND role.tenant_id IS NOT NULL
          AND NOT role.is_system
          AND iam.has_permission(auth.uid(), role.tenant_id, 'iam.role.manage')
    )
);

CREATE POLICY service_accounts_select_authorized
ON iam.service_accounts
FOR SELECT
TO authenticated
USING (iam.has_permission(auth.uid(), tenant_id, 'iam.service_account.read'));

CREATE POLICY service_accounts_insert_authorized
ON iam.service_accounts
FOR INSERT
TO authenticated
WITH CHECK (
    created_by = auth.uid()
    AND iam.has_permission(auth.uid(), tenant_id, 'iam.service_account.manage')
);

CREATE POLICY service_accounts_update_authorized
ON iam.service_accounts
FOR UPDATE
TO authenticated
USING (iam.has_permission(auth.uid(), tenant_id, 'iam.service_account.manage'))
WITH CHECK (iam.has_permission(auth.uid(), tenant_id, 'iam.service_account.manage'));

CREATE POLICY api_keys_select_authorized
ON iam.api_keys
FOR SELECT
TO authenticated
USING (iam.has_permission(auth.uid(), tenant_id, 'iam.api_key.read'));

CREATE POLICY api_keys_insert_authorized
ON iam.api_keys
FOR INSERT
TO authenticated
WITH CHECK (
    created_by = auth.uid()
    AND iam.has_permission(auth.uid(), tenant_id, 'iam.api_key.manage')
);

CREATE POLICY api_keys_update_authorized
ON iam.api_keys
FOR UPDATE
TO authenticated
USING (iam.has_permission(auth.uid(), tenant_id, 'iam.api_key.manage'))
WITH CHECK (
    iam.has_permission(auth.uid(), tenant_id, 'iam.api_key.manage')
    AND (revoked_by IS NULL OR revoked_by = auth.uid())
);
RESET ROLE;

SET LOCAL ROLE owner_audit;
CREATE POLICY audit_events_select_authorized
ON audit.events
FOR SELECT
TO authenticated
USING (
    tenant_id IS NOT NULL
    AND iam.has_permission(auth.uid(), tenant_id, 'audit.read')
);

CREATE POLICY audit_events_service_insert
ON audit.events
FOR INSERT
TO svc_audit_writer
WITH CHECK (
    deployment_id = private.current_deployment_id()
    AND (tenant_id IS NULL OR tenant_id = private.current_tenant_id())
);
RESET ROLE;

-- Runtime audit writer: insert-only, explicit columns, context-bound by RLS.
GRANT USAGE ON SCHEMA audit, private TO svc_audit_writer;
GRANT EXECUTE ON FUNCTION private.current_tenant_id() TO svc_audit_writer;
GRANT EXECUTE ON FUNCTION private.current_deployment_id() TO svc_audit_writer;
GRANT INSERT (
    deployment_id, tenant_id, occurred_at, actor_type, actor_id, event_type,
    target_type, target_id, reason_code, request_id, before_hash, after_hash, metadata
) ON audit.events TO svc_audit_writer;

-- Reassert deny-by-default after all policies.  In particular, Supabase's broad
-- service_role is deliberately not an application database runtime role.
REVOKE ALL ON ALL TABLES IN SCHEMA platform, iam, audit FROM anon;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA platform, iam, audit FROM anon;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA platform, iam, audit, private FROM anon;
REVOKE ALL ON ALL TABLES IN SCHEMA platform, iam, audit FROM authenticated;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA platform, iam, audit FROM authenticated;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA platform, iam, audit, private FROM authenticated;
REVOKE ALL ON ALL TABLES IN SCHEMA platform, iam, audit FROM service_role;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA platform, iam, audit FROM service_role;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA platform, iam, audit, private FROM service_role;

COMMIT;
