BEGIN;

-- Explicit grants to the two non-login definer roles.  They cannot connect and
-- receive no write capability beyond the append-only audit insert below.
GRANT SELECT ON platform.tenants TO app_authz_definer;
GRANT SELECT ON iam.profiles, iam.memberships, iam.roles, iam.permissions, iam.role_permissions
    TO app_authz_definer;
GRANT SELECT ON platform.tenants TO app_audit_definer;
GRANT INSERT (deployment_id, tenant_id, actor_type, actor_id, event_type, target_type, target_id, metadata)
    ON audit.events TO app_audit_definer;
GRANT USAGE ON SCHEMA auth
    TO owner_platform, owner_iam, owner_audit, owner_api, app_authz_definer, app_audit_definer;
GRANT EXECUTE ON FUNCTION auth.uid()
    TO owner_platform, owner_iam, owner_audit, owner_api, app_authz_definer, app_audit_definer;
GRANT USAGE ON SCHEMA iam TO app_audit_definer;

-- ALTER OWNER requires temporary CREATE rights on the target schema.  Revoke it
-- immediately after ownership transfer; the definer roles cannot manufacture new
-- callable code after this migration.
GRANT CREATE ON SCHEMA iam TO app_authz_definer;
GRANT USAGE ON SCHEMA private TO app_authz_definer, app_audit_definer;
GRANT CREATE ON SCHEMA private TO app_authz_definer, app_audit_definer;
GRANT USAGE ON SCHEMA iam TO owner_private;

SET LOCAL ROLE owner_private;

CREATE FUNCTION private.current_tenant_id()
RETURNS uuid
LANGUAGE sql
STABLE
SET search_path = ''
AS $$
    SELECT NULLIF(pg_catalog.current_setting('app.tenant_id', true), '')::uuid
$$;

CREATE FUNCTION private.current_deployment_id()
RETURNS uuid
LANGUAGE sql
STABLE
SET search_path = ''
AS $$
    SELECT NULLIF(pg_catalog.current_setting('app.deployment_id', true), '')::uuid
$$;

CREATE FUNCTION private.touch_updated_at()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SET search_path = ''
AS $$
BEGIN
    NEW.updated_at := statement_timestamp();
    RETURN NEW;
END;
$$;

CREATE FUNCTION private.reject_audit_mutation()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SET search_path = ''
AS $$
BEGIN
    RAISE EXCEPTION USING
        ERRCODE = '55000',
        MESSAGE = 'audit events are append-only';
END;
$$;

CREATE FUNCTION private.enforce_tenant_parent_acyclic()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
    IF NEW.parent_tenant_id IS NULL THEN
        RETURN NEW;
    END IF;

    -- Serialize hierarchy changes per deployment so two concurrent reparenting
    -- transactions cannot create a cycle that neither observed.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(NEW.deployment_id::text, 41731)
    );

    IF EXISTS (
        WITH RECURSIVE ancestors(id, parent_tenant_id) AS (
            SELECT t.id, t.parent_tenant_id
            FROM platform.tenants AS t
            WHERE t.deployment_id = NEW.deployment_id
              AND t.id = NEW.parent_tenant_id
            UNION
            SELECT t.id, t.parent_tenant_id
            FROM platform.tenants AS t
            JOIN ancestors AS a ON a.parent_tenant_id = t.id
            WHERE t.deployment_id = NEW.deployment_id
        )
        SELECT 1 FROM ancestors WHERE id = NEW.id
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'tenant parent relationship would create a cycle';
    END IF;

    RETURN NEW;
END;
$$;

CREATE FUNCTION private.enforce_membership_role_scope()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    selected_role iam.roles%ROWTYPE;
BEGIN
    SELECT * INTO STRICT selected_role
    FROM iam.roles
    WHERE id = NEW.role_id;

    IF selected_role.scope <> 'tenant' THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'platform-scoped roles cannot be assigned through a tenant membership';
    END IF;

    IF selected_role.status <> 'active' THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'disabled roles cannot be assigned';
    END IF;

    IF selected_role.tenant_id IS NOT NULL AND selected_role.tenant_id <> NEW.tenant_id THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'membership and custom role must belong to the same tenant';
    END IF;

    -- The database, not the caller, derives the nullable composite-FK component.
    -- NULL denotes a reviewed global system-role template; custom roles always
    -- carry their tenant and are therefore checked by the composite FK as well.
    NEW.role_tenant_id := selected_role.tenant_id;
    RETURN NEW;
END;
$$;

CREATE FUNCTION private.enforce_role_permission_scope()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    role_scope text;
    permission_scope text;
BEGIN
    SELECT scope INTO STRICT role_scope FROM iam.roles WHERE id = NEW.role_id;
    SELECT scope INTO STRICT permission_scope FROM iam.permissions WHERE id = NEW.permission_id;

    IF role_scope <> permission_scope THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'role and permission scopes must match';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION private.validate_api_key_scopes()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
    IF cardinality(NEW.scopes) <> (
        SELECT count(DISTINCT scope_code) FROM unnest(NEW.scopes) AS scope_code
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'API key scopes must be unique';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM unnest(NEW.scopes) AS requested(scope_code)
        LEFT JOIN iam.permissions AS permission
          ON permission.code = requested.scope_code
         AND permission.scope = 'tenant'
        WHERE permission.id IS NULL
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'API key contains an unknown or non-tenant scope';
    END IF;

    RETURN NEW;
END;
$$;

CREATE FUNCTION private.audit_membership_change()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    membership_row iam.memberships%ROWTYPE;
    event_deployment_id uuid;
    event_actor_id uuid;
BEGIN
    IF TG_OP = 'DELETE' THEN
        membership_row := OLD;
    ELSE
        membership_row := NEW;
    END IF;

    SELECT deployment_id INTO STRICT event_deployment_id
    FROM platform.tenants
    WHERE id = membership_row.tenant_id;

    event_actor_id := auth.uid();

    INSERT INTO audit.events (
        deployment_id,
        tenant_id,
        actor_type,
        actor_id,
        event_type,
        target_type,
        target_id,
        metadata
    ) VALUES (
        event_deployment_id,
        membership_row.tenant_id,
        CASE WHEN event_actor_id IS NULL THEN 'system' ELSE 'user' END,
        event_actor_id,
        CASE TG_OP
            WHEN 'INSERT' THEN 'iam.membership_created'
            WHEN 'UPDATE' THEN 'iam.membership_updated'
            ELSE 'iam.membership_deleted'
        END,
        'membership',
        membership_row.id,
        jsonb_build_object(
            'user_id', membership_row.user_id,
            'role_id', membership_row.role_id,
            'status', membership_row.status
        )
    );

    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;

RESET ROLE;
REVOKE USAGE ON SCHEMA iam FROM owner_private;

ALTER FUNCTION private.enforce_tenant_parent_acyclic() OWNER TO app_authz_definer;
ALTER FUNCTION private.enforce_membership_role_scope() OWNER TO app_authz_definer;
ALTER FUNCTION private.enforce_role_permission_scope() OWNER TO app_authz_definer;
ALTER FUNCTION private.validate_api_key_scopes() OWNER TO app_authz_definer;
ALTER FUNCTION private.audit_membership_change() OWNER TO app_audit_definer;

SET LOCAL ROLE owner_iam;

CREATE FUNCTION iam.has_permission(p_user_id uuid, p_tenant_id uuid, p_permission_code text)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
    SELECT
        p_user_id IS NOT NULL
        AND p_tenant_id IS NOT NULL
        AND p_permission_code IS NOT NULL
        -- A caller cannot probe another user's grants by supplying another UUID.
        AND p_user_id = auth.uid()
        AND EXISTS (
            SELECT 1
            FROM iam.memberships AS membership
            JOIN iam.profiles AS profile
              ON profile.id = membership.user_id
             AND profile.status = 'active'
            JOIN iam.roles AS role
              ON role.id = membership.role_id
             AND role.status = 'active'
             AND role.scope = 'tenant'
             AND (role.tenant_id IS NULL OR role.tenant_id = membership.tenant_id)
            JOIN iam.role_permissions AS role_permission
              ON role_permission.role_id = role.id
            JOIN iam.permissions AS permission
              ON permission.id = role_permission.permission_id
             AND permission.scope = 'tenant'
            JOIN platform.tenants AS tenant
              ON tenant.id = membership.tenant_id
             AND tenant.status = 'active'
            WHERE membership.user_id = p_user_id
              AND membership.tenant_id = p_tenant_id
              AND membership.status = 'active'
              AND membership.valid_from <= statement_timestamp()
              AND (membership.valid_until IS NULL OR membership.valid_until > statement_timestamp())
              AND permission.code = p_permission_code
        )
$$;

CREATE FUNCTION iam.is_active_member(p_user_id uuid, p_tenant_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
    SELECT
        p_user_id IS NOT NULL
        AND p_tenant_id IS NOT NULL
        AND p_user_id = auth.uid()
        AND EXISTS (
            SELECT 1
            FROM iam.memberships AS membership
            JOIN iam.profiles AS profile ON profile.id = membership.user_id AND profile.status = 'active'
            JOIN platform.tenants AS tenant ON tenant.id = membership.tenant_id AND tenant.status = 'active'
            WHERE membership.user_id = p_user_id
              AND membership.tenant_id = p_tenant_id
              AND membership.status = 'active'
              AND membership.valid_from <= statement_timestamp()
              AND (membership.valid_until IS NULL OR membership.valid_until > statement_timestamp())
        )
$$;

CREATE FUNCTION iam.has_any_active_membership(p_user_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
    SELECT
        p_user_id IS NOT NULL
        AND p_user_id = auth.uid()
        AND EXISTS (
            SELECT 1
            FROM iam.memberships AS membership
            JOIN iam.profiles AS profile ON profile.id = membership.user_id AND profile.status = 'active'
            JOIN platform.tenants AS tenant ON tenant.id = membership.tenant_id AND tenant.status = 'active'
            WHERE membership.user_id = p_user_id
              AND membership.status = 'active'
              AND membership.valid_from <= statement_timestamp()
              AND (membership.valid_until IS NULL OR membership.valid_until > statement_timestamp())
        )
$$;

RESET ROLE;

ALTER FUNCTION iam.has_permission(uuid, uuid, text) OWNER TO app_authz_definer;
ALTER FUNCTION iam.is_active_member(uuid, uuid) OWNER TO app_authz_definer;
ALTER FUNCTION iam.has_any_active_membership(uuid) OWNER TO app_authz_definer;

REVOKE CREATE ON SCHEMA iam FROM app_authz_definer;
REVOKE CREATE ON SCHEMA private FROM app_authz_definer, app_audit_definer;
REVOKE ALL ON FUNCTION iam.has_permission(uuid, uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION iam.is_active_member(uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION iam.has_any_active_membership(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION private.enforce_tenant_parent_acyclic() FROM PUBLIC;
REVOKE ALL ON FUNCTION private.enforce_membership_role_scope() FROM PUBLIC;
REVOKE ALL ON FUNCTION private.enforce_role_permission_scope() FROM PUBLIC;
REVOKE ALL ON FUNCTION private.validate_api_key_scopes() FROM PUBLIC;
REVOKE ALL ON FUNCTION private.audit_membership_change() FROM PUBLIC;

-- The API view owner must be able to evaluate tenant policies, but browser roles
-- receive no direct iam/platform schema privilege.
GRANT USAGE ON SCHEMA iam TO owner_api;
GRANT EXECUTE ON FUNCTION iam.has_permission(uuid, uuid, text) TO owner_api;
GRANT EXECUTE ON FUNCTION iam.is_active_member(uuid, uuid) TO owner_api;
GRANT EXECUTE ON FUNCTION iam.has_any_active_membership(uuid) TO owner_api;
GRANT USAGE ON SCHEMA iam TO owner_platform, owner_audit;
GRANT EXECUTE ON FUNCTION iam.has_permission(uuid, uuid, text)
    TO owner_platform, owner_iam, owner_audit;
GRANT EXECUTE ON FUNCTION iam.is_active_member(uuid, uuid) TO owner_iam;
GRANT EXECUTE ON FUNCTION iam.has_any_active_membership(uuid) TO owner_iam;


GRANT USAGE ON SCHEMA private TO owner_platform, owner_iam, owner_audit;
GRANT EXECUTE ON FUNCTION private.touch_updated_at() TO owner_platform, owner_iam;
GRANT EXECUTE ON FUNCTION private.enforce_tenant_parent_acyclic() TO owner_platform;
GRANT EXECUTE ON FUNCTION private.enforce_membership_role_scope() TO owner_iam;
GRANT EXECUTE ON FUNCTION private.enforce_role_permission_scope() TO owner_iam;
GRANT EXECUTE ON FUNCTION private.validate_api_key_scopes() TO owner_iam;
GRANT EXECUTE ON FUNCTION private.audit_membership_change() TO owner_iam;
GRANT EXECUTE ON FUNCTION private.reject_audit_mutation() TO owner_audit;
GRANT EXECUTE ON FUNCTION private.current_tenant_id() TO owner_audit;
GRANT EXECUTE ON FUNCTION private.current_deployment_id() TO owner_audit;

SET LOCAL ROLE owner_platform;
CREATE TRIGGER deployments_touch_updated_at
BEFORE UPDATE ON platform.deployments
FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();
CREATE TRIGGER tenants_touch_updated_at
BEFORE UPDATE ON platform.tenants
FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();
CREATE TRIGGER tenants_enforce_parent_acyclic
BEFORE INSERT OR UPDATE OF deployment_id, parent_tenant_id ON platform.tenants
FOR EACH ROW EXECUTE FUNCTION private.enforce_tenant_parent_acyclic();
RESET ROLE;

SET LOCAL ROLE owner_iam;
CREATE TRIGGER profiles_touch_updated_at
BEFORE UPDATE ON iam.profiles
FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();
CREATE TRIGGER roles_touch_updated_at
BEFORE UPDATE ON iam.roles
FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();
CREATE TRIGGER memberships_touch_updated_at
BEFORE UPDATE ON iam.memberships
FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();
CREATE TRIGGER memberships_enforce_role_scope
BEFORE INSERT OR UPDATE OF tenant_id, role_id, role_tenant_id ON iam.memberships
FOR EACH ROW EXECUTE FUNCTION private.enforce_membership_role_scope();
CREATE TRIGGER role_permissions_enforce_scope
BEFORE INSERT OR UPDATE ON iam.role_permissions
FOR EACH ROW EXECUTE FUNCTION private.enforce_role_permission_scope();
CREATE TRIGGER service_accounts_touch_updated_at
BEFORE UPDATE ON iam.service_accounts
FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();
CREATE TRIGGER api_keys_validate_scopes
BEFORE INSERT OR UPDATE OF scopes ON iam.api_keys
FOR EACH ROW EXECUTE FUNCTION private.validate_api_key_scopes();
CREATE TRIGGER memberships_audit_changes
AFTER INSERT OR UPDATE OR DELETE ON iam.memberships
FOR EACH ROW EXECUTE FUNCTION private.audit_membership_change();
RESET ROLE;

SET LOCAL ROLE owner_audit;
CREATE TRIGGER audit_events_reject_mutation
BEFORE UPDATE OR DELETE ON audit.events
FOR EACH ROW EXECUTE FUNCTION private.reject_audit_mutation();
RESET ROLE;

COMMIT;
