BEGIN;

-- Browser credentials never reach PostgreSQL.  The BFF stores only two
-- purpose-separated SHA-256 digests and the minimum GoTrue identity needed to
-- invalidate a server-side session.  The runtime role receives no table grant;
-- every operation is exposed through a bounded equality RPC below.
GRANT REFERENCES ON TABLE platform.deployments TO owner_iam;
GRANT REFERENCES ON TABLE auth.users TO owner_iam;

SET LOCAL ROLE owner_iam;

CREATE TABLE iam.bff_sessions (
    deployment_id uuid NOT NULL,
    session_hash bytea NOT NULL,
    csrf_hash bytea NOT NULL,
    subject_id uuid NOT NULL,
    auth_session_id uuid NOT NULL,
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    rotated_from_hash bytea,
    rotated_at timestamptz,
    revoked_at timestamptz,
    revocation_reason text,
    PRIMARY KEY (deployment_id, session_hash),
    CONSTRAINT bff_sessions_deployment_fk FOREIGN KEY (deployment_id)
        REFERENCES platform.deployments (id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT bff_sessions_subject_fk FOREIGN KEY (subject_id)
        REFERENCES auth.users (id) ON UPDATE RESTRICT ON DELETE CASCADE,
    CONSTRAINT bff_sessions_rotation_parent_fk FOREIGN KEY (deployment_id, rotated_from_hash)
        REFERENCES iam.bff_sessions (deployment_id, session_hash)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT bff_sessions_hash_lengths CHECK (
        octet_length(session_hash) = 32
        AND octet_length(csrf_hash) = 32
        AND (rotated_from_hash IS NULL OR octet_length(rotated_from_hash) = 32)
    ),
    CONSTRAINT bff_sessions_hash_domains_differ CHECK (session_hash <> csrf_hash),
    CONSTRAINT bff_sessions_ttl CHECK (
        expires_at > issued_at
        AND expires_at <= issued_at + interval '24 hours'
    ),
    CONSTRAINT bff_sessions_rotation_time CHECK (
        rotated_at IS NULL OR (rotated_at >= issued_at AND rotated_at <= expires_at)
    ),
    CONSTRAINT bff_sessions_revocation_time CHECK (
        revoked_at IS NULL OR revoked_at >= issued_at
    ),
    CONSTRAINT bff_sessions_revocation_pair CHECK (
        (revoked_at IS NULL AND revocation_reason IS NULL)
        OR (
            revoked_at IS NOT NULL
            AND revocation_reason ~ '^[a-z][a-z0-9_.-]{1,127}$'
        )
    ),
    CONSTRAINT bff_sessions_rotation_state CHECK (
        rotated_at IS NULL
        OR (revoked_at = rotated_at AND revocation_reason = 'rotated')
    )
);

CREATE UNIQUE INDEX bff_sessions_csrf_hash_uidx
    ON iam.bff_sessions (deployment_id, csrf_hash);
CREATE UNIQUE INDEX bff_sessions_rotation_lineage_uidx
    ON iam.bff_sessions (deployment_id, rotated_from_hash)
    WHERE rotated_from_hash IS NOT NULL;
CREATE INDEX bff_sessions_subject_active_idx
    ON iam.bff_sessions (deployment_id, subject_id, expires_at)
    WHERE revoked_at IS NULL;
CREATE INDEX bff_sessions_auth_session_active_idx
    ON iam.bff_sessions (deployment_id, auth_session_id, expires_at)
    WHERE revoked_at IS NULL;

ALTER TABLE iam.bff_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.bff_sessions FORCE ROW LEVEL SECURITY;

COMMENT ON TABLE iam.bff_sessions IS
    'Server-side BFF sessions; session and CSRF plaintext are prohibited and svc_control_api has RPC-only access';
COMMENT ON COLUMN iam.bff_sessions.session_hash IS
    'Purpose-separated SHA-256 BFF session digest; never browser credential plaintext';
COMMENT ON COLUMN iam.bff_sessions.csrf_hash IS
    'Purpose-separated SHA-256 CSRF digest; never browser credential plaintext';
COMMENT ON COLUMN iam.bff_sessions.rotated_from_hash IS
    'One-to-one replacement lineage; the unique index makes concurrent rotation exactly-once';

RESET ROLE;
REVOKE REFERENCES ON TABLE platform.deployments FROM owner_iam;
REVOKE REFERENCES ON TABLE auth.users FROM owner_iam;

-- Context is transaction-local and set only by internal/platform/postgres.Pool.
-- Casting to UUID intentionally fails closed for malformed injected settings.
SET LOCAL ROLE owner_private;

CREATE FUNCTION private.current_actor_id()
RETURNS uuid
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $$
    SELECT NULLIF(pg_catalog.current_setting('app.actor_id', true), '')::uuid
$$;

CREATE FUNCTION private.reject_bff_session_identity_mutation()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $$
BEGIN
    IF NEW.deployment_id IS DISTINCT FROM OLD.deployment_id
       OR NEW.session_hash IS DISTINCT FROM OLD.session_hash
       OR NEW.csrf_hash IS DISTINCT FROM OLD.csrf_hash
       OR NEW.subject_id IS DISTINCT FROM OLD.subject_id
       OR NEW.auth_session_id IS DISTINCT FROM OLD.auth_session_id
       OR NEW.issued_at IS DISTINCT FROM OLD.issued_at
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
       OR NEW.rotated_from_hash IS DISTINCT FROM OLD.rotated_from_hash THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'BFF session identity and credential hashes are immutable';
    END IF;
    RETURN NEW;
END;
$$;

RESET ROLE;

REVOKE ALL ON FUNCTION private.current_actor_id() FROM PUBLIC;
REVOKE ALL ON FUNCTION private.reject_bff_session_identity_mutation() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION private.current_actor_id() TO app_authz_definer;
GRANT EXECUTE ON FUNCTION private.current_deployment_id() TO app_authz_definer;
GRANT EXECUTE ON FUNCTION private.reject_bff_session_identity_mutation()
    TO owner_iam, app_authz_definer;

SET LOCAL ROLE owner_iam;
CREATE TRIGGER bff_sessions_reject_identity_mutation
BEFORE UPDATE ON iam.bff_sessions
FOR EACH ROW EXECUTE FUNCTION private.reject_bff_session_identity_mutation();
RESET ROLE;

-- app_authz_definer is the existing NOLOGIN constrained definer.  It receives
-- column-level privileges only; it is not a runtime connection identity and no
-- new BYPASSRLS role is introduced.
GRANT SELECT (
    deployment_id, session_hash, csrf_hash, subject_id, auth_session_id,
    issued_at, expires_at, rotated_from_hash, rotated_at, revoked_at,
    revocation_reason
) ON iam.bff_sessions TO app_authz_definer;
GRANT INSERT (
    deployment_id, session_hash, csrf_hash, subject_id, auth_session_id,
    issued_at, expires_at, rotated_from_hash
) ON iam.bff_sessions TO app_authz_definer;
GRANT UPDATE (rotated_at, revoked_at, revocation_reason)
    ON iam.bff_sessions TO app_authz_definer;

GRANT SELECT (
    id, tenant_id, service_account_id, visible_prefix, secret_hash,
    hash_key_version, scopes, ip_allowlist, send_authorization_expires_at,
    expires_at, revoked_at, created_at
) ON iam.api_keys TO app_authz_definer;
GRANT INSERT (
    id, tenant_id, service_account_id, visible_prefix, secret_hash,
    hash_algorithm, hash_key_version, scopes, ip_allowlist,
    send_authorization_expires_at, expires_at, created_by, created_at
) ON iam.api_keys TO app_authz_definer;
GRANT UPDATE (last_used_at, revoked_at, revoked_by)
    ON iam.api_keys TO app_authz_definer;
GRANT SELECT (id, tenant_id, status) ON iam.service_accounts TO app_authz_definer;
GRANT SELECT (id, status) ON platform.deployments TO app_authz_definer;

-- PostgreSQL's function ACL is the caller check: only svc_control_api gets
-- EXECUTE.  Every function separately requires a valid current deployment;
-- mutating user operations also require an exact current actor match.
GRANT CREATE ON SCHEMA iam TO app_authz_definer;
SET LOCAL ROLE app_authz_definer;

CREATE FUNCTION iam.control_bff_session_create(
    p_session_hash bytea,
    p_csrf_hash bytea,
    p_subject_id uuid,
    p_auth_session_id uuid,
    p_issued_at timestamptz,
    p_expires_at timestamptz
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_actor uuid := private.current_actor_id();
BEGIN
    IF context_deployment IS NULL OR context_actor IS NULL
       OR context_actor <> p_subject_id THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid auth runtime context';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM platform.deployments AS deployment
        WHERE deployment.id = context_deployment AND deployment.status = 'active'
    ) OR NOT EXISTS (
        SELECT 1 FROM iam.profiles AS profile
        WHERE profile.id = p_subject_id AND profile.status = 'active'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid auth runtime context';
    END IF;

    INSERT INTO iam.bff_sessions (
        deployment_id, session_hash, csrf_hash, subject_id, auth_session_id,
        issued_at, expires_at
    ) VALUES (
        context_deployment, p_session_hash, p_csrf_hash, p_subject_id,
        p_auth_session_id, p_issued_at, p_expires_at
    );
    RETURN true;
END;
$$;

CREATE FUNCTION iam.control_bff_session_find(p_session_hash bytea)
RETURNS TABLE (
    session_hash bytea,
    csrf_hash bytea,
    subject_id uuid,
    auth_session_id uuid,
    issued_at timestamptz,
    expires_at timestamptz,
    revoked_at timestamptz
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
BEGIN
    IF context_deployment IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'missing deployment context';
    END IF;
    RETURN QUERY
    SELECT session.session_hash, session.csrf_hash, session.subject_id,
           session.auth_session_id, session.issued_at, session.expires_at,
           session.revoked_at
      FROM iam.bff_sessions AS session
      JOIN platform.deployments AS deployment
        ON deployment.id = session.deployment_id
       AND deployment.status = 'active'
      JOIN iam.profiles AS profile
        ON profile.id = session.subject_id
       AND profile.status = 'active'
     WHERE session.deployment_id = context_deployment
       AND session.session_hash = p_session_hash
     LIMIT 1;
END;
$$;

CREATE FUNCTION iam.control_bff_session_rotate(
    p_old_session_hash bytea,
    p_new_session_hash bytea,
    p_new_csrf_hash bytea,
    p_issued_at timestamptz,
    p_expires_at timestamptz
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    inserted_rows bigint;
BEGIN
    IF context_deployment IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'missing deployment context';
    END IF;

    WITH invalidated AS (
        UPDATE iam.bff_sessions AS old_session
           SET rotated_at = p_issued_at,
               revoked_at = p_issued_at,
               revocation_reason = 'rotated'
         WHERE old_session.deployment_id = context_deployment
           AND old_session.session_hash = p_old_session_hash
           AND old_session.revoked_at IS NULL
           AND old_session.rotated_at IS NULL
           AND old_session.expires_at > p_issued_at
           AND EXISTS (
               SELECT 1 FROM platform.deployments AS deployment
               WHERE deployment.id = context_deployment
                 AND deployment.status = 'active'
           )
           AND EXISTS (
               SELECT 1 FROM iam.profiles AS profile
               WHERE profile.id = old_session.subject_id
                 AND profile.status = 'active'
           )
        RETURNING old_session.subject_id, old_session.auth_session_id
    )
    INSERT INTO iam.bff_sessions (
        deployment_id, session_hash, csrf_hash, subject_id, auth_session_id,
        issued_at, expires_at, rotated_from_hash
    )
    SELECT context_deployment, p_new_session_hash, p_new_csrf_hash,
           invalidated.subject_id, invalidated.auth_session_id,
           p_issued_at, p_expires_at, p_old_session_hash
      FROM invalidated;

    GET DIAGNOSTICS inserted_rows = ROW_COUNT;
    RETURN inserted_rows = 1;
END;
$$;

CREATE FUNCTION iam.control_bff_session_revoke(
    p_session_hash bytea,
    p_revoked_at timestamptz,
    p_reason text
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    affected_rows bigint;
BEGIN
    IF context_deployment IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'missing deployment context';
    END IF;
    UPDATE iam.bff_sessions AS session
       SET revoked_at = p_revoked_at,
           revocation_reason = p_reason
     WHERE session.deployment_id = context_deployment
       AND session.session_hash = p_session_hash
       AND session.revoked_at IS NULL;
    GET DIAGNOSTICS affected_rows = ROW_COUNT;
    RETURN affected_rows = 1;
END;
$$;

CREATE FUNCTION iam.control_bff_session_revoke_subject(
    p_subject_id uuid,
    p_revoked_at timestamptz,
    p_reason text
)
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_actor uuid := private.current_actor_id();
    affected_rows bigint;
BEGIN
    IF context_deployment IS NULL OR context_actor IS NULL
       OR context_actor <> p_subject_id THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid auth runtime context';
    END IF;
    UPDATE iam.bff_sessions AS session
       SET revoked_at = p_revoked_at,
           revocation_reason = p_reason
     WHERE session.deployment_id = context_deployment
       AND session.subject_id = p_subject_id
       AND session.revoked_at IS NULL;
    GET DIAGNOSTICS affected_rows = ROW_COUNT;
    RETURN affected_rows;
END;
$$;

CREATE FUNCTION iam.control_api_key_create(
    p_id uuid,
    p_tenant_id uuid,
    p_service_account_id uuid,
    p_visible_prefix text,
    p_secret_hash bytea,
    p_hash_key_version integer,
    p_scopes text[],
    p_ip_allowlist text[],
    p_send_authorization_expires_at timestamptz,
    p_expires_at timestamptz,
    p_created_at timestamptz
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_actor uuid := private.current_actor_id();
BEGIN
    IF context_deployment IS NULL OR context_actor IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid auth runtime context';
    END IF;
    IF NOT EXISTS (
        SELECT 1
          FROM platform.tenants AS tenant
          JOIN platform.deployments AS deployment
            ON deployment.id = tenant.deployment_id
           AND deployment.status = 'active'
          JOIN iam.service_accounts AS account
            ON account.tenant_id = tenant.id
           AND account.id = p_service_account_id
           AND account.status = 'active'
         WHERE tenant.id = p_tenant_id
           AND tenant.deployment_id = context_deployment
           AND tenant.status = 'active'
    ) OR NOT EXISTS (
        SELECT 1
          FROM iam.memberships AS membership
          JOIN iam.profiles AS profile
            ON profile.id = membership.user_id AND profile.status = 'active'
          JOIN iam.roles AS role
            ON role.id = membership.role_id
           AND role.status = 'active'
           AND role.scope = 'tenant'
           AND (role.tenant_id IS NULL OR role.tenant_id = membership.tenant_id)
          JOIN iam.role_permissions AS role_permission
            ON role_permission.role_id = role.id
          JOIN iam.permissions AS permission
            ON permission.id = role_permission.permission_id
           AND permission.code = 'iam.api_key.manage'
           AND permission.scope = 'tenant'
         WHERE membership.user_id = context_actor
           AND membership.tenant_id = p_tenant_id
           AND membership.status = 'active'
           AND membership.valid_from <= statement_timestamp()
           AND (membership.valid_until IS NULL OR membership.valid_until > statement_timestamp())
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid auth runtime context';
    END IF;

    INSERT INTO iam.api_keys (
        id, tenant_id, service_account_id, visible_prefix, secret_hash,
        hash_algorithm, hash_key_version, scopes, ip_allowlist,
        send_authorization_expires_at, expires_at, created_by, created_at
    ) VALUES (
        p_id, p_tenant_id, p_service_account_id, p_visible_prefix,
        p_secret_hash, 'hmac-sha256', p_hash_key_version, p_scopes,
        p_ip_allowlist::cidr[], p_send_authorization_expires_at, p_expires_at,
        context_actor, p_created_at
    );
    RETURN true;
END;
$$;

CREATE FUNCTION iam.control_api_key_find(p_visible_prefix text)
RETURNS TABLE (
    id uuid,
    tenant_id uuid,
    service_account_id uuid,
    visible_prefix text,
    secret_hash bytea,
    hash_key_version integer,
    scopes text[],
    ip_allowlist text[],
    created_at timestamptz,
    expires_at timestamptz,
    send_authorization_expires_at timestamptz,
    revoked_at timestamptz
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
BEGIN
    IF context_deployment IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'missing deployment context';
    END IF;
    RETURN QUERY
    SELECT key.id, key.tenant_id, key.service_account_id, key.visible_prefix,
           key.secret_hash, key.hash_key_version, key.scopes,
           key.ip_allowlist::text[], key.created_at, key.expires_at,
           key.send_authorization_expires_at, key.revoked_at
      FROM iam.api_keys AS key
      JOIN iam.service_accounts AS account
        ON account.id = key.service_account_id
       AND account.tenant_id = key.tenant_id
       AND account.status = 'active'
      JOIN platform.tenants AS tenant
        ON tenant.id = key.tenant_id
       AND tenant.status = 'active'
      JOIN platform.deployments AS deployment
        ON deployment.id = tenant.deployment_id
       AND deployment.status = 'active'
     WHERE tenant.deployment_id = context_deployment
       AND key.visible_prefix = p_visible_prefix
     LIMIT 1;
END;
$$;

CREATE FUNCTION iam.control_api_key_mark_last_used(
    p_id uuid,
    p_used_at timestamptz
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    affected_rows bigint;
BEGIN
    IF context_deployment IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'missing deployment context';
    END IF;
    UPDATE iam.api_keys AS key
       SET last_used_at = p_used_at
      FROM platform.tenants AS tenant, iam.service_accounts AS account
     WHERE key.id = p_id
       AND tenant.id = key.tenant_id
       AND tenant.deployment_id = context_deployment
       AND tenant.status = 'active'
       AND account.id = key.service_account_id
       AND account.tenant_id = key.tenant_id
       AND account.status = 'active'
       AND key.revoked_at IS NULL
       AND (key.expires_at IS NULL OR key.expires_at > p_used_at);
    GET DIAGNOSTICS affected_rows = ROW_COUNT;
    RETURN affected_rows = 1;
END;
$$;

CREATE FUNCTION iam.control_api_key_revoke(
    p_id uuid,
    p_revoked_at timestamptz
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_actor uuid := private.current_actor_id();
    affected_rows bigint;
BEGIN
    IF context_deployment IS NULL OR context_actor IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid auth runtime context';
    END IF;
    UPDATE iam.api_keys AS key
       SET revoked_at = p_revoked_at,
           revoked_by = context_actor
      FROM platform.tenants AS tenant
     WHERE key.id = p_id
       AND tenant.id = key.tenant_id
       AND tenant.deployment_id = context_deployment
       AND key.revoked_at IS NULL
       AND EXISTS (
           SELECT 1
             FROM iam.memberships AS membership
             JOIN iam.profiles AS profile
               ON profile.id = membership.user_id AND profile.status = 'active'
             JOIN iam.roles AS role
               ON role.id = membership.role_id
              AND role.status = 'active'
              AND role.scope = 'tenant'
              AND (role.tenant_id IS NULL OR role.tenant_id = membership.tenant_id)
             JOIN iam.role_permissions AS role_permission
               ON role_permission.role_id = role.id
             JOIN iam.permissions AS permission
               ON permission.id = role_permission.permission_id
              AND permission.code = 'iam.api_key.manage'
              AND permission.scope = 'tenant'
            WHERE membership.user_id = context_actor
              AND membership.tenant_id = key.tenant_id
              AND membership.status = 'active'
              AND membership.valid_from <= statement_timestamp()
              AND (membership.valid_until IS NULL OR membership.valid_until > statement_timestamp())
       );
    GET DIAGNOSTICS affected_rows = ROW_COUNT;
    RETURN affected_rows = 1;
END;
$$;

CREATE FUNCTION iam.control_resolve_active_membership(
    p_subject_id uuid,
    p_tenant_id uuid,
    p_at timestamptz
)
RETURNS TABLE (
    membership_id uuid,
    subject_id uuid,
    tenant_id uuid,
    role_id uuid,
    permissions text[],
    valid_until timestamptz
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_actor uuid := private.current_actor_id();
BEGIN
    IF context_deployment IS NULL OR context_actor IS NULL
       OR context_actor <> p_subject_id THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid auth runtime context';
    END IF;
    RETURN QUERY
    SELECT
        (pg_catalog.array_agg(DISTINCT membership.id ORDER BY membership.id))[1],
        p_subject_id,
        tenant.id,
        (pg_catalog.array_agg(DISTINCT role.id ORDER BY role.id))[1],
        COALESCE(
            pg_catalog.array_agg(DISTINCT permission.code ORDER BY permission.code)
                FILTER (WHERE permission.code IS NOT NULL),
            ARRAY[]::text[]
        ),
        CASE WHEN pg_catalog.bool_or(membership.valid_until IS NULL)
             THEN NULL ELSE pg_catalog.max(membership.valid_until) END
      FROM iam.memberships AS membership
      JOIN iam.profiles AS profile
        ON profile.id = membership.user_id AND profile.status = 'active'
      JOIN iam.roles AS role
        ON role.id = membership.role_id
       AND role.status = 'active'
       AND role.scope = 'tenant'
       AND (role.tenant_id IS NULL OR role.tenant_id = membership.tenant_id)
      JOIN platform.tenants AS tenant
        ON tenant.id = membership.tenant_id
       AND tenant.status = 'active'
       AND tenant.deployment_id = context_deployment
      JOIN platform.deployments AS deployment
        ON deployment.id = tenant.deployment_id
       AND deployment.status = 'active'
      LEFT JOIN iam.role_permissions AS role_permission
        ON role_permission.role_id = role.id
      LEFT JOIN iam.permissions AS permission
        ON permission.id = role_permission.permission_id
       AND permission.scope = 'tenant'
     WHERE membership.user_id = p_subject_id
       AND membership.tenant_id = p_tenant_id
       AND membership.status = 'active'
       AND membership.valid_from <= p_at
       AND (membership.valid_until IS NULL OR membership.valid_until > p_at)
     GROUP BY tenant.id;
END;
$$;

RESET ROLE;
REVOKE CREATE ON SCHEMA iam FROM app_authz_definer;

REVOKE ALL ON FUNCTION iam.control_bff_session_create(bytea, bytea, uuid, uuid, timestamptz, timestamptz)
    FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION iam.control_bff_session_find(bytea)
    FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION iam.control_bff_session_rotate(bytea, bytea, bytea, timestamptz, timestamptz)
    FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION iam.control_bff_session_revoke(bytea, timestamptz, text)
    FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION iam.control_bff_session_revoke_subject(uuid, timestamptz, text)
    FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION iam.control_api_key_create(uuid, uuid, uuid, text, bytea, integer, text[], text[], timestamptz, timestamptz, timestamptz)
    FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION iam.control_api_key_find(text)
    FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION iam.control_api_key_mark_last_used(uuid, timestamptz)
    FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION iam.control_api_key_revoke(uuid, timestamptz)
    FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION iam.control_resolve_active_membership(uuid, uuid, timestamptz)
    FROM PUBLIC, anon, authenticated, service_role;

GRANT USAGE ON SCHEMA iam TO svc_control_api;
GRANT EXECUTE ON FUNCTION iam.control_bff_session_create(bytea, bytea, uuid, uuid, timestamptz, timestamptz)
    TO svc_control_api;
GRANT EXECUTE ON FUNCTION iam.control_bff_session_find(bytea)
    TO svc_control_api;
GRANT EXECUTE ON FUNCTION iam.control_bff_session_rotate(bytea, bytea, bytea, timestamptz, timestamptz)
    TO svc_control_api;
GRANT EXECUTE ON FUNCTION iam.control_bff_session_revoke(bytea, timestamptz, text)
    TO svc_control_api;
GRANT EXECUTE ON FUNCTION iam.control_bff_session_revoke_subject(uuid, timestamptz, text)
    TO svc_control_api;
GRANT EXECUTE ON FUNCTION iam.control_api_key_create(uuid, uuid, uuid, text, bytea, integer, text[], text[], timestamptz, timestamptz, timestamptz)
    TO svc_control_api;
GRANT EXECUTE ON FUNCTION iam.control_api_key_find(text)
    TO svc_control_api;
GRANT EXECUTE ON FUNCTION iam.control_api_key_mark_last_used(uuid, timestamptz)
    TO svc_control_api;
GRANT EXECUTE ON FUNCTION iam.control_api_key_revoke(uuid, timestamptz)
    TO svc_control_api;
GRANT EXECUTE ON FUNCTION iam.control_resolve_active_membership(uuid, uuid, timestamptz)
    TO svc_control_api;

-- Browser-facing and Supabase administrative roles remain unable to query the
-- table or call internal runtime RPCs directly.
REVOKE ALL ON iam.bff_sessions FROM PUBLIC, anon, authenticated, service_role, svc_control_api;
REVOKE ALL ON iam.api_keys FROM svc_control_api;
REVOKE ALL ON iam.memberships, iam.profiles, iam.roles, iam.permissions,
    iam.role_permissions, iam.service_accounts FROM svc_control_api;

COMMIT;
