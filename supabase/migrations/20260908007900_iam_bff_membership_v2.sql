BEGIN;

-- F1a of the explicitly approved 2026-09-08 completion plan / ADR 0007.
-- Forward-only subset of the former reserved IAM 022/025 scope, NOT the
-- proposed media-parent migration 078. No aliases to v1, new table grants,
-- role expansion, API-key send authority, or platform-admin fixture.
-- The remaining API-key v2 functions deliberately keep full readiness closed.
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

GRANT CREATE ON SCHEMA iam TO app_authz_definer;
SET LOCAL ROLE app_authz_definer;

CREATE FUNCTION iam.control_bff_session_create_v2(
    p_session_hash bytea, p_csrf_hash bytea, p_subject_id uuid,
    p_auth_session_id uuid, p_issued_at timestamptz, p_expires_at timestamptz
)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
BEGIN
    IF context_deployment IS NULL OR p_subject_id IS NULL
       OR private.current_actor_id() IS DISTINCT FROM p_subject_id THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid auth runtime context';
    END IF;
    IF (octet_length(p_session_hash) = 32 AND octet_length(p_csrf_hash) = 32
        AND p_session_hash <> p_csrf_hash
        AND p_session_hash <> decode(repeat('00', 32), 'hex')
        AND p_csrf_hash <> decode(repeat('00', 32), 'hex')
        AND p_auth_session_id IS NOT NULL
        AND p_auth_session_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND isfinite(p_issued_at) AND isfinite(p_expires_at)
        AND p_issued_at BETWEEN statement_timestamp() - interval '5 minutes'
                            AND statement_timestamp() + interval '30 seconds'
        AND p_expires_at > greatest(p_issued_at, statement_timestamp())
        AND p_expires_at <= p_issued_at + interval '24 hours') IS DISTINCT FROM true THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid BFF session input';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM platform.deployments d
                   WHERE d.id = context_deployment AND d.status = 'active')
       OR NOT EXISTS (SELECT 1 FROM iam.profiles p
                       WHERE p.id = p_subject_id AND p.status = 'active') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid auth runtime context';
    END IF;
    INSERT INTO iam.bff_sessions (
        deployment_id, session_hash, csrf_hash, subject_id, auth_session_id,
        issued_at, expires_at
    ) VALUES (context_deployment, p_session_hash, p_csrf_hash, p_subject_id,
              p_auth_session_id, p_issued_at, p_expires_at);
    RETURN true;
END;
$$;

CREATE FUNCTION iam.control_bff_session_find_v2(p_session_hash bytea)
RETURNS TABLE (
    session_hash bytea, csrf_hash bytea, subject_id uuid, auth_session_id uuid,
    issued_at timestamptz, expires_at timestamptz, revoked_at timestamptz
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_actor uuid := private.current_actor_id();
BEGIN
    IF context_deployment IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'missing deployment context';
    END IF;
    IF octet_length(p_session_hash) IS DISTINCT FROM 32 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid BFF session input';
    END IF;
    RETURN QUERY
    SELECT s.session_hash, s.csrf_hash, s.subject_id, s.auth_session_id,
           s.issued_at, s.expires_at, s.revoked_at
      FROM iam.bff_sessions s
      JOIN platform.deployments d ON d.id = s.deployment_id AND d.status = 'active'
      JOIN iam.profiles p ON p.id = s.subject_id AND p.status = 'active'
     WHERE s.deployment_id = context_deployment AND s.session_hash = p_session_hash
       AND (context_actor IS NULL OR s.subject_id = context_actor)
       AND s.revoked_at IS NULL AND s.rotated_at IS NULL
       AND s.expires_at > statement_timestamp()
     LIMIT 1;
END;
$$;

CREATE FUNCTION iam.control_bff_session_rotate_v2(
    p_old_session_hash bytea, p_new_session_hash bytea, p_new_csrf_hash bytea,
    p_issued_at timestamptz, p_expires_at timestamptz
)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_actor uuid := private.current_actor_id();
    affected bigint;
BEGIN
    IF context_deployment IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'missing deployment context';
    END IF;
    IF (octet_length(p_old_session_hash) = 32 AND octet_length(p_new_session_hash) = 32
        AND octet_length(p_new_csrf_hash) = 32
        AND p_old_session_hash <> p_new_session_hash
        AND p_new_session_hash <> p_new_csrf_hash
        AND p_new_session_hash <> decode(repeat('00', 32), 'hex')
        AND p_new_csrf_hash <> decode(repeat('00', 32), 'hex')
        AND isfinite(p_issued_at) AND isfinite(p_expires_at)
        AND p_issued_at BETWEEN statement_timestamp() - interval '5 minutes'
                            AND statement_timestamp() + interval '30 seconds'
        AND p_expires_at > greatest(p_issued_at, statement_timestamp())
        AND p_expires_at <= p_issued_at + interval '24 hours') IS DISTINCT FROM true THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid BFF session input';
    END IF;
    -- UPDATE rechecks the current tuple under concurrent rotation. The insert
    -- and old-hash consumption are one statement: any collision rolls both back.
    WITH consumed AS (
        UPDATE iam.bff_sessions s
           SET rotated_at = p_issued_at, revoked_at = p_issued_at,
               revocation_reason = 'rotated'
         WHERE s.deployment_id = context_deployment
           AND s.session_hash = p_old_session_hash
           AND (context_actor IS NULL OR s.subject_id = context_actor)
           AND s.revoked_at IS NULL AND s.rotated_at IS NULL
           AND s.issued_at <= p_issued_at
           AND s.expires_at > greatest(p_issued_at, statement_timestamp())
           AND s.csrf_hash <> p_new_csrf_hash
           AND EXISTS (SELECT 1 FROM platform.deployments d
                        WHERE d.id = context_deployment AND d.status = 'active')
           AND EXISTS (SELECT 1 FROM iam.profiles p
                        WHERE p.id = s.subject_id AND p.status = 'active')
        RETURNING s.subject_id, s.auth_session_id
    )
    INSERT INTO iam.bff_sessions (
        deployment_id, session_hash, csrf_hash, subject_id, auth_session_id,
        issued_at, expires_at, rotated_from_hash
    )
    SELECT context_deployment, p_new_session_hash, p_new_csrf_hash,
           c.subject_id, c.auth_session_id, p_issued_at, p_expires_at,
           p_old_session_hash FROM consumed c;
    GET DIAGNOSTICS affected = ROW_COUNT;
    RETURN affected = 1;
END;
$$;

CREATE FUNCTION iam.control_bff_session_revoke_v2(
    p_session_hash bytea, p_revoked_at timestamptz, p_reason text
)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_actor uuid := private.current_actor_id();
    affected bigint;
BEGIN
    IF context_deployment IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'missing deployment context';
    END IF;
    IF (octet_length(p_session_hash) = 32 AND isfinite(p_revoked_at)
        AND p_revoked_at BETWEEN statement_timestamp() - interval '5 minutes'
                             AND statement_timestamp() + interval '30 seconds'
        AND p_reason ~ '^[a-z][a-z0-9_.-]{1,127}$'
        AND p_reason <> 'rotated') IS DISTINCT FROM true THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid BFF revocation input';
    END IF;
    UPDATE iam.bff_sessions s
       SET revoked_at = greatest(p_revoked_at, s.issued_at), revocation_reason = p_reason
     WHERE s.deployment_id = context_deployment AND s.session_hash = p_session_hash
       AND (context_actor IS NULL OR s.subject_id = context_actor)
       AND s.revoked_at IS NULL;
    GET DIAGNOSTICS affected = ROW_COUNT;
    RETURN affected = 1;
END;
$$;

CREATE FUNCTION iam.control_bff_session_revoke_subject_v2(
    p_subject_id uuid, p_revoked_at timestamptz, p_reason text
)
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    affected bigint;
BEGIN
    IF context_deployment IS NULL OR p_subject_id IS NULL
       OR private.current_actor_id() IS DISTINCT FROM p_subject_id THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid auth runtime context';
    END IF;
    IF (isfinite(p_revoked_at)
        AND p_revoked_at BETWEEN statement_timestamp() - interval '5 minutes'
                             AND statement_timestamp() + interval '30 seconds'
        AND p_reason ~ '^[a-z][a-z0-9_.-]{1,127}$'
        AND p_reason <> 'rotated') IS DISTINCT FROM true THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid BFF revocation input';
    END IF;
    UPDATE iam.bff_sessions s
       SET revoked_at = greatest(p_revoked_at, s.issued_at), revocation_reason = p_reason
     WHERE s.deployment_id = context_deployment AND s.subject_id = p_subject_id
       AND s.revoked_at IS NULL;
    GET DIAGNOSTICS affected = ROW_COUNT;
    RETURN affected;
END;
$$;

CREATE FUNCTION iam.control_list_active_memberships_v2(p_subject_id uuid, p_at timestamptz)
RETURNS TABLE (
    membership_id uuid, tenant_id uuid, role_id uuid,
    permissions text[], valid_until timestamptz
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
BEGIN
    IF context_deployment IS NULL OR p_subject_id IS NULL
       OR private.current_actor_id() IS DISTINCT FROM p_subject_id THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid auth runtime context';
    END IF;
    IF (isfinite(p_at) AND p_at BETWEEN statement_timestamp() - interval '5 minutes'
                                   AND statement_timestamp() + interval '30 seconds') IS DISTINCT FROM true THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid membership observation time';
    END IF;
    RETURN QUERY
    SELECT (array_agg(m.id ORDER BY m.id, r.id))[1], t.id,
           (array_agg(r.id ORDER BY m.id, r.id))[1],
           coalesce(array_agg(DISTINCT p.code ORDER BY p.code)
                    FILTER (WHERE p.code IS NOT NULL), ARRAY[]::text[]),
           min(m.valid_until)
      FROM iam.memberships m
      JOIN iam.profiles profile ON profile.id = m.user_id AND profile.status = 'active'
      JOIN iam.roles r ON r.id = m.role_id AND r.status = 'active' AND r.scope = 'tenant'
                      AND (r.tenant_id IS NULL OR r.tenant_id = m.tenant_id)
      JOIN platform.tenants t ON t.id = m.tenant_id AND t.status = 'active'
                              AND t.deployment_id = context_deployment
      JOIN platform.deployments d ON d.id = t.deployment_id AND d.status = 'active'
      LEFT JOIN iam.role_permissions rp ON rp.role_id = r.id
      LEFT JOIN iam.permissions p ON p.id = rp.permission_id AND p.scope = 'tenant'
     WHERE m.user_id = p_subject_id AND m.status = 'active'
       AND m.valid_from <= least(p_at, statement_timestamp())
       AND (m.valid_until IS NULL OR m.valid_until > greatest(p_at, statement_timestamp()))
     GROUP BY t.id
     ORDER BY t.id
     LIMIT 201;
    -- One projection per tenant, with a matching membership/role identity pair.
    -- Permissions are the exact union; its validity ends at the earliest finite
    -- constituent expiry (not the latest). Go rejects >200 tenant projections.
END;
$$;

CREATE FUNCTION iam.control_resolve_active_membership_v2(
    p_subject_id uuid, p_tenant_id uuid, p_at timestamptz
)
RETURNS TABLE (
    membership_id uuid, subject_id uuid, tenant_id uuid, role_id uuid,
    permissions text[], valid_until timestamptz
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $$
BEGIN
    IF p_tenant_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid membership tenant';
    END IF;
    RETURN QUERY
    SELECT m.membership_id, p_subject_id, m.tenant_id, m.role_id, m.permissions, m.valid_until
      FROM iam.control_list_active_memberships_v2(p_subject_id, p_at) m
     WHERE m.tenant_id = p_tenant_id;
END;
$$;

RESET ROLE;
REVOKE CREATE ON SCHEMA iam FROM app_authz_definer;

REVOKE ALL ON FUNCTION
    iam.control_bff_session_create_v2(bytea,bytea,uuid,uuid,timestamptz,timestamptz),
    iam.control_bff_session_find_v2(bytea),
    iam.control_bff_session_rotate_v2(bytea,bytea,bytea,timestamptz,timestamptz),
    iam.control_bff_session_revoke_v2(bytea,timestamptz,text),
    iam.control_bff_session_revoke_subject_v2(uuid,timestamptz,text),
    iam.control_list_active_memberships_v2(uuid,timestamptz),
    iam.control_resolve_active_membership_v2(uuid,uuid,timestamptz)
FROM PUBLIC, anon, authenticated, service_role;

GRANT EXECUTE ON FUNCTION
    iam.control_bff_session_create_v2(bytea,bytea,uuid,uuid,timestamptz,timestamptz),
    iam.control_bff_session_find_v2(bytea),
    iam.control_bff_session_rotate_v2(bytea,bytea,bytea,timestamptz,timestamptz),
    iam.control_bff_session_revoke_v2(bytea,timestamptz,text),
    iam.control_bff_session_revoke_subject_v2(uuid,timestamptz,text),
    iam.control_list_active_memberships_v2(uuid,timestamptz),
    iam.control_resolve_active_membership_v2(uuid,uuid,timestamptz)
TO svc_control_api;

COMMIT;
