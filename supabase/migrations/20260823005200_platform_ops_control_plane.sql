BEGIN;

-- Platform operators are deployment-scoped principals. They are deliberately
-- not represented by iam.memberships: that table is tenant scoped and its
-- trigger correctly rejects platform roles. This separate relation prevents a
-- caller-controlled tenant selector from becoming an authorization source.
GRANT USAGE ON SCHEMA platform, auth TO owner_iam;
GRANT CREATE ON SCHEMA iam TO owner_iam;
GRANT REFERENCES ON TABLE platform.deployments TO owner_iam;
GRANT REFERENCES ON TABLE auth.users TO owner_iam;

SET LOCAL ROLE owner_iam;

CREATE TABLE iam.platform_memberships (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    user_id uuid NOT NULL,
    role_id uuid NOT NULL,
    status text NOT NULL DEFAULT 'invited',
    valid_from timestamptz NOT NULL DEFAULT statement_timestamp(),
    valid_until timestamptz,
    granted_by uuid,
    revoked_by uuid,
    reason_code text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT platform_memberships_deployment_fk FOREIGN KEY (deployment_id)
        REFERENCES platform.deployments (id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT platform_memberships_user_fk FOREIGN KEY (user_id)
        REFERENCES auth.users (id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT platform_memberships_role_fk FOREIGN KEY (role_id)
        REFERENCES iam.roles (id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT platform_memberships_granted_by_fk FOREIGN KEY (granted_by)
        REFERENCES auth.users (id) ON UPDATE RESTRICT ON DELETE SET NULL,
    CONSTRAINT platform_memberships_revoked_by_fk FOREIGN KEY (revoked_by)
        REFERENCES auth.users (id) ON UPDATE RESTRICT ON DELETE SET NULL,
    CONSTRAINT platform_memberships_identity_uidx UNIQUE (deployment_id, user_id, role_id),
    CONSTRAINT platform_memberships_status CHECK (
        status IN ('invited', 'active', 'suspended', 'expired', 'revoked')
    ),
    CONSTRAINT platform_memberships_window CHECK (
        valid_until IS NULL OR valid_until > valid_from
    ),
    CONSTRAINT platform_memberships_reason CHECK (
        reason_code ~ '^[a-z][a-z0-9_]{1,62}$'
    ),
    CONSTRAINT platform_memberships_revocation_shape CHECK (
        (status = 'revoked' AND revoked_by IS NOT NULL)
        OR (status <> 'revoked' AND revoked_by IS NULL)
    )
);
CREATE INDEX platform_memberships_active_subject_idx
    ON iam.platform_memberships (deployment_id, user_id, role_id)
    WHERE status = 'active';
CREATE INDEX platform_memberships_role_idx
    ON iam.platform_memberships (deployment_id, role_id, user_id);

ALTER TABLE iam.platform_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.platform_memberships FORCE ROW LEVEL SECURITY;

COMMENT ON TABLE iam.platform_memberships IS
    'Deployment-scoped platform access; never a tenant membership and never authorized by X-Tenant-ID';

-- The IAM catalogs are FORCE RLS. Return to the migration principal only for
-- deterministic system-role seeding; runtime roles receive no table grants.
RESET ROLE;

INSERT INTO iam.permissions (id, code, name, scope, description) VALUES
    ('10000000-0000-4000-8000-000000000601', 'platform.overview.read', 'Platform overview: read', 'platform', 'Read deployment-wide bounded health summaries'),
    ('10000000-0000-4000-8000-000000000602', 'platform.tenants.read', 'Platform tenants: read', 'platform', 'Read PII-minimized tenant operations projections'),
    ('10000000-0000-4000-8000-000000000603', 'platform.tenants.manage', 'Platform tenants: manage', 'platform', 'Propose tenant lifecycle controls'),
    ('10000000-0000-4000-8000-000000000604', 'platform.onboarding.review', 'Platform onboarding: review', 'platform', 'Review onboarding applications with immutable evidence'),
    ('10000000-0000-4000-8000-000000000605', 'platform.compliance.review', 'Platform compliance: review', 'platform', 'Review sender headers and verified domains'),
    ('10000000-0000-4000-8000-000000000606', 'platform.iys.read', 'Platform IYS: read', 'platform', 'Read IYS synchronization operations metadata'),
    ('10000000-0000-4000-8000-000000000607', 'platform.kep.read', 'Platform KEP: read', 'platform', 'Read KEP evidence metadata without content'),
    ('10000000-0000-4000-8000-000000000608', 'platform.esign.read', 'Platform e-sign: read', 'platform', 'Read e-sign verification metadata without certificate material'),
    ('10000000-0000-4000-8000-000000000609', 'platform.providers.read', 'Platform providers: read', 'platform', 'Read provider submit health projections'),
    ('10000000-0000-4000-8000-00000000060a', 'platform.providers.manage', 'Platform providers: manage', 'platform', 'Propose provider operational controls'),
    ('10000000-0000-4000-8000-00000000060b', 'platform.routes.read', 'Platform routes: read', 'platform', 'Read route assignment projections'),
    ('10000000-0000-4000-8000-00000000060c', 'platform.routes.manage', 'Platform routes: manage', 'platform', 'Propose route operational controls'),
    ('10000000-0000-4000-8000-00000000060d', 'platform.traffic.read', 'Platform traffic: read', 'platform', 'Read PII-free traffic projections'),
    ('10000000-0000-4000-8000-00000000060e', 'platform.queues.read', 'Platform queues: read', 'platform', 'Read queue age and delivery metadata'),
    ('10000000-0000-4000-8000-00000000060f', 'platform.queues.manage', 'Platform queues: manage', 'platform', 'Propose queue consumer controls'),
    ('10000000-0000-4000-8000-000000000610', 'platform.dlq.read', 'Platform DLQ: read', 'platform', 'Read payload-free dead-letter metadata'),
    ('10000000-0000-4000-8000-000000000611', 'platform.dlq.replay', 'Platform DLQ: replay', 'platform', 'Propose audited dead-letter replay'),
    ('10000000-0000-4000-8000-000000000612', 'platform.audit.read', 'Platform audit: read', 'platform', 'Read immutable platform audit projections'),
    ('10000000-0000-4000-8000-000000000613', 'platform.evidence.read', 'Platform evidence: read', 'platform', 'Read WORM evidence manifest projections'),
    ('10000000-0000-4000-8000-000000000614', 'platform.incidents.read', 'Platform incidents: read', 'platform', 'Read incident audit projections'),
    ('10000000-0000-4000-8000-000000000615', 'platform.incidents.manage', 'Platform incidents: manage', 'platform', 'Manage reason-bound incident workflow'),
    ('10000000-0000-4000-8000-000000000616', 'platform.system.read', 'Platform system: read', 'platform', 'Read immutable deployment gate facts'),
    ('10000000-0000-4000-8000-000000000617', 'platform.system.manage', 'Platform system: manage', 'platform', 'Propose four-eyes system controls'),
    ('10000000-0000-4000-8000-000000000618', 'platform.impersonation.manage', 'Platform impersonation: manage', 'platform', 'Propose time-bound four-eyes impersonation')
ON CONFLICT (id) DO UPDATE
SET code = EXCLUDED.code, name = EXCLUDED.name, scope = EXCLUDED.scope,
    description = EXCLUDED.description;

INSERT INTO iam.roles (id, tenant_id, code, name, scope, description, is_system, status) VALUES
    ('20000000-0000-4000-8000-000000000301', NULL, 'platform_owner', 'Platform Owner', 'platform', 'Full deployment-scoped platform administration', true, 'active'),
    ('20000000-0000-4000-8000-000000000302', NULL, 'platform_admin', 'Platform Admin', 'platform', 'Platform administration with explicit operation permissions', true, 'active'),
    ('20000000-0000-4000-8000-000000000303', NULL, 'platform_operator', 'Platform Operator', 'platform', 'Read-only messaging and system operations', true, 'active'),
    ('20000000-0000-4000-8000-000000000304', NULL, 'platform_compliance', 'Platform Compliance', 'platform', 'Onboarding and compliance review operations', true, 'active'),
    ('20000000-0000-4000-8000-000000000305', NULL, 'platform_auditor', 'Platform Auditor', 'platform', 'Read-only audit and evidence operations', true, 'active'),
    ('20000000-0000-4000-8000-000000000306', NULL, 'platform_incident_manager', 'Platform Incident Manager', 'platform', 'Incident and platform health operations', true, 'active')
ON CONFLICT (id) DO UPDATE
SET code = EXCLUDED.code, name = EXCLUDED.name, scope = EXCLUDED.scope,
    description = EXCLUDED.description, is_system = EXCLUDED.is_system,
    status = EXCLUDED.status;

INSERT INTO iam.role_permissions (role_id, permission_id)
SELECT role.id, permission.id
  FROM iam.roles AS role
 CROSS JOIN iam.permissions AS permission
 WHERE role.code IN ('platform_owner', 'platform_admin')
   AND role.scope = 'platform' AND role.tenant_id IS NULL
   AND permission.scope = 'platform'
ON CONFLICT DO NOTHING;

INSERT INTO iam.role_permissions (role_id, permission_id)
SELECT role.id, permission.id
  FROM iam.roles AS role
  JOIN iam.permissions AS permission ON permission.code = ANY (
    CASE role.code
      WHEN 'platform_operator' THEN ARRAY[
        'platform.overview.read','platform.tenants.read','platform.providers.read',
        'platform.routes.read','platform.traffic.read','platform.queues.read',
        'platform.dlq.read','platform.incidents.read','platform.system.read'
      ]
      WHEN 'platform_compliance' THEN ARRAY[
        'platform.overview.read','platform.tenants.read','platform.onboarding.review',
        'platform.compliance.review','platform.iys.read','platform.kep.read',
        'platform.esign.read','platform.evidence.read'
      ]
      WHEN 'platform_auditor' THEN ARRAY[
        'platform.overview.read','platform.tenants.read','platform.audit.read',
        'platform.evidence.read','platform.incidents.read','platform.system.read'
      ]
      WHEN 'platform_incident_manager' THEN ARRAY[
        'platform.overview.read','platform.tenants.read','platform.providers.read',
        'platform.providers.manage','platform.routes.read','platform.traffic.read',
        'platform.queues.read','platform.dlq.read','platform.incidents.read',
        'platform.incidents.manage','platform.system.read'
      ]
      ELSE ARRAY[]::text[]
    END
  )
 WHERE role.scope = 'platform' AND role.tenant_id IS NULL
   AND role.code IN (
     'platform_operator','platform_compliance','platform_auditor',
     'platform_incident_manager'
   )
ON CONFLICT DO NOTHING;

RESET ROLE;

GRANT CREATE ON SCHEMA private TO owner_private;
GRANT USAGE ON SCHEMA iam TO owner_private;
SET LOCAL ROLE owner_private;

CREATE FUNCTION private.enforce_platform_membership_role_v1()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE selected_role iam.roles%ROWTYPE;
BEGIN
    SELECT role.* INTO STRICT selected_role
      FROM iam.roles AS role WHERE role.id = NEW.role_id;
    IF selected_role.scope <> 'platform' OR selected_role.tenant_id IS NOT NULL
       OR NOT selected_role.is_system OR selected_role.status <> 'active' THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
            MESSAGE = 'platform membership requires an active global platform role';
    END IF;
    RETURN NEW;
END;
$function$;

CREATE FUNCTION private.reject_platform_membership_identity_change_v1()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SET search_path = ''
AS $function$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.deployment_id IS DISTINCT FROM OLD.deployment_id
       OR NEW.user_id IS DISTINCT FROM OLD.user_id
       OR NEW.role_id IS DISTINCT FROM OLD.role_id
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'platform membership identity is immutable';
    END IF;
    RETURN NEW;
END;
$function$;

RESET ROLE;

ALTER FUNCTION private.enforce_platform_membership_role_v1()
    OWNER TO app_authz_definer;
REVOKE ALL ON FUNCTION private.enforce_platform_membership_role_v1() FROM PUBLIC;
REVOKE ALL ON FUNCTION private.reject_platform_membership_identity_change_v1() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION private.enforce_platform_membership_role_v1() TO owner_iam;
GRANT EXECUTE ON FUNCTION private.reject_platform_membership_identity_change_v1() TO owner_iam;
GRANT EXECUTE ON FUNCTION private.touch_updated_at() TO owner_iam;

SET LOCAL ROLE owner_iam;
CREATE TRIGGER platform_memberships_enforce_role_v1
BEFORE INSERT OR UPDATE OF role_id ON iam.platform_memberships
FOR EACH ROW EXECUTE FUNCTION private.enforce_platform_membership_role_v1();
CREATE TRIGGER platform_memberships_identity_immutable_v1
BEFORE UPDATE ON iam.platform_memberships
FOR EACH ROW EXECUTE FUNCTION private.reject_platform_membership_identity_change_v1();
CREATE TRIGGER platform_memberships_touch_updated_at_v1
BEFORE UPDATE ON iam.platform_memberships
FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();
RESET ROLE;

-- Every platform membership lifecycle change is append-only audit evidence.
-- The trigger emits no profile ciphertext or user metadata.
GRANT USAGE ON SCHEMA iam, private TO app_audit_definer;
GRANT CREATE ON SCHEMA private TO app_audit_definer;
GRANT EXECUTE ON FUNCTION private.current_actor_id() TO app_audit_definer;

SET LOCAL ROLE app_audit_definer;
CREATE FUNCTION private.audit_platform_membership_change_v1()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
    membership_id uuid := CASE WHEN TG_OP = 'DELETE' THEN OLD.id ELSE NEW.id END;
    deployment uuid := CASE WHEN TG_OP = 'DELETE' THEN OLD.deployment_id ELSE NEW.deployment_id END;
    subject_id uuid := CASE WHEN TG_OP = 'DELETE' THEN OLD.user_id ELSE NEW.user_id END;
    selected_role uuid := CASE WHEN TG_OP = 'DELETE' THEN OLD.role_id ELSE NEW.role_id END;
    selected_status text := CASE WHEN TG_OP = 'DELETE' THEN OLD.status ELSE NEW.status END;
    selected_reason text := CASE WHEN TG_OP = 'DELETE' THEN OLD.reason_code ELSE NEW.reason_code END;
    context_actor uuid := private.current_actor_id();
BEGIN
    INSERT INTO audit.events (
        deployment_id, tenant_id, actor_type, actor_id, event_type,
        target_type, target_id, reason_code, metadata
    ) VALUES (
        deployment, NULL,
        CASE WHEN context_actor IS NULL THEN 'system' ELSE 'operator' END,
        context_actor,
        CASE TG_OP
          WHEN 'INSERT' THEN 'iam.platform_membership_created'
          WHEN 'UPDATE' THEN 'iam.platform_membership_updated'
          ELSE 'iam.platform_membership_deleted'
        END,
        'platform_membership', membership_id, selected_reason,
        pg_catalog.jsonb_build_object(
            'subject_id', subject_id,
            'role_id', selected_role,
            'status', selected_status
        )
    );
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$function$;
RESET ROLE;

REVOKE CREATE ON SCHEMA private FROM app_audit_definer;
REVOKE ALL ON FUNCTION private.audit_platform_membership_change_v1() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION private.audit_platform_membership_change_v1() TO owner_iam;

SET LOCAL ROLE owner_iam;
CREATE TRIGGER platform_memberships_audit_v1
AFTER INSERT OR UPDATE OR DELETE ON iam.platform_memberships
FOR EACH ROW EXECUTE FUNCTION private.audit_platform_membership_change_v1();
RESET ROLE;

-- Deployment-only runtime context. app.tenant_id must be unset, so a tenant
-- header can never establish or amplify platform authority.
SET LOCAL ROLE owner_private;
CREATE FUNCTION private.require_platform_ops_context_v1(
    p_deployment_id uuid, p_actor_id uuid, p_request_id uuid
)
RETURNS void
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
DECLARE caller_role text := COALESCE(pg_catalog.current_setting('role', true), 'none');
BEGIN
    IF (caller_role <> 'none' AND caller_role <> 'svc_control_api')
       OR (caller_role = 'none' AND (
            session_user IN ('postgres', 'supabase_admin', 'service_role')
            OR NOT pg_catalog.pg_has_role(session_user, 'svc_control_api', 'USAGE')
            OR EXISTS (
                SELECT 1 FROM pg_catalog.pg_roles AS forbidden
                 WHERE (forbidden.rolname LIKE 'owner\_%' ESCAPE '\'
                        OR forbidden.rolname IN (
                            'app_migrator','app_authz_definer',
                            'app_audit_definer','app_workflow_definer'
                        ))
                   AND pg_catalog.pg_has_role(session_user, forbidden.oid, 'MEMBER')
            )
       ))
       OR p_deployment_id IS NULL OR p_actor_id IS NULL OR p_request_id IS NULL
       OR p_deployment_id IS DISTINCT FROM private.current_deployment_id()
       OR p_actor_id IS DISTINCT FROM private.current_actor_id()
       OR p_request_id IS DISTINCT FROM private.current_request_id()
       OR private.current_tenant_id() IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'unauthorized platform operations context';
    END IF;
END;
$function$;
RESET ROLE;

REVOKE CREATE ON SCHEMA private FROM owner_private;
REVOKE USAGE ON SCHEMA iam FROM owner_private;

REVOKE ALL ON FUNCTION private.require_platform_ops_context_v1(uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION private.require_platform_ops_context_v1(uuid,uuid,uuid)
    TO app_authz_definer, app_workflow_definer;

GRANT SELECT ON iam.platform_memberships, iam.roles, iam.role_permissions,
    iam.permissions, iam.profiles TO app_authz_definer;
GRANT SELECT ON platform.deployments, platform.tenants TO app_authz_definer;
GRANT CREATE ON SCHEMA iam TO app_authz_definer;

SET LOCAL ROLE app_authz_definer;
CREATE FUNCTION iam.platform_actor_has_permission_v1(
    p_deployment_id uuid, p_actor_id uuid, p_request_id uuid,
    p_permission text, p_at timestamptz
)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $function$
BEGIN
    PERFORM private.require_platform_ops_context_v1(
        p_deployment_id, p_actor_id, p_request_id
    );
    IF p_at IS NULL
       OR p_permission !~ '^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$' THEN
        RETURN false;
    END IF;
    RETURN EXISTS (
        SELECT 1
          FROM iam.platform_memberships AS membership
          JOIN iam.profiles AS profile
            ON profile.id = membership.user_id AND profile.status = 'active'
          JOIN iam.roles AS role
            ON role.id = membership.role_id
           AND role.scope = 'platform' AND role.tenant_id IS NULL
           AND role.status = 'active'
          JOIN iam.role_permissions AS role_permission
            ON role_permission.role_id = role.id
          JOIN iam.permissions AS permission
            ON permission.id = role_permission.permission_id
           AND permission.scope = 'platform'
         WHERE membership.deployment_id = p_deployment_id
           AND membership.user_id = p_actor_id
           AND membership.status = 'active'
           AND membership.valid_from <= p_at
           AND (membership.valid_until IS NULL OR membership.valid_until > p_at)
           AND permission.code = p_permission
    );
END;
$function$;
RESET ROLE;

REVOKE CREATE ON SCHEMA iam FROM app_authz_definer;
REVOKE ALL ON FUNCTION iam.platform_actor_has_permission_v1(
    uuid,uuid,uuid,text,timestamptz
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iam.platform_actor_has_permission_v1(
    uuid,uuid,uuid,text,timestamptz
) TO app_workflow_definer;

GRANT CREATE ON SCHEMA platform TO app_authz_definer;
SET LOCAL ROLE app_authz_definer;
CREATE FUNCTION platform.control_platform_session_v1(
    p_deployment_id uuid, p_actor_id uuid, p_request_id uuid,
    p_at timestamptz
)
RETURNS TABLE (
    membership_id uuid,
    role_code text,
    permissions text[],
    valid_until timestamptz
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $function$
BEGIN
    PERFORM private.require_platform_ops_context_v1(
        p_deployment_id, p_actor_id, p_request_id
    );
    IF p_at IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'invalid platform session time';
    END IF;
    RETURN QUERY
    SELECT membership.id, role.code,
           COALESCE(pg_catalog.array_agg(permission.code ORDER BY permission.code)
             FILTER (WHERE permission.code IS NOT NULL), ARRAY[]::text[]),
           membership.valid_until
      FROM iam.platform_memberships AS membership
      JOIN iam.profiles AS profile
        ON profile.id = membership.user_id AND profile.status = 'active'
      JOIN iam.roles AS role
        ON role.id = membership.role_id
       AND role.scope = 'platform' AND role.tenant_id IS NULL
       AND role.status = 'active'
      LEFT JOIN iam.role_permissions AS role_permission
        ON role_permission.role_id = role.id
      LEFT JOIN iam.permissions AS permission
        ON permission.id = role_permission.permission_id
       AND permission.scope = 'platform'
     WHERE membership.deployment_id = p_deployment_id
       AND membership.user_id = p_actor_id
       AND membership.status = 'active'
       AND membership.valid_from <= p_at
       AND (membership.valid_until IS NULL OR membership.valid_until > p_at)
     GROUP BY membership.id, role.code, membership.valid_until
     ORDER BY role.code, membership.id
     LIMIT 16;
END;
$function$;
RESET ROLE;
REVOKE CREATE ON SCHEMA platform FROM app_authz_definer;
REVOKE ALL ON FUNCTION platform.control_platform_session_v1(
    uuid,uuid,uuid,timestamptz
) FROM PUBLIC;
GRANT USAGE ON SCHEMA platform TO svc_control_api;
GRANT EXECUTE ON FUNCTION platform.control_platform_session_v1(
    uuid,uuid,uuid,timestamptz
) TO svc_control_api;

-- Read models are assembled only by the constrained definer. Full MSISDN,
-- message bodies, encrypted references, credentials and raw provider payloads
-- are intentionally absent from every returned projection.
GRANT USAGE ON SCHEMA onboarding, compliance, messaging, audit, platform, iam
    TO app_authz_definer;
GRANT SELECT ON onboarding.applications,
    compliance.sender_headers, compliance.verified_domains,
    compliance.iys_sync_jobs, compliance.kep_evidence,
    compliance.esign_verifications, iam.esign_sessions,
    messaging.submit_attempts, messaging.messages, messaging.outbox,
    messaging.dead_letters, audit.events, audit.evidence_manifests
    TO app_authz_definer;
GRANT CREATE ON SCHEMA platform TO app_authz_definer;

SET LOCAL ROLE app_authz_definer;
CREATE FUNCTION platform.control_ops_page_v1(
    p_deployment_id uuid,
    p_actor_id uuid,
    p_request_id uuid,
    p_resource text,
    p_tenant_filter uuid,
    p_cursor_at timestamptz,
    p_cursor_id uuid,
    p_limit integer
)
RETURNS TABLE (
    id uuid,
    tenant_id uuid,
    title text,
    status text,
    summary text,
    occurred_at timestamptz,
    facts jsonb
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE required_permission text;
BEGIN
    PERFORM private.require_platform_ops_context_v1(
        p_deployment_id, p_actor_id, p_request_id
    );
    required_permission := CASE p_resource
      WHEN 'overview' THEN 'platform.overview.read'
      WHEN 'tenants' THEN 'platform.tenants.read'
      WHEN 'onboarding' THEN 'platform.onboarding.review'
      WHEN 'header-reviews' THEN 'platform.compliance.review'
      WHEN 'content-reviews' THEN 'platform.compliance.review'
      WHEN 'iys' THEN 'platform.iys.read'
      WHEN 'kep' THEN 'platform.kep.read'
      WHEN 'esign' THEN 'platform.esign.read'
      WHEN 'providers' THEN 'platform.providers.read'
      WHEN 'routes' THEN 'platform.routes.read'
      WHEN 'traffic' THEN 'platform.traffic.read'
      WHEN 'queues' THEN 'platform.queues.read'
      WHEN 'dlq' THEN 'platform.dlq.read'
      WHEN 'audit' THEN 'platform.audit.read'
      WHEN 'evidence' THEN 'platform.evidence.read'
      WHEN 'incidents' THEN 'platform.incidents.read'
      WHEN 'system' THEN 'platform.system.read'
      ELSE NULL
    END;
    IF required_permission IS NULL
       OR p_limit NOT BETWEEN 1 AND 201
       OR ((p_cursor_at IS NULL) <> (p_cursor_id IS NULL))
       OR NOT iam.platform_actor_has_permission_v1(
            p_deployment_id, p_actor_id, p_request_id,
            required_permission, statement_timestamp()
       ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'platform operations permission denied';
    END IF;

    CASE p_resource
    WHEN 'overview' THEN
      RETURN QUERY
      SELECT deployment.id, NULL::uuid, deployment.trade_name,
             deployment.status,
             'Deployment, kuyruk ve olay özetleri', deployment.updated_at,
             pg_catalog.jsonb_build_object(
               'tenant_count', (SELECT pg_catalog.count(*) FROM platform.tenants AS tenant
                  WHERE tenant.deployment_id = p_deployment_id),
               'pending_tenant_count', (SELECT pg_catalog.count(*) FROM platform.tenants AS tenant
                  WHERE tenant.deployment_id = p_deployment_id
                    AND tenant.status IN ('pending','under_review')),
               'queue_pending_count', (SELECT pg_catalog.count(*) FROM messaging.outbox AS event
                  WHERE event.deployment_id = p_deployment_id
                    AND event.published_at IS NULL AND event.dead_lettered_at IS NULL),
               'dlq_unreplayed_count', (SELECT pg_catalog.count(*) FROM messaging.dead_letters AS dead
                  WHERE dead.deployment_id = p_deployment_id AND dead.replayed_at IS NULL),
               'open_incident_count', (SELECT pg_catalog.count(*) FROM audit.events AS event
                  WHERE event.deployment_id = p_deployment_id
                    AND event.event_type = 'incident.opened')
             )
        FROM platform.deployments AS deployment
       WHERE deployment.id = p_deployment_id
         AND p_tenant_filter IS NULL
         AND (p_cursor_at IS NULL OR (deployment.updated_at, deployment.id) < (p_cursor_at, p_cursor_id))
       ORDER BY deployment.updated_at DESC, deployment.id DESC LIMIT p_limit;
    WHEN 'tenants' THEN
      RETURN QUERY
      SELECT tenant.id, tenant.id, tenant.trade_name, tenant.status,
             tenant.tenant_code || ' / ' || tenant.tenant_type,
             tenant.updated_at,
             pg_catalog.jsonb_build_object(
               'tenant_code', tenant.tenant_code,
               'tenant_type', tenant.tenant_type,
               'risk_score', tenant.risk_score,
               'jurisdiction', tenant.jurisdiction_profile,
               'duplicate_policy', tenant.duplicate_risk_policy
             )
        FROM platform.tenants AS tenant
       WHERE tenant.deployment_id = p_deployment_id
         AND (p_tenant_filter IS NULL OR tenant.id = p_tenant_filter)
         AND (p_cursor_at IS NULL OR (tenant.updated_at, tenant.id) < (p_cursor_at, p_cursor_id))
       ORDER BY tenant.updated_at DESC, tenant.id DESC LIMIT p_limit;
    WHEN 'onboarding' THEN
      RETURN QUERY
      SELECT application.id, application.tenant_id,
             tenant.trade_name, application.status,
             'Başvuru ' || application.id::text, application.updated_at,
             pg_catalog.jsonb_build_object(
               'source', application.source,
               'risk_score', application.risk_score,
               'requested_services', pg_catalog.array_to_string(application.requested_services, ','),
               'submitted_at', application.submitted_at
             )
        FROM onboarding.applications AS application
        JOIN platform.tenants AS tenant
          ON tenant.deployment_id = application.deployment_id
         AND tenant.id = application.tenant_id
       WHERE application.deployment_id = p_deployment_id
         AND (p_tenant_filter IS NULL OR application.tenant_id = p_tenant_filter)
         AND (p_cursor_at IS NULL OR (application.updated_at, application.id) < (p_cursor_at, p_cursor_id))
       ORDER BY application.updated_at DESC, application.id DESC LIMIT p_limit;
    WHEN 'header-reviews' THEN
      RETURN QUERY
      SELECT header.id, header.tenant_id, header.display_value, header.status,
             'Gönderici başlığı incelemesi', header.updated_at,
             pg_catalog.jsonb_build_object(
               'normalized_value', header.normalized_value,
               'evidence_present', header.evidence_object_id IS NOT NULL,
               'submitted_at', header.submitted_at,
               'decided_at', header.decided_at
             )
        FROM compliance.sender_headers AS header
       WHERE header.deployment_id = p_deployment_id
         AND (p_tenant_filter IS NULL OR header.tenant_id = p_tenant_filter)
         AND (p_cursor_at IS NULL OR (header.updated_at, header.id) < (p_cursor_at, p_cursor_id))
       ORDER BY header.updated_at DESC, header.id DESC LIMIT p_limit;
    WHEN 'content-reviews' THEN
      RETURN QUERY
      SELECT domain.id, domain.tenant_id, domain.normalized_domain,
             domain.status, 'Doğrulanmış alan adı incelemesi', domain.updated_at,
             pg_catalog.jsonb_build_object(
               'verification_method', domain.verification_method,
               'verification_status', domain.verification_status,
               'verified_at', domain.verified_at,
               'submitted_at', domain.submitted_at
             )
        FROM compliance.verified_domains AS domain
       WHERE domain.deployment_id = p_deployment_id
         AND (p_tenant_filter IS NULL OR domain.tenant_id = p_tenant_filter)
         AND (p_cursor_at IS NULL OR (domain.updated_at, domain.id) < (p_cursor_at, p_cursor_id))
       ORDER BY domain.updated_at DESC, domain.id DESC LIMIT p_limit;
    WHEN 'iys' THEN
      RETURN QUERY
      SELECT job.id, job.tenant_id, job.kind, job.status,
             'İYS senkronizasyon işi', COALESCE(job.completed_at, job.started_at, job.scheduled_at),
             pg_catalog.jsonb_build_object(
               'pulled_count', job.pulled_count,
               'error_count', job.error_count,
               'scheduled_at', job.scheduled_at,
               'completed_at', job.completed_at
             )
        FROM compliance.iys_sync_jobs AS job
       WHERE job.deployment_id = p_deployment_id
         AND (p_tenant_filter IS NULL OR job.tenant_id = p_tenant_filter)
         AND (p_cursor_at IS NULL OR (
              COALESCE(job.completed_at, job.started_at, job.scheduled_at), job.id
         ) < (p_cursor_at, p_cursor_id))
       ORDER BY COALESCE(job.completed_at, job.started_at, job.scheduled_at) DESC,
                job.id DESC LIMIT p_limit;
    WHEN 'kep' THEN
      RETURN QUERY
      SELECT evidence.id, evidence.tenant_id, evidence.purpose,
             evidence.direction, 'KEP delili', evidence.recorded_at,
             pg_catalog.jsonb_build_object(
               'provider_occurred_at', evidence.provider_occurred_at,
               'evidence_object_id', evidence.evidence_object_id,
               'content_hash', pg_catalog.encode(evidence.content_hash, 'hex')
             )
        FROM compliance.kep_evidence AS evidence
       WHERE evidence.deployment_id = p_deployment_id
         AND (p_tenant_filter IS NULL OR evidence.tenant_id = p_tenant_filter)
         AND (p_cursor_at IS NULL OR (evidence.recorded_at, evidence.id) < (p_cursor_at, p_cursor_id))
       ORDER BY evidence.recorded_at DESC, evidence.id DESC LIMIT p_limit;
    WHEN 'esign' THEN
      RETURN QUERY
      SELECT verification.id, verification.tenant_id, session.purpose,
             'verified', 'E-imza doğrulama delili', verification.created_at,
             pg_catalog.jsonb_build_object(
               'method', session.method,
               'verified_at', verification.verified_at,
               'expires_at', session.expires_at,
               'revoked', session.revoked_at IS NOT NULL,
               'evidence_object_id', verification.evidence_object_id
             )
        FROM compliance.esign_verifications AS verification
        JOIN iam.esign_sessions AS session
          ON session.deployment_id = verification.deployment_id
         AND session.tenant_id = verification.tenant_id
         AND session.id = verification.esign_session_id
       WHERE verification.deployment_id = p_deployment_id
         AND (p_tenant_filter IS NULL OR verification.tenant_id = p_tenant_filter)
         AND (p_cursor_at IS NULL OR (verification.created_at, verification.id) < (p_cursor_at, p_cursor_id))
       ORDER BY verification.created_at DESC, verification.id DESC LIMIT p_limit;
    WHEN 'providers' THEN
      RETURN QUERY
      SELECT attempt.id, attempt.tenant_id, attempt.provider_id,
             attempt.state, 'Provider submit denemesi', attempt.updated_at,
             pg_catalog.jsonb_build_object(
               'route_id', attempt.route_id,
               'attempt_number', attempt.attempt_number,
               'canonical_error', attempt.canonical_error,
               'in_flight', attempt.in_flight,
               'deployment_epoch', attempt.deployment_epoch
             )
        FROM messaging.submit_attempts AS attempt
       WHERE attempt.deployment_id = p_deployment_id
         AND (p_tenant_filter IS NULL OR attempt.tenant_id = p_tenant_filter)
         AND (p_cursor_at IS NULL OR (attempt.updated_at, attempt.id) < (p_cursor_at, p_cursor_id))
       ORDER BY attempt.updated_at DESC, attempt.id DESC LIMIT p_limit;
    WHEN 'routes' THEN
      RETURN QUERY
      SELECT attempt.id, attempt.tenant_id, attempt.route_id,
             attempt.state, 'Mesaj rota ataması', attempt.updated_at,
             pg_catalog.jsonb_build_object(
               'provider_id', attempt.provider_id,
               'attempt_number', attempt.attempt_number,
               'canonical_error', attempt.canonical_error,
               'deployment_epoch', attempt.deployment_epoch
             )
        FROM messaging.submit_attempts AS attempt
       WHERE attempt.deployment_id = p_deployment_id
         AND (p_tenant_filter IS NULL OR attempt.tenant_id = p_tenant_filter)
         AND (p_cursor_at IS NULL OR (attempt.updated_at, attempt.id) < (p_cursor_at, p_cursor_id))
       ORDER BY attempt.updated_at DESC, attempt.id DESC LIMIT p_limit;
    WHEN 'traffic' THEN
      RETURN QUERY
      SELECT message.id, message.tenant_id,
             COALESCE(message.route_id, 'route_pending'), message.state,
             'PII içermeyen mesaj trafik kaydı', message.updated_at,
             pg_catalog.jsonb_build_object(
               'message_class', message.message_class,
               'segments', message.segments,
               'provider_id', message.provider_id,
               'route_id', message.route_id,
               'accepted_at', message.accepted_at,
               'terminal_at', message.terminal_at
             )
        FROM messaging.messages AS message
       WHERE message.deployment_id = p_deployment_id
         AND (p_tenant_filter IS NULL OR message.tenant_id = p_tenant_filter)
         AND (p_cursor_at IS NULL OR (message.updated_at, message.id) < (p_cursor_at, p_cursor_id))
       ORDER BY message.updated_at DESC, message.id DESC LIMIT p_limit;
    WHEN 'queues' THEN
      RETURN QUERY
      SELECT event.id, event.tenant_id, event.topic,
             CASE
               WHEN event.published_at IS NOT NULL THEN 'published'
               WHEN event.dead_lettered_at IS NOT NULL THEN 'dead_lettered'
               WHEN event.claimed_until IS NOT NULL THEN 'claimed'
               ELSE 'pending'
             END,
             'Transactional outbox kaydı', event.created_at,
             pg_catalog.jsonb_build_object(
               'aggregate_type', event.aggregate_type,
               'attempt_count', event.attempt_count,
               'available_at', event.available_at,
               'claimed_until', event.claimed_until,
               'published_at', event.published_at,
               'last_error_code', event.last_error_code
             )
        FROM messaging.outbox AS event
       WHERE event.deployment_id = p_deployment_id
         AND (p_tenant_filter IS NULL OR event.tenant_id = p_tenant_filter)
         AND (p_cursor_at IS NULL OR (event.created_at, event.id) < (p_cursor_at, p_cursor_id))
       ORDER BY event.created_at DESC, event.id DESC LIMIT p_limit;
    WHEN 'dlq' THEN
      RETURN QUERY
      SELECT dead.id, dead.tenant_id, dead.consumer,
             CASE WHEN dead.replayed_at IS NULL THEN 'pending' ELSE 'replayed' END,
             dead.failure_class, dead.last_failed_at,
             pg_catalog.jsonb_build_object(
               'event_type', dead.event_type,
               'schema_version', dead.schema_version,
               'attempt_count', dead.attempt_count,
               'event_id', dead.event_id,
               'replayed_at', dead.replayed_at,
               'stack_fingerprint', CASE WHEN dead.stack_fingerprint IS NULL
                    THEN NULL ELSE pg_catalog.encode(dead.stack_fingerprint, 'hex') END
             )
        FROM messaging.dead_letters AS dead
       WHERE dead.deployment_id = p_deployment_id
         AND (p_tenant_filter IS NULL OR dead.tenant_id = p_tenant_filter)
         AND (p_cursor_at IS NULL OR (dead.last_failed_at, dead.id) < (p_cursor_at, p_cursor_id))
       ORDER BY dead.last_failed_at DESC, dead.id DESC LIMIT p_limit;
    WHEN 'audit' THEN
      RETURN QUERY
      SELECT event.id, event.tenant_id, event.event_type,
             event.actor_type, event.target_type, event.occurred_at,
             pg_catalog.jsonb_build_object(
               'actor_id', event.actor_id,
               'target_id', event.target_id,
               'reason_code', event.reason_code,
               'request_id', event.request_id,
               'before_hash', CASE WHEN event.before_hash IS NULL THEN NULL
                    ELSE pg_catalog.encode(event.before_hash, 'hex') END,
               'after_hash', CASE WHEN event.after_hash IS NULL THEN NULL
                    ELSE pg_catalog.encode(event.after_hash, 'hex') END
             )
        FROM audit.events AS event
       WHERE event.deployment_id = p_deployment_id
         AND (p_tenant_filter IS NULL OR event.tenant_id = p_tenant_filter)
         AND (p_cursor_at IS NULL OR (event.occurred_at, event.id) < (p_cursor_at, p_cursor_id))
       ORDER BY event.occurred_at DESC, event.id DESC LIMIT p_limit;
    WHEN 'evidence' THEN
      RETURN QUERY
      SELECT manifest.id, manifest.tenant_id, manifest.event_type,
             CASE WHEN manifest.legal_hold THEN 'legal_hold' ELSE 'retained' END,
             manifest.aggregate_type, manifest.generated_at,
             pg_catalog.jsonb_build_object(
               'aggregate_id', manifest.aggregate_id,
               'sequence', manifest.sequence,
               'chain_hash', pg_catalog.encode(manifest.chain_hash, 'hex'),
               'evidence_object_id', manifest.evidence_object_id,
               'retention_until', manifest.retention_until,
               'legal_hold', manifest.legal_hold
             )
        FROM audit.evidence_manifests AS manifest
       WHERE manifest.deployment_id = p_deployment_id
         AND (p_tenant_filter IS NULL OR manifest.tenant_id = p_tenant_filter)
         AND (p_cursor_at IS NULL OR (manifest.generated_at, manifest.id) < (p_cursor_at, p_cursor_id))
       ORDER BY manifest.generated_at DESC, manifest.id DESC LIMIT p_limit;
    WHEN 'incidents' THEN
      RETURN QUERY
      SELECT event.id, event.tenant_id, event.event_type,
             COALESCE(event.reason_code, 'recorded'), event.target_type,
             event.occurred_at,
             pg_catalog.jsonb_build_object(
               'actor_type', event.actor_type,
               'actor_id', event.actor_id,
               'target_id', event.target_id,
               'request_id', event.request_id
             )
        FROM audit.events AS event
       WHERE event.deployment_id = p_deployment_id
         AND event.event_type LIKE 'incident.%'
         AND (p_tenant_filter IS NULL OR event.tenant_id = p_tenant_filter)
         AND (p_cursor_at IS NULL OR (event.occurred_at, event.id) < (p_cursor_at, p_cursor_id))
       ORDER BY event.occurred_at DESC, event.id DESC LIMIT p_limit;
    WHEN 'system' THEN
      RETURN QUERY
      SELECT deployment.id, NULL::uuid, deployment.deployment_code,
             deployment.status, 'Deployment çalışma zamanı kimliği',
             deployment.updated_at,
             pg_catalog.jsonb_build_object(
               'trade_name', deployment.trade_name,
               'default_domain', deployment.default_domain,
               'timezone', deployment.timezone,
               'currency', deployment.default_currency,
               'runtime_controls', 'deployment_configuration'
             )
        FROM platform.deployments AS deployment
       WHERE deployment.id = p_deployment_id
         AND p_tenant_filter IS NULL
         AND (p_cursor_at IS NULL OR (deployment.updated_at, deployment.id) < (p_cursor_at, p_cursor_id))
       ORDER BY deployment.updated_at DESC, deployment.id DESC LIMIT p_limit;
    END CASE;
END;
$function$;
RESET ROLE;

REVOKE CREATE ON SCHEMA platform FROM app_authz_definer;
REVOKE ALL ON FUNCTION platform.control_ops_page_v1(
    uuid,uuid,uuid,text,uuid,timestamptz,uuid,integer
) FROM PUBLIC;
GRANT USAGE ON SCHEMA platform TO svc_control_api;
GRANT EXECUTE ON FUNCTION platform.control_ops_page_v1(
    uuid,uuid,uuid,text,uuid,timestamptz,uuid,integer
) TO svc_control_api;

-- Review mutations reuse the existing append-only review tables and their
-- atomic state/audit triggers. The selected tenant is derived from the target;
-- no request header or body tenant value is accepted.
GRANT USAGE ON SCHEMA onboarding, compliance, audit, platform, iam, private
    TO app_workflow_definer;
GRANT EXECUTE ON FUNCTION private.phase2_context_matches(uuid, uuid)
    TO app_workflow_definer;
GRANT SELECT ON onboarding.applications, onboarding.reviews,
    compliance.sender_headers, compliance.header_reviews,
    compliance.verified_domains, compliance.domain_reviews
    TO app_workflow_definer;
GRANT INSERT ON onboarding.reviews, compliance.header_reviews,
    compliance.domain_reviews, onboarding.application_events, audit.events
    TO app_workflow_definer;
GRANT UPDATE (status, decided_at, updated_at) ON onboarding.applications,
    compliance.sender_headers, compliance.verified_domains
    TO app_workflow_definer;
GRANT CREATE ON SCHEMA platform TO app_workflow_definer;

SET LOCAL ROLE app_workflow_definer;
CREATE FUNCTION platform.control_apply_review_v1(
    p_deployment_id uuid,
    p_actor_id uuid,
    p_request_id uuid,
    p_review_id uuid,
    p_kind text,
    p_target_id uuid,
    p_decision text,
    p_reason_code text,
    p_reason_text text,
    p_policy_version text
)
RETURNS TABLE (
    review_id uuid,
    target_id uuid,
    request_id uuid,
    replayed boolean,
    created_at timestamptz
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
    required_permission text;
    target_tenant uuid;
    target_creator uuid;
    existing_id uuid;
    existing_target uuid;
    existing_actor uuid;
    existing_decision text;
    existing_reason_code text;
    existing_reason_text text;
    existing_policy text;
    existing_request uuid;
    existing_created timestamptz;
BEGIN
    PERFORM private.require_platform_ops_context_v1(
        p_deployment_id, p_actor_id, p_request_id
    );
    required_permission := CASE p_kind
      WHEN 'application' THEN 'platform.onboarding.review'
      WHEN 'header' THEN 'platform.compliance.review'
      WHEN 'domain' THEN 'platform.compliance.review'
      ELSE NULL
    END;
    IF required_permission IS NULL
       OR p_review_id IS NULL OR p_target_id IS NULL
       OR p_reason_code !~ '^[a-z][a-z0-9_]{1,62}$'
       OR p_reason_text IS NULL OR btrim(p_reason_text) = ''
       OR char_length(p_reason_text) > 1000
       OR p_policy_version IS NULL OR btrim(p_policy_version) = ''
       OR char_length(p_policy_version) > 128
       OR p_policy_version <> btrim(p_policy_version)
       OR p_policy_version ~ E'[\\r\\n\\t]'
       OR (p_kind = 'application' AND p_decision NOT IN (
            'start_review','request_correction','approve','reject'
       ))
       OR (p_kind IN ('header','domain') AND p_decision NOT IN (
            'start_review','request_correction','approve','reject','suspend'
       ))
       OR NOT iam.platform_actor_has_permission_v1(
            p_deployment_id, p_actor_id, p_request_id,
            required_permission, statement_timestamp()
       ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'platform review permission denied';
    END IF;

    IF p_kind = 'application' THEN
        SELECT application.tenant_id, application.created_by
          INTO target_tenant, target_creator
          FROM onboarding.applications AS application
         WHERE application.deployment_id = p_deployment_id
           AND application.id = p_target_id
         FOR UPDATE;
    ELSIF p_kind = 'header' THEN
        SELECT header.tenant_id, header.created_by
          INTO target_tenant, target_creator
          FROM compliance.sender_headers AS header
         WHERE header.deployment_id = p_deployment_id
           AND header.id = p_target_id
         FOR UPDATE;
    ELSE
        SELECT domain.tenant_id, domain.created_by
          INTO target_tenant, target_creator
          FROM compliance.verified_domains AS domain
         WHERE domain.deployment_id = p_deployment_id
           AND domain.id = p_target_id
         FOR UPDATE;
    END IF;
    IF target_tenant IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'P0002',
            MESSAGE = 'platform review target not found';
    END IF;
    IF target_creator = p_actor_id THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'reviewer must differ from target creator';
    END IF;

    IF p_kind = 'application' THEN
        SELECT review.id, review.application_id, review.reviewer_actor_id,
               review.decision, review.reason_code, review.reason_text,
               review.policy_version, review.request_id, review.created_at
          INTO existing_id, existing_target, existing_actor,
               existing_decision, existing_reason_code, existing_reason_text,
               existing_policy, existing_request, existing_created
          FROM onboarding.reviews AS review WHERE review.id = p_review_id;
    ELSIF p_kind = 'header' THEN
        SELECT review.id, review.header_id, review.reviewer_actor_id,
               review.decision, review.reason_code, review.reason_text,
               review.policy_version, review.request_id, review.created_at
          INTO existing_id, existing_target, existing_actor,
               existing_decision, existing_reason_code, existing_reason_text,
               existing_policy, existing_request, existing_created
          FROM compliance.header_reviews AS review WHERE review.id = p_review_id;
    ELSE
        SELECT review.id, review.domain_id, review.reviewer_actor_id,
               review.decision, review.reason_code, review.reason_text,
               review.policy_version, review.request_id, review.created_at
          INTO existing_id, existing_target, existing_actor,
               existing_decision, existing_reason_code, existing_reason_text,
               existing_policy, existing_request, existing_created
          FROM compliance.domain_reviews AS review WHERE review.id = p_review_id;
    END IF;
    IF existing_id IS NOT NULL THEN
        IF existing_target IS DISTINCT FROM p_target_id
           OR existing_actor IS DISTINCT FROM p_actor_id
           OR existing_decision IS DISTINCT FROM p_decision
           OR existing_reason_code IS DISTINCT FROM p_reason_code
           OR existing_reason_text IS DISTINCT FROM p_reason_text
           OR existing_policy IS DISTINCT FROM p_policy_version THEN
            RAISE EXCEPTION USING ERRCODE = '23505',
                MESSAGE = 'platform review idempotency conflict';
        END IF;
        RETURN QUERY SELECT existing_id, existing_target, existing_request,
                            true, existing_created;
        RETURN;
    END IF;

    PERFORM pg_catalog.set_config('app.tenant_id', target_tenant::text, true);
    IF p_kind = 'application' THEN
        INSERT INTO onboarding.reviews (
            id, deployment_id, tenant_id, application_id,
            reviewer_actor_id, decision, reason_code, reason_text,
            policy_version, request_id
        ) VALUES (
            p_review_id, p_deployment_id, target_tenant, p_target_id,
            p_actor_id, p_decision, p_reason_code, p_reason_text,
            p_policy_version, p_request_id
        )
        RETURNING onboarding.reviews.id, onboarding.reviews.application_id,
                  onboarding.reviews.request_id, onboarding.reviews.created_at
             INTO existing_id, existing_target, existing_request, existing_created;
    ELSIF p_kind = 'header' THEN
        INSERT INTO compliance.header_reviews (
            id, deployment_id, tenant_id, header_id,
            reviewer_actor_id, decision, reason_code, reason_text,
            policy_version, request_id
        ) VALUES (
            p_review_id, p_deployment_id, target_tenant, p_target_id,
            p_actor_id, p_decision, p_reason_code, p_reason_text,
            p_policy_version, p_request_id
        )
        RETURNING compliance.header_reviews.id, compliance.header_reviews.header_id,
                  compliance.header_reviews.request_id, compliance.header_reviews.created_at
             INTO existing_id, existing_target, existing_request, existing_created;
    ELSE
        INSERT INTO compliance.domain_reviews (
            id, deployment_id, tenant_id, domain_id,
            reviewer_actor_id, decision, reason_code, reason_text,
            policy_version, request_id
        ) VALUES (
            p_review_id, p_deployment_id, target_tenant, p_target_id,
            p_actor_id, p_decision, p_reason_code, p_reason_text,
            p_policy_version, p_request_id
        )
        RETURNING compliance.domain_reviews.id, compliance.domain_reviews.domain_id,
                  compliance.domain_reviews.request_id, compliance.domain_reviews.created_at
             INTO existing_id, existing_target, existing_request, existing_created;
    END IF;
    RETURN QUERY SELECT existing_id, existing_target, existing_request,
                        false, existing_created;
END;
$function$;
RESET ROLE;

REVOKE CREATE ON SCHEMA platform FROM app_workflow_definer;
REVOKE ALL ON FUNCTION platform.control_apply_review_v1(
    uuid,uuid,uuid,uuid,text,uuid,text,text,text,text
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION platform.control_apply_review_v1(
    uuid,uuid,uuid,uuid,text,uuid,text,text,text,text
) TO svc_control_api;

-- Browser and broad Supabase roles never receive a platform table or internal
-- function privilege. The control API owns all authenticated exposure.
REVOKE ALL ON iam.platform_memberships FROM anon, authenticated, service_role;
REVOKE ALL ON FUNCTION iam.platform_actor_has_permission_v1(
    uuid,uuid,uuid,text,timestamptz
) FROM anon, authenticated, service_role;
REVOKE ALL ON FUNCTION platform.control_ops_page_v1(
    uuid,uuid,uuid,text,uuid,timestamptz,uuid,integer
) FROM anon, authenticated, service_role;
REVOKE ALL ON FUNCTION platform.control_platform_session_v1(
    uuid,uuid,uuid,timestamptz
) FROM anon, authenticated, service_role;
REVOKE ALL ON FUNCTION platform.control_apply_review_v1(
    uuid,uuid,uuid,uuid,text,uuid,text,text,text,text
) FROM anon, authenticated, service_role;

REVOKE REFERENCES ON TABLE platform.deployments FROM owner_iam;
REVOKE REFERENCES ON TABLE auth.users FROM owner_iam;
REVOKE USAGE ON SCHEMA platform, auth FROM owner_iam;
REVOKE CREATE ON SCHEMA iam FROM owner_iam;

COMMIT;
