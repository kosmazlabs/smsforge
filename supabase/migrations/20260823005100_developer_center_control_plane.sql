BEGIN;

-- Developer Center permissions are tenant-scoped. API-key and SMPP controls
-- intentionally reuse their existing IAM permissions; webhook metadata gets a
-- separate least-privilege pair because it lives outside IAM.
INSERT INTO iam.permissions (id, code, name, scope, description) VALUES
    ('10000000-0000-4000-8000-000000000501', 'messaging.webhook.read',
     'Webhook: read', 'tenant', 'Read secret-free webhook endpoint and delivery metadata'),
    ('10000000-0000-4000-8000-000000000502', 'messaging.webhook.manage',
     'Webhook: manage', 'tenant', 'Disable tenant webhook endpoints')
ON CONFLICT (id) DO UPDATE
SET code = EXCLUDED.code,
    name = EXCLUDED.name,
    scope = EXCLUDED.scope,
    description = EXCLUDED.description;

INSERT INTO iam.role_permissions (role_id, permission_id)
SELECT role.id, permission.id
  FROM iam.roles AS role
 CROSS JOIN iam.permissions AS permission
 WHERE role.tenant_id IS NULL
   AND role.is_system
   AND role.status = 'active'
   AND role.code = 'tenant_owner'
   AND permission.code IN ('messaging.webhook.read', 'messaging.webhook.manage')
ON CONFLICT DO NOTHING;

INSERT INTO iam.role_permissions (role_id, permission_id)
SELECT role.id, permission.id
  FROM iam.roles AS role
 CROSS JOIN iam.permissions AS permission
 WHERE role.tenant_id IS NULL
   AND role.is_system
   AND role.status = 'active'
   AND role.code = 'tenant_admin'
   AND permission.code IN ('messaging.webhook.read', 'messaging.webhook.manage')
ON CONFLICT DO NOTHING;

-- A request-key claim stores no response and no credential material. For
-- reveal-once mutations, an exact retry is reported as already revealed; a
-- changed payload is a conflict. The row is append-only evidence.
GRANT USAGE ON SCHEMA iam, platform, compliance, messaging, private
    TO app_authz_definer;
GRANT EXECUTE ON FUNCTION private.current_deployment_id(),
    private.current_tenant_id(), private.current_actor_id(),
    private.current_request_id() TO app_authz_definer;
GRANT SELECT (
    id, tenant_id, service_account_id, visible_prefix, scopes, ip_allowlist,
    expires_at, last_used_at, last_used_ip, revoked_at, created_at
) ON iam.api_keys TO app_authz_definer;
GRANT SELECT (id, tenant_id, name, description, status, created_at, updated_at)
    ON iam.service_accounts TO app_authz_definer;
GRANT SELECT (
    deployment_id, tenant_id, id, service_account_id, system_id, brand_id,
    ip_allowlist, allowed_classes, max_tps, max_binds, window_size, status,
    expires_at, password_rotated_at, last_used_at, created_at, updated_at
) ON iam.smpp_systems TO app_authz_definer;
GRANT SELECT (deployment_id, tenant_id, smpp_system_id, sender_header_id)
    ON iam.smpp_system_headers TO app_authz_definer;
GRANT SELECT (id, deployment_id, tenant_id, name, brand_code, status)
    ON platform.brands TO app_authz_definer;
GRANT SELECT (id, deployment_id, tenant_id, display_value, status)
    ON compliance.sender_headers TO app_authz_definer;
GRANT SELECT (
    deployment_id, tenant_id, id, endpoint_url, subscribed_events, site_id,
    deployment_epoch, status, verified_at, disabled_at, created_at, updated_at
) ON messaging.webhook_endpoints TO app_authz_definer;
GRANT SELECT (
    deployment_id, tenant_id, id, endpoint_id, state, attempt_count,
    next_attempt_at, completed_at, last_error_code, created_at, updated_at
) ON messaging.webhook_deliveries TO app_authz_definer;
GRANT UPDATE (status, disabled_at, updated_at)
    ON messaging.webhook_endpoints TO app_authz_definer;

GRANT CREATE ON SCHEMA iam TO owner_iam;
GRANT USAGE ON SCHEMA platform TO owner_iam;
GRANT REFERENCES ON TABLE platform.tenants TO owner_iam;
SET LOCAL ROLE owner_iam;

CREATE TABLE iam.developer_mutation_claims (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    actor_id uuid NOT NULL,
    operation text NOT NULL,
    idempotency_key text NOT NULL,
    request_hash bytea NOT NULL,
    resource_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (deployment_id, tenant_id, actor_id, operation, idempotency_key),
    CONSTRAINT developer_mutation_claims_tenant_fk
        FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT developer_mutation_claims_operation CHECK (
        operation ~ '^developer[.][a-z_]+[.][a-z_]+$'
        AND octet_length(operation) BETWEEN 12 AND 96
    ),
    CONSTRAINT developer_mutation_claims_key CHECK (
        octet_length(idempotency_key) BETWEEN 16 AND 128
        AND idempotency_key !~ '[[:space:][:cntrl:]]'
    ),
    CONSTRAINT developer_mutation_claims_hash CHECK (octet_length(request_hash) = 32)
);
ALTER TABLE iam.developer_mutation_claims ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.developer_mutation_claims FORCE ROW LEVEL SECURITY;
COMMENT ON TABLE iam.developer_mutation_claims IS
    'Append-only request claims for Developer Center mutations; never stores plaintext secrets or HTTP responses';

CREATE FUNCTION iam.reject_developer_mutation_claim_change()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SET search_path = ''
AS $$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'developer mutation claims are append-only';
END;
$$;

CREATE TRIGGER developer_mutation_claims_immutable
BEFORE UPDATE OR DELETE ON iam.developer_mutation_claims
FOR EACH ROW EXECUTE FUNCTION iam.reject_developer_mutation_claim_change();

RESET ROLE;
REVOKE CREATE ON SCHEMA iam FROM owner_iam;
REVOKE REFERENCES ON TABLE platform.tenants FROM owner_iam;
REVOKE USAGE ON SCHEMA platform FROM owner_iam;

GRANT SELECT, INSERT ON iam.developer_mutation_claims TO app_authz_definer;
GRANT SELECT (id, deployment_id, status) ON platform.tenants TO app_authz_definer;
GRANT SELECT (id, status) ON iam.profiles TO app_authz_definer;
GRANT SELECT (id, tenant_id, user_id, role_id, status, valid_from, valid_until)
    ON iam.memberships TO app_authz_definer;
GRANT SELECT (id, tenant_id, scope, status)
    ON iam.roles TO app_authz_definer;
GRANT SELECT (role_id, permission_id) ON iam.role_permissions TO app_authz_definer;
GRANT SELECT (id, code, scope) ON iam.permissions TO app_authz_definer;

-- SMPP brand identity was previously only an unchecked UUID. Bind it to the
-- same tenant at the database boundary before exposing management endpoints.
GRANT USAGE ON SCHEMA platform TO owner_iam;
GRANT REFERENCES ON TABLE platform.brands TO owner_iam;
SET LOCAL ROLE owner_iam;
ALTER TABLE iam.smpp_systems
    ADD CONSTRAINT smpp_systems_brand_same_tenant_fk
    FOREIGN KEY (tenant_id, brand_id)
    REFERENCES platform.brands (tenant_id, id)
    ON UPDATE RESTRICT ON DELETE RESTRICT;
RESET ROLE;
REVOKE REFERENCES ON TABLE platform.brands FROM owner_iam;
REVOKE USAGE ON SCHEMA platform FROM owner_iam;

GRANT CREATE ON SCHEMA private, iam, messaging TO app_authz_definer;
SET LOCAL ROLE app_authz_definer;

CREATE FUNCTION private.control_developer_context_matches(
    p_deployment_id uuid,
    p_tenant_id uuid,
    p_actor_id uuid,
    p_request_id uuid
)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
    SELECT p_deployment_id IS NOT NULL
       AND p_tenant_id IS NOT NULL
       AND p_actor_id IS NOT NULL
       AND p_request_id IS NOT NULL
       AND p_deployment_id = private.current_deployment_id()
       AND p_tenant_id = private.current_tenant_id()
       AND p_actor_id = private.current_actor_id()
       AND p_request_id = private.current_request_id()
       AND EXISTS (
            SELECT 1
              FROM platform.tenants AS tenant
             WHERE tenant.id = p_tenant_id
               AND tenant.deployment_id = p_deployment_id
               AND tenant.status = 'active'
       )
$$;

CREATE FUNCTION private.control_developer_actor_has_permission(
    p_deployment_id uuid,
    p_tenant_id uuid,
    p_actor_id uuid,
    p_permission text
)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
    SELECT p_permission IS NOT NULL
       AND EXISTS (
            SELECT 1
              FROM platform.tenants AS tenant
              JOIN iam.memberships AS membership
                ON membership.tenant_id = tenant.id
               AND membership.user_id = p_actor_id
               AND membership.status = 'active'
               AND membership.valid_from <= statement_timestamp()
               AND (membership.valid_until IS NULL OR membership.valid_until > statement_timestamp())
              JOIN iam.profiles AS profile
                ON profile.id = membership.user_id
               AND profile.status = 'active'
              JOIN iam.roles AS role
                ON role.id = membership.role_id
               AND role.status = 'active'
               AND role.scope = 'tenant'
               AND (role.tenant_id IS NULL OR role.tenant_id = tenant.id)
              JOIN iam.role_permissions AS role_permission
                ON role_permission.role_id = role.id
              JOIN iam.permissions AS permission
                ON permission.id = role_permission.permission_id
               AND permission.scope = 'tenant'
               AND permission.code = p_permission
             WHERE tenant.deployment_id = p_deployment_id
               AND tenant.id = p_tenant_id
               AND tenant.status = 'active'
       )
$$;

CREATE FUNCTION private.control_developer_claim(
    p_deployment_id uuid,
    p_tenant_id uuid,
    p_actor_id uuid,
    p_operation text,
    p_idempotency_key text,
    p_request_hash bytea,
    p_resource_id uuid,
    p_strict_resource boolean
)
RETURNS text
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    existing iam.developer_mutation_claims%ROWTYPE;
BEGIN
    IF p_operation IS NULL
       OR p_operation !~ '^developer[.][a-z_]+[.][a-z_]+$'
       OR octet_length(p_idempotency_key) NOT BETWEEN 16 AND 128
       OR p_idempotency_key ~ '[[:space:][:cntrl:]]'
       OR octet_length(p_request_hash) IS DISTINCT FROM 32
       OR p_resource_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid developer mutation claim';
    END IF;

    INSERT INTO iam.developer_mutation_claims (
        deployment_id, tenant_id, actor_id, operation,
        idempotency_key, request_hash, resource_id
    ) VALUES (
        p_deployment_id, p_tenant_id, p_actor_id, p_operation,
        p_idempotency_key, p_request_hash, p_resource_id
    ) ON CONFLICT DO NOTHING;
    IF FOUND THEN
        RETURN 'created';
    END IF;

    SELECT claim.* INTO STRICT existing
      FROM iam.developer_mutation_claims AS claim
     WHERE claim.deployment_id = p_deployment_id
       AND claim.tenant_id = p_tenant_id
       AND claim.actor_id = p_actor_id
       AND claim.operation = p_operation
       AND claim.idempotency_key = p_idempotency_key;
    IF existing.request_hash IS DISTINCT FROM p_request_hash
       OR (p_strict_resource AND existing.resource_id IS DISTINCT FROM p_resource_id) THEN
        RETURN 'conflict';
    END IF;
    RETURN 'replay';
END;
$$;

CREATE FUNCTION iam.control_developer_api_keys(
    p_deployment_id uuid, p_tenant_id uuid, p_actor_id uuid, p_request_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE result jsonb;
BEGIN
    IF NOT private.control_developer_context_matches(
            p_deployment_id, p_tenant_id, p_actor_id, p_request_id)
       OR NOT private.control_developer_actor_has_permission(
            p_deployment_id, p_tenant_id, p_actor_id, 'iam.api_key.read') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'unauthorized developer API key read';
    END IF;
    SELECT pg_catalog.jsonb_build_object(
        'items', COALESCE(pg_catalog.jsonb_agg(
            pg_catalog.jsonb_build_object(
                'id', key.id,
                'service_account_id', key.service_account_id,
                'service_account_name', account.name,
                'visible_prefix', key.visible_prefix,
                'scopes', key.scopes,
                'ip_allowlist', key.ip_allowlist::text[],
                'expires_at', key.expires_at,
                'last_used_at', key.last_used_at,
                'revoked_at', key.revoked_at,
                'created_at', key.created_at
            ) ORDER BY key.created_at DESC, key.id DESC
        ), '[]'::jsonb)
    ) INTO result
      FROM iam.api_keys AS key
      JOIN iam.service_accounts AS account
        ON account.tenant_id = key.tenant_id
       AND account.id = key.service_account_id
     WHERE key.tenant_id = p_tenant_id;
    RETURN result;
END;
$$;

CREATE FUNCTION iam.control_developer_catalog(
    p_deployment_id uuid, p_tenant_id uuid, p_actor_id uuid, p_request_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE result jsonb;
BEGIN
    IF NOT private.control_developer_context_matches(
            p_deployment_id, p_tenant_id, p_actor_id, p_request_id)
       OR NOT private.control_developer_actor_has_permission(
            p_deployment_id, p_tenant_id, p_actor_id, 'iam.service_account.read') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'unauthorized developer catalog read';
    END IF;
    SELECT pg_catalog.jsonb_build_object(
        'service_accounts', COALESCE((
            SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
                'id', account.id, 'name', account.name, 'status', account.status
            ) ORDER BY account.name, account.id)
              FROM iam.service_accounts AS account
             WHERE account.tenant_id = p_tenant_id
               AND account.status = 'active'
        ), '[]'::jsonb),
        'brands', COALESCE((
            SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
                'id', brand.id, 'name', brand.name, 'brand_code', brand.brand_code
            ) ORDER BY brand.name, brand.id)
              FROM platform.brands AS brand
             WHERE brand.deployment_id = p_deployment_id
               AND brand.tenant_id = p_tenant_id
               AND brand.status = 'active'
        ), '[]'::jsonb),
        'sender_headers', COALESCE((
            SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
                'id', header.id, 'display_value', header.display_value
            ) ORDER BY header.display_value, header.id)
              FROM compliance.sender_headers AS header
             WHERE header.deployment_id = p_deployment_id
               AND header.tenant_id = p_tenant_id
               AND header.status = 'approved'
        ), '[]'::jsonb)
    ) INTO result;
    RETURN result;
END;
$$;

CREATE FUNCTION iam.control_developer_smpp_systems(
    p_deployment_id uuid, p_tenant_id uuid, p_actor_id uuid, p_request_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE result jsonb;
BEGIN
    IF NOT private.control_developer_context_matches(
            p_deployment_id, p_tenant_id, p_actor_id, p_request_id)
       OR NOT private.control_developer_actor_has_permission(
            p_deployment_id, p_tenant_id, p_actor_id, 'iam.service_account.read') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'unauthorized SMPP read';
    END IF;
    SELECT pg_catalog.jsonb_build_object(
        'items', COALESCE(pg_catalog.jsonb_agg(
            pg_catalog.jsonb_build_object(
                'id', system.id,
                'service_account_id', system.service_account_id,
                'service_account_name', account.name,
                'system_id', system.system_id,
                'brand_id', system.brand_id,
                'ip_allowlist', system.ip_allowlist::text[],
                'allowed_classes', system.allowed_classes,
                'max_tps', system.max_tps,
                'max_binds', system.max_binds,
                'window_size', system.window_size,
                'status', system.status,
                'expires_at', system.expires_at,
                'password_rotated_at', system.password_rotated_at,
                'last_used_at', system.last_used_at,
                'sender_header_ids', COALESCE((
                    SELECT pg_catalog.jsonb_agg(mapping.sender_header_id ORDER BY mapping.sender_header_id)
                      FROM iam.smpp_system_headers AS mapping
                     WHERE mapping.deployment_id = system.deployment_id
                       AND mapping.tenant_id = system.tenant_id
                       AND mapping.smpp_system_id = system.id
                ), '[]'::jsonb),
                'created_at', system.created_at,
                'updated_at', system.updated_at
            ) ORDER BY system.created_at DESC, system.id DESC
        ), '[]'::jsonb)
    ) INTO result
      FROM iam.smpp_systems AS system
      JOIN iam.service_accounts AS account
        ON account.tenant_id = system.tenant_id
       AND account.id = system.service_account_id
     WHERE system.deployment_id = p_deployment_id
       AND system.tenant_id = p_tenant_id;
    RETURN result;
END;
$$;

CREATE FUNCTION messaging.control_developer_webhooks(
    p_deployment_id uuid, p_tenant_id uuid, p_actor_id uuid, p_request_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE result jsonb;
BEGIN
    IF NOT private.control_developer_context_matches(
            p_deployment_id, p_tenant_id, p_actor_id, p_request_id)
       OR NOT private.control_developer_actor_has_permission(
            p_deployment_id, p_tenant_id, p_actor_id, 'messaging.webhook.read') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'unauthorized webhook read';
    END IF;
    SELECT pg_catalog.jsonb_build_object(
        'items', COALESCE(pg_catalog.jsonb_agg(
            pg_catalog.jsonb_build_object(
                'id', endpoint.id,
                'endpoint_url', endpoint.endpoint_url,
                'subscribed_events', endpoint.subscribed_events,
                'status', endpoint.status,
                'verified_at', endpoint.verified_at,
                'disabled_at', endpoint.disabled_at,
                'created_at', endpoint.created_at,
                'updated_at', endpoint.updated_at,
                'delivery_counts', pg_catalog.jsonb_build_object(
                    'pending', counts.pending_count,
                    'in_flight', counts.in_flight_count,
                    'succeeded', counts.succeeded_count,
                    'dlq', counts.dlq_count,
                    'endpoint_disabled', counts.disabled_count
                ),
                'last_delivery_at', counts.last_delivery_at,
                'last_error_code', counts.last_error_code
            ) ORDER BY endpoint.created_at DESC, endpoint.id DESC
        ), '[]'::jsonb)
    ) INTO result
      FROM messaging.webhook_endpoints AS endpoint
      LEFT JOIN LATERAL (
          SELECT
              count(*) FILTER (WHERE delivery.state = 'pending')::integer AS pending_count,
              count(*) FILTER (WHERE delivery.state = 'in_flight')::integer AS in_flight_count,
              count(*) FILTER (WHERE delivery.state = 'succeeded')::integer AS succeeded_count,
              count(*) FILTER (WHERE delivery.state = 'dlq')::integer AS dlq_count,
              count(*) FILTER (WHERE delivery.state = 'endpoint_disabled')::integer AS disabled_count,
              max(delivery.updated_at) AS last_delivery_at,
              (pg_catalog.array_agg(delivery.last_error_code ORDER BY delivery.updated_at DESC)
                  FILTER (WHERE delivery.last_error_code IS NOT NULL))[1] AS last_error_code
            FROM messaging.webhook_deliveries AS delivery
           WHERE delivery.deployment_id = endpoint.deployment_id
             AND delivery.tenant_id = endpoint.tenant_id
             AND delivery.endpoint_id = endpoint.id
      ) AS counts ON true
     WHERE endpoint.deployment_id = p_deployment_id
       AND endpoint.tenant_id = p_tenant_id;
    RETURN result;
END;
$$;

CREATE FUNCTION iam.control_developer_api_key_create_v1(
    p_deployment_id uuid, p_tenant_id uuid, p_actor_id uuid, p_request_id uuid,
    p_idempotency_key text, p_request_hash bytea,
    p_id uuid, p_service_account_id uuid, p_visible_prefix text,
    p_secret_hash bytea, p_hash_key_version integer, p_scopes text[],
    p_ip_allowlist text[], p_expires_at timestamptz, p_created_at timestamptz
)
RETURNS text
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE decision text;
BEGIN
    IF NOT private.control_developer_context_matches(
            p_deployment_id, p_tenant_id, p_actor_id, p_request_id)
       OR NOT private.control_developer_actor_has_permission(
            p_deployment_id, p_tenant_id, p_actor_id, 'iam.api_key.manage')
       OR p_scopes IS NULL
       OR cardinality(p_scopes) NOT BETWEEN 1 AND 2
       OR p_scopes <@ ARRAY['tenant.read', 'message.read']::text[] IS DISTINCT FROM true
       OR array_position(p_scopes, NULL) IS NOT NULL
       OR p_ip_allowlist IS NULL
       OR cardinality(p_ip_allowlist) NOT BETWEEN 1 AND 64
       OR array_position(p_ip_allowlist, NULL) IS NOT NULL
       OR '0.0.0.0/0' = ANY(p_ip_allowlist)
       OR '::/0' = ANY(p_ip_allowlist)
       OR p_expires_at IS NULL
       OR p_expires_at <= statement_timestamp()
       OR p_expires_at > statement_timestamp() + interval '90 days' THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'unauthorized API key issuance';
    END IF;
    decision := private.control_developer_claim(
        p_deployment_id, p_tenant_id, p_actor_id, 'developer.api_key.create',
        p_idempotency_key, p_request_hash, p_id, false
    );
    IF decision <> 'created' THEN
        RETURN decision;
    END IF;
    IF NOT iam.control_api_key_create(
        p_id, p_tenant_id, p_service_account_id, p_visible_prefix,
        p_secret_hash, p_hash_key_version, p_scopes, p_ip_allowlist,
        NULL, p_expires_at, p_created_at
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'API key issuance failed';
    END IF;
    RETURN 'created';
END;
$$;

CREATE FUNCTION iam.control_developer_api_key_revoke_v1(
    p_deployment_id uuid, p_tenant_id uuid, p_actor_id uuid, p_request_id uuid,
    p_idempotency_key text, p_request_hash bytea, p_id uuid, p_revoked_at timestamptz
)
RETURNS text
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE decision text;
BEGIN
    IF NOT private.control_developer_context_matches(
            p_deployment_id, p_tenant_id, p_actor_id, p_request_id)
       OR NOT private.control_developer_actor_has_permission(
            p_deployment_id, p_tenant_id, p_actor_id, 'iam.api_key.manage') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'unauthorized API key revocation';
    END IF;
    decision := private.control_developer_claim(
        p_deployment_id, p_tenant_id, p_actor_id, 'developer.api_key.revoke',
        p_idempotency_key, p_request_hash, p_id, true
    );
    IF decision <> 'created' THEN
        RETURN decision;
    END IF;
    IF NOT iam.control_api_key_revoke(p_id, p_revoked_at) THEN
        RAISE EXCEPTION USING ERRCODE = 'P0002', MESSAGE = 'API key not found';
    END IF;
    RETURN 'created';
END;
$$;

CREATE FUNCTION iam.control_developer_smpp_create_v1(
    p_deployment_id uuid, p_tenant_id uuid, p_actor_id uuid, p_request_id uuid,
    p_idempotency_key text, p_request_hash bytea, p_id uuid,
    p_service_account_id uuid, p_system_id text, p_password bytea,
    p_brand_id uuid, p_ip_allowlist cidr[], p_allowed_classes text[],
    p_max_tps integer, p_max_binds integer, p_window_size integer,
    p_expires_at timestamptz, p_sender_header_ids uuid[]
)
RETURNS text
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE decision text;
BEGIN
    IF NOT private.control_developer_context_matches(
            p_deployment_id, p_tenant_id, p_actor_id, p_request_id)
       OR NOT private.control_developer_actor_has_permission(
            p_deployment_id, p_tenant_id, p_actor_id, 'iam.service_account.manage')
       OR p_expires_at IS NULL
       OR p_expires_at <= statement_timestamp()
       OR p_expires_at > statement_timestamp() + interval '90 days'
       OR NOT EXISTS (
            SELECT 1 FROM platform.brands AS brand
             WHERE brand.deployment_id = p_deployment_id
               AND brand.tenant_id = p_tenant_id
               AND brand.id = p_brand_id
               AND brand.status = 'active'
       ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'unauthorized SMPP issuance';
    END IF;
    decision := private.control_developer_claim(
        p_deployment_id, p_tenant_id, p_actor_id, 'developer.smpp.create',
        p_idempotency_key, p_request_hash, p_id, false
    );
    IF decision <> 'created' THEN
        RETURN decision;
    END IF;
    IF NOT iam.control_smpp_system_create(
        p_tenant_id, p_id, p_service_account_id, p_system_id, p_password,
        p_brand_id, p_ip_allowlist, p_allowed_classes, p_max_tps,
        p_max_binds, p_window_size, p_expires_at, p_sender_header_ids
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'SMPP issuance failed';
    END IF;
    RETURN 'created';
END;
$$;

CREATE FUNCTION iam.control_developer_smpp_rotate_v1(
    p_deployment_id uuid, p_tenant_id uuid, p_actor_id uuid, p_request_id uuid,
    p_idempotency_key text, p_request_hash bytea, p_id uuid, p_password bytea
)
RETURNS text
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE decision text;
BEGIN
    IF NOT private.control_developer_context_matches(
            p_deployment_id, p_tenant_id, p_actor_id, p_request_id)
       OR NOT private.control_developer_actor_has_permission(
            p_deployment_id, p_tenant_id, p_actor_id, 'iam.service_account.manage') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'unauthorized SMPP rotation';
    END IF;
    decision := private.control_developer_claim(
        p_deployment_id, p_tenant_id, p_actor_id, 'developer.smpp.rotate',
        p_idempotency_key, p_request_hash, p_id, true
    );
    IF decision <> 'created' THEN
        RETURN decision;
    END IF;
    IF NOT iam.control_smpp_rotate_password(p_tenant_id, p_id, p_password) THEN
        RAISE EXCEPTION USING ERRCODE = 'P0002', MESSAGE = 'SMPP credential not found';
    END IF;
    RETURN 'created';
END;
$$;

CREATE FUNCTION messaging.control_developer_webhook_disable_v1(
    p_deployment_id uuid, p_tenant_id uuid, p_actor_id uuid, p_request_id uuid,
    p_idempotency_key text, p_request_hash bytea, p_id uuid, p_reason_code text
)
RETURNS text
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE decision text; changed integer;
BEGIN
    IF NOT private.control_developer_context_matches(
            p_deployment_id, p_tenant_id, p_actor_id, p_request_id)
       OR NOT private.control_developer_actor_has_permission(
            p_deployment_id, p_tenant_id, p_actor_id, 'messaging.webhook.manage')
       OR p_reason_code !~ '^[a-z][a-z0-9_]{1,62}$' THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'unauthorized webhook disable';
    END IF;
    decision := private.control_developer_claim(
        p_deployment_id, p_tenant_id, p_actor_id, 'developer.webhook.disable',
        p_idempotency_key, p_request_hash, p_id, true
    );
    IF decision <> 'created' THEN
        RETURN decision;
    END IF;
    UPDATE messaging.webhook_endpoints AS endpoint
       SET status = 'disabled', disabled_at = statement_timestamp(),
           updated_at = statement_timestamp()
     WHERE endpoint.deployment_id = p_deployment_id
       AND endpoint.tenant_id = p_tenant_id
       AND endpoint.id = p_id
       AND endpoint.status = 'verified';
    GET DIAGNOSTICS changed = ROW_COUNT;
    IF changed <> 1 THEN
        RAISE EXCEPTION USING ERRCODE = 'P0002', MESSAGE = 'webhook endpoint not found';
    END IF;
    RETURN 'created';
END;
$$;

RESET ROLE;
REVOKE CREATE ON SCHEMA private, iam, messaging FROM app_authz_definer;

REVOKE ALL ON FUNCTION private.control_developer_context_matches(uuid,uuid,uuid,uuid),
    private.control_developer_actor_has_permission(uuid,uuid,uuid,text),
    private.control_developer_claim(uuid,uuid,uuid,text,text,bytea,uuid,boolean),
    iam.control_developer_api_keys(uuid,uuid,uuid,uuid),
    iam.control_developer_catalog(uuid,uuid,uuid,uuid),
    iam.control_developer_smpp_systems(uuid,uuid,uuid,uuid),
    messaging.control_developer_webhooks(uuid,uuid,uuid,uuid),
    iam.control_developer_api_key_create_v1(
        uuid,uuid,uuid,uuid,text,bytea,uuid,uuid,text,bytea,integer,text[],text[],timestamptz,timestamptz
    ),
    iam.control_developer_api_key_revoke_v1(uuid,uuid,uuid,uuid,text,bytea,uuid,timestamptz),
    iam.control_developer_smpp_create_v1(
        uuid,uuid,uuid,uuid,text,bytea,uuid,uuid,text,bytea,uuid,cidr[],text[],integer,integer,integer,timestamptz,uuid[]
    ),
    iam.control_developer_smpp_rotate_v1(uuid,uuid,uuid,uuid,text,bytea,uuid,bytea),
    messaging.control_developer_webhook_disable_v1(uuid,uuid,uuid,uuid,text,bytea,uuid,text)
    FROM PUBLIC, anon, authenticated, service_role,
         svc_control_api, svc_ingest, svc_compliance, svc_billing,
         svc_routing, svc_dlr, svc_archive, svc_audit_writer;

-- Schema USAGE is required to resolve the two bounded RPC namespaces. It does
-- not grant access to any relation; the explicit table revocations below keep
-- the control API on the function-only surface.
GRANT USAGE ON SCHEMA iam, messaging TO svc_control_api;

GRANT EXECUTE ON FUNCTION iam.control_developer_api_keys(uuid,uuid,uuid,uuid),
    iam.control_developer_catalog(uuid,uuid,uuid,uuid),
    iam.control_developer_smpp_systems(uuid,uuid,uuid,uuid),
    messaging.control_developer_webhooks(uuid,uuid,uuid,uuid),
    iam.control_developer_api_key_create_v1(
        uuid,uuid,uuid,uuid,text,bytea,uuid,uuid,text,bytea,integer,text[],text[],timestamptz,timestamptz
    ),
    iam.control_developer_api_key_revoke_v1(uuid,uuid,uuid,uuid,text,bytea,uuid,timestamptz),
    iam.control_developer_smpp_create_v1(
        uuid,uuid,uuid,uuid,text,bytea,uuid,uuid,text,bytea,uuid,cidr[],text[],integer,integer,integer,timestamptz,uuid[]
    ),
    iam.control_developer_smpp_rotate_v1(uuid,uuid,uuid,uuid,text,bytea,uuid,bytea),
    messaging.control_developer_webhook_disable_v1(uuid,uuid,uuid,uuid,text,bytea,uuid,text)
    TO svc_control_api;

-- Direct runtime table access remains closed; only the bounded functions above
-- can enumerate metadata or mutate a credential state.
REVOKE ALL ON iam.developer_mutation_claims, iam.api_keys,
    iam.service_accounts, iam.smpp_systems, iam.smpp_system_headers,
    messaging.webhook_endpoints, messaging.webhook_deliveries
    FROM PUBLIC, anon, authenticated, service_role,
         svc_control_api, svc_ingest, svc_compliance, svc_billing,
         svc_routing, svc_dlr, svc_archive, svc_audit_writer;

-- Append-only audit contains identifiers and safe state only; no prefix,
-- password, hash, endpoint secret reference, or URL is copied into metadata.
GRANT INSERT (
    deployment_id, tenant_id, occurred_at, actor_type, actor_id, event_type,
    target_type, target_id, reason_code, request_id, metadata
) ON audit.events TO app_audit_definer;
GRANT USAGE ON SCHEMA iam, messaging TO app_audit_definer;
GRANT CREATE ON SCHEMA private TO owner_private;
SET LOCAL ROLE owner_private;
CREATE FUNCTION private.audit_developer_control()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    row_data jsonb := pg_catalog.to_jsonb(NEW);
    event_name text;
    target_name text;
    event_actor uuid := private.current_actor_id();
    event_deployment uuid;
BEGIN
    IF TG_TABLE_SCHEMA = 'iam' AND TG_TABLE_NAME = 'api_keys' THEN
        IF TG_OP = 'UPDATE' AND NEW.revoked_at IS NOT DISTINCT FROM OLD.revoked_at THEN
            RETURN NEW;
        END IF;
        event_name := CASE WHEN TG_OP = 'INSERT'
            THEN 'developer.api_key_created' ELSE 'developer.api_key_revoked' END;
        target_name := 'api_key';
        SELECT tenant.deployment_id INTO STRICT event_deployment
          FROM platform.tenants AS tenant WHERE tenant.id = NEW.tenant_id;
        event_actor := COALESCE(event_actor, NEW.created_by, NEW.revoked_by);
    ELSIF TG_TABLE_SCHEMA = 'iam' AND TG_TABLE_NAME = 'smpp_systems' THEN
        IF TG_OP = 'UPDATE' AND NEW.password_rotated_at IS NOT DISTINCT FROM OLD.password_rotated_at THEN
            RETURN NEW;
        END IF;
        event_name := CASE WHEN TG_OP = 'INSERT'
            THEN 'developer.smpp_created' ELSE 'developer.smpp_password_rotated' END;
        target_name := 'smpp_system';
        event_deployment := NEW.deployment_id;
        event_actor := COALESCE(event_actor, NEW.created_by);
    ELSIF TG_TABLE_SCHEMA = 'messaging' AND TG_TABLE_NAME = 'webhook_endpoints' THEN
        IF TG_OP <> 'UPDATE' OR NEW.status IS DISTINCT FROM 'disabled'
           OR NEW.status IS NOT DISTINCT FROM OLD.status THEN
            RETURN NEW;
        END IF;
        event_name := 'developer.webhook_disabled';
        target_name := 'webhook_endpoint';
        event_deployment := NEW.deployment_id;
    ELSE
        RETURN NEW;
    END IF;

    INSERT INTO audit.events (
        deployment_id, tenant_id, occurred_at, actor_type, actor_id,
        event_type, target_type, target_id, reason_code, request_id, metadata
    ) VALUES (
        event_deployment, NEW.tenant_id, statement_timestamp(),
        CASE WHEN event_actor IS NULL THEN 'system' ELSE 'user' END,
        event_actor, event_name, target_name, NEW.id, 'developer_control',
        private.current_request_id(),
        pg_catalog.jsonb_strip_nulls(pg_catalog.jsonb_build_object(
            'status', row_data->>'status',
            'expires_at', row_data->>'expires_at',
            'password_rotated_at', row_data->>'password_rotated_at'
        ))
    );
    RETURN NEW;
END;
$$;
RESET ROLE;
REVOKE CREATE ON SCHEMA private FROM owner_private;
ALTER FUNCTION private.audit_developer_control() OWNER TO app_audit_definer;
REVOKE ALL ON FUNCTION private.audit_developer_control() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION private.audit_developer_control() TO owner_iam, owner_messaging;

SET LOCAL ROLE owner_iam;
CREATE TRIGGER api_keys_developer_audit
AFTER INSERT OR UPDATE ON iam.api_keys
FOR EACH ROW EXECUTE FUNCTION private.audit_developer_control();
CREATE TRIGGER smpp_systems_developer_audit
AFTER INSERT OR UPDATE ON iam.smpp_systems
FOR EACH ROW EXECUTE FUNCTION private.audit_developer_control();
RESET ROLE;
SET LOCAL ROLE owner_messaging;
CREATE TRIGGER webhook_endpoints_developer_audit
AFTER UPDATE ON messaging.webhook_endpoints
FOR EACH ROW EXECUTE FUNCTION private.audit_developer_control();
RESET ROLE;

REVOKE ALL ON FUNCTION iam.reject_developer_mutation_claim_change() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iam.reject_developer_mutation_claim_change() TO owner_iam;

COMMIT;
