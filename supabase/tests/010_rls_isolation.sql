\set ON_ERROR_STOP on
BEGIN;

CREATE FUNCTION pg_temp.assert_true(condition boolean, description text)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
    IF condition IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'assertion failed: %', description;
    END IF;
END;
$$;

CREATE FUNCTION pg_temp.assert_sqlstate(statement text, expected_state text, description text)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    actual_state text;
BEGIN
    BEGIN
        EXECUTE statement;
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS actual_state = RETURNED_SQLSTATE;
    END;

    IF actual_state IS DISTINCT FROM expected_state THEN
        RAISE EXCEPTION 'assertion failed: % (expected SQLSTATE %, got %)',
            description, expected_state, coalesce(actual_state, 'no error');
    END IF;
END;
$$;

CREATE FUNCTION pg_temp.assert_affected(statement text, expected_rows bigint, description text)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    actual_rows bigint;
BEGIN
    EXECUTE statement;
    GET DIAGNOSTICS actual_rows = ROW_COUNT;
    IF actual_rows <> expected_rows THEN
        RAISE EXCEPTION 'assertion failed: % (expected rows %, got %)',
            description, expected_rows, actual_rows;
    END IF;
END;
$$;
DO $grant_temp$
DECLARE
    temp_schema text;
BEGIN
    SELECT nspname INTO STRICT temp_schema
    FROM pg_namespace
    WHERE oid = pg_my_temp_schema();
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO authenticated', temp_schema);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO authenticated', temp_schema);
    EXECUTE format(
        'GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO authenticated', temp_schema
    );
    EXECUTE format(
        'GRANT EXECUTE ON FUNCTION %I.assert_affected(text,bigint,text) TO authenticated', temp_schema
    );
END;
$grant_temp$;

SELECT pg_temp.assert_true(
    EXISTS (SELECT 1 FROM iam.roles WHERE code = 'tenant_owner' AND is_system)
    AND EXISTS (SELECT 1 FROM iam.roles WHERE code = 'tenant_viewer' AND is_system),
    'reference seed is loaded before RLS tests'
);

INSERT INTO platform.deployments (
    id, deployment_code, legal_name, trade_name, default_domain, status
) VALUES (
    '71000000-0000-4000-8000-000000000001',
    'rls-test',
    'Synthetic RLS Deployment',
    'RLS Test',
    'rls.example.invalid',
    'inactive'
);

INSERT INTO platform.tenants (
    id, deployment_id, tenant_code, tenant_type, legal_name, trade_name, status
) VALUES
    (
        '72000000-0000-4000-8000-00000000000a',
        '71000000-0000-4000-8000-000000000001',
        'rls-a', 'direct', 'Synthetic RLS Tenant A', 'RLS A', 'active'
    ),
    (
        '72000000-0000-4000-8000-00000000000b',
        '71000000-0000-4000-8000-000000000001',
        'rls-b', 'direct', 'Synthetic RLS Tenant B', 'RLS B', 'active'
    );

-- These rows exist only to satisfy reviewed FKs. Authorization comes from the
-- request.jwt.claim.sub fixture below, so no GoTrue-version-specific columns or
-- synthetic login credentials belong in this test.
INSERT INTO auth.users (id) VALUES
    ('73000000-0000-4000-8000-00000000000a'),
    ('73000000-0000-4000-8000-00000000000b');

INSERT INTO iam.profiles (id, locale, status) VALUES
    ('73000000-0000-4000-8000-00000000000a', 'tr-TR', 'active'),
    ('73000000-0000-4000-8000-00000000000b', 'tr-TR', 'active');


INSERT INTO iam.roles (id, tenant_id, code, name, scope, is_system, status) VALUES (
    '75000000-0000-4000-8000-00000000000a',
    '72000000-0000-4000-8000-00000000000a',
    'rls_custom_a',
    'RLS Custom A',
    'tenant',
    false,
    'active'
);

SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO iam.memberships (
        id, user_id, tenant_id, role_id, role_tenant_id, status
      ) VALUES (
        '74000000-0000-4000-8000-0000000000ba',
        '73000000-0000-4000-8000-00000000000b',
        '72000000-0000-4000-8000-00000000000b',
        '75000000-0000-4000-8000-00000000000a',
        NULL,
        'active'
      )$$,
    '23514',
    'custom tenant A role cannot be assigned to a tenant B membership even with a NULL FK component'
);


INSERT INTO iam.memberships (id, user_id, tenant_id, role_id, status) VALUES
    (
        '74000000-0000-4000-8000-00000000000a',
        '73000000-0000-4000-8000-00000000000a',
        '72000000-0000-4000-8000-00000000000a',
        '20000000-0000-4000-8000-000000000001',
        'active'
    ),
    (
        '74000000-0000-4000-8000-00000000000b',
        '73000000-0000-4000-8000-00000000000b',
        '72000000-0000-4000-8000-00000000000b',
        '20000000-0000-4000-8000-000000000005',
        'active'
    );

-- The production grant surface is API-only.  Temporary grants inside this
-- rollback-only transaction exercise the RLS policies independently, proving
-- they still isolate rows if an internal privilege is accidentally added later.
GRANT USAGE ON SCHEMA platform, iam, audit TO authenticated;
GRANT EXECUTE ON FUNCTION iam.has_permission(uuid, uuid, text) TO authenticated;
GRANT EXECUTE ON FUNCTION iam.is_active_member(uuid, uuid) TO authenticated;
GRANT EXECUTE ON FUNCTION iam.has_any_active_membership(uuid) TO authenticated;
GRANT SELECT, UPDATE ON platform.tenants TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON iam.memberships TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON iam.roles TO authenticated;
GRANT SELECT ON iam.permissions, iam.role_permissions TO authenticated;
GRANT SELECT, INSERT, UPDATE ON iam.service_accounts, iam.api_keys TO authenticated;
GRANT SELECT, UPDATE ON audit.events TO authenticated;

SELECT set_config('request.jwt.claim.sub', '73000000-0000-4000-8000-00000000000a', true);
SET LOCAL ROLE authenticated;

SELECT pg_temp.assert_true(
    (SELECT count(*) = 1 FROM platform.tenants)
    AND EXISTS (SELECT 1 FROM platform.tenants WHERE id = '72000000-0000-4000-8000-00000000000a'),
    'tenant A principal sees only tenant A'
);

SELECT pg_temp.assert_true(
    (SELECT count(*) = 1 FROM api.my_memberships())
    AND EXISTS (
        SELECT 1 FROM api.my_memberships()
        WHERE tenant_id = '72000000-0000-4000-8000-00000000000a'
          AND role_code = 'tenant_owner'
    ),
    'tenant A API membership result cannot include tenant B'
);

SELECT pg_temp.assert_true(
    iam.has_permission(
        '73000000-0000-4000-8000-00000000000a',
        '72000000-0000-4000-8000-00000000000a',
        'tenant.manage'
    )
    AND NOT iam.has_permission(
        '73000000-0000-4000-8000-00000000000b',
        '72000000-0000-4000-8000-00000000000b',
        'tenant.read'
    ),
    'authz helper grants own permission and rejects another supplied user id'
);

SELECT pg_temp.assert_affected(
    $$UPDATE platform.tenants SET trade_name = 'Allowed A Update'
      WHERE id = '72000000-0000-4000-8000-00000000000a'$$,
    1,
    'tenant A owner can mutate tenant A'
);

SELECT pg_temp.assert_affected(
    $$UPDATE platform.tenants SET trade_name = 'Forbidden Cross-Tenant Update'
      WHERE id = '72000000-0000-4000-8000-00000000000b'$$,
    0,
    'tenant A cannot mutate tenant B'
);

SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO iam.memberships (
        id, user_id, tenant_id, role_id, status, invited_by
      ) VALUES (
        '74000000-0000-4000-8000-0000000000ab',
        '73000000-0000-4000-8000-00000000000a',
        '72000000-0000-4000-8000-00000000000b',
        '20000000-0000-4000-8000-000000000005',
        'active',
        '73000000-0000-4000-8000-00000000000a'
      )$$,
    '42501',
    'tenant A cannot insert a tenant B membership'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1 FROM audit.events
        WHERE tenant_id = '72000000-0000-4000-8000-00000000000b'
    ),
    'tenant A audit policy cannot reveal tenant B events'
);

RESET ROLE;
SELECT set_config('request.jwt.claim.sub', '73000000-0000-4000-8000-00000000000b', true);
SET LOCAL ROLE authenticated;

SELECT pg_temp.assert_true(
    (SELECT count(*) = 1 FROM platform.tenants)
    AND EXISTS (SELECT 1 FROM platform.tenants WHERE id = '72000000-0000-4000-8000-00000000000b'),
    'tenant B principal sees only tenant B'
);

SELECT pg_temp.assert_true(
    api.has_permission('72000000-0000-4000-8000-00000000000b', 'tenant.read')
    AND NOT api.has_permission('72000000-0000-4000-8000-00000000000b', 'tenant.manage'),
    'viewer role has read but not manage'
);

SELECT pg_temp.assert_affected(
    $$UPDATE platform.tenants SET trade_name = 'Forbidden Viewer Escalation'
      WHERE id = '72000000-0000-4000-8000-00000000000b'$$,
    0,
    'tenant viewer cannot mutate its own tenant'
);

SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO iam.roles (
        id, tenant_id, code, name, scope, is_system, status
      ) VALUES (
        '75000000-0000-4000-8000-00000000000b',
        '72000000-0000-4000-8000-00000000000b',
        'viewer_escalation', 'Viewer Escalation', 'tenant', false, 'active'
      )$$,
    '42501',
    'viewer cannot create an escalation role'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (SELECT 1 FROM audit.events),
    'viewer without audit.read receives no audit rows'
);

RESET ROLE;

SELECT pg_temp.assert_sqlstate(
    $$UPDATE audit.events
      SET metadata = '{"tampered":true}'::jsonb
      WHERE target_id = '74000000-0000-4000-8000-00000000000a'$$,
    '55000',
    'append-only trigger rejects audit mutation even for migration authority'
);

ROLLBACK;
