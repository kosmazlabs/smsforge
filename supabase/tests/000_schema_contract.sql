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

DO $grant_temp$
DECLARE
    temp_schema text;
BEGIN
    SELECT nspname INTO STRICT temp_schema
    FROM pg_namespace
    WHERE oid = pg_my_temp_schema();
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO anon, service_role', temp_schema);
    EXECUTE format(
        'GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO anon, service_role', temp_schema
    );
END;
$grant_temp$;


SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
        FROM (VALUES ('platform'), ('iam'), ('audit'), ('private'), ('api'), ('media')) expected(schema_name)
        LEFT JOIN pg_namespace namespace ON namespace.nspname = expected.schema_name
        WHERE namespace.oid IS NULL
    ),
    'all Phase 1 schemas exist'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
        FROM (VALUES
            ('platform', 'deployments'),
            ('platform', 'tenants'),
            ('iam', 'profiles'),
            ('iam', 'roles'),
            ('iam', 'permissions'),
            ('iam', 'role_permissions'),
            ('iam', 'memberships'),
            ('iam', 'service_accounts'),
            ('iam', 'api_keys'),
            ('audit', 'events'),
            ('media', 'identity_registry'),
            ('media', 'dmd_trigger_receipts'),
            ('media', 'delivery_intents'),
            ('media', 'session_actions'),
            ('media', 'semantic_quarantines'),
            ('media', 'reconciliation_items')
        ) expected(schema_name, table_name)
        LEFT JOIN pg_class relation
          ON relation.relname = expected.table_name
        LEFT JOIN pg_namespace namespace
          ON namespace.oid = relation.relnamespace
         AND namespace.nspname = expected.schema_name
        WHERE relation.oid IS NULL
           OR NOT relation.relrowsecurity
           OR NOT relation.relforcerowsecurity
    ),
    'every protected table has ENABLE and FORCE RLS'
);

SELECT pg_temp.assert_true(
    EXISTS (
        SELECT 1
        FROM pg_constraint constraint_row
        JOIN pg_class relation ON relation.oid = constraint_row.conrelid
        JOIN pg_namespace namespace ON namespace.oid = relation.relnamespace
        WHERE namespace.nspname = 'iam'
          AND relation.relname = 'profiles'
          AND constraint_row.contype = 'f'
          AND constraint_row.confrelid = 'auth.users'::regclass
    ),
    'iam.profiles references auth.users directly'
);

SELECT pg_temp.assert_true(
    (
        SELECT data_type = 'bytea'
        FROM information_schema.columns
        WHERE table_schema = 'iam' AND table_name = 'api_keys' AND column_name = 'secret_hash'
    ),
    'API key verifier is stored as bytea'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
        FROM information_schema.columns
        WHERE table_schema = 'iam'
          AND table_name = 'api_keys'
          AND column_name IN ('api_key', 'plaintext', 'secret', 'secret_value', 'key_value')
    ),
    'API key table has no plaintext secret column'
);

SELECT pg_temp.assert_true(
    (
        SELECT prosecdef
        FROM pg_proc procedure
        JOIN pg_namespace namespace ON namespace.oid = procedure.pronamespace
        WHERE namespace.nspname = 'iam'
          AND procedure.proname = 'has_permission'
          AND pg_get_function_identity_arguments(procedure.oid) = 'p_user_id uuid, p_tenant_id uuid, p_permission_code text'
    ),
    'iam.has_permission is SECURITY DEFINER'
);

SELECT pg_temp.assert_true(
    EXISTS (
        SELECT 1
        FROM pg_proc procedure
        JOIN pg_namespace namespace ON namespace.oid = procedure.pronamespace
        CROSS JOIN LATERAL unnest(procedure.proconfig) setting
        WHERE namespace.nspname = 'iam'
          AND procedure.proname = 'has_permission'
          AND setting LIKE 'search_path=%'
          AND setting NOT LIKE '%public%'
    ),
    'iam.has_permission fixes an empty search_path'
);

SELECT pg_temp.assert_true(
    (
        SELECT role_row.rolbypassrls AND NOT role_row.rolcanlogin
        FROM pg_roles role_row
        WHERE role_row.rolname = 'app_authz_definer'
    ),
    'authz definer is BYPASSRLS but cannot log in'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
        FROM pg_roles role_row
        WHERE role_row.rolname IN (
            'svc_control_api', 'svc_ingest', 'svc_compliance', 'svc_billing',
            'svc_routing', 'svc_dlr', 'svc_archive', 'svc_audit_writer',
            'svc_media_gateway', 'svc_media_object_gateway',
            'svc_standby_readiness'
        )
          AND (role_row.rolcanlogin OR role_row.rolbypassrls OR role_row.rolsuper)
    ),
    'all runtime roles are NOLOGIN, NOBYPASSRLS, and NOSUPERUSER'
);

SELECT pg_temp.assert_true(
    NOT has_schema_privilege('anon', 'platform', 'USAGE')
    AND NOT has_schema_privilege('anon', 'iam', 'USAGE')
    AND NOT has_schema_privilege('anon', 'audit', 'USAGE')
    AND NOT has_schema_privilege('anon', 'private', 'USAGE')
    AND NOT has_schema_privilege('anon', 'api', 'USAGE')
    AND NOT has_schema_privilege('anon', 'media', 'USAGE'),
    'anon has zero application schema usage'
);


SELECT pg_temp.assert_true(
    NOT has_schema_privilege('service_role', 'platform', 'USAGE')
    AND NOT has_schema_privilege('service_role', 'iam', 'USAGE')
    AND NOT has_schema_privilege('service_role', 'audit', 'USAGE')
    AND NOT has_schema_privilege('service_role', 'private', 'USAGE')
    AND NOT has_schema_privilege('service_role', 'api', 'USAGE')
    AND NOT has_schema_privilege('service_role', 'media', 'USAGE')
    AND NOT has_table_privilege('service_role', 'platform.tenants', 'SELECT')
    AND NOT has_table_privilege('service_role', 'iam.memberships', 'SELECT')
    AND NOT has_table_privilege('service_role', 'audit.events', 'SELECT')
    AND NOT has_table_privilege('service_role', 'media.session_actions', 'SELECT')
    AND NOT has_function_privilege('service_role', 'api.my_memberships()', 'EXECUTE'),
    'Supabase service_role has no application schema, table, or RPC privilege'
);

SELECT pg_temp.assert_true(
    has_schema_privilege('svc_media_gateway', 'messaging', 'USAGE')
    AND has_function_privilege(
        'svc_media_gateway',
        'messaging.store_media_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'service_role',
        'messaging.store_media_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)',
        'EXECUTE'
    )
    AND NOT has_table_privilege(
        'svc_media_gateway', 'messaging.dead_letters', 'SELECT'
    )
    AND NOT has_table_privilege(
        'svc_media_gateway', 'messaging.dead_letters', 'INSERT'
    )
    AND NOT has_table_privilege(
        'svc_media_gateway', 'messaging.dead_letters', 'UPDATE'
    )
    AND NOT has_table_privilege(
        'svc_media_gateway', 'messaging.dead_letters', 'DELETE'
    )
    AND NOT has_table_privilege(
        'svc_media_gateway', 'messaging.dead_letters', 'REFERENCES'
    ),
    'media gateway has only the bounded messaging DLQ RPC surface'
);

SET LOCAL ROLE anon;
SELECT pg_temp.assert_sqlstate(
    'SELECT count(*) FROM platform.tenants',
    '42501',
    'anon direct tenant query is rejected'
);
RESET ROLE;

SET LOCAL ROLE service_role;
SELECT pg_temp.assert_sqlstate(
    'SELECT count(*) FROM platform.tenants',
    '42501',
    'service_role direct tenant query is rejected'
);
RESET ROLE;


SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
        FROM information_schema.tables table_row
        WHERE table_row.table_schema IN ('platform', 'iam', 'audit', 'media')
          AND (
              has_table_privilege(
                  'authenticated', format('%I.%I', table_row.table_schema, table_row.table_name), 'SELECT'
              )
              OR has_table_privilege(
                  'authenticated', format('%I.%I', table_row.table_schema, table_row.table_name), 'INSERT'
              )
              OR has_table_privilege(
                  'authenticated', format('%I.%I', table_row.table_schema, table_row.table_name), 'UPDATE'
              )
              OR has_table_privilege(
                  'authenticated', format('%I.%I', table_row.table_schema, table_row.table_name), 'DELETE'
              )
          )
    ),
    'authenticated has no direct internal table privileges'
);

SELECT pg_temp.assert_true(
    has_schema_privilege('authenticated', 'api', 'USAGE')
    AND has_table_privilege('authenticated', 'api.my_profile', 'SELECT')
    AND has_function_privilege('authenticated', 'api.has_permission(uuid,text)', 'EXECUTE')
    AND has_function_privilege('authenticated', 'api.my_memberships()', 'EXECUTE')
    AND has_function_privilege('authenticated', 'api.my_permissions(uuid)', 'EXECUTE'),
    'authenticated receives only the reviewed API view and RPCs'
);

SELECT pg_temp.assert_true(
    NOT has_function_privilege('authenticated', 'iam.has_permission(uuid,uuid,text)', 'EXECUTE'),
    'the internal authorization helper is not directly exposed'
);

SELECT pg_temp.assert_true(
    EXISTS (
        SELECT 1
        FROM pg_trigger trigger_row
        WHERE trigger_row.tgrelid = 'audit.events'::regclass
          AND trigger_row.tgname = 'audit_events_reject_mutation'
          AND NOT trigger_row.tgisinternal
    ),
    'audit event updates and deletes have an append-only guard'
);

SELECT pg_temp.assert_true(
    EXISTS (
        SELECT 1
        FROM pg_indexes
        WHERE schemaname = 'platform'
          AND tablename = 'deployments'
          AND indexname = 'deployments_one_active_uidx'
    ),
    'only one active licensed deployment is enforced'
);

ROLLBACK;
