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
DECLARE actual_state text;
BEGIN
    BEGIN
        EXECUTE statement;
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS actual_state = RETURNED_SQLSTATE;
    END;
    IF actual_state IS DISTINCT FROM expected_state THEN
        RAISE EXCEPTION 'assertion failed: % (expected %, got %)',
            description, expected_state, coalesce(actual_state, 'no error');
    END IF;
END;
$$;

DO $grant_temp$
DECLARE temp_schema text;
BEGIN
    SELECT nspname INTO STRICT temp_schema
    FROM pg_namespace
    WHERE oid = pg_my_temp_schema();
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO svc_routing, svc_media_gateway, svc_standby_readiness, anon', temp_schema);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO svc_routing, svc_media_gateway, svc_standby_readiness, anon', temp_schema);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO svc_routing, svc_media_gateway, svc_standby_readiness, anon', temp_schema);
END;
$grant_temp$;

SELECT pg_temp.assert_true(
    EXISTS (
        SELECT 1
        FROM pg_proc AS procedure
        JOIN pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
        JOIN pg_roles AS owner_role ON owner_role.oid = procedure.proowner
        WHERE namespace.nspname = 'platform'
          AND procedure.proname = 'runtime_integrity'
          AND pg_get_function_identity_arguments(procedure.oid) = ''
          AND procedure.prosecdef
          AND owner_role.rolname = 'owner_platform'
          AND EXISTS (
              SELECT 1
              FROM unnest(procedure.proconfig) AS setting
              WHERE setting LIKE 'search_path=%'
                AND setting NOT LIKE '%public%'
                AND setting NOT LIKE '%$user%'
          )
    ),
    'runtime integrity is an owner_platform SECURITY DEFINER with empty search_path'
);

SELECT pg_temp.assert_true(
    has_function_privilege('svc_control_api', 'platform.runtime_integrity()', 'EXECUTE')
    AND has_function_privilege('svc_ingest', 'platform.runtime_integrity()', 'EXECUTE')
    AND has_function_privilege('svc_compliance', 'platform.runtime_integrity()', 'EXECUTE')
    AND has_function_privilege('svc_billing', 'platform.runtime_integrity()', 'EXECUTE')
    AND has_function_privilege('svc_routing', 'platform.runtime_integrity()', 'EXECUTE')
    AND has_function_privilege('svc_dlr', 'platform.runtime_integrity()', 'EXECUTE')
    AND has_function_privilege('svc_archive', 'platform.runtime_integrity()', 'EXECUTE')
    AND has_function_privilege('svc_audit_writer', 'platform.runtime_integrity()', 'EXECUTE')
    AND has_function_privilege('svc_media_gateway', 'platform.runtime_integrity()', 'EXECUTE')
    AND has_function_privilege('svc_standby_readiness', 'platform.runtime_integrity()', 'EXECUTE')
    AND NOT has_function_privilege('anon', 'platform.runtime_integrity()', 'EXECUTE')
    AND NOT has_function_privilege('authenticated', 'platform.runtime_integrity()', 'EXECUTE')
    AND NOT has_function_privilege('service_role', 'platform.runtime_integrity()', 'EXECUTE'),
    'only application runtime group roles can read bounded release evidence'
);

SELECT pg_temp.assert_true(
    has_function_privilege(
        'svc_media_gateway',
        'messaging.store_media_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'svc_routing',
        'messaging.store_media_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'anon',
        'messaging.store_media_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)',
        'EXECUTE'
    ),
    'media broker DLQ RPC is available only to its dedicated runtime role'
);

SELECT pg_temp.assert_true(
    NOT has_table_privilege('svc_control_api',
        'supabase_migrations.sms_project_migrations', 'SELECT')
    AND NOT has_table_privilege('svc_routing',
        'supabase_migrations.sms_project_migrations', 'SELECT')
    AND NOT has_table_privilege('svc_standby_readiness',
        'supabase_migrations.sms_project_migrations', 'SELECT')
    AND NOT has_table_privilege('service_role',
        'supabase_migrations.sms_project_migrations', 'SELECT'),
    'runtime and Supabase roles cannot read the migration ledger directly'
);

SELECT pg_temp.assert_true(
    (
        SELECT integrity.applied_migration_version = (
                   SELECT max(migration.version)
                   FROM supabase_migrations.sms_project_migrations AS migration
               )
           AND integrity.rls_migration_checksum ~ '^sha256:[0-9a-f]{64}$'
        FROM platform.runtime_integrity() AS integrity
    ),
    'runtime integrity returns the canonical latest version and sha256 chain shape'
);

SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_true(
    (SELECT count(*) = 1 FROM platform.runtime_integrity()),
    'a runtime role can read exactly one bounded evidence row'
);
SELECT pg_temp.assert_sqlstate(
    'SELECT * FROM supabase_migrations.sms_project_migrations',
    '42501',
    'the same runtime role cannot enumerate the underlying ledger'
);
RESET ROLE;

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
    (SELECT count(*) = 1 FROM platform.runtime_integrity()),
    'the media runtime can read exactly one bounded evidence row'
);
SELECT pg_temp.assert_sqlstate(
    'SELECT * FROM supabase_migrations.sms_project_migrations',
    '42501',
    'the media runtime cannot enumerate the underlying ledger'
);
RESET ROLE;

SET LOCAL ROLE svc_standby_readiness;
SELECT pg_temp.assert_true(
    (SELECT count(*) = 1 FROM platform.runtime_integrity()),
    'the standby readiness role can read exactly one bounded evidence row'
);
SELECT pg_temp.assert_sqlstate(
    'SELECT * FROM supabase_migrations.sms_project_migrations',
    '42501',
    'the standby readiness role cannot enumerate the underlying ledger'
);
RESET ROLE;


SET LOCAL ROLE anon;
SELECT pg_temp.assert_sqlstate(
    'SELECT * FROM platform.runtime_integrity()',
    '42501',
    'public Supabase API roles cannot invoke runtime integrity'
);
RESET ROLE;

SAVEPOINT malformed_ledger;
UPDATE supabase_migrations.sms_project_migrations
SET migration_name = 'malformed.sql'
WHERE version = (
    SELECT min(migration.version)
    FROM supabase_migrations.sms_project_migrations AS migration
);
SELECT pg_temp.assert_true(
    NOT EXISTS (SELECT 1 FROM platform.runtime_integrity()),
    'malformed ledger state produces no trusted evidence row'
);
ROLLBACK TO SAVEPOINT malformed_ledger;

ROLLBACK;
