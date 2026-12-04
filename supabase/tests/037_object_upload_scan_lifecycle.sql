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
DECLARE role_name text;
BEGIN
    SELECT nspname INTO STRICT temp_schema
      FROM pg_namespace WHERE oid = pg_my_temp_schema();
    FOREACH role_name IN ARRAY ARRAY[
        'svc_control_api', 'svc_compliance', 'svc_ingest',
        'anon', 'authenticated', 'service_role'
    ] LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', temp_schema, role_name);
        EXECUTE format(
            'GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO %I',
            temp_schema, role_name
        );
        EXECUTE format(
            'GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO %I',
            temp_schema, role_name
        );
    END LOOP;
END;
$grant_temp$;

SELECT pg_temp.assert_true(
    EXISTS (
        SELECT 1
          FROM pg_class AS relation
          JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace
          JOIN pg_roles AS owner_role ON owner_role.oid = relation.relowner
         WHERE namespace.nspname = 'objectstore'
           AND relation.relname = 'scan_jobs'
           AND relation.relkind = 'r'
           AND relation.relrowsecurity
           AND relation.relforcerowsecurity
           AND owner_role.rolname = 'owner_objectstore'
    ),
    'scan_jobs is an owner_objectstore FORCE-RLS table'
);

SELECT pg_temp.assert_true(
    (
        SELECT count(*) = 4
           AND bool_and(procedure.prosecdef)
           AND bool_and(owner_role.rolname = 'owner_objectstore')
           AND bool_and(EXISTS (
                SELECT 1
                  FROM unnest(procedure.proconfig) AS setting
                 WHERE setting LIKE 'search_path=%'
                   AND setting NOT LIKE '%public%'
                   AND setting NOT LIKE '%$user%'
           ))
          FROM pg_proc AS procedure
          JOIN pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
          JOIN pg_roles AS owner_role ON owner_role.oid = procedure.proowner
         WHERE namespace.nspname = 'objectstore'
           AND procedure.proname IN (
                'create_upload', 'complete_upload', 'claim_scan', 'complete_scan'
           )
    ),
    'storage lifecycle RPCs use one NOLOGIN owner and fixed empty search_path'
);

SELECT pg_temp.assert_true(
    has_function_privilege(
        'svc_control_api',
        'objectstore.create_upload(uuid,uuid,uuid,uuid,uuid,text,text,text,bigint,bytea)',
        'EXECUTE'
    )
    AND has_function_privilege(
        'svc_control_api',
        'objectstore.complete_upload(uuid,uuid,uuid,uuid,uuid,text,bigint,bytea)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'svc_ingest',
        'objectstore.create_upload(uuid,uuid,uuid,uuid,uuid,text,text,text,bigint,bytea)',
        'EXECUTE'
    )
    AND has_function_privilege(
        'svc_compliance', 'objectstore.claim_scan(text,integer,integer)', 'EXECUTE'
    )
    AND has_function_privilege(
        'svc_compliance',
        'objectstore.complete_scan(uuid,uuid,text,uuid,text,text,text,text,text,boolean,integer,integer)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'svc_control_api', 'objectstore.claim_scan(text,integer,integer)', 'EXECUTE'
    )
    AND NOT has_function_privilege(
        'service_role', 'objectstore.claim_scan(text,integer,integer)', 'EXECUTE'
    ),
    'control and compliance roles receive only their exact lifecycle RPCs'
);

SELECT pg_temp.assert_true(
    NOT has_table_privilege('svc_control_api', 'objectstore.objects', 'INSERT')
    AND NOT has_column_privilege('svc_control_api', 'objectstore.objects', 'state', 'UPDATE')
    AND NOT has_column_privilege('svc_ingest', 'objectstore.objects', 'state', 'UPDATE')
    AND NOT has_column_privilege('svc_ingest', 'objectstore.objects', 'scan_status', 'UPDATE')
    AND NOT has_table_privilege('svc_compliance', 'objectstore.scan_jobs', 'SELECT')
    AND NOT has_table_privilege('svc_compliance', 'objectstore.scan_jobs', 'UPDATE')
    AND NOT has_table_privilege('svc_compliance', 'objectstore.scan_results', 'INSERT')
    AND NOT has_table_privilege('service_role', 'objectstore.scan_jobs', 'SELECT'),
    'runtime roles cannot bypass lifecycle RPCs with direct table DML'
);

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.request_id', 'a3700000-0000-4000-8000-000000000001', true);
SELECT set_config('app.actor_id', '', true);
SET LOCAL ROLE svc_control_api;

SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM objectstore.create_upload(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '93000000-0000-4000-8000-00000000000a',
        'a3700000-0000-4000-8000-000000000001',
        'a3710000-0000-4000-8000-000000000001',
        'tenant-documents', 'documents', 'application/pdf', 16,
        decode(repeat('ab', 32), 'hex')
    )$$,
    '22023',
    'object metadata creation fails closed without actor context'
);
RESET ROLE;

SELECT set_config('app.actor_id', '93000000-0000-4000-8000-00000000000a', true);
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM objectstore.create_upload(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000b',
        '93000000-0000-4000-8000-00000000000a',
        'a3700000-0000-4000-8000-000000000001',
        'a3710000-0000-4000-8000-000000000001',
        'tenant-documents', 'documents', 'application/pdf', 16,
        decode(repeat('ab', 32), 'hex')
    )$$,
    '22023',
    'cross-tenant object metadata creation is rejected'
);

SELECT pg_temp.assert_true(
    (
        SELECT state = 'upload_pending' AND scan_status = 'pending'
               AND tenant_id = '40000000-0000-4000-8000-00000000000a'::uuid
               AND object_key =
                   '40000000-0000-4000-8000-00000000000a/documents/a3710000-0000-4000-8000-000000000001'
          FROM objectstore.create_upload(
            '30000000-0000-4000-8000-000000000001',
            '40000000-0000-4000-8000-00000000000a',
            '93000000-0000-4000-8000-00000000000a',
            'a3700000-0000-4000-8000-000000000001',
            'a3710000-0000-4000-8000-000000000001',
            'tenant-documents', 'documents', 'application/pdf', 16,
            decode(repeat('ab', 32), 'hex')
          )
    ),
    'valid upload metadata receives a server-derived canonical key'
);

SELECT pg_temp.assert_sqlstate(
    $$UPDATE objectstore.objects SET state = 'quarantined'
       WHERE id = 'a3710000-0000-4000-8000-000000000001'$$,
    '42501',
    'control API cannot bypass S3 verification with direct state update'
);

SELECT pg_temp.assert_true(
    (
        SELECT state = 'quarantined' AND scan_status = 'pending'
          FROM objectstore.complete_upload(
            '30000000-0000-4000-8000-000000000001',
            '40000000-0000-4000-8000-00000000000a',
            '93000000-0000-4000-8000-00000000000a',
            'a3700000-0000-4000-8000-000000000001',
            'a3710000-0000-4000-8000-000000000001',
            'application/pdf', 16, decode(repeat('ab', 32), 'hex')
          )
    ),
    'verified upload moves to quarantine and enqueues atomically'
);

SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM objectstore.complete_upload(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '93000000-0000-4000-8000-00000000000a',
        'a3700000-0000-4000-8000-000000000001',
        'a3710000-0000-4000-8000-000000000001',
        'application/pdf', 17, decode(repeat('ab', 32), 'hex')
    )$$,
    '55000',
    'duplicate or mismatched upload completion cannot create a second scan job'
);
RESET ROLE;

SELECT pg_temp.assert_true(
    (SELECT count(*) = 1 FROM objectstore.scan_jobs
      WHERE object_id = 'a3710000-0000-4000-8000-000000000001'),
    'exactly one scan job exists for the completed upload'
);

SELECT set_config('app.tenant_id', '', true);
SELECT set_config('app.actor_id', '93000000-0000-4000-8000-00000000000c', true);
SET LOCAL ROLE svc_compliance;
SELECT * FROM objectstore.claim_scan('storage-scan-test', 30, 5) \gset clean_

SELECT pg_temp.assert_true(
    :'clean_object_id'::uuid = 'a3710000-0000-4000-8000-000000000001'::uuid
    AND :'clean_tenant_id'::uuid = '40000000-0000-4000-8000-00000000000a'::uuid
    AND :'clean_attempt_count'::integer = 1,
    'deployment-scoped worker receives one leased canonical object'
);
SELECT pg_temp.assert_true(
    NOT EXISTS (SELECT 1 FROM objectstore.claim_scan('storage-scan-other', 30, 5)),
    'an active lease prevents duplicate concurrent scan claims'
);
RESET ROLE;

SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SET LOCAL ROLE svc_compliance;
SELECT pg_temp.assert_true(
    NOT objectstore.complete_scan(
        '40000000-0000-4000-8000-00000000000a',
        'a3710000-0000-4000-8000-000000000001',
        'storage-scan-test',
        'a3790000-0000-4000-8000-000000000009',
        'clean', 'clamav', '1.0', '2026-08-24', 'clean', false, 1, 5
    ),
    'a stale or forged lease token cannot commit scan evidence'
);
SELECT pg_temp.assert_true(
    objectstore.complete_scan(
        :'clean_tenant_id'::uuid, :'clean_object_id'::uuid,
        'storage-scan-test', :'clean_lease_token'::uuid,
        'clean', 'clamav', '1.0', '2026-08-24', 'clean', false, 1, 5
    ),
    'the active lease atomically commits a clean scan'
);
SELECT pg_temp.assert_true(
    NOT objectstore.complete_scan(
        :'clean_tenant_id'::uuid, :'clean_object_id'::uuid,
        'storage-scan-test', :'clean_lease_token'::uuid,
        'clean', 'clamav', '1.0', '2026-08-24', 'clean', false, 1, 5
    ),
    'a completed lease cannot append duplicate scan evidence'
);
RESET ROLE;

SELECT pg_temp.assert_true(
    (SELECT state = 'available' AND scan_status = 'clean'
       FROM objectstore.objects
      WHERE id = 'a3710000-0000-4000-8000-000000000001')
    AND (SELECT count(*) = 1 FROM objectstore.scan_results
          WHERE object_id = 'a3710000-0000-4000-8000-000000000001')
    AND (SELECT status = 'completed' AND lease_token IS NULL
           FROM objectstore.scan_jobs
          WHERE object_id = 'a3710000-0000-4000-8000-000000000001'),
    'scan result, object availability, and job completion commit together'
);

SELECT pg_temp.assert_true(
    EXISTS (
        SELECT 1 FROM audit.events
         WHERE target_type = 'object'
           AND target_id = 'a3710000-0000-4000-8000-000000000001'
           AND event_type = 'objectstore.scan_available'
           AND metadata = '{"state":"available","scan_status":"clean"}'::jsonb
    )
    AND NOT EXISTS (
        SELECT 1 FROM audit.events
         WHERE target_type = 'object'
           AND target_id = 'a3710000-0000-4000-8000-000000000001'
           AND (
                metadata::text LIKE '%object_key%'
                OR metadata::text LIKE '%signed%url%'
                OR metadata::text LIKE '%40000000-0000-4000-8000-00000000000a/%'
           )
    ),
    'lifecycle audit is append-only evidence without raw object key or URL'
);

SELECT pg_temp.assert_true(
    (SELECT count(*) = 1 FROM objectstore.scan_jobs
      WHERE object_id = 'a3710000-0000-4000-8000-000000000001')
    AND (SELECT count(*) = 1 FROM objectstore.scan_results
      WHERE object_id = 'a3710000-0000-4000-8000-000000000001'),
    'duplicate-safe job and result cardinality survive stale completion attacks'
);

ROLLBACK;
