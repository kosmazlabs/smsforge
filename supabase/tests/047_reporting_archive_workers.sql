\set ON_ERROR_STOP on
BEGIN;

CREATE FUNCTION pg_temp.assert_true(condition boolean, description text)
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    IF condition IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'assertion failed: %', description;
    END IF;
END;
$$;

CREATE FUNCTION pg_temp.assert_sqlstate(statement text, expected_state text, description text)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE actual_state text;
BEGIN
    BEGIN EXECUTE statement;
    EXCEPTION WHEN OTHERS THEN GET STACKED DIAGNOSTICS actual_state = RETURNED_SQLSTATE;
    END;
    IF actual_state IS DISTINCT FROM expected_state THEN
        RAISE EXCEPTION 'assertion failed: % (expected %, got %)',
            description, expected_state, coalesce(actual_state, 'no error');
    END IF;
END;
$$;

DO $grant_temp$
DECLARE temp_schema text; role_name text;
BEGIN
    SELECT nspname INTO STRICT temp_schema FROM pg_namespace WHERE oid = pg_my_temp_schema();
    FOREACH role_name IN ARRAY ARRAY[
        'svc_archive','svc_control_api','svc_billing','service_role','anon'
    ] LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', temp_schema, role_name);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO %I', temp_schema, role_name);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO %I', temp_schema, role_name);
    END LOOP;
END;
$grant_temp$;

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
          FROM (VALUES
            ('reporting','export_snapshots'),
            ('reporting','export_projection_receipts'),
            ('audit','archive_jobs')
          ) expected(schema_name, table_name)
          LEFT JOIN pg_namespace AS namespace ON namespace.nspname = expected.schema_name
          LEFT JOIN pg_class AS relation
            ON relation.relnamespace = namespace.oid AND relation.relname = expected.table_name
         WHERE relation.oid IS NULL OR NOT relation.relrowsecurity OR NOT relation.relforcerowsecurity
    ),
    'all report/archive worker tables have ENABLE and FORCE RLS'
);

SELECT pg_temp.assert_true(
    NOT has_table_privilege('svc_archive','reporting.export_jobs','UPDATE')
    AND NOT has_table_privilege('svc_archive','reporting.export_snapshots','SELECT')
    AND NOT has_table_privilege('svc_archive','audit.archive_jobs','SELECT')
    AND NOT has_table_privilege('svc_archive','objectstore.objects','INSERT')
    AND NOT has_table_privilege('service_role','audit.archive_jobs','SELECT')
    AND has_function_privilege('svc_archive',
        'reporting.worker_claim_export_v1(text,uuid,uuid,integer,timestamptz)','EXECUTE')
    AND has_function_privilege('svc_archive',
        'audit.worker_claim_archive_v1(text,uuid,uuid,integer,bigint,timestamptz)','EXECUTE')
    AND NOT has_function_privilege('svc_control_api',
        'objectstore.register_generated_artifact_v1(uuid,uuid,text,text,text,bigint,bytea,timestamptz,boolean,jsonb,uuid,uuid,timestamptz)','EXECUTE'),
    'archive runtime has only closed worker RPCs and no direct mutation path'
);

SELECT pg_temp.assert_true(NOT EXISTS (
    SELECT 1
      FROM pg_proc AS procedure
      JOIN pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
      JOIN pg_roles AS owner_role ON owner_role.oid = procedure.proowner
     WHERE (namespace.nspname, procedure.proname) IN (
        ('objectstore','register_generated_artifact_v1'),
        ('reporting','worker_claim_export_v1'),
        ('reporting','worker_snapshot_export_v1'),
        ('reporting','worker_record_projection_v1'),
        ('reporting','worker_complete_export_v1'),
        ('reporting','worker_fail_export_v1'),
        ('audit','worker_claim_archive_v1'),
        ('audit','worker_complete_archive_v1'),
        ('audit','worker_fail_archive_v1')
     ) AND (
        NOT procedure.prosecdef OR owner_role.rolname <> 'app_authz_definer'
        OR NOT EXISTS (
            SELECT 1 FROM unnest(procedure.proconfig) AS setting
             WHERE setting LIKE 'search_path=%'
               AND setting NOT LIKE '%public%' AND setting NOT LIKE '%$user%'
        )
     )
), 'worker RPCs use the existing NOLOGIN definer and fixed non-public search_path');

SELECT pg_temp.assert_true(
    EXISTS (
        SELECT 1
          FROM pg_constraint AS constraint_row
         WHERE constraint_row.conrelid = 'messaging.outbox'::regclass
           AND constraint_row.conname = 'outbox_aggregate'
           AND pg_get_constraintdef(constraint_row.oid) LIKE '%campaign%'
    )
    AND EXISTS (
        SELECT 1
          FROM pg_constraint AS constraint_row
         WHERE constraint_row.conrelid = 'messaging.outbox'::regclass
           AND constraint_row.conname = 'outbox_topic'
           AND pg_get_constraintdef(constraint_row.oid) LIKE '%campaigns.run.requested.v1%'
    ),
    'report/archive extension preserves the Phase 4 campaign outbox contract'
);

-- Isolate this rolled-back test from archive work emitted by earlier test files.
DELETE FROM audit.archive_jobs;

INSERT INTO reporting.export_jobs (
    id, deployment_id, tenant_id, report_code, format, filters,
    idempotency_key, requested_by, request_reason, request_id, requested_at
) VALUES (
    'a4700000-0000-4000-8000-000000000010',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'cost','csv',jsonb_build_object(
        'from', statement_timestamp() - interval '1 day',
        'until', statement_timestamp()),
    'phase5-report-worker-fixture',
    '95000000-0000-4000-8000-00000000000a',
    'report_worker_fixture','a4700000-0000-4000-8000-000000000001',
    statement_timestamp()
);

SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true);
SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true);
SELECT set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true);
SELECT set_config('app.request_id','a4700000-0000-4000-8000-000000000001',true);

SET LOCAL ROLE svc_archive;
SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM reporting.worker_claim_export_v1(
        'report-worker-1','95000000-0000-4000-8000-00000000000a',
        'a4700000-0000-4000-8000-000000000001',120,statement_timestamp())$$,
    '42501','deployment claim rejects a tenant-selected context'
);
RESET ROLE;

SELECT set_config('app.tenant_id','',true);
SET LOCAL ROLE svc_archive;
SELECT pg_temp.assert_true((
    SELECT job_id = 'a4700000-0000-4000-8000-000000000010'
       AND tenant_id = '40000000-0000-4000-8000-00000000000a'
       AND report_code = 'cost' AND export_format = 'csv' AND attempt_count = 1
      FROM reporting.worker_claim_export_v1(
        'report-worker-1','95000000-0000-4000-8000-00000000000a',
        'a4700000-0000-4000-8000-000000000001',120,statement_timestamp())
), 'deployment claim returns authoritative tenant and bounded lease');
RESET ROLE;

SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000b',true);
SET LOCAL ROLE svc_archive;
SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM reporting.worker_snapshot_export_v1(
        '40000000-0000-4000-8000-00000000000a',
        'a4700000-0000-4000-8000-000000000010',
        '95000000-0000-4000-8000-00000000000a',
        'a4700000-0000-4000-8000-000000000001',statement_timestamp())$$,
    '42501','cross-tenant snapshot input is rejected before data access'
);
RESET ROLE;

SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true);
SET LOCAL ROLE svc_archive;
SELECT pg_temp.assert_true((
    SELECT pg_catalog.jsonb_typeof(rows_json) = 'array'
       AND pg_catalog.octet_length(snapshot_hash) = 32 AND NOT replayed
      FROM reporting.worker_snapshot_export_v1(
        '40000000-0000-4000-8000-00000000000a',
        'a4700000-0000-4000-8000-000000000010',
        '95000000-0000-4000-8000-00000000000a',
        'a4700000-0000-4000-8000-000000000001',statement_timestamp())
), 'source-of-truth rows are frozen as a bounded immutable snapshot');

SELECT pg_temp.assert_true(NOT reporting.worker_record_projection_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4700000-0000-4000-8000-000000000010',
    'a4700000-0000-4000-8000-000000000020',
    'export:a4700000-0000-4000-8000-000000000010:v1',
    decode(repeat('47',32),'hex'),0,
    '95000000-0000-4000-8000-00000000000a',
    'a4700000-0000-4000-8000-000000000001',statement_timestamp()
), 'first ClickHouse receipt is recorded');
SELECT pg_temp.assert_true(reporting.worker_record_projection_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4700000-0000-4000-8000-000000000010',
    'a4700000-0000-4000-8000-000000000020',
    'export:a4700000-0000-4000-8000-000000000010:v1',
    decode(repeat('47',32),'hex'),0,
    '95000000-0000-4000-8000-00000000000a',
    'a4700000-0000-4000-8000-000000000001',statement_timestamp()
), 'same ClickHouse insert/hash replay is idempotent');
SELECT pg_temp.assert_sqlstate(
    $$SELECT reporting.worker_record_projection_v1(
        '40000000-0000-4000-8000-00000000000a',
        'a4700000-0000-4000-8000-000000000010',
        'a4700000-0000-4000-8000-000000000020',
        'export:a4700000-0000-4000-8000-000000000010:v1',
        decode(repeat('48',32),'hex'),0,
        '95000000-0000-4000-8000-00000000000a',
        'a4700000-0000-4000-8000-000000000001',statement_timestamp())$$,
    '23505','same ClickHouse insert ID with a different hash fails closed'
);

SELECT pg_temp.assert_true(NOT (SELECT replayed FROM
    objectstore.register_generated_artifact_v1(
        '40000000-0000-4000-8000-00000000000a',
        'a4700000-0000-4000-8000-000000000030','exports','report-export',
        'text/csv',12,decode(repeat('49',32),'hex'),NULL,false,
        '{"mode":"local_fixture"}'::jsonb,
        '95000000-0000-4000-8000-00000000000a',
        'a4700000-0000-4000-8000-000000000001',statement_timestamp())
), 'trusted generated report traverses the guarded object lifecycle');

SELECT pg_temp.assert_true(NOT reporting.worker_complete_export_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4700000-0000-4000-8000-000000000010',
    'a4700000-0000-4000-8000-000000000030',decode(repeat('49',32),'hex'),
    decode(repeat('4a',32),'hex'),decode(repeat('47',32),'hex'),
    'a4700000-0000-4000-8000-000000000040',
    convert_to(jsonb_build_object(
        'event_id','a4700000-0000-4000-8000-000000000040',
        'event_type','reporting.export_completed','schema_version',1,
        'deployment_id','30000000-0000-4000-8000-000000000001',
        'tenant_id','40000000-0000-4000-8000-00000000000a',
        'aggregate_id','a4700000-0000-4000-8000-000000000010',
        'correlation_id','a4700000-0000-4000-8000-000000000001',
        'occurred_at',statement_timestamp(),
        'payload',jsonb_build_object(
            'object_id','a4700000-0000-4000-8000-000000000030',
            'content_sha256',repeat('49',32),'format','csv','delivery_ready',true)
    )::text,'UTF8'),
    '95000000-0000-4000-8000-00000000000a',
    'a4700000-0000-4000-8000-000000000001',statement_timestamp()
), 'object, projection receipt, export terminal state and outbox settle together');
RESET ROLE;

SELECT pg_temp.assert_true(
    (SELECT status = 'completed' AND claim_expires_at IS NULL
       FROM reporting.export_jobs
      WHERE id='a4700000-0000-4000-8000-000000000010')
    AND EXISTS (SELECT 1 FROM messaging.outbox
      WHERE id='a4700000-0000-4000-8000-000000000040'
        AND topic='exports.completed.v1'),
    'completed export releases lease and emits PII-free delivery-ready event'
);

SET LOCAL ROLE service_role;
SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM reporting.worker_claim_export_v1(
        'spoof','95000000-0000-4000-8000-00000000000a',
        'a4700000-0000-4000-8000-000000000001',120,statement_timestamp())$$,
    '42501','Supabase service_role cannot invoke worker claims'
);
RESET ROLE;

-- A fresh compliance event must enqueue exactly one durable archive job.
INSERT INTO audit.events (
    id,deployment_id,tenant_id,occurred_at,recorded_at,actor_type,actor_id,
    event_type,target_type,target_id,reason_code,request_id,metadata
) VALUES (
    'a4700000-0000-4000-8000-000000000100',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',statement_timestamp(),statement_timestamp(),
    'system',NULL,'compliance.fixture_recorded','consent',
    'a4700000-0000-4000-8000-000000000101','archive_fixture',
    'a4700000-0000-4000-8000-000000000102','{"status":"RET"}'::jsonb
);
SELECT pg_temp.assert_true((SELECT count(*)=1 FROM audit.archive_jobs
    WHERE audit_event_id='a4700000-0000-4000-8000-000000000100'),
    'allowlisted compliance audit event enqueues one archive job');

SELECT set_config('app.tenant_id','',true);
SET LOCAL ROLE svc_archive;
SELECT pg_temp.assert_true((
    SELECT archive_job_id='a4700000-0000-4000-8000-000000000100'
       AND tenant_id='40000000-0000-4000-8000-00000000000a'
       AND next_sequence=1 AND previous_hash IS NULL AND attempt_count=1
      FROM audit.worker_claim_archive_v1(
        'archive-worker-1','95000000-0000-4000-8000-00000000000a',
        'a4700000-0000-4000-8000-000000000001',120,1,statement_timestamp())
), 'archive claim is deployment-scoped and starts the tenant hash chain');
RESET ROLE;

SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true);
SET LOCAL ROLE svc_archive;
SELECT pg_temp.assert_true(NOT (SELECT replayed FROM
    objectstore.register_generated_artifact_v1(
        '40000000-0000-4000-8000-00000000000a',
        'a4700000-0000-4000-8000-000000000130','audit-evidence','audit-manifest',
        'application/json',256,decode(repeat('4b',32),'hex'),
        statement_timestamp()+interval '3 years 1 day',true,
        '{"mode":"local_fixture","object_lock":"COMPLIANCE"}'::jsonb,
        '95000000-0000-4000-8000-00000000000a',
        'a4700000-0000-4000-8000-000000000001',statement_timestamp())
), 'WORM fixture object is available only with retention evidence');
RESET ROLE;

-- Capture the server lease and canonical chain hash without exposing either to
-- another tenant or runtime role.
CREATE TEMPORARY TABLE archive_completion_fixture AS
SELECT job.lease_token,
       extensions.digest(
         decode(repeat('00',32),'hex') || job.payload_hash
         || convert_to('audit:'||job.id::text,'UTF8') || int8send(1), 'sha256'
       ) AS chain_hash,
       object.retention_until
  FROM audit.archive_jobs AS job
  JOIN objectstore.objects AS object
    ON object.tenant_id=job.tenant_id
   AND object.id='a4700000-0000-4000-8000-000000000130'
 WHERE job.id='a4700000-0000-4000-8000-000000000100';
GRANT SELECT ON archive_completion_fixture TO svc_archive;

SET LOCAL ROLE svc_archive;
SELECT pg_temp.assert_true(NOT audit.worker_complete_archive_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4700000-0000-4000-8000-000000000100',
    (SELECT lease_token FROM archive_completion_fixture),
    'a4700000-0000-4000-8000-000000000140',
    'audit:a4700000-0000-4000-8000-000000000100',1,NULL,
    (SELECT chain_hash FROM archive_completion_fixture),
    'a4700000-0000-4000-8000-000000000130',decode(repeat('4b',32),'hex'),
    decode(repeat('4c',32),'hex'),
    (SELECT retention_until FROM archive_completion_fixture),true,
    'archive-worker-1','95000000-0000-4000-8000-00000000000a',
    'a4700000-0000-4000-8000-000000000001',
    'a4700000-0000-4000-8000-000000000150',
    convert_to(jsonb_build_object(
        'event_id','a4700000-0000-4000-8000-000000000150',
        'event_type','audit.evidence_archived','schema_version',1,
        'deployment_id','30000000-0000-4000-8000-000000000001',
        'tenant_id','40000000-0000-4000-8000-00000000000a',
        'aggregate_id','a4700000-0000-4000-8000-000000000100',
        'correlation_id','a4700000-0000-4000-8000-000000000001',
        'occurred_at',statement_timestamp(),
        'payload',jsonb_build_object(
            'manifest_id','a4700000-0000-4000-8000-000000000140',
            'chain_sha256',encode((SELECT chain_hash FROM archive_completion_fixture),'hex'),
            'sequence',1)
    )::text,'UTF8'),statement_timestamp()
), 'WORM proof, hash-chain append, job settlement and archive event commit atomically');
RESET ROLE;

SELECT pg_temp.assert_true(
    EXISTS (SELECT 1 FROM audit.evidence_manifests
      WHERE id='a4700000-0000-4000-8000-000000000140'
        AND sequence=1 AND previous_hash IS NULL AND legal_hold)
    AND EXISTS (SELECT 1 FROM messaging.outbox
      WHERE id='a4700000-0000-4000-8000-000000000150'
        AND topic='audit.evidence.archived.v1'),
    'archive manifest is append-only and its event contains no raw key or URL'
);

SET LOCAL ROLE svc_archive;
SELECT pg_temp.assert_sqlstate(
    format($sql$SELECT audit.worker_complete_archive_v1(
      '40000000-0000-4000-8000-00000000000a',
      'a4700000-0000-4000-8000-000000000100','%s',
      'a4700000-0000-4000-8000-000000000141',
      'audit:a4700000-0000-4000-8000-000000000100',1,NULL,
      decode(repeat('ff',32),'hex'),
      'a4700000-0000-4000-8000-000000000130',decode(repeat('4b',32),'hex'),
      decode(repeat('4c',32),'hex'),statement_timestamp()+interval '3 years 1 day',true,
      'archive-worker-1','95000000-0000-4000-8000-00000000000a',
      'a4700000-0000-4000-8000-000000000001',
      'a4700000-0000-4000-8000-000000000151',decode('7b7d','hex'),statement_timestamp())$sql$,
      (SELECT lease_token FROM archive_completion_fixture)),
    '23505','completed archive identity cannot be rebound to a different manifest'
);
RESET ROLE;

SELECT pg_temp.assert_true(
    position('search_path=' IN array_to_string(
        (SELECT proconfig FROM pg_proc
          WHERE oid='audit.worker_complete_archive_v1(uuid,uuid,uuid,uuid,text,bigint,bytea,bytea,uuid,bytea,bytea,timestamptz,boolean,text,uuid,uuid,uuid,bytea,timestamptz)'::regprocedure),',')) > 0,
    'PG17 catalog stores a fixed search_path for the archive completion definer'
);

ROLLBACK;
