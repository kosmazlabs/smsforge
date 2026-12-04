BEGIN;

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

DO $report_export_replay_preflight$
DECLARE
    target_function pg_catalog.regprocedure := pg_catalog.to_regprocedure(
        'reporting.control_enqueue_export(uuid,uuid,uuid,uuid,uuid,text,text,jsonb,text,text,timestamptz)'
    );
    target_table pg_catalog.regclass := pg_catalog.to_regclass('reporting.export_jobs');
    function_contract_matches boolean;
    table_contract_matches boolean;
BEGIN
    IF target_function IS NULL OR target_table IS NULL THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'report export replay contract preflight failed';
    END IF;

    SELECT procedure.prokind = 'f'
       AND procedure.prorettype = 'pg_catalog.jsonb'::pg_catalog.regtype
       AND procedure.provolatile = 'v'
       AND procedure.prosecdef
       AND owner_role.rolname = 'app_authz_definer'
       AND EXISTS (
            SELECT 1
              FROM pg_catalog.unnest(procedure.proconfig) AS setting
             WHERE setting LIKE 'search_path=%'
               AND setting NOT LIKE '%public%'
               AND setting NOT LIKE '%$user%'
       )
       AND pg_catalog.strpos(
            procedure.prosrc,
            'FROM reporting.export_enqueue('
       ) > 0
       AND pg_catalog.strpos(
            procedure.prosrc,
            '''requested_at'',p_at'
       ) > 0
       AND pg_catalog.has_function_privilege(
            'svc_control_api', target_function, 'EXECUTE'
       )
       AND NOT pg_catalog.has_function_privilege(
            'anon', target_function, 'EXECUTE'
       )
       AND NOT pg_catalog.has_function_privilege(
            'authenticated', target_function, 'EXECUTE'
       )
       AND NOT pg_catalog.has_function_privilege(
            'service_role', target_function, 'EXECUTE'
       )
      INTO function_contract_matches
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_roles AS owner_role
        ON owner_role.oid = procedure.proowner
     WHERE procedure.oid = target_function;

    SELECT pg_catalog.count(*) = 4
       AND pg_catalog.bool_and(attribute.attnotnull)
       AND pg_catalog.bool_and(
            attribute.atttypid = CASE attribute.attname
                WHEN 'requested_at' THEN 'pg_catalog.timestamptz'::pg_catalog.regtype
                ELSE 'pg_catalog.uuid'::pg_catalog.regtype
            END
       )
      INTO table_contract_matches
      FROM pg_catalog.pg_attribute AS attribute
     WHERE attribute.attrelid = target_table
       AND attribute.attnum > 0
       AND NOT attribute.attisdropped
       AND attribute.attname IN ('id', 'deployment_id', 'tenant_id', 'requested_at');

    IF function_contract_matches IS DISTINCT FROM true
       OR table_contract_matches IS DISTINCT FROM true THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'report export replay contract preflight failed';
    END IF;
END;
$report_export_replay_preflight$;

CREATE OR REPLACE FUNCTION reporting.control_enqueue_export(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_export_id uuid,p_report_code text,p_format text,p_filters jsonb,
    p_idempotency_key text,p_reason text,p_at timestamptz
)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE
  result record;
  durable_requested_at timestamptz;
BEGIN
  PERFORM private.require_phase5_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
  IF NOT billing.control_actor_has_permission(p_tenant_id,p_actor_id,'reports.export')
     OR p_export_id IS NULL OR p_report_code NOT IN ('delivery','latency','cost','compliance')
     OR p_format NOT IN ('csv','xlsx','pdf','parquet')
     OR p_filters IS NULL OR pg_catalog.jsonb_typeof(p_filters)<>'object'
     OR pg_catalog.octet_length(p_filters::text)>16384
     OR p_idempotency_key IS NULL OR char_length(p_idempotency_key) NOT BETWEEN 1 AND 120
     OR p_idempotency_key<>btrim(p_idempotency_key) OR p_idempotency_key~'[[:cntrl:]]'
     OR p_reason!~'^[a-z][a-z0-9_]{1,62}$' THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='invalid or unauthorized export command';
  END IF;
  SELECT * INTO result FROM reporting.export_enqueue(
    p_tenant_id,p_export_id,p_report_code,p_format,p_filters,p_idempotency_key,
    p_actor_id,p_reason,p_at
  );
  SELECT export.requested_at
    INTO STRICT durable_requested_at
    FROM reporting.export_jobs AS export
   WHERE export.deployment_id=p_deployment_id
     AND export.tenant_id=p_tenant_id
     AND export.id=result.result_job_id;
  RETURN pg_catalog.jsonb_build_object(
    'id',result.result_job_id,'report_code',p_report_code,'format',p_format,
    'status',result.status,'requested_at',durable_requested_at,'replayed',result.replayed
  );
END;
$function$;

DO $report_export_replay_postcondition$
DECLARE
    target_function pg_catalog.regprocedure := pg_catalog.to_regprocedure(
        'reporting.control_enqueue_export(uuid,uuid,uuid,uuid,uuid,text,text,jsonb,text,text,timestamptz)'
    );
    function_contract_matches boolean;
BEGIN
    IF target_function IS NULL THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'report export replay contract postcondition failed';
    END IF;

    SELECT procedure.prokind = 'f'
       AND procedure.prorettype = 'pg_catalog.jsonb'::pg_catalog.regtype
       AND procedure.provolatile = 'v'
       AND procedure.prosecdef
       AND owner_role.rolname = 'app_authz_definer'
       AND EXISTS (
            SELECT 1
              FROM pg_catalog.unnest(procedure.proconfig) AS setting
             WHERE setting LIKE 'search_path=%'
               AND setting NOT LIKE '%public%'
               AND setting NOT LIKE '%$user%'
       )
       AND pg_catalog.strpos(
            procedure.prosrc,
            '''requested_at'',durable_requested_at'
       ) > 0
       AND pg_catalog.strpos(
            procedure.prosrc,
            'export.requested_at'
       ) > 0
       AND pg_catalog.strpos(
            procedure.prosrc,
            '''requested_at'',p_at'
       ) = 0
       AND pg_catalog.has_function_privilege(
            'svc_control_api', target_function, 'EXECUTE'
       )
       AND NOT pg_catalog.has_function_privilege(
            'anon', target_function, 'EXECUTE'
       )
       AND NOT pg_catalog.has_function_privilege(
            'authenticated', target_function, 'EXECUTE'
       )
       AND NOT pg_catalog.has_function_privilege(
            'service_role', target_function, 'EXECUTE'
       )
      INTO function_contract_matches
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_roles AS owner_role
        ON owner_role.oid = procedure.proowner
     WHERE procedure.oid = target_function;

    IF function_contract_matches IS DISTINCT FROM true THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'report export replay contract postcondition failed';
    END IF;
END;
$report_export_replay_postcondition$;

COMMIT;
