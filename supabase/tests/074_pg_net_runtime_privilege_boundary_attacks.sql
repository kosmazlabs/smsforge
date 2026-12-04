\set ON_ERROR_STOP on
BEGIN;

CREATE FUNCTION pg_temp.assert_true(condition boolean, description text)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
  IF condition IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'assertion failed: %',description;
  END IF;
END;
$$;

CREATE FUNCTION pg_temp.assert_sqlstate(
  statement text,expected_state text,description text
) RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE actual_state text;
BEGIN
  BEGIN
    EXECUTE statement;
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS actual_state=RETURNED_SQLSTATE;
  END;
  IF actual_state IS DISTINCT FROM expected_state THEN
    RAISE EXCEPTION 'assertion failed: % (expected %, got %)',
      description,expected_state,pg_catalog.coalesce(actual_state,'no error');
  END IF;
END;
$$;

DO $grant_temp$
DECLARE temp_schema text;
BEGIN
  SELECT nspname INTO STRICT temp_schema
    FROM pg_catalog.pg_namespace
   WHERE oid=pg_catalog.pg_my_temp_schema();
  EXECUTE pg_catalog.format(
    'GRANT USAGE ON SCHEMA %I TO svc_standby_readiness',temp_schema
  );
  EXECUTE pg_catalog.format(
    'GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text), '||
      '%I.assert_sqlstate(text,text,text) TO svc_standby_readiness',
    temp_schema,temp_schema
  );
END
$grant_temp$;

SELECT pg_temp.assert_true(
  EXISTS(SELECT 1 FROM pg_catalog.pg_extension WHERE extname='pg_net'),
  'RLS fixture exercises a real pg_net installation'
);

DROP EXTENSION pg_net;
SELECT pg_temp.assert_true(
  NOT EXISTS(SELECT 1 FROM pg_catalog.pg_extension WHERE extname='pg_net')
  AND EXISTS(
    SELECT 1 FROM pg_catalog.pg_event_trigger
     WHERE evtname='issue_pg_net_access' AND evtenabled='O'
  )
  AND EXISTS(
    SELECT 1
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_namespace AS namespace
        ON namespace.oid=procedure.pronamespace
     WHERE namespace.nspname='extensions'
       AND procedure.proname='grant_pg_net_access'
       AND procedure.prosecdef
  ),
  '074 lifecycle hardener remains armed while pg_net is absent'
);

ALTER FUNCTION supabase_functions.http_request() OWNER TO postgres;
SELECT pg_temp.assert_sqlstate(
  'CREATE EXTENSION pg_net SCHEMA extensions',
  'P0001',
  'drifted webhook wrapper makes a late pg_net install fail closed'
);
SELECT pg_temp.assert_true(
  NOT EXISTS(SELECT 1 FROM pg_catalog.pg_extension WHERE extname='pg_net'),
  'rejected drifted lifecycle install leaves pg_net absent'
);
ALTER FUNCTION supabase_functions.http_request()
  OWNER TO supabase_functions_admin;

CREATE EXTENSION pg_net SCHEMA extensions;
SELECT pg_temp.assert_true(
  EXISTS(SELECT 1 FROM pg_catalog.pg_extension WHERE extname='pg_net')
  AND NOT EXISTS(
    SELECT 1
      FROM pg_catalog.pg_namespace AS namespace,
           LATERAL pg_catalog.aclexplode(
             coalesce(
               namespace.nspacl,
               pg_catalog.acldefault('n',namespace.nspowner)
             )
           ) AS acl
     WHERE namespace.nspname='net'
       AND acl.grantee=0
       AND acl.privilege_type='USAGE'
  )
  AND NOT pg_catalog.has_schema_privilege(
    'svc_standby_readiness','net','USAGE'
  )
  AND pg_catalog.has_schema_privilege(
    'supabase_functions_admin','net','USAGE'
  ),
  'late reviewed pg_net install is hardened atomically at ddl_command_end'
);

SELECT pg_temp.assert_true(
  NOT pg_catalog.has_schema_privilege(
    'svc_standby_readiness','net','USAGE'
  )
  AND NOT pg_catalog.has_function_privilege(
    'svc_standby_readiness',
    'net.http_get(text,jsonb,jsonb,integer)','EXECUTE'
  )
  AND NOT pg_catalog.has_function_privilege(
    'svc_standby_readiness',
    'net.http_post(text,jsonb,jsonb,jsonb,integer)','EXECUTE'
  )
  AND NOT pg_catalog.has_function_privilege(
    'svc_standby_readiness',
    'net.http_delete(text,jsonb,jsonb,integer,jsonb)','EXECUTE'
  )
  AND NOT pg_catalog.has_table_privilege(
    'svc_standby_readiness','net.http_request_queue','SELECT,INSERT,UPDATE,DELETE'
  )
  AND NOT pg_catalog.has_table_privilege(
    'svc_standby_readiness','net._http_response','SELECT,INSERT,UPDATE,DELETE'
  )
  AND NOT pg_catalog.has_sequence_privilege(
    'svc_standby_readiness','net.http_request_queue_id_seq','USAGE,SELECT,UPDATE'
  ),
  'standby has no pg_net schema, HTTP, queue, response or sequence authority'
);

SELECT pg_temp.assert_true(
  NOT EXISTS(
    SELECT 1
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_namespace AS namespace
        ON namespace.oid=procedure.pronamespace
     WHERE namespace.nspname !~ '^pg_'
       AND namespace.nspname<>'information_schema'
       AND procedure.oid<>
           'platform.runtime_integrity()'::pg_catalog.regprocedure::oid
       AND pg_catalog.has_schema_privilege(
             'svc_standby_readiness',namespace.oid,'USAGE'
           )
       AND pg_catalog.has_function_privilege(
             'svc_standby_readiness',procedure.oid,'EXECUTE'
           )
  ),
  'runtime integrity is the only callable non-system function'
);

SELECT pg_temp.assert_true(
  NOT EXISTS(
    SELECT 1
      FROM pg_catalog.pg_class AS relation
      JOIN pg_catalog.pg_namespace AS namespace
        ON namespace.oid=relation.relnamespace
     WHERE namespace.nspname !~ '^pg_'
       AND namespace.nspname<>'information_schema'
       AND pg_catalog.has_schema_privilege(
             'svc_standby_readiness',namespace.oid,'USAGE'
           )
       AND CASE
         WHEN relation.relkind IN('r','p','v','m','f') THEN
           pg_catalog.has_table_privilege(
             'svc_standby_readiness',relation.oid,
             'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
           )
         WHEN relation.relkind='S' THEN
           pg_catalog.has_sequence_privilege(
             'svc_standby_readiness',relation.oid,'USAGE,SELECT,UPDATE'
           )
         ELSE false
       END
  ),
  'standby has no accessible non-system data object'
);

SELECT pg_temp.assert_true(
  pg_catalog.has_schema_privilege(
    'supabase_functions_admin','net','USAGE'
  )
  AND pg_catalog.has_function_privilege(
    'supabase_functions_admin',
    'net.http_get(text,jsonb,jsonb,integer)','EXECUTE'
  )
  AND pg_catalog.has_function_privilege(
    'supabase_functions_admin',
    'net.http_post(text,jsonb,jsonb,jsonb,integer)','EXECUTE'
  )
  AND NOT EXISTS(
    SELECT role_name
      FROM pg_catalog.unnest(
        ARRAY['anon','authenticated','service_role']::text[]
      ) AS role_name
     WHERE pg_catalog.has_schema_privilege(role_name,'net','USAGE')
        OR pg_catalog.has_function_privilege(
             role_name,'net.http_get(text,jsonb,jsonb,integer)','EXECUTE'
           )
        OR NOT pg_catalog.has_schema_privilege(
             role_name,'supabase_functions','USAGE'
           )
        OR NOT pg_catalog.has_function_privilege(
             role_name,'supabase_functions.http_request()','EXECUTE'
           )
  ),
  'Supabase webhook wrapper works without direct client pg_net authority'
);

CREATE TEMPORARY TABLE pg_net_queue_before AS
SELECT pg_catalog.count(*) AS row_count FROM net.http_request_queue;

SET LOCAL ROLE svc_standby_readiness;
SELECT pg_temp.assert_true(
  (SELECT pg_catalog.count(*)=1 FROM platform.runtime_integrity()),
  'standby still receives one bounded runtime integrity row'
);
SELECT pg_temp.assert_sqlstate(
  $$SELECT net.http_delete(
       'http://169.254.169.254/latest/meta-data/'::text,
       '{}'::jsonb,'{}'::jsonb,1000,'{}'::jsonb
     )$$,
  '42501',
  'standby cannot enqueue an HTTP SSRF request'
);
SELECT pg_temp.assert_sqlstate(
  'SELECT * FROM net.http_request_queue',
  '42501',
  'standby cannot inspect or mutate the pg_net request queue'
);
SELECT pg_temp.assert_sqlstate(
  $$SELECT pg_catalog.nextval('net.http_request_queue_id_seq')$$,
  '42501',
  'standby cannot allocate a pg_net request identifier'
);
SELECT pg_temp.assert_sqlstate(
  'SELECT net.worker_restart()',
  '42501',
  'standby cannot invoke an internal pg_net effect RPC'
);
RESET ROLE;

SELECT pg_temp.assert_true(
  (SELECT row_count FROM pg_net_queue_before)=
  (SELECT pg_catalog.count(*) FROM net.http_request_queue),
  'rejected standby SSRF attempt produced no queue effect'
);

ROLLBACK;
