BEGIN;

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

DO $preflight$
DECLARE
  extension_present boolean;
  net_present boolean;
BEGIN
  IF pg_catalog.to_regclass(
       'supabase_migrations.sms_project_migrations'
     ) IS NULL
     OR pg_catalog.to_regrole('svc_standby_readiness') IS NULL
     OR pg_catalog.to_regprocedure(
          'platform.runtime_integrity()'
        ) IS NULL THEN
    RAISE EXCEPTION '074 requires the exact migration 073 schema';
  END IF;

  IF (SELECT pg_catalog.max(version)
        FROM supabase_migrations.sms_project_migrations)
       IS DISTINCT FROM '20260824007300'
     OR NOT EXISTS (
       SELECT 1
         FROM supabase_migrations.sms_project_migrations
        WHERE version='20260824007300'
          AND migration_name=
            '20260824007300_warm_standby_readiness_role.sql'
          AND checksum=
            '33fbf5b246bccf1a517f036e7291b6366fc5ce0384b5be1f8b54e17f1b415cea'
     ) THEN
    RAISE EXCEPTION '074 requires exact migration 073 predecessor';
  END IF;

  IF NOT EXISTS (
    SELECT 1
      FROM pg_catalog.pg_roles
     WHERE rolname=session_user AND (rolsuper OR rolbypassrls)
  ) THEN
    RAISE EXCEPTION '074 privilege changes require elevated migration session_user';
  END IF;

  SELECT pg_catalog.to_regnamespace('net') IS NOT NULL,
         EXISTS(
           SELECT 1 FROM pg_catalog.pg_extension WHERE extname='pg_net'
         )
    INTO net_present,extension_present;
  IF net_present IS DISTINCT FROM extension_present THEN
    RAISE EXCEPTION '074 refuses a partial pg_net installation';
  END IF;
  IF NOT extension_present THEN
    RETURN;
  END IF;

  IF NOT EXISTS (
    SELECT 1
      FROM pg_catalog.pg_extension AS extension
      JOIN pg_catalog.pg_namespace AS namespace
        ON namespace.oid=extension.extnamespace
     WHERE extension.extname='pg_net'
       AND namespace.nspname='extensions'
  )
     OR pg_catalog.to_regprocedure(
          'net.http_get(text,jsonb,jsonb,integer)'
        ) IS NULL
     OR pg_catalog.to_regprocedure(
          'net.http_post(text,jsonb,jsonb,jsonb,integer)'
        ) IS NULL
     OR pg_catalog.to_regclass('net.http_request_queue') IS NULL
     OR pg_catalog.to_regclass('net._http_response') IS NULL
     OR pg_catalog.to_regclass('net.http_request_queue_id_seq') IS NULL
     OR EXISTS (
       SELECT required.name
         FROM (VALUES
           ('supabase_admin'),('supabase_functions_admin'),('postgres'),
           ('anon'),('authenticated'),('service_role')
         ) AS required(name)
        WHERE pg_catalog.to_regrole(required.name) IS NULL
     ) THEN
    RAISE EXCEPTION '074 refuses an unreviewed pg_net installation';
  END IF;

  IF pg_catalog.to_regprocedure(
       'supabase_functions.http_request()'
     ) IS NOT NULL
     AND NOT EXISTS (
       SELECT 1
         FROM pg_catalog.pg_proc AS procedure
         JOIN pg_catalog.pg_roles AS owner_role
           ON owner_role.oid=procedure.proowner
        WHERE procedure.oid=
              'supabase_functions.http_request()'::pg_catalog.regprocedure
          AND owner_role.rolname='supabase_functions_admin'
          AND procedure.prosecdef
          AND procedure.proconfig=
              ARRAY['search_path=supabase_functions']::text[]
     ) THEN
    RAISE EXCEPTION '074 refuses a drifted Supabase webhook wrapper';
  END IF;
END
$preflight$;

DO $harden$
DECLARE
  extension_present boolean;
  wrapper_present boolean;
BEGIN
  SELECT EXISTS(
           SELECT 1 FROM pg_catalog.pg_extension WHERE extname='pg_net'
         ),
         pg_catalog.to_regprocedure(
           'supabase_functions.http_request()'
         ) IS NOT NULL
    INTO extension_present,wrapper_present;
  IF extension_present THEN
    REVOKE ALL ON SCHEMA net
  FROM PUBLIC,postgres,anon,authenticated,service_role,
       supabase_functions_admin;
  REVOKE ALL ON ALL TABLES IN SCHEMA net
  FROM PUBLIC,postgres,anon,authenticated,service_role,
       supabase_functions_admin;
  REVOKE ALL ON ALL SEQUENCES IN SCHEMA net
  FROM PUBLIC,postgres,anon,authenticated,service_role,
       supabase_functions_admin;
  REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA net
  FROM PUBLIC,postgres,anon,authenticated,service_role,
       supabase_functions_admin;

  ALTER DEFAULT PRIVILEGES FOR ROLE supabase_admin IN SCHEMA net
    REVOKE ALL ON TABLES FROM PUBLIC;
  ALTER DEFAULT PRIVILEGES FOR ROLE supabase_admin IN SCHEMA net
    REVOKE ALL ON SEQUENCES FROM PUBLIC;
  ALTER DEFAULT PRIVILEGES FOR ROLE supabase_admin IN SCHEMA net
    REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

  IF wrapper_present AND extension_present THEN
    ALTER FUNCTION net.http_get(text,jsonb,jsonb,integer)
      SECURITY DEFINER SET search_path=net;
    ALTER FUNCTION net.http_post(text,jsonb,jsonb,jsonb,integer)
      SECURITY DEFINER SET search_path=net;
    GRANT USAGE ON SCHEMA net TO supabase_functions_admin;
    GRANT EXECUTE ON FUNCTION
      net.http_get(text,jsonb,jsonb,integer),
      net.http_post(text,jsonb,jsonb,jsonb,integer)
    TO supabase_functions_admin;
  END IF;

  END IF;

  EXECUTE $ddl$
    CREATE OR REPLACE FUNCTION extensions.grant_pg_net_access()
    RETURNS event_trigger
    LANGUAGE plpgsql
    SECURITY DEFINER
    SET search_path=''
    AS $event$
    DECLARE
      wrapper_present boolean;
    BEGIN
      IF NOT EXISTS(
        SELECT 1 FROM pg_catalog.pg_extension WHERE extname='pg_net'
      ) THEN
        RETURN;
      END IF;
      IF pg_catalog.to_regnamespace('net') IS NULL
         OR NOT EXISTS (
           SELECT 1
             FROM pg_catalog.pg_extension AS extension
             JOIN pg_catalog.pg_namespace AS namespace
               ON namespace.oid=extension.extnamespace
            WHERE extension.extname='pg_net'
              AND namespace.nspname='extensions'
         )
         OR pg_catalog.to_regprocedure(
              'net.http_get(text,jsonb,jsonb,integer)'
            ) IS NULL
         OR pg_catalog.to_regprocedure(
              'net.http_post(text,jsonb,jsonb,jsonb,integer)'
            ) IS NULL
         OR pg_catalog.to_regclass('net.http_request_queue') IS NULL
         OR pg_catalog.to_regclass('net._http_response') IS NULL
         OR pg_catalog.to_regclass(
              'net.http_request_queue_id_seq'
            ) IS NULL
         OR EXISTS (
           SELECT required.name
             FROM (VALUES
               ('supabase_admin'),('supabase_functions_admin'),('postgres'),
               ('anon'),('authenticated'),('service_role')
             ) AS required(name)
            WHERE pg_catalog.to_regrole(required.name) IS NULL
         ) THEN
        RAISE EXCEPTION
          '074 refuses an unreviewed pg_net lifecycle installation';
      END IF;
      SELECT pg_catalog.to_regprocedure(
               'supabase_functions.http_request()'
             ) IS NOT NULL
        INTO wrapper_present;
      IF wrapper_present AND NOT EXISTS (
        SELECT 1
          FROM pg_catalog.pg_proc AS procedure
          JOIN pg_catalog.pg_roles AS owner_role
            ON owner_role.oid=procedure.proowner
         WHERE procedure.oid=
               'supabase_functions.http_request()'::pg_catalog.regprocedure
           AND owner_role.rolname='supabase_functions_admin'
           AND procedure.prosecdef
           AND procedure.proconfig=
               ARRAY['search_path=supabase_functions']::text[]
      ) THEN
        RAISE EXCEPTION
          '074 refuses a drifted Supabase webhook wrapper lifecycle';
      END IF;

      REVOKE ALL ON SCHEMA net
      FROM PUBLIC,postgres,anon,authenticated,service_role,
           supabase_functions_admin;
      REVOKE ALL ON ALL TABLES IN SCHEMA net
      FROM PUBLIC,postgres,anon,authenticated,service_role,
           supabase_functions_admin;
      REVOKE ALL ON ALL SEQUENCES IN SCHEMA net
      FROM PUBLIC,postgres,anon,authenticated,service_role,
           supabase_functions_admin;
      REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA net
      FROM PUBLIC,postgres,anon,authenticated,service_role,
           supabase_functions_admin;

      ALTER DEFAULT PRIVILEGES FOR ROLE supabase_admin IN SCHEMA net
        REVOKE ALL ON TABLES FROM PUBLIC;
      ALTER DEFAULT PRIVILEGES FOR ROLE supabase_admin IN SCHEMA net
        REVOKE ALL ON SEQUENCES FROM PUBLIC;
      ALTER DEFAULT PRIVILEGES FOR ROLE supabase_admin IN SCHEMA net
        REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

      IF wrapper_present THEN
        ALTER FUNCTION net.http_get(text,jsonb,jsonb,integer)
          SECURITY DEFINER SET search_path=net;
        ALTER FUNCTION net.http_post(text,jsonb,jsonb,jsonb,integer)
          SECURITY DEFINER SET search_path=net;
        GRANT USAGE ON SCHEMA net TO supabase_functions_admin;
        GRANT EXECUTE ON FUNCTION
          net.http_get(text,jsonb,jsonb,integer),
          net.http_post(text,jsonb,jsonb,jsonb,integer)
        TO supabase_functions_admin;
      END IF;
    END
    $event$
  $ddl$;
  ALTER FUNCTION extensions.grant_pg_net_access() OWNER TO supabase_admin;
  REVOKE ALL ON FUNCTION extensions.grant_pg_net_access() FROM PUBLIC;

  DROP EVENT TRIGGER IF EXISTS issue_pg_net_access;
  CREATE EVENT TRIGGER issue_pg_net_access
  ON ddl_command_end
  WHEN TAG IN ('CREATE EXTENSION','ALTER EXTENSION')
  EXECUTE FUNCTION extensions.grant_pg_net_access();
END
$harden$;

DO $contract$
DECLARE
  extension_present boolean;
  wrapper_present boolean;
BEGIN
  SELECT EXISTS(
           SELECT 1 FROM pg_catalog.pg_extension WHERE extname='pg_net'
         ),
         pg_catalog.to_regprocedure(
           'supabase_functions.http_request()'
         ) IS NOT NULL
    INTO extension_present,wrapper_present;
  IF NOT EXISTS (
    SELECT 1
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_roles AS owner_role
        ON owner_role.oid=procedure.proowner
     WHERE procedure.oid=
           'extensions.grant_pg_net_access()'::pg_catalog.regprocedure
       AND owner_role.rolname='supabase_admin'
       AND procedure.prosecdef
       AND procedure.proconfig=ARRAY['search_path=""']::text[]
  ) OR NOT EXISTS (
    SELECT 1
      FROM pg_catalog.pg_event_trigger
     WHERE evtname='issue_pg_net_access'
       AND evtenabled='O'
       AND evttags @> ARRAY['CREATE EXTENSION','ALTER EXTENSION']::text[]
  ) THEN
    RAISE EXCEPTION '074 pg_net lifecycle hardener contract failed';
  END IF;
  IF NOT extension_present THEN
    IF pg_catalog.to_regnamespace('net') IS NOT NULL THEN
      RAISE EXCEPTION '074 pg_net-absent invariant failed';
    END IF;
    RETURN;
  END IF;

  IF pg_catalog.has_schema_privilege(
       'svc_standby_readiness','net','USAGE'
     )
     OR EXISTS (
       SELECT 1
         FROM pg_catalog.pg_class AS relation
         JOIN pg_catalog.pg_namespace AS namespace
           ON namespace.oid=relation.relnamespace
        WHERE namespace.nspname='net'
          AND CASE
            WHEN relation.relkind IN('r','p','v','m','f') THEN
              pg_catalog.has_table_privilege(
                'svc_standby_readiness',relation.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
              )
            WHEN relation.relkind='S' THEN
              pg_catalog.has_sequence_privilege(
                'svc_standby_readiness',relation.oid,'USAGE,SELECT,UPDATE'
              )
            ELSE false
          END
     )
     OR EXISTS (
       SELECT 1
         FROM pg_catalog.pg_proc AS procedure
         JOIN pg_catalog.pg_namespace AS namespace
           ON namespace.oid=procedure.pronamespace
        WHERE namespace.nspname='net'
          AND pg_catalog.has_function_privilege(
                'svc_standby_readiness',procedure.oid,'EXECUTE'
              )
     ) THEN
    RAISE EXCEPTION '074 standby pg_net capability leaked';
  END IF;

  IF EXISTS (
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
  ) THEN
    RAISE EXCEPTION '074 standby non-readiness callable leaked';
  END IF;

  IF EXISTS (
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
             'svc_standby_readiness',relation.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
           )
         WHEN relation.relkind='S' THEN
           pg_catalog.has_sequence_privilege(
             'svc_standby_readiness',relation.oid,'USAGE,SELECT,UPDATE'
           )
         ELSE false
       END
  ) THEN
    RAISE EXCEPTION '074 standby non-system data capability leaked';
  END IF;

  IF wrapper_present THEN
    IF NOT pg_catalog.has_schema_privilege(
         'supabase_functions_admin','net','USAGE'
       )
       OR NOT pg_catalog.has_function_privilege(
         'supabase_functions_admin',
         'net.http_get(text,jsonb,jsonb,integer)','EXECUTE'
       )
       OR NOT pg_catalog.has_function_privilege(
         'supabase_functions_admin',
         'net.http_post(text,jsonb,jsonb,jsonb,integer)','EXECUTE'
       )
       OR EXISTS (
         SELECT role_name
           FROM pg_catalog.unnest(
             ARRAY['anon','authenticated','service_role']::text[]
           ) AS role_name
          WHERE pg_catalog.has_schema_privilege(role_name,'net','USAGE')
             OR pg_catalog.has_function_privilege(
                  role_name,
                  'net.http_get(text,jsonb,jsonb,integer)','EXECUTE'
                )
             OR NOT pg_catalog.has_schema_privilege(
                  role_name,'supabase_functions','USAGE'
                )
             OR NOT pg_catalog.has_function_privilege(
                  role_name,'supabase_functions.http_request()','EXECUTE'
                )
       ) THEN
      RAISE EXCEPTION '074 Supabase webhook wrapper privilege contract failed';
    END IF;
  END IF;

END
$contract$;

COMMIT;
