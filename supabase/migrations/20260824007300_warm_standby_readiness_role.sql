BEGIN;

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

DO $preflight$
BEGIN
  IF pg_catalog.to_regclass(
       'supabase_migrations.sms_project_migrations'
     ) IS NULL
     OR pg_catalog.to_regprocedure(
          'platform.runtime_integrity()'
        ) IS NULL
     OR pg_catalog.to_regclass(
          'media.dialogic_customer_authority_v2_high_water'
        ) IS NULL
     OR pg_catalog.to_regprocedure(
          'media.commit_dialogic_customer_authority_v2_high_water_v1(uuid,uuid,json)'
        ) IS NULL
     OR pg_catalog.to_regrole('svc_standby_readiness') IS NOT NULL THEN
    RAISE EXCEPTION '073 requires an exact, unused migration 072 predecessor';
  END IF;

  IF (SELECT pg_catalog.max(version)
        FROM supabase_migrations.sms_project_migrations)
       IS DISTINCT FROM '20260824007200'
     OR NOT EXISTS (
       SELECT 1
         FROM supabase_migrations.sms_project_migrations
        WHERE version='20260824007200'
          AND migration_name=
            '20260824007200_dialogic_customer_authority_v2_high_water.sql'
          AND checksum=
            'b83ff27e01c2d2076e82ee159c821a3214a9aa2ed94dbd3cd3c6f9325a19519d'
     ) THEN
    RAISE EXCEPTION '073 requires exact migration 072 predecessor';
  END IF;

  IF NOT EXISTS (
    SELECT 1
      FROM pg_catalog.pg_roles
     WHERE rolname=session_user AND (rolsuper OR rolbypassrls)
  ) THEN
    RAISE EXCEPTION '073 role changes require elevated migration session_user';
  END IF;
END
$preflight$;

CREATE ROLE svc_standby_readiness
NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
NOREPLICATION NOBYPASSRLS;

-- Start from an explicit zero-capability application surface. These revokes
-- document and enforce that the only later grant is the bounded integrity RPC.
REVOKE ALL ON SCHEMA
  api,audit,billing,campaign,compliance,contacts,iam,integration,media,
  messaging,objectstore,onboarding,platform,private,reporting,routing,
  supabase_migrations
FROM svc_standby_readiness;
REVOKE ALL ON ALL TABLES IN SCHEMA
  api,audit,billing,campaign,compliance,contacts,iam,integration,media,
  messaging,objectstore,onboarding,platform,private,reporting,routing,
  supabase_migrations
FROM svc_standby_readiness;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA
  api,audit,billing,campaign,compliance,contacts,iam,integration,media,
  messaging,objectstore,onboarding,platform,private,reporting,routing,
  supabase_migrations
FROM svc_standby_readiness;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA
  api,audit,billing,campaign,compliance,contacts,iam,integration,media,
  messaging,objectstore,onboarding,platform,private,reporting,routing
FROM svc_standby_readiness;

GRANT USAGE ON SCHEMA platform TO svc_standby_readiness;
GRANT EXECUTE ON FUNCTION platform.runtime_integrity()
TO svc_standby_readiness;

COMMENT ON ROLE svc_standby_readiness IS
'NOLOGIN warm-standby readiness role; only bounded migration integrity evidence, never provider data-plane authority';

DO $contract$
DECLARE
  readiness_role oid;
  integrity_function regprocedure:='platform.runtime_integrity()'::regprocedure;
  schema_name text;
  privilege_name text;
BEGIN
  SELECT role_entry.oid
    INTO STRICT readiness_role
    FROM pg_catalog.pg_roles AS role_entry
   WHERE role_entry.rolname='svc_standby_readiness'
     AND NOT role_entry.rolcanlogin
     AND NOT role_entry.rolinherit
     AND NOT role_entry.rolsuper
     AND NOT role_entry.rolcreatedb
     AND NOT role_entry.rolcreaterole
     AND NOT role_entry.rolreplication
     AND NOT role_entry.rolbypassrls;

  IF NOT pg_catalog.has_schema_privilege(
       'svc_standby_readiness','platform','USAGE'
     )
     OR pg_catalog.has_schema_privilege(
       'svc_standby_readiness','platform','CREATE'
     )
     OR NOT pg_catalog.has_function_privilege(
       'svc_standby_readiness',integrity_function,'EXECUTE'
     )
     OR EXISTS (
       SELECT 1
         FROM pg_catalog.pg_auth_members AS membership
        WHERE membership.member=readiness_role
           OR membership.roleid=readiness_role
     ) THEN
    RAISE EXCEPTION '073 standby readiness role shape failed';
  END IF;

  FOREACH schema_name IN ARRAY ARRAY[
    'api','audit','billing','campaign','compliance','contacts','iam',
    'integration','media','messaging','objectstore','onboarding','private',
    'reporting','routing','supabase_migrations'
  ]::text[] LOOP
    IF pg_catalog.has_schema_privilege(
         'svc_standby_readiness',schema_name,'USAGE'
       )
       OR pg_catalog.has_schema_privilege(
         'svc_standby_readiness',schema_name,'CREATE'
       ) THEN
      RAISE EXCEPTION '073 schema capability leaked on %',schema_name;
    END IF;
  END LOOP;

  FOREACH privilege_name IN ARRAY ARRAY[
    'SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
  ]::text[] LOOP
    IF EXISTS (
      SELECT 1
        FROM pg_catalog.pg_class AS relation
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid=relation.relnamespace
       WHERE namespace.nspname=ANY(ARRAY[
         'api','audit','billing','campaign','compliance','contacts','iam',
         'integration','media','messaging','objectstore','onboarding',
         'platform','private','reporting','routing','supabase_migrations'
       ]::text[])
         AND CASE
           WHEN relation.relkind IN('r','p','v','m','f') THEN
             pg_catalog.has_table_privilege(
               'svc_standby_readiness',relation.oid,privilege_name
             )
           ELSE false
         END
    ) THEN
      RAISE EXCEPTION '073 table capability % leaked',privilege_name;
    END IF;
  END LOOP;

  FOREACH privilege_name IN ARRAY ARRAY[
    'USAGE','SELECT','UPDATE'
  ]::text[] LOOP
    IF EXISTS (
      SELECT 1
        FROM pg_catalog.pg_class AS relation
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid=relation.relnamespace
       WHERE namespace.nspname=ANY(ARRAY[
         'api','audit','billing','campaign','compliance','contacts','iam',
         'integration','media','messaging','objectstore','onboarding',
         'platform','private','reporting','routing','supabase_migrations'
       ]::text[])
         AND CASE
           WHEN relation.relkind='S' THEN
             pg_catalog.has_sequence_privilege(
               'svc_standby_readiness',relation.oid,privilege_name
             )
           ELSE false
         END
    ) THEN
      RAISE EXCEPTION '073 sequence capability % leaked',privilege_name;
    END IF;
  END LOOP;

  IF EXISTS (
    SELECT 1
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_namespace AS namespace
        ON namespace.oid=procedure.pronamespace
     WHERE namespace.nspname=ANY(ARRAY[
       'api','audit','billing','campaign','compliance','contacts','iam',
       'integration','media','messaging','objectstore','onboarding',
       'platform','private','reporting','routing'
     ]::text[])
       AND procedure.oid<>integrity_function::oid
       AND pg_catalog.has_function_privilege(
         'svc_standby_readiness',procedure.oid,'EXECUTE'
       )
  ) THEN
    RAISE EXCEPTION '073 non-readiness RPC capability leaked';
  END IF;

  IF NOT EXISTS (
    SELECT 1
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_roles AS owner_role
        ON owner_role.oid=procedure.proowner
     WHERE procedure.oid=integrity_function::oid
       AND procedure.prosecdef
       AND procedure.provolatile='s'
       AND procedure.proconfig=ARRAY['search_path=""']::text[]
       AND owner_role.rolname='owner_platform'
  ) THEN
    RAISE EXCEPTION '073 runtime integrity authority drift';
  END IF;
END
$contract$;

COMMIT;
