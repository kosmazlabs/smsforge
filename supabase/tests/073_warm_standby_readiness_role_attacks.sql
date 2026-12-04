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
  EXISTS(
    SELECT 1
      FROM pg_catalog.pg_roles AS role_entry
     WHERE role_entry.rolname='svc_standby_readiness'
       AND NOT role_entry.rolcanlogin
       AND NOT role_entry.rolinherit
       AND NOT role_entry.rolsuper
       AND NOT role_entry.rolcreatedb
       AND NOT role_entry.rolcreaterole
       AND NOT role_entry.rolreplication
       AND NOT role_entry.rolbypassrls
  ),
  'standby readiness is an inert NOLOGIN group role'
);

SELECT pg_temp.assert_true(
  NOT EXISTS(
    SELECT 1
      FROM pg_catalog.pg_auth_members AS membership
      JOIN pg_catalog.pg_roles AS role_entry
        ON role_entry.oid IN(membership.member,membership.roleid)
     WHERE role_entry.rolname='svc_standby_readiness'
  ),
  'standby readiness group has no migration-time membership edges'
);

SELECT pg_temp.assert_true(
  pg_catalog.has_schema_privilege(
    'svc_standby_readiness','platform','USAGE'
  )
  AND NOT pg_catalog.has_schema_privilege(
    'svc_standby_readiness','platform','CREATE'
  )
  AND NOT EXISTS(
    SELECT 1
      FROM pg_catalog.unnest(ARRAY[
        'api','audit','billing','campaign','compliance','contacts','iam',
        'integration','media','messaging','objectstore','onboarding','private',
        'reporting','routing','supabase_migrations'
      ]::text[]) AS denied(schema_name)
     WHERE pg_catalog.has_schema_privilege(
       'svc_standby_readiness',denied.schema_name,'USAGE'
     )
        OR pg_catalog.has_schema_privilege(
       'svc_standby_readiness',denied.schema_name,'CREATE'
     )
  ),
  'standby readiness can resolve only the platform evidence schema'
);

SELECT pg_temp.assert_true(
  NOT EXISTS(
    SELECT 1
      FROM pg_catalog.pg_class AS relation
      JOIN pg_catalog.pg_namespace AS namespace
        ON namespace.oid=relation.relnamespace
      CROSS JOIN pg_catalog.unnest(ARRAY[
        'SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
      ]::text[]) AS candidate(privilege_name)
     WHERE namespace.nspname=ANY(ARRAY[
       'api','audit','billing','campaign','compliance','contacts','iam',
       'integration','media','messaging','objectstore','onboarding',
       'platform','private','reporting','routing','supabase_migrations'
     ]::text[])
       AND CASE
         WHEN relation.relkind IN('r','p','v','m','f') THEN
           pg_catalog.has_table_privilege(
             'svc_standby_readiness',relation.oid,candidate.privilege_name
           )
         ELSE false
       END
  ),
  'standby readiness has zero application table privileges'
);

SELECT pg_temp.assert_true(
  NOT EXISTS(
    SELECT 1
      FROM pg_catalog.pg_class AS relation
      JOIN pg_catalog.pg_namespace AS namespace
        ON namespace.oid=relation.relnamespace
      CROSS JOIN pg_catalog.unnest(
        ARRAY['USAGE','SELECT','UPDATE']::text[]
      ) AS candidate(privilege_name)
     WHERE namespace.nspname=ANY(ARRAY[
       'api','audit','billing','campaign','compliance','contacts','iam',
       'integration','media','messaging','objectstore','onboarding',
       'platform','private','reporting','routing','supabase_migrations'
     ]::text[])
       AND CASE
         WHEN relation.relkind='S' THEN
           pg_catalog.has_sequence_privilege(
             'svc_standby_readiness',relation.oid,candidate.privilege_name
           )
         ELSE false
       END
  ),
  'standby readiness has zero application sequence privileges'
);

SELECT pg_temp.assert_true(
  pg_catalog.has_function_privilege(
    'svc_standby_readiness','platform.runtime_integrity()','EXECUTE'
  )
  AND NOT EXISTS(
    SELECT 1
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_namespace AS namespace
        ON namespace.oid=procedure.pronamespace
     WHERE namespace.nspname=ANY(ARRAY[
       'api','audit','billing','campaign','compliance','contacts','iam',
       'integration','media','messaging','objectstore','onboarding',
       'platform','private','reporting','routing'
     ]::text[])
       AND procedure.oid<>
         'platform.runtime_integrity()'::pg_catalog.regprocedure::oid
       AND pg_catalog.has_function_privilege(
         'svc_standby_readiness',procedure.oid,'EXECUTE'
       )
  ),
  'standby readiness can execute only runtime integrity'
);

SET LOCAL ROLE svc_standby_readiness;
SELECT pg_temp.assert_true(
  (SELECT pg_catalog.count(*)=1 FROM platform.runtime_integrity()),
  'standby readiness receives exactly one bounded integrity row'
);
SELECT pg_temp.assert_sqlstate(
  'SELECT * FROM supabase_migrations.sms_project_migrations',
  '42501',
  'standby readiness cannot enumerate the migration ledger'
);
SELECT pg_temp.assert_sqlstate(
  'SELECT * FROM platform.tenants',
  '42501',
  'standby readiness cannot read tenant data'
);
SELECT pg_temp.assert_sqlstate(
  'SELECT * FROM api.my_memberships()',
  '42501',
  'standby readiness cannot invoke an application RPC'
);
SELECT pg_temp.assert_sqlstate(
  'CREATE TABLE platform.standby_escape(id integer)',
  '42501',
  'standby readiness cannot create platform objects'
);
RESET ROLE;

ROLLBACK;
