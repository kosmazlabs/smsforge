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

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
        FROM (VALUES
            ('onboarding', 'owner_onboarding'),
            ('contacts', 'owner_contacts'),
            ('campaign', 'owner_campaign'),
            ('messaging', 'owner_messaging'),
            ('compliance', 'owner_compliance'),
            ('billing', 'owner_billing'),
            ('routing', 'owner_routing'),
            ('integration', 'owner_integration'),
            ('reporting', 'owner_reporting'),
            ('objectstore', 'owner_objectstore'),
            ('media', 'owner_media')
        ) AS expected(schema_name, owner_name)
        LEFT JOIN pg_namespace AS namespace ON namespace.nspname = expected.schema_name
        LEFT JOIN pg_roles AS owner_role ON owner_role.oid = namespace.nspowner
        WHERE namespace.oid IS NULL OR owner_role.rolname IS DISTINCT FROM expected.owner_name
    ),
    'every planned business schema has its isolated owner'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
        FROM pg_roles AS role
        WHERE role.rolname IN (
            'owner_onboarding', 'owner_contacts', 'owner_campaign',
            'owner_messaging', 'owner_compliance', 'owner_billing',
            'owner_routing', 'owner_integration', 'owner_reporting',
            'owner_objectstore', 'owner_media'
        )
          AND (
              role.rolcanlogin OR role.rolinherit OR role.rolsuper
              OR role.rolcreatedb OR role.rolcreaterole
              OR role.rolreplication OR role.rolbypassrls
          )
    ),
    'business schema owners are NOLOGIN NOINHERIT NOBYPASSRLS and unprivileged'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
        FROM pg_class AS relation
        JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace
        JOIN pg_roles AS owner_role ON owner_role.oid = relation.relowner
        JOIN (VALUES
            ('onboarding', 'owner_onboarding'),
            ('contacts', 'owner_contacts'),
            ('compliance', 'owner_compliance'),
            ('objectstore', 'owner_objectstore'),
            ('media', 'owner_media')
        ) AS expected(schema_name, owner_name)
          ON expected.schema_name = namespace.nspname
        WHERE relation.relkind IN ('r', 'p')
          AND owner_role.rolname IS DISTINCT FROM expected.owner_name
    ),
    'all existing Phase 2 tables belong to their schema owner'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
        FROM pg_auth_members AS membership
        JOIN pg_roles AS member_role ON member_role.oid = membership.member
        JOIN pg_roles AS granted_role ON granted_role.oid = membership.roleid
        WHERE member_role.rolname LIKE 'svc\_%' ESCAPE '\'
          AND granted_role.rolname LIKE 'owner\_%' ESCAPE '\'
    ),
    'runtime service roles are not members of owner roles'
);

SELECT pg_temp.assert_true(
    (
        SELECT count(*)
        FROM pg_auth_members AS membership
        JOIN pg_roles AS member_role ON member_role.oid = membership.member
        JOIN pg_roles AS granted_role ON granted_role.oid = membership.roleid
        WHERE member_role.rolname = 'app_migrator'
          AND granted_role.rolname IN (
              'owner_onboarding', 'owner_contacts', 'owner_campaign',
              'owner_messaging', 'owner_compliance', 'owner_billing',
              'owner_routing', 'owner_integration', 'owner_reporting',
              'owner_objectstore', 'owner_media'
          )
    ) = 11,
    'migration role can assume every isolated business owner role'
);

SELECT pg_temp.assert_true(
    (
        SELECT owner_role.rolname = 'owner_messaging'
           AND procedure.prosecdef
           AND procedure.provolatile = 'v'
          FROM pg_proc AS procedure
          JOIN pg_roles AS owner_role ON owner_role.oid = procedure.proowner
         WHERE procedure.oid =
            'messaging.store_media_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)'::regprocedure
    ),
    'media broker DLQ RPC remains owned by isolated owner_messaging'
);

ROLLBACK;
