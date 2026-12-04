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
        RAISE EXCEPTION 'assertion failed: % (expected %, got %)',
            description, expected_state, coalesce(actual_state, 'no error');
    END IF;
END;
$$;

DO $grant_temp$
DECLARE
    temp_schema text;
BEGIN
    SELECT nspname INTO STRICT temp_schema
      FROM pg_namespace WHERE oid = pg_my_temp_schema();
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO svc_control_api, authenticated, service_role', temp_schema);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO svc_control_api', temp_schema);
    EXECUTE format(
        'GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO svc_control_api, authenticated, service_role',
        temp_schema
    );
END;
$grant_temp$;

SELECT pg_temp.assert_true(
    (
        SELECT relation.relrowsecurity AND relation.relforcerowsecurity
          FROM pg_class AS relation
         WHERE relation.oid = 'iam.bff_sessions'::regclass
    ),
    'BFF sessions have ENABLE and FORCE RLS'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
          FROM information_schema.columns
         WHERE table_schema = 'iam'
           AND table_name = 'bff_sessions'
           AND column_name IN (
               'session', 'session_token', 'csrf', 'csrf_token', 'plaintext',
               'secret', 'access_token', 'refresh_token'
           )
    )
    AND (
        SELECT data_type = 'bytea'
          FROM information_schema.columns
         WHERE table_schema = 'iam'
           AND table_name = 'bff_sessions'
           AND column_name = 'session_hash'
    )
    AND (
        SELECT data_type = 'bytea'
          FROM information_schema.columns
         WHERE table_schema = 'iam'
           AND table_name = 'bff_sessions'
           AND column_name = 'csrf_hash'
    ),
    'BFF persistence contains hashes only'
);

SELECT pg_temp.assert_true(
    NOT has_table_privilege('svc_control_api', 'iam.bff_sessions', 'SELECT')
    AND NOT has_table_privilege('svc_control_api', 'iam.bff_sessions', 'INSERT')
    AND NOT has_table_privilege('svc_control_api', 'iam.bff_sessions', 'UPDATE')
    AND NOT has_table_privilege('svc_control_api', 'iam.api_keys', 'SELECT')
    AND NOT has_table_privilege('svc_control_api', 'iam.api_keys', 'INSERT')
    AND NOT has_table_privilege('svc_control_api', 'iam.api_keys', 'UPDATE')
    AND NOT has_table_privilege('authenticated', 'iam.bff_sessions', 'SELECT')
    AND NOT has_table_privilege('service_role', 'iam.bff_sessions', 'SELECT'),
    'control API and browser-facing roles have no direct Auth table grants'
);

SELECT pg_temp.assert_true(
    has_function_privilege(
        'svc_control_api',
        'iam.control_bff_session_find(bytea)',
        'EXECUTE'
    )
    AND has_function_privilege(
        'svc_control_api',
        'iam.control_api_key_find(text)',
        'EXECUTE'
    )
    AND has_function_privilege(
        'svc_control_api',
        'iam.control_resolve_active_membership(uuid,uuid,timestamptz)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'authenticated',
        'iam.control_bff_session_find(bytea)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'service_role',
        'iam.control_api_key_find(text)',
        'EXECUTE'
    ),
    'only svc_control_api can execute the bounded repository RPCs'
);

SELECT pg_temp.assert_true(
    has_function_privilege(
        'svc_media_gateway',
        'messaging.store_media_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'svc_control_api',
        'messaging.store_media_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'authenticated',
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
    ),
    'media DLQ persistence is RPC-only and isolated from browser and control runtimes'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
          FROM pg_proc AS procedure
          JOIN pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
         WHERE namespace.nspname = 'iam'
           AND procedure.proname LIKE 'control\_%' ESCAPE '\'
           AND (
               procedure.proowner <> 'app_authz_definer'::regrole
               OR NOT procedure.prosecdef
               OR NOT EXISTS (
                   SELECT 1 FROM unnest(procedure.proconfig) AS setting
        WHERE setting LIKE 'search_path=%'
          AND setting NOT LIKE '%public%'
               )
           )
    ),
    'repository RPCs use the existing non-login definer and empty search_path'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1 FROM pg_roles AS role
         WHERE role.rolname IN (
             'svc_control_api', 'svc_ingest', 'svc_compliance', 'svc_billing',
             'svc_routing', 'svc_dlr', 'svc_archive', 'svc_audit_writer',
             'svc_media_gateway'
         )
           AND (role.rolcanlogin OR role.rolbypassrls OR role.rolsuper)
    ),
    'Auth persistence adds no privileged runtime role'
);

-- Synthetic users exist only inside this rollback-only attack test.
INSERT INTO auth.users (id) VALUES
    ('93000000-0000-4000-8000-00000000000a'),
    ('93000000-0000-4000-8000-00000000000b'),
    ('93000000-0000-4000-8000-00000000000c');

INSERT INTO iam.profiles (id, locale, status) VALUES
    ('93000000-0000-4000-8000-00000000000a', 'tr-TR', 'active'),
    ('93000000-0000-4000-8000-00000000000b', 'tr-TR', 'active'),
    ('93000000-0000-4000-8000-00000000000c', 'tr-TR', 'suspended');

INSERT INTO iam.memberships (id, user_id, tenant_id, role_id, status) VALUES
    (
        '94000000-0000-4000-8000-00000000000a',
        '93000000-0000-4000-8000-00000000000a',
        '40000000-0000-4000-8000-00000000000a',
        '20000000-0000-4000-8000-000000000001',
        'active'
    ),
    (
        '94000000-0000-4000-8000-00000000000b',
        '93000000-0000-4000-8000-00000000000b',
        '40000000-0000-4000-8000-00000000000b',
        '20000000-0000-4000-8000-000000000005',
        'active'
    ),
    (
        '94000000-0000-4000-8000-00000000000c',
        '93000000-0000-4000-8000-00000000000c',
        '40000000-0000-4000-8000-00000000000a',
        '20000000-0000-4000-8000-000000000001',
        'active'
    );

-- Missing context fails before any hash lookup can reveal existence.
SELECT set_config('app.deployment_id', '', true);
SELECT set_config('app.actor_id', '', true);
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM iam.control_bff_session_find(
        pg_catalog.decode('86a371a93617306970a2720816aa1367e4958d884011b1f132eede5f8c4bcef1', 'hex')
      )$$,
    '42501',
    'session lookup requires deployment context'
);
SELECT pg_temp.assert_sqlstate(
    $$SELECT iam.control_bff_session_create(
        pg_catalog.decode('fa57a52dbf08190218529730a3e99db6946c6c29220fb6e0551e21598b0b05db', 'hex'),
        pg_catalog.decode('143b658d392a1afd1be69d2dc51f873866c6ac146b34a53c0a8ae4d25739abd2', 'hex'),
        '93000000-0000-4000-8000-00000000000a',
        '95000000-0000-4000-8000-00000000000a',
        statement_timestamp(), statement_timestamp() + interval '1 hour'
      )$$,
    '42501',
    'session creation requires deployment and actor context'
);
RESET ROLE;

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.actor_id', '93000000-0000-4000-8000-00000000000a', true);
SET LOCAL ROLE svc_control_api;

SELECT pg_temp.assert_true(
    iam.control_bff_session_create(
        pg_catalog.decode('fa57a52dbf08190218529730a3e99db6946c6c29220fb6e0551e21598b0b05db', 'hex'),
        pg_catalog.decode('143b658d392a1afd1be69d2dc51f873866c6ac146b34a53c0a8ae4d25739abd2', 'hex'),
        '93000000-0000-4000-8000-00000000000a',
        '95000000-0000-4000-8000-00000000000a',
        statement_timestamp(), statement_timestamp() + interval '1 hour'
    ),
    'matching actor can create a hash-only BFF session'
);

SELECT pg_temp.assert_true(
    (SELECT count(*) = 1
       FROM iam.control_bff_session_find(
           pg_catalog.decode('fa57a52dbf08190218529730a3e99db6946c6c29220fb6e0551e21598b0b05db', 'hex')
       )),
    'session lookup returns only an exact hash match'
);

SELECT pg_temp.assert_sqlstate(
    $$SELECT count(*) FROM iam.bff_sessions$$,
    '42501',
    'svc_control_api cannot enumerate sessions directly'
);
SELECT pg_temp.assert_sqlstate(
    $$UPDATE iam.bff_sessions
         SET csrf_hash = pg_catalog.decode(
             '823d95a9a728f14d626df9a894705dda27417b8927412364255b515e9f2ac2e2', 'hex'
         )$$,
    '42501',
    'svc_control_api cannot mutate session hashes directly'
);

SELECT pg_temp.assert_sqlstate(
    $$SELECT iam.control_bff_session_create(
        pg_catalog.decode('dedce499ba7a9a5e5335c97254e4bc7a2d9e4038e2ac5444027fc3caab12abdd', 'hex'),
        pg_catalog.decode('8b246a0a728105e469d28cb517b717d0c22b88310db06edaacaa6b3a0ac544cc', 'hex'),
        '93000000-0000-4000-8000-00000000000b',
        '95000000-0000-4000-8000-00000000000b',
        statement_timestamp(), statement_timestamp() + interval '1 hour'
      )$$,
    '42501',
    'actor cannot create a session for another subject'
);

SELECT pg_temp.assert_true(
    iam.control_bff_session_rotate(
        pg_catalog.decode('fa57a52dbf08190218529730a3e99db6946c6c29220fb6e0551e21598b0b05db', 'hex'),
        pg_catalog.decode('bb60851b699872fee78cb848aca5de3147fbb07620a3cb2daaa6ccf289e736f0', 'hex'),
        pg_catalog.decode('6a8e78b9efa3850b7536570cac7a86158fdd3d91d446749fddce546df0290fdc', 'hex'),
        statement_timestamp(), statement_timestamp() + interval '1 hour'
    )
    AND NOT iam.control_bff_session_rotate(
        pg_catalog.decode('fa57a52dbf08190218529730a3e99db6946c6c29220fb6e0551e21598b0b05db', 'hex'),
        pg_catalog.decode('b0ffd544997879e6afdf669773a27c8e16db3a1cd68383c09c376d370f70a8ae', 'hex'),
        pg_catalog.decode('932540005bdd1bed77a1e821bca150c78600aefce9c329b3fc4bee799c943740', 'hex'),
        statement_timestamp(), statement_timestamp() + interval '1 hour'
    ),
    'rotation consumes an old hash exactly once'
);

SELECT pg_temp.assert_true(
    (SELECT count(*) = 1
       FROM iam.control_resolve_active_membership(
           '93000000-0000-4000-8000-00000000000a',
           '40000000-0000-4000-8000-00000000000a',
           statement_timestamp()
       )
      WHERE 'iam.api_key.manage' = ANY (permissions)),
    'membership resolver returns fresh active role permissions'
);
SELECT pg_temp.assert_true(
    (SELECT count(*) = 0
       FROM iam.control_resolve_active_membership(
           '93000000-0000-4000-8000-00000000000a',
           '40000000-0000-4000-8000-00000000000b',
           statement_timestamp()
       )),
    'caller-selected tenant cannot manufacture membership'
);
SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM iam.control_resolve_active_membership(
        '93000000-0000-4000-8000-00000000000b',
        '40000000-0000-4000-8000-00000000000b',
        statement_timestamp()
      )$$,
    '42501',
    'actor cannot resolve another subject membership'
);
SELECT pg_temp.assert_sqlstate(
    $$SELECT iam.control_bff_session_revoke_subject(
        '93000000-0000-4000-8000-00000000000b',
        statement_timestamp(), 'account_suspended'
      )$$,
    '42501',
    'actor cannot revoke another subject sessions'
);

SELECT pg_temp.assert_true(
    iam.control_api_key_create(
        '96000000-0000-4000-8000-00000000000a',
        '40000000-0000-4000-8000-00000000000a',
        '50000000-0000-4000-8000-00000000000a',
        'smsk_v1_attacka',
        pg_catalog.decode('36ddaddb0798febb51d02b1be3ca8c4b143e2e14a3cce905fec7473ef9ca66de', 'hex'),
        1,
        ARRAY['tenant.read']::text[],
        ARRAY['192.0.2.0/24']::text[],
        NULL, statement_timestamp() + interval '1 hour', statement_timestamp()
    ),
    'authorized actor can create a digest-only API key'
);

SELECT pg_temp.assert_true(
    (SELECT count(*) = 1 FROM iam.control_api_key_find('smsk_v1_attacka'))
    AND (SELECT count(*) = 0 FROM iam.control_api_key_find('smsk_v1_missing')),
    'API key lookup is exact-prefix and non-enumerating'
);
SELECT pg_temp.assert_sqlstate(
    $$SELECT count(*) FROM iam.api_keys$$,
    '42501',
    'svc_control_api cannot enumerate API key rows'
);
SELECT pg_temp.assert_sqlstate(
    $$SELECT iam.control_api_key_create(
        '96000000-0000-4000-8000-00000000000b',
        '40000000-0000-4000-8000-00000000000b',
        '50000000-0000-4000-8000-00000000000b',
        'smsk_v1_crossb',
        pg_catalog.decode('d8c35916219a21434681194f3e6ffb8ebaa3d33ef2b0a38ec1f1be15966e9a9c', 'hex'),
        1, ARRAY['tenant.read']::text[], ARRAY[]::text[],
        NULL, statement_timestamp() + interval '1 hour', statement_timestamp()
      )$$,
    '42501',
    'tenant A actor cannot create a tenant B API key'
);

RESET ROLE;

-- A suspended profile is excluded even when the membership and role rows still
-- say active.  This test also proves the RPC cannot be used with a forged actor.
SELECT set_config('app.actor_id', '93000000-0000-4000-8000-00000000000c', true);
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true(
    (SELECT count(*) = 0
       FROM iam.control_resolve_active_membership(
           '93000000-0000-4000-8000-00000000000c',
           '40000000-0000-4000-8000-00000000000a',
           statement_timestamp()
       )),
    'suspended profile has no runtime membership'
);
RESET ROLE;

-- A wrong deployment produces the same empty lookup as an unknown hash/prefix.
SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000099', true);
SELECT set_config('app.actor_id', '', true);
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true(
    (SELECT count(*) = 0
       FROM iam.control_bff_session_find(
           pg_catalog.decode('bb60851b699872fee78cb848aca5de3147fbb07620a3cb2daaa6ccf289e736f0', 'hex')
       ))
    AND (SELECT count(*) = 0 FROM iam.control_api_key_find('smsk_v1_attacka')),
    'wrong deployment cannot probe session or API key existence'
);
RESET ROLE;

-- Browser-facing roles cannot call the RPC even with forged local settings.
SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SET LOCAL ROLE authenticated;
SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM iam.control_bff_session_find(
        pg_catalog.decode('bb60851b699872fee78cb848aca5de3147fbb07620a3cb2daaa6ccf289e736f0', 'hex')
      )$$,
    '42501',
    'authenticated cannot execute internal session lookup'
);
RESET ROLE;
SET LOCAL ROLE service_role;
SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM iam.control_api_key_find('smsk_v1_attacka')$$,
    '42501',
    'Supabase service_role cannot execute internal API key lookup'
);
RESET ROLE;

-- The immutable trigger is independent of RPC ACLs and still protects against
-- a future accidental write grant or privileged maintenance mistake.
SELECT pg_temp.assert_sqlstate(
    $$UPDATE iam.bff_sessions
         SET session_hash = pg_catalog.decode(
             '1b3d712cf6189096cf13f563d59de6c60f8760a3f88d1f825e13b2dc5a00c785', 'hex'
         )
       WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
         AND session_hash = pg_catalog.decode(
             'bb60851b699872fee78cb848aca5de3147fbb07620a3cb2daaa6ccf289e736f0', 'hex'
         )$$,
    '23514',
    'session identity and hash fields are immutable'
);

ROLLBACK;
