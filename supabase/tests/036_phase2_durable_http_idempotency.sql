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
    EXECUTE format(
        'GRANT USAGE ON SCHEMA %I TO svc_control_api, svc_ingest, anon, service_role',
        temp_schema
    );
    EXECUTE format(
        'GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO svc_control_api, svc_ingest, anon, service_role',
        temp_schema
    );
    EXECUTE format(
        'GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO svc_control_api, svc_ingest, anon, service_role',
        temp_schema
    );
END;
$grant_temp$;

SELECT pg_temp.assert_true(
    EXISTS (
        SELECT 1
        FROM pg_class AS relation
        JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace
        JOIN pg_roles AS owner_role ON owner_role.oid = relation.relowner
        WHERE namespace.nspname = 'platform'
          AND relation.relname = 'http_idempotency'
          AND relation.relkind = 'r'
          AND relation.relrowsecurity
          AND relation.relforcerowsecurity
          AND owner_role.rolname = 'owner_platform'
    ),
    'HTTP idempotency is an owner_platform FORCE-RLS table'
);

SELECT pg_temp.assert_true(
    (
        SELECT count(*) = 3
               AND bool_and(procedure.prosecdef)
               AND bool_and(owner_role.rolname = 'owner_platform')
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
        WHERE namespace.nspname = 'platform'
          AND procedure.proname IN (
              'http_idempotency_claim',
              'http_idempotency_complete',
              'http_idempotency_mark_unknown'
          )
    ),
    'all HTTP idempotency RPCs are owner_platform SECURITY DEFINER with fixed search_path'
);

SELECT pg_temp.assert_true(
    has_function_privilege(
        'svc_control_api',
        'platform.http_idempotency_claim(uuid,uuid,uuid,text,text,bytea,integer,integer)',
        'EXECUTE'
    )
    AND has_function_privilege(
        'svc_control_api',
        'platform.http_idempotency_complete(uuid,uuid,uuid,text,text,bytea,integer,jsonb,bytea,integer)',
        'EXECUTE'
    )
    AND has_function_privilege(
        'svc_control_api',
        'platform.http_idempotency_mark_unknown(uuid,uuid,uuid,text,text,bytea)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'svc_ingest',
        'platform.http_idempotency_claim(uuid,uuid,uuid,text,text,bytea,integer,integer)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'anon',
        'platform.http_idempotency_claim(uuid,uuid,uuid,text,text,bytea,integer,integer)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'service_role',
        'platform.http_idempotency_claim(uuid,uuid,uuid,text,text,bytea,integer,integer)',
        'EXECUTE'
    ),
    'only svc_control_api can invoke the bounded HTTP idempotency RPCs'
);

SELECT pg_temp.assert_true(
    NOT has_table_privilege('svc_control_api', 'platform.http_idempotency', 'SELECT')
    AND NOT has_table_privilege('svc_control_api', 'platform.http_idempotency', 'INSERT')
    AND NOT has_table_privilege('svc_control_api', 'platform.http_idempotency', 'UPDATE')
    AND NOT has_table_privilege('svc_control_api', 'platform.http_idempotency', 'DELETE')
    AND NOT has_table_privilege('service_role', 'platform.http_idempotency', 'SELECT'),
    'runtime and Supabase roles cannot read or mutate idempotency evidence directly'
);

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.actor_id', '93000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.request_id', 'a3600000-0000-4000-8000-000000000001', true);
SET LOCAL ROLE svc_control_api;

SELECT pg_temp.assert_true(
    (
        SELECT decision = 'claimed'
               AND stored_status IS NULL
               AND stored_headers IS NULL
               AND stored_body IS NULL
        FROM platform.http_idempotency_claim(
            '30000000-0000-4000-8000-000000000001',
            '40000000-0000-4000-8000-00000000000a',
            '93000000-0000-4000-8000-00000000000a',
            'contacts.create', 'phase2-http-key-00000001',
            decode(repeat('aa', 32), 'hex'), 3600, 100
        )
    ),
    'first HTTP mutation claim is durably owned'
);

SELECT pg_temp.assert_true(
    (
        SELECT decision = 'in_flight'
        FROM platform.http_idempotency_claim(
            '30000000-0000-4000-8000-000000000001',
            '40000000-0000-4000-8000-00000000000a',
            '93000000-0000-4000-8000-00000000000a',
            'contacts.create', 'phase2-http-key-00000001',
            decode(repeat('aa', 32), 'hex'), 3600, 100
        )
    ),
    'an equivalent concurrent claim does not execute a second mutation'
);

SELECT pg_temp.assert_true(
    (
        SELECT decision = 'conflict'
        FROM platform.http_idempotency_claim(
            '30000000-0000-4000-8000-000000000001',
            '40000000-0000-4000-8000-00000000000a',
            '93000000-0000-4000-8000-00000000000a',
            'contacts.create', 'phase2-http-key-00000001',
            decode(repeat('bb', 32), 'hex'), 3600, 100
        )
    ),
    'the same active key with a different request digest conflicts'
);

SELECT pg_temp.assert_true(
    platform.http_idempotency_complete(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '93000000-0000-4000-8000-00000000000a',
        'contacts.create', 'phase2-http-key-00000001',
        decode(repeat('aa', 32), 'hex'), 201,
        '{"content-type":"application/json; charset=utf-8"}'::jsonb,
        convert_to('{"id":"one"}', 'UTF8'), 3600
    ),
    'canonical successful response is completed once'
);

SELECT pg_temp.assert_true(
    (
        SELECT decision = 'replay'
               AND stored_status = 201
               AND stored_headers = '{"content-type":"application/json; charset=utf-8"}'::jsonb
               AND stored_body = convert_to('{"id":"one"}', 'UTF8')
        FROM platform.http_idempotency_claim(
            '30000000-0000-4000-8000-000000000001',
            '40000000-0000-4000-8000-00000000000a',
            '93000000-0000-4000-8000-00000000000a',
            'contacts.create', 'phase2-http-key-00000001',
            decode(repeat('aa', 32), 'hex'), 3600, 100
        )
    ),
    'completed response replays byte-for-byte without re-execution'
);

SELECT pg_temp.assert_sqlstate(
    $$SELECT platform.http_idempotency_complete(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '93000000-0000-4000-8000-00000000000a',
        'contacts.create', 'phase2-http-key-00000001',
        decode(repeat('aa', 32), 'hex'), 201, '{}'::jsonb,
        convert_to('{}', 'UTF8'), 3600
    )$$,
    '55000',
    'a completed response cannot be overwritten'
);

SELECT pg_temp.assert_true(
    (
        SELECT decision = 'claimed'
        FROM platform.http_idempotency_claim(
            '30000000-0000-4000-8000-000000000001',
            '40000000-0000-4000-8000-00000000000a',
            '93000000-0000-4000-8000-00000000000a',
            'contacts.create', 'phase2-http-key-00000002',
            decode(repeat('cc', 32), 'hex'), 3600, 100
        )
    )
    AND platform.http_idempotency_mark_unknown(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '93000000-0000-4000-8000-00000000000a',
        'contacts.create', 'phase2-http-key-00000002',
        decode(repeat('cc', 32), 'hex')
    ),
    'an uncertain operation is durably marked unknown'
);

SELECT pg_temp.assert_true(
    (
        SELECT decision = 'in_flight'
        FROM platform.http_idempotency_claim(
            '30000000-0000-4000-8000-000000000001',
            '40000000-0000-4000-8000-00000000000a',
            '93000000-0000-4000-8000-00000000000a',
            'contacts.create', 'phase2-http-key-00000002',
            decode(repeat('cc', 32), 'hex'), 3600, 100
        )
    ),
    'unknown outcomes fail closed instead of replaying the mutation'
);

SELECT pg_temp.assert_true(
    (
        SELECT decision = 'capacity'
        FROM platform.http_idempotency_claim(
            '30000000-0000-4000-8000-000000000001',
            '40000000-0000-4000-8000-00000000000a',
            '93000000-0000-4000-8000-00000000000a',
            'contacts.create', 'phase2-http-key-00000003',
            decode(repeat('dd', 32), 'hex'), 3600, 2
        )
    ),
    'tenant admission fails closed at the configured durable capacity'
);

SELECT pg_temp.assert_sqlstate(
    $$SELECT platform.http_idempotency_claim(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000b',
        '93000000-0000-4000-8000-00000000000a',
        'contacts.create', 'phase2-http-key-00000009',
        decode(repeat('ee', 32), 'hex'), 3600, 100
    )$$,
    '22023',
    'caller cannot claim an idempotency key in another tenant context'
);

SELECT pg_temp.assert_sqlstate(
    $$SELECT platform.http_idempotency_claim(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '93000000-0000-4000-8000-00000000000b',
        'contacts.create', 'phase2-http-key-00000009',
        decode(repeat('ee', 32), 'hex'), 3600, 100
    )$$,
    '22023',
    'caller cannot forge another actor idempotency scope'
);

SELECT pg_temp.assert_sqlstate(
    $$SELECT platform.http_idempotency_complete(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '93000000-0000-4000-8000-00000000000a',
        'contacts.create', 'phase2-http-key-00000002',
        decode(repeat('cc', 32), 'hex'), 200,
        '{"set-cookie":"secret=value"}'::jsonb,
        convert_to('{}', 'UTF8'), 3600
    )$$,
    '22023',
    'stored responses reject unapproved or sensitive headers'
);

SELECT pg_temp.assert_sqlstate(
    'SELECT * FROM platform.http_idempotency',
    '42501',
    'svc_control_api cannot bypass the RPC to inspect idempotency evidence'
);
RESET ROLE;

SET LOCAL ROLE svc_ingest;
SELECT pg_temp.assert_sqlstate(
    $$SELECT platform.http_idempotency_claim(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '93000000-0000-4000-8000-00000000000a',
        'contacts.create', 'phase2-http-key-00000009',
        decode(repeat('ee', 32), 'hex'), 3600, 100
    )$$,
    '42501',
    'non-control runtime services cannot invoke HTTP idempotency RPCs'
);
RESET ROLE;

SET LOCAL ROLE anon;
SELECT pg_temp.assert_sqlstate(
    $$SELECT platform.http_idempotency_claim(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '93000000-0000-4000-8000-00000000000a',
        'contacts.create', 'phase2-http-key-00000009',
        decode(repeat('ee', 32), 'hex'), 3600, 100
    )$$,
    '42501',
    'browser roles cannot invoke HTTP idempotency RPCs'
);
RESET ROLE;

ROLLBACK;
