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
      FROM pg_namespace WHERE oid = pg_my_temp_schema();
    EXECUTE format(
        'GRANT USAGE ON SCHEMA %I TO svc_control_api,service_role,anon',
        temp_schema
    );
    EXECUTE format(
        'GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO svc_control_api,service_role,anon',
        temp_schema
    );
    EXECUTE format(
        'GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO svc_control_api,service_role,anon',
        temp_schema
    );
END;
$grant_temp$;

SELECT pg_temp.assert_true(
    NOT EXISTS (SELECT 1 FROM iam.platform_memberships),
    'local seeds do not silently grant platform authority'
);

SELECT pg_temp.assert_true(
    (
        SELECT count(*) = 4
           AND bool_and(procedure.prosecdef)
           AND bool_and(
                (procedure.proname = 'control_apply_review_v1'
                    AND owner_role.rolname = 'app_workflow_definer')
                OR
                (procedure.proname <> 'control_apply_review_v1'
                    AND owner_role.rolname = 'app_authz_definer')
           )
           AND bool_and(EXISTS (
                SELECT 1 FROM unnest(procedure.proconfig) AS setting
                 WHERE setting = 'search_path=""'
           ))
          FROM pg_proc AS procedure
          JOIN pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
          JOIN pg_roles AS owner_role ON owner_role.oid = procedure.proowner
         WHERE (namespace.nspname = 'iam'
                AND procedure.proname = 'platform_actor_has_permission_v1')
            OR (namespace.nspname = 'platform'
                AND procedure.proname IN (
                    'control_platform_session_v1',
                    'control_ops_page_v1',
                    'control_apply_review_v1'
                ))
    ),
    'platform operations definers have exact owners and empty search paths'
);

SELECT pg_temp.assert_true(
    (
        SELECT NOT procedure.prosecdef
           AND owner_role.rolname = 'owner_private'
           AND EXISTS (
                SELECT 1 FROM unnest(procedure.proconfig) AS setting
                 WHERE setting = 'search_path=""'
           )
          FROM pg_proc AS procedure
          JOIN pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
          JOIN pg_roles AS owner_role ON owner_role.oid = procedure.proowner
         WHERE namespace.nspname = 'private'
           AND procedure.proname = 'require_platform_ops_context_v1'
    ),
    'platform context guard is a narrow empty-search-path invoker'
);

SELECT pg_temp.assert_true(
    has_function_privilege(
        'svc_control_api',
        'platform.control_platform_session_v1(uuid,uuid,uuid,timestamptz)',
        'EXECUTE'
    )
    AND has_function_privilege(
        'svc_control_api',
        'platform.control_ops_page_v1(uuid,uuid,uuid,text,uuid,timestamptz,uuid,integer)',
        'EXECUTE'
    )
    AND has_function_privilege(
        'svc_control_api',
        'platform.control_apply_review_v1(uuid,uuid,uuid,uuid,text,uuid,text,text,text,text)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'svc_control_api',
        'iam.platform_actor_has_permission_v1(uuid,uuid,uuid,text,timestamptz)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'svc_control_api',
        'private.require_platform_ops_context_v1(uuid,uuid,uuid)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'service_role',
        'platform.control_platform_session_v1(uuid,uuid,uuid,timestamptz)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'anon',
        'platform.control_apply_review_v1(uuid,uuid,uuid,uuid,text,uuid,text,text,text,text)',
        'EXECUTE'
    ),
    'only control-api executes the bounded public platform RPCs'
);

SELECT pg_temp.assert_true(
    NOT has_table_privilege('svc_control_api','iam.platform_memberships','SELECT')
    AND NOT has_table_privilege('svc_control_api','iam.platform_memberships','INSERT')
    AND NOT has_table_privilege('svc_control_api','iam.platform_memberships','UPDATE')
    AND NOT has_table_privilege('service_role','iam.platform_memberships','SELECT')
    AND (
        SELECT relation.relrowsecurity AND relation.relforcerowsecurity
          FROM pg_class AS relation
          JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace
         WHERE namespace.nspname = 'iam'
           AND relation.relname = 'platform_memberships'
    ),
    'platform memberships are FORCE-RLS and outside runtime data planes'
);

SELECT pg_temp.assert_true(
    (
        SELECT array_agg(role.code ORDER BY role.code)
          FROM iam.roles AS role
          JOIN iam.role_permissions AS mapping ON mapping.role_id = role.id
          JOIN iam.permissions AS permission ON permission.id = mapping.permission_id
         WHERE permission.code = 'platform.impersonation.manage'
    ) = ARRAY['platform_admin','platform_owner']::text[]
    AND NOT EXISTS (
        SELECT 1
          FROM pg_proc AS procedure
          JOIN pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
         WHERE namespace.nspname = 'platform'
           AND procedure.proname ILIKE '%impersonat%'
           AND has_function_privilege('svc_control_api', procedure.oid, 'EXECUTE')
    ),
    'impersonation stays closed until a four-eyes mutation contract exists'
);

SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true);
SELECT set_config('app.tenant_id','',true);
SELECT set_config('app.actor_id','70000000-0000-4000-8000-000000000001',true);
SELECT set_config('app.request_id','a5200000-0000-4000-8000-000000000099',true);

SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO iam.platform_memberships (
        id,deployment_id,user_id,role_id,status,valid_from,granted_by,reason_code
    ) VALUES (
        'a5200000-0000-4000-8000-000000000010',
        '30000000-0000-4000-8000-000000000001',
        '70000000-0000-4000-8000-000000000008',
        '21000000-0000-4000-8000-000000000003',
        'active',statement_timestamp(),
        '70000000-0000-4000-8000-000000000001','cross_scope_attempt'
    )$$,
    '23514',
    'tenant role cannot be smuggled into platform membership'
);

INSERT INTO iam.platform_memberships (
    id,deployment_id,user_id,role_id,status,valid_from,granted_by,reason_code
) VALUES
    (
        'a5200000-0000-4000-8000-000000000001',
        '30000000-0000-4000-8000-000000000001',
        '70000000-0000-4000-8000-000000000001',
        '20000000-0000-4000-8000-000000000302',
        'active','2026-01-01 00:00:00+00',
        '70000000-0000-4000-8000-000000000001','rls_attack_fixture'
    ),
    (
        'a5200000-0000-4000-8000-000000000002',
        '30000000-0000-4000-8000-000000000001',
        '70000000-0000-4000-8000-000000000005',
        '20000000-0000-4000-8000-000000000304',
        'active','2026-01-01 00:00:00+00',
        '70000000-0000-4000-8000-000000000001','rls_attack_fixture'
    ),
    (
        'a5200000-0000-4000-8000-000000000003',
        '30000000-0000-4000-8000-000000000001',
        '70000000-0000-4000-8000-000000000006',
        '20000000-0000-4000-8000-000000000303',
        'active','2026-01-01 00:00:00+00',
        '70000000-0000-4000-8000-000000000001','rls_attack_fixture'
    );

SELECT pg_temp.assert_sqlstate(
    $$UPDATE iam.platform_memberships
         SET user_id = '70000000-0000-4000-8000-000000000008'
       WHERE id = 'a5200000-0000-4000-8000-000000000003'$$,
    '55000',
    'platform membership identity is immutable'
);

SELECT pg_temp.assert_true(
    (
        SELECT count(*) = 3
          FROM audit.events
         WHERE target_type = 'platform_membership'
           AND target_id IN (
                'a5200000-0000-4000-8000-000000000001'::uuid,
                'a5200000-0000-4000-8000-000000000002'::uuid,
                'a5200000-0000-4000-8000-000000000003'::uuid
           )
           AND event_type = 'iam.platform_membership_created'
           AND metadata::text !~ '(cipher|email|profile)'
    ),
    'membership changes emit PII-free append-only audit evidence'
);

INSERT INTO compliance.sender_headers (
    id,deployment_id,tenant_id,normalized_value,display_value,status,
    created_by,submitted_at,created_at,updated_at
) VALUES (
    'a5200000-0000-4000-8000-000000000020',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'PLOPS52','PLOPS52','under_review',
    '70000000-0000-4000-8000-000000000005',
    statement_timestamp(),statement_timestamp(),statement_timestamp()
);

SET LOCAL ROLE svc_control_api;

SELECT pg_temp.assert_sqlstate(
    $$SELECT count(*) FROM iam.platform_memberships$$,
    '42501',
    'T31 runtime cannot query platform memberships directly'
);

SELECT pg_temp.assert_sqlstate(
    $$UPDATE audit.events SET reason_code = 'tamper_attempt'
       WHERE target_id = 'a5200000-0000-4000-8000-000000000001'$$,
    '42501',
    'T31 runtime cannot rewrite immutable platform audit evidence'
);

SELECT pg_temp.assert_sqlstate(
    $$SELECT iam.platform_actor_has_permission_v1(
        '30000000-0000-4000-8000-000000000001',
        '70000000-0000-4000-8000-000000000001',
        'a5200000-0000-4000-8000-000000000099',
        'platform.system.manage',statement_timestamp()
    )$$,
    '42501',
    'runtime cannot bypass the public RPC through the permission resolver'
);

SELECT pg_temp.assert_true(
    EXISTS (
        SELECT 1
          FROM platform.control_platform_session_v1(
            '30000000-0000-4000-8000-000000000001',
            '70000000-0000-4000-8000-000000000001',
            'a5200000-0000-4000-8000-000000000099',
            statement_timestamp()
          )
         WHERE role_code = 'platform_admin'
           AND permissions @> ARRAY[
                'platform.overview.read',
                'platform.compliance.review',
                'platform.impersonation.manage'
           ]::text[]
    ),
    'active platform membership resolves through the session RPC'
);

SELECT pg_temp.assert_true(
    (
        SELECT count(*) = 2
          FROM platform.control_ops_page_v1(
            '30000000-0000-4000-8000-000000000001',
            '70000000-0000-4000-8000-000000000001',
            'a5200000-0000-4000-8000-000000000099',
            'tenants',NULL,NULL,NULL,2
          )
    )
    AND NOT EXISTS (
        SELECT 1
          FROM platform.control_ops_page_v1(
            '30000000-0000-4000-8000-000000000001',
            '70000000-0000-4000-8000-000000000001',
            'a5200000-0000-4000-8000-000000000099',
            'tenants',NULL,NULL,NULL,2
          ) AS item
         WHERE item.facts ? 'legal_name'
    ),
    'bounded tenant projection omits legal identity and honors its limit'
);

SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM platform.control_ops_page_v1(
        '30000000-0000-4000-8000-000000000002',
        '70000000-0000-4000-8000-000000000001',
        'a5200000-0000-4000-8000-000000000099',
        'tenants',NULL,NULL,NULL,10
    )$$,
    '42501',
    'deployment arguments cannot override transaction scope'
);

RESET ROLE;
SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true);
SET LOCAL ROLE svc_control_api;

SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM platform.control_platform_session_v1(
        '30000000-0000-4000-8000-000000000001',
        '70000000-0000-4000-8000-000000000001',
        'a5200000-0000-4000-8000-000000000099',
        statement_timestamp()
    )$$,
    '42501',
    'tenant context fails closed instead of amplifying platform authority'
);

RESET ROLE;
SELECT set_config('app.tenant_id','',true);
SELECT set_config('app.actor_id','70000000-0000-4000-8000-000000000006',true);
SELECT set_config('app.request_id','a5200000-0000-4000-8000-000000000506',true);
SET LOCAL ROLE svc_control_api;

SELECT pg_temp.assert_true(
    EXISTS (
        SELECT 1
          FROM platform.control_platform_session_v1(
            '30000000-0000-4000-8000-000000000001',
            '70000000-0000-4000-8000-000000000006',
            'a5200000-0000-4000-8000-000000000506',
            statement_timestamp()
          )
         WHERE role_code = 'platform_operator'
           AND permissions @> ARRAY['platform.overview.read']::text[]
           AND NOT permissions && ARRAY[
                'platform.audit.read',
                'platform.impersonation.manage'
           ]::text[]
    ),
    'operator resolves to its least-privilege permission set'
);

SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM platform.control_ops_page_v1(
        '30000000-0000-4000-8000-000000000001',
        '70000000-0000-4000-8000-000000000006',
        'a5200000-0000-4000-8000-000000000506',
        'audit',NULL,NULL,NULL,10
    )$$,
    '42501',
    'permission resolver denies operator access to audit'
);

RESET ROLE;
SELECT set_config('app.actor_id','70000000-0000-4000-8000-000000000005',true);
SELECT set_config('app.request_id','a5200000-0000-4000-8000-000000000510',true);
SET LOCAL ROLE svc_control_api;

SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM platform.control_apply_review_v1(
        '30000000-0000-4000-8000-000000000001',
        '70000000-0000-4000-8000-000000000005',
        'a5200000-0000-4000-8000-000000000510',
        'a5200000-0000-4000-8000-000000000021',
        'header','a5200000-0000-4000-8000-000000000020',
        'approve','self_review_attempt',
        'A creator cannot approve the same target.','platform-policy-v1'
    )$$,
    '42501',
    'T32 target creator cannot review their own target'
);

RESET ROLE;
SELECT set_config('app.actor_id','70000000-0000-4000-8000-000000000001',true);
SELECT set_config('app.request_id','a5200000-0000-4000-8000-000000000511',true);
SET LOCAL ROLE svc_control_api;

SELECT pg_temp.assert_true(
    (
        SELECT NOT replayed
          FROM platform.control_apply_review_v1(
            '30000000-0000-4000-8000-000000000001',
            '70000000-0000-4000-8000-000000000001',
            'a5200000-0000-4000-8000-000000000511',
            'a5200000-0000-4000-8000-000000000021',
            'header','a5200000-0000-4000-8000-000000000020',
            'approve','independent_review',
            'Independent platform review accepted.','platform-policy-v1'
          )
    ),
    'independent reviewer applies a target-derived decision'
);

RESET ROLE;
SELECT set_config('app.tenant_id','',true);
SET LOCAL ROLE svc_control_api;

SELECT pg_temp.assert_true(
    (
        SELECT replayed
          FROM platform.control_apply_review_v1(
            '30000000-0000-4000-8000-000000000001',
            '70000000-0000-4000-8000-000000000001',
            'a5200000-0000-4000-8000-000000000511',
            'a5200000-0000-4000-8000-000000000021',
            'header','a5200000-0000-4000-8000-000000000020',
            'approve','independent_review',
            'Independent platform review accepted.','platform-policy-v1'
          )
    ),
    'exact review retry returns immutable replay evidence'
);

SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM platform.control_apply_review_v1(
        '30000000-0000-4000-8000-000000000001',
        '70000000-0000-4000-8000-000000000001',
        'a5200000-0000-4000-8000-000000000511',
        'a5200000-0000-4000-8000-000000000021',
        'header','a5200000-0000-4000-8000-000000000020',
        'reject','independent_review',
        'Independent platform review accepted.','platform-policy-v1'
    )$$,
    '23505',
    'changed retry is an idempotency conflict'
);

RESET ROLE;

SELECT pg_temp.assert_true(
    (
        SELECT status = 'approved'
          FROM compliance.sender_headers
         WHERE id = 'a5200000-0000-4000-8000-000000000020'
    )
    AND (
        SELECT tenant_id = '40000000-0000-4000-8000-00000000000a'
           AND reviewer_actor_id = '70000000-0000-4000-8000-000000000001'
          FROM compliance.header_reviews
         WHERE id = 'a5200000-0000-4000-8000-000000000021'
    )
    AND EXISTS (
        SELECT 1 FROM audit.events
         WHERE event_type = 'compliance.header_reviewed'
           AND target_id = 'a5200000-0000-4000-8000-000000000020'
           AND tenant_id = '40000000-0000-4000-8000-00000000000a'
           AND actor_id = '70000000-0000-4000-8000-000000000001'
           AND request_id = 'a5200000-0000-4000-8000-000000000511'
    ),
    'review target scope and audit bind tenant, actor and request'
);

ROLLBACK;
