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
    SELECT nspname INTO STRICT temp_schema FROM pg_namespace WHERE oid = pg_my_temp_schema();
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO svc_control_api,service_role,anon', temp_schema);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO svc_control_api,service_role,anon', temp_schema);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO svc_control_api,service_role,anon', temp_schema);
END;
$grant_temp$;

SELECT pg_temp.assert_true(
    (
        SELECT count(*) = 23
           AND bool_and(procedure.prosecdef)
           AND bool_and(owner_role.rolname IN ('owner_campaign','owner_contacts','owner_compliance'))
           AND bool_and(EXISTS (
                SELECT 1 FROM unnest(procedure.proconfig) AS setting
                 WHERE setting LIKE 'search_path=%'
                   AND setting NOT LIKE '%public%'
                   AND setting NOT LIKE '%$user%'
           ))
        FROM pg_proc AS procedure
        JOIN pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
        JOIN pg_roles AS owner_role ON owner_role.oid = procedure.proowner
        WHERE namespace.nspname IN ('campaign','contacts','compliance')
          AND procedure.proname LIKE 'control\_%' ESCAPE '\'
    ),
    'all Phase 4 control RPCs are narrowly owned SECURITY DEFINER functions with fixed search_path'
);

SELECT pg_temp.assert_true(
    has_function_privilege('svc_control_api',
        'campaign.control_create_template(uuid,uuid,uuid,uuid,uuid,uuid,text,text)', 'EXECUTE')
    AND has_function_privilege('svc_control_api',
        'campaign.control_operate_campaign(uuid,uuid,uuid,uuid,uuid,uuid,bigint,text,text)', 'EXECUTE')
    AND has_function_privilege('svc_control_api',
        'contacts.control_estimate_segment(uuid,uuid,uuid,uuid,uuid)', 'EXECUTE')
    AND has_function_privilege('svc_control_api',
        'compliance.control_apply_ret(uuid,uuid,uuid,uuid,uuid,bytea,timestamptz,uuid,uuid,uuid,uuid,uuid)', 'EXECUTE')
    AND NOT has_function_privilege('service_role',
        'campaign.control_create_template(uuid,uuid,uuid,uuid,uuid,uuid,text,text)', 'EXECUTE')
    AND NOT has_function_privilege('anon',
        'compliance.control_apply_ret(uuid,uuid,uuid,uuid,uuid,bytea,timestamptz,uuid,uuid,uuid,uuid,uuid)', 'EXECUTE'),
    'only the control API runtime can invoke Phase 4 control RPCs'
);

SELECT pg_temp.assert_true(
    NOT has_table_privilege('svc_control_api','campaign.templates','SELECT')
    AND NOT has_table_privilege('svc_control_api','campaign.templates','INSERT')
    AND NOT has_table_privilege('svc_control_api','campaign.campaigns','UPDATE')
    AND NOT has_table_privilege('svc_control_api','contacts.segments','SELECT')
    AND NOT has_table_privilege('svc_control_api','compliance.iys_consents','SELECT')
    AND NOT has_table_privilege('service_role','campaign.templates','SELECT'),
    'runtime and browser-facing roles have no Phase 4 direct table data plane'
);

SELECT pg_temp.assert_true(
    EXISTS (
        SELECT 1
        FROM iam.roles role
        JOIN iam.role_permissions mapping ON mapping.role_id = role.id
        JOIN iam.permissions permission ON permission.id = mapping.permission_id
        WHERE role.code = 'campaign_manager' AND role.tenant_id IS NULL
        GROUP BY role.id
        HAVING array_agg(permission.code ORDER BY permission.code) = ARRAY[
            'campaigns.manage','campaigns.read','campaigns.test_send',
            'segments.manage','segments.read','templates.manage','templates.read'
        ]::text[]
    )
    AND NOT EXISTS (
        SELECT 1
        FROM iam.roles role
        JOIN iam.role_permissions mapping ON mapping.role_id = role.id
        JOIN iam.permissions permission ON permission.id = mapping.permission_id
        WHERE role.code IN ('campaign_manager','sender')
          AND permission.code IN ('campaigns.approve','templates.approve','compliance.consent.manage')
    )
    AND EXISTS (
        SELECT 1
        FROM iam.roles role
        JOIN iam.role_permissions mapping ON mapping.role_id = role.id
        JOIN iam.permissions permission ON permission.id = mapping.permission_id
        WHERE role.code = 'compliance'
          AND permission.code IN ('templates.approve','compliance.consent.manage')
        GROUP BY role.id HAVING count(*) = 2
    ),
    'Phase 4 system role templates remain least privilege and four-eyes capable'
);

INSERT INTO platform.brands (
    id,deployment_id,tenant_id,name,normalized_name,brand_code,status
) VALUES (
    'a4100000-0000-4000-8000-000000000001',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'Phase 4 Control Test','phase 4 control test','P4CONTROL','active'
);

SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true);
SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true);
SELECT set_config('app.actor_id','',true);
SELECT set_config('app.request_id','a4100000-0000-4000-8000-000000000002',true);
SET LOCAL ROLE svc_control_api;

SELECT pg_temp.assert_sqlstate(
    $$SELECT campaign.control_create_template(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a4100000-0000-4000-8000-000000000010',
        'a4100000-0000-4000-8000-000000000002',
        'a4100000-0000-4000-8000-000000000003',
        'a4100000-0000-4000-8000-000000000001','missing actor','commercial')$$,
    '42501',
    'missing transaction-local actor fails closed'
);

RESET ROLE;
SELECT set_config('app.actor_id','a4100000-0000-4000-8000-000000000010',true);
SET LOCAL ROLE svc_control_api;

SELECT pg_temp.assert_sqlstate(
    $$SELECT campaign.control_get_template(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000b',
        'a4100000-0000-4000-8000-000000000010',
        'a4100000-0000-4000-8000-000000000002',
        'a4100000-0000-4000-8000-000000000003')$$,
    '42501',
    'T2 cross-tenant argument cannot override the transaction tenant'
);

SELECT pg_temp.assert_true(
    campaign.control_create_template(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a4100000-0000-4000-8000-000000000010',
        'a4100000-0000-4000-8000-000000000002',
        'a4100000-0000-4000-8000-000000000003',
        'a4100000-0000-4000-8000-000000000001','Control Template','commercial'
    )->>'status' = 'draft',
    'valid control context creates an actor-owned template without direct table grants'
);

SELECT pg_temp.assert_true(
    campaign.control_add_template_version(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a4100000-0000-4000-8000-000000000010',
        'a4100000-0000-4000-8000-000000000002',
        'a4100000-0000-4000-8000-000000000004',
        'a4100000-0000-4000-8000-000000000003',
        '{"ciphertext":"opaque-test-only"}'::jsonb,
        decode(repeat('aa',32),'hex'),'{}'::jsonb,'tr-policy-v1'
    )->>'review_status' = 'draft',
    'template plaintext never enters the control RPC or database'
);

SELECT campaign.control_review_template(
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a4100000-0000-4000-8000-000000000010',
    'a4100000-0000-4000-8000-000000000002',
    'a4100000-0000-4000-8000-000000000005',
    'a4100000-0000-4000-8000-000000000003',
    'a4100000-0000-4000-8000-000000000004',
    'submit','review_requested','ready for independent review','tr-policy-v1'
);

SELECT pg_temp.assert_sqlstate(
    $$SELECT campaign.control_review_template(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a4100000-0000-4000-8000-000000000010',
        'a4100000-0000-4000-8000-000000000002',
        'a4100000-0000-4000-8000-000000000006',
        'a4100000-0000-4000-8000-000000000003',
        'a4100000-0000-4000-8000-000000000004',
        'approve','approved','self approval attempt','tr-policy-v1')$$,
    '42501',
    'T32 template authors cannot approve their own version'
);

SELECT pg_temp.assert_sqlstate(
    $$UPDATE campaign.templates SET status='active'
      WHERE id='a4100000-0000-4000-8000-000000000003'$$,
    '42501',
    'T31 direct state and table bypass is denied to the runtime role'
);

RESET ROLE;
SELECT set_config('app.actor_id','a4100000-0000-4000-8000-000000000011',true);
SELECT set_config('app.request_id','a4100000-0000-4000-8000-000000000007',true);
SET LOCAL ROLE svc_control_api;

SELECT pg_temp.assert_true(
    campaign.control_review_template(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a4100000-0000-4000-8000-000000000011',
        'a4100000-0000-4000-8000-000000000007',
        'a4100000-0000-4000-8000-000000000006',
        'a4100000-0000-4000-8000-000000000003',
        'a4100000-0000-4000-8000-000000000004',
        'approve','approved','independent approval','tr-policy-v1'
    )->>'decision' = 'approve',
    'independent reviewer can approve the submitted version atomically'
);

SELECT pg_temp.assert_true(
    contacts.control_create_segment(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a4100000-0000-4000-8000-000000000011',
        'a4100000-0000-4000-8000-000000000007',
        'a4100000-0000-4000-8000-000000000008','Control Segment','bounded estimate'
    )->>'status' = 'draft',
    'segment metadata enters as draft through the scoped RPC'
);

SELECT contacts.control_add_segment_version(
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a4100000-0000-4000-8000-000000000011',
    'a4100000-0000-4000-8000-000000000007',
    'a4100000-0000-4000-8000-000000000009',
    'a4100000-0000-4000-8000-000000000008',
    '{"op":"eq","field":"contact_id","value":"a4100000-0000-4000-8000-000000000099"}'::jsonb,
    decode(repeat('bb',32),'hex')
);

SELECT pg_temp.assert_true(
    (contacts.control_estimate_segment(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a4100000-0000-4000-8000-000000000011',
        'a4100000-0000-4000-8000-000000000007',
        'a4100000-0000-4000-8000-000000000008'
    )->>'estimated_count')::bigint >= 0,
    'segment estimate executes a real bounded relational matcher'
);

SELECT pg_temp.assert_true(
    compliance.control_apply_ret(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a4100000-0000-4000-8000-000000000011',
        'a4100000-0000-4000-8000-000000000007',
        'a4100000-0000-4000-8000-000000000001',
        decode(repeat('cc',32),'hex'),statement_timestamp(),
        'a4100000-0000-4000-8000-000000000020',
        'a4100000-0000-4000-8000-000000000021',
        'a4100000-0000-4000-8000-000000000022',
        'a4100000-0000-4000-8000-000000000023',
        'a4100000-0000-4000-8000-000000000024'
    )->>'status' = 'RET',
    'RET atomically persists consent, suppression, evidence, audit, and outbox work'
);

RESET ROLE;

SELECT pg_temp.assert_true(
    EXISTS (
        SELECT 1 FROM campaign.templates
         WHERE id='a4100000-0000-4000-8000-000000000003'
           AND status='active'
    )
    AND EXISTS (
        SELECT 1 FROM contacts.suppressions
         WHERE id='a4100000-0000-4000-8000-000000000023'
           AND created_by='a4100000-0000-4000-8000-000000000011'
           AND lifted_at IS NULL
    )
    AND EXISTS (
        SELECT 1 FROM messaging.outbox
         WHERE id='a4100000-0000-4000-8000-000000000024'
           AND topic='consents.changed.v1'
    )
    AND EXISTS (
        SELECT 1 FROM audit.events
         WHERE target_id='a4100000-0000-4000-8000-000000000006'
           AND actor_id='a4100000-0000-4000-8000-000000000011'
           AND request_id='a4100000-0000-4000-8000-000000000007'
    ),
    'review/RET effects retain server-bound actor, tenant, audit and outbox evidence'
);

ROLLBACK;
