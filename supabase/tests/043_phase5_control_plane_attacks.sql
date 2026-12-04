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
        SELECT count(*) = 22
           AND bool_and(procedure.prosecdef)
           AND bool_and(owner_role.rolname = 'app_authz_definer')
           AND bool_and(EXISTS (
                SELECT 1 FROM unnest(procedure.proconfig) AS setting
                 WHERE setting LIKE 'search_path=%'
                   AND setting NOT LIKE '%public%'
                   AND setting NOT LIKE '%$user%'
           ))
        FROM pg_proc AS procedure
        JOIN pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
        JOIN pg_roles AS owner_role ON owner_role.oid = procedure.proowner
        WHERE namespace.nspname IN ('billing','reporting')
          AND procedure.proname LIKE 'control\_%' ESCAPE '\'
    ),
    'all Phase 5 control RPCs are narrowly owned SECURITY DEFINER functions with fixed search_path'
);

SELECT pg_temp.assert_true(
    has_function_privilege('svc_control_api',
        'billing.control_start_payment(uuid,uuid,uuid,uuid,uuid,uuid,text,bigint,text,bytea,text,timestamptz)', 'EXECUTE')
    AND has_function_privilege('svc_control_api',
        'billing.control_resolve_settlement_difference(uuid,uuid,uuid,uuid,uuid,uuid,text,text,text,timestamptz)', 'EXECUTE')
    AND has_function_privilege('svc_control_api',
        'reporting.control_enqueue_export(uuid,uuid,uuid,uuid,uuid,text,text,jsonb,text,text,timestamptz)', 'EXECUTE')
    AND NOT has_function_privilege('service_role',
        'billing.control_start_payment(uuid,uuid,uuid,uuid,uuid,uuid,text,bigint,text,bytea,text,timestamptz)', 'EXECUTE')
    AND NOT has_function_privilege('anon',
        'reporting.control_enqueue_export(uuid,uuid,uuid,uuid,uuid,text,text,jsonb,text,text,timestamptz)', 'EXECUTE'),
    'only the control API runtime can invoke Phase 5 control RPCs'
);

SELECT pg_temp.assert_true(
    NOT has_table_privilege('svc_control_api','billing.wallet_balances','SELECT')
    AND NOT has_table_privilege('svc_control_api','billing.payments','INSERT')
    AND NOT has_table_privilege('svc_control_api','billing.payments','UPDATE')
    AND NOT has_table_privilege('svc_control_api','billing.ledger_transactions','SELECT')
    AND NOT has_table_privilege('svc_control_api','billing.price_lists','INSERT')
    AND NOT has_table_privilege('svc_control_api','reporting.export_jobs','SELECT')
    AND NOT has_table_privilege('service_role','billing.payments','SELECT'),
    'T31 runtime and browser-facing roles have no direct Phase 5 data-plane privileges'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
          FROM information_schema.columns
         WHERE table_schema IN ('billing','reporting')
           AND column_name IN ('pan','card_number','cvv','cvc','cardholder','payment_method_token','raw_url','signed_url')
    ),
    'payment/export persistence contains no raw card token or durable signed URL columns'
);

SELECT pg_temp.assert_true(
    EXISTS (
        SELECT 1 FROM iam.roles AS role
        JOIN iam.role_permissions AS mapping ON mapping.role_id=role.id
        JOIN iam.permissions AS permission ON permission.id=mapping.permission_id
        WHERE role.code='finance' AND role.tenant_id IS NULL
        GROUP BY role.id
        HAVING bool_and(permission.code NOT IN (
            'finance.pricing.manage','finance.pricing.approve','finance.taxes.manage',
            'finance.taxes.approve','finance.reconciliation.manage'
        ))
           AND count(*) = 10
    )
    AND EXISTS (
        SELECT 1 FROM iam.roles AS role
        JOIN iam.role_permissions AS mapping ON mapping.role_id=role.id
        JOIN iam.permissions AS permission ON permission.id=mapping.permission_id
        WHERE role.code='platform_finance' AND role.tenant_id IS NULL
          AND permission.code IN (
            'finance.pricing.manage','finance.pricing.approve','finance.taxes.manage',
            'finance.taxes.approve','finance.reconciliation.manage'
          )
        GROUP BY role.id HAVING count(*)=5
    ),
    'finance role is tenant-operational while platform finance carries the five privileged approval capabilities'
);

SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true);
SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true);
SELECT set_config('app.actor_id','',true);
SELECT set_config('app.request_id','a4300000-0000-4000-8000-000000000001',true);
SET LOCAL ROLE svc_control_api;

SELECT pg_temp.assert_sqlstate(
    $$SELECT billing.control_wallets(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '70000000-0000-4000-8000-000000000004',
        'a4300000-0000-4000-8000-000000000001')$$,
    '42501',
    'missing transaction-local actor fails closed'
);

RESET ROLE;
SELECT set_config('app.actor_id','70000000-0000-4000-8000-000000000004',true);
SET LOCAL ROLE svc_control_api;

SELECT pg_temp.assert_sqlstate(
    $$SELECT billing.control_wallets(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000b',
        '70000000-0000-4000-8000-000000000004',
        'a4300000-0000-4000-8000-000000000001')$$,
    '42501',
    'T2 a cross-tenant RPC argument cannot override transaction-local tenant context'
);

SELECT pg_temp.assert_true(
    billing.control_start_payment(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '70000000-0000-4000-8000-000000000004',
        'a4300000-0000-4000-8000-000000000001',
        'a4300000-0000-4000-8000-000000000010',
        'a4300000-0000-4000-8000-000000000011',
        'phase5-control-payment',12550,'TRY',decode(repeat('11',32),'hex'),
        'wallet_top_up',statement_timestamp()
    )->>'status' = 'initiated',
    'valid finance actor creates only a token-hash-backed initiated payment'
);

SELECT pg_temp.assert_true(
    billing.control_apply_payment_attempt(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '70000000-0000-4000-8000-000000000004',
        'a4300000-0000-4000-8000-000000000001',
        'a4300000-0000-4000-8000-000000000010',
        'a4300000-0000-4000-8000-000000000012',
        'start','phase5-attempt-key-000001',decode(repeat('22',32),'hex'),
        'requires_action',decode(repeat('33',32),'hex'),NULL,
        'wallet_top_up',statement_timestamp()
    )->>'status' = 'requires_action',
    '3-D Secure requires-action state is persisted atomically without claiming success'
);

SELECT pg_temp.assert_sqlstate(
    $$UPDATE billing.payments SET status='succeeded'
      WHERE id='a4300000-0000-4000-8000-000000000010'$$,
    '42501',
    'T31 direct payment state bypass is denied to control API runtime'
);

RESET ROLE;
SELECT pg_temp.assert_true(
    EXISTS (
        SELECT 1 FROM audit.events
         WHERE tenant_id='40000000-0000-4000-8000-00000000000a'
           AND actor_id='70000000-0000-4000-8000-000000000004'
           AND request_id='a4300000-0000-4000-8000-000000000001'
           AND event_type IN ('finance.payment_changed','finance.payment_attempt_recorded')
    ),
    'valid payment flow emits actor/request-bound PII-free audit evidence'
);

SELECT set_config('app.actor_id','70000000-0000-4000-8000-000000000007',true);
SELECT set_config('app.request_id','a4300000-0000-4000-8000-000000000002',true);
SET LOCAL ROLE svc_control_api;

SELECT pg_temp.assert_sqlstate(
    $$SELECT billing.control_start_payment(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '70000000-0000-4000-8000-000000000007',
        'a4300000-0000-4000-8000-000000000002',
        'a4300000-0000-4000-8000-000000000020',
        'a4300000-0000-4000-8000-000000000021',
        'analyst-payment-tamper',1,'TRY',decode(repeat('44',32),'hex'),
        'wallet_top_up',statement_timestamp())$$,
    '22023',
    'T30 report analyst cannot start or tamper with payments'
);

SELECT pg_temp.assert_true(
    reporting.control_report(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '70000000-0000-4000-8000-000000000007',
        'a4300000-0000-4000-8000-000000000002',
        'cost','2026-08-01 00:00:00+00','2026-08-02 00:00:00+00'
    )->>'source_of_truth' = 'postgresql',
    'bounded financial report remains PostgreSQL-source-of-truth'
);

SELECT pg_temp.assert_sqlstate(
    $$SELECT reporting.control_report(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '70000000-0000-4000-8000-000000000007',
        'a4300000-0000-4000-8000-000000000002',
        'cost','2025-01-01 00:00:00+00','2026-08-01 00:00:00+00')$$,
    '42501',
    'unbounded report windows fail closed before aggregation'
);

WITH call_times AS MATERIALIZED (
    SELECT statement_timestamp() - interval '30 seconds' AS initial_at,
           statement_timestamp() AS replay_at
), initial_call AS MATERIALIZED (
    SELECT call_times.*,
           reporting.control_enqueue_export(
               '30000000-0000-4000-8000-000000000001',
               '40000000-0000-4000-8000-00000000000a',
               '70000000-0000-4000-8000-000000000007',
               'a4300000-0000-4000-8000-000000000002',
               'a4300000-0000-4000-8000-000000000030',
               'cost','csv','{"from":"2026-08-01","until":"2026-08-02"}'::jsonb,
               'phase5-export-key-000001','monthly_export',call_times.initial_at
           ) AS response
      FROM call_times
), replay_call AS MATERIALIZED (
    SELECT initial_call.*,
           reporting.control_enqueue_export(
               '30000000-0000-4000-8000-000000000001',
               '40000000-0000-4000-8000-00000000000a',
               '70000000-0000-4000-8000-000000000007',
               'a4300000-0000-4000-8000-000000000002',
               'a4300000-0000-4000-8000-000000000030',
               'cost','csv','{"from":"2026-08-01","until":"2026-08-02"}'::jsonb,
               'phase5-export-key-000001','monthly_export',initial_call.replay_at
           ) AS replay_response
      FROM initial_call
)
SELECT pg_temp.assert_true(
    response->>'status' = 'pending'
    AND response->>'replayed' = 'false'
    AND replay_response->>'replayed' = 'true'
    AND (response->>'requested_at')::timestamptz = initial_at
    AND (replay_response->>'requested_at')::timestamptz = initial_at
    AND (replay_response->>'requested_at')::timestamptz <> replay_at,
    'export replay returns the durable job timestamp and ignores the later replay call time'
)
FROM replay_call;

RESET ROLE;
SELECT set_config('app.actor_id','70000000-0000-4000-8000-000000000002',true);
SELECT set_config('app.request_id','a4300000-0000-4000-8000-000000000003',true);
SET LOCAL ROLE svc_control_api;

SELECT pg_temp.assert_sqlstate(
    $$SELECT billing.control_create_price_list(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '70000000-0000-4000-8000-000000000002',
        'a4300000-0000-4000-8000-000000000003',
        'a4300000-0000-4000-8000-000000000040','self approval','TRY',
        statement_timestamp()+interval '1 day',NULL,
        '70000000-0000-4000-8000-000000000002',decode(repeat('55',32),'hex'),
        '[{"id":"a4300000-0000-4000-8000-000000000041","operator_code":"MOCK","message_class":"transactional","min_segments":1,"unit_minor":5,"capability_snapshot":{}}]'::jsonb,
        'pricing_approval',statement_timestamp())$$,
    '42501',
    'T32 pricing creator cannot approve their own version'
);

ROLLBACK;
