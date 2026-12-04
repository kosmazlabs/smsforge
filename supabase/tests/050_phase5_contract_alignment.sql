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

DO $grant_temp$
DECLARE temp_schema text;
BEGIN
    SELECT nspname INTO STRICT temp_schema FROM pg_namespace WHERE oid = pg_my_temp_schema();
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO svc_control_api', temp_schema);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO svc_control_api', temp_schema);
END;
$grant_temp$;

SELECT pg_temp.assert_true(
    (SELECT owner_role.rolname = 'app_authz_definer' AND procedure.prosecdef
       FROM pg_proc AS procedure
       JOIN pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
       JOIN pg_roles AS owner_role ON owner_role.oid = procedure.proowner
      WHERE namespace.nspname='billing' AND procedure.proname='control_get_payment'),
    '050 replacement preserves the narrow SECURITY DEFINER owner'
);

SELECT pg_temp.assert_true(
    has_function_privilege('svc_control_api',
        'billing.control_get_payment(uuid,uuid,uuid,uuid,uuid)', 'EXECUTE')
    AND NOT has_function_privilege('service_role',
        'billing.control_get_payment(uuid,uuid,uuid,uuid,uuid)', 'EXECUTE')
    AND NOT has_function_privilege('anon',
        'billing.control_get_payment(uuid,uuid,uuid,uuid,uuid)', 'EXECUTE'),
    '050 replacement does not widen execution privileges'
);

SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true);
SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true);
SELECT set_config('app.actor_id','70000000-0000-4000-8000-000000000004',true);
SELECT set_config('app.request_id','a5000000-0000-4000-8000-000000000001',true);
SET LOCAL ROLE svc_control_api;

SELECT billing.control_start_payment(
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '70000000-0000-4000-8000-000000000004',
    'a5000000-0000-4000-8000-000000000001',
    'a5000000-0000-4000-8000-000000000010',
    'a5000000-0000-4000-8000-000000000011',
    'phase5-contract-payment',12550,'TRY',decode(repeat('51',32),'hex'),
    'wallet_top_up',statement_timestamp()
);

SELECT billing.control_apply_payment_attempt(
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '70000000-0000-4000-8000-000000000004',
    'a5000000-0000-4000-8000-000000000001',
    'a5000000-0000-4000-8000-000000000010',
    'a5000000-0000-4000-8000-000000000012',
    'start','phase5-contract-attempt-0001',decode(repeat('52',32),'hex'),
    'unknown',decode(repeat('53',32),'hex'),'payment_unknown',
    'wallet_top_up',statement_timestamp()
);

SELECT pg_temp.assert_true(
    billing.control_get_payment(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '70000000-0000-4000-8000-000000000004',
        'a5000000-0000-4000-8000-000000000001',
        'a5000000-0000-4000-8000-000000000010'
    )->>'reconciliation_required' = 'true',
    'payment detail exposes the same reconciliation-required state as the list projection'
);

SELECT pg_temp.assert_true(
    EXISTS (
        SELECT 1
          FROM jsonb_array_elements(billing.control_list_payments(
            '30000000-0000-4000-8000-000000000001',
            '40000000-0000-4000-8000-00000000000a',
            '70000000-0000-4000-8000-000000000004',
            'a5000000-0000-4000-8000-000000000001',
            NULL,NULL,200,'unknown')) AS item
         WHERE item->>'id'='a5000000-0000-4000-8000-000000000010'
           AND item->>'reconciliation_required'='true'
    ),
    'payment list and detail reconciliation projections remain in parity'
);

RESET ROLE;
ROLLBACK;
