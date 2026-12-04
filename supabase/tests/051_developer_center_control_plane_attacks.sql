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
        SELECT count(*) = 9
           AND bool_and(procedure.prosecdef)
           AND bool_and(owner_role.rolname = 'app_authz_definer')
           AND bool_and(EXISTS (
                SELECT 1 FROM unnest(procedure.proconfig) AS setting
                 WHERE setting = 'search_path=""'
           ))
          FROM pg_proc AS procedure
          JOIN pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
          JOIN pg_roles AS owner_role ON owner_role.oid = procedure.proowner
         WHERE namespace.nspname IN ('iam','messaging')
           AND procedure.proname LIKE 'control\_developer\_%' ESCAPE '\'
    ),
    'all public Developer Center RPCs have a narrow owner and empty search_path'
);

SELECT pg_temp.assert_true(
    has_function_privilege('svc_control_api',
        'iam.control_developer_api_keys(uuid,uuid,uuid,uuid)', 'EXECUTE')
    AND has_function_privilege('svc_control_api',
        'iam.control_developer_api_key_create_v1(uuid,uuid,uuid,uuid,text,bytea,uuid,uuid,text,bytea,integer,text[],text[],timestamptz,timestamptz)', 'EXECUTE')
    AND has_function_privilege('svc_control_api',
        'iam.control_developer_smpp_create_v1(uuid,uuid,uuid,uuid,text,bytea,uuid,uuid,text,bytea,uuid,cidr[],text[],integer,integer,integer,timestamptz,uuid[])', 'EXECUTE')
    AND has_function_privilege('svc_control_api',
        'messaging.control_developer_webhook_disable_v1(uuid,uuid,uuid,uuid,text,bytea,uuid,text)', 'EXECUTE')
    AND NOT has_function_privilege('service_role',
        'iam.control_developer_api_keys(uuid,uuid,uuid,uuid)', 'EXECUTE')
    AND NOT has_function_privilege('anon',
        'messaging.control_developer_webhooks(uuid,uuid,uuid,uuid)', 'EXECUTE'),
    'only control-api can execute Developer Center RPCs'
);

SELECT pg_temp.assert_true(
    NOT has_table_privilege('svc_control_api','iam.developer_mutation_claims','SELECT')
    AND NOT has_table_privilege('svc_control_api','iam.api_keys','SELECT')
    AND NOT has_table_privilege('svc_control_api','iam.smpp_systems','SELECT')
    AND NOT has_table_privilege('svc_control_api','messaging.webhook_endpoints','SELECT')
    AND NOT has_table_privilege('service_role','iam.developer_mutation_claims','SELECT')
    AND (
        SELECT relrowsecurity AND relforcerowsecurity
          FROM pg_class AS relation
          JOIN pg_namespace AS namespace ON namespace.oid=relation.relnamespace
         WHERE namespace.nspname='iam' AND relation.relname='developer_mutation_claims'
    ),
    'Developer Center tables stay FORCE-RLS and outside the runtime data plane'
);

INSERT INTO messaging.webhook_endpoints (
    deployment_id,tenant_id,id,endpoint_url,secret_ref,subscribed_events,
    site_id,deployment_epoch,verified_at
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'd5100000-0000-4000-8000-000000000001',
    'https://developer.example.test/events',
    'vault://webhooks/developer/051',
    ARRAY['message.delivered','message.failed'],
    'd5100000-0000-4000-8000-000000000010', 1, statement_timestamp()
);

SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true);
SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true);
SELECT set_config('app.actor_id','70000000-0000-4000-8000-000000000002',true);
SELECT set_config('app.request_id','d5100000-0000-4000-8000-000000000099',true);
SET LOCAL ROLE svc_control_api;

SELECT pg_temp.assert_true(
    position('secret_ref' IN messaging.control_developer_webhooks(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '70000000-0000-4000-8000-000000000002',
        'd5100000-0000-4000-8000-000000000099'
    )::text) = 0
    AND position('vault://' IN messaging.control_developer_webhooks(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '70000000-0000-4000-8000-000000000002',
        'd5100000-0000-4000-8000-000000000099'
    )::text) = 0,
    'webhook projection never exposes the secret reference'
);

SELECT pg_temp.assert_true(
    position('50000000-0000-4000-8000-00000000000b' IN iam.control_developer_catalog(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '70000000-0000-4000-8000-000000000002',
        'd5100000-0000-4000-8000-000000000099'
    )::text) = 0,
    'catalog projection cannot cross tenant boundaries'
);

SELECT pg_temp.assert_true(
    iam.control_developer_api_key_create_v1(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '70000000-0000-4000-8000-000000000002',
        'd5100000-0000-4000-8000-000000000099',
        'developer-api-key-create-051',decode(repeat('51',32),'hex'),
        'd5110000-0000-4000-8000-000000000001',
        '50000000-0000-4000-8000-00000000000a','sk_dev051_prefix',
        decode(repeat('52',32),'hex'),1,ARRAY['tenant.read','message.read'],
        ARRAY['127.0.0.1/32'],statement_timestamp()+interval '30 days',statement_timestamp()
    ) = 'created',
    'first API key request claims and creates atomically'
);

SELECT pg_temp.assert_true(
    iam.control_developer_api_key_create_v1(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '70000000-0000-4000-8000-000000000002',
        'd5100000-0000-4000-8000-000000000099',
        'developer-api-key-create-051',decode(repeat('51',32),'hex'),
        'd5110000-0000-4000-8000-000000000002',
        '50000000-0000-4000-8000-00000000000a','sk_dev051_retry',
        decode(repeat('53',32),'hex'),1,ARRAY['tenant.read','message.read'],
        ARRAY['127.0.0.1/32'],statement_timestamp()+interval '30 days',statement_timestamp()
    ) = 'replay',
    'exact API key retry cannot create or reveal a second secret'
);

SELECT pg_temp.assert_true(
    iam.control_developer_api_key_create_v1(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '70000000-0000-4000-8000-000000000002',
        'd5100000-0000-4000-8000-000000000099',
        'developer-api-key-create-051',decode(repeat('54',32),'hex'),
        'd5110000-0000-4000-8000-000000000003',
        '50000000-0000-4000-8000-00000000000a','sk_dev051_conflict',
        decode(repeat('55',32),'hex'),1,ARRAY['tenant.read'],
        ARRAY['127.0.0.1/32'],statement_timestamp()+interval '30 days',statement_timestamp()
    ) = 'conflict',
    'changed API key retry is rejected as an idempotency conflict'
);

SELECT pg_temp.assert_sqlstate(
    $$SELECT iam.control_developer_api_key_create_v1(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '70000000-0000-4000-8000-000000000002',
        'd5100000-0000-4000-8000-000000000099',
        'developer-api-key-send-051',decode(repeat('56',32),'hex'),
        'd5110000-0000-4000-8000-000000000004',
        '50000000-0000-4000-8000-00000000000a','sk_dev051_send',
        decode(repeat('57',32),'hex'),1,ARRAY['message.send'],
        ARRAY['127.0.0.1/32'],statement_timestamp()+interval '30 days',statement_timestamp()
    )$$,
    '42501','Developer Center cannot mint send-capable API keys'
);

SELECT pg_temp.assert_true(
    iam.control_developer_smpp_create_v1(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '70000000-0000-4000-8000-000000000002',
        'd5100000-0000-4000-8000-000000000099',
        'developer-smpp-create-051',decode(repeat('58',32),'hex'),
        'd5120000-0000-4000-8000-000000000001',
        '50000000-0000-4000-8000-00000000000a','dev051',
        convert_to('DevSMPPSecret123!','UTF8'),
        '80000000-0000-4000-8000-000000000001',ARRAY['127.0.0.1/32'::cidr],
        ARRAY['transactional','otp'],100,2,20,statement_timestamp()+interval '30 days',
        ARRAY['81000000-0000-4000-8000-000000000001'::uuid]
    ) = 'created',
    'SMPP credential is created through the bounded bcrypt RPC'
);

SELECT pg_temp.assert_true(
    iam.control_developer_smpp_create_v1(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '70000000-0000-4000-8000-000000000002',
        'd5100000-0000-4000-8000-000000000099',
        'developer-smpp-create-051',decode(repeat('58',32),'hex'),
        'd5120000-0000-4000-8000-000000000002',
        '50000000-0000-4000-8000-00000000000a','dev051retry',
        convert_to('NeverRevealedRetry1!','UTF8'),
        '80000000-0000-4000-8000-000000000001',ARRAY['127.0.0.1/32'::cidr],
        ARRAY['transactional'],100,2,20,statement_timestamp()+interval '30 days',
        ARRAY['81000000-0000-4000-8000-000000000001'::uuid]
    ) = 'replay',
    'SMPP create retry cannot persist or reveal a replacement password'
);

SELECT pg_temp.assert_true(
    messaging.control_developer_webhook_disable_v1(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '70000000-0000-4000-8000-000000000002',
        'd5100000-0000-4000-8000-000000000099',
        'developer-webhook-disable-051',decode(repeat('59',32),'hex'),
        'd5100000-0000-4000-8000-000000000001','operator_request'
    ) = 'created',
    'verified webhook can be disabled through the bounded mutation'
);

SELECT pg_temp.assert_sqlstate(
    $$SELECT iam.control_developer_catalog(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000b',
        '70000000-0000-4000-8000-000000000002',
        'd5100000-0000-4000-8000-000000000099'
    )$$,
    '42501','mismatched tenant argument cannot escape server context'
);

SELECT pg_temp.assert_sqlstate(
    $$SELECT count(*) FROM iam.developer_mutation_claims$$,
    '42501','runtime cannot query idempotency claims directly'
);

RESET ROLE;

SELECT pg_temp.assert_true(
    (SELECT count(*) = 1 FROM iam.api_keys WHERE visible_prefix='sk_dev051_prefix')
    AND NOT EXISTS (SELECT 1 FROM iam.api_keys WHERE visible_prefix IN ('sk_dev051_retry','sk_dev051_conflict'))
    AND (SELECT password_hash <> 'DevSMPPSecret123!'
           FROM iam.smpp_systems WHERE id='d5120000-0000-4000-8000-000000000001')
    AND (SELECT status='disabled' AND disabled_at IS NOT NULL
           FROM messaging.webhook_endpoints WHERE id='d5100000-0000-4000-8000-000000000001'),
    'only first mutations persist and no SMPP plaintext is stored'
);

SELECT pg_temp.assert_true(
    (SELECT count(*) = 3
       FROM audit.events
      WHERE target_id IN (
        'd5110000-0000-4000-8000-000000000001'::uuid,
        'd5120000-0000-4000-8000-000000000001'::uuid,
        'd5100000-0000-4000-8000-000000000001'::uuid
      )
        AND metadata::text !~ '(secret|password_hash|visible_prefix|endpoint_url|vault://)')
    AND (SELECT count(*) = 3
           FROM iam.developer_mutation_claims
          WHERE actor_id='70000000-0000-4000-8000-000000000002'),
    'successful mutations emit secret-free audit and append-only claims only'
);

SELECT pg_temp.assert_sqlstate(
    $$UPDATE iam.developer_mutation_claims SET operation='developer.api_key.revoke'$$,
    '55000','mutation claims are immutable even for their owner path'
);

ROLLBACK;
