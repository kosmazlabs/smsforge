\set ON_ERROR_STOP on
BEGIN;

CREATE FUNCTION pg_temp.assert_true(condition boolean, description text)
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    IF condition IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'assertion failed: %', description;
    END IF;
END;
$$;

CREATE FUNCTION pg_temp.assert_sqlstate(statement text, expected_state text, description text)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE actual_state text;
BEGIN
    BEGIN EXECUTE statement;
    EXCEPTION WHEN OTHERS THEN GET STACKED DIAGNOSTICS actual_state = RETURNED_SQLSTATE;
    END;
    IF actual_state IS DISTINCT FROM expected_state THEN
        RAISE EXCEPTION 'assertion failed: % (expected %, got %)',
            description, expected_state, coalesce(actual_state, 'no error');
    END IF;
END;
$$;

DO $grant_temp$
DECLARE temp_schema text; role_name text;
BEGIN
    SELECT nspname INTO STRICT temp_schema FROM pg_namespace WHERE oid = pg_my_temp_schema();
    FOREACH role_name IN ARRAY ARRAY['svc_billing','svc_routing','svc_ingest'] LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', temp_schema, role_name);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO %I', temp_schema, role_name);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO %I', temp_schema, role_name);
    END LOOP;
END;
$grant_temp$;

SELECT pg_temp.assert_true(
    has_function_privilege('svc_billing',
        'messaging.pipeline_billing_replayed_v1(uuid,uuid,bytea)', 'EXECUTE')
    AND has_function_privilege('svc_billing',
        'messaging.apply_pipeline_billing_v1(uuid,uuid,text,integer,uuid,bytea,jsonb,uuid,text,bytea)',
        'EXECUTE')
    AND NOT has_function_privilege('svc_routing',
        'messaging.apply_pipeline_billing_v1(uuid,uuid,text,integer,uuid,bytea,jsonb,uuid,text,bytea)',
        'EXECUTE')
    AND NOT has_function_privilege('svc_billing',
        'billing.reserve_pipeline_message_v1(uuid,uuid,uuid,bigint,text,bytea,timestamptz,uuid)',
        'EXECUTE')
    AND NOT has_table_privilege('svc_billing', 'billing.wallet_holds', 'INSERT')
    AND NOT has_table_privilege('svc_billing', 'messaging.pipeline_stage_receipts', 'INSERT')
    AND NOT has_table_privilege('service_role', 'billing.wallet_holds', 'SELECT'),
    'billing runtime receives only its closed pipeline and existing finance RPC surfaces'
);

SELECT pg_temp.assert_true(NOT EXISTS (
    SELECT 1
      FROM pg_proc AS procedure
      JOIN pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
      JOIN pg_roles AS owner_role ON owner_role.oid = procedure.proowner
     WHERE (namespace.nspname, procedure.proname) IN (
            ('billing', 'reserve_pipeline_message_v1'),
            ('messaging', 'pipeline_billing_replayed_v1'),
            ('messaging', 'apply_pipeline_billing_v1')
       )
       AND (
            NOT procedure.prosecdef
            OR owner_role.rolname <> CASE WHEN namespace.nspname = 'billing'
                 THEN 'app_authz_definer' ELSE 'owner_messaging' END
            OR NOT EXISTS (
                SELECT 1 FROM unnest(procedure.proconfig) AS setting
                 WHERE setting LIKE 'search_path=%' AND setting NOT LIKE '%public%'
            )
       )
), 'billing pipeline definers are NOLOGIN roles with a fixed non-public search_path');

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.actor_id', '95000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.request_id', 'a4500000-0000-4000-8000-000000000001', true);

SET LOCAL ROLE svc_billing;
SELECT pg_temp.assert_true(NOT billing.ledger_open_wallet(
    '40000000-0000-4000-8000-00000000000a',
    'b4500000-0000-4000-8000-000000000001', 'XTS',
    '95000000-0000-4000-8000-00000000000a',
    'billing pipeline fixture wallet', statement_timestamp()
), 'fixture wallet is opened through the bounded finance RPC');
SELECT pg_temp.assert_true((SELECT NOT replayed FROM billing.ledger_top_up(
    '40000000-0000-4000-8000-00000000000a',
    'b4500000-0000-4000-8000-000000000001',
    'billing-pipeline-topup', 'billing-pipeline-payment', 50, 'XTS',
    '95000000-0000-4000-8000-00000000000a',
    'confirmed billing pipeline fixture payment', statement_timestamp()
)), 'fixture wallet receives an exact integer-minor balance');
RESET ROLE;

INSERT INTO messaging.messages (
    deployment_id, tenant_id, id, destination_token,
    encrypted_destination_ref, encrypted_body_ref, message_class,
    encoding, encoded_units, segments, state, duplicate_policy, request_hash,
    route_id, price_version, quote_snapshot_hash, quoted_amount_minor, quoted_currency
) VALUES
(
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a4500000-0000-4000-8000-000000000010', decode(repeat('45',32),'hex'),
    'enc://phase5/billing/success-destination', 'enc://phase5/billing/success-body',
    'transactional', 'gsm7', 155, 2, 'CLEARED', 'prefer_no_duplicate',
    decode(repeat('51',32),'hex'), 'a4500000-0000-4000-8000-000000000011',
    'price-v1', decode(repeat('52',32),'hex'), 42, 'XTS'
),
(
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a4500000-0000-4000-8000-000000000020', decode(repeat('46',32),'hex'),
    'enc://phase5/billing/insufficient-destination', 'enc://phase5/billing/insufficient-body',
    'transactional', 'gsm7', 10, 1, 'CLEARED', 'prefer_no_duplicate',
    decode(repeat('53',32),'hex'), 'a4500000-0000-4000-8000-000000000021',
    'price-v1', decode(repeat('54',32),'hex'), 9, 'XTS'
);

SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_true(messaging.apply_pipeline_quote_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4500000-0000-4000-8000-000000000101', 'message.cleared', 1,
    'a4500000-0000-4000-8000-000000000010', decode(repeat('61',32),'hex'),
    jsonb_build_object(
        'outcome','quoted','reason_code','quote_snapshotted',
        'quote_id','a4500000-0000-4000-8000-000000000012',
        'provider_id','a4500000-0000-4000-8000-000000000013',
        'expires_at',statement_timestamp() + interval '1 hour'
    ),
    'a4500000-0000-4000-8000-000000000111', 'messages.quoted.v1',
    convert_to(jsonb_build_object(
        'event_id','a4500000-0000-4000-8000-000000000111',
        'event_type','message.quoted','schema_version',1,
        'deployment_id','30000000-0000-4000-8000-000000000001',
        'tenant_id','40000000-0000-4000-8000-00000000000a',
        'aggregate_id','a4500000-0000-4000-8000-000000000010',
        'correlation_id','a4500000-0000-4000-8000-000000000001',
        'causation_id','a4500000-0000-4000-8000-000000000101',
        'occurred_at',statement_timestamp(),'traceparent',NULL,
        'payload',jsonb_build_object(
            'message_id','a4500000-0000-4000-8000-000000000010',
            'quote_id','a4500000-0000-4000-8000-000000000012',
            'route_id','a4500000-0000-4000-8000-000000000011',
            'provider_id','a4500000-0000-4000-8000-000000000013',
            'encoding','gsm7','segments',2,'amount','42','currency','XTS',
            'expires_at',statement_timestamp() + interval '1 hour'
        )
    )::text,'UTF8')
) = 'applied', 'success fixture reaches QUOTED with one immutable quote event');

SELECT pg_temp.assert_true(messaging.apply_pipeline_quote_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4500000-0000-4000-8000-000000000102', 'message.cleared', 1,
    'a4500000-0000-4000-8000-000000000020', decode(repeat('62',32),'hex'),
    jsonb_build_object(
        'outcome','quoted','reason_code','quote_snapshotted',
        'quote_id','a4500000-0000-4000-8000-000000000022',
        'provider_id','a4500000-0000-4000-8000-000000000023',
        'expires_at',statement_timestamp() + interval '1 hour'
    ),
    'a4500000-0000-4000-8000-000000000112', 'messages.quoted.v1',
    convert_to(jsonb_build_object(
        'event_id','a4500000-0000-4000-8000-000000000112',
        'event_type','message.quoted','schema_version',1,
        'deployment_id','30000000-0000-4000-8000-000000000001',
        'tenant_id','40000000-0000-4000-8000-00000000000a',
        'aggregate_id','a4500000-0000-4000-8000-000000000020',
        'correlation_id','a4500000-0000-4000-8000-000000000001',
        'causation_id','a4500000-0000-4000-8000-000000000102',
        'occurred_at',statement_timestamp(),'traceparent',NULL,
        'payload',jsonb_build_object(
            'message_id','a4500000-0000-4000-8000-000000000020',
            'quote_id','a4500000-0000-4000-8000-000000000022',
            'route_id','a4500000-0000-4000-8000-000000000021',
            'provider_id','a4500000-0000-4000-8000-000000000023',
            'encoding','gsm7','segments',1,'amount','9','currency','XTS',
            'expires_at',statement_timestamp() + interval '1 hour'
        )
    )::text,'UTF8')
) = 'applied', 'insufficient fixture also reaches QUOTED with exact evidence');

SELECT pg_temp.assert_sqlstate(
    $$SELECT messaging.apply_pipeline_billing_v1(
        '40000000-0000-4000-8000-00000000000a',
        'a4500000-0000-4000-8000-000000000201','message.quoted',1,
        'a4500000-0000-4000-8000-000000000010',decode(repeat('71',32),'hex'),
        '{}'::jsonb,NULL,NULL,NULL)$$,
    '42501', 'routing role cannot execute the billing stage'
);
RESET ROLE;

SET LOCAL ROLE svc_billing;
SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM billing.reserve_pipeline_message_v1(
        '40000000-0000-4000-8000-00000000000a',
        'b4500000-0000-4000-8000-000000000099',
        'a4500000-0000-4000-8000-000000000012',1,'XTS',
        decode(repeat('52',32),'hex'),statement_timestamp()+interval '1 hour',
        '95000000-0000-4000-8000-00000000000a')$$,
    '42501', 'runtime cannot bypass the message snapshot through the internal wallet helper'
);

SELECT set_config('app.actor_id', '', true);
SELECT pg_temp.assert_sqlstate(
    $$SELECT messaging.pipeline_billing_replayed_v1(
        '40000000-0000-4000-8000-00000000000a',
        'a4500000-0000-4000-8000-000000000201',decode(repeat('71',32),'hex'))$$,
    '42501', 'billing replay requires actor context'
);
SELECT set_config('app.actor_id', '95000000-0000-4000-8000-00000000000a', true);

SELECT pg_temp.assert_true(messaging.apply_pipeline_billing_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4500000-0000-4000-8000-000000000201','message.quoted',1,
    'a4500000-0000-4000-8000-000000000010',decode(repeat('71',32),'hex'),
    jsonb_build_object(
        'reason_code','message_quote_funding',
        'quote_id','a4500000-0000-4000-8000-000000000012',
        'route_id','a4500000-0000-4000-8000-000000000011',
        'provider_id','a4500000-0000-4000-8000-000000000013',
        'encoding','gsm7','segments',2,'amount','42','currency','XTS',
        'expires_at',(SELECT metadata ->> 'expires_at' FROM messaging.message_status_history
            WHERE tenant_id='40000000-0000-4000-8000-00000000000a'
              AND message_id='a4500000-0000-4000-8000-000000000010'
              AND to_state='QUOTED' ORDER BY state_version DESC LIMIT 1),
        'hold_id','b4500000-0000-4000-8000-000000000010',
        'funded_at',statement_timestamp()
    ),
    'a4500000-0000-4000-8000-000000000211','messages.funded.v1',
    convert_to(jsonb_build_object(
        'event_id','a4500000-0000-4000-8000-000000000211',
        'event_type','message.funded','schema_version',1,
        'deployment_id','30000000-0000-4000-8000-000000000001',
        'tenant_id','40000000-0000-4000-8000-00000000000a',
        'aggregate_id','a4500000-0000-4000-8000-000000000010',
        'correlation_id','a4500000-0000-4000-8000-000000000001',
        'causation_id','a4500000-0000-4000-8000-000000000201',
        'occurred_at',statement_timestamp(),'traceparent',NULL,
        'payload',jsonb_build_object(
            'message_id','a4500000-0000-4000-8000-000000000010',
            'hold_id','b4500000-0000-4000-8000-000000000010',
            'amount','42','currency','XTS','funded_at',statement_timestamp()
        )
    )::text,'UTF8')
) = 'applied', 'wallet hold, FUNDED state, funded outbox, inbox and receipt commit atomically');

RESET ROLE;
CREATE TEMPORARY TABLE billing_replay_fixture AS
SELECT payload,
       convert_from(payload,'UTF8')::jsonb ->> 'occurred_at' AS funded_at
  FROM messaging.outbox
 WHERE id='a4500000-0000-4000-8000-000000000211';
GRANT SELECT ON billing_replay_fixture TO svc_billing;
SET LOCAL ROLE svc_billing;

SELECT pg_temp.assert_true(messaging.apply_pipeline_billing_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4500000-0000-4000-8000-000000000201','message.quoted',1,
    'a4500000-0000-4000-8000-000000000010',decode(repeat('71',32),'hex'),
    jsonb_build_object(
        'reason_code','message_quote_funding',
        'quote_id','a4500000-0000-4000-8000-000000000012',
        'route_id','a4500000-0000-4000-8000-000000000011',
        'provider_id','a4500000-0000-4000-8000-000000000013',
        'encoding','gsm7','segments',2,'amount','42','currency','XTS',
        'expires_at',(SELECT metadata ->> 'expires_at' FROM messaging.message_status_history
            WHERE tenant_id='40000000-0000-4000-8000-00000000000a'
              AND message_id='a4500000-0000-4000-8000-000000000010'
              AND to_state='QUOTED' ORDER BY state_version DESC LIMIT 1),
        'hold_id','b4500000-0000-4000-8000-000000000010',
        'funded_at',(SELECT funded_at FROM billing_replay_fixture)
    ),
    'a4500000-0000-4000-8000-000000000211','messages.funded.v1',
    (SELECT payload FROM billing_replay_fixture)
) = 'replay', 'exact broker replay performs no second financial or messaging side effect');

SELECT pg_temp.assert_sqlstate(
    $$SELECT messaging.pipeline_billing_replayed_v1(
        '40000000-0000-4000-8000-00000000000a',
        'a4500000-0000-4000-8000-000000000201',decode(repeat('72',32),'hex'))$$,
    '23514', 'same event id with a changed envelope hash fails closed'
);

SELECT pg_temp.assert_sqlstate(
    $$SELECT messaging.apply_pipeline_billing_v1(
        '40000000-0000-4000-8000-00000000000a',
        'a4500000-0000-4000-8000-000000000202','message.quoted',1,
        'a4500000-0000-4000-8000-000000000020',decode(repeat('73',32),'hex'),
        jsonb_build_object(
            'reason_code','message_quote_funding',
            'quote_id','a4500000-0000-4000-8000-000000000022',
            'route_id','a4500000-0000-4000-8000-000000000021',
            'provider_id','a4500000-0000-4000-8000-000000000023',
            'encoding','gsm7','segments',1,'amount','10','currency','XTS',
            'expires_at',(SELECT metadata ->> 'expires_at' FROM messaging.message_status_history
                WHERE message_id='a4500000-0000-4000-8000-000000000020'
                  AND to_state='QUOTED' ORDER BY state_version DESC LIMIT 1),
            'hold_id','b4500000-0000-4000-8000-000000000020','funded_at',statement_timestamp()
        ),
        'a4500000-0000-4000-8000-000000000212','messages.funded.v1',
        convert_to(jsonb_build_object(
            'event_id','a4500000-0000-4000-8000-000000000212',
            'event_type','message.funded','schema_version',1,
            'deployment_id','30000000-0000-4000-8000-000000000001',
            'tenant_id','40000000-0000-4000-8000-00000000000a',
            'aggregate_id','a4500000-0000-4000-8000-000000000020',
            'correlation_id','a4500000-0000-4000-8000-000000000001',
            'causation_id','a4500000-0000-4000-8000-000000000202',
            'occurred_at',statement_timestamp(),'traceparent',NULL,
            'payload',jsonb_build_object(
                'message_id','a4500000-0000-4000-8000-000000000020',
                'hold_id','b4500000-0000-4000-8000-000000000020',
                'amount','10','currency','XTS','funded_at',statement_timestamp()
            )
        )::text,'UTF8'))$$,
    '23514', 'source amount cannot differ from the immutable quoted message snapshot'
);

SELECT pg_temp.assert_true(messaging.apply_pipeline_billing_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4500000-0000-4000-8000-000000000202','message.quoted',1,
    'a4500000-0000-4000-8000-000000000020',decode(repeat('73',32),'hex'),
    jsonb_build_object(
        'reason_code','message_quote_funding',
        'quote_id','a4500000-0000-4000-8000-000000000022',
        'route_id','a4500000-0000-4000-8000-000000000021',
        'provider_id','a4500000-0000-4000-8000-000000000023',
        'encoding','gsm7','segments',1,'amount','9','currency','XTS',
        'expires_at',(SELECT metadata ->> 'expires_at' FROM messaging.message_status_history
            WHERE message_id='a4500000-0000-4000-8000-000000000020'
              AND to_state='QUOTED' ORDER BY state_version DESC LIMIT 1),
        'hold_id','b4500000-0000-4000-8000-000000000020','funded_at',statement_timestamp()
    ),
    'a4500000-0000-4000-8000-000000000212','messages.funded.v1',
    convert_to(jsonb_build_object(
        'event_id','a4500000-0000-4000-8000-000000000212',
        'event_type','message.funded','schema_version',1,
        'deployment_id','30000000-0000-4000-8000-000000000001',
        'tenant_id','40000000-0000-4000-8000-00000000000a',
        'aggregate_id','a4500000-0000-4000-8000-000000000020',
        'correlation_id','a4500000-0000-4000-8000-000000000001',
        'causation_id','a4500000-0000-4000-8000-000000000202',
        'occurred_at',statement_timestamp(),'traceparent',NULL,
        'payload',jsonb_build_object(
            'message_id','a4500000-0000-4000-8000-000000000020',
            'hold_id','b4500000-0000-4000-8000-000000000020',
            'amount','9','currency','XTS','funded_at',statement_timestamp()
        )
    )::text,'UTF8')
) = 'applied', 'insufficient balance is a durable terminal result rather than a retry loop');
RESET ROLE;

SELECT pg_temp.assert_true(
    (SELECT state = 'FUNDED' FROM messaging.messages
      WHERE id='a4500000-0000-4000-8000-000000000010')
    AND (SELECT state = 'INSUFFICIENT_BALANCE' FROM messaging.messages
      WHERE id='a4500000-0000-4000-8000-000000000020')
    AND (SELECT held_minor = 42 AND ledger_balance_minor = 50
      FROM billing.wallet_balances WHERE id='b4500000-0000-4000-8000-000000000001')
    AND (SELECT count(*) = 1 FROM billing.wallet_holds
      WHERE id='b4500000-0000-4000-8000-000000000010' AND amount_minor=42 AND status='active')
    AND (SELECT count(*) = 0 FROM billing.wallet_holds
      WHERE id='b4500000-0000-4000-8000-000000000020')
    AND (SELECT count(*) = 1 FROM messaging.outbox
      WHERE id='a4500000-0000-4000-8000-000000000211' AND topic='messages.funded.v1')
    AND (SELECT count(*) = 0 FROM messaging.outbox
      WHERE id='a4500000-0000-4000-8000-000000000212')
    AND (SELECT count(*) = 2 FROM messaging.pipeline_stage_receipts
      WHERE stage='billing' AND event_id IN (
        'a4500000-0000-4000-8000-000000000201',
        'a4500000-0000-4000-8000-000000000202'
      )),
    'funding and insufficient outcomes conserve wallet availability and commit exactly once'
);

SELECT pg_temp.assert_sqlstate(
    $$UPDATE messaging.pipeline_stage_receipts SET result_state='FUNDED'
       WHERE event_id='a4500000-0000-4000-8000-000000000202'$$,
    '55000', 'billing receipts remain append-only'
);

SET LOCAL ROLE svc_billing;
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000b', true);
SELECT pg_temp.assert_sqlstate(
    $$SELECT messaging.pipeline_billing_replayed_v1(
        '40000000-0000-4000-8000-00000000000a',
        'a4500000-0000-4000-8000-000000000201',decode(repeat('71',32),'hex'))$$,
    '42501', 'envelope tenant cannot override transaction-local tenant scope'
);
RESET ROLE;

ROLLBACK;
