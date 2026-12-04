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
    FOREACH role_name IN ARRAY ARRAY['svc_compliance','svc_routing','svc_ingest'] LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', temp_schema, role_name);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO %I', temp_schema, role_name);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO %I', temp_schema, role_name);
    END LOOP;
END;
$grant_temp$;

SELECT pg_temp.assert_true(
    has_function_privilege('svc_compliance',
        'messaging.apply_pipeline_compliance_v1(uuid,uuid,text,integer,uuid,bytea,jsonb,uuid,text,bytea)', 'EXECUTE')
    AND has_function_privilege('svc_routing',
        'messaging.apply_pipeline_quote_v1(uuid,uuid,text,integer,uuid,bytea,jsonb,uuid,text,bytea)', 'EXECUTE')
    AND has_function_privilege('svc_routing',
        'messaging.apply_pipeline_routing_v1(uuid,uuid,text,integer,uuid,bytea,jsonb,uuid,text,bytea)', 'EXECUTE')
    AND NOT has_function_privilege('svc_routing',
        'messaging.apply_pipeline_compliance_v1(uuid,uuid,text,integer,uuid,bytea,jsonb,uuid,text,bytea)', 'EXECUTE')
    AND NOT has_function_privilege('svc_ingest',
        'messaging.apply_pipeline_routing_v1(uuid,uuid,text,integer,uuid,bytea,jsonb,uuid,text,bytea)', 'EXECUTE')
    AND NOT has_function_privilege('service_role',
        'messaging.apply_pipeline_stage_v1(uuid,text,uuid,text,integer,uuid,bytea,jsonb,uuid,text,bytea)', 'EXECUTE')
    AND NOT has_function_privilege('svc_compliance',
        'messaging.apply_pipeline_stage_v1(uuid,text,uuid,text,integer,uuid,bytea,jsonb,uuid,text,bytea)', 'EXECUTE')
    AND NOT has_function_privilege('svc_routing',
        'messaging.apply_pipeline_stage_v1(uuid,text,uuid,text,integer,uuid,bytea,jsonb,uuid,text,bytea)', 'EXECUTE')
    AND NOT has_table_privilege('svc_compliance', 'messaging.pipeline_stage_receipts', 'SELECT')
    AND NOT has_table_privilege('svc_routing', 'messaging.pipeline_stage_receipts', 'INSERT')
    AND NOT has_table_privilege('svc_compliance', 'compliance.dispatch_decisions', 'SELECT'),
    'pipeline stages expose bounded RPCs without direct evidence, receipt, state, or outbox grants'
);

SELECT pg_temp.assert_true(NOT EXISTS (
    SELECT 1
      FROM pg_proc AS procedure
      JOIN pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
      JOIN pg_roles AS owner_role ON owner_role.oid = procedure.proowner
     WHERE (namespace.nspname, procedure.proname) IN (
            ('messaging', 'apply_pipeline_stage_v1'),
            ('messaging', 'pipeline_stage_replayed_v1'),
            ('messaging', 'apply_pipeline_compliance_v1'),
            ('messaging', 'apply_pipeline_quote_v1'),
            ('messaging', 'apply_pipeline_routing_v1'),
            ('messaging', 'pipeline_compliance_replayed_v1'),
            ('messaging', 'pipeline_quote_replayed_v1'),
            ('messaging', 'pipeline_routing_replayed_v1'),
            ('compliance', 'pipeline_message_decision_v1')
       )
       AND (
            NOT procedure.prosecdef
            OR owner_role.rolname <> CASE WHEN namespace.nspname = 'compliance'
                 THEN 'owner_compliance' ELSE 'owner_messaging' END
            OR NOT EXISTS (
                SELECT 1 FROM unnest(procedure.proconfig) AS setting
                 WHERE setting LIKE 'search_path=%' AND setting NOT LIKE '%public%'
            )
       )
), 'pipeline repository RPCs use NOLOGIN owners and fixed empty search_path');

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.request_id', 'a3900000-0000-4000-8000-000000000001', true);

INSERT INTO messaging.messages (
    deployment_id, tenant_id, id, destination_token,
    encrypted_destination_ref, encrypted_body_ref, message_class,
    encoding, encoded_units, segments, state, duplicate_policy, request_hash
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a3900000-0000-4000-8000-000000000010',
    pg_catalog.decode(repeat('10',32),'hex'),
    'enc://phase3/pipeline/compliance-destination',
    'enc://phase3/pipeline/compliance-body',
    'transactional', 'gsm7', 10, 1, 'ACCEPTED', 'prefer_no_duplicate',
    pg_catalog.decode(repeat('a1',32),'hex')
);

INSERT INTO messaging.messages (
    deployment_id, tenant_id, id, destination_token,
    encrypted_destination_ref, encrypted_body_ref, message_class,
    encoding, encoded_units, segments, state, duplicate_policy, request_hash,
    route_id, price_version, quote_snapshot_hash, quoted_amount_minor, quoted_currency
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a3900000-0000-4000-8000-000000000020',
    pg_catalog.decode(repeat('20',32),'hex'),
    'enc://phase3/pipeline/quote-destination',
    'enc://phase3/pipeline/quote-body',
    'transactional', 'gsm7', 155, 2, 'CLEARED', 'prefer_no_duplicate',
    pg_catalog.decode(repeat('b2',32),'hex'),
    'a3900000-0000-4000-8000-000000000021', 'price-v1',
    pg_catalog.decode(repeat('c3',32),'hex'), 42, 'TRY'
);

INSERT INTO messaging.messages (
    deployment_id, tenant_id, id, destination_token,
    encrypted_destination_ref, encrypted_body_ref, message_class,
    encoding, encoded_units, segments, state, duplicate_policy, request_hash,
    route_id, provider_id, price_version, quote_snapshot_hash, quoted_amount_minor, quoted_currency
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a3900000-0000-4000-8000-000000000030',
    pg_catalog.decode(repeat('30',32),'hex'),
    'enc://phase3/pipeline/routing-destination',
    'enc://phase3/pipeline/routing-body',
    'commercial', 'gsm7', 10, 1, 'FUNDED', 'prefer_delivery',
    pg_catalog.decode(repeat('d4',32),'hex'),
    'a3900000-0000-4000-8000-000000000031',
    'a3900000-0000-4000-8000-000000000032',
    'price-v1', pg_catalog.decode(repeat('e5',32),'hex'), 7, 'TRY'
);

SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_sqlstate(
    $$SELECT messaging.apply_pipeline_compliance_v1(
        '40000000-0000-4000-8000-00000000000a',
        'a3900000-0000-4000-8000-000000000101','message.accepted',1,
        'a3900000-0000-4000-8000-000000000010',decode(repeat('11',32),'hex'),
        '{"outcome":"blocked","reason_code":"compliance_evidence_missing","snapshot_id":null,"policy_version":null}',
        NULL,NULL,NULL)$$,
    '42501', 'routing role cannot impersonate the compliance stage'
);
RESET ROLE;

SET LOCAL ROLE svc_compliance;
SELECT set_config('app.actor_id', '', true);
SELECT pg_temp.assert_sqlstate(
    $$SELECT messaging.apply_pipeline_compliance_v1(
        '40000000-0000-4000-8000-00000000000a',
        'a3900000-0000-4000-8000-000000000101','message.accepted',1,
        'a3900000-0000-4000-8000-000000000010',decode(repeat('11',32),'hex'),
        '{"outcome":"blocked","reason_code":"compliance_evidence_missing","snapshot_id":null,"policy_version":null}',
        NULL,NULL,NULL)$$,
    '42501', 'pipeline stage requires deployment-bound actor context'
);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000a', true);

SELECT pg_temp.assert_true(messaging.apply_pipeline_compliance_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a3900000-0000-4000-8000-000000000101','message.accepted',1,
    'a3900000-0000-4000-8000-000000000010',pg_catalog.decode(repeat('11',32),'hex'),
    '{"outcome":"blocked","reason_code":"compliance_evidence_missing","snapshot_id":null,"policy_version":null}',
    NULL,NULL,NULL
) = 'applied', 'missing immutable legal evidence fails closed and commits a terminal block');

SELECT pg_temp.assert_true(messaging.apply_pipeline_compliance_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a3900000-0000-4000-8000-000000000101','message.accepted',1,
    'a3900000-0000-4000-8000-000000000010',pg_catalog.decode(repeat('11',32),'hex'),
    '{"outcome":"blocked","reason_code":"compliance_evidence_missing","snapshot_id":null,"policy_version":null}',
    NULL,NULL,NULL
) = 'replay', 'broker replay is a side-effect-free success');

SELECT pg_temp.assert_true(messaging.pipeline_compliance_replayed_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a3900000-0000-4000-8000-000000000101',pg_catalog.decode(repeat('11',32),'hex')
), 'receipt lookup can skip repeated compliance dependency work');

SELECT pg_temp.assert_sqlstate(
    $$SELECT messaging.apply_pipeline_compliance_v1(
        '40000000-0000-4000-8000-00000000000a',
        'a3900000-0000-4000-8000-000000000101','message.accepted',1,
        'a3900000-0000-4000-8000-000000000010',decode(repeat('11',32),'hex'),
        '{"outcome":"invalid","reason_code":"changed_result","snapshot_id":null,"policy_version":null}',
        NULL,NULL,NULL)$$,
    '23514', 'same event with a changed result hash is an exact conflict'
);
RESET ROLE;

SELECT pg_temp.assert_true(
    (SELECT state = 'BLOCKED' AND state_version = 2 FROM messaging.messages
      WHERE tenant_id = '40000000-0000-4000-8000-00000000000a'
        AND id = 'a3900000-0000-4000-8000-000000000010')
    AND (SELECT count(*) = 1 FROM messaging.consumer_inbox
      WHERE consumer = 'pipeline.compliance.v1'
        AND event_id = 'a3900000-0000-4000-8000-000000000101')
    AND (SELECT count(*) = 1 FROM messaging.pipeline_stage_receipts
      WHERE stage = 'compliance' AND result_state = 'BLOCKED'),
    'compliance inbox, two transitions, and immutable receipt commit once'
);

SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_true(messaging.apply_pipeline_quote_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a3900000-0000-4000-8000-000000000102','message.cleared',1,
    'a3900000-0000-4000-8000-000000000020',pg_catalog.decode(repeat('22',32),'hex'),
    pg_catalog.jsonb_build_object(
        'outcome','quoted','reason_code','quote_snapshotted',
        'quote_id','a3900000-0000-4000-8000-000000000022',
        'provider_id','a3900000-0000-4000-8000-000000000023',
        'expires_at',statement_timestamp() + interval '1 hour'
    ),
    'a3900000-0000-4000-8000-000000000122','messages.quoted.v1',
    pg_catalog.convert_to(pg_catalog.jsonb_build_object(
        'event_id','a3900000-0000-4000-8000-000000000122',
        'event_type','message.quoted','schema_version',1,
        'deployment_id','30000000-0000-4000-8000-000000000001',
        'tenant_id','40000000-0000-4000-8000-00000000000a',
        'aggregate_id','a3900000-0000-4000-8000-000000000020',
        'correlation_id','a3900000-0000-4000-8000-000000000001',
        'causation_id','a3900000-0000-4000-8000-000000000102',
        'occurred_at',statement_timestamp(),'traceparent',NULL,
        'payload',pg_catalog.jsonb_build_object(
            'message_id','a3900000-0000-4000-8000-000000000020',
            'quote_id','a3900000-0000-4000-8000-000000000022',
            'route_id','a3900000-0000-4000-8000-000000000021',
            'provider_id','a3900000-0000-4000-8000-000000000023',
            'encoding','gsm7','segments',2,'amount','42','currency','TRY',
            'expires_at',statement_timestamp() + interval '1 hour'
        )
    )::text,'UTF8')
) = 'applied', 'quote snapshot, state, provider binding and outbox commit atomically');

SELECT pg_temp.assert_true(messaging.apply_pipeline_routing_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a3900000-0000-4000-8000-000000000103','message.funded',1,
    'a3900000-0000-4000-8000-000000000030',pg_catalog.decode(repeat('33',32),'hex'),
    pg_catalog.jsonb_build_object(
        'outcome','dispatch_ready','reason_code','funding_confirmed',
        'attempt_id','a3900000-0000-4000-8000-000000000033','attempt_number',1,
        'route_id','a3900000-0000-4000-8000-000000000031',
        'provider_id','a3900000-0000-4000-8000-000000000032','deployment_epoch',7
    ),
    'a3900000-0000-4000-8000-000000000133','messages.dispatch.v1',
    pg_catalog.convert_to(pg_catalog.jsonb_build_object(
        'event_id','a3900000-0000-4000-8000-000000000133',
        'event_type','message.dispatch','schema_version',1,
        'deployment_id','30000000-0000-4000-8000-000000000001',
        'tenant_id','40000000-0000-4000-8000-00000000000a',
        'aggregate_id','a3900000-0000-4000-8000-000000000030',
        'correlation_id','a3900000-0000-4000-8000-000000000001',
        'causation_id','a3900000-0000-4000-8000-000000000103',
        'occurred_at',statement_timestamp(),'traceparent',NULL,
        'payload',pg_catalog.jsonb_build_object(
            'message_id','a3900000-0000-4000-8000-000000000030',
            'attempt_id','a3900000-0000-4000-8000-000000000033','attempt_number',1,
            'route_id','a3900000-0000-4000-8000-000000000031',
            'provider_id','a3900000-0000-4000-8000-000000000032',
            'message_class','commercial','duplicate_policy','prefer_delivery',
            'request_hash',repeat('d4',32),'deployment_epoch',7,
            'ready_at',statement_timestamp()
        )
    )::text,'UTF8')
) = 'applied', 'funded routing creates one epoch-bound dispatch-ready outbox event');
RESET ROLE;

SELECT pg_temp.assert_true(
    (SELECT state = 'QUOTED' AND provider_id = 'a3900000-0000-4000-8000-000000000023'
       FROM messaging.messages WHERE id = 'a3900000-0000-4000-8000-000000000020')
    AND (SELECT state = 'DISPATCH_READY' AND deployment_epoch = 7
       FROM messaging.messages WHERE id = 'a3900000-0000-4000-8000-000000000030')
    AND (SELECT count(*) = 2 FROM messaging.outbox
       WHERE id IN ('a3900000-0000-4000-8000-000000000122','a3900000-0000-4000-8000-000000000133')),
    'quote and routing durable effects are visible exactly once'
);

SET LOCAL ROLE svc_routing;
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000b', true);
SELECT pg_temp.assert_sqlstate(
    $$SELECT messaging.pipeline_routing_replayed_v1(
        '40000000-0000-4000-8000-00000000000a',
        'a3900000-0000-4000-8000-000000000103',decode(repeat('33',32),'hex'))$$,
    '42501', 'caller tenant input cannot override transaction-local tenant context'
);
RESET ROLE;

ROLLBACK;
