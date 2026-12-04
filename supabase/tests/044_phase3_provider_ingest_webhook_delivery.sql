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
    FOREACH role_name IN ARRAY ARRAY['svc_billing','svc_dlr','svc_routing','svc_ingest','service_role'] LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', temp_schema, role_name);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO %I', temp_schema, role_name);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO %I', temp_schema, role_name);
    END LOOP;
END;
$grant_temp$;

SELECT pg_temp.assert_true(
    has_function_privilege('svc_dlr',
      'messaging.apply_provider_delivery_v1(uuid,uuid,text,text,text,text,text,text,timestamptz,timestamptz,text,bytea,uuid)', 'EXECUTE')
    AND has_function_privilege('svc_routing',
      'messaging.apply_provider_inbound_v1(uuid,uuid,text,text,text,uuid,bytea,text,text,text,timestamptz,bytea,uuid)', 'EXECUTE')
    AND has_function_privilege('svc_routing',
      'messaging.claim_webhook_delivery_v1(uuid,uuid,uuid,uuid,text,text,bytea)', 'EXECUTE')
    AND has_function_privilege('svc_ingest',
      'messaging.smpp_claim_delivery_v2(uuid,uuid,uuid,integer)', 'EXECUTE')
    AND NOT has_function_privilege('service_role',
      'messaging.apply_provider_delivery_v1(uuid,uuid,text,text,text,text,text,text,timestamptz,timestamptz,text,bytea,uuid)', 'EXECUTE')
    AND NOT has_table_privilege('svc_dlr', 'messaging.provider_ingest_receipts', 'INSERT')
    AND NOT has_table_privilege('svc_routing', 'messaging.webhook_deliveries', 'UPDATE')
    AND NOT has_table_privilege('svc_ingest', 'messaging.smpp_inbound_delivery_state', 'SELECT'),
    'provider, webhook and SMPP runtimes receive only exact bounded RPCs'
);

SELECT pg_temp.assert_true(NOT EXISTS (
    SELECT 1
      FROM (VALUES
        ('message_wallet_holds'),('provider_ingest_receipts'),('webhook_endpoints'),
        ('webhook_deliveries'),('webhook_delivery_events'),('webhook_delivery_attempts'),
        ('webhook_delivery_audit'),('smpp_inbound_delivery_state')
      ) expected(table_name)
      LEFT JOIN pg_class relation ON relation.relname = expected.table_name
      LEFT JOIN pg_namespace namespace ON namespace.oid = relation.relnamespace AND namespace.nspname = 'messaging'
     WHERE relation.oid IS NULL OR NOT relation.relrowsecurity OR NOT relation.relforcerowsecurity
), 'all provider-ingest/webhook/SMPP evidence tables use ENABLE and FORCE RLS');

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.request_id', 'a4400000-0000-4000-8000-000000000001', true);

SET LOCAL ROLE svc_billing;
SELECT pg_temp.assert_true(NOT billing.ledger_open_wallet(
    '40000000-0000-4000-8000-00000000000a',
    'a4400000-0000-4000-8000-000000000010', 'XTS',
    '50000000-0000-4000-8000-00000000000a', 'provider ingest fixture wallet', statement_timestamp()
), 'fixture wallet is created once');
SELECT pg_temp.assert_true((SELECT NOT replayed FROM billing.ledger_top_up(
    '40000000-0000-4000-8000-00000000000a',
    'a4400000-0000-4000-8000-000000000010',
    'provider-ingest-topup', 'synthetic-no-payment', 100, 'XTS',
    '50000000-0000-4000-8000-00000000000a', 'provider ingest fixture topup', statement_timestamp()
)), 'fixture wallet is funded through ledger RPC');
SELECT pg_temp.assert_true((SELECT status = 'active' AND NOT replayed FROM billing.wallet_reserve(
    '40000000-0000-4000-8000-00000000000a',
    'a4410000-0000-4000-8000-000000000001',
    'a4400000-0000-4000-8000-000000000010',
    'provider-ingest-hold-delivered', 'a4420000-0000-4000-8000-000000000001',
    3, 'XTS', pg_catalog.decode(repeat('11', 32), 'hex'), statement_timestamp() + interval '1 hour',
    '50000000-0000-4000-8000-00000000000a', 'delivery fixture reserve', statement_timestamp()
)), 'delivered message hold is active');
SELECT pg_temp.assert_true((SELECT status = 'active' AND NOT replayed FROM billing.wallet_reserve(
    '40000000-0000-4000-8000-00000000000a',
    'a4410000-0000-4000-8000-000000000002',
    'a4400000-0000-4000-8000-000000000010',
    'provider-ingest-hold-failed', 'a4420000-0000-4000-8000-000000000002',
    4, 'XTS', pg_catalog.decode(repeat('22', 32), 'hex'), statement_timestamp() + interval '1 hour',
    '50000000-0000-4000-8000-00000000000a', 'failure fixture reserve', statement_timestamp()
)), 'failed message hold is active');
RESET ROLE;

INSERT INTO messaging.messages (
    deployment_id, tenant_id, id, destination_token, encrypted_destination_ref,
    encrypted_body_ref, message_class, encoding, encoded_units, segments, state,
    state_version, deployment_epoch, duplicate_policy, request_hash, route_id, provider_id
) VALUES
('30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
 'a4420000-0000-4000-8000-000000000001',decode(repeat('31',32),'hex'),
 'enc://phase3/provider/destination/1','enc://phase3/provider/body/1','transactional','gsm7',10,1,
 'ACCEPTED_BY_PROVIDER',5,7,'prefer_no_duplicate',decode(repeat('41',32),'hex'),'route-primary','mock-phase3'),
('30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
 'a4420000-0000-4000-8000-000000000002',decode(repeat('32',32),'hex'),
 'enc://phase3/provider/destination/2','enc://phase3/provider/body/2','transactional','gsm7',12,1,
 'ACCEPTED_BY_PROVIDER',5,7,'prefer_no_duplicate',decode(repeat('42',32),'hex'),'route-primary','mock-phase3');

INSERT INTO messaging.submit_attempts (
 deployment_id,tenant_id,id,message_id,attempt_number,deployment_epoch,route_id,provider_id,
 request_hash,state,in_flight,duplicate_policy,provider_message_id_raw,provider_message_id_normalized,
 submitting_at,responded_at
) VALUES
('30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
 'a4430000-0000-4000-8000-000000000001','a4420000-0000-4000-8000-000000000001',1,7,
 'route-primary','mock-phase3',decode(repeat('51',32),'hex'),'ACCEPTED',false,'prefer_no_duplicate',
 '424201','424201',statement_timestamp()-interval '2 seconds',statement_timestamp()-interval '1 second'),
('30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
 'a4430000-0000-4000-8000-000000000002','a4420000-0000-4000-8000-000000000002',1,7,
 'route-primary','mock-phase3',decode(repeat('52',32),'hex'),'ACCEPTED',false,'prefer_no_duplicate',
 '424202','424202',statement_timestamp()-interval '2 seconds',statement_timestamp()-interval '1 second');

INSERT INTO messaging.provider_message_ids (
 deployment_id,tenant_id,provider_id,normalized_id,raw_id,message_id,attempt_id
) VALUES
('30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a','mock-phase3','424201','424201','a4420000-0000-4000-8000-000000000001','a4430000-0000-4000-8000-000000000001'),
('30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a','mock-phase3','424202','424202','a4420000-0000-4000-8000-000000000002','a4430000-0000-4000-8000-000000000002');

INSERT INTO messaging.webhook_endpoints (
 deployment_id,tenant_id,id,endpoint_url,secret_ref,subscribed_events,site_id,deployment_epoch,verified_at
) VALUES
('30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
 'a4460000-0000-4000-8000-000000000001','https://callbacks.example.test/hook-a',
 'vault://webhooks/phase3/a',ARRAY['message.delivered','message.failed'],
 'a4460000-0000-4000-8000-000000000010',7,statement_timestamp()),
('30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
 'a4460000-0000-4000-8000-000000000002','https://callbacks.example.test/hook-b',
 'vault://webhooks/phase3/b',ARRAY['inbound.received'],
 'a4460000-0000-4000-8000-000000000010',7,statement_timestamp());

INSERT INTO messaging.outbox (deployment_id,tenant_id,id,aggregate_type,aggregate_id,topic,partition_key,payload)
VALUES
('30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
 'a4470000-0000-4000-8000-000000000001','message','a4420000-0000-4000-8000-000000000001',
 'messages.funded.v1','40000000-0000-4000-8000-00000000000a:a4420000-0000-4000-8000-000000000001',
 convert_to(jsonb_build_object('event_id','a4470000-0000-4000-8000-000000000001','event_type','message.funded',
 'schema_version',1,'deployment_id','30000000-0000-4000-8000-000000000001','tenant_id','40000000-0000-4000-8000-00000000000a',
 'aggregate_id','a4420000-0000-4000-8000-000000000001','payload',jsonb_build_object('message_id','a4420000-0000-4000-8000-000000000001','hold_id','a4410000-0000-4000-8000-000000000001'))::text,'UTF8')),
('30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
 'a4470000-0000-4000-8000-000000000002','message','a4420000-0000-4000-8000-000000000002',
 'messages.funded.v1','40000000-0000-4000-8000-00000000000a:a4420000-0000-4000-8000-000000000002',
 convert_to(jsonb_build_object('event_id','a4470000-0000-4000-8000-000000000002','event_type','message.funded',
 'schema_version',1,'deployment_id','30000000-0000-4000-8000-000000000001','tenant_id','40000000-0000-4000-8000-00000000000a',
 'aggregate_id','a4420000-0000-4000-8000-000000000002','payload',jsonb_build_object('message_id','a4420000-0000-4000-8000-000000000002','hold_id','a4410000-0000-4000-8000-000000000002'))::text,'UTF8'));

CREATE TEMP TABLE phase3_callback_time AS SELECT statement_timestamp() AS received_at;
GRANT SELECT ON phase3_callback_time TO svc_dlr, svc_routing;

SET LOCAL ROLE svc_dlr;
SELECT pg_temp.assert_true((SELECT outcome = 'applied' AND resource_id = 'a4480000-0000-4000-8000-000000000001'
  FROM messaging.apply_provider_delivery_v1(
    '40000000-0000-4000-8000-00000000000a','a4480000-0000-4000-8000-000000000001',
    'dlr-provider-delivered-1','mock-phase3','424201','424201',repeat('a',64),'DELIVERED',
    (SELECT received_at-interval '1 second' FROM phase3_callback_time),
    (SELECT received_at FROM phase3_callback_time),'evidence://phase3/provider/dlr-delivered',
    decode(repeat('61',32),'hex'),'a4480000-0000-4000-8000-000000000101'
)), 'first DLR applies state, ledger and outbox atomically');
RESET ROLE;
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;

SELECT pg_temp.assert_true(
    (SELECT state = 'DELIVERED' AND state_version = 6 FROM messaging.messages
      WHERE tenant_id='40000000-0000-4000-8000-00000000000a' AND id='a4420000-0000-4000-8000-000000000001')
    AND (SELECT status = 'captured' AND charge_transaction_id IS NOT NULL FROM billing.wallet_holds
      WHERE tenant_id='40000000-0000-4000-8000-00000000000a' AND id='a4410000-0000-4000-8000-000000000001')
    AND (SELECT count(*)=1 FROM billing.ledger_transactions
      WHERE tenant_id='40000000-0000-4000-8000-00000000000a'
        AND business_reference='delivery:a4480000-0000-4000-8000-000000000001:capture')
    AND (SELECT count(*)=1 FROM messaging.delivery_receipts WHERE event_id='a4480000-0000-4000-8000-000000000001' AND applied)
    AND (SELECT count(*)=1 FROM messaging.outbox WHERE id='a4480000-0000-4000-8000-000000000101' AND topic='deliveries.received.v1')
    AND (SELECT count(*)=1 FROM messaging.webhook_deliveries
      WHERE endpoint_id='a4460000-0000-4000-8000-000000000001'
        AND webhook_event_id='a4480000-0000-4000-8000-000000000001' AND state='pending')
    AND (SELECT count(*)=1 FROM messaging.outbox WHERE topic='webhooks.pending.v1'
      AND aggregate_id='a4460000-0000-4000-8000-000000000001'),
    'delivered DLR produces one terminal state, exact charge, canonical event and durable webhook'
);

SET LOCAL ROLE svc_dlr;
SELECT pg_temp.assert_true((SELECT outcome = 'replay' FROM messaging.apply_provider_delivery_v1(
    '40000000-0000-4000-8000-00000000000a','a4480000-0000-4000-8000-000000000001',
    'dlr-provider-delivered-1','mock-phase3','424201','424201',repeat('a',64),'DELIVERED',
    (SELECT received_at-interval '1 second' FROM phase3_callback_time),
    (SELECT received_at FROM phase3_callback_time),'evidence://phase3/provider/dlr-delivered',
    decode(repeat('61',32),'hex'),'a4480000-0000-4000-8000-000000000101'
)), 'exact DLR replay is a no-op success');
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM messaging.apply_provider_delivery_v1(
    '40000000-0000-4000-8000-00000000000a','a4480000-0000-4000-8000-000000000001',
    'dlr-provider-delivered-1','mock-phase3','424201','424201',repeat('a',64),'DELIVERED',
    statement_timestamp()-interval '1 second',statement_timestamp(),
    'evidence://phase3/provider/dlr-delivered',decode(repeat('ff',32),'hex'),
    'a4480000-0000-4000-8000-000000000101')$sql$,
    '23514','same provider event identity with changed hash is rejected');
SELECT pg_temp.assert_true((SELECT outcome='applied' FROM messaging.apply_provider_delivery_v1(
    '40000000-0000-4000-8000-00000000000a','a4480000-0000-4000-8000-000000000002',
    'dlr-provider-failed-1','mock-phase3','424202','424202',repeat('b',64),'UNDELIVERED',
    (SELECT received_at-interval '1 second' FROM phase3_callback_time),
    (SELECT received_at FROM phase3_callback_time),'evidence://phase3/provider/dlr-failed',
    decode(repeat('62',32),'hex'),'a4480000-0000-4000-8000-000000000102'
)), 'terminal failure applies exactly once');
RESET ROLE;

SELECT pg_temp.assert_true(
    (SELECT state='UNDELIVERED' FROM messaging.messages WHERE id='a4420000-0000-4000-8000-000000000002')
    AND (SELECT status='released' AND charge_transaction_id IS NULL FROM billing.wallet_holds
      WHERE id='a4410000-0000-4000-8000-000000000002')
    AND NOT EXISTS (SELECT 1 FROM billing.ledger_transactions
      WHERE business_reference='delivery:a4480000-0000-4000-8000-000000000002:capture'),
    'terminal failure releases the exact hold and never fabricates a charge'
);

SELECT set_config('app.request_id','a4480000-0000-4000-8000-000000000200',true);
SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_true((SELECT outcome='applied' FROM messaging.apply_provider_inbound_v1(
    '40000000-0000-4000-8000-00000000000a','a4480000-0000-4000-8000-000000000003',
    'mock-phase3','mo-shared-provider-id','12345','a4480000-0000-4000-8000-000000000013',
    decode(repeat('71',32),'hex'),'enc://phase3/provider/source/mo1','enc://phase3/provider/body/mo1','ret',
    (SELECT received_at FROM phase3_callback_time),decode(repeat('72',32),'hex'),
    'a4480000-0000-4000-8000-000000000103'
)), 'MO/RET is persisted with encrypted references and canonical events');
SELECT pg_temp.assert_true((SELECT outcome='replay' FROM messaging.apply_provider_inbound_v1(
    '40000000-0000-4000-8000-00000000000a','a4480000-0000-4000-8000-000000000003',
    'mock-phase3','mo-shared-provider-id','12345','a4480000-0000-4000-8000-000000000013',
    decode(repeat('71',32),'hex'),'enc://phase3/provider/source/mo1','enc://phase3/provider/body/mo1','ret',
    (SELECT received_at FROM phase3_callback_time),decode(repeat('72',32),'hex'),
    'a4480000-0000-4000-8000-000000000103'
)), 'MO exact replay is a no-op success');
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM messaging.apply_provider_inbound_v1(
    '40000000-0000-4000-8000-00000000000a','a4480000-0000-4000-8000-000000000003',
    'mock-phase3','mo-shared-provider-id','12345','a4480000-0000-4000-8000-000000000013',
    decode(repeat('71',32),'hex'),'enc://phase3/provider/source/mo1','enc://phase3/provider/body/mo1','ret',
    statement_timestamp(),decode(repeat('ff',32),'hex'),'a4480000-0000-4000-8000-000000000103')$sql$,
    '23514','MO event identity cannot be replayed with changed bytes');
RESET ROLE;

SELECT pg_temp.assert_true(
    (SELECT count(*)=1 FROM messaging.inbound_messages
      WHERE tenant_id='40000000-0000-4000-8000-00000000000a' AND provider_inbound_id='mo-shared-provider-id'
        AND encrypted_body_ref='enc://phase3/provider/body/mo1' AND action='ret')
    AND (SELECT count(*)=1 FROM messaging.outbox WHERE id='a4480000-0000-4000-8000-000000000103' AND topic='inbound.received.v1')
    AND (SELECT count(*)=1 FROM messaging.webhook_deliveries
      WHERE endpoint_id='a4460000-0000-4000-8000-000000000002'
        AND webhook_event_id='a4480000-0000-4000-8000-000000000003'),
    'MO creates one canonical inbound record, outbox and durable webhook without plaintext'
);

SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000b',true);
SELECT set_config('app.actor_id','50000000-0000-4000-8000-00000000000b',true);
SELECT set_config('app.request_id','a4480000-0000-4000-8000-000000000201',true);
SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM messaging.apply_provider_inbound_v1(
    '40000000-0000-4000-8000-00000000000a','a4480000-0000-4000-8000-000000000004',
    'mock-phase3','mo-spoof','12345','a4480000-0000-4000-8000-000000000014',decode(repeat('73',32),'hex'),
    'enc://phase3/provider/source/spoof','enc://phase3/provider/body/spoof','message',statement_timestamp(),
    decode(repeat('74',32),'hex'),'a4480000-0000-4000-8000-000000000104')$sql$,
    '42501','tenant argument cannot override transaction-local context');
SELECT pg_temp.assert_true((SELECT outcome='applied' FROM messaging.apply_provider_inbound_v1(
    '40000000-0000-4000-8000-00000000000b','a4480000-0000-4000-8000-000000000004',
    'mock-phase3','mo-shared-provider-id','12345','a4480000-0000-4000-8000-000000000014',decode(repeat('73',32),'hex'),
    'enc://phase3/provider/source/mo2','enc://phase3/provider/body/mo2','message',
    (SELECT received_at FROM phase3_callback_time),decode(repeat('74',32),'hex'),
    'a4480000-0000-4000-8000-000000000104'
)), 'same provider inbound ID is safely independent in tenant B');
RESET ROLE;

SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true);
SELECT set_config('app.actor_id','50000000-0000-4000-8000-00000000000a',true);
SELECT set_config('app.request_id','a4490000-0000-4000-8000-000000000001',true);

CREATE TEMP TABLE webhook_retry_target AS
SELECT id,endpoint_id,webhook_event_id,customer_event_type
  FROM messaging.webhook_deliveries
 WHERE tenant_id='40000000-0000-4000-8000-00000000000a'
   AND endpoint_id='a4460000-0000-4000-8000-000000000001'
   AND webhook_event_id='a4480000-0000-4000-8000-000000000001';
CREATE TEMP TABLE webhook_dlq_target AS
SELECT id,endpoint_id,webhook_event_id,customer_event_type
  FROM messaging.webhook_deliveries
 WHERE tenant_id='40000000-0000-4000-8000-00000000000a'
   AND endpoint_id='a4460000-0000-4000-8000-000000000002'
   AND webhook_event_id='a4480000-0000-4000-8000-000000000003';
GRANT SELECT ON webhook_retry_target, webhook_dlq_target TO svc_routing;

SELECT pg_temp.assert_true(
    (SELECT count(*)=1 FROM webhook_retry_target) AND (SELECT count(*)=1 FROM webhook_dlq_target),
    'each subscribed endpoint has exactly one durable delivery identity'
);

SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_true((SELECT found
    AND delivery_id=(SELECT id FROM webhook_retry_target)
    AND endpoint_id='a4460000-0000-4000-8000-000000000001'
    AND webhook_event_id='a4480000-0000-4000-8000-000000000001'
    AND endpoint_url='https://callbacks.example.test/hook-a'
    AND secret_ref='vault://webhooks/phase3/a'
    AND deployment_epoch=7 AND attempt_number=1 AND octet_length(payload)>2
  FROM messaging.claim_webhook_delivery_v1(
    '40000000-0000-4000-8000-00000000000a','a4490000-0000-4000-8000-000000000101',
    'a4480000-0000-4000-8000-000000000001','a4460000-0000-4000-8000-000000000001',
    'message.delivered','db://webhook-deliveries/'||(SELECT id FROM webhook_retry_target)::text,
    decode(repeat('81',32),'hex')
)), 'webhook claim returns one tenant-bound lease and reference-only secret');
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM messaging.claim_webhook_delivery_v1(
    '40000000-0000-4000-8000-00000000000a','a4490000-0000-4000-8000-000000000101',
    'a4480000-0000-4000-8000-000000000001','a4460000-0000-4000-8000-000000000001',
    'message.delivered','db://webhook-deliveries/'||(SELECT id FROM webhook_retry_target)::text,
    decode(repeat('ff',32),'hex'))$sql$,
    '23514','changed broker envelope hash cannot reuse a webhook event identity');
SELECT pg_temp.assert_true(messaging.settle_webhook_delivery_v1(
    '40000000-0000-4000-8000-00000000000a',(SELECT id FROM webhook_retry_target),
    'a4460000-0000-4000-8000-000000000001','a4480000-0000-4000-8000-000000000001',1,
    'retry',503,decode(repeat('82',32),'hex'),'WEBHOOK_HTTP_RETRYABLE',statement_timestamp(),
	statement_timestamp()+interval '10 seconds','a4490000-0000-4000-8000-000000000111',
	'a4490000-0000-4000-8000-000000000111',NULL
), 'retry settlement persists before broker commit');
RESET ROLE;

SELECT pg_temp.assert_true(
    (SELECT state='pending' AND attempt_count=1 AND last_error_code='WEBHOOK_HTTP_RETRYABLE'
       FROM messaging.webhook_deliveries WHERE id=(SELECT id FROM webhook_retry_target))
    AND (SELECT count(*)=1 FROM messaging.webhook_delivery_attempts
      WHERE delivery_id=(SELECT id FROM webhook_retry_target) AND attempt_number=1 AND action='retry')
    AND (SELECT count(*)=1 FROM messaging.outbox
	  WHERE id='a4490000-0000-4000-8000-000000000111' AND topic='webhooks.pending.v1'
        AND available_at>statement_timestamp()),
    'retry produces one append-only attempt and one future pending outbox event'
);

SELECT set_config('app.request_id','a4490000-0000-4000-8000-000000000002',true);
SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_true((SELECT found AND attempt_number=1
  FROM messaging.claim_webhook_delivery_v1(
    '40000000-0000-4000-8000-00000000000a','a4490000-0000-4000-8000-000000000102',
    'a4480000-0000-4000-8000-000000000003','a4460000-0000-4000-8000-000000000002',
    'inbound.received','db://webhook-deliveries/'||(SELECT id FROM webhook_dlq_target)::text,
    decode(repeat('83',32),'hex')
)), 'inbound webhook is independently leased');
SELECT pg_temp.assert_true(messaging.settle_webhook_delivery_v1(
    '40000000-0000-4000-8000-00000000000a',(SELECT id FROM webhook_dlq_target),
    'a4460000-0000-4000-8000-000000000002','a4480000-0000-4000-8000-000000000003',1,
    'dlq',503,decode(repeat('84',32),'hex'),'WEBHOOK_RETRY_WINDOW_ENDED',statement_timestamp(),
    NULL,NULL,NULL,'a4490000-0000-4000-8000-000000000121:a4490000-0000-4000-8000-000000000122'
), 'terminal retry exhaustion atomically creates DLQ and audit');
SELECT pg_temp.assert_true(NOT (SELECT found FROM messaging.claim_webhook_delivery_v1(
    '40000000-0000-4000-8000-00000000000a','a4490000-0000-4000-8000-000000000102',
    'a4480000-0000-4000-8000-000000000003','a4460000-0000-4000-8000-000000000002',
    'inbound.received','db://webhook-deliveries/'||(SELECT id FROM webhook_dlq_target)::text,
    decode(repeat('83',32),'hex')
)), 'terminal broker replay is a side-effect-free no-op');
RESET ROLE;

SELECT pg_temp.assert_true(
    (SELECT state='dlq' AND completed_at IS NOT NULL FROM messaging.webhook_deliveries
      WHERE id=(SELECT id FROM webhook_dlq_target))
    AND (SELECT count(*)=1 FROM messaging.dead_letters WHERE id='a4490000-0000-4000-8000-000000000121'
      AND consumer='pipeline.webhook.v1' AND failure_class='WEBHOOK_RETRY_EXHAUSTED')
    AND (SELECT count(*)=1 FROM messaging.webhook_delivery_audit
      WHERE id='a4490000-0000-4000-8000-000000000122' AND action='dead_lettered')
    AND (SELECT count(*)=1 FROM messaging.webhook_delivery_attempts
      WHERE delivery_id=(SELECT id FROM webhook_dlq_target) AND action='dlq'),
    'DLQ, append-only audit and terminal delivery are committed together'
);

SELECT pg_temp.assert_sqlstate(
    $$UPDATE messaging.provider_ingest_receipts SET outcome='stale'
       WHERE id='a4480000-0000-4000-8000-000000000001'$$,
    '55000','provider receipt evidence is append-only');
SELECT pg_temp.assert_sqlstate(
    $$DELETE FROM messaging.webhook_delivery_attempts
       WHERE delivery_id=(SELECT id FROM webhook_dlq_target)$$,
    '55000','webhook attempt evidence is append-only');

-- Attach an existing synthetic tenant SMPP credential to a prior local message
-- without storing or resolving a bind password. The MO short code must match this
-- exact credential/source binding; arbitrary tenant binds are never selected.
SET LOCAL ROLE owner_messaging;
INSERT INTO messaging.smpp_submissions (
    deployment_id,tenant_id,message_id,principal_id,credential_id,source_address,registered_delivery
) VALUES (
    '30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
    '91100000-0000-4000-8000-000000000002','50000000-0000-4000-8000-00000000000a',
    '86000000-0000-4000-8000-000000000001','12345',true
);
RESET ROLE;
SET LOCAL ROLE owner_iam;
INSERT INTO iam.smpp_bind_leases (
    deployment_id,tenant_id,smpp_system_id,connection_id,bind_mode,remote_ip,leased_until
) VALUES (
    '30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
    '86000000-0000-4000-8000-000000000001','a4490000-0000-4000-8000-000000000201',
    'transceiver','127.0.0.1',statement_timestamp()+interval '90 seconds'
);
RESET ROLE;

SELECT set_config('app.request_id','a4490000-0000-4000-8000-000000000201',true);
SET LOCAL ROLE svc_ingest;
SELECT pg_temp.assert_true((SELECT found AND delivery_kind='mo'
    AND event_id='a4480000-0000-4000-8000-000000000003' AND message_id IS NULL
    AND service_address='12345' AND canonical_status IS NULL
    AND encrypted_source_ref='enc://phase3/provider/source/mo1'
    AND encrypted_body_ref='enc://phase3/provider/body/mo1'
    AND inbound_action='ret' AND sequence_number=41 AND attempt_count=1
  FROM messaging.smpp_claim_delivery_v2(
    '40000000-0000-4000-8000-00000000000a','86000000-0000-4000-8000-000000000001',
    'a4490000-0000-4000-8000-000000000201',41
)), 'canonical MO is claimed only by the exact matching live tenant SMPP credential');
SELECT pg_temp.assert_true(NOT (SELECT found FROM messaging.smpp_claim_delivery_v2(
    '40000000-0000-4000-8000-00000000000a','86000000-0000-4000-8000-000000000001',
    'a4490000-0000-4000-8000-000000000201',42
)), 'in-flight MO cannot be concurrently claimed');
SELECT pg_temp.assert_true(
    messaging.smpp_settle_delivery_v2(
      '40000000-0000-4000-8000-00000000000a','86000000-0000-4000-8000-000000000001',
      'a4490000-0000-4000-8000-000000000201','mo','a4480000-0000-4000-8000-000000000003',41,true)
    AND NOT messaging.smpp_settle_delivery_v2(
      '40000000-0000-4000-8000-00000000000a','86000000-0000-4000-8000-000000000001',
      'a4490000-0000-4000-8000-000000000201','mo','a4480000-0000-4000-8000-000000000003',41,true),
    'MO deliver_sm acknowledgement settles exactly once and replay is rejected'
);
SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000b',true);
SELECT set_config('app.actor_id','50000000-0000-4000-8000-00000000000b',true);
SELECT pg_temp.assert_true(NOT (SELECT found FROM messaging.smpp_claim_delivery_v2(
    '40000000-0000-4000-8000-00000000000a','86000000-0000-4000-8000-000000000001',
    'a4490000-0000-4000-8000-000000000201',43
)), 'tenant context spoof cannot enumerate or claim another tenant MO');
RESET ROLE;

SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true);
SELECT pg_temp.assert_true((SELECT state='delivered' AND attempt_count=1 AND delivered_at IS NOT NULL
  FROM messaging.smpp_inbound_delivery_state
 WHERE inbound_id='a4480000-0000-4000-8000-000000000003'
   AND credential_id='86000000-0000-4000-8000-000000000001'),
 'tenant SMPP MO queue retains exact lease/settlement evidence');

ROLLBACK;
