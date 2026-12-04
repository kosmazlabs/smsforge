\set ON_ERROR_STOP on
BEGIN;

CREATE FUNCTION pg_temp.assert_true(condition boolean, description text)
RETURNS void LANGUAGE plpgsql AS $$ BEGIN IF condition IS DISTINCT FROM true THEN RAISE EXCEPTION 'assertion failed: %', description; END IF; END; $$;
CREATE FUNCTION pg_temp.assert_sqlstate(statement text, expected_state text, description text)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE actual_state text;
BEGIN
    BEGIN EXECUTE statement; EXCEPTION WHEN OTHERS THEN GET STACKED DIAGNOSTICS actual_state = RETURNED_SQLSTATE; END;
    IF actual_state IS DISTINCT FROM expected_state THEN
        RAISE EXCEPTION 'assertion failed: % (expected %, got %)', description, expected_state, coalesce(actual_state,'no error');
    END IF;
END; $$;
DO $grant_temp$
DECLARE temp_schema text; role_name text;
BEGIN
    SELECT nspname INTO STRICT temp_schema FROM pg_namespace WHERE oid=pg_my_temp_schema();
    FOREACH role_name IN ARRAY ARRAY['svc_ingest','svc_routing','owner_messaging'] LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I',temp_schema,role_name);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO %I',temp_schema,role_name);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO %I',temp_schema,role_name);
    END LOOP;
END; $grant_temp$;

SELECT pg_temp.assert_true(
    has_function_privilege('svc_ingest','messaging.store_protected_payload_v1(uuid,uuid,text,text,bytea,bytea,bytea,uuid)','EXECUTE')
    AND NOT has_function_privilege('svc_ingest','messaging.resolve_protected_payload_v1(uuid,uuid,text,text,text,uuid)','EXECUTE')
    AND has_function_privilege('svc_routing','messaging.resolve_protected_payload_v1(uuid,uuid,text,text,text,uuid)','EXECUTE')
    AND has_function_privilege('svc_routing','messaging.apply_pipeline_routing_with_provider_payload_v1(uuid,uuid,text,integer,uuid,bytea,jsonb,uuid,text,bytea,text,text,text,text,text,bytea,bytea,bytea,uuid)','EXECUTE')
    AND NOT has_function_privilege('service_role','messaging.store_protected_payload_v1(uuid,uuid,text,text,bytea,bytea,bytea,uuid)','EXECUTE')
    AND NOT has_table_privilege('svc_ingest','messaging.protected_payload_material','INSERT')
    AND NOT has_table_privilege('svc_routing','messaging.protected_payload_material','SELECT'),
    'source store and routing resolver expose exact role-separated RPCs without table grants');
SELECT pg_temp.assert_true(
    (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class r JOIN pg_namespace n ON n.oid=r.relnamespace
      WHERE n.nspname='messaging' AND r.relname='protected_payload_material')
    AND NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='messaging'
      AND table_name='protected_payload_material' AND column_name IN ('plaintext','destination','body','secret','api_key')),
    'source material is FORCE-RLS ciphertext-only');

SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true);
SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true);
SELECT set_config('app.actor_id','95000000-0000-4000-8000-000000000049',true);
SELECT set_config('app.request_id','a4900000-0000-4000-8000-000000000001',true);

INSERT INTO messaging.messages (
 deployment_id,tenant_id,id,sender_header_id,destination_token,encrypted_destination_ref,
 encrypted_body_ref,message_class,encoding,encoded_units,segments,state,duplicate_policy,
 request_hash,route_id,provider_id,price_version,quote_snapshot_hash,quoted_amount_minor,quoted_currency
) VALUES (
 '30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
 'a4900000-0000-4000-8000-000000000010','81000000-0000-4000-8000-000000000001',
 decode(repeat('49',32),'hex'),'enc://phase3/routing/source-destination','enc://phase3/routing/source-body',
 'transactional','gsm7',15,1,'FUNDED','prefer_no_duplicate',decode(repeat('59',32),'hex'),
 'route-a','carrier-a','price-v1',decode(repeat('69',32),'hex'),7,'TRY');

SET LOCAL ROLE svc_ingest;
SELECT pg_temp.assert_true(messaging.store_protected_payload_v1(
 '40000000-0000-4000-8000-00000000000a','a4900000-0000-4000-8000-000000000010',
 'message_source_v1','vault://providers/carrier-a/v1',decode(repeat('01',12),'hex'),
 convert_to(repeat('source-ciphertext-',2),'UTF8'),
 decode('2a216297a3cfc0b69ee29661bd8dc8f59f485e436a0498b80488b7eb25548942','hex'),
 '95000000-0000-4000-8000-000000000049')='stored','acceptance stores exact source ciphertext');
SELECT pg_temp.assert_true(messaging.store_protected_payload_v1(
 '40000000-0000-4000-8000-00000000000a','a4900000-0000-4000-8000-000000000010',
 'message_source_v1','vault://providers/carrier-a/v1',decode(repeat('01',12),'hex'),
 convert_to(repeat('source-ciphertext-',2),'UTF8'),
 decode('2a216297a3cfc0b69ee29661bd8dc8f59f485e436a0498b80488b7eb25548942','hex'),
 '95000000-0000-4000-8000-000000000049')='replay','exact source replay is idempotent');
SELECT pg_temp.assert_sqlstate($sql$SELECT messaging.store_protected_payload_v1(
 '40000000-0000-4000-8000-00000000000a','a4900000-0000-4000-8000-000000000010',
 'message_source_v1','vault://providers/carrier-a/v2',decode(repeat('02',12),'hex'),
 convert_to('source-ciphertext-changed','UTF8'),
 decode('1ec059207612f36d4e6ab9283d2ad913f211cf14f4b5e20eca0777479740b8cb','hex'),
 '95000000-0000-4000-8000-000000000049')$sql$,'23514','key version/ciphertext replay conflict is rejected');
RESET ROLE;

SELECT set_config('app.actor_id','95000000-0000-4000-8000-000000000050',true);
SELECT set_config('app.request_id','a4900000-0000-4000-8000-000000000002',true);
SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_true((
 SELECT payload_format='message_source_v1' AND key_ref='vault://providers/carrier-a/v1'
    AND source_address='LOCALSMS' AND encoding='gsm7' AND encoded_units=15 AND segments=1
 FROM messaging.resolve_protected_payload_v1(
  '40000000-0000-4000-8000-00000000000a','a4900000-0000-4000-8000-000000000010','carrier-a',
  'enc://phase3/routing/source-destination','enc://phase3/routing/source-body',
  '95000000-0000-4000-8000-000000000050')),'routing resolves exact ciphertext plus approved sender snapshot');
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM messaging.resolve_protected_payload_v1(
 '40000000-0000-4000-8000-00000000000a','a4900000-0000-4000-8000-000000000010','carrier-a',
 'enc://phase3/routing/source-destination','enc://phase3/routing/source-body',
 '95000000-0000-4000-8000-000000000051')$sql$,'42501','caller cannot select another actor');
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM messaging.resolve_protected_payload_v1(
 '40000000-0000-4000-8000-00000000000b','a4900000-0000-4000-8000-000000000010','carrier-a',
 'enc://phase3/routing/source-destination','enc://phase3/routing/source-body',
 '95000000-0000-4000-8000-000000000050')$sql$,'42501','caller cannot select another tenant');
RESET ROLE;

CREATE FUNCTION pg_temp.apply_routing_fixture(p_key_ref text,p_nonce bytea,p_ciphertext bytea,p_hash bytea)
RETURNS text LANGUAGE sql VOLATILE SECURITY INVOKER SET search_path='' AS $function$
 SELECT messaging.apply_pipeline_routing_with_provider_payload_v1(
  '40000000-0000-4000-8000-00000000000a','a4900000-0000-4000-8000-000000000101',
  'message.funded',1,'a4900000-0000-4000-8000-000000000010',pg_catalog.decode(pg_catalog.repeat('79',32),'hex'),
  pg_catalog.jsonb_build_object(
   'outcome','dispatch_ready','reason_code','funding_confirmed',
   'attempt_id','a4900000-0000-4000-8000-000000000020','attempt_number',1,
   'route_id','route-a','provider_id','carrier-a','deployment_epoch',9),
  'a4900000-0000-4000-8000-000000000102','messages.dispatch.v1',
  pg_catalog.convert_to(pg_catalog.jsonb_build_object(
   'event_id','a4900000-0000-4000-8000-000000000102','event_type','message.dispatch','schema_version',1,
   'deployment_id','30000000-0000-4000-8000-000000000001','tenant_id','40000000-0000-4000-8000-00000000000a',
   'aggregate_id','a4900000-0000-4000-8000-000000000010','correlation_id','a4900000-0000-4000-8000-000000000002',
   'causation_id','a4900000-0000-4000-8000-000000000101','occurred_at','2026-08-24T10:00:00Z',
   'traceparent',NULL,'payload',pg_catalog.jsonb_build_object(
    'message_id','a4900000-0000-4000-8000-000000000010',
    'attempt_id','a4900000-0000-4000-8000-000000000020','attempt_number',1,
    'route_id','route-a','provider_id','carrier-a','message_class','transactional',
    'duplicate_policy','prefer_no_duplicate','request_hash',pg_catalog.repeat('59',32),
    'deployment_epoch',9,'ready_at','2026-08-24T10:00:00Z'))::text,'UTF8'),
  'carrier-a','enc://phase3/routing/source-destination','enc://phase3/routing/source-body',
  'telnyx_rest_v1',p_key_ref,p_nonce,p_ciphertext,p_hash,
  '95000000-0000-4000-8000-000000000050');
$function$;
DO $grant_apply$ DECLARE temp_schema text; BEGIN
 SELECT nspname INTO STRICT temp_schema FROM pg_namespace WHERE oid=pg_my_temp_schema();
 EXECUTE format('GRANT EXECUTE ON FUNCTION %I.apply_routing_fixture(text,bytea,bytea,bytea) TO svc_routing',temp_schema);
END; $grant_apply$;

SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_sqlstate($sql$SELECT pg_temp.apply_routing_fixture(
 'vault://providers/carrier-a/v1',decode(repeat('03',12),'hex'),
 convert_to(repeat('provider-ready-ciphertext-',2),'UTF8'),decode(repeat('ff',32),'hex'))$sql$,
 '22023','invalid final ciphertext rolls back routing state and outbox');
RESET ROLE;
SELECT pg_temp.assert_true(
 (SELECT state='FUNDED' FROM messaging.messages WHERE tenant_id='40000000-0000-4000-8000-00000000000a' AND id='a4900000-0000-4000-8000-000000000010')
 AND NOT EXISTS (SELECT 1 FROM messaging.outbox WHERE id='a4900000-0000-4000-8000-000000000102')
 AND NOT EXISTS (SELECT 1 FROM messaging.provider_payload_material WHERE message_id='a4900000-0000-4000-8000-000000000010'),
 'provider ciphertext and dispatch publication are transactionally coupled');

SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_true(pg_temp.apply_routing_fixture(
 'vault://providers/carrier-a/v1',decode(repeat('03',12),'hex'),
 convert_to(repeat('provider-ready-ciphertext-',2),'UTF8'),
 decode('4e12842ae7514d41b9cd207266d3e2d64af0929ed90626de57a8a224eb7fe7da','hex'))='applied',
 'valid provider material and dispatch outbox commit atomically');
SELECT pg_temp.assert_true(pg_temp.apply_routing_fixture(
 'vault://providers/carrier-a/v1',decode(repeat('03',12),'hex'),
 convert_to(repeat('provider-ready-ciphertext-',2),'UTF8'),
 decode('4e12842ae7514d41b9cd207266d3e2d64af0929ed90626de57a8a224eb7fe7da','hex'))='replay',
 'exact routing replay is side-effect free');
SELECT pg_temp.assert_sqlstate($sql$SELECT pg_temp.apply_routing_fixture(
 NULL,decode(repeat('03',12),'hex'),
 convert_to(repeat('provider-ready-ciphertext-',2),'UTF8'),
 decode('4e12842ae7514d41b9cd207266d3e2d64af0929ed90626de57a8a224eb7fe7da','hex'))$sql$,
 '23514','NULL key reference cannot turn an exact replay into success');
SELECT pg_temp.assert_sqlstate($sql$SELECT pg_temp.apply_routing_fixture(
 'vault://providers/carrier-a/v1',NULL,
 convert_to(repeat('provider-ready-ciphertext-',2),'UTF8'),
 decode('4e12842ae7514d41b9cd207266d3e2d64af0929ed90626de57a8a224eb7fe7da','hex'))$sql$,
 '23514','NULL nonce cannot turn an exact replay into success');
SELECT pg_temp.assert_sqlstate($sql$SELECT pg_temp.apply_routing_fixture(
 'vault://providers/carrier-a/v1',decode(repeat('04',12),'hex'),
 convert_to('provider-ready-changed','UTF8'),
 decode('5399e2b792b8e96e0ae8fba68a0446bd39eeeed33d2cc33275e1454321c9e8a3','hex'))$sql$,
 '23514','same event cannot replay changed provider-ready ciphertext');
SELECT pg_temp.assert_sqlstate($sql$SELECT pg_temp.apply_routing_fixture(
 'vault://providers/carrier-a/v2',decode(repeat('03',12),'hex'),
 convert_to(repeat('provider-ready-ciphertext-',2),'UTF8'),
 decode('4e12842ae7514d41b9cd207266d3e2d64af0929ed90626de57a8a224eb7fe7da','hex'))$sql$,
 '23514','same event cannot silently rotate the bound key version');
RESET ROLE;

SELECT pg_temp.assert_true(
 (SELECT state='DISPATCH_READY' AND deployment_epoch=9 FROM messaging.messages
   WHERE tenant_id='40000000-0000-4000-8000-00000000000a' AND id='a4900000-0000-4000-8000-000000000010')
 AND (SELECT count(*)=1 FROM messaging.outbox WHERE id='a4900000-0000-4000-8000-000000000102')
 AND (SELECT count(*)=1 FROM messaging.pipeline_stage_receipts WHERE stage='routing' AND event_id='a4900000-0000-4000-8000-000000000101')
 AND (SELECT count(*)=1 FROM messaging.protected_payload_material WHERE message_id='a4900000-0000-4000-8000-000000000010')
 AND (SELECT count(*)=1 FROM messaging.provider_payload_material WHERE message_id='a4900000-0000-4000-8000-000000000010'),
 'source, provider material, receipt, state and outbox each commit exactly once');

SET LOCAL ROLE owner_messaging;
SELECT pg_temp.assert_sqlstate($sql$UPDATE messaging.protected_payload_material
 SET nonce=decode(repeat('09',12),'hex') WHERE message_id='a4900000-0000-4000-8000-000000000010'$sql$,
 '55000','source ciphertext is append-only');
RESET ROLE;

SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000b',true);
SELECT set_config('app.request_id','a4900000-0000-4000-8000-000000000003',true);
SET LOCAL ROLE owner_messaging;
SELECT pg_temp.assert_true(
 (SELECT count(*)=0 FROM messaging.protected_payload_material)
 AND (SELECT count(*)=0 FROM messaging.provider_payload_material),
 'FORCE RLS hides both encryption stages from another tenant even for owner');
RESET ROLE;

ROLLBACK;
