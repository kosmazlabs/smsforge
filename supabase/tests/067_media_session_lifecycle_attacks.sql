\set ON_ERROR_STOP on
-- Reuse the persistent 066->067 fixture against the already-installed trigger.
-- The fixture uses the normal FK graph and commits before this attack transaction.
\ir media-session-lifecycle-upgrade-fixture.sql
BEGIN;
CREATE FUNCTION pg_temp.assert_true(c boolean,d text) RETURNS void LANGUAGE plpgsql AS $body$ BEGIN IF c IS DISTINCT FROM true THEN RAISE EXCEPTION 'assertion failed: %',d; END IF; END $body$;
CREATE FUNCTION pg_temp.assert_sqlstate(s text,e text,d text) RETURNS void LANGUAGE plpgsql AS $body$ DECLARE a text; BEGIN BEGIN EXECUTE s; EXCEPTION WHEN OTHERS THEN GET STACKED DIAGNOSTICS a=RETURNED_SQLSTATE; END; IF a IS DISTINCT FROM e THEN RAISE EXCEPTION 'assertion failed: % expected %, got %',d,e,coalesce(a,'none'); END IF; END $body$;
CREATE FUNCTION pg_temp.assert_sqlstate_message(s text,e text,m text,d text) RETURNS void LANGUAGE plpgsql AS $body$ DECLARE a text;b text; BEGIN BEGIN EXECUTE s; EXCEPTION WHEN OTHERS THEN GET STACKED DIAGNOSTICS a=RETURNED_SQLSTATE,b=MESSAGE_TEXT; END; IF a IS DISTINCT FROM e OR b IS DISTINCT FROM m THEN RAISE EXCEPTION 'assertion failed: % expected %/%, got %/%',d,e,m,coalesce(a,'none'),coalesce(b,'none'); END IF; END $body$;

SELECT pg_temp.assert_true((SELECT count(*)=2 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_roles r ON r.oid=c.relowner WHERE n.nspname='media' AND c.relname IN('session_lifecycle_events','session_lifecycle') AND c.relrowsecurity AND c.relforcerowsecurity AND r.rolname='owner_media'),'two owner_media lifecycle tables are FORCE RLS');
SELECT pg_temp.assert_true(NOT has_table_privilege('svc_media_gateway','media.session_lifecycle_events','SELECT') AND NOT has_table_privilege('svc_media_gateway','media.session_lifecycle','SELECT') AND has_function_privilege('svc_media_gateway','media.lookup_session_lifecycle_v1(uuid,uuid)','EXECUTE'),'lifecycle is RPC-only');
SELECT pg_temp.assert_true(NOT has_function_privilege('anon','media.lookup_session_lifecycle_v1(uuid,uuid)','EXECUTE') AND NOT has_function_privilege('authenticated','media.lookup_session_lifecycle_v1(uuid,uuid)','EXECUTE') AND NOT has_function_privilege('service_role','media.lookup_session_lifecycle_v1(uuid,uuid)','EXECUTE'),'non-media roles cannot lookup lifecycle');
SELECT pg_temp.assert_true((SELECT count(*)=1 FROM pg_trigger WHERE tgrelid='media.xms_provider_events'::regclass AND tgname='xms_provider_event_lifecycle' AND NOT tgisinternal),'one AFTER INSERT source trigger exists');
SELECT pg_temp.assert_true(media.lifecycle_nanos_rfc3339_v1(1767225600123456789)='2026-01-01T00:00:00.123456789Z' AND media.xms_timestamp_nanos(media.lifecycle_nanos_rfc3339_v1(1767225600123456789))=1767225600123456789,'nanosecond RFC3339 rendering is lossless');
SELECT pg_temp.assert_true(NOT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='media' AND table_name IN('session_lifecycle_events','session_lifecycle') AND column_name IN('vendor_call_id','endpoint','sdp','rtp_payload','cdr','billing_amount','quality','packet_loss_basis_points','jitter_milliseconds','round_trip_milliseconds')),'lifecycle stores no vendor/raw/quality/CDR/billing data');
SELECT pg_temp.assert_sqlstate($sql$INSERT INTO media.session_lifecycle DEFAULT VALUES$sql$,'42501','direct lifecycle insert is rejected before constraints');
SELECT pg_temp.assert_sqlstate($sql$INSERT INTO media.session_lifecycle_events DEFAULT VALUES$sql$,'42501','direct lifecycle-event insert is rejected before constraints');
SELECT pg_temp.assert_true((SELECT count(*)=11 AND bool_and(NOT has_function_privilege('service_role',p.oid,'EXECUTE')) AND bool_and(NOT EXISTS(SELECT 1 FROM aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0 AND a.privilege_type='EXECUTE')) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='media' AND p.proname=ANY(ARRAY['lifecycle_nanos_rfc3339_v1','session_lifecycle_event_document_v1','session_lifecycle_document_v1','expected_session_lifecycle_event_v1','expected_session_lifecycle_v1','verify_session_lifecycle_source_v1','guard_session_lifecycle_v1','reject_session_lifecycle_delete_v1','apply_session_lifecycle_source_v1','project_xms_lifecycle_v1','lookup_session_lifecycle_v1'])),'all lifecycle helpers deny PUBLIC and service_role');

SELECT pg_temp.assert_true(
 (SELECT count(*)=3 FROM media.session_lifecycle_events WHERE session_id='a6670000-0000-4000-8000-000000000013')
 AND (SELECT count(*)=1 AND bool_and(confirmed_state='ended' AND confirmed_rank=3 AND last_source_applied_version=4 AND failover_count=1 AND node_token='node-upgrade-b' AND duration_seconds=0 AND termination_code='normal') FROM media.session_lifecycle WHERE session_id='a6670000-0000-4000-8000-000000000013')
 AND (SELECT min(occurred_at_nanos)=max(occurred_at_nanos) FROM media.session_lifecycle_events WHERE session_id='a6670000-0000-4000-8000-000000000013' AND event_type IN('session_established','node_failover')),
 'equal lifecycle nanos with higher source version, retained failover node, terminal rank and zero duration are canonical');

SELECT media.apply_session_lifecycle_source_v1(x) FROM media.xms_provider_events x WHERE event_id='lifecycle-ended-067';
SELECT pg_temp.assert_true((SELECT count(*)=3 FROM media.session_lifecycle_events WHERE session_id='a6670000-0000-4000-8000-000000000013'),'exact source replay is byte-stable');

SAVEPOINT lower_watermark;
SET LOCAL session_replication_role=replica;
DELETE FROM media.session_lifecycle WHERE session_id='a6670000-0000-4000-8000-000000000013';
DELETE FROM media.session_lifecycle_events WHERE session_id='a6670000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role=origin;
SELECT media.apply_session_lifecycle_source_v1(x) FROM media.xms_provider_events x WHERE event_id='lifecycle-established-067';
SELECT media.apply_session_lifecycle_source_v1(x) FROM media.xms_provider_events x WHERE event_id='lifecycle-failover-067';
SELECT pg_temp.assert_true(
 (SELECT confirmed_state='active' AND last_source_applied_version=3 AND lifecycle_watermark_nanos=(SELECT occurred_at_nanos FROM media.xms_provider_events WHERE event_id='lifecycle-failover-067') FROM media.session_lifecycle WHERE session_id='a6670000-0000-4000-8000-000000000013'),
 'lower-watermark attack begins from an exact active version-three projection');
SELECT pg_temp.assert_sqlstate_message($sql$
 WITH base AS (
  SELECT * FROM media.xms_provider_events WHERE event_id='lifecycle-failover-067'
 ), candidate AS (
  SELECT ROW(
   deployment_id,tenant_id,provider_id,profile_id,'lifecycle-lower-watermark-067',session_id,repeat('95',32),event_type,occurred_at_nanos-1,
   jsonb_set(jsonb_set(jsonb_set(jsonb_set(event_document,'{event_id}',to_jsonb('lifecycle-lower-watermark-067'::text)),'{idempotency_key}',to_jsonb('lifecycle-lower-watermark-067'::text)),'{request_hash}',to_jsonb(repeat('95',32))),'{occurred_at}',to_jsonb(media.lifecycle_nanos_rfc3339_v1(occurred_at_nanos-1))),
   jsonb_set(jsonb_set(jsonb_set(result_document,'{event_id}',to_jsonb('lifecycle-lower-watermark-067'::text)),'{session,event_id}',to_jsonb('lifecycle-lower-watermark-067'::text)),'{session,occurred_at}',to_jsonb(media.lifecycle_nanos_rfc3339_v1(occurred_at_nanos-1))),
   4,applied_at
  )::media.xms_provider_events AS source
  FROM base
 )
 SELECT media.apply_session_lifecycle_source_v1(source) FROM candidate
$sql$,'23514','lifecycle monotonicity conflict','higher-version source below the lifecycle watermark is rejected by the exact monotonicity branch');
ROLLBACK TO lower_watermark;

SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true);
SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true);
SELECT set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true);
SELECT set_config('app.request_id','a6700000-0000-4000-8000-000000000001',true);
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
 (SELECT ARRAY(SELECT jsonb_object_keys(lifecycle_document) ORDER BY 1)=ARRAY['confirmed_at','confirmed_rank','confirmed_state','created_at','deployment_id','ended_at','failover_count','last_event_type','last_source_applied_version','last_source_event_id','last_source_request_hash','lifecycle_watermark_nanos','node_token','observed_deployment_epoch','observed_duration_seconds','observed_site_id','profile_id','provider_id','schema_version','session_id','tenant_id','termination_code','updated_at']
    AND ARRAY(SELECT jsonb_object_keys(latest_event_document) ORDER BY 1)=ARRAY['deployment_id','event_type','node_token','observed_deployment_epoch','observed_duration_seconds','observed_site_id','occurred_at','occurred_at_nanos','profile_id','provider_id','received_at','schema_version','session_id','session_state','source_applied_version','source_event_id','source_request_hash','tenant_id','termination_code']
    AND lifecycle_document->>'confirmed_state'='ended'
    AND lifecycle_document->>'node_token'='node-upgrade-b'
    AND lifecycle_document->>'observed_duration_seconds'='0'
    AND latest_event_document->>'source_event_id'='lifecycle-ended-067'
  FROM media.lookup_session_lifecycle_v1('40000000-0000-4000-8000-00000000000a','a6670000-0000-4000-8000-000000000013')),
 'lookup emits exact 23/19 key documents and canonical terminal projection');
SELECT pg_temp.assert_true(NOT EXISTS(SELECT 1 FROM media.lookup_session_lifecycle_v1('40000000-0000-4000-8000-00000000000a','a6700000-0000-4000-8000-000000000002')),'missing lifecycle returns no row');
RESET ROLE;
SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000b',true);
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM media.lookup_session_lifecycle_v1('40000000-0000-4000-8000-00000000000a','a6670000-0000-4000-8000-000000000013')$sql$,'42501','cross-tenant lifecycle lookup is denied');
RESET ROLE;
SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true);

SELECT pg_temp.assert_sqlstate($sql$
 INSERT INTO media.xms_provider_events
 SELECT deployment_id,tenant_id,provider_id,profile_id,'lifecycle-after-terminal-067',session_id,repeat('94',32),'session_established',occurred_at_nanos,
        jsonb_set(jsonb_set(jsonb_set(jsonb_set(jsonb_set(event_document,'{event_id}','"lifecycle-after-terminal-067"'),'{idempotency_key}','"lifecycle-after-terminal-067"'),'{request_hash}',to_jsonb(repeat('94',32))),'{type}','"session_established"'),'{termination_code}','""'),
        jsonb_set(jsonb_set(jsonb_set(jsonb_set(result_document,'{event_id}','"lifecycle-after-terminal-067"'),'{session,event_id}','"lifecycle-after-terminal-067"'),'{session,type}','"session_established"'),'{session,state}','"active"'),
        5,statement_timestamp()
   FROM media.xms_provider_events WHERE event_id='lifecycle-ended-067'
$sql$,'23514','a new lifecycle source after terminal projection is rejected');

SAVEPOINT node_tamper;
SET LOCAL session_replication_role=replica;
UPDATE media.xms_provider_events SET result_document=jsonb_set(result_document,'{session,node_token}','"node-wrong-067"') WHERE event_id='lifecycle-ended-067';
SET LOCAL session_replication_role=origin;
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM media.lookup_session_lifecycle_v1('40000000-0000-4000-8000-00000000000a','a6670000-0000-4000-8000-000000000013')$sql$,'23514','valid-but-wrong retained node is rejected');
RESET ROLE;
ROLLBACK TO node_tamper;

SAVEPOINT missing_core;
SET LOCAL session_replication_role=replica;
DELETE FROM media.sessions WHERE id='a6670000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role=origin;
SELECT pg_temp.assert_sqlstate($sql$SELECT media.apply_session_lifecycle_source_v1(x) FROM media.xms_provider_events x WHERE event_id='lifecycle-ended-067'$sql$,'P0002','production projection fails closed when authenticated session core is missing');
ROLLBACK TO missing_core;
ROLLBACK;

BEGIN;
SET LOCAL session_replication_role=replica;
DELETE FROM media.session_lifecycle WHERE session_id='a6670000-0000-4000-8000-000000000013';
DELETE FROM media.session_lifecycle_events WHERE session_id='a6670000-0000-4000-8000-000000000013';
DELETE FROM media.xms_provider_events WHERE session_id='a6670000-0000-4000-8000-000000000013';
DELETE FROM media.xms_session_bindings WHERE session_id='a6670000-0000-4000-8000-000000000013';
DELETE FROM media.xms_effect_operations WHERE session_id='a6670000-0000-4000-8000-000000000013';
DELETE FROM media.session_attempts WHERE source_action_id='a6670000-0000-4000-8000-000000000012';
DELETE FROM media.sessions WHERE source_action_id='a6670000-0000-4000-8000-000000000012';
DELETE FROM media.reconciliation_items WHERE action_id='a6670000-0000-4000-8000-000000000012';
DELETE FROM media.semantic_quarantines WHERE action_id='a6670000-0000-4000-8000-000000000012';
DELETE FROM media.session_actions WHERE id='a6670000-0000-4000-8000-000000000012';
DELETE FROM media.delivery_intents WHERE id='a6670000-0000-4000-8000-000000000011';
DELETE FROM media.dmd_trigger_receipts WHERE id='a6670000-0000-4000-8000-000000000010';
DELETE FROM media.identity_registry WHERE action_id='a6670000-0000-4000-8000-000000000012';
DELETE FROM messaging.outbox WHERE aggregate_id='a6670000-0000-4000-8000-000000000012';
COMMIT;




