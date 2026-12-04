#!/usr/bin/env bash
set -euo pipefail
lifecycle_tmp_dir="$(mktemp -d /tmp/media-session-lifecycle-race.XXXXXX)"
holder_pid= first= second=
cleanup_lifecycle(){
 for child in "$first" "$second" "$holder_pid"; do [ -z "$child" ] || kill "$child" 2>/dev/null || true; done
 for child in "$first" "$second" "$holder_pid"; do [ -z "$child" ] || wait "$child" 2>/dev/null || true; done
 case "$lifecycle_tmp_dir" in /tmp/media-session-lifecycle-race.*) rm -rf -- "$lifecycle_tmp_dir";; *) printf 'refusing unsafe lifecycle cleanup path\n' >&2; return 1;; esac
}
trap cleanup_lifecycle EXIT HUP INT TERM
lifecycle_psql=(psql -X -q -v ON_ERROR_STOP=1 -U "${MEDIA_LIFECYCLE_PSQL_USER:-supabase_admin}" -d "${MEDIA_LIFECYCLE_PSQL_DATABASE:-postgres}")

"${lifecycle_psql[@]}" >/dev/null <<'SQL'
BEGIN;
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),set_config('app.request_id','a6730000-0000-4000-8000-000000000001',true);
SET LOCAL ROLE svc_media_gateway;
SELECT * FROM media.accept_dmd_trigger_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a6730000-0000-4000-8000-000000000010','a6730000-0000-4000-8000-000000000011',
 'a6730000-0000-4000-8000-000000000012','a6730000-0000-4000-8000-000000000013',
 'a6730000-0000-4000-8000-000000000014','a6730000-0000-4000-8000-000000000015',
 'a6730000-0000-4000-8000-000000000016',
 jsonb_build_object('trigger_id','tok_lifecycle_concurrent_067','idempotency_key','idem_lifecycle_concurrent_067','correlation_id','correlation_067','decision_id','decision-067','customer_profile_id','customer-profile','trigger_contract_id','dmd-trigger-v1','result_contract_id','dmd-result-v1','media_kind','audio','delivery_mode','live_session','recipient_ref','a6730000-0000-4000-8000-000000000041','asset_ref','','consent_policy_snapshot_id','a6730000-0000-4000-8000-000000000042','codec_policy_snapshot_id','a6730000-0000-4000-8000-000000000043','route_policy_snapshot_id','a6730000-0000-4000-8000-000000000044','authentication_evidence_id','a6730000-0000-4000-8000-000000000045','evidence_id','a6730000-0000-4000-8000-000000000046','occurred_at',to_char(statement_timestamp()-interval '1 minute','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),'profile_snapshot_id','a6730000-0000-4000-8000-000000000047','live_acceptance_id','live-acceptance-067'),
 jsonb_build_object('action_kind','create_session','delivery_mode','live_session','media_kind','audio','result_contract_id','dmd-result-v1','effect_binding',jsonb_build_object('decision_id','decision-067','profile_snapshot_id','a6730000-0000-4000-8000-000000000047','customer_profile_id','customer-profile','trigger_contract_id','dmd-trigger-v1','result_contract_id','dmd-result-v1','live_acceptance_id','live-acceptance-067'),'authentication_evidence_id','a6730000-0000-4000-8000-000000000045','evidence_id','a6730000-0000-4000-8000-000000000046','request',jsonb_build_object('provider_id','dialogic_xms','profile_id','dialogic_xms_2_public_call_resource','codec_policy_snapshot_id','a6730000-0000-4000-8000-000000000043','consent_policy_snapshot_id','a6730000-0000-4000-8000-000000000042','route_policy_snapshot_id','a6730000-0000-4000-8000-000000000044','max_duration_seconds',300,'answer_timeout_seconds',30,'media_kind','audio','signaling','sip_1pcc','transport','rtp_rtcp','security','srtp_sdes','audio_codec','opus','video_codec','','origin_endpoint_token','originTokenConcurrent','destination_endpoint_token','destinationTokenConcurrent')),
 decode(repeat('81',32),'hex'),decode(repeat('82',32),'hex'),repeat('83',32),
 decode(repeat('84',32),'hex'),statement_timestamp(),'a6730000-0000-4000-8000-000000000019');
RESET ROLE;
SELECT set_config('test.lifecycle_created',to_char(statement_timestamp()-interval '2 seconds','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),true);
SELECT set_config('test.lifecycle_create_request',jsonb_build_object('schema_version',1,'tenant_id','40000000-0000-4000-8000-00000000000a','aggregate_id','a6730000-0000-4000-8000-000000000013','idempotency_key','a6730000-0000-4000-8000-000000000012','request_hash',repeat('11',32),'deployment_id','30000000-0000-4000-8000-000000000001','deployment_epoch',7,'site_id','site-primary','provider_id','dialogic_xms','profile_id','dialogic_xms_2_public_call_resource','session_id','a6730000-0000-4000-8000-000000000013','attempt_id','a6730000-0000-4000-8000-000000000014','codec_policy_snapshot_id','a6730000-0000-4000-8000-000000000043','consent_policy_snapshot_id','a6730000-0000-4000-8000-000000000042','route_policy_snapshot_id','a6730000-0000-4000-8000-000000000044','max_duration_seconds',300,'answer_timeout_seconds',30,'media_kind','audio','signaling','sip_1pcc','transport','rtp_rtcp','security','srtp_sdes','audio_codec','opus','video_codec','','origin_endpoint_token_sha256',repeat('31',32),'destination_endpoint_token_sha256',repeat('32',32))::text,true);
SELECT set_config('test.lifecycle_binding',jsonb_build_object('schema_version',1,'profile_id','dialogic_xms_2_public_call_resource','profile_evidence_sha256',repeat('33',32),'video_only_3pcc_profile_id','','video_only_3pcc_evidence_sha256','','production_create_safety_profile_id','safety-profile','production_create_safety_evidence_sha256',repeat('44',32),'control_route_sha256',repeat('45',32),'app_id','safe-app','request_hash',repeat('11',32),'vendor_call_id','call-067','version',1,'last_confirmed_state','establishing','session',jsonb_build_object('tenant_id','40000000-0000-4000-8000-00000000000a','deployment_id','30000000-0000-4000-8000-000000000001','deployment_epoch',7,'site_id','site-primary','provider_id','dialogic_xms','profile_id','dialogic_xms_2_public_call_resource','attempt_id','a6730000-0000-4000-8000-000000000014','max_duration_seconds',300,'session_id','a6730000-0000-4000-8000-000000000013','state','establishing','media_kind','audio','signaling','sip_1pcc','transport','rtp_rtcp','security','srtp_sdes','audio_codec','opus','video_codec','','node_token','node-067','failover_count',0,'created_at',current_setting('test.lifecycle_created'),'updated_at',current_setting('test.lifecycle_created'),'ended_at','0001-01-01T00:00:00Z','observed_duration_seconds',0,'termination_code','','reconciliation_required',false))::text,true);
INSERT INTO media.xms_effect_operations(deployment_id,tenant_id,site_id,deployment_epoch,provider_id,profile_id,operation,session_id,idempotency_key,request_hash,request_document,effect_binding_document,completion_document,claimed_at,completed_at) VALUES('30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a','site-primary',7,'dialogic_xms','dialogic_xms_2_public_call_resource','create','a6730000-0000-4000-8000-000000000013','a6730000-0000-4000-8000-000000000012',repeat('11',32),current_setting('test.lifecycle_create_request')::jsonb,NULL,NULL,statement_timestamp(),NULL);
INSERT INTO media.xms_session_bindings VALUES('30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a','a6730000-0000-4000-8000-000000000013','dialogic_xms','dialogic_xms_2_public_call_resource','site-primary',7,'a6730000-0000-4000-8000-000000000012',repeat('11',32),current_setting('test.lifecycle_create_request')::jsonb,current_setting('test.lifecycle_binding')::jsonb,current_setting('test.lifecycle_binding')::jsonb,1,media.xms_timestamp_nanos(current_setting('test.lifecycle_created')),media.xms_timestamp_nanos(current_setting('test.lifecycle_created')),NULL,statement_timestamp(),statement_timestamp());
COMMIT;
SQL

occurred="$("${lifecycle_psql[@]}" -At -c "SELECT to_char(statement_timestamp()-interval '1 second','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')")"
nanos="$("${lifecycle_psql[@]}" -At -c "SELECT media.xms_timestamp_nanos('$occurred')")"
worker(){
 PGAPPNAME="media-lifecycle-worker-$1" "${lifecycle_psql[@]}" -At -v req="$1" -v occurred="$occurred" -v nanos="$nanos" >"$2" <<'SQL'
BEGIN;
SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='10s';
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),set_config('app.request_id',:'req',true) \g /dev/null
SET LOCAL ROLE svc_media_gateway;
WITH b AS (SELECT binding_document FROM media.lookup_xms_binding_v1('40000000-0000-4000-8000-00000000000a','site-primary',7,'dialogic_xms','dialogic_xms_2_public_call_resource','a6730000-0000-4000-8000-000000000013')),
d AS (SELECT jsonb_set(jsonb_set(jsonb_set(jsonb_set(binding_document,'{version}','2'),'{last_confirmed_state}','"active"'),'{session,state}','"active"'),'{session,updated_at}',to_jsonb(:'occurred'::text)) AS binding FROM b),
e AS (SELECT jsonb_build_object('schema_version',1,'tenant_id','40000000-0000-4000-8000-00000000000a','aggregate_id','a6730000-0000-4000-8000-000000000013','idempotency_key','event-concurrent-067','request_hash',repeat('88',32),'deployment_id','30000000-0000-4000-8000-000000000001','deployment_epoch',7,'site_id','site-primary','provider_id','dialogic_xms','profile_id','dialogic_xms_2_public_call_resource','event_id','event-concurrent-067','session_id','a6730000-0000-4000-8000-000000000013','type','session_established','occurred_at',:'occurred','duration_seconds',0,'termination_code','','node_token','','packet_loss_basis_points',0,'jitter_milliseconds',0,'round_trip_milliseconds',0) AS doc),
r AS (SELECT jsonb_build_object('schema_version',1,'event_id','event-concurrent-067','duplicate',false,'session',jsonb_build_object('tenant_id','40000000-0000-4000-8000-00000000000a','session_id','a6730000-0000-4000-8000-000000000013','event_id','event-concurrent-067','type','session_established','state','active','occurred_at',:'occurred','node_token','node-067'),'cdr',NULL,'quality',NULL) AS doc)
SELECT decision FROM d,e,r,media.apply_xms_event_v1('40000000-0000-4000-8000-00000000000a','site-primary',7,'dialogic_xms','dialogic_xms_2_public_call_resource','a6730000-0000-4000-8000-000000000013','event-concurrent-067',repeat('88',32),'session_established',:'nanos',e.doc,1,d.binding,r.doc,NULL);
COMMIT;
SQL
}
PGAPPNAME=media-lifecycle-lock-holder "${lifecycle_psql[@]}" -At >"$lifecycle_tmp_dir/holder" <<'SQL' &
BEGIN;
SELECT pg_advisory_xact_lock(hashtextextended('30000000-0000-4000-8000-000000000001:xms-event:dialogic_xms:dialogic_xms_2_public_call_resource:event-concurrent-067',491889588020650005::bigint));
SELECT 'locked';
SELECT pg_sleep(3);
COMMIT;
SQL
holder_pid=$!
for attempt in $(seq 1 200); do grep -qx locked "$lifecycle_tmp_dir/holder" && break; sleep 0.02; done
grep -qx locked "$lifecycle_tmp_dir/holder"
worker a6730000-0000-4000-8000-000000000031 "$lifecycle_tmp_dir/a" & first=$!
worker a6730000-0000-4000-8000-000000000032 "$lifecycle_tmp_dir/b" & second=$!
for attempt in $(seq 1 200); do
 waiters="$("${lifecycle_psql[@]}" -At -c "SELECT count(*) FROM pg_stat_activity WHERE application_name LIKE 'media-lifecycle-worker-%' AND wait_event_type='Lock'")"
 [ "$waiters" = 2 ] && break
 sleep 0.02
done
[ "$waiters" = 2 ]
wait "$holder_pid"; holder_pid=
wait "$first"; first=
wait "$second"; second=
sort "$lifecycle_tmp_dir/a" "$lifecycle_tmp_dir/b" >"$lifecycle_tmp_dir/decisions"
printf 'applied\nreplay\n' >"$lifecycle_tmp_dir/expected"
cmp "$lifecycle_tmp_dir/expected" "$lifecycle_tmp_dir/decisions"
result="$("${lifecycle_psql[@]}" -At <<'SQL'
SELECT (SELECT count(*) FROM media.xms_provider_events WHERE event_id='event-concurrent-067')||'|'||(SELECT count(*) FROM media.session_lifecycle_events WHERE event_id='event-concurrent-067')||'|'||(SELECT count(*) FROM media.session_lifecycle WHERE session_id='a6730000-0000-4000-8000-000000000013')||'|'||(SELECT count(*) FROM media.session_lifecycle l JOIN media.session_lifecycle_events e ON e.event_id=l.last_source_event_id WHERE l.session_id='a6730000-0000-4000-8000-000000000013' AND media.session_lifecycle_document_v1(l)=media.expected_session_lifecycle_v1(l.deployment_id,l.tenant_id,l.session_id) AND media.session_lifecycle_event_document_v1(e)=(SELECT media.expected_session_lifecycle_event_v1(x) FROM media.xms_provider_events x WHERE x.event_id=e.event_id));
SQL
)"
[ "$result" = '1|1|1|1' ]
before_quality="$("${lifecycle_psql[@]}" -At -c "SELECT md5(media.session_lifecycle_document_v1(l)::text)||'|'||md5(media.session_lifecycle_event_document_v1(e)::text)||'|'||count(*) OVER() FROM media.session_lifecycle l JOIN media.session_lifecycle_events e ON e.event_id=l.last_source_event_id WHERE l.session_id='a6730000-0000-4000-8000-000000000013'")"
quality_time="$("${lifecycle_psql[@]}" -At -c "SELECT to_char(statement_timestamp(),'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')")"
quality_nanos="$("${lifecycle_psql[@]}" -At -c "SELECT media.xms_timestamp_nanos('$quality_time')")"
quality_decision="$("${lifecycle_psql[@]}" -At -v occurred="$quality_time" -v nanos="$quality_nanos" <<'SQL'
BEGIN;
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),set_config('app.request_id','a6730000-0000-4000-8000-000000000033',true) \g /dev/null
SET LOCAL ROLE svc_media_gateway;
WITH b AS (SELECT binding_document FROM media.lookup_xms_binding_v1('40000000-0000-4000-8000-00000000000a','site-primary',7,'dialogic_xms','dialogic_xms_2_public_call_resource','a6730000-0000-4000-8000-000000000013')),
d AS (SELECT jsonb_set(binding_document,'{version}','3') binding FROM b),
e AS (SELECT jsonb_build_object('schema_version',1,'tenant_id','40000000-0000-4000-8000-00000000000a','aggregate_id','a6730000-0000-4000-8000-000000000013','idempotency_key','quality-concurrent-067','request_hash',repeat('89',32),'deployment_id','30000000-0000-4000-8000-000000000001','deployment_epoch',7,'site_id','site-primary','provider_id','dialogic_xms','profile_id','dialogic_xms_2_public_call_resource','event_id','quality-concurrent-067','session_id','a6730000-0000-4000-8000-000000000013','type','media_quality','occurred_at',:'occurred','duration_seconds',0,'termination_code','','node_token','','packet_loss_basis_points',10,'jitter_milliseconds',20,'round_trip_milliseconds',30) doc),
r AS (SELECT jsonb_build_object('schema_version',1,'event_id','quality-concurrent-067','duplicate',false,'session',NULL,'cdr',NULL,'quality',jsonb_build_object('tenant_id','40000000-0000-4000-8000-00000000000a','session_id','a6730000-0000-4000-8000-000000000013','event_id','quality-concurrent-067','occurred_at',:'occurred','packet_loss_basis_points',10,'jitter_milliseconds',20,'round_trip_milliseconds',30)) doc)
SELECT decision FROM d,e,r,media.apply_xms_event_v1('40000000-0000-4000-8000-00000000000a','site-primary',7,'dialogic_xms','dialogic_xms_2_public_call_resource','a6730000-0000-4000-8000-000000000013','quality-concurrent-067',repeat('89',32),'media_quality',:'nanos',e.doc,2,d.binding,r.doc,:'nanos');
COMMIT;
SQL
)"
[ "$quality_decision" = applied ]
after_quality="$("${lifecycle_psql[@]}" -At -c "SELECT md5(media.session_lifecycle_document_v1(l)::text)||'|'||md5(media.session_lifecycle_event_document_v1(e)::text)||'|'||(SELECT count(*) FROM media.session_lifecycle_events WHERE session_id=l.session_id)||'|'||(SELECT count(*) FROM media.xms_provider_events WHERE event_id='quality-concurrent-067') FROM media.session_lifecycle l JOIN media.session_lifecycle_events e ON e.event_id=l.last_source_event_id WHERE l.session_id='a6730000-0000-4000-8000-000000000013'")"
[ "$after_quality" = "$before_quality|1" ]
quality_projection="$("${lifecycle_psql[@]}" -At -c "SELECT (SELECT count(*) FROM media.session_quality_observations WHERE session_id='a6730000-0000-4000-8000-000000000013')||'|'||(SELECT count(*) FROM media.session_quality WHERE session_id='a6730000-0000-4000-8000-000000000013')||'|'||(SELECT count(*) FROM media.session_quality q JOIN media.session_quality_observations o ON (o.deployment_id,o.tenant_id,o.provider_id,o.profile_id,o.source_event_id)=(q.deployment_id,q.tenant_id,q.provider_id,q.profile_id,q.last_source_event_id) JOIN media.xms_provider_events x ON (x.deployment_id,x.tenant_id,x.provider_id,x.profile_id,x.event_id)=(o.deployment_id,o.tenant_id,o.provider_id,o.profile_id,o.source_event_id) WHERE q.session_id='a6730000-0000-4000-8000-000000000013' AND media.session_quality_observation_document_v1(o)=media.expected_session_quality_observation_v1(x) AND media.session_quality_document_v1(q)=media.expected_session_quality_v1(q.deployment_id,q.tenant_id,q.session_id));")"
[ "$quality_projection" = '1|1|1' ]
"${lifecycle_psql[@]}" >/dev/null <<'SQL'
BEGIN;
SET LOCAL session_replication_role=replica;
DELETE FROM media.session_quality WHERE session_id='a6730000-0000-4000-8000-000000000013';
DELETE FROM media.session_quality_observations WHERE session_id='a6730000-0000-4000-8000-000000000013';
DELETE FROM media.session_lifecycle WHERE session_id='a6730000-0000-4000-8000-000000000013';
DELETE FROM media.session_lifecycle_events WHERE session_id='a6730000-0000-4000-8000-000000000013';
DELETE FROM media.xms_provider_events WHERE session_id='a6730000-0000-4000-8000-000000000013';
DELETE FROM media.xms_session_bindings WHERE session_id='a6730000-0000-4000-8000-000000000013';
DELETE FROM media.xms_effect_operations WHERE session_id='a6730000-0000-4000-8000-000000000013';
DELETE FROM media.session_attempts WHERE source_action_id='a6730000-0000-4000-8000-000000000012';
DELETE FROM media.sessions WHERE source_action_id='a6730000-0000-4000-8000-000000000012';
DELETE FROM media.reconciliation_items WHERE action_id='a6730000-0000-4000-8000-000000000012';
DELETE FROM media.semantic_quarantines WHERE action_id='a6730000-0000-4000-8000-000000000012';
DELETE FROM media.session_actions WHERE id='a6730000-0000-4000-8000-000000000012';
DELETE FROM media.delivery_intents WHERE id='a6730000-0000-4000-8000-000000000011';
DELETE FROM media.dmd_trigger_receipts WHERE id='a6730000-0000-4000-8000-000000000010';
DELETE FROM media.identity_registry WHERE action_id='a6730000-0000-4000-8000-000000000012';
DELETE FROM messaging.outbox WHERE aggregate_id='a6730000-0000-4000-8000-000000000012';
COMMIT;
SQL
quality_orphans="$("${lifecycle_psql[@]}" -At -c "SELECT (SELECT count(*) FROM media.session_quality WHERE session_id='a6730000-0000-4000-8000-000000000013')+(SELECT count(*) FROM media.session_quality_observations WHERE session_id='a6730000-0000-4000-8000-000000000013')")"
[ "$quality_orphans" = 0 ]
printf '%s\n' 'Media session lifecycle concurrency: passed (apply=applied+replay source=1 normalized=1 projection=1 quality_source=1 lifecycle_quality_normalized=0 session_quality_observation=1 session_quality_projection=1 cleanup_orphans=0 divergence=0 deadlock=false)'









