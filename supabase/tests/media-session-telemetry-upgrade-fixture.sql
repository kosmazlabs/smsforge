\set ON_ERROR_STOP on
BEGIN;

SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),
       set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),
       set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),
       set_config('app.request_id','a6680000-0000-4000-8000-000000000001',true);

SET LOCAL ROLE svc_media_gateway;
SELECT * FROM media.accept_dmd_trigger_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a6680000-0000-4000-8000-000000000010','a6680000-0000-4000-8000-000000000011',
 'a6680000-0000-4000-8000-000000000012','a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000014','a6680000-0000-4000-8000-000000000015',
 'a6680000-0000-4000-8000-000000000016',
 jsonb_build_object('trigger_id','tok_telemetry_upgrade_068','idempotency_key','idem_telemetry_upgrade_068','correlation_id','correlation_001','decision_id','decision-068','customer_profile_id','customer-profile','trigger_contract_id','dmd-trigger-v1','result_contract_id','dmd-result-v1','media_kind','audio','delivery_mode','live_session','recipient_ref','a6680000-0000-4000-8000-000000000041','asset_ref','','consent_policy_snapshot_id','a6680000-0000-4000-8000-000000000042','codec_policy_snapshot_id','a6680000-0000-4000-8000-000000000043','route_policy_snapshot_id','a6680000-0000-4000-8000-000000000044','authentication_evidence_id','a6680000-0000-4000-8000-000000000045','evidence_id','a6680000-0000-4000-8000-000000000046','occurred_at',to_char(statement_timestamp()-interval '1 minute','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),'profile_snapshot_id','a6680000-0000-4000-8000-000000000047','live_acceptance_id','live-acceptance-068'),
 jsonb_build_object('action_kind','create_session','delivery_mode','live_session','media_kind','audio','result_contract_id','dmd-result-v1','effect_binding',jsonb_build_object('decision_id','decision-068','profile_snapshot_id','a6680000-0000-4000-8000-000000000047','customer_profile_id','customer-profile','trigger_contract_id','dmd-trigger-v1','result_contract_id','dmd-result-v1','live_acceptance_id','live-acceptance-068'),'authentication_evidence_id','a6680000-0000-4000-8000-000000000045','evidence_id','a6680000-0000-4000-8000-000000000046','request',jsonb_build_object('provider_id','dialogic_xms','profile_id','dialogic_xms_2_public_call_resource','codec_policy_snapshot_id','a6680000-0000-4000-8000-000000000043','consent_policy_snapshot_id','a6680000-0000-4000-8000-000000000042','route_policy_snapshot_id','a6680000-0000-4000-8000-000000000044','max_duration_seconds',300,'answer_timeout_seconds',30,'media_kind','audio','signaling','sip_1pcc','transport','rtp_rtcp','security','srtp_sdes','audio_codec','opus','video_codec','','origin_endpoint_token','originTokenUpgrade068','destination_endpoint_token','destinationTokenUpgrade068')),
 decode(repeat('81',32),'hex'),decode(repeat('82',32),'hex'),repeat('83',32),
 decode(repeat('84',32),'hex'),statement_timestamp(),'a6680000-0000-4000-8000-000000000019');
SELECT decision FROM media.claim_session_action_v2(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a6680000-0000-4000-8000-000000000012','a6680000-0000-4000-8000-000000000015',
 decode(repeat('84',32),'hex'),'a6680000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000021',clock_timestamp());
SELECT decision FROM media.complete_session_action_v2(
 '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000012',
 'a6680000-0000-4000-8000-000000000015','a6680000-0000-4000-8000-000000000016',
 decode(repeat('84',32),'hex'),decode(repeat('88',32),'hex'),
 jsonb_build_object('outcome','accepted','session_state','active','canonical_error',NULL,'reconciliation_required',false),
 clock_timestamp(),'a6680000-0000-4000-8000-000000000022','a6680000-0000-4000-8000-000000000023');
RESET ROLE;

DO $fixture$
DECLARE
 t0 text := to_char(statement_timestamp()-interval '1 second','YYYY-MM-DD"T"HH24:MI:SS.US"Z"');
 tq0 text; tq1 text; t1 text; n0 bigint; nq0 bigint; nq1 bigint; n1 bigint; request_doc jsonb; created_doc jsonb; active_doc jsonb;
 established_event jsonb; quality_event_a jsonb; quality_event_b jsonb; failover_event jsonb;
 established_result jsonb; quality_result_a jsonb; quality_result_b jsonb; failover_result jsonb;
BEGIN
 tq0:=to_char((t0::timestamptz)+interval '250 milliseconds','YYYY-MM-DD"T"HH24:MI:SS.US"Z"');
 tq1:=to_char((t0::timestamptz)+interval '500 milliseconds','YYYY-MM-DD"T"HH24:MI:SS.US"Z"');
 t1:=to_char((t0::timestamptz)+interval '1 second','YYYY-MM-DD"T"HH24:MI:SS.US"Z"');
 n0:=media.xms_timestamp_nanos(t0); nq0:=media.xms_timestamp_nanos(tq0); nq1:=media.xms_timestamp_nanos(tq1); n1:=media.xms_timestamp_nanos(t1);
 request_doc:=jsonb_build_object('schema_version',1,'tenant_id','40000000-0000-4000-8000-00000000000a','aggregate_id','a6680000-0000-4000-8000-000000000013','idempotency_key','a6680000-0000-4000-8000-000000000012','request_hash',repeat('83',32),'deployment_id','30000000-0000-4000-8000-000000000001','deployment_epoch',7,'site_id','site-primary','provider_id','dialogic_xms','profile_id','dialogic_xms_2_public_call_resource','session_id','a6680000-0000-4000-8000-000000000013','attempt_id','a6680000-0000-4000-8000-000000000014','codec_policy_snapshot_id','a6680000-0000-4000-8000-000000000043','consent_policy_snapshot_id','a6680000-0000-4000-8000-000000000042','route_policy_snapshot_id','a6680000-0000-4000-8000-000000000044','max_duration_seconds',300,'answer_timeout_seconds',30,'media_kind','audio','signaling','sip_1pcc','transport','rtp_rtcp','security','srtp_sdes','audio_codec','opus','video_codec','','origin_endpoint_token_sha256',encode(extensions.digest(convert_to('originTokenUpgrade068','UTF8'),'sha256'),'hex'),'destination_endpoint_token_sha256',encode(extensions.digest(convert_to('destinationTokenUpgrade068','UTF8'),'sha256'),'hex'));
 created_doc:=jsonb_build_object('schema_version',1,'profile_id','dialogic_xms_2_public_call_resource','profile_evidence_sha256',repeat('85',32),'video_only_3pcc_profile_id','','video_only_3pcc_evidence_sha256','','production_create_safety_profile_id','safety-profile','production_create_safety_evidence_sha256',repeat('86',32),'control_route_sha256',repeat('87',32),'app_id','safe-app','request_hash',repeat('83',32),'vendor_call_id','call-upgrade-068','version',1,'last_confirmed_state','establishing','session',jsonb_build_object('tenant_id','40000000-0000-4000-8000-00000000000a','deployment_id','30000000-0000-4000-8000-000000000001','deployment_epoch',7,'site_id','site-primary','provider_id','dialogic_xms','profile_id','dialogic_xms_2_public_call_resource','attempt_id','a6680000-0000-4000-8000-000000000014','max_duration_seconds',300,'session_id','a6680000-0000-4000-8000-000000000013','state','establishing','media_kind','audio','signaling','sip_1pcc','transport','rtp_rtcp','security','srtp_sdes','audio_codec','opus','video_codec','','node_token','node-upgrade-a','failover_count',0,'created_at',t0,'updated_at',t0,'ended_at','0001-01-01T00:00:00Z','observed_duration_seconds',0,'termination_code','','reconciliation_required',false));
 active_doc:=jsonb_set(jsonb_set(jsonb_set(jsonb_set(jsonb_set(jsonb_set(created_doc,'{version}','5'),'{last_confirmed_state}','"active"'),'{session,state}','"active"'),'{session,node_token}','"node-upgrade-b"'),'{session,failover_count}','1'),'{session,updated_at}',to_jsonb(t1));
 established_event:=jsonb_build_object('schema_version',1,'tenant_id','40000000-0000-4000-8000-00000000000a','deployment_id','30000000-0000-4000-8000-000000000001','deployment_epoch',7,'site_id','site-primary','provider_id','dialogic_xms','profile_id','dialogic_xms_2_public_call_resource','aggregate_id','a6680000-0000-4000-8000-000000000013','idempotency_key','lifecycle-established-068','request_hash',repeat('91',32),'event_id','lifecycle-established-068','session_id','a6680000-0000-4000-8000-000000000013','type','session_established','occurred_at',t0,'duration_seconds',0,'termination_code','','node_token','','packet_loss_basis_points',0,'jitter_milliseconds',0,'round_trip_milliseconds',0);
 quality_event_a:=established_event||jsonb_build_object('idempotency_key','quality-a-068','request_hash',repeat('94',32),'event_id','quality-a-068','type','media_quality','occurred_at',tq0,'packet_loss_basis_points',10,'jitter_milliseconds',20,'round_trip_milliseconds',30);
 quality_event_b:=established_event||jsonb_build_object('idempotency_key','quality-b-068','request_hash',repeat('95',32),'event_id','quality-b-068','type','media_quality','occurred_at',tq1,'packet_loss_basis_points',40,'jitter_milliseconds',50,'round_trip_milliseconds',60);
 failover_event:=established_event||jsonb_build_object('idempotency_key','lifecycle-failover-068','request_hash',repeat('92',32),'event_id','lifecycle-failover-068','type','node_failover','occurred_at',t1,'node_token','node-upgrade-b');
 established_result:=jsonb_build_object('schema_version',1,'event_id','lifecycle-established-068','duplicate',false,'session',jsonb_build_object('tenant_id','40000000-0000-4000-8000-00000000000a','session_id','a6680000-0000-4000-8000-000000000013','event_id','lifecycle-established-068','type','session_established','state','active','occurred_at',t0,'node_token','node-upgrade-a'),'cdr',NULL,'quality',NULL);
 quality_result_a:=jsonb_build_object('schema_version',1,'event_id','quality-a-068','duplicate',false,'session',NULL,'cdr',NULL,'quality',jsonb_build_object('tenant_id','40000000-0000-4000-8000-00000000000a','session_id','a6680000-0000-4000-8000-000000000013','event_id','quality-a-068','occurred_at',tq0,'packet_loss_basis_points',10,'jitter_milliseconds',20,'round_trip_milliseconds',30));
 quality_result_b:=jsonb_build_object('schema_version',1,'event_id','quality-b-068','duplicate',false,'session',NULL,'cdr',NULL,'quality',jsonb_build_object('tenant_id','40000000-0000-4000-8000-00000000000a','session_id','a6680000-0000-4000-8000-000000000013','event_id','quality-b-068','occurred_at',tq1,'packet_loss_basis_points',40,'jitter_milliseconds',50,'round_trip_milliseconds',60));
 failover_result:=jsonb_build_object('schema_version',1,'event_id','lifecycle-failover-068','duplicate',false,'session',jsonb_build_object('tenant_id','40000000-0000-4000-8000-00000000000a','session_id','a6680000-0000-4000-8000-000000000013','event_id','lifecycle-failover-068','type','node_failover','state','active','occurred_at',t1,'node_token','node-upgrade-b'),'cdr',NULL,'quality',NULL);
 INSERT INTO media.xms_effect_operations(deployment_id,tenant_id,site_id,deployment_epoch,provider_id,profile_id,operation,session_id,idempotency_key,request_hash,request_document,effect_binding_document,completion_document,claimed_at,completed_at)
 VALUES('30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a','site-primary',7,'dialogic_xms','dialogic_xms_2_public_call_resource','create','a6680000-0000-4000-8000-000000000013','a6680000-0000-4000-8000-000000000012',repeat('83',32),request_doc,NULL,NULL,clock_timestamp(),NULL);
 INSERT INTO media.xms_session_bindings VALUES('30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013','dialogic_xms','dialogic_xms_2_public_call_resource','site-primary',7,'a6680000-0000-4000-8000-000000000012',repeat('83',32),request_doc,created_doc,active_doc,5,n0,n1,nq1,clock_timestamp(),clock_timestamp());
 INSERT INTO media.xms_provider_events VALUES
 ('30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a','dialogic_xms','dialogic_xms_2_public_call_resource','lifecycle-established-068','a6680000-0000-4000-8000-000000000013',repeat('91',32),'session_established',n0,established_event,established_result,2,clock_timestamp()),
 ('30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a','dialogic_xms','dialogic_xms_2_public_call_resource','quality-a-068','a6680000-0000-4000-8000-000000000013',repeat('94',32),'media_quality',nq0,quality_event_a,quality_result_a,3,clock_timestamp()),
 ('30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a','dialogic_xms','dialogic_xms_2_public_call_resource','quality-b-068','a6680000-0000-4000-8000-000000000013',repeat('95',32),'media_quality',nq1,quality_event_b,quality_result_b,4,clock_timestamp()),
 ('30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a','dialogic_xms','dialogic_xms_2_public_call_resource','lifecycle-failover-068','a6680000-0000-4000-8000-000000000013',repeat('92',32),'node_failover',n1,failover_event,failover_result,5,clock_timestamp());
 IF (SELECT count(*) FROM media.xms_provider_events WHERE session_id='a6680000-0000-4000-8000-000000000013')<>4 OR (SELECT count(*) FROM media.xms_provider_events WHERE session_id='a6680000-0000-4000-8000-000000000013' AND event_type='media_quality')<>2 THEN RAISE EXCEPTION '068 upgrade fixture exact source history missing'; END IF;
END $fixture$;
COMMIT;




