#!/usr/bin/env bash
set -euo pipefail
media_core_tmp_dir="$(mktemp -d)"
cleanup_media_core(){ case "$media_core_tmp_dir" in /tmp/*) rm -rf -- "$media_core_tmp_dir";; *) exit 1;; esac; }
trap cleanup_media_core EXIT HUP INT TERM
media_core_psql=(psql -X -q -v ON_ERROR_STOP=1 -U "${MEDIA_CORE_PSQL_USER:-supabase_admin}" -d "${MEDIA_CORE_PSQL_DATABASE:-postgres}")

media_core_sterile="$("${media_core_psql[@]}" -At -c "
SELECT
 (SELECT count(*) FROM media.dmd_trigger_receipts
   WHERE id='a6610000-0000-4000-8000-000000000010')+
 (SELECT count(*) FROM media.delivery_intents
   WHERE id='a6610000-0000-4000-8000-000000000011')+
 (SELECT count(*) FROM media.session_actions
   WHERE id='a6610000-0000-4000-8000-000000000012')+
 (SELECT count(*) FROM messaging.outbox
   WHERE id IN(
    'a6610000-0000-4000-8000-000000000015',
    'a6610000-0000-4000-8000-000000000016'
   ));")"
[ "$media_core_sterile" = 0 ] || {
  printf 'media session core concurrency requires sterile a661 IDs, found %s\n' \
    "$media_core_sterile" >&2
  exit 1
}

media_core_accept="$("${media_core_psql[@]}" -At -F '|' <<'SQL'
BEGIN;
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),set_config('app.request_id','a6610000-0000-4000-8000-000000000001',true) \g /dev/null
SET LOCAL ROLE svc_media_gateway;
SELECT decision,receipt_id,parent_intent_id,action_id,action_event_id
FROM media.accept_dmd_trigger_v1(
'40000000-0000-4000-8000-00000000000a','site-primary',7,
'a6610000-0000-4000-8000-000000000010','a6610000-0000-4000-8000-000000000011','a6610000-0000-4000-8000-000000000012','a6610000-0000-4000-8000-000000000013','a6610000-0000-4000-8000-000000000014','a6610000-0000-4000-8000-000000000015','a6610000-0000-4000-8000-000000000016',
jsonb_build_object('trigger_id','tok_media_core_concurrency_066','idempotency_key','idem_media_core_concurrency_066','correlation_id','correlation_core_concurrency_066','decision_id','decision-066','customer_profile_id','customer-profile','trigger_contract_id','dmd-trigger-v1','result_contract_id','dmd-result-v1','media_kind','audio_video','delivery_mode','live_session','recipient_ref','a6610000-0000-4000-8000-000000000041','asset_ref','','consent_policy_snapshot_id','a6610000-0000-4000-8000-000000000042','codec_policy_snapshot_id','a6610000-0000-4000-8000-000000000043','route_policy_snapshot_id','a6610000-0000-4000-8000-000000000044','authentication_evidence_id','a6610000-0000-4000-8000-000000000045','evidence_id','a6610000-0000-4000-8000-000000000046','occurred_at',to_char(statement_timestamp()-interval '1 minute','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),'profile_snapshot_id','a6610000-0000-4000-8000-000000000047','live_acceptance_id','live-acceptance-core-concurrency-066'),
jsonb_build_object('action_kind','create_session','delivery_mode','live_session','media_kind','audio_video','result_contract_id','dmd-result-v1','effect_binding',jsonb_build_object('decision_id','decision-066','profile_snapshot_id','a6610000-0000-4000-8000-000000000047','customer_profile_id','customer-profile','trigger_contract_id','dmd-trigger-v1','result_contract_id','dmd-result-v1','live_acceptance_id','live-acceptance-core-concurrency-066'),'authentication_evidence_id','a6610000-0000-4000-8000-000000000045','evidence_id','a6610000-0000-4000-8000-000000000046','request',jsonb_build_object('provider_id','dialogic-xms','profile_id','profile-reviewed','codec_policy_snapshot_id','a6610000-0000-4000-8000-000000000043','consent_policy_snapshot_id','a6610000-0000-4000-8000-000000000042','route_policy_snapshot_id','a6610000-0000-4000-8000-000000000044','max_duration_seconds',300,'answer_timeout_seconds',30,'media_kind','audio_video','signaling','sip_3pcc','transport','rtp_rtcp','security','srtp_sdes','audio_codec','opus','video_codec','h264','origin_endpoint_token','originTokenConcurrent','destination_endpoint_token','destinationTokenConcurrent')),
decode(repeat('61',32),'hex'),decode(repeat('62',32),'hex'),repeat('63',32),decode(repeat('64',32),'hex'),statement_timestamp(),'a6610000-0000-4000-8000-000000000019');
COMMIT;
SQL
)"
[ "$media_core_accept" = \
  'new|a6610000-0000-4000-8000-000000000010|a6610000-0000-4000-8000-000000000011|a6610000-0000-4000-8000-000000000012|a6610000-0000-4000-8000-000000000015' ] || {
  printf 'media session core accept returned unexpected projection: <%s>\n' \
    "$media_core_accept" >&2
  exit 1
}
media_core_accept_projection="$("${media_core_psql[@]}" -At -F '|' -c "
SELECT
 (SELECT count(*) FROM media.dmd_trigger_receipts
   WHERE id='a6610000-0000-4000-8000-000000000010'),
 (SELECT count(*) FROM media.delivery_intents
   WHERE id='a6610000-0000-4000-8000-000000000011'),
 (SELECT count(*) FROM media.session_actions
   WHERE id='a6610000-0000-4000-8000-000000000012'),
 (SELECT count(*) FROM messaging.outbox
   WHERE id='a6610000-0000-4000-8000-000000000015'
     AND aggregate_id='a6610000-0000-4000-8000-000000000012'
     AND topic='media.action_requested.v1');")"
[ "$media_core_accept_projection" = '1|1|1|1' ] || {
  printf 'media session core accept projection is not exact: <%s>\n' \
    "$media_core_accept_projection" >&2
  exit 1
}

claimed_at="$("${media_core_psql[@]}" -At -c 'SELECT clock_timestamp()')"
claim_worker(){
 "${media_core_psql[@]}" -At -v qid="$1" -v rid="$2" -v req="$3" -v claimed_at="$claimed_at" >"$4" <<'SQL'
BEGIN;
SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='10s';
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),set_config('app.request_id',:'req',true) \g /dev/null
SET LOCAL ROLE svc_media_gateway;
SELECT decision FROM media.claim_session_action_v2('40000000-0000-4000-8000-00000000000a','site-primary',7,'a6610000-0000-4000-8000-000000000012','a6610000-0000-4000-8000-000000000015',decode(repeat('64',32),'hex'),:'qid',:'rid',:'claimed_at');
COMMIT;
SQL
}
claim_worker a6610000-0000-4000-8000-000000000020 a6610000-0000-4000-8000-000000000021 a6610000-0000-4000-8000-000000000031 "$media_core_tmp_dir/a" & first=$!
claim_worker a6610000-0000-4000-8000-000000000022 a6610000-0000-4000-8000-000000000023 a6610000-0000-4000-8000-000000000032 "$media_core_tmp_dir/b" & second=$!
wait "$first"; wait "$second"
sort "$media_core_tmp_dir/a" "$media_core_tmp_dir/b" >"$media_core_tmp_dir/decisions"
printf 'claimed\nin_flight_unknown\n' >"$media_core_tmp_dir/expected"
cmp "$media_core_tmp_dir/expected" "$media_core_tmp_dir/decisions"
completed_at="$("${media_core_psql[@]}" -At -c 'SELECT clock_timestamp()')"
complete_worker(){
 "${media_core_psql[@]}" -At -v qid="$1" -v rid="$2" -v req="$3" -v completed_at="$completed_at" >"$4" <<'SQL'
BEGIN;
SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='10s';
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),set_config('app.request_id',:'req',true) \g /dev/null
SET LOCAL ROLE svc_media_gateway;
SELECT decision FROM media.complete_session_action_v2('40000000-0000-4000-8000-00000000000a','a6610000-0000-4000-8000-000000000012','a6610000-0000-4000-8000-000000000015','a6610000-0000-4000-8000-000000000016',decode(repeat('64',32),'hex'),decode(repeat('65',32),'hex'),jsonb_build_object('outcome','accepted','session_state','active','canonical_error',NULL,'reconciliation_required',false),:'completed_at',:'qid',:'rid');
COMMIT;
SQL
}
complete_worker a6610000-0000-4000-8000-000000000024 a6610000-0000-4000-8000-000000000025 a6610000-0000-4000-8000-000000000033 "$media_core_tmp_dir/ca" & first=$!
complete_worker a6610000-0000-4000-8000-000000000026 a6610000-0000-4000-8000-000000000027 a6610000-0000-4000-8000-000000000034 "$media_core_tmp_dir/cb" & second=$!
wait "$first"; wait "$second"
sort "$media_core_tmp_dir/ca" "$media_core_tmp_dir/cb" >"$media_core_tmp_dir/completions"
printf 'applied\nreplay\n' >"$media_core_tmp_dir/expected-completions"
cmp "$media_core_tmp_dir/expected-completions" "$media_core_tmp_dir/completions"
result="$("${media_core_psql[@]}" -At <<'SQL'
SELECT count(*)||'|'||(SELECT count(*) FROM media.session_attempts WHERE source_action_id='a6610000-0000-4000-8000-000000000012')||'|'||count(*) FILTER (WHERE s.state='active' AND t.state='completed' AND media.session_core_document_v1(s)=media.expected_session_core_document_v1(a) AND media.session_attempt_document_v1(t)=media.expected_session_attempt_document_v1(a))||'|'||(SELECT count(*) FROM messaging.outbox WHERE aggregate_id='a6610000-0000-4000-8000-000000000012' AND topic='media.action_completed.v1') FROM media.session_actions a JOIN media.sessions s ON s.source_action_id=a.id JOIN media.session_attempts t ON t.source_action_id=a.id WHERE a.id='a6610000-0000-4000-8000-000000000012';
SQL
)"
[ "$result" = '1|1|1|1' ]
printf '%s\n' 'Media session core concurrency: passed (claim=claimed+in_flight_unknown complete=applied+replay session=1 attempt=1 completed_outbox=1 divergence=0 deadlock=false)'
