#!/usr/bin/env bash
set -euo pipefail
telemetry_tmp_dir="$(mktemp -d /tmp/media-session-telemetry-race.XXXXXX)"
holder_pid= first= second= third=
cleanup_telemetry(){
 for child in "$first" "$second" "$third" "$holder_pid"; do [ -z "$child" ] || kill "$child" 2>/dev/null || true; done
 for child in "$first" "$second" "$third" "$holder_pid"; do [ -z "$child" ] || wait "$child" 2>/dev/null || true; done
 case "$telemetry_tmp_dir" in /tmp/media-session-telemetry-race.*) rm -rf -- "$telemetry_tmp_dir";; *) printf 'unsafe telemetry cleanup\n' >&2; return 1;; esac
}
trap cleanup_telemetry EXIT HUP INT TERM
telemetry_psql=(psql -X -q -v ON_ERROR_STOP=1 -U "${MEDIA_TELEMETRY_PSQL_USER:-supabase_admin}" -d "${MEDIA_TELEMETRY_PSQL_DATABASE:-postgres}")
"${telemetry_psql[@]}" -f /workspace/supabase/tests/media-session-telemetry-upgrade-fixture.sql >/dev/null
lifecycle_before="$("${telemetry_psql[@]}" -At -c "SELECT md5(media.session_lifecycle_document_v1(l)::text)||'|'||l.lifecycle_watermark_nanos FROM media.session_lifecycle l WHERE l.session_id='a6680000-0000-4000-8000-000000000013'")"
deadlocks_before="$("${telemetry_psql[@]}" -At -c "SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()")"
leg_received="$("${telemetry_psql[@]}" -At -c 'SELECT clock_timestamp()')"
leg_doc="$("${telemetry_psql[@]}" -At <<'SQL'
SELECT jsonb_build_object(
'schema_version',1,'deployment_id','30000000-0000-4000-8000-000000000001','tenant_id','40000000-0000-4000-8000-00000000000a',
'session_id','a6680000-0000-4000-8000-000000000013','source_action_id','a6680000-0000-4000-8000-000000000012','source_attempt_id','a6680000-0000-4000-8000-000000000014',
'provider_id','dialogic_xms','profile_id','dialogic_xms_2_public_call_resource','profile_snapshot_id','a6680000-0000-4000-8000-000000000047',
'codec_policy_snapshot_id','a6680000-0000-4000-8000-000000000043','consent_policy_snapshot_id','a6680000-0000-4000-8000-000000000042','route_policy_snapshot_id','a6680000-0000-4000-8000-000000000044',
'create_request_hash',repeat('83',32),'authentication_evidence_id','a6680000-0000-4000-8000-000000000045','evidence_id','a6680000-0000-4000-8000-000000000046',
'authority_evidence_sha256',repeat('a1',32),'source_binding_version',5,'site_id','site-primary','deployment_epoch',7,'node_token','node-upgrade-b',
'event_id','race-leg-start-a-068','request_hash',repeat('b2',32),'leg_id','race-leg-a-068','leg_version',1,'generation',1,'event_kind','leg_started',
'direction','offerer_to_answerer','media_kind','audio','codec','opus','rtp_clock_rate_hz',48000,'security_profile','srtp_sdes','source_endpoint_role','offerer',
'ssrc_token',repeat('c2',32),'ssrc_key_version',1,'occurred_at_nanos',l.lifecycle_watermark_nanos+1,'occurred_at',media.lifecycle_nanos_rfc3339_v1(l.lifecycle_watermark_nanos+1))
FROM media.session_lifecycle l WHERE l.session_id='a6680000-0000-4000-8000-000000000013';
SQL
)"
authority_worker(){
 local app=$1 req=$2 leg=$3 event=$4 hash=$5 doc=$6 received=$7 out=$8
 PGAPPNAME="$app" "${telemetry_psql[@]}" -At -v req="$req" -v leg="$leg" -v event="$event" -v hash="$hash" -v doc="$doc" -v received="$received" >"$out" <<'SQL'
BEGIN; SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='15s';
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),set_config('app.request_id',:'req',true) \g /dev/null
CREATE FUNCTION pg_temp.try_authority(l text,e text,h text,d jsonb,r timestamptz) RETURNS text LANGUAGE plpgsql AS $$
DECLARE x text; BEGIN SELECT decision INTO x FROM media.apply_session_leg_authority_v1('40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',l,e,h,d,r); RETURN x;
EXCEPTION WHEN check_violation THEN RETURN 'conflict'; END $$;
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.try_authority(:'leg',:'event',:'hash',:'doc'::jsonb,:'received'::timestamptz);
COMMIT;
SQL
}
hold_dimension(){
 local app=$1 direction=$2 out=$3
 PGAPPNAME="$app" "${telemetry_psql[@]}" -At -v direction="$direction" >"$out" <<'SQL' &
BEGIN;
SELECT pg_advisory_xact_lock(hashtextextended('30000000-0000-4000-8000-000000000001:40000000-0000-4000-8000-00000000000a:media-leg-dimension:a6680000-0000-4000-8000-000000000013:'||:'direction'||':audio',491889588020680002::bigint));
SELECT 'locked'; SELECT pg_sleep(3); COMMIT;
SQL
 holder_pid=$!
}
hold_event(){
 local app=$1 event=$2 out=$3
 PGAPPNAME="$app" "${telemetry_psql[@]}" -At -v event="$event" >"$out" <<'SQL' &
BEGIN;
SELECT pg_advisory_xact_lock(hashtextextended('30000000-0000-4000-8000-000000000001:40000000-0000-4000-8000-00000000000a:media-leg-authority-event:'||:'event',491889588020680004::bigint));
SELECT 'locked'; SELECT pg_sleep(3); COMMIT;
SQL
 holder_pid=$!
}
hold_leg(){
 local app=$1 leg=$2 out=$3
 PGAPPNAME="$app" "${telemetry_psql[@]}" -At -v leg="$leg" >"$out" <<'SQL' &
BEGIN;
SELECT pg_advisory_xact_lock(hashtextextended('30000000-0000-4000-8000-000000000001:40000000-0000-4000-8000-00000000000a:media-leg:a6680000-0000-4000-8000-000000000013:'||:'leg',491889588020680001::bigint));
SELECT 'locked'; SELECT pg_sleep(3); COMMIT;
SQL
 holder_pid=$!
}
rtcp_worker(){
 local app=$1 req=$2 leg=$3 obs=$4 hash=$5 rdoc=$6 qdoc=$7 received=$8 out=$9
 PGAPPNAME="$app" "${telemetry_psql[@]}" -At -v req="$req" -v leg="$leg" -v obs="$obs" -v hash="$hash" -v rdoc="$rdoc" -v qdoc="$qdoc" -v received="$received" >"$out" <<'SQL'
BEGIN; SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='15s';
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),set_config('app.request_id',:'req',true) \g /dev/null
CREATE FUNCTION pg_temp.try_rtcp(l text,o text,h text,r jsonb,q jsonb,t timestamptz) RETURNS text LANGUAGE plpgsql AS $function$ DECLARE x text; BEGIN SELECT decision INTO x FROM media.apply_session_leg_rtcp_observation_v1('40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',l,o,h,r,q,t); RETURN x; EXCEPTION WHEN check_violation THEN RETURN 'conflict'; END $function$;
SET LOCAL ROLE svc_media_gateway; SELECT pg_temp.try_rtcp(:'leg',:'obs',:'hash',:'rdoc'::jsonb,:'qdoc'::jsonb,:'received'::timestamptz); COMMIT;
SQL
}
quality_worker(){
 local app=$1 req=$2 leg=$3 obs=$4 hash=$5 qdoc=$6 received=$7 out=$8
 PGAPPNAME="$app" "${telemetry_psql[@]}" -At -v req="$req" -v leg="$leg" -v obs="$obs" -v hash="$hash" -v qdoc="$qdoc" -v received="$received" >"$out" <<'SQL'
BEGIN; SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='15s';
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),set_config('app.request_id',:'req',true) \g /dev/null
CREATE FUNCTION pg_temp.try_quality(l text,o text,h text,q jsonb,t timestamptz) RETURNS text LANGUAGE plpgsql AS $function$ DECLARE x text; BEGIN SELECT decision INTO x FROM media.apply_session_leg_quality_observation_v1('40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',l,o,h,q,t); RETURN x; EXCEPTION WHEN check_violation THEN RETURN 'conflict'; END $function$;
SET LOCAL ROLE svc_media_gateway; SELECT pg_temp.try_quality(:'leg',:'obs',:'hash',:'qdoc'::jsonb,:'received'::timestamptz); COMMIT;
SQL
}
serial_authority_worker(){
 local app=$1 req=$2 leg=$3 event=$4 hash=$5 doc=$6 received=$7 out=$8
 PGAPPNAME="$app" "${telemetry_psql[@]}" -At -v req="$req" -v leg="$leg" -v event="$event" -v hash="$hash" -v doc="$doc" -v received="$received" >"$out" <<'SQL'
BEGIN ISOLATION LEVEL SERIALIZABLE; SET LOCAL lock_timeout='10s'; SET LOCAL statement_timeout='20s';
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),set_config('app.request_id',:'req',true) \g /dev/null
SELECT version FROM media.xms_session_bindings WHERE deployment_id='30000000-0000-4000-8000-000000000001' AND tenant_id='40000000-0000-4000-8000-00000000000a' AND session_id='a6680000-0000-4000-8000-000000000013' \g /dev/null
CREATE FUNCTION pg_temp.try_serial_authority(l text,e text,h text,d jsonb,r timestamptz) RETURNS text LANGUAGE plpgsql AS $function$ DECLARE x text; BEGIN SELECT decision INTO x FROM media.apply_session_leg_authority_v1('40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',l,e,h,d,r); RETURN x; EXCEPTION WHEN check_violation THEN RETURN 'conflict'; WHEN serialization_failure THEN RETURN 'serialization'; END $function$;
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.try_serial_authority(:'leg',:'event',:'hash',:'doc'::jsonb,:'received'::timestamptz);
COMMIT;
SQL
}
serial_rtcp_worker(){
 local app=$1 req=$2 leg=$3 obs=$4 hash=$5 rdoc=$6 qdoc=$7 received=$8 out=$9
 PGAPPNAME="$app" "${telemetry_psql[@]}" -At -v req="$req" -v leg="$leg" -v obs="$obs" -v hash="$hash" -v rdoc="$rdoc" -v qdoc="$qdoc" -v received="$received" >"$out" <<'SQL'
BEGIN ISOLATION LEVEL SERIALIZABLE; SET LOCAL lock_timeout='10s'; SET LOCAL statement_timeout='20s';
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),set_config('app.request_id',:'req',true) \g /dev/null
SELECT version FROM media.xms_session_bindings WHERE deployment_id='30000000-0000-4000-8000-000000000001' AND tenant_id='40000000-0000-4000-8000-00000000000a' AND session_id='a6680000-0000-4000-8000-000000000013' \g /dev/null
CREATE FUNCTION pg_temp.try_serial_rtcp(l text,o text,h text,r jsonb,q jsonb,t timestamptz) RETURNS text LANGUAGE plpgsql AS $function$ DECLARE x text; BEGIN SELECT decision INTO x FROM media.apply_session_leg_rtcp_observation_v1('40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',l,o,h,r,q,t); RETURN x; EXCEPTION WHEN check_violation THEN RETURN 'conflict'; WHEN serialization_failure THEN RETURN 'serialization'; END $function$;
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.try_serial_rtcp(:'leg',:'obs',:'hash',:'rdoc'::jsonb,:'qdoc'::jsonb,:'received'::timestamptz);
COMMIT;
SQL
}
serial_quality_worker(){
 local app=$1 req=$2 leg=$3 obs=$4 hash=$5 qdoc=$6 received=$7 out=$8
 PGAPPNAME="$app" "${telemetry_psql[@]}" -At -v req="$req" -v leg="$leg" -v obs="$obs" -v hash="$hash" -v qdoc="$qdoc" -v received="$received" >"$out" <<'SQL'
BEGIN ISOLATION LEVEL SERIALIZABLE; SET LOCAL lock_timeout='10s'; SET LOCAL statement_timeout='20s';
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),set_config('app.request_id',:'req',true) \g /dev/null
SELECT version FROM media.xms_session_bindings WHERE deployment_id='30000000-0000-4000-8000-000000000001' AND tenant_id='40000000-0000-4000-8000-00000000000a' AND session_id='a6680000-0000-4000-8000-000000000013' \g /dev/null
CREATE FUNCTION pg_temp.try_serial_quality(l text,o text,h text,q jsonb,t timestamptz) RETURNS text LANGUAGE plpgsql AS $function$ DECLARE x text; BEGIN SELECT decision INTO x FROM media.apply_session_leg_quality_observation_v1('40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',l,o,h,q,t); RETURN x; EXCEPTION WHEN check_violation THEN RETURN 'conflict'; WHEN serialization_failure THEN RETURN 'serialization'; END $function$;
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.try_serial_quality(:'leg',:'obs',:'hash',:'qdoc'::jsonb,:'received'::timestamptz);
COMMIT;
SQL
}
failover_worker(){
 local app=$1 req=$2 event=$3 hash=$4 nanos=$5 edoc=$6 bdoc=$7 rdoc=$8 out=$9
 PGAPPNAME="$app" "${telemetry_psql[@]}" -At -v req="$req" -v event="$event" -v hash="$hash" -v nanos="$nanos" -v edoc="$edoc" -v bdoc="$bdoc" -v rdoc="$rdoc" >"$out" <<'SQL'
BEGIN; SET LOCAL lock_timeout='10s'; SET LOCAL statement_timeout='20s';
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),set_config('app.request_id',:'req',true) \g /dev/null
SET LOCAL ROLE svc_media_gateway;
SELECT decision FROM media.apply_xms_event_v1('40000000-0000-4000-8000-00000000000a','site-primary',7,'dialogic_xms','dialogic_xms_2_public_call_resource','a6680000-0000-4000-8000-000000000013',:'event',:'hash','node_failover',:'nanos'::bigint,:'edoc'::jsonb,5,:'bdoc'::jsonb,:'rdoc'::jsonb,NULL);
RESET ROLE;
SELECT pg_sleep(8) \g /dev/null
COMMIT;
SQL
}
wait_count(){
 local pattern=$1 expected=$2 waiters=0
 for _ in $(seq 1 250); do
  waiters="$("${telemetry_psql[@]}" -At -v pattern="$pattern" <<'SQL'
SELECT count(*) FROM pg_stat_activity WHERE application_name LIKE :'pattern' AND wait_event_type='Lock';
SQL
)"
  [ "$waiters" = "$expected" ] && break
  sleep .02
 done
 [ "$waiters" = "$expected" ]
}
wait_two(){ wait_count "$1" 2; }
repeat_hex(){ local pair=$1; printf "%s" "$pair$pair$pair$pair$pair$pair$pair$pair$pair$pair$pair$pair$pair$pair$pair$pair$pair$pair$pair$pair$pair$pair$pair$pair$pair$pair$pair$pair$pair$pair$pair$pair"; }

# Exact start race: applied + replay.
hold_dimension telemetry-exact-holder offerer_to_answerer "$telemetry_tmp_dir/h1"
for _ in $(seq 1 200); do grep -qx locked "$telemetry_tmp_dir/h1" && break; sleep .02; done
authority_worker telemetry-exact-worker-a a6840000-0000-4000-8000-000000000031 race-leg-a-068 race-leg-start-a-068 "$(repeat_hex b2)" "$leg_doc" "$leg_received" "$telemetry_tmp_dir/a" & first=$!
authority_worker telemetry-exact-worker-b a6840000-0000-4000-8000-000000000032 race-leg-a-068 race-leg-start-a-068 "$(repeat_hex b2)" "$leg_doc" "$leg_received" "$telemetry_tmp_dir/b" & second=$!
wait_two 'telemetry-exact-worker-%'; wait "$holder_pid"; holder_pid=; wait "$first"; first=; wait "$second"; second=
sort "$telemetry_tmp_dir/a" "$telemetry_tmp_dir/b" >"$telemetry_tmp_dir/got"; printf 'applied\nreplay\n' >"$telemetry_tmp_dir/want"
if ! cmp -s "$telemetry_tmp_dir/want" "$telemetry_tmp_dir/got"; then
 printf 'exact-start decisions: a=%q b=%q got=%q expected=%q\n' "$(<"$telemetry_tmp_dir/a")" "$(<"$telemetry_tmp_dir/b")" "$(<"$telemetry_tmp_dir/got")" "$(<"$telemetry_tmp_dir/want")" >&2
 od -An -tx1c "$telemetry_tmp_dir/a" "$telemetry_tmp_dir/b" "$telemetry_tmp_dir/got" "$telemetry_tmp_dir/want" >&2
 exit 1
fi
[ "$("${telemetry_psql[@]}" -At -c "SELECT count(*)||'|'||(SELECT count(*) FROM media.session_legs WHERE leg_id='race-leg-a-068') FROM media.session_leg_authority_events WHERE event_id='race-leg-start-a-068'")" = '1|1' ]

# Two authority-supplied IDs, same empty reverse dimension: one winner.
doc_b="$("${telemetry_psql[@]}" -At -v b="$leg_doc" <<'SQL'
SELECT :'b'::jsonb||jsonb_build_object('leg_id','race-reverse-b-068','event_id','race-reverse-b-068','request_hash',repeat('d2',32),'direction','answerer_to_offerer','source_endpoint_role','answerer','ssrc_token',repeat('e2',32));
SQL
)"
doc_c="$("${telemetry_psql[@]}" -At -v b="$leg_doc" <<'SQL'
SELECT :'b'::jsonb||jsonb_build_object('leg_id','race-reverse-c-068','event_id','race-reverse-c-068','request_hash',repeat('d3',32),'direction','answerer_to_offerer','source_endpoint_role','answerer','ssrc_token',repeat('e3',32));
SQL
)"
hold_dimension telemetry-dimension-holder answerer_to_offerer "$telemetry_tmp_dir/h2"
for _ in $(seq 1 200); do grep -qx locked "$telemetry_tmp_dir/h2" && break; sleep .02; done
authority_worker telemetry-dimension-worker-b a6840000-0000-4000-8000-000000000033 race-reverse-b-068 race-reverse-b-068 "$(repeat_hex d2)" "$doc_b" "$leg_received" "$telemetry_tmp_dir/c" & first=$!
authority_worker telemetry-dimension-worker-c a6840000-0000-4000-8000-000000000034 race-reverse-c-068 race-reverse-c-068 "$(repeat_hex d3)" "$doc_c" "$leg_received" "$telemetry_tmp_dir/d" & second=$!
wait_two 'telemetry-dimension-worker-%'; wait "$holder_pid"; holder_pid=; wait "$first"; first=; wait "$second"; second=
sort "$telemetry_tmp_dir/c" "$telemetry_tmp_dir/d" >"$telemetry_tmp_dir/got"; printf 'applied\nconflict\n' >"$telemetry_tmp_dir/want"; if ! cmp -s "$telemetry_tmp_dir/want" "$telemetry_tmp_dir/got"; then
 printf 'dimension decisions: first=%q second=%q got=%q expected=%q\n' "$(<"$telemetry_tmp_dir/c")" "$(<"$telemetry_tmp_dir/d")" "$(<"$telemetry_tmp_dir/got")" "$(<"$telemetry_tmp_dir/want")" >&2
 od -An -tx1c "$telemetry_tmp_dir/c" "$telemetry_tmp_dir/d" "$telemetry_tmp_dir/got" "$telemetry_tmp_dir/want" >&2
 exit 1
fi
[ "$("${telemetry_psql[@]}" -At -c "SELECT count(*)||'|'||count(*) FILTER(WHERE state='active') FROM media.session_legs WHERE session_id='a6680000-0000-4000-8000-000000000013' AND direction='answerer_to_offerer' AND media_kind='audio'")" = '1|1' ]

# End the reverse-dimension winner, then race one valid reverse generation-2
# start against an invalid occupied offerer generation-2 start with one event ID.
if grep -qx applied "$telemetry_tmp_dir/c"; then
 reverse_leg=race-reverse-b-068; reverse_doc="$doc_b"
else
 grep -qx applied "$telemetry_tmp_dir/d"; reverse_leg=race-reverse-c-068; reverse_doc="$doc_c"
fi
reverse_end_received="$("${telemetry_psql[@]}" -At -c 'SELECT clock_timestamp()')"
reverse_end_doc="$("${telemetry_psql[@]}" -At -v b="$reverse_doc" <<'SQL'
SELECT :'b'::jsonb||jsonb_build_object('event_id','race-reverse-end-068','request_hash',repeat('d6',32),'authority_evidence_sha256',repeat('b6',32),'leg_version',2,'event_kind','leg_ended','occurred_at_nanos',(:'b'::jsonb->>'occurred_at_nanos')::bigint+500000,'occurred_at',media.lifecycle_nanos_rfc3339_v1((:'b'::jsonb->>'occurred_at_nanos')::bigint+500000));
SQL
)"
authority_worker telemetry-reverse-end a6840000-0000-4000-8000-000000000040 "$reverse_leg" race-reverse-end-068 "$(repeat_hex d6)" "$reverse_end_doc" "$reverse_end_received" "$telemetry_tmp_dir/re"
grep -qx applied "$telemetry_tmp_dir/re"
event_doc_b="$("${telemetry_psql[@]}" -At -v b="$leg_doc" <<'SQL'
SELECT :'b'::jsonb||jsonb_build_object('leg_id','race-event-b-068','event_id','race-shared-event-068','request_hash',repeat('d4',32),'generation',2,'direction','answerer_to_offerer','source_endpoint_role','answerer','ssrc_token',repeat('e4',32),'occurred_at_nanos',(:'b'::jsonb->>'occurred_at_nanos')::bigint+500001,'occurred_at',media.lifecycle_nanos_rfc3339_v1((:'b'::jsonb->>'occurred_at_nanos')::bigint+500001));
SQL
)"
event_doc_c="$("${telemetry_psql[@]}" -At -v b="$leg_doc" <<'SQL'
SELECT :'b'::jsonb||jsonb_build_object('leg_id','race-event-c-068','event_id','race-shared-event-068','request_hash',repeat('d5',32),'generation',2,'ssrc_token',repeat('e5',32),'occurred_at_nanos',(:'b'::jsonb->>'occurred_at_nanos')::bigint+500001,'occurred_at',media.lifecycle_nanos_rfc3339_v1((:'b'::jsonb->>'occurred_at_nanos')::bigint+500001));
SQL
)"
hold_event telemetry-event-holder race-shared-event-068 "$telemetry_tmp_dir/he"
for _ in $(seq 1 200); do grep -qx locked "$telemetry_tmp_dir/he" && break; sleep .02; done
authority_worker telemetry-event-worker-b a6840000-0000-4000-8000-000000000041 race-event-b-068 race-shared-event-068 "$(repeat_hex d4)" "$event_doc_b" "$leg_received" "$telemetry_tmp_dir/eb" & first=$!
authority_worker telemetry-event-worker-c a6840000-0000-4000-8000-000000000042 race-event-c-068 race-shared-event-068 "$(repeat_hex d5)" "$event_doc_c" "$leg_received" "$telemetry_tmp_dir/ec" & second=$!
wait_two 'telemetry-event-worker-%'; wait "$holder_pid"; holder_pid=; wait "$first"; first=; wait "$second"; second=
sort "$telemetry_tmp_dir/eb" "$telemetry_tmp_dir/ec" >"$telemetry_tmp_dir/got"; printf 'applied\nconflict\n' >"$telemetry_tmp_dir/want"; if ! cmp -s "$telemetry_tmp_dir/want" "$telemetry_tmp_dir/got"; then
 printf 'event-id decisions: first=%q second=%q got=%q expected=%q\n' "$(<"$telemetry_tmp_dir/eb")" "$(<"$telemetry_tmp_dir/ec")" "$(<"$telemetry_tmp_dir/got")" "$(<"$telemetry_tmp_dir/want")" >&2
 od -An -tx1c "$telemetry_tmp_dir/eb" "$telemetry_tmp_dir/ec" "$telemetry_tmp_dir/got" "$telemetry_tmp_dir/want" >&2
 exit 1
fi
[ "$("${telemetry_psql[@]}" -At -c "SELECT (SELECT count(*) FROM media.session_leg_authority_events WHERE event_id='race-shared-event-068')||'|'||(SELECT count(*) FROM media.session_legs WHERE leg_id IN('race-event-b-068','race-event-c-068'))")" = '1|1' ]

# End A versus generation-2 start: both lock dimension then leg. Retry start only
# when it correctly lost before the end committed.
end_doc="$("${telemetry_psql[@]}" -At -v b="$leg_doc" <<'SQL'
SELECT :'b'::jsonb||jsonb_build_object('event_id','race-leg-end-a-068','request_hash',repeat('f2',32),'authority_evidence_sha256',repeat('b8',32),'leg_version',2,'event_kind','leg_ended','occurred_at_nanos',(:'b'::jsonb->>'occurred_at_nanos')::bigint+1000000,'occurred_at',media.lifecycle_nanos_rfc3339_v1((:'b'::jsonb->>'occurred_at_nanos')::bigint+1000000));
SQL
)"
next_doc="$("${telemetry_psql[@]}" -At -v b="$leg_doc" <<'SQL'
SELECT :'b'::jsonb||jsonb_build_object('leg_id','race-leg-next-068','event_id','race-leg-next-068','request_hash',repeat('f3',32),'generation',2,'ssrc_token',repeat('f4',32),'occurred_at_nanos',(:'b'::jsonb->>'occurred_at_nanos')::bigint+1000001,'occurred_at',media.lifecycle_nanos_rfc3339_v1((:'b'::jsonb->>'occurred_at_nanos')::bigint+1000001));
SQL
)"
replace_received="$("${telemetry_psql[@]}" -At -c 'SELECT clock_timestamp()')"
hold_dimension telemetry-replace-holder offerer_to_answerer "$telemetry_tmp_dir/h3"
for _ in $(seq 1 200); do grep -qx locked "$telemetry_tmp_dir/h3" && break; sleep .02; done
authority_worker telemetry-replace-worker-end a6840000-0000-4000-8000-000000000035 race-leg-a-068 race-leg-end-a-068 "$(repeat_hex f2)" "$end_doc" "$replace_received" "$telemetry_tmp_dir/e" & first=$!
authority_worker telemetry-replace-worker-start a6840000-0000-4000-8000-000000000036 race-leg-next-068 race-leg-next-068 "$(repeat_hex f3)" "$next_doc" "$replace_received" "$telemetry_tmp_dir/f" & second=$!
wait_two 'telemetry-replace-worker-%'; wait "$holder_pid"; holder_pid=; wait "$first"; first=; wait "$second"; second=
grep -qx applied "$telemetry_tmp_dir/e"
case "$(tr -d '\n' <"$telemetry_tmp_dir/f")" in applied) :;; conflict) authority_worker telemetry-replace-retry a6840000-0000-4000-8000-000000000037 race-leg-next-068 race-leg-next-068 "$(repeat_hex f3)" "$next_doc" "$replace_received" "$telemetry_tmp_dir/retry"; grep -qx applied "$telemetry_tmp_dir/retry";; *) exit 1;; esac
[ "$("${telemetry_psql[@]}" -At -c "SELECT count(*)||'|'||count(*) FILTER(WHERE state='active')||'|'||max(generation) FROM media.session_legs WHERE session_id='a6680000-0000-4000-8000-000000000013' AND direction='offerer_to_answerer' AND media_kind='audio'")" = '2|1|2' ]

# RTCP/quality exact races and monotonic order.
rtcp_received="$("${telemetry_psql[@]}" -At -c 'SELECT clock_timestamp()')"
rtcp_doc="$("${telemetry_psql[@]}" -At -v b="$next_doc" <<'SQL'
SELECT jsonb_build_object('schema_version',1,'deployment_id',b->>'deployment_id','tenant_id',b->>'tenant_id','session_id',b->>'session_id','leg_id',b->>'leg_id','leg_authority_event_id',b->>'event_id','leg_authority_request_hash',b->>'request_hash','source_binding_version',(b->>'source_binding_version')::bigint,'site_id',b->>'site_id','deployment_epoch',(b->>'deployment_epoch')::bigint,'node_token',b->>'node_token','observation_id','race-rtcp-068','request_hash',repeat('a5',32),'generation',(b->>'generation')::bigint,'leg_version',(b->>'leg_version')::bigint,'ssrc_token',b->>'ssrc_token','ssrc_key_version',(b->>'ssrc_key_version')::bigint,'sequence',1,'window_started_at_nanos',(b->>'occurred_at_nanos')::bigint+1000,'window_started_at',media.lifecycle_nanos_rfc3339_v1((b->>'occurred_at_nanos')::bigint+1000),'window_ended_at_nanos',(b->>'occurred_at_nanos')::bigint+1001000,'window_ended_at',media.lifecycle_nanos_rfc3339_v1((b->>'occurred_at_nanos')::bigint+1001000),'packets_sent',100,'packets_received',99,'packets_lost',1,'bytes_sent',12000,'bytes_received',10000,'fraction_lost_256',3,'cumulative_packets_lost',1,'highest_extended_sequence',100,'interarrival_jitter_timestamp_units',480,'round_trip_milliseconds',20,'authority_evidence_sha256',b->>'authority_evidence_sha256') FROM (SELECT :'b'::jsonb b) s;
SQL
)"
rtcp_quality="$("${telemetry_psql[@]}" -At -v r="$rtcp_doc" <<'SQL'
SELECT :'r'::jsonb-ARRAY['fraction_lost_256','cumulative_packets_lost','highest_extended_sequence','interarrival_jitter_timestamp_units']::text[]||jsonb_build_object('packet_loss_basis_points',100,'jitter_milliseconds',10,'bitrate_bits_per_second',80000000,'source_kind','authenticated_rtcp','source_rtcp_observation_id','race-rtcp-068');
SQL
)"
hold_leg telemetry-rtcp-holder race-leg-next-068 "$telemetry_tmp_dir/hr"
for _ in $(seq 1 200); do grep -qx locked "$telemetry_tmp_dir/hr" && break; sleep .02; done
rtcp_worker telemetry-rtcp-worker-a a6840000-0000-4000-8000-000000000051 race-leg-next-068 race-rtcp-068 "$(repeat_hex a5)" "$rtcp_doc" "$rtcp_quality" "$rtcp_received" "$telemetry_tmp_dir/ra" & first=$!
rtcp_worker telemetry-rtcp-worker-b a6840000-0000-4000-8000-000000000052 race-leg-next-068 race-rtcp-068 "$(repeat_hex a5)" "$rtcp_doc" "$rtcp_quality" "$rtcp_received" "$telemetry_tmp_dir/rb" & second=$!
wait_two 'telemetry-rtcp-worker-%'; wait "$holder_pid"; holder_pid=; wait "$first"; first=; wait "$second"; second=
sort "$telemetry_tmp_dir/ra" "$telemetry_tmp_dir/rb" >"$telemetry_tmp_dir/got"; printf 'applied\nreplay\n' >"$telemetry_tmp_dir/want"; if ! cmp -s "$telemetry_tmp_dir/want" "$telemetry_tmp_dir/got"; then
 printf 'rtcp decisions: first=%q second=%q got=%q expected=%q\n' "$(<"$telemetry_tmp_dir/ra")" "$(<"$telemetry_tmp_dir/rb")" "$(<"$telemetry_tmp_dir/got")" "$(<"$telemetry_tmp_dir/want")" >&2
 od -An -tx1c "$telemetry_tmp_dir/ra" "$telemetry_tmp_dir/rb" "$telemetry_tmp_dir/got" "$telemetry_tmp_dir/want" >&2
 exit 1
fi
rtcp_order_doc="$("${telemetry_psql[@]}" -At -v r="$rtcp_doc" <<'SQL'
SELECT :'r'::jsonb||jsonb_build_object('observation_id','race-rtcp-order-068','request_hash',repeat('a6',32),'window_started_at_nanos',(:'r'::jsonb->>'window_started_at_nanos')::bigint+2000000,'window_started_at',media.lifecycle_nanos_rfc3339_v1((:'r'::jsonb->>'window_started_at_nanos')::bigint+2000000),'window_ended_at_nanos',(:'r'::jsonb->>'window_ended_at_nanos')::bigint+2000000,'window_ended_at',media.lifecycle_nanos_rfc3339_v1((:'r'::jsonb->>'window_ended_at_nanos')::bigint+2000000));
SQL
)"
rtcp_order_quality="$("${telemetry_psql[@]}" -At -v q="$rtcp_quality" -v r="$rtcp_order_doc" <<'SQL'
SELECT :'q'::jsonb||jsonb_build_object('observation_id','race-rtcp-order-068','request_hash',repeat('a6',32),'source_rtcp_observation_id','race-rtcp-order-068','window_started_at_nanos',(:'r'::jsonb->>'window_started_at_nanos')::bigint,'window_started_at',:'r'::jsonb->>'window_started_at','window_ended_at_nanos',(:'r'::jsonb->>'window_ended_at_nanos')::bigint,'window_ended_at',:'r'::jsonb->>'window_ended_at');
SQL
)"
rtcp_worker telemetry-rtcp-order a6840000-0000-4000-8000-000000000053 race-leg-next-068 race-rtcp-order-068 "$(repeat_hex a6)" "$rtcp_order_doc" "$rtcp_order_quality" "$("${telemetry_psql[@]}" -At -c 'SELECT clock_timestamp()')" "$telemetry_tmp_dir/ro"
grep -qx conflict "$telemetry_tmp_dir/ro"
quality_doc="$("${telemetry_psql[@]}" -At -v q="$rtcp_quality" <<'SQL'
SELECT :'q'::jsonb||jsonb_build_object('observation_id','race-provider-quality-068','request_hash',repeat('a7',32),'sequence',2,'window_started_at_nanos',(:'q'::jsonb->>'window_started_at_nanos')::bigint+3000000,'window_started_at',media.lifecycle_nanos_rfc3339_v1((:'q'::jsonb->>'window_started_at_nanos')::bigint+3000000),'window_ended_at_nanos',(:'q'::jsonb->>'window_ended_at_nanos')::bigint+3000000,'window_ended_at',media.lifecycle_nanos_rfc3339_v1((:'q'::jsonb->>'window_ended_at_nanos')::bigint+3000000),'packet_loss_basis_points',80,'jitter_milliseconds',12,'round_trip_milliseconds',22,'bitrate_bits_per_second',64000000,'source_kind','authenticated_provider_leg_quality','source_rtcp_observation_id',NULL);
SQL
)"
quality_received="$("${telemetry_psql[@]}" -At -c 'SELECT clock_timestamp()')"
hold_leg telemetry-quality-holder race-leg-next-068 "$telemetry_tmp_dir/hq"
for _ in $(seq 1 200); do grep -qx locked "$telemetry_tmp_dir/hq" && break; sleep .02; done
quality_worker telemetry-quality-worker-a a6840000-0000-4000-8000-000000000054 race-leg-next-068 race-provider-quality-068 "$(repeat_hex a7)" "$quality_doc" "$quality_received" "$telemetry_tmp_dir/qa" & first=$!
quality_worker telemetry-quality-worker-b a6840000-0000-4000-8000-000000000055 race-leg-next-068 race-provider-quality-068 "$(repeat_hex a7)" "$quality_doc" "$quality_received" "$telemetry_tmp_dir/qb" & second=$!
wait_two 'telemetry-quality-worker-%'; wait "$holder_pid"; holder_pid=; wait "$first"; first=; wait "$second"; second=
sort "$telemetry_tmp_dir/qa" "$telemetry_tmp_dir/qb" >"$telemetry_tmp_dir/got"; printf 'applied\nreplay\n' >"$telemetry_tmp_dir/want"; if ! cmp -s "$telemetry_tmp_dir/want" "$telemetry_tmp_dir/got"; then
 printf 'quality decisions: first=%q second=%q got=%q expected=%q\n' "$(<"$telemetry_tmp_dir/qa")" "$(<"$telemetry_tmp_dir/qb")" "$(<"$telemetry_tmp_dir/got")" "$(<"$telemetry_tmp_dir/want")" >&2
 od -An -tx1c "$telemetry_tmp_dir/qa" "$telemetry_tmp_dir/qb" "$telemetry_tmp_dir/got" "$telemetry_tmp_dir/want" >&2
 exit 1
fi
quality_order_doc="$("${telemetry_psql[@]}" -At -v q="$quality_doc" <<'SQL'
SELECT :'q'::jsonb||jsonb_build_object('observation_id','race-quality-order-068','request_hash',repeat('a8',32),'window_started_at_nanos',(:'q'::jsonb->>'window_started_at_nanos')::bigint+2000000,'window_started_at',media.lifecycle_nanos_rfc3339_v1((:'q'::jsonb->>'window_started_at_nanos')::bigint+2000000),'window_ended_at_nanos',(:'q'::jsonb->>'window_ended_at_nanos')::bigint+2000000,'window_ended_at',media.lifecycle_nanos_rfc3339_v1((:'q'::jsonb->>'window_ended_at_nanos')::bigint+2000000));
SQL
)"
quality_worker telemetry-quality-order a6840000-0000-4000-8000-000000000056 race-leg-next-068 race-quality-order-068 "$(repeat_hex a8)" "$quality_order_doc" "$("${telemetry_psql[@]}" -At -c 'SELECT clock_timestamp()')" "$telemetry_tmp_dir/qo"
grep -qx conflict "$telemetry_tmp_dir/qo"
[ "$("${telemetry_psql[@]}" -At -c "SELECT (SELECT count(*) FROM media.session_leg_rtcp_observations WHERE leg_id='race-leg-next-068')||'|'||(SELECT count(*) FROM media.session_leg_rtcp WHERE leg_id='race-leg-next-068')||'|'||(SELECT count(*) FROM media.session_leg_quality_observations WHERE leg_id='race-leg-next-068')||'|'||(SELECT count(*) FROM media.session_leg_quality WHERE leg_id='race-leg-next-068')")" = '1|1|2|1' ]
early_end_doc="$("${telemetry_psql[@]}" -At -v b="$next_doc" -v q="$quality_doc" <<'SQL'
SELECT :'b'::jsonb||jsonb_build_object('event_id','race-leg-end-early-068','request_hash',repeat('ac',32),'authority_evidence_sha256',repeat('bd',32),'leg_version',2,'event_kind','leg_ended','occurred_at_nanos',(:'q'::jsonb->>'window_ended_at_nanos')::bigint-1,'occurred_at',media.lifecycle_nanos_rfc3339_v1((:'q'::jsonb->>'window_ended_at_nanos')::bigint-1));
SQL
)"
authority_worker telemetry-end-early a6840000-0000-4000-8000-000000000060 race-leg-next-068 race-leg-end-early-068 "$(repeat_hex ac)" "$early_end_doc" "$("${telemetry_psql[@]}" -At -c 'SELECT clock_timestamp()')" "$telemetry_tmp_dir/early"
grep -qx conflict "$telemetry_tmp_dir/early"
[ "$("${telemetry_psql[@]}" -At -c "SELECT state FROM media.session_legs WHERE leg_id='race-leg-next-068'")" = active ]

# End authority versus RTCP on the shared leg lock.
end_doc="$("${telemetry_psql[@]}" -At -v b="$next_doc" <<'SQL'
SELECT :'b'::jsonb||jsonb_build_object('event_id','race-leg-end-next-068','request_hash',repeat('a9',32),'authority_evidence_sha256',repeat('b9',32),'leg_version',2,'event_kind','leg_ended','occurred_at_nanos',(:'b'::jsonb->>'occurred_at_nanos')::bigint+20000000,'occurred_at',media.lifecycle_nanos_rfc3339_v1((:'b'::jsonb->>'occurred_at_nanos')::bigint+20000000));
SQL
)"
end_received="$("${telemetry_psql[@]}" -At -c 'SELECT clock_timestamp()')"
race_rtcp_doc="$("${telemetry_psql[@]}" -At -v r="$rtcp_doc" <<'SQL'
SELECT :'r'::jsonb||jsonb_build_object('observation_id','race-end-rtcp-068','request_hash',repeat('aa',32),'sequence',3,'window_started_at_nanos',(:'r'::jsonb->>'window_started_at_nanos')::bigint+6000000,'window_started_at',media.lifecycle_nanos_rfc3339_v1((:'r'::jsonb->>'window_started_at_nanos')::bigint+6000000),'window_ended_at_nanos',(:'r'::jsonb->>'window_ended_at_nanos')::bigint+6000000,'window_ended_at',media.lifecycle_nanos_rfc3339_v1((:'r'::jsonb->>'window_ended_at_nanos')::bigint+6000000));
SQL
)"
race_rtcp_quality="$("${telemetry_psql[@]}" -At -v q="$rtcp_quality" -v r="$race_rtcp_doc" <<'SQL'
SELECT :'q'::jsonb||jsonb_build_object('observation_id','race-end-rtcp-068','request_hash',repeat('aa',32),'source_rtcp_observation_id','race-end-rtcp-068','sequence',3,'window_started_at_nanos',(:'r'::jsonb->>'window_started_at_nanos')::bigint,'window_started_at',:'r'::jsonb->>'window_started_at','window_ended_at_nanos',(:'r'::jsonb->>'window_ended_at_nanos')::bigint,'window_ended_at',:'r'::jsonb->>'window_ended_at');
SQL
)"
race_received="$("${telemetry_psql[@]}" -At -c 'SELECT clock_timestamp()')"
hold_leg telemetry-end-holder race-leg-next-068 "$telemetry_tmp_dir/ht"
for _ in $(seq 1 200); do grep -qx locked "$telemetry_tmp_dir/ht" && break; sleep .02; done
authority_worker telemetry-end-worker a6840000-0000-4000-8000-000000000061 race-leg-next-068 race-leg-end-next-068 "$(repeat_hex a9)" "$end_doc" "$end_received" "$telemetry_tmp_dir/te" & first=$!
rtcp_worker telemetry-end-rtcp-worker a6840000-0000-4000-8000-000000000062 race-leg-next-068 race-end-rtcp-068 "$(repeat_hex aa)" "$race_rtcp_doc" "$race_rtcp_quality" "$race_received" "$telemetry_tmp_dir/tr" & second=$!
wait_two 'telemetry-end-%worker'; wait "$holder_pid"; holder_pid=; wait "$first"; first=; wait "$second"; second=
grep -qx applied "$telemetry_tmp_dir/te"
race_decision="$(tr -d '\n' <"$telemetry_tmp_dir/tr")"
case "$race_decision" in applied|conflict) :;; *) exit 1;; esac
[ "$("${telemetry_psql[@]}" -At -c "SELECT state FROM media.session_legs WHERE leg_id='race-leg-next-068'")" = ended ]
[ "$("${telemetry_psql[@]}" -At -c "SELECT COALESCE(r.rtcp_watermark_nanos,0)<=l.leg_watermark_nanos AND COALESCE(q.quality_watermark_nanos,0)<=l.leg_watermark_nanos FROM media.session_legs l LEFT JOIN media.session_leg_rtcp r USING(deployment_id,tenant_id,session_id,leg_id) LEFT JOIN media.session_leg_quality q USING(deployment_id,tenant_id,session_id,leg_id) WHERE l.leg_id='race-leg-next-068'")" = t ]
post_end_rtcp="$("${telemetry_psql[@]}" -At -v r="$rtcp_doc" <<'SQL'
SELECT :'r'::jsonb||jsonb_build_object('observation_id','race-after-end-068','request_hash',repeat('ab',32),'sequence',4,'window_started_at_nanos',(:'r'::jsonb->>'window_started_at_nanos')::bigint+21000000,'window_started_at',media.lifecycle_nanos_rfc3339_v1((:'r'::jsonb->>'window_started_at_nanos')::bigint+21000000),'window_ended_at_nanos',(:'r'::jsonb->>'window_ended_at_nanos')::bigint+21000000,'window_ended_at',media.lifecycle_nanos_rfc3339_v1((:'r'::jsonb->>'window_ended_at_nanos')::bigint+21000000));
SQL
)"
post_end_quality="$("${telemetry_psql[@]}" -At -v q="$rtcp_quality" -v r="$post_end_rtcp" <<'SQL'
SELECT :'q'::jsonb||jsonb_build_object('observation_id','race-after-end-068','request_hash',repeat('ab',32),'source_rtcp_observation_id','race-after-end-068','sequence',4,'window_started_at_nanos',(:'r'::jsonb->>'window_started_at_nanos')::bigint,'window_started_at',:'r'::jsonb->>'window_started_at','window_ended_at_nanos',(:'r'::jsonb->>'window_ended_at_nanos')::bigint,'window_ended_at',:'r'::jsonb->>'window_ended_at');
SQL
)"
telemetry_before="$("${telemetry_psql[@]}" -At -c "SELECT (SELECT count(*) FROM media.session_leg_rtcp_observations WHERE leg_id='race-leg-next-068')||'|'||(SELECT count(*) FROM media.session_leg_quality_observations WHERE leg_id='race-leg-next-068')||'|'||md5(media.session_leg_rtcp_document_v1(r)::text)||'|'||md5(media.session_leg_quality_document_v1(q)::text) FROM media.session_leg_rtcp r JOIN media.session_leg_quality q USING(deployment_id,tenant_id,session_id,leg_id) WHERE r.leg_id='race-leg-next-068'")"
rtcp_worker telemetry-after-end a6840000-0000-4000-8000-000000000063 race-leg-next-068 race-after-end-068 "$(repeat_hex ab)" "$post_end_rtcp" "$post_end_quality" "$("${telemetry_psql[@]}" -At -c 'SELECT clock_timestamp()')" "$telemetry_tmp_dir/after"
grep -qx conflict "$telemetry_tmp_dir/after"
authority_worker telemetry-replay-start a6840000-0000-4000-8000-000000000064 race-leg-next-068 race-leg-next-068 "$(repeat_hex f3)" "$next_doc" "$replace_received" "$telemetry_tmp_dir/ars"
grep -qx replay "$telemetry_tmp_dir/ars"
rtcp_worker telemetry-replay-rtcp a6840000-0000-4000-8000-000000000065 race-leg-next-068 race-rtcp-068 "$(repeat_hex a5)" "$rtcp_doc" "$rtcp_quality" "$rtcp_received" "$telemetry_tmp_dir/rr"
grep -qx replay "$telemetry_tmp_dir/rr"
quality_worker telemetry-replay-quality a6840000-0000-4000-8000-000000000066 race-leg-next-068 race-provider-quality-068 "$(repeat_hex a7)" "$quality_doc" "$quality_received" "$telemetry_tmp_dir/qr"
grep -qx replay "$telemetry_tmp_dir/qr"
divergent_authority="$("${telemetry_psql[@]}" -At -v b="$next_doc" <<'SQL'
SELECT jsonb_set(:'b'::jsonb,'{authority_evidence_sha256}',to_jsonb(repeat('bc',32)));
SQL
)"
authority_worker telemetry-divergent-authority a6840000-0000-4000-8000-000000000067 race-leg-next-068 race-leg-next-068 "$(repeat_hex f3)" "$divergent_authority" "$replace_received" "$telemetry_tmp_dir/da"
grep -qx conflict "$telemetry_tmp_dir/da"
divergent_rtcp="$("${telemetry_psql[@]}" -At -v r="$rtcp_doc" <<'SQL'
SELECT jsonb_set(:'r'::jsonb,'{fraction_lost_256}','4');
SQL
)"
rtcp_worker telemetry-divergent-rtcp a6840000-0000-4000-8000-000000000068 race-leg-next-068 race-rtcp-068 "$(repeat_hex a5)" "$divergent_rtcp" "$rtcp_quality" "$rtcp_received" "$telemetry_tmp_dir/dr"
grep -qx conflict "$telemetry_tmp_dir/dr"
divergent_quality="$("${telemetry_psql[@]}" -At -v q="$quality_doc" <<'SQL'
SELECT jsonb_set(:'q'::jsonb,'{jitter_milliseconds}','13');
SQL
)"
quality_worker telemetry-divergent-quality a6840000-0000-4000-8000-000000000069 race-leg-next-068 race-provider-quality-068 "$(repeat_hex a7)" "$divergent_quality" "$quality_received" "$telemetry_tmp_dir/dq"
grep -qx conflict "$telemetry_tmp_dir/dq"
telemetry_after="$("${telemetry_psql[@]}" -At -c "SELECT (SELECT count(*) FROM media.session_leg_rtcp_observations WHERE leg_id='race-leg-next-068')||'|'||(SELECT count(*) FROM media.session_leg_quality_observations WHERE leg_id='race-leg-next-068')||'|'||md5(media.session_leg_rtcp_document_v1(r)::text)||'|'||md5(media.session_leg_quality_document_v1(q)::text) FROM media.session_leg_rtcp r JOIN media.session_leg_quality q USING(deployment_id,tenant_id,session_id,leg_id) WHERE r.leg_id='race-leg-next-068'")"
[ "$telemetry_after" = "$telemetry_before" ]
[ "$("${telemetry_psql[@]}" -At -c "SELECT md5(media.session_lifecycle_document_v1(l)::text)||'|'||l.lifecycle_watermark_nanos FROM media.session_lifecycle l WHERE l.session_id='a6680000-0000-4000-8000-000000000013'")" = "$lifecycle_before" ]
[ "$("${telemetry_psql[@]}" -At -c "SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()")" = "$deadlocks_before" ]
[ "$("${telemetry_psql[@]}" -At -c "SELECT count(*) FROM (SELECT event_id FROM media.session_leg_authority_events WHERE session_id='a6680000-0000-4000-8000-000000000013' GROUP BY event_id HAVING count(*)>1 UNION ALL SELECT observation_id FROM media.session_leg_rtcp_observations WHERE session_id='a6680000-0000-4000-8000-000000000013' GROUP BY observation_id HAVING count(*)>1 UNION ALL SELECT observation_id FROM media.session_leg_quality_observations WHERE session_id='a6680000-0000-4000-8000-000000000013' GROUP BY observation_id HAVING count(*)>1) d")" = 0 ]

# A SERIALIZABLE transaction that established a version-5 snapshot before
# failover must not commit any fresh old-authority write after version 6 wins.
IFS=$'\t' read -r fail_nanos fail_time fail_event_doc fail_binding_doc fail_result_doc < <("${telemetry_psql[@]}" -F $'\t' -At <<'SQL'
WITH source AS (
 SELECT b.lifecycle_watermark_nanos+30000000 AS n,b.binding_document,
        e.event_document,e.result_document
 FROM media.xms_session_bindings b
 JOIN media.xms_provider_events e
   ON e.deployment_id=b.deployment_id AND e.tenant_id=b.tenant_id
  AND e.session_id=b.session_id AND e.event_id='lifecycle-failover-068'
 WHERE b.deployment_id='30000000-0000-4000-8000-000000000001'
   AND b.tenant_id='40000000-0000-4000-8000-00000000000a'
   AND b.session_id='a6680000-0000-4000-8000-000000000013'
), shaped AS (
 SELECT n,media.lifecycle_nanos_rfc3339_v1(n) AS t,binding_document,
        event_document,result_document FROM source
)
SELECT n,t,
 event_document||jsonb_build_object(
   'event_id','race-binding-failover-068',
   'idempotency_key','race-binding-failover-068',
   'request_hash',repeat('c1',32),'occurred_at',t,
   'node_token','node-failover-race-c'),
 jsonb_set(jsonb_set(jsonb_set(jsonb_set(
   binding_document,'{version}','6'),
   '{session,node_token}','"node-failover-race-c"'),
   '{session,failover_count}','2'),
   '{session,updated_at}',to_jsonb(t)),
 jsonb_set(jsonb_set(jsonb_set(jsonb_set(
   result_document,'{event_id}','"race-binding-failover-068"'),
   '{session,event_id}','"race-binding-failover-068"'),
   '{session,occurred_at}',to_jsonb(t)),
   '{session,node_token}','"node-failover-race-c"')
FROM shaped;
SQL
)
[ "$("${telemetry_psql[@]}" -At -c "SELECT version||'|'||(binding_document#>>'{session,node_token}')||'|'||(binding_document#>>'{session,state}') FROM media.xms_session_bindings WHERE session_id='a6680000-0000-4000-8000-000000000013'")" = '5|node-upgrade-b|active' ]
stale_authority_doc="$("${telemetry_psql[@]}" -At -v b="$next_doc" -v n="$fail_nanos" <<'SQL'
SELECT :'b'::jsonb||jsonb_build_object(
 'leg_id','race-stale-authority-068',
 'event_id','race-stale-authority-068','request_hash',repeat('c2',32),
 'authority_evidence_sha256',repeat('c3',32),'leg_version',1,'generation',3,
 'event_kind','leg_started','ssrc_token',repeat('c4',32),
 'occurred_at_nanos',:'n'::bigint-500000,
 'occurred_at',media.lifecycle_nanos_rfc3339_v1(:'n'::bigint-500000));
SQL
)"
stale_rtcp_doc="$("${telemetry_psql[@]}" -At -v b="$event_doc_b" -v n="$fail_nanos" <<'SQL'
SELECT jsonb_build_object(
 'schema_version',1,'deployment_id',b->>'deployment_id',
 'tenant_id',b->>'tenant_id','session_id',b->>'session_id',
 'leg_id',b->>'leg_id','leg_authority_event_id',b->>'event_id',
 'leg_authority_request_hash',b->>'request_hash',
 'source_binding_version',(b->>'source_binding_version')::bigint,
 'site_id',b->>'site_id','deployment_epoch',(b->>'deployment_epoch')::bigint,
 'node_token',b->>'node_token','observation_id','race-stale-rtcp-068',
 'request_hash',repeat('c5',32),'generation',(b->>'generation')::bigint,
 'leg_version',(b->>'leg_version')::bigint,'ssrc_token',b->>'ssrc_token',
 'ssrc_key_version',(b->>'ssrc_key_version')::bigint,'sequence',1,
 'window_started_at_nanos',:'n'::bigint-4000000,
 'window_started_at',media.lifecycle_nanos_rfc3339_v1(:'n'::bigint-4000000),
 'window_ended_at_nanos',:'n'::bigint-3000000,
 'window_ended_at',media.lifecycle_nanos_rfc3339_v1(:'n'::bigint-3000000),
 'packets_sent',100,'packets_received',99,'packets_lost',1,
 'bytes_sent',12000,'bytes_received',10000,'fraction_lost_256',3,
 'cumulative_packets_lost',1,'highest_extended_sequence',100,
 'interarrival_jitter_timestamp_units',480,'round_trip_milliseconds',20,
 'authority_evidence_sha256',b->>'authority_evidence_sha256')
FROM (SELECT :'b'::jsonb b) s;
SQL
)"
stale_rtcp_quality="$("${telemetry_psql[@]}" -At -v r="$stale_rtcp_doc" <<'SQL'
SELECT :'r'::jsonb
 - ARRAY['fraction_lost_256','cumulative_packets_lost',
         'highest_extended_sequence','interarrival_jitter_timestamp_units']::text[]
 ||jsonb_build_object(
   'packet_loss_basis_points',100,'jitter_milliseconds',10,
   'bitrate_bits_per_second',80000000,'source_kind','authenticated_rtcp',
   'source_rtcp_observation_id','race-stale-rtcp-068');
SQL
)"
stale_quality_doc="$("${telemetry_psql[@]}" -At -v q="$stale_rtcp_quality" -v n="$fail_nanos" <<'SQL'
SELECT :'q'::jsonb||jsonb_build_object(
 'observation_id','race-stale-quality-068','request_hash',repeat('c6',32),
 'sequence',2,'window_started_at_nanos',:'n'::bigint-2000000,
 'window_started_at',media.lifecycle_nanos_rfc3339_v1(:'n'::bigint-2000000),
 'window_ended_at_nanos',:'n'::bigint-1000000,
 'window_ended_at',media.lifecycle_nanos_rfc3339_v1(:'n'::bigint-1000000),
 'packet_loss_basis_points',80,'jitter_milliseconds',12,
 'round_trip_milliseconds',22,'bitrate_bits_per_second',64000000,
 'source_kind','authenticated_provider_leg_quality',
 'source_rtcp_observation_id',NULL);
SQL
)"
stale_received="$("${telemetry_psql[@]}" -At -c 'SELECT clock_timestamp()')"
failover_worker telemetry-binding-failover a6840000-0000-4000-8000-000000000071 race-binding-failover-068 "$(repeat_hex c1)" "$fail_nanos" "$fail_event_doc" "$fail_binding_doc" "$fail_result_doc" "$telemetry_tmp_dir/failover" & holder_pid=$!
failover_sleeping=0
for _ in $(seq 1 250); do
 failover_sleeping="$("${telemetry_psql[@]}" -At <<'SQL'
SELECT count(*) FROM pg_stat_activity
 WHERE application_name='telemetry-binding-failover'
   AND wait_event='PgSleep';
SQL
)"
 [ "$failover_sleeping" = 1 ] && break
 sleep .02
done
[ "$failover_sleeping" = 1 ]
serial_authority_worker telemetry-serial-authority a6840000-0000-4000-8000-000000000072 race-stale-authority-068 race-stale-authority-068 "$(repeat_hex c2)" "$stale_authority_doc" "$stale_received" "$telemetry_tmp_dir/sa" & first=$!
serial_rtcp_worker telemetry-serial-rtcp a6840000-0000-4000-8000-000000000073 race-event-b-068 race-stale-rtcp-068 "$(repeat_hex c5)" "$stale_rtcp_doc" "$stale_rtcp_quality" "$stale_received" "$telemetry_tmp_dir/sr" & second=$!
serial_quality_worker telemetry-serial-quality a6840000-0000-4000-8000-000000000074 race-event-b-068 race-stale-quality-068 "$(repeat_hex c6)" "$stale_quality_doc" "$stale_received" "$telemetry_tmp_dir/sq" & third=$!
wait_count 'telemetry-serial-%' 3
wait "$holder_pid"; holder_pid=
wait "$first"; first=
wait "$second"; second=
wait "$third"; third=
grep -qx applied "$telemetry_tmp_dir/failover"
grep -qx serialization "$telemetry_tmp_dir/sa"
grep -qx serialization "$telemetry_tmp_dir/sr"
grep -qx serialization "$telemetry_tmp_dir/sq"
[ "$("${telemetry_psql[@]}" -At -v n="$fail_nanos" <<'SQL'
SELECT version=6
 AND binding_document#>>'{session,node_token}'='node-failover-race-c'
 AND binding_document#>>'{session,state}'='active'
 AND lifecycle_watermark_nanos=:'n'::bigint
 AND (SELECT count(*)=1 FROM media.xms_provider_events
       WHERE event_id='race-binding-failover-068')
FROM media.xms_session_bindings
WHERE session_id='a6680000-0000-4000-8000-000000000013';
SQL
)" = t ]
stale_after_failover="$("${telemetry_psql[@]}" -At <<'SQL'
SELECT
 (SELECT count(*) FROM media.session_leg_authority_events
   WHERE event_id='race-stale-authority-068')
 +(SELECT count(*) FROM media.session_legs
   WHERE leg_id='race-stale-authority-068')
 +(SELECT count(*) FROM media.session_leg_rtcp_observations
   WHERE observation_id='race-stale-rtcp-068')
 +(SELECT count(*) FROM media.session_leg_rtcp
   WHERE leg_id='race-event-b-068')
 +(SELECT count(*) FROM media.session_leg_quality_observations
   WHERE observation_id IN('race-stale-rtcp-068','race-stale-quality-068'))
 +(SELECT count(*) FROM media.session_leg_quality
   WHERE leg_id='race-event-b-068');
SQL
)"
[ "$stale_after_failover" = 0 ]
authority_worker telemetry-replay-after-failover a6840000-0000-4000-8000-000000000075 race-leg-next-068 race-leg-next-068 "$(repeat_hex f3)" "$next_doc" "$replace_received" "$telemetry_tmp_dir/raf"
grep -qx replay "$telemetry_tmp_dir/raf"
rtcp_worker telemetry-rtcp-replay-after-failover a6840000-0000-4000-8000-000000000076 race-leg-next-068 race-rtcp-068 "$(repeat_hex a5)" "$rtcp_doc" "$rtcp_quality" "$rtcp_received" "$telemetry_tmp_dir/rrf"
grep -qx replay "$telemetry_tmp_dir/rrf"
quality_worker telemetry-quality-replay-after-failover a6840000-0000-4000-8000-000000000077 race-leg-next-068 race-provider-quality-068 "$(repeat_hex a7)" "$quality_doc" "$quality_received" "$telemetry_tmp_dir/qrf"
grep -qx replay "$telemetry_tmp_dir/qrf"
[ "$("${telemetry_psql[@]}" -At -v n="$fail_nanos" <<'SQL'
SELECT last_source_event_id='race-binding-failover-068'
 AND last_source_applied_version=6
 AND lifecycle_watermark_nanos=:'n'::bigint
 AND node_token='node-failover-race-c'
 AND failover_count=2
 AND confirmed_state='active'
 AND media.session_lifecycle_document_v1(l)=
     media.expected_session_lifecycle_v1(
       deployment_id,tenant_id,session_id)
FROM media.session_lifecycle l
WHERE session_id='a6680000-0000-4000-8000-000000000013';
SQL
)" = t ]
[ "$("${telemetry_psql[@]}" -At -c "SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()")" = "$deadlocks_before" ]

# Child-first fixture teardown and orphan proof.
"${telemetry_psql[@]}" >/dev/null <<'SQL'
BEGIN; SET LOCAL session_replication_role=replica;
DELETE FROM media.session_leg_quality WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_leg_quality_observations WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_leg_rtcp WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_leg_rtcp_observations WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_legs WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_leg_authority_events WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_quality WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_quality_observations WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_lifecycle WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_lifecycle_events WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.xms_provider_events WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.xms_session_bindings WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.xms_effect_operations WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_attempts WHERE source_action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.sessions WHERE source_action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.reconciliation_items WHERE action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.semantic_quarantines WHERE action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.session_actions WHERE id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.delivery_intents WHERE id='a6680000-0000-4000-8000-000000000011';
DELETE FROM media.dmd_trigger_receipts WHERE id='a6680000-0000-4000-8000-000000000010';
DELETE FROM media.identity_registry WHERE action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM messaging.outbox WHERE aggregate_id='a6680000-0000-4000-8000-000000000012';
COMMIT;
SQL
orphans="$("${telemetry_psql[@]}" -At -c "SELECT (SELECT count(*) FROM media.session_leg_authority_events WHERE session_id='a6680000-0000-4000-8000-000000000013')+(SELECT count(*) FROM media.session_legs WHERE session_id='a6680000-0000-4000-8000-000000000013')+(SELECT count(*) FROM media.session_leg_rtcp_observations WHERE session_id='a6680000-0000-4000-8000-000000000013')+(SELECT count(*) FROM media.session_leg_rtcp WHERE session_id='a6680000-0000-4000-8000-000000000013')+(SELECT count(*) FROM media.session_leg_quality_observations WHERE session_id='a6680000-0000-4000-8000-000000000013')+(SELECT count(*) FROM media.session_leg_quality WHERE session_id='a6680000-0000-4000-8000-000000000013')+(SELECT count(*) FROM media.session_quality_observations WHERE session_id='a6680000-0000-4000-8000-000000000013')+(SELECT count(*) FROM media.session_quality WHERE session_id='a6680000-0000-4000-8000-000000000013')")"
[ "$orphans" = 0 ]
printf '%s\n' "Media session telemetry concurrency: passed (authority_replay=true dimension_single_winner=true event_id_single_winner=true rtcp_replay=true quality_replay=true end_rtcp=$race_decision binding_failover_serialized=true stale_after_failover=$stale_after_failover lifecycle_byte_stable=true cleanup_orphans=0 divergence=0 deadlock=false)"










