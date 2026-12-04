#!/usr/bin/env bash
set -euo pipefail

media070_tmp_dir="$(mktemp -d /tmp/media-assets-playback-race.XXXXXX)"
first= second=
media070_roles_created=false
cleanup_media070_race() {
  for child in "$first" "$second"; do
    [ -z "$child" ] || kill "$child" 2>/dev/null || true
  done
  for child in "$first" "$second"; do
    [ -z "$child" ] || wait "$child" 2>/dev/null || true
  done
  if [ "$media070_roles_created" = true ]; then
    "${media070_psql[@]}" -c \
      "DROP ROLE sms_test_media070_control_login,sms_test_media070_gateway_login" \
      >/dev/null || {
        printf 'media 070 safe-login cleanup failed\n' >&2
        return 1
      }
    media070_roles_created=false
  fi
  case "$media070_tmp_dir" in
    /tmp/media-assets-playback-race.*) rm -rf -- "$media070_tmp_dir" ;;
    *) printf 'unsafe media 070 race cleanup path\n' >&2; return 1 ;;
  esac
}
trap cleanup_media070_race EXIT HUP INT TERM

media070_psql=(psql -X -q -v ON_ERROR_STOP=1 \
  -U "${MEDIA070_PSQL_USER:-supabase_admin}" \
  -d "${MEDIA070_PSQL_DATABASE:-postgres}")

# The hardened runtime boundary requires a real constrained pool identity;
# privileged test administration plus SET ROLE is intentionally insufficient.
"${media070_psql[@]}" >/dev/null <<'SQL'
BEGIN;
CREATE ROLE sms_test_media070_control_login
  LOGIN INHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
CREATE ROLE sms_test_media070_gateway_login
  LOGIN INHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
GRANT svc_control_api TO sms_test_media070_control_login
  WITH ADMIN FALSE, INHERIT TRUE, SET TRUE;
GRANT svc_media_gateway TO sms_test_media070_gateway_login
  WITH ADMIN FALSE, INHERIT TRUE, SET TRUE;
COMMIT;
SQL
media070_roles_created=true

wait_for_media070_marker() {
  local marker=$1 attempt
  for attempt in $(seq 1 250); do
    [ -f "$marker" ] && return 0
    sleep 0.02
  done
  printf 'media 070 race holder did not acquire its lock\n' >&2
  return 1
}

deadlocks_before="$("${media070_psql[@]}" -At -c \
  "SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()")"

# Trusted setup creates a current-clean object and minimal valid 070 rows. The
# races themselves execute only the public SECURITY DEFINER RPC boundaries.
"${media070_psql[@]}" <<'SQL'
BEGIN;
SET LOCAL session_replication_role=replica;
INSERT INTO objectstore.objects(id,deployment_id,tenant_id,bucket,category,
 declared_mime,detected_mime,byte_size,content_sha256,state,
 scan_status,created_by,retention_until,legal_hold)
VALUES('a7001000-0000-4000-8000-000000000010',
 '30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
 'media-assets','media_asset','audio/wav','audio/wav',32,
 decode(repeat('10',32),'hex'),'available','clean',
 '95000000-0000-4000-8000-00000000000a',statement_timestamp()+interval '1 day',false);
INSERT INTO objectstore.scan_results(id,deployment_id,tenant_id,object_id,
 engine,engine_version,signature_version,result,result_code,scanned_at)
VALUES('a7001000-0000-4000-8000-000000000011',
 '30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
 'a7001000-0000-4000-8000-000000000010','clamav','1.0','2026-08-29',
 'clean','clean',statement_timestamp()-interval '2 minutes');
INSERT INTO media.assets(deployment_id,tenant_id,id,object_id,clean_scan_result_id,
 media_kind,detected_mime,byte_size,content_sha256,policy_snapshot_id,
 registered_by,registration_request_id,origin_site_id,origin_deployment_epoch,
 retention_until_snapshot,legal_hold_snapshot,state,registered_at,registration_outbox_payload_sha256)
VALUES('30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
 'a7001000-0000-4000-8000-000000000012','a7001000-0000-4000-8000-000000000010',
 'a7001000-0000-4000-8000-000000000011','audio','audio/wav',32,
 decode(repeat('10',32),'hex'),'a7001000-0000-4000-8000-000000000013',
 '95000000-0000-4000-8000-00000000000a','a7001000-0000-4000-8000-000000000014',
 'site-primary',7,statement_timestamp()+interval '1 day',false,'active',statement_timestamp()-interval '2 minutes',
 decode(repeat('14',32),'hex'));
INSERT INTO media.playback_actions(deployment_id,tenant_id,id,
 source_session_action_id,session_id,asset_id,request_event_id,idempotency_key,
 request_hash,action_document,provider_id,profile_id,media_kind,
 policy_snapshot_id,site_id,deployment_epoch,state,version,
 reconciliation_required,request_outbox_payload_sha256,accepted_at,updated_at)
VALUES('30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
 'a7001000-0000-4000-8000-000000000020','a6680000-0000-4000-8000-000000000012',
 'a6680000-0000-4000-8000-000000000013','a7001000-0000-4000-8000-000000000012',
 'a7001000-0000-4000-8000-000000000021','idem_race_playback_action_070',
 decode(repeat('20',32),'hex'),
 jsonb_build_object('schema_version',1,'playback_action_id','a7001000-0000-4000-8000-000000000020','source_session_action_id','a6680000-0000-4000-8000-000000000012','session_id','a6680000-0000-4000-8000-000000000013','asset_id','a7001000-0000-4000-8000-000000000012','media_kind','audio','policy_snapshot_id','a7001000-0000-4000-8000-000000000013','authorization_evidence_id','a7001000-0000-4000-8000-000000000022'),
 'dialogic_xms','dialogic_xms_2_public_call_resource','audio',
 'a7001000-0000-4000-8000-000000000013','site-primary',7,'accepted',1,false,
 decode(repeat('21',32),'hex'),statement_timestamp()-interval '1 minute',
 statement_timestamp()-interval '1 minute');
INSERT INTO media.playback_actions(deployment_id,tenant_id,id,
 source_session_action_id,session_id,asset_id,request_event_id,idempotency_key,
 request_hash,action_document,provider_id,profile_id,media_kind,
 policy_snapshot_id,site_id,deployment_epoch,state,version,
 reconciliation_required,request_outbox_payload_sha256,accepted_at,updated_at)
VALUES('30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
 'a7001000-0000-4000-8000-000000000025','a6680000-0000-4000-8000-000000000012',
 'a6680000-0000-4000-8000-000000000013','a7001000-0000-4000-8000-000000000012',
 'a7001000-0000-4000-8000-000000000026','idem_race_playback_action_070_b',
 decode(repeat('25',32),'hex'),
 jsonb_build_object('schema_version',1,'playback_action_id','a7001000-0000-4000-8000-000000000025','source_session_action_id','a6680000-0000-4000-8000-000000000012','session_id','a6680000-0000-4000-8000-000000000013','asset_id','a7001000-0000-4000-8000-000000000012','media_kind','audio','policy_snapshot_id','a7001000-0000-4000-8000-000000000013','authorization_evidence_id','a7001000-0000-4000-8000-000000000027'),
 'dialogic_xms','dialogic_xms_2_public_call_resource','audio',
 'a7001000-0000-4000-8000-000000000013','site-primary',7,'accepted',1,false,
 decode(repeat('26',32),'hex'),statement_timestamp()-interval '1 minute',
 statement_timestamp()-interval '1 minute');
INSERT INTO media.asset_grants(deployment_id,tenant_id,id,asset_id,purpose,
 playback_action_id,secret_digest_sha256,secret_format_version,hmac_key_version,
 idempotency_key,request_hash,issuer_actor_id,issuer_request_id,site_id,
 deployment_epoch,max_accesses,expires_at,retention_until_snapshot,legal_hold_snapshot,issued_at,
 issued_outbox_payload_sha256)
VALUES('30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
  'a7001000-0000-4000-8000-000000000030','a7001000-0000-4000-8000-000000000012',
  'sms_download',NULL,decode(repeat('30',32),'hex'),'v1',1,
  'idem_race_sms_grant_070_a',decode(repeat('31',32),'hex'),
  '95000000-0000-4000-8000-00000000000a','a7001000-0000-4000-8000-000000000031',
  'site-primary',7,1,statement_timestamp()+interval '10 minutes',statement_timestamp()+interval '1 day',false,
  statement_timestamp()-interval '1 minute',decode(repeat('42',32),'hex'));
COMMIT;
SQL

key_bootstrap_decision="$(PGAPPNAME=media070-key-bootstrap \
  "${media070_psql[@]}" -At <<'SQL'
BEGIN;
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),
 set_config('app.tenant_id','',true),
 set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),
 set_config('app.request_id','a7001000-0000-4000-8000-000000000090',true)
\g /dev/null
SET LOCAL ROLE owner_media;
SELECT decision FROM media.rotate_playback_grant_key_v1(NULL::integer,4);
COMMIT;
SQL
)"
[ "$key_bootstrap_decision" = activated ] || {
  printf 'playback key bootstrap returned <%s>, expected <activated>\n' \
    "$key_bootstrap_decision" >&2
  exit 1
}

redeem_worker() {
  local request_id=$1 access_id=$2 output=$3
  PGAPPNAME=media070-redeem "${media070_psql[@]}" -At \
    -v request_id="$request_id" -v access_id="$access_id" >"$output" <<'SQL'
BEGIN;
SET LOCAL lock_timeout='10s';
SET LOCAL statement_timeout='20s';
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),
 set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),
 set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),
 set_config('app.request_id',:'request_id',true) \g /dev/null
CREATE FUNCTION pg_temp.try_redeem(candidate_access uuid) RETURNS text
LANGUAGE plpgsql AS $function$
DECLARE answer text;
BEGIN
 SELECT decision INTO answer FROM media.redeem_media_asset_grant_v1(
  '40000000-0000-4000-8000-00000000000a','site-primary',7,
  'a7001000-0000-4000-8000-000000000030',candidate_access,
  decode(repeat('30',32),'hex'),'v1',1,decode(repeat('33',32),'hex'),
  statement_timestamp());
 RETURN answer;
EXCEPTION WHEN insufficient_privilege THEN RETURN 'forbidden';
END
$function$;
SET SESSION AUTHORIZATION sms_test_media070_control_login;
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.try_redeem(:'access_id'::uuid);
COMMIT;
SQL
}

redeem_worker a7001000-0000-4000-8000-000000000050 \
 a7001000-0000-4000-8000-000000000051 "$media070_tmp_dir/redeem-a" & first=$!
redeem_worker a7001000-0000-4000-8000-000000000052 \
 a7001000-0000-4000-8000-000000000053 "$media070_tmp_dir/redeem-b" & second=$!
wait "$first"; first=; wait "$second"; second=
sort "$media070_tmp_dir/redeem-a" "$media070_tmp_dir/redeem-b" >"$media070_tmp_dir/got"
printf 'forbidden\nredeemed\n' >"$media070_tmp_dir/want"
cmp -s "$media070_tmp_dir/want" "$media070_tmp_dir/got" || { printf "media 070 race output mismatch:\n" >&2; diff -u "$media070_tmp_dir/want" "$media070_tmp_dir/got" >&2 || true; exit 1; }
redeem_row_count="$("${media070_psql[@]}" -At -c \
 "SELECT count(*) FROM media.asset_accesses WHERE grant_id='a7001000-0000-4000-8000-000000000030'")"
[ "$redeem_row_count" = 1 ] || {
  printf 'single-use redeem persisted %s accesses, expected 1\n' "$redeem_row_count" >&2
  exit 1
}

# A redemption statement that begins while a capability is valid must not use
# its statement timestamp as authority after waiting on the final grant lock.
# Issue a short-lived, otherwise valid SMS capability through the public RPC.
# The public contract requires at least 30 seconds; one sampled issued_at plus
# 31 seconds avoids argument-evaluation skew while exercising that minimum.
expiry_issue_decision="$(PGAPPNAME=media070-expiry-issue \
  "${media070_psql[@]}" -At <<'SQL'
BEGIN;
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),
 set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),
 set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),
 set_config('app.request_id','a7001000-0000-4000-8000-000000000081',true),
 set_config('app.test_expiry_grant_issued_at',
   date_trunc('microseconds',clock_timestamp())::text,true) \g /dev/null
SET SESSION AUTHORIZATION sms_test_media070_control_login;
SET LOCAL ROLE svc_control_api;
SELECT decision FROM media.issue_sms_asset_grant_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7001000-0000-4000-8000-000000000080','a7001000-0000-4000-8000-000000000012',
 decode(repeat('80',32),'hex'),'v1',1,decode(repeat('81',32),'hex'),
 'idem_race_expiry_grant_070_a',
 current_setting('app.test_expiry_grant_issued_at')::timestamptz+interval '31 seconds',
 current_setting('app.test_expiry_grant_issued_at')::timestamptz);
COMMIT;
SQL
)"
[ "$expiry_issue_decision" = issued ] || {
  printf 'short-lived grant issue returned <%s>, expected <issued>\n' \
    "$expiry_issue_decision" >&2
  exit 1
}

expiry_marker="$media070_tmp_dir/expiry-grant-locked"
expiry_waiter_app=media070-expiry-redeem
PGAPPNAME=media070-expiry-holder "${media070_psql[@]}" -At \
  >"$media070_tmp_dir/expiry-holder" <<SQL &
BEGIN;
SET LOCAL lock_timeout='10s';
SET LOCAL statement_timeout='45s';
SELECT candidate.id FROM media.asset_grants AS candidate
 WHERE candidate.deployment_id='30000000-0000-4000-8000-000000000001'
   AND candidate.tenant_id='40000000-0000-4000-8000-00000000000a'
   AND candidate.id='a7001000-0000-4000-8000-000000000080'
 FOR UPDATE
\g /dev/null
DO \$valid\$
DECLARE expiry_time timestamptz;
BEGIN
  SELECT candidate.expires_at INTO STRICT expiry_time
    FROM media.asset_grants AS candidate
   WHERE candidate.deployment_id='30000000-0000-4000-8000-000000000001'
     AND candidate.tenant_id='40000000-0000-4000-8000-00000000000a'
     AND candidate.id='a7001000-0000-4000-8000-000000000080';
  IF clock_timestamp()>=expiry_time THEN
    RAISE EXCEPTION 'short-lived grant expired before holder acquired lock';
  END IF;
END;
\$valid\$;
\! touch '$expiry_marker'
DO \$wait\$
DECLARE
  wait_deadline timestamptz:=clock_timestamp()+interval '10 seconds';
  expiry_time timestamptz;
BEGIN
  LOOP
    PERFORM pg_catalog.pg_stat_clear_snapshot();
    EXIT WHEN EXISTS (
      SELECT 1 FROM pg_catalog.pg_stat_activity AS activity
       WHERE activity.application_name='$expiry_waiter_app'
         AND activity.pid<>pg_catalog.pg_backend_pid()
         AND activity.state='active'
         AND activity.wait_event_type='Lock'
         AND pg_catalog.pg_backend_pid()=
             ANY(pg_catalog.pg_blocking_pids(activity.pid))
    );
    IF clock_timestamp()>=wait_deadline THEN
      RAISE EXCEPTION 'expiry redemption did not block on the grant holder';
    END IF;
    PERFORM pg_catalog.pg_sleep(0.02);
  END LOOP;
  SELECT candidate.expires_at INTO STRICT expiry_time
    FROM media.asset_grants AS candidate
   WHERE candidate.deployment_id='30000000-0000-4000-8000-000000000001'
     AND candidate.tenant_id='40000000-0000-4000-8000-00000000000a'
     AND candidate.id='a7001000-0000-4000-8000-000000000080';
  WHILE clock_timestamp()<expiry_time+interval '50 milliseconds' LOOP
    PERFORM pg_catalog.pg_sleep(0.01);
  END LOOP;
END;
\$wait\$;
COMMIT;
SQL
first=$!
wait_for_media070_marker "$expiry_marker"

PGAPPNAME="$expiry_waiter_app" "${media070_psql[@]}" -At \
  >"$media070_tmp_dir/expiry-redeem" <<'SQL'
BEGIN;
SET LOCAL lock_timeout='40s';
SET LOCAL statement_timeout='50s';
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),
 set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),
 set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),
 set_config('app.request_id','a7001000-0000-4000-8000-000000000082',true),
 set_config('app.test_expiry_grant_expires_at',(SELECT expires_at::text
   FROM media.asset_grants WHERE id='a7001000-0000-4000-8000-000000000080'),true),
 set_config('app.test_expiry_grant_issued_at',(SELECT issued_at::text
   FROM media.asset_grants WHERE id='a7001000-0000-4000-8000-000000000080'),true)
\g /dev/null
CREATE FUNCTION pg_temp.try_expiry_redeem() RETURNS text
LANGUAGE plpgsql AS $function$
DECLARE
  answer text;
  redemption_started_at timestamptz:=clock_timestamp();
BEGIN
  IF redemption_started_at>=
       current_setting('app.test_expiry_grant_expires_at')::timestamptz THEN
    RAISE EXCEPTION 'expiry redemption did not start before grant expiry';
  END IF;
  BEGIN
    SELECT decision INTO answer FROM media.redeem_media_asset_grant_v1(
      '40000000-0000-4000-8000-00000000000a','site-primary',7,
      'a7001000-0000-4000-8000-000000000080',
      'a7001000-0000-4000-8000-000000000083',
      decode(repeat('80',32),'hex'),'v1',1,decode(repeat('83',32),'hex'),
      current_setting('app.test_expiry_grant_issued_at')::timestamptz
    );
    RETURN answer;
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS answer=RETURNED_SQLSTATE;
    RETURN answer;
  END;
END
$function$;
SET SESSION AUTHORIZATION sms_test_media070_control_login;
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.try_expiry_redeem();
COMMIT;
SQL
wait "$first"; first=
grep -qx 42501 "$media070_tmp_dir/expiry-redeem" || {
  printf 'post-expiry blocked redemption did not return SQLSTATE 42501: ' >&2
  tr '\n' ' ' <"$media070_tmp_dir/expiry-redeem" >&2
  printf '\n' >&2
  exit 1
}
expiry_residue="$("${media070_psql[@]}" -At -c \
 "SELECT (SELECT count(*) FROM media.asset_accesses WHERE grant_id='a7001000-0000-4000-8000-000000000080')||'|'||(SELECT count(*) FROM messaging.outbox WHERE aggregate_id='a7001000-0000-4000-8000-000000000083' AND topic='media.asset_accessed.v1')")"
[ "$expiry_residue" = '0|0' ] || {
  printf 'post-expiry blocked redemption persisted access/outbox <%s>\n' \
    "$expiry_residue" >&2
  exit 1
}

operation_requested_at="$("${media070_psql[@]}" -At -c "SELECT to_char(statement_timestamp(),'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')")"

operation_worker() {
  local request_id=$1 output=$2
  PGAPPNAME=media070-operation "${media070_psql[@]}" -At \
    -v request_id="$request_id" -v requested_at="$operation_requested_at" >"$output" <<'SQL'
BEGIN;
SET LOCAL lock_timeout='10s';
SET LOCAL statement_timeout='20s';
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),
 set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),
 set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),
 set_config('app.request_id',:'request_id',true) \g /dev/null
SET SESSION AUTHORIZATION sms_test_media070_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT decision FROM media.request_playback_operation_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7001000-0000-4000-8000-000000000060','a7001000-0000-4000-8000-000000000020',
 'a7001000-0000-4000-8000-000000000061','a7001000-0000-4000-8000-000000000062',
 'play','idem_race_play_operation_070',decode(repeat('60',32),'hex'),
 decode(repeat('61',32),'hex'),
 jsonb_build_object('schema_version',1,'operation_id','a7001000-0000-4000-8000-000000000060','playback_action_id','a7001000-0000-4000-8000-000000000020','asset_id','a7001000-0000-4000-8000-000000000012','operation','play','grant_id','a7001000-0000-4000-8000-000000000040','expected_action_version',1),
 :'requested_at'::timestamptz);
COMMIT;
SQL
}

operation_worker a7001000-0000-4000-8000-000000000063 "$media070_tmp_dir/op-a" & first=$!
operation_worker a7001000-0000-4000-8000-000000000064 "$media070_tmp_dir/op-b" & second=$!
wait "$first"; first=; wait "$second"; second=
sort "$media070_tmp_dir/op-a" "$media070_tmp_dir/op-b" >"$media070_tmp_dir/got"
printf 'requested\nsame_request_replay\n' >"$media070_tmp_dir/want"
cmp -s "$media070_tmp_dir/want" "$media070_tmp_dir/got" || { printf "media 070 race output mismatch:\n" >&2; diff -u "$media070_tmp_dir/want" "$media070_tmp_dir/got" >&2 || true; exit 1; }
operation_state="$("${media070_psql[@]}" -At -c \
 "SELECT count(*)||'|'||min(state)||'|'||bool_and(grant_id IS NULL) FROM media.playback_operations WHERE id='a7001000-0000-4000-8000-000000000060'")"
[ "$operation_state" = '1|pending|true' ] || {
  printf 'operation race durable state was <%s>, expected <1|pending|true>\n' "$operation_state" >&2
  exit 1
}
preclaim_grants="$("${media070_psql[@]}" -At -c "SELECT count(*) FROM media.asset_grants WHERE id='a7001000-0000-4000-8000-000000000040'")"
[ "$preclaim_grants" = 0 ] || {
  printf 'JIT grant existed before claim (%s rows)\n' "$preclaim_grants" >&2
  exit 1
}

old_pin="$(PGAPPNAME=media070-key-pin "${media070_psql[@]}" -At <<'SQL'
BEGIN;
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),
 set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),
 set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),
 set_config('app.request_id','a7001000-0000-4000-8000-000000000091',true)
\g /dev/null
SET SESSION AUTHORIZATION sms_test_media070_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT decision||'|'||pinned_hmac_key_version
FROM media.pin_playback_grant_key_version_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7001000-0000-4000-8000-000000000060','a7001000-0000-4000-8000-000000000020',
 'a7001000-0000-4000-8000-000000000012','a7001000-0000-4000-8000-000000000061',
 decode(repeat('61',32),'hex'),'a7001000-0000-4000-8000-000000000040');
COMMIT;
SQL
)"
[ "$old_pin" = 'pinned|4' ] || {
  printf 'old pending pin returned <%s>, expected <pinned|4>\n' "$old_pin" >&2
  exit 1
}

key_rotation="$(PGAPPNAME=media070-key-rotate "${media070_psql[@]}" -At <<'SQL'
BEGIN;
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),
 set_config('app.tenant_id','',true),
 set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),
 set_config('app.request_id','a7001000-0000-4000-8000-000000000092',true)
\g /dev/null
SET LOCAL ROLE owner_media;
SELECT decision||'|'||active_hmac_key_version||'|'||retiring_hmac_key_version
FROM media.rotate_playback_grant_key_v1(4,5);
COMMIT;
SQL
)"
[ "$key_rotation" = 'rotated|5|4' ] || {
  printf 'key rotation returned <%s>, expected <rotated|5|4>\n' \
    "$key_rotation" >&2
  exit 1
}

new_pin="$(PGAPPNAME=media070-new-key-pin "${media070_psql[@]}" -At <<'SQL'
BEGIN;
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),
 set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),
 set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),
 set_config('app.request_id','a7001000-0000-4000-8000-000000000093',true)
\g /dev/null
SET SESSION AUTHORIZATION sms_test_media070_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT decision FROM media.request_playback_operation_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7001000-0000-4000-8000-000000000070','a7001000-0000-4000-8000-000000000025',
 'a7001000-0000-4000-8000-000000000071','a7001000-0000-4000-8000-000000000072',
 'play','idem_race_new_key_operation_070',decode(repeat('70',32),'hex'),
 decode(repeat('71',32),'hex'),
 jsonb_build_object('schema_version',1,'operation_id','a7001000-0000-4000-8000-000000000070','playback_action_id','a7001000-0000-4000-8000-000000000025','asset_id','a7001000-0000-4000-8000-000000000012','operation','play','grant_id','a7001000-0000-4000-8000-000000000073','expected_action_version',1),
 statement_timestamp())
\g /dev/null
SELECT decision||'|'||pinned_hmac_key_version
FROM media.pin_playback_grant_key_version_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7001000-0000-4000-8000-000000000070','a7001000-0000-4000-8000-000000000025',
 'a7001000-0000-4000-8000-000000000012','a7001000-0000-4000-8000-000000000071',
 decode(repeat('71',32),'hex'),'a7001000-0000-4000-8000-000000000073');
COMMIT;
SQL
)"
[ "$new_pin" = 'pinned|5' ] || {
  printf 'new pending pin returned <%s>, expected <pinned|5>\n' "$new_pin" >&2
  exit 1
}
pin_rotation_state="$(${media070_psql[@]} -At -c \
 "SELECT (SELECT pinned_hmac_key_version FROM media.playback_operations WHERE id='a7001000-0000-4000-8000-000000000060')||'|'||(SELECT pinned_hmac_key_version FROM media.playback_operations WHERE id='a7001000-0000-4000-8000-000000000070')||'|'||(SELECT state FROM media.playback_grant_key_versions WHERE deployment_id='30000000-0000-4000-8000-000000000001' AND purpose='xms_playback_fetch' AND hmac_key_version=4)||'|'||(SELECT state FROM media.playback_grant_key_versions WHERE deployment_id='30000000-0000-4000-8000-000000000001' AND purpose='xms_playback_fetch' AND hmac_key_version=5)")"
[ "$pin_rotation_state" = '4|5|retiring|active' ] || {
  printf 'pin/rotation durable state was <%s>, expected <4|5|retiring|active>\n' \
    "$pin_rotation_state" >&2
  exit 1
}

key_pin_marker="$media070_tmp_dir/key-pin-locked"
key_retire_app=media070-key-retire
PGAPPNAME=media070-key-pin-holder "${media070_psql[@]}" -At \
  >"$media070_tmp_dir/key-pin-holder" <<SQL &
BEGIN;
SET LOCAL lock_timeout='10s';
SET LOCAL statement_timeout='30s';
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),
 set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),
 set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),
 set_config('app.request_id','a7001000-0000-4000-8000-000000000094',true)
\g /dev/null
SET SESSION AUTHORIZATION sms_test_media070_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT decision FROM media.pin_playback_grant_key_version_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7001000-0000-4000-8000-000000000060','a7001000-0000-4000-8000-000000000020',
 'a7001000-0000-4000-8000-000000000012','a7001000-0000-4000-8000-000000000061',
 decode(repeat('61',32),'hex'),'a7001000-0000-4000-8000-000000000040')
\g /dev/null
RESET ROLE;
RESET SESSION AUTHORIZATION;
\! touch '$key_pin_marker'
DO \$wait\$
DECLARE wait_deadline timestamptz:=clock_timestamp()+interval '10 seconds';
BEGIN
 LOOP
  PERFORM pg_catalog.pg_stat_clear_snapshot();
  EXIT WHEN EXISTS(
   SELECT 1 FROM pg_catalog.pg_stat_activity AS activity
    WHERE activity.application_name='$key_retire_app'
      AND activity.pid<>pg_catalog.pg_backend_pid()
      AND activity.state='active' AND activity.wait_event_type='Lock'
      AND pg_catalog.pg_backend_pid()=
          ANY(pg_catalog.pg_blocking_pids(activity.pid))
  );
  IF clock_timestamp()>=wait_deadline THEN
   RAISE EXCEPTION 'retirement did not block behind existing-pin replay';
  END IF;
  PERFORM pg_catalog.pg_sleep(0.02);
 END LOOP;
END;
\$wait\$;
COMMIT;
SQL
first=$!
wait_for_media070_marker "$key_pin_marker"

PGAPPNAME="$key_retire_app" "${media070_psql[@]}" -At \
  >"$media070_tmp_dir/key-retire" <<'SQL' &
BEGIN;
SET LOCAL lock_timeout='15s';
SET LOCAL statement_timeout='25s';
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),
 set_config('app.tenant_id','',true),
 set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),
 set_config('app.request_id','a7001000-0000-4000-8000-000000000095',true)
\g /dev/null
CREATE FUNCTION pg_temp.try_key_retire() RETURNS text
LANGUAGE plpgsql AS $function$
DECLARE answer text;
BEGIN
 BEGIN
  SELECT decision INTO answer FROM media.retire_playback_grant_key_v1(4);
  RETURN answer;
 EXCEPTION WHEN OTHERS THEN
  GET STACKED DIAGNOSTICS answer=RETURNED_SQLSTATE;
  RETURN answer;
 END;
END
$function$;
SET LOCAL ROLE owner_media;
SELECT pg_temp.try_key_retire();
COMMIT;
SQL
second=$!
wait "$first"; first=; wait "$second"; second=
grep -qx 55000 "$media070_tmp_dir/key-retire" || {
  printf 'blocked key retirement did not return SQLSTATE 55000: ' >&2
  tr '\n' ' ' <"$media070_tmp_dir/key-retire" >&2
  printf '\n' >&2
  exit 1
}
retire_race_state="$(${media070_psql[@]} -At -c \
 "SELECT state FROM media.playback_grant_key_versions WHERE deployment_id='30000000-0000-4000-8000-000000000001' AND purpose='xms_playback_fetch' AND hmac_key_version=4")"
[ "$retire_race_state" = retiring ] || {
  printf 'post-race v4 state was <%s>, expected <retiring>\n' \
    "$retire_race_state" >&2
  exit 1
}

claim_worker() {
  local request_id=$1 output=$2
  PGAPPNAME=media070-claim "${media070_psql[@]}" -At \
    -v request_id="$request_id" >"$output" <<'SQL'
BEGIN;
SET LOCAL lock_timeout='10s';
SET LOCAL statement_timeout='20s';
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),
 set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),
 set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),
 set_config('app.request_id',:'request_id',true) \g /dev/null
CREATE FUNCTION pg_temp.try_claim() RETURNS text LANGUAGE plpgsql AS $function$
DECLARE answer text;
BEGIN
 SELECT decision INTO answer FROM media.claim_playback_operation_with_jit_grant_v3(
  '40000000-0000-4000-8000-00000000000a','site-primary',7,
  'a7001000-0000-4000-8000-000000000060','a7001000-0000-4000-8000-000000000020',
  'a7001000-0000-4000-8000-000000000012','a7001000-0000-4000-8000-000000000061',
  decode(repeat('61',32),'hex'),'a7001000-0000-4000-8000-000000000040',
  decode(repeat('40',32),'hex'),'v1',4,decode(repeat('41',32),'hex'),
  'idem_race_play_grant_070_a');
 RETURN answer;
EXCEPTION WHEN check_violation THEN RETURN 'conflict';
END
$function$;
SET SESSION AUTHORIZATION sms_test_media070_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.try_claim();
COMMIT;
SQL
}

claim_worker a7001000-0000-4000-8000-000000000065 "$media070_tmp_dir/claim-a" & first=$!
claim_worker a7001000-0000-4000-8000-000000000066 "$media070_tmp_dir/claim-b" & second=$!
wait "$first"; first=; wait "$second"; second=
sort "$media070_tmp_dir/claim-a" "$media070_tmp_dir/claim-b" >"$media070_tmp_dir/got"
claimed_count="$(grep -c '^claimed$' "$media070_tmp_dir/got" || true)"
[ "$claimed_count" -eq 1 ] || {
  printf 'claim race produced %s winners, expected 1; decisions: ' "$claimed_count" >&2
  tr '\n' ' ' <"$media070_tmp_dir/got" >&2
  printf '\n' >&2
  exit 1
}
claim_other="$(grep -v '^claimed$' "$media070_tmp_dir/got")"
case "$claim_other" in
  conflict|in_flight_unknown) ;;
  *) printf 'unexpected second claim decision: %s\n' "$claim_other" >&2; exit 1 ;;
esac

# Whether the loser observed pending or executing, a later claim must never
# authorize a second effect; it deterministically returns/sets unknown.
claim_worker a7001000-0000-4000-8000-000000000067 "$media070_tmp_dir/claim-final"
grep -qx in_flight_unknown "$media070_tmp_dir/claim-final" || { printf "final claim was not in_flight_unknown: " >&2; tr "\n" " " <"$media070_tmp_dir/claim-final" >&2; printf "\n" >&2; exit 1; }
unknown_state="$("${media070_psql[@]}" -At -c \
 "SELECT o.state||'|'||a.state||'|'||a.reconciliation_required||'|'||g.revocation_reason_code FROM media.playback_operations o JOIN media.playback_actions a ON (a.deployment_id,a.tenant_id,a.id)=(o.deployment_id,o.tenant_id,o.playback_action_id) JOIN media.asset_grants g ON (g.deployment_id,g.tenant_id,g.id)=(o.deployment_id,o.tenant_id,o.grant_id) WHERE o.id='a7001000-0000-4000-8000-000000000060'")"
[ "$unknown_state" = 'unknown|unknown|true|playback_outcome_unknown' ] || {
  printf 'post-claim durable state was <%s>, expected <unknown|unknown|true|playback_outcome_unknown>\n' "$unknown_state" >&2
  exit 1
}
jit_grant_count="$("${media070_psql[@]}" -At -c \
 "SELECT count(*)||'|'||count(*) FILTER (WHERE expires_at=issued_at+interval '15 minutes')||'|'||(SELECT count(*) FROM messaging.outbox WHERE aggregate_id='a7001000-0000-4000-8000-000000000040' AND topic='media.asset_grant_revoked.v1') FROM media.asset_grants WHERE id='a7001000-0000-4000-8000-000000000040'")"
[ "$jit_grant_count" = '1|1|1' ] || {
  printf 'JIT grant race evidence was <%s>, expected <1|1|1>\n' "$jit_grant_count" >&2
  exit 1
}

deadlocks_after="$("${media070_psql[@]}" -At -c \
  "SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()")"
[ "$deadlocks_after" = "$deadlocks_before" ] || {
  printf 'media 070 race introduced deadlocks (%s -> %s)\n' \
    "$deadlocks_before" "$deadlocks_after" >&2
  exit 1
}

printf 'Media asset/playback concurrency: passed (single-use redeem=1, expiry-lock=42501, expired-access/outbox=0/0, operation=1, key-pins=4->5, retire-lock=observed, retire-after-pin=55000, jit-grant=1, revoked-on-unknown=1, deadlocks=0)\n'



