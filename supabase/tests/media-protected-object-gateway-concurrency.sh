#!/usr/bin/env bash
set -euo pipefail

media071_tmp_dir="$(mktemp -d /tmp/media-object-gateway-race.XXXXXX)"
first= second=
media071_role_created=false
cleanup_media071_race() {
  for child in "$first" "$second"; do
    [ -z "$child" ] || kill "$child" 2>/dev/null || true
  done
  for child in "$first" "$second"; do
    [ -z "$child" ] || wait "$child" 2>/dev/null || true
  done
  if [ "$media071_role_created" = true ]; then
    "${media071_psql[@]}" -c \
      "DROP ROLE sms_test_media071_object_gateway_login" >/dev/null || {
        printf 'media 071 safe-login cleanup failed\n' >&2
        return 1
      }
    media071_role_created=false
  fi
  case "$media071_tmp_dir" in
    /tmp/media-object-gateway-race.*) rm -rf -- "$media071_tmp_dir" ;;
    *) printf 'unsafe media 071 race cleanup path\n' >&2; return 1 ;;
  esac
}
trap cleanup_media071_race EXIT HUP INT TERM

media071_psql=(psql -X -q -v ON_ERROR_STOP=1 \
  -U "${MEDIA071_PSQL_USER:-supabase_admin}" \
  -d "${MEDIA071_PSQL_DATABASE:-postgres}")

"${media071_psql[@]}" >/dev/null <<'SQL'
BEGIN;
CREATE ROLE sms_test_media071_object_gateway_login
  LOGIN INHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
GRANT svc_media_object_gateway TO sms_test_media071_object_gateway_login
  WITH ADMIN FALSE, INHERIT TRUE, SET TRUE;
COMMIT;
SQL
media071_role_created=true

deadlocks_before="$("${media071_psql[@]}" -At -c \
  "SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()")"

# Trusted fixture setup is intentionally locator-free. The active primary
# session is created by the outer RLS runner; all other authority is unique.
"${media071_psql[@]}" <<'SQL'
BEGIN;
SET LOCAL session_replication_role=replica;
INSERT INTO objectstore.objects(id,deployment_id,tenant_id,bucket,category,
 declared_mime,detected_mime,byte_size,content_sha256,state,scan_status,
 created_by,retention_until,legal_hold)
VALUES('a7120000-0000-4000-8000-000000000010',
 '30000000-0000-4000-8000-000000000001',
 '40000000-0000-4000-8000-00000000000a','media-assets','media_asset',
 'audio/wav','audio/wav',64,decode(repeat('b0',32),'hex'),'available','clean',
 '95000000-0000-4000-8000-00000000000a',
 statement_timestamp()+interval '1 day',false);
INSERT INTO objectstore.scan_results(id,deployment_id,tenant_id,object_id,
 engine,engine_version,signature_version,result,result_code,scanned_at)
VALUES('a7120000-0000-4000-8000-000000000011',
 '30000000-0000-4000-8000-000000000001',
 '40000000-0000-4000-8000-00000000000a',
 'a7120000-0000-4000-8000-000000000010','clamav','1.0','2026-08-30',
 'clean','clean',statement_timestamp()-interval '2 minutes');
INSERT INTO media.assets(deployment_id,tenant_id,id,object_id,
 clean_scan_result_id,media_kind,detected_mime,byte_size,content_sha256,
 policy_snapshot_id,registered_by,registration_request_id,origin_site_id,
 origin_deployment_epoch,retention_until_snapshot,legal_hold_snapshot,state,
 registered_at,registration_outbox_payload_sha256)
VALUES('30000000-0000-4000-8000-000000000001',
 '40000000-0000-4000-8000-00000000000a',
 'a7120000-0000-4000-8000-000000000012',
 'a7120000-0000-4000-8000-000000000010',
 'a7120000-0000-4000-8000-000000000011','audio','audio/wav',64,
 decode(repeat('b0',32),'hex'),'a7120000-0000-4000-8000-000000000013',
 '95000000-0000-4000-8000-00000000000a',
 'a7120000-0000-4000-8000-000000000014','site-primary',7,
 statement_timestamp()+interval '1 day',false,'active',
 statement_timestamp()-interval '2 minutes',decode(repeat('b2',32),'hex'));
INSERT INTO media.playback_actions(deployment_id,tenant_id,id,
 source_session_action_id,session_id,asset_id,request_event_id,idempotency_key,
 request_hash,action_document,provider_id,profile_id,media_kind,
 policy_snapshot_id,site_id,deployment_epoch,state,version,last_operation_id,
 reconciliation_required,request_outbox_payload_sha256,accepted_at,updated_at)
VALUES('30000000-0000-4000-8000-000000000001',
 '40000000-0000-4000-8000-00000000000a',
 'a7120000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000012',
 'a6680000-0000-4000-8000-000000000013',
 'a7120000-0000-4000-8000-000000000012',
 'a7120000-0000-4000-8000-000000000021','idem_object_gateway_race_action',
 decode(repeat('b3',32),'hex'),jsonb_build_object('schema_version',1),
 'dialogic_xms','dialogic_xms_2_public_call_resource','audio',
 'a7120000-0000-4000-8000-000000000013','site-primary',7,
 'play_executing',3,'a7120000-0000-4000-8000-000000000040',false,
 decode(repeat('b4',32),'hex'),statement_timestamp()-interval '1 minute',
 statement_timestamp()-interval '30 seconds');
INSERT INTO media.asset_grants(deployment_id,tenant_id,id,asset_id,purpose,
 playback_action_id,secret_digest_sha256,secret_format_version,hmac_key_version,
 idempotency_key,request_hash,issuer_actor_id,issuer_request_id,site_id,
 deployment_epoch,max_accesses,expires_at,retention_until_snapshot,
 legal_hold_snapshot,issued_at,issued_outbox_payload_sha256)
VALUES('30000000-0000-4000-8000-000000000001',
 '40000000-0000-4000-8000-00000000000a',
 'a7120000-0000-4000-8000-000000000030',
 'a7120000-0000-4000-8000-000000000012','xms_playback_fetch',
 'a7120000-0000-4000-8000-000000000020',decode(repeat('b1',32),'hex'),
 'v1',4,'idem_object_gateway_race_grant',decode(repeat('b5',32),'hex'),
 '95000000-0000-4000-8000-00000000000a',
 'a7120000-0000-4000-8000-000000000031','site-primary',7,1,
 statement_timestamp()+interval '10 minutes',
 statement_timestamp()+interval '1 day',false,
 statement_timestamp()-interval '1 minute',decode(repeat('b6',32),'hex'));
INSERT INTO media.playback_operations(deployment_id,tenant_id,id,
 playback_action_id,asset_id,grant_id,request_event_id,result_event_id,
 operation_kind,idempotency_key,request_hash,claim_hash,request_document,
 site_id,deployment_epoch,action_fence_version,pinned_hmac_key_version,state,
 request_outbox_payload_sha256,requested_at,claimed_at,updated_at)
VALUES('30000000-0000-4000-8000-000000000001',
 '40000000-0000-4000-8000-00000000000a',
 'a7120000-0000-4000-8000-000000000040',
 'a7120000-0000-4000-8000-000000000020',
 'a7120000-0000-4000-8000-000000000012',
 'a7120000-0000-4000-8000-000000000030',
 'a7120000-0000-4000-8000-000000000041',
 'a7120000-0000-4000-8000-000000000042','play',
 'idem_object_gateway_race_operation',decode(repeat('b7',32),'hex'),
 decode(repeat('b8',32),'hex'),jsonb_build_object('schema_version',1),
 'site-primary',7,3,4,'executing',decode(repeat('b9',32),'hex'),
 statement_timestamp()-interval '1 minute',
 statement_timestamp()-interval '30 seconds',
 statement_timestamp()-interval '30 seconds');
COMMIT;
SQL

# Resolve once before the race, then calculate the exact canonical claim using
# trusted SQL. Workers receive only hashes/version metadata, never a locator.
contract="$("${media071_psql[@]}" -At -F '|' <<'SQL'
BEGIN;
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),
 set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),
 set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),
 set_config('app.request_id','a7120000-0000-4000-8000-000000000001',true)
\g /dev/null
CREATE TEMP TABLE contract AS
SELECT media.object_gateway_request_hash_v1(
 '30000000-0000-4000-8000-000000000001',
 '40000000-0000-4000-8000-00000000000a',
 '95000000-0000-4000-8000-00000000000a',
 'a7120000-0000-4000-8000-000000000001','site-primary',7,
 'a7120000-0000-4000-8000-000000000040',
 'a7120000-0000-4000-8000-000000000050',
 'a7120000-0000-4000-8000-000000000030',
 'a7120000-0000-4000-8000-000000000012',
 'a7120000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012') AS request_hash,
 NULL::jsonb AS binding_document,NULL::smallint AS token_version,
 NULL::integer AS hmac_key_version,NULL::bytea AS secret_digest_sha256;
GRANT SELECT,UPDATE ON contract TO svc_media_object_gateway;
SET SESSION AUTHORIZATION sms_test_media071_object_gateway_login;
SET LOCAL ROLE svc_media_object_gateway;
UPDATE contract SET
 binding_document=resolved.binding_document,
 token_version=resolved.token_version,
 hmac_key_version=resolved.hmac_key_version,
 secret_digest_sha256=resolved.secret_digest_sha256
FROM media.resolve_protected_object_fetch_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7120000-0000-4000-8000-000000000040',
 'a7120000-0000-4000-8000-000000000050',
 'a7120000-0000-4000-8000-000000000030',
 'a7120000-0000-4000-8000-000000000012',
 'a7120000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012',
 (SELECT request_hash FROM contract)
) AS resolved;
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT encode(request_hash,'hex'),
 encode(media.object_gateway_canonical_hash_v1(VARIADIC ARRAY[
  'media_object_fetch_claim_v1',binding_document->>'deployment_id',
  binding_document->>'tenant_id',binding_document->>'operation_id',
  binding_document->>'access_id',binding_document->>'grant_id',
  binding_document->>'asset_id',binding_document->>'playback_action_id',
  binding_document->>'session_id',binding_document->>'source_session_action_id',
  binding_document->>'object_id',binding_document->>'clean_scan_result_id',
  binding_document->>'policy_snapshot_id',binding_document->>'provider_id',
  binding_document->>'profile_id',binding_document->>'media_kind',
  binding_document->>'detected_mime',binding_document->>'byte_size',
  binding_document->>'content_sha256',
  media.object_gateway_timestamp_v1((binding_document->>'issued_at')::timestamptz),
  media.object_gateway_timestamp_v1((binding_document->>'expires_at')::timestamptz),
  media.object_gateway_timestamp_v1((binding_document->>'retention_until')::timestamptz),
  token_version::text,hmac_key_version::text,
  encode(secret_digest_sha256,'hex'),encode(request_hash,'hex')
 ]::text[]),'hex'),token_version,hmac_key_version,
 encode(secret_digest_sha256,'hex') FROM contract;
COMMIT;
SQL
)"
IFS='|' read -r request_hash claim_hash token_version hmac_key_version secret_digest <<<"$contract"
case "$request_hash:$claim_hash:$secret_digest" in
  *[!0-9a-f:]*|'') printf 'media 071 contract output is malformed\n' >&2; exit 1 ;;
esac
[ "${#request_hash}" -eq 64 ] && [ "${#claim_hash}" -eq 64 ] \
  && [ "${#secret_digest}" -eq 64 ] || {
  printf 'media 071 contract digest lengths are malformed\n' >&2
  exit 1
}

prepare_worker() {
  local owner_id=$1 output=$2
  PGAPPNAME=media071-prepare "${media071_psql[@]}" -At -F '|' \
    -v owner_id="$owner_id" -v request_hash="$request_hash" \
    -v claim_hash="$claim_hash" -v token_version="$token_version" \
    -v hmac_key_version="$hmac_key_version" \
    -v secret_digest="$secret_digest" >"$output" <<'SQL'
BEGIN;
SET LOCAL lock_timeout='10s';
SET LOCAL statement_timeout='20s';
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),
 set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),
 set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),
 set_config('app.request_id','a7120000-0000-4000-8000-000000000001',true)
\g /dev/null
SET SESSION AUTHORIZATION sms_test_media071_object_gateway_login;
SET LOCAL ROLE svc_media_object_gateway;
SELECT decision,coalesce(owner_id::text,'')
FROM media.prepare_protected_object_fetch_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7120000-0000-4000-8000-000000000040',
 'a7120000-0000-4000-8000-000000000050',
 'a7120000-0000-4000-8000-000000000030',
 'a7120000-0000-4000-8000-000000000012',
 'a7120000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012',:'owner_id'::uuid,
 decode(:'claim_hash','hex'),:'token_version'::smallint,
 :'hmac_key_version'::integer,decode(:'secret_digest','hex'),
 decode(:'request_hash','hex'),statement_timestamp());
COMMIT;
SQL
}

prepare_worker a7120000-0000-4000-8000-000000000060 \
  "$media071_tmp_dir/prepare-a" & first=$!
prepare_worker a7120000-0000-4000-8000-000000000061 \
  "$media071_tmp_dir/prepare-b" & second=$!
wait "$first"; first=; wait "$second"; second=
sort "$media071_tmp_dir/prepare-a" "$media071_tmp_dir/prepare-b" \
  >"$media071_tmp_dir/prepare-got"
prepared_count="$(grep -c '^prepared|' "$media071_tmp_dir/prepare-got" || true)"
in_flight_count="$(grep -c '^in_flight_unknown|$' \
  "$media071_tmp_dir/prepare-got" || true)"
[ "$prepared_count" -eq 1 ] && [ "$in_flight_count" -eq 1 ] || {
  printf 'media 071 prepare race mismatch: ' >&2
  tr '\n' ' ' <"$media071_tmp_dir/prepare-got" >&2
  printf '\n' >&2
  exit 1
}
winner_owner="$(awk -F'|' '$1=="prepared" {print $2}' \
  "$media071_tmp_dir/prepare-got")"
prepare_state="$("${media071_psql[@]}" -At -F '|' -c \
  "SELECT state,prebody_attempt_count,(SELECT count(*) FROM media.asset_accesses WHERE id='a7120000-0000-4000-8000-000000000050'),owner_id FROM media.protected_object_fetches WHERE operation_id='a7120000-0000-4000-8000-000000000040'")"
[ "$prepare_state" = "fetching|1|1|$winner_owner" ] || {
  printf 'media 071 prepare evidence mismatch: %s\n' "$prepare_state" >&2
  exit 1
}

final_fence="$("${media071_psql[@]}" -At -c \
  "SELECT encode(media.protected_object_final_fence_hash_v1(candidate),'hex') FROM media.protected_object_fetches AS candidate WHERE operation_id='a7120000-0000-4000-8000-000000000040'")"
[ "${#final_fence}" -eq 64 ] || {
  printf 'media 071 final fence is malformed\n' >&2
  exit 1
}

claim_worker() {
  local output=$1
  PGAPPNAME=media071-claim "${media071_psql[@]}" -At \
    -v owner_id="$winner_owner" -v request_hash="$request_hash" \
    -v claim_hash="$claim_hash" -v final_fence="$final_fence" \
    >"$output" <<'SQL'
BEGIN;
SET LOCAL lock_timeout='10s';
SET LOCAL statement_timeout='20s';
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),
 set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),
 set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),
 set_config('app.request_id','a7120000-0000-4000-8000-000000000001',true)
\g /dev/null
SET SESSION AUTHORIZATION sms_test_media071_object_gateway_login;
SET LOCAL ROLE svc_media_object_gateway;
SELECT decision FROM media.claim_protected_object_fetch_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7120000-0000-4000-8000-000000000040',
 'a7120000-0000-4000-8000-000000000050',
 'a7120000-0000-4000-8000-000000000030',
 'a7120000-0000-4000-8000-000000000012',
 'a7120000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012',decode(:'request_hash','hex'),
 :'owner_id'::uuid,decode(:'claim_hash','hex'),decode(:'final_fence','hex'),
 statement_timestamp());
COMMIT;
SQL
}

claim_worker "$media071_tmp_dir/claim-a" & first=$!
claim_worker "$media071_tmp_dir/claim-b" & second=$!
wait "$first"; first=; wait "$second"; second=
sort "$media071_tmp_dir/claim-a" "$media071_tmp_dir/claim-b" \
  >"$media071_tmp_dir/claim-got"
printf 'claimed\nin_flight_unknown\n' >"$media071_tmp_dir/claim-want"
cmp -s "$media071_tmp_dir/claim-want" "$media071_tmp_dir/claim-got" || {
  printf 'media 071 claim race mismatch: ' >&2
  tr '\n' ' ' <"$media071_tmp_dir/claim-got" >&2
  printf '\n' >&2
  exit 1
}
stream_state="$("${media071_psql[@]}" -At -F '|' -c \
  "SELECT state,count(*) OVER (),count(body_attempt_id) OVER (),owner_id=body_attempt_id FROM media.protected_object_fetches WHERE operation_id='a7120000-0000-4000-8000-000000000040'")"
[ "$stream_state" = 'streaming|1|1|t' ] || {
  printf 'media 071 single-body evidence mismatch: %s\n' "$stream_state" >&2
  exit 1
}

# A response that may have emitted bytes is completed as unknown. Exact replay
# must return the same durable result and never authorize another body.
completion="$("${media071_psql[@]}" -At -F '|' \
  -v owner_id="$winner_owner" -v request_hash="$request_hash" \
  -v claim_hash="$claim_hash" -v final_fence="$final_fence" <<'SQL'
BEGIN;
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),
 set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),
 set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),
 set_config('app.request_id','a7120000-0000-4000-8000-000000000001',true),
 set_config('app.media071_completed_at',
   date_trunc('microseconds',clock_timestamp())::text,true)
\g /dev/null
SET SESSION AUTHORIZATION sms_test_media071_object_gateway_login;
SET LOCAL ROLE svc_media_object_gateway;
SELECT decision,result_document->>'outcome'
FROM media.complete_protected_object_fetch_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7120000-0000-4000-8000-000000000040',
 'a7120000-0000-4000-8000-000000000050',
 'a7120000-0000-4000-8000-000000000030',
 'a7120000-0000-4000-8000-000000000012',
 'a7120000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012',decode(:'request_hash','hex'),
 :'owner_id'::uuid,decode(:'claim_hash','hex'),decode(:'final_fence','hex'),
 'unknown',true,'media_object_delivery_unknown','','',0,
 decode(repeat('00',32),'hex'),
 current_setting('app.media071_completed_at')::timestamptz);
SELECT decision,result_document->>'outcome'
FROM media.complete_protected_object_fetch_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7120000-0000-4000-8000-000000000040',
 'a7120000-0000-4000-8000-000000000050',
 'a7120000-0000-4000-8000-000000000030',
 'a7120000-0000-4000-8000-000000000012',
 'a7120000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012',decode(:'request_hash','hex'),
 :'owner_id'::uuid,decode(:'claim_hash','hex'),decode(:'final_fence','hex'),
 'unknown',true,'media_object_delivery_unknown','','',0,
 decode(repeat('00',32),'hex'),
 current_setting('app.media071_completed_at')::timestamptz);
COMMIT;
SQL
)"
[ "$completion" = $'applied|unknown\nreplay|unknown' ] || {
  printf 'media 071 unknown completion mismatch: %s\n' "$completion" >&2
  exit 1
}

deadlocks_after="$("${media071_psql[@]}" -At -c \
  "SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()")"
[ "$deadlocks_after" = "$deadlocks_before" ] || {
  printf 'media 071 race introduced deadlocks (%s -> %s)\n' \
    "$deadlocks_before" "$deadlocks_after" >&2
  exit 1
}

printf 'Media protected-object gateway concurrency: passed (prepare=prepared+in_flight_unknown access=1, claim=claimed+in_flight_unknown body_attempt=1, streaming-crash=unknown+replay, deadlocks=0)\n'
