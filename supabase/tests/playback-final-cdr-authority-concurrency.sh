#!/usr/bin/env bash
set -euo pipefail

m75_tmp_dir="$(mktemp -d /tmp/playback-final-cdr-075-race.XXXXXX)"
m75_psql=(psql -X -q -v ON_ERROR_STOP=1 \
  -U "${PLAYBACK_FINAL_CDR_PSQL_USER:-supabase_admin}" \
  -d "${PLAYBACK_FINAL_CDR_PSQL_DATABASE:-postgres}")
m75_first= m75_second= m75_third=
m75_login_created=0

m75_cleanup() {
  local child
  for child in "$m75_first" "$m75_second" "$m75_third"; do
    [ -z "$child" ] || kill "$child" 2>/dev/null || true
  done
  for child in "$m75_first" "$m75_second" "$m75_third"; do
    [ -z "$child" ] || wait "$child" 2>/dev/null || true
  done
  if [ "$m75_login_created" -eq 1 ]; then
    "${m75_psql[@]}" -c \
      'DROP ROLE IF EXISTS m75_concurrency_login' >/dev/null 2>&1 || true
  fi
  case "$m75_tmp_dir" in
    /tmp/playback-final-cdr-075-race.*) rm -rf -- "$m75_tmp_dir" ;;
    *) printf 'unsafe playback final CDR race cleanup path\n' >&2; return 1 ;;
  esac
}
trap m75_cleanup EXIT HUP INT TERM

m75_wait_marker() {
  local marker=$1 attempt
  for attempt in $(seq 1 300); do
    [ -f "$marker" ] && return 0
    sleep 0.02
  done
  printf 'playback final CDR race marker was not reached: %s\n' \
    "$marker" >&2
  return 1
}

[ "$("${m75_psql[@]}" -At -c \
  "SELECT count(*) FROM pg_roles WHERE rolname='m75_concurrency_login'")" = 0 ]
"${m75_psql[@]}" <<'SQL'
CREATE ROLE m75_concurrency_login LOGIN INHERIT NOSUPERUSER NOCREATEDB
  NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT svc_media_gateway TO m75_concurrency_login;
SQL
m75_login_created=1

m75_fixture_state="$("${m75_psql[@]}" -At -F '|' -c "
SELECT
 (SELECT count(*) FROM media.playback_actions
   WHERE id='a6750000-0000-4000-8000-000000000030'),
 (SELECT count(*) FROM media.playback_operations
   WHERE id='a6750000-0000-4000-8000-000000000040'),
 (SELECT count(*) FROM media.cdr_records
   WHERE cdr_record_id='a6750000-0000-4000-8000-000000000061'),
 (SELECT count(*) FROM media.playback_final_cdr_authorizations),
 (SELECT count(*) FROM media.session_actions
   WHERE id='a6670000-0000-4000-8000-000000000012');" )"
if [ "$m75_fixture_state" = '0|0|0|0|0' ]; then
  "${m75_psql[@]}" -f \
    /workspace/supabase/tests/playback-final-cdr-authority-upgrade-fixture.sql \
    >/dev/null
  m75_fixture_state="$("${m75_psql[@]}" -At -F '|' -c "
SELECT
 (SELECT count(*) FROM media.playback_actions
   WHERE id='a6750000-0000-4000-8000-000000000030'),
 (SELECT count(*) FROM media.playback_operations
   WHERE id='a6750000-0000-4000-8000-000000000040'),
 (SELECT count(*) FROM media.cdr_records
   WHERE cdr_record_id='a6750000-0000-4000-8000-000000000061'),
 (SELECT count(*) FROM media.playback_final_cdr_authorizations),
 (SELECT count(*) FROM media.session_actions
   WHERE id='a6670000-0000-4000-8000-000000000012');" )"
fi
[ "$m75_fixture_state" = '1|1|1|0|1' ] || {
  printf '075 concurrency requires exact post-attack fixture, found <%s>\n' \
    "$m75_fixture_state" >&2
  exit 1
}

m75_finance_before="$("${m75_psql[@]}" -At -F '|' -c "
SELECT (SELECT count(*) FROM billing.ledger_transactions),
       (SELECT count(*) FROM billing.wallet_holds),
       (SELECT count(*) FROM billing.provider_cdrs);" )"
m75_deadlocks_before="$("${m75_psql[@]}" -At -c \
  'SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()')"
m75_occurred_at="$("${m75_psql[@]}" -At -c \
  "SELECT media.cdr_timestamp_v1(date_trunc('microseconds',clock_timestamp()))")"

m75_apply_worker() {
  local app_name=$1 request_id=$2 output=$3 marker=$4 hold_seconds=$5
  M75_MARKER="$marker" PGAPPNAME="$app_name" \
    "${m75_psql[@]}" -At -v request_id="$request_id" \
      -v occurred_at="$m75_occurred_at" -v hold_seconds="$hold_seconds" \
      >"$output" <<'SQL'
BEGIN;
SET LOCAL lock_timeout='10s';
SET LOCAL statement_timeout='25s';
SELECT set_config('app.deployment_id',
         '30000000-0000-4000-8000-000000000001',true),
       set_config('app.tenant_id',
         '40000000-0000-4000-8000-00000000000a',true),
       set_config('app.actor_id',
         '95000000-0000-4000-8000-00000000000a',true),
       set_config('app.request_id',:'request_id',true)
\g /dev/null
SET SESSION AUTHORIZATION m75_concurrency_login;
SELECT decision FROM media.apply_completed_playback_final_cdr_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6751000-0000-4000-8000-000000000090',
  'a6751000-0000-4000-8000-000000000091',
  jsonb_build_object(
    'schema_version',1,
    'provider_record_identity_token',
      pg_catalog.concat('tok_',pg_catalog.repeat('d',16)),
    'vendor_semantic_sha256',repeat('b1',32),
    'source_artifact_sha256',repeat('b2',32),
    'provider_occurred_at',:'occurred_at',
    'authentication_evidence_id',
      'a6670000-0000-4000-8000-000000000045',
    'cdr_evidence_id','a6751000-0000-4000-8000-000000000092'
  ));
\! if [ -n "$M75_MARKER" ]; then touch "$M75_MARKER"; fi
SELECT pg_sleep(:'hold_seconds'::double precision) \g /dev/null
COMMIT;
SQL
}

# Pass the five causal outboxes to the private helper in deliberately reversed
# order, then hold migration 069's binding -> session -> source-action ->
# attempt -> lifecycle order.  The helper must normalize the outbox locks to
# one global UUID order; 075 waits without a reverse edge.
m75_xms_marker="$m75_tmp_dir/xms-locked"
M75_MARKER="$m75_xms_marker" PGAPPNAME=m75-xms-lifecycle-holder \
  "${m75_psql[@]}" -At >/dev/null <<'SQL' &
BEGIN;
SET LOCAL lock_timeout='10s';
SET LOCAL statement_timeout='20s';
SELECT set_config('app.deployment_id',
         '30000000-0000-4000-8000-000000000001',true),
       set_config('app.tenant_id',
         '40000000-0000-4000-8000-00000000000a',true)
\g /dev/null
SET LOCAL ROLE owner_media;
SELECT messaging.lock_media_outbox_rows_v1(
  '30000000-0000-4000-8000-000000000001',
  '40000000-0000-4000-8000-00000000000a',ARRAY[
    'a6750000-0000-4000-8000-000000000042',
    'a6750000-0000-4000-8000-000000000041',
    'a6750000-0000-4000-8000-000000000031',
    'a6670000-0000-4000-8000-000000000016',
    'a6670000-0000-4000-8000-000000000015'
  ]::uuid[]
) \g /dev/null
SELECT session_id FROM media.xms_session_bindings
 WHERE session_id='a6670000-0000-4000-8000-000000000013'
 FOR UPDATE \g /dev/null
SELECT id FROM media.sessions
 WHERE id='a6670000-0000-4000-8000-000000000013'
 FOR SHARE \g /dev/null
SELECT id FROM media.session_actions
 WHERE id='a6670000-0000-4000-8000-000000000012'
 FOR SHARE \g /dev/null
SELECT id FROM media.session_attempts
 WHERE id='a6670000-0000-4000-8000-000000000014'
 FOR SHARE \g /dev/null
SELECT session_id FROM media.session_lifecycle
 WHERE session_id='a6670000-0000-4000-8000-000000000013'
 FOR SHARE \g /dev/null
\! touch "$M75_MARKER"
SELECT pg_sleep(2) \g /dev/null
COMMIT;
SQL
m75_first=$!
m75_wait_marker "$m75_xms_marker"

# The reversed-input holder commits before the RPC-returned marker can appear.
# At that barrier no test pre-lock remains; the outbox lock probed below is
# therefore owned by the returned-but-uncommitted 075 transaction itself.
m75_apply_marker="$m75_tmp_dir/apply-returned"
m75_apply_worker m75-first-apply \
  a6751000-0000-4000-8000-000000000001 \
  "$m75_tmp_dir/apply-a" "$m75_apply_marker" 4 &
m75_second=$!
m75_wait_marker "$m75_apply_marker"

# An exact concurrent delivery must wait, then become an immutable replay.
m75_apply_worker m75-exact-replay \
  a6751000-0000-4000-8000-000000000002 \
  "$m75_tmp_dir/apply-b" '' 0 &
m75_third=$!

# The completed-operation outbox is among the exact causal rows locked by the
# already-returned RPC. A direct mutation cannot pass before commit.
m75_mutation_result="$(PGAPPNAME=m75-outbox-mutation \
  "${m75_psql[@]}" -At <<'SQL'
BEGIN;
SET LOCAL lock_timeout='500ms';
SET LOCAL statement_timeout='5s';
CREATE FUNCTION pg_temp.try_outbox_mutation() RETURNS text
LANGUAGE plpgsql AS $function$
DECLARE answer text;
BEGIN
  UPDATE messaging.outbox SET payload=payload
   WHERE id='a6750000-0000-4000-8000-000000000042';
  RETURN 'mutation-was-not-blocked';
EXCEPTION WHEN OTHERS THEN
  GET STACKED DIAGNOSTICS answer=RETURNED_SQLSTATE;
  RETURN answer;
END
$function$;
SELECT pg_temp.try_outbox_mutation();
ROLLBACK;
SQL
)"
[ "$m75_mutation_result" = '55P03' ] || {
  printf '075 returned-RPC outbox lock yielded <%s>, expected <55P03>\n' \
    "$m75_mutation_result" >&2
  exit 1
}

wait "$m75_first"; m75_first=
wait "$m75_second"; m75_second=
wait "$m75_third"; m75_third=
sort "$m75_tmp_dir/apply-a" "$m75_tmp_dir/apply-b" \
  >"$m75_tmp_dir/apply-got"
printf 'applied\nreplay\n' >"$m75_tmp_dir/apply-want"
cmp -s "$m75_tmp_dir/apply-want" "$m75_tmp_dir/apply-got" || {
  printf '075 concurrent exact decisions mismatch\n' >&2
  diff -u "$m75_tmp_dir/apply-want" "$m75_tmp_dir/apply-got" >&2 || true
  exit 1
}

m75_applied_state="$("${m75_psql[@]}" -At -F '|' -c "
SELECT
 (SELECT count(*) FROM media.playback_final_cdr_authorizations
   WHERE operation_id='a6750000-0000-4000-8000-000000000040'),
 (SELECT count(*) FROM media.cdr_records
   WHERE cdr_record_id='a6751000-0000-4000-8000-000000000091'),
 (SELECT count(*) FROM messaging.outbox
   WHERE id='a6751000-0000-4000-8000-000000000090'),
 (SELECT bool_and(media.verify_playback_final_cdr_authorization_v1(auth))
    FROM media.playback_final_cdr_authorizations AS auth
   WHERE operation_id='a6750000-0000-4000-8000-000000000040');" )"
[ "$m75_applied_state" = '1|1|1|t' ] || {
  printf '075 exact race durable state mismatch: <%s>\n' \
    "$m75_applied_state" >&2
  exit 1
}

# Build a second already-executing stop operation on the same playback action.
# This is bounded fixture setup; the real completion RPC below owns and holds
# action -> operation locks. The immutable old authorization must remain a
# valid replay after the newer fence wins, never deadlock with completion's
# reviewed order or bind itself to the action's mutable current watermark.
"${m75_psql[@]}" >/dev/null <<'SQL'
BEGIN;
SELECT set_config('app.deployment_id',
         '30000000-0000-4000-8000-000000000001',true),
       set_config('app.tenant_id',
         '40000000-0000-4000-8000-00000000000a',true),
       set_config('app.actor_id',
         '95000000-0000-4000-8000-00000000000a',true),
       set_config('app.request_id',
         'a6751000-0000-4000-8000-000000000010',true)
\g /dev/null
DO $fixture$
DECLARE
  requested_at timestamptz:=date_trunc(
    'microseconds',clock_timestamp()-interval '2 microseconds'
  );
  claimed_at timestamptz:=date_trunc(
    'microseconds',clock_timestamp()-interval '1 microsecond'
  );
  request_document jsonb:=jsonb_build_object(
    'schema_version',1,
    'operation_id','a6751000-0000-4000-8000-000000000100',
    'playback_action_id','a6750000-0000-4000-8000-000000000030',
    'asset_id','a6750000-0000-4000-8000-000000000022',
    'operation','stop','grant_id',NULL,'expected_action_version',4
  );
  request_payload bytea;
BEGIN
  request_payload:=media.safe_media_outbox_envelope_v1(
    'a6751000-0000-4000-8000-000000000101',
    'media.playback_operation_requested',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a6750000-0000-4000-8000-000000000030',
    'a6670000-0000-4000-8000-000000000013',
    'a6750000-0000-4000-8000-000000000031',requested_at,
    jsonb_build_object(
      'operation_id','a6751000-0000-4000-8000-000000000100',
      'playback_action_id','a6750000-0000-4000-8000-000000000030',
      'asset_id','a6750000-0000-4000-8000-000000000022',
      'operation','stop','grant_id',NULL,'expected_action_version',4,
      'site_id','site-primary','deployment_epoch',7
    )
  );
  PERFORM set_config('session_replication_role','replica',true);
  INSERT INTO media.playback_operations(
    deployment_id,tenant_id,id,playback_action_id,asset_id,grant_id,
    request_event_id,result_event_id,operation_kind,idempotency_key,
    request_hash,claim_hash,request_document,site_id,deployment_epoch,
    action_fence_version,pinned_hmac_key_version,state,result_hash,
    result_document,request_outbox_payload_sha256,
    result_outbox_payload_sha256,requested_at,claimed_at,completed_at,
    updated_at
  ) VALUES(
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a6751000-0000-4000-8000-000000000100',
    'a6750000-0000-4000-8000-000000000030',
    'a6750000-0000-4000-8000-000000000022',NULL,
    'a6751000-0000-4000-8000-000000000101',
    'a6751000-0000-4000-8000-000000000102','stop',
    'idem_075_completion_race_stop',decode(repeat('c1',32),'hex'),
    decode(repeat('c2',32),'hex'),request_document,'site-primary',7,
    6,NULL,'executing',NULL,NULL,extensions.digest(request_payload,'sha256'),
    NULL,requested_at,claimed_at,NULL,claimed_at
  );
  UPDATE media.playback_actions
     SET state='stop_executing',version=6,
         last_operation_id='a6751000-0000-4000-8000-000000000100',
         updated_at=claimed_at
   WHERE id='a6750000-0000-4000-8000-000000000030';
  INSERT INTO media.identity_registry(
    deployment_id,tenant_id,identity_id,identity_kind,action_id,created_at
  ) VALUES
    ('30000000-0000-4000-8000-000000000001',
     '40000000-0000-4000-8000-00000000000a',
     'a6751000-0000-4000-8000-000000000100','playback_operation',
     'a6670000-0000-4000-8000-000000000012',requested_at),
    ('30000000-0000-4000-8000-000000000001',
     '40000000-0000-4000-8000-00000000000a',
     'a6751000-0000-4000-8000-000000000101','playback_event',
     'a6670000-0000-4000-8000-000000000012',requested_at),
    ('30000000-0000-4000-8000-000000000001',
     '40000000-0000-4000-8000-00000000000a',
     'a6751000-0000-4000-8000-000000000102','playback_event',
     'a6670000-0000-4000-8000-000000000012',requested_at);
  INSERT INTO messaging.outbox(
    deployment_id,tenant_id,id,aggregate_type,aggregate_id,topic,
    partition_key,payload,deployment_epoch,created_at,available_at
  ) VALUES(
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a6751000-0000-4000-8000-000000000101','media_playback',
    'a6750000-0000-4000-8000-000000000030',
    'media.playback_operation_requested.v1',
    '40000000-0000-4000-8000-00000000000a:'
      ||'a6750000-0000-4000-8000-000000000030',
    request_payload,7,requested_at,requested_at
  );
  PERFORM set_config('session_replication_role','origin',true);
END
$fixture$;
COMMIT;
SQL

m75_completion_marker="$m75_tmp_dir/completion-returned"
M75_MARKER="$m75_completion_marker" \
PGAPPNAME=m75-real-completion-holder "${m75_psql[@]}" -At \
  >"$m75_tmp_dir/completion" <<'SQL' &
BEGIN;
SET LOCAL lock_timeout='10s';
SET LOCAL statement_timeout='20s';
SELECT set_config('app.deployment_id',
         '30000000-0000-4000-8000-000000000001',true),
       set_config('app.tenant_id',
         '40000000-0000-4000-8000-00000000000a',true),
       set_config('app.actor_id',
         '95000000-0000-4000-8000-00000000000a',true),
       set_config('app.request_id',
         'a6751000-0000-4000-8000-000000000011',true)
\g /dev/null
SET SESSION AUTHORIZATION m75_concurrency_login;
SELECT decision FROM media.complete_playback_operation_v1(
  '40000000-0000-4000-8000-00000000000a','site-primary',7,
  'a6751000-0000-4000-8000-000000000100',
  'a6751000-0000-4000-8000-000000000101',
  'a6751000-0000-4000-8000-000000000102',
  decode(repeat('c2',32),'hex'),
  jsonb_build_object(
    'schema_version',1,
    'operation_id','a6751000-0000-4000-8000-000000000100',
    'outcome','succeeded','playback_state','stopped',
    'canonical_error',NULL,'reconciliation_required',false
  ),date_trunc('microseconds',clock_timestamp()));
\! touch "$M75_MARKER"
SELECT pg_sleep(3) \g /dev/null
COMMIT;
SQL
m75_first=$!
m75_wait_marker "$m75_completion_marker"

PGAPPNAME=m75-vs-real-completion "${m75_psql[@]}" -At \
  -v occurred_at="$m75_occurred_at" \
  >"$m75_tmp_dir/completion-conflict" <<'SQL' &
BEGIN;
SET LOCAL lock_timeout='10s';
SET LOCAL statement_timeout='20s';
SELECT set_config('app.deployment_id',
         '30000000-0000-4000-8000-000000000001',true),
       set_config('app.tenant_id',
         '40000000-0000-4000-8000-00000000000a',true),
       set_config('app.actor_id',
         '95000000-0000-4000-8000-00000000000a',true),
       set_config('app.request_id',
         'a6751000-0000-4000-8000-000000000012',true)
\g /dev/null
SET SESSION AUTHORIZATION m75_concurrency_login;
SELECT decision FROM media.apply_completed_playback_final_cdr_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6751000-0000-4000-8000-000000000090',
  'a6751000-0000-4000-8000-000000000091',
  jsonb_build_object(
    'schema_version',1,
    'provider_record_identity_token',
      pg_catalog.concat('tok_',pg_catalog.repeat('d',16)),
    'vendor_semantic_sha256',repeat('b1',32),
    'source_artifact_sha256',repeat('b2',32),
    'provider_occurred_at',:'occurred_at',
    'authentication_evidence_id',
      'a6670000-0000-4000-8000-000000000045',
    'cdr_evidence_id','a6751000-0000-4000-8000-000000000092'
  ));
COMMIT;
SQL
m75_second=$!

wait "$m75_first"; m75_first=
wait "$m75_second"; m75_second=
grep -qx completed "$m75_tmp_dir/completion"
grep -qx replay "$m75_tmp_dir/completion-conflict"

m75_historical_state="$("${m75_psql[@]}" -At -F '|' <<'SQL'
BEGIN;
SELECT set_config('app.deployment_id',
         '30000000-0000-4000-8000-000000000001',true),
       set_config('app.tenant_id',
         '40000000-0000-4000-8000-00000000000a',true),
       set_config('app.actor_id',
         '95000000-0000-4000-8000-00000000000a',true),
       set_config('app.request_id',
         'a6751000-0000-4000-8000-000000000013',true)
\g /dev/null
SET SESSION AUTHORIZATION m75_concurrency_login;
SELECT authorization_document->>'action_fence_version',
       authorization_document->>'cdr_event_id',
       authorization_document->>'cdr_record_id'
  FROM media.lookup_playback_final_cdr_authorization_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a6750000-0000-4000-8000-000000000040',
    'a6751000-0000-4000-8000-000000000091'
  );
COMMIT;
SQL
)"
[ "$m75_historical_state" = \
  '4|a6751000-0000-4000-8000-000000000090|a6751000-0000-4000-8000-000000000091' ] || {
  printf '075 historical authorization failed after legitimate stop: <%s>\n' \
    "$m75_historical_state" >&2
  exit 1
}
[ "$("${m75_psql[@]}" -At -F '|' -c "
SELECT state,version,last_operation_id
  FROM media.playback_actions
 WHERE id='a6750000-0000-4000-8000-000000000030';")" = \
  'stopped|7|a6751000-0000-4000-8000-000000000100' ] || {
  printf '075 real stop completion did not advance the mutable action watermark\n' >&2
  exit 1
}

m75_deadlocks_after="$("${m75_psql[@]}" -At -c \
  'SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()')"
[ "$m75_deadlocks_before" = "$m75_deadlocks_after" ] || {
  printf '075 concurrency introduced a PostgreSQL deadlock (%s -> %s)\n' \
    "$m75_deadlocks_before" "$m75_deadlocks_after" >&2
  exit 1
}

m75_finance_after="$("${m75_psql[@]}" -At -F '|' -c "
SELECT (SELECT count(*) FROM billing.ledger_transactions),
       (SELECT count(*) FROM billing.wallet_holds),
       (SELECT count(*) FROM billing.provider_cdrs);" )"
[ "$m75_finance_before" = "$m75_finance_after" ] || {
  printf '075 concurrency mutated financial state (%s -> %s)\n' \
    "$m75_finance_before" "$m75_finance_after" >&2
  exit 1
}

printf '%s\n' \
  'playback final CDR concurrency: passed (exact=applied/replay, outbox_lock=55P03, completion_deadlocks=0, xms_deadlocks=0)'
