#!/usr/bin/env bash
set -euo pipefail

deployment_id='30000000-0000-4000-8000-000000000001'
service_actor_id='95000000-0000-4000-8000-00000000000a'
work_dir="$(mktemp -d /tmp/dialogic-authority-v2-concurrency.XXXXXX)"
dialogic072_role_created=false

cleanup() {
  psql -X -q -v ON_ERROR_STOP=1 -U supabase_admin -d postgres \
    -c 'TRUNCATE media.dialogic_customer_authority_v2_high_water' \
    >/dev/null 2>&1 || true
  if [ "$dialogic072_role_created" = true ]; then
    psql -X -q -v ON_ERROR_STOP=1 -U supabase_admin -d postgres \
      -c 'DROP ROLE sms_test_dialogic072_gateway_login' >/dev/null || {
        printf 'dialogic 072 safe-login cleanup failed\n' >&2
        return 1
      }
    dialogic072_role_created=false
  fi
  case "$work_dir" in
    /tmp/dialogic-authority-v2-concurrency.*) rm -rf -- "$work_dir" ;;
    *) printf 'refusing unsafe concurrency cleanup path\n' >&2 ;;
  esac
}
trap cleanup EXIT HUP INT TERM

psql -X -q -v ON_ERROR_STOP=1 -U supabase_admin -d postgres >/dev/null <<'SQL'
BEGIN;
CREATE ROLE sms_test_dialogic072_gateway_login
  LOGIN INHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
GRANT svc_media_gateway TO sms_test_dialogic072_gateway_login
  WITH ADMIN FALSE, INHERIT TRUE, SET TRUE;
COMMIT;
SQL
dialogic072_role_created=true

repeat_hex_digit() {
  local digit="$1"
  printf '%*s' 64 '' | tr ' ' "$digit"
}

scope_hex() {
  local group="$1"
  local ordinality="$2"
  printf '%060d%02x%02x' 0 "$group" "$ordinality"
}

snapshot_uuid() {
  local generation="$1"
  local ordinality="$2"
  printf '72000000-0000-4000-8000-%012d' \
    "$((generation * 100 + ordinality))"
}

build_transition() {
  local group="$1"
  local revocation_sequence="$2"
  local generation="$3"
  local previous_sequence="$4"
  local previous_generation="$5"
  local decision_sequence="$6"
  local reverse_order="$7"
  local digest previous_digest previous_json decisions use ordinality item
  local -a uses=(
    runtime_binding
    endpoint_resolver
    effect_profile_authorizer
    sdp_policy
    media_route_policy
    video_only_3pcc_attestor
    production_create_safety_attestor
    profile_health_attestor
  )

  digest="$(repeat_hex_digit "$generation")"
  if [ "$previous_sequence" = 'null' ]; then
    previous_json='null'
  else
    previous_digest="$(repeat_hex_digit "$previous_generation")"
    printf -v previous_json \
      '{"scope_sha256":"%s","sequence":%s,"snapshot_id":"%s","snapshot_sha256":"%s"}' \
      "$(scope_hex "$group" 0)" "$previous_sequence" \
      "$(snapshot_uuid "$previous_generation" 99)" "$previous_digest"
  fi

  decisions=''
  if [ "$reverse_order" = 'true' ]; then
    for ((ordinality=8; ordinality>=1; ordinality--)); do
      use="${uses[ordinality-1]}"
      printf -v item \
        '{"kind":"decision","use":"%s","scope_sha256":"%s","sequence":%s,"snapshot_id":"%s","snapshot_sha256":"%s"}' \
        "$use" "$(scope_hex "$group" "$ordinality")" \
        "$decision_sequence" "$(snapshot_uuid "$generation" "$ordinality")" \
        "$digest"
      decisions="${decisions}${decisions:+,}${item}"
    done
  else
    for ((ordinality=1; ordinality<=8; ordinality++)); do
      use="${uses[ordinality-1]}"
      printf -v item \
        '{"kind":"decision","use":"%s","scope_sha256":"%s","sequence":%s,"snapshot_id":"%s","snapshot_sha256":"%s"}' \
        "$use" "$(scope_hex "$group" "$ordinality")" \
        "$decision_sequence" "$(snapshot_uuid "$generation" "$ordinality")" \
        "$digest"
      decisions="${decisions}${decisions:+,}${item}"
    done
  fi

  printf \
    '{"version":1,"revocation":{"kind":"revocation","scope_sha256":"%s","sequence":%s,"snapshot_id":"%s","snapshot_sha256":"%s","previous_revocation":%s},"decisions":[%s]}' \
    "$(scope_hex "$group" 0)" "$revocation_sequence" \
    "$(snapshot_uuid "$generation" 99)" "$digest" "$previous_json" \
    "$decisions"
}

rpc_worker() {
  local payload="$1"
  local stdout_file="$2"
  local stderr_file="$3"
  PGOPTIONS='-c lock_timeout=10s -c statement_timeout=20s' \
    psql -X -Atq -U supabase_admin -d postgres \
      -v payload="$payload" \
      -v deployment_id="$deployment_id" \
      -v service_actor_id="$service_actor_id" \
      >"$stdout_file" 2>"$stderr_file" <<'SQL'
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_catalog.pg_advisory_lock(720072,1)
\g /dev/null
SELECT pg_catalog.pg_advisory_unlock(720072,1)
\g /dev/null
SELECT pg_catalog.set_config('app.deployment_id', :'deployment_id', true),
       pg_catalog.set_config('app.tenant_id', '', true),
       pg_catalog.set_config('app.actor_id', :'service_actor_id', true),
       pg_catalog.set_config('app.request_id', :'service_actor_id', true)
\g /dev/null
SET SESSION AUTHORIZATION sms_test_dialogic072_gateway_login;
SET LOCAL ROLE svc_media_gateway;
-- Expected conflicts are captured only around the RPC. A failed barrier or
-- context setup must report its original error, not a misleading later 25P02.
\set ON_ERROR_STOP off
SELECT media.commit_dialogic_customer_authority_v2_high_water_v1(
  :'deployment_id'::uuid, :'service_actor_id'::uuid, :'payload'::json
);
\if :ERROR
\echo :SQLSTATE
ROLLBACK;
\else
COMMIT;
\endif
SQL
}

start_pair_gate() {
  local label="$1"
  local attempt granted

  PGAPPNAME='dialogic-v2-high-water-start-gate' \
    PGOPTIONS='-c statement_timeout=10s' \
    psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres \
      -c 'SELECT pg_catalog.pg_advisory_lock(720072,1); SELECT pg_catalog.pg_sleep(5)' \
      >"$work_dir/${label}-gate.out" 2>"$work_dir/${label}-gate.err" &
  pair_gate_pid=$!

  granted=0
  for attempt in $(seq 1 100); do
    granted="$(
      psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c \
        "SELECT count(*) FROM pg_catalog.pg_locks
          WHERE locktype='advisory' AND classid='720072'::oid
            AND objid='1'::oid AND objsubid=2 AND granted"
    )"
    [ "$granted" -eq 1 ] && return
    sleep 0.02
  done
  printf '%s start gate was not acquired\n' "$label" >&2
  sed -n '1,20p' "$work_dir/${label}-gate.err" >&2
  exit 1
}

assert_pair_waiting() {
  local label="$1"
  local attempt waiting
  waiting=0
  for attempt in $(seq 1 100); do
    waiting="$(
      psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c \
        "SELECT count(*) FROM pg_catalog.pg_locks
          WHERE locktype='advisory' AND classid='720072'::oid
            AND objid='1'::oid AND objsubid=2 AND NOT granted"
    )"
    if [ "$waiting" -eq 2 ]; then
      pair_waiters_observed=2
      return
    fi
    sleep 0.02
  done
  printf '%s did not place both sessions behind the PostgreSQL start gate (waiters=%s)\n' \
    "$label" "$waiting" >&2
  exit 1
}

run_pair() {
  local label="$1"
  local first_payload="$2"
  local second_payload="$3"
  local first_pid second_pid

  start_pair_gate "$label"
  rpc_worker "$first_payload" "$work_dir/${label}-a.out" \
    "$work_dir/${label}-a.err" &
  first_pid=$!
  rpc_worker "$second_payload" "$work_dir/${label}-b.out" \
    "$work_dir/${label}-b.err" &
  second_pid=$!

  assert_pair_waiting "$label"
  if ! wait "$pair_gate_pid"; then
    printf '%s start gate failed\n' "$label" >&2
    sed -n '1,20p' "$work_dir/${label}-gate.err" >&2
    exit 1
  fi

  if ! wait "$first_pid"; then
    printf '%s first worker failed\n' "$label" >&2
    sed -n '1,20p' "$work_dir/${label}-a.err" >&2
    exit 1
  fi
  if ! wait "$second_pid"; then
    printf '%s second worker failed\n' "$label" >&2
    sed -n '1,20p' "$work_dir/${label}-b.err" >&2
    exit 1
  fi

  pair_outcomes="$(
    awk 'NF { print }' "$work_dir/${label}-a.out" \
      "$work_dir/${label}-b.out" | sort
  )"
}

state_summary() {
  psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c \
    "SELECT count(*)||'|'||
       count(DISTINCT (right(snapshot_id::text,12)::bigint/100))||'|'||
       min(right(snapshot_id::text,12)::bigint/100)||'|'||
       count(DISTINCT encode(complete_envelope_sha256,'hex'))||'|'||
       min(encode(complete_envelope_sha256,'hex'))||'|'||
       min(sequence) FILTER (WHERE record_kind='revocation')||'|'||
       min(sequence) FILTER (WHERE record_kind='decision')
       FROM media.dialogic_customer_authority_v2_high_water"
}

assert_state() {
  local generation="$1"
  local revocation_sequence="$2"
  local decision_sequence="$3"
  local actual expected
  actual="$(state_summary)"
  expected="9|1|${generation}|1|$(repeat_hex_digit "$generation")|${revocation_sequence}|${decision_sequence}"
  if [ "$actual" != "$expected" ]; then
    printf 'high-water state is partial or mixed: expected %s, got %s\n' \
      "$expected" "$actual" >&2
    exit 1
  fi
}

clear_state() {
  psql -X -q -v ON_ERROR_STOP=1 -U supabase_admin -d postgres \
    -c 'TRUNCATE media.dialogic_customer_authority_v2_high_water'
}

deadlocks_before="$(
  psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres \
    -c "SELECT deadlocks FROM pg_stat_database WHERE datname='postgres'"
)"
pair_waiters_observed=0

clear_state
exact_genesis="$(build_transition 1 1 1 null 0 5 false)"
zero_digest="$(repeat_hex_digit 0)"
zero_scope_payload="${exact_genesis/$(scope_hex 1 0)/$zero_digest}"
rpc_worker "$zero_scope_payload" "$work_dir/zero-scope.out" \
  "$work_dir/zero-scope.err"
if [ "$(awk 'NF { print }' "$work_dir/zero-scope.out")" != '22023' ]; then
  printf 'all-zero scope digest was not rejected: %s\n' \
    "$(cat "$work_dir/zero-scope.out")" >&2
  exit 1
fi
zero_envelope_payload="${exact_genesis/$(repeat_hex_digit 1)/$zero_digest}"
rpc_worker "$zero_envelope_payload" "$work_dir/zero-envelope.out" \
  "$work_dir/zero-envelope.err"
if [ "$(awk 'NF { print }' "$work_dir/zero-envelope.out")" != '22023' ]; then
  printf 'all-zero envelope digest was not rejected: %s\n' \
    "$(cat "$work_dir/zero-envelope.out")" >&2
  exit 1
fi
if [ "$(psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres \
  -c 'SELECT count(*) FROM media.dialogic_customer_authority_v2_high_water')" != '0' ]; then
  printf 'zero-digest negative cases changed durable high-water state\n' >&2
  exit 1
fi
run_pair exact-genesis "$exact_genesis" "$exact_genesis"
if [ "$pair_outcomes" != $'t\nt' ]; then
  printf 'two exact concurrent genesis calls were not idempotent: %s\n' \
    "$pair_outcomes" >&2
  exit 1
fi
assert_state 1 1 5

clear_state
conflicting_genesis_a="$(build_transition 2 1 2 null 0 5 false)"
conflicting_genesis_b="$(build_transition 2 1 3 null 0 5 true)"
run_pair conflicting-genesis "$conflicting_genesis_a" "$conflicting_genesis_b"
if [ "$pair_outcomes" != $'23514\nt' ]; then
  printf 'conflicting concurrent genesis did not have one full winner: %s\n' \
    "$pair_outcomes" >&2
  exit 1
fi
genesis_winner="$(
  psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c \
    "SELECT min(right(snapshot_id::text,12)::bigint/100)
       FROM media.dialogic_customer_authority_v2_high_water"
)"
case "$genesis_winner" in 2|3) ;; *)
  printf 'conflicting genesis winner generation is invalid: %s\n' \
    "$genesis_winner" >&2
  exit 1
esac
assert_state "$genesis_winner" 1 5

clear_state
advance_base="$(build_transition 3 1 4 null 0 10 false)"
run_pair advance-seed "$advance_base" "$advance_base"
if [ "$pair_outcomes" != $'t\nt' ]; then
  printf 'advance seed was not an exact idempotent genesis: %s\n' \
    "$pair_outcomes" >&2
  exit 1
fi
assert_state 4 1 10

conflicting_advance_a="$(build_transition 3 2 5 1 4 11 false)"
conflicting_advance_b="$(build_transition 3 2 6 1 4 11 true)"
run_pair conflicting-advance "$conflicting_advance_a" "$conflicting_advance_b"
if [ "$pair_outcomes" != $'23514\nt' ]; then
  printf 'conflicting concurrent advance did not have one full winner: %s\n' \
    "$pair_outcomes" >&2
  exit 1
fi
advance_winner="$(
  psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c \
    "SELECT min(right(snapshot_id::text,12)::bigint/100)
       FROM media.dialogic_customer_authority_v2_high_water"
)"
case "$advance_winner" in 5|6) ;; *)
  printf 'conflicting advance winner generation is invalid: %s\n' \
    "$advance_winner" >&2
  exit 1
esac
assert_state "$advance_winner" 2 11

deadlocks_after="$(
  psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres \
    -c "SELECT deadlocks FROM pg_stat_database WHERE datname='postgres'"
)"
if [ "$deadlocks_after" != "$deadlocks_before" ] ||
   [ "$pair_waiters_observed" -ne 2 ]; then
  printf 'high-water concurrency increased deadlocks: before=%s after=%s\n' \
    "$deadlocks_before" "$deadlocks_after" >&2
  exit 1
fi

printf 'Dialogic authority v2 high-water concurrency: passed (zero_digest=2x22023, start_barrier_waiters=2, exact_replay=2, conflicting_genesis=1x23514, conflicting_advance=1x23514, rows=9, mixed=false, deadlocks_delta=0)\n'
