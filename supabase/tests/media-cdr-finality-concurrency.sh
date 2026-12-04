#!/usr/bin/env bash
set -euo pipefail

cdr_tmp_dir="$(mktemp -d /tmp/media-cdr-finality-race.XXXXXX)"
first= second=
cleanup_cdr_race() {
  for child in "$first" "$second"; do
    [ -z "$child" ] || kill "$child" 2>/dev/null || true
  done
  for child in "$first" "$second"; do
    [ -z "$child" ] || wait "$child" 2>/dev/null || true
  done
  case "$cdr_tmp_dir" in
    /tmp/media-cdr-finality-race.*) rm -rf -- "$cdr_tmp_dir" ;;
    *) printf 'unsafe CDR race cleanup path\n' >&2; return 1 ;;
  esac
}
trap cleanup_cdr_race EXIT HUP INT TERM

cdr_psql=(psql -X -q -v ON_ERROR_STOP=1 \
  -U "${MEDIA_CDR_PSQL_USER:-supabase_admin}" \
  -d "${MEDIA_CDR_PSQL_DATABASE:-postgres}")

"${cdr_psql[@]}" -f \
  /workspace/supabase/tests/media-cdr-finality-upgrade-fixture.sql >/dev/null

cdr_time="$("${cdr_psql[@]}" -At -c \
  "SELECT to_char(statement_timestamp()-interval '1 minute','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')")"
deadlocks_before="$("${cdr_psql[@]}" -At -c \
  "SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()")"

cdr_worker() {
  local app_name=$1 request_id=$2 event_id=$3 record_id=$4 token=$5
  local semantic=$6 artifact=$7 finality=$8 parent=$9 evidence=${10}
  local output=${11}
  PGAPPNAME="$app_name" "${cdr_psql[@]}" -At \
    -v request_id="$request_id" -v event_id="$event_id" \
    -v record_id="$record_id" -v token="$token" \
    -v semantic="$semantic" -v artifact="$artifact" \
    -v finality="$finality" -v parent="$parent" \
    -v evidence="$evidence" -v occurred="$cdr_time" >"$output" <<'SQL'
BEGIN;
SET LOCAL lock_timeout='10s';
SET LOCAL statement_timeout='20s';
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),
       set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),
       set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),
       set_config('app.request_id',:'request_id',true) \g /dev/null
CREATE FUNCTION pg_temp.try_cdr(
  candidate_event uuid,candidate_record uuid,candidate_token text,
  candidate_semantic text,candidate_artifact text,candidate_finality text,
  candidate_parent text,candidate_evidence uuid,candidate_occurred text
) RETURNS text LANGUAGE plpgsql AS $function$
DECLARE result text;
BEGIN
  SELECT decision INTO result FROM media.apply_session_cdr_v1(
    '40000000-0000-4000-8000-00000000000a','site-primary',7,
    'a6680000-0000-4000-8000-000000000013',
    candidate_event,candidate_record,
    jsonb_build_object(
      'schema_version',1,
      'deployment_id','30000000-0000-4000-8000-000000000001',
      'tenant_id','40000000-0000-4000-8000-00000000000a',
      'session_id','a6680000-0000-4000-8000-000000000013',
      'event_id',candidate_event,'cdr_record_id',candidate_record,
      'provider_record_identity_token',candidate_token,
      'vendor_semantic_sha256',candidate_semantic,
      'source_artifact_sha256',candidate_artifact,
      'finality',candidate_finality,
      'correction_of',CASE WHEN candidate_parent='' THEN 'null'::jsonb
                           ELSE to_jsonb(candidate_parent::uuid) END,
      'provider_occurred_at',candidate_occurred,
      'authentication_evidence_id','a6680000-0000-4000-8000-000000000045',
      'cdr_evidence_id',candidate_evidence));
  RETURN result;
EXCEPTION WHEN check_violation THEN
  RETURN 'conflict';
END
$function$;
-- Migration 075 makes the generic CDR writer an owner-only internal
-- primitive.  This legacy finality race exercises that primitive directly;
-- the production gateway path is covered by the causal playback wrapper.
SET LOCAL ROLE owner_media;
SELECT pg_temp.try_cdr(
  :'event_id'::uuid,:'record_id'::uuid,:'token',:'semantic',:'artifact',
  :'finality',:'parent',:'evidence'::uuid,:'occurred');
COMMIT;
SQL
}

repeat_pair() {
  local pair=$1 output= index
  for index in $(seq 1 32); do output+=$pair; done
  printf '%s' "$output"
}

legacy_completion_worker() {
  local output=$1
  PGAPPNAME=cdr-legacy-complete "${cdr_psql[@]}" -At >"$output" <<'SQL'
BEGIN;
SET LOCAL lock_timeout='10s';
SET LOCAL statement_timeout='20s';
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),
       set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),
       set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),
       set_config('app.request_id','a6691000-0000-4000-8000-000000000060',true) \g /dev/null
SET LOCAL session_replication_role=replica;
UPDATE media.session_actions
   SET updated_at=updated_at
 WHERE id='a6680000-0000-4000-8000-000000000012';
SET LOCAL session_replication_role=origin;
SELECT pg_advisory_xact_lock(491889588020699999::bigint);
SELECT pg_sleep(5);
SET LOCAL ROLE svc_media_gateway;
SELECT decision FROM media.complete_session_action_v2(
 '40000000-0000-4000-8000-00000000000a',
 'a6680000-0000-4000-8000-000000000012',
 'a6680000-0000-4000-8000-000000000015',
 'a6680000-0000-4000-8000-000000000016',
 decode(repeat('84',32),'hex'),decode(repeat('99',32),'hex'),
 jsonb_build_object(
   'outcome','accepted','session_state','active','canonical_error',NULL,
   'reconciliation_required',false),
 clock_timestamp(),
 'a6691000-0000-4000-8000-000000000062',
 'a6691000-0000-4000-8000-000000000063');
COMMIT;
SQL
}

# Reproduce the legacy action-row -> identity_registry order against the 069
# binding/action -> identity_registry order. The pre-fix SRX placement would
# deadlock; the reviewed order lets the legacy completion commit first.
legacy_completion_worker "$cdr_tmp_dir/legacy-complete" & first=$!
legacy_ready=waiting
for probe in $(seq 1 100); do
  legacy_ready="$("${cdr_psql[@]}" -At -c \
    "SELECT CASE WHEN pg_try_advisory_lock(491889588020699999::bigint) THEN 'waiting' ELSE 'ready' END")"
  [ "$legacy_ready" != ready ] || break
  sleep 0.05
done
[ "$legacy_ready" = ready ]

cdr_worker cdr-legacy-order a6691000-0000-4000-8000-000000000061 \
  a6691000-0000-4000-8000-000000000064 \
  a6691000-0000-4000-8000-000000000065 tok_cdr_legacy_order_069 \
  "$(repeat_pair 64)" "$(repeat_pair 65)" provisional '' \
  a6691000-0000-4000-8000-000000000066 \
  "$cdr_tmp_dir/legacy-cdr" & second=$!
wait "$first"; first=
wait "$second"; second=
grep -qx different_hash_quarantined "$cdr_tmp_dir/legacy-complete"
grep -qx applied "$cdr_tmp_dir/legacy-cdr"
[ "$("${cdr_psql[@]}" -At -c \
  "SELECT (SELECT count(*) FROM media.identity_registry WHERE identity_id IN('a6691000-0000-4000-8000-000000000062','a6691000-0000-4000-8000-000000000063'))||'|'||(SELECT count(*) FROM media.cdr_records WHERE cdr_record_id='a6691000-0000-4000-8000-000000000065')")" = '2|1' ]

# Exact concurrent delivery commits one row/outbox and returns one replay.
cdr_worker cdr-exact-a a6691000-0000-4000-8000-000000000001 \
  a6691000-0000-4000-8000-000000000010 \
  a6691000-0000-4000-8000-000000000011 tok_cdr_race_exact_069 \
  "$(repeat_pair 11)" "$(repeat_pair 12)" provisional '' \
  a6691000-0000-4000-8000-000000000012 "$cdr_tmp_dir/exact-a" & first=$!
cdr_worker cdr-exact-b a6691000-0000-4000-8000-000000000002 \
  a6691000-0000-4000-8000-000000000010 \
  a6691000-0000-4000-8000-000000000011 tok_cdr_race_exact_069 \
  "$(repeat_pair 11)" "$(repeat_pair 12)" provisional '' \
  a6691000-0000-4000-8000-000000000012 "$cdr_tmp_dir/exact-b" & second=$!
wait "$first"; first=; wait "$second"; second=
sort "$cdr_tmp_dir/exact-a" "$cdr_tmp_dir/exact-b" >"$cdr_tmp_dir/got"
printf 'applied\nreplay\n' >"$cdr_tmp_dir/want"
cmp -s "$cdr_tmp_dir/want" "$cdr_tmp_dir/got"
[ "$("${cdr_psql[@]}" -At -c \
  "SELECT (SELECT count(*) FROM media.cdr_records WHERE provider_record_identity_token='tok_cdr_race_exact_069')||'|'||(SELECT count(*) FROM messaging.outbox WHERE id='a6691000-0000-4000-8000-000000000010')")" = '1|1' ]

# Same provider identity and semantic fact, different receipt provenance: one
# applied and one first-provenance replay, never two durable records.
cdr_worker cdr-semantic-a a6691000-0000-4000-8000-000000000003 \
  a6691000-0000-4000-8000-000000000020 \
  a6691000-0000-4000-8000-000000000021 tok_cdr_race_semantic_069 \
  "$(repeat_pair 21)" "$(repeat_pair 22)" provisional '' \
  a6691000-0000-4000-8000-000000000022 "$cdr_tmp_dir/semantic-a" & first=$!
cdr_worker cdr-semantic-b a6691000-0000-4000-8000-000000000004 \
  a6691000-0000-4000-8000-000000000023 \
  a6691000-0000-4000-8000-000000000024 tok_cdr_race_semantic_069 \
  "$(repeat_pair 21)" "$(repeat_pair 25)" provisional '' \
  a6691000-0000-4000-8000-000000000025 "$cdr_tmp_dir/semantic-b" & second=$!
wait "$first"; first=; wait "$second"; second=
sort "$cdr_tmp_dir/semantic-a" "$cdr_tmp_dir/semantic-b" >"$cdr_tmp_dir/got"
printf 'applied\nreplay\n' >"$cdr_tmp_dir/want"
cmp -s "$cdr_tmp_dir/want" "$cdr_tmp_dir/got"
[ "$("${cdr_psql[@]}" -At -c \
  "SELECT count(*) FROM media.cdr_records WHERE provider_record_identity_token='tok_cdr_race_semantic_069'")" = '1' ]

# Cross-kind UUID swap must serialize in one common canonical UUID namespace;
# one write wins and the other conflicts without a unique-index deadlock.
cdr_worker cdr-swap-a a6691000-0000-4000-8000-000000000005 \
  a6691000-0000-4000-8000-000000000030 \
  a6691000-0000-4000-8000-000000000031 tok_cdr_race_swap_a_069 \
  "$(repeat_pair 31)" "$(repeat_pair 32)" provisional '' \
  a6691000-0000-4000-8000-000000000032 "$cdr_tmp_dir/swap-a" & first=$!
cdr_worker cdr-swap-b a6691000-0000-4000-8000-000000000006 \
  a6691000-0000-4000-8000-000000000031 \
  a6691000-0000-4000-8000-000000000030 tok_cdr_race_swap_b_069 \
  "$(repeat_pair 33)" "$(repeat_pair 34)" provisional '' \
  a6691000-0000-4000-8000-000000000034 "$cdr_tmp_dir/swap-b" & second=$!
wait "$first"; first=; wait "$second"; second=
sort "$cdr_tmp_dir/swap-a" "$cdr_tmp_dir/swap-b" >"$cdr_tmp_dir/got"
printf 'applied\nconflict\n' >"$cdr_tmp_dir/want"
cmp -s "$cdr_tmp_dir/want" "$cdr_tmp_dir/got"
[ "$("${cdr_psql[@]}" -At -c \
  "SELECT count(*) FROM media.cdr_records WHERE event_id IN('a6691000-0000-4000-8000-000000000030','a6691000-0000-4000-8000-000000000031')")" = '1' ]

# Apply one final root, then race two corrections against that historical
# parent. Both survive as separate current heads; neither becomes a winner.
cdr_worker cdr-root a6691000-0000-4000-8000-000000000007 \
  a6691000-0000-4000-8000-000000000040 \
  a6691000-0000-4000-8000-000000000041 tok_cdr_race_root_069 \
  "$(repeat_pair 41)" "$(repeat_pair 42)" final '' \
  a6691000-0000-4000-8000-000000000042 "$cdr_tmp_dir/root"
grep -qx applied "$cdr_tmp_dir/root"
cdr_worker cdr-branch-a a6691000-0000-4000-8000-000000000008 \
  a6691000-0000-4000-8000-000000000043 \
  a6691000-0000-4000-8000-000000000044 tok_cdr_race_branch_a_069 \
  "$(repeat_pair 43)" "$(repeat_pair 44)" correction \
  a6691000-0000-4000-8000-000000000041 \
  a6691000-0000-4000-8000-000000000045 "$cdr_tmp_dir/branch-a" & first=$!
cdr_worker cdr-branch-b a6691000-0000-4000-8000-000000000009 \
  a6691000-0000-4000-8000-000000000046 \
  a6691000-0000-4000-8000-000000000047 tok_cdr_race_branch_b_069 \
  "$(repeat_pair 46)" "$(repeat_pair 47)" correction \
  a6691000-0000-4000-8000-000000000041 \
  a6691000-0000-4000-8000-000000000048 "$cdr_tmp_dir/branch-b" & second=$!
wait "$first"; first=; wait "$second"; second=
sort "$cdr_tmp_dir/branch-a" "$cdr_tmp_dir/branch-b" >"$cdr_tmp_dir/got"
printf 'applied\napplied\n' >"$cdr_tmp_dir/want"
cmp -s "$cdr_tmp_dir/want" "$cdr_tmp_dir/got"
[ "$("${cdr_psql[@]}" -At -c \
  "SELECT count(DISTINCT root_final_record_id)||'|'||count(*) FROM media.cdr_lineage_heads WHERE session_id='a6680000-0000-4000-8000-000000000013' AND root_final_record_id='a6691000-0000-4000-8000-000000000041'")" = '1|2' ]

deadlocks_after="$("${cdr_psql[@]}" -At -c \
  "SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()")"
[ "$deadlocks_before" = "$deadlocks_after" ]

"${cdr_psql[@]}" >/dev/null <<'SQL'
BEGIN;
SET LOCAL session_replication_role=replica;
DELETE FROM media.cdr_lineage_heads
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.cdr_records
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_leg_quality
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_leg_quality_observations
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_leg_rtcp
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_leg_rtcp_observations
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_legs
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_leg_authority_events
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_quality
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_quality_observations
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_lifecycle
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_lifecycle_events
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.xms_provider_events
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.xms_session_bindings
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.xms_effect_operations
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_attempts
 WHERE source_action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.sessions
 WHERE source_action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.reconciliation_items
 WHERE action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.semantic_quarantines
 WHERE action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.session_actions
 WHERE id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.delivery_intents
 WHERE id='a6680000-0000-4000-8000-000000000011';
DELETE FROM media.dmd_trigger_receipts
 WHERE id='a6680000-0000-4000-8000-000000000010';
DELETE FROM media.identity_registry
 WHERE action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM messaging.outbox
 WHERE tenant_id='40000000-0000-4000-8000-00000000000a'
   AND (aggregate_id='a6680000-0000-4000-8000-000000000012'
        OR aggregate_id='a6680000-0000-4000-8000-000000000013');
COMMIT;
SQL

printf 'Media CDR finality concurrency: passed (legacy lock order, exact replay, semantic replay, UUID swap, branch preservation, deadlocks=0)\n'

