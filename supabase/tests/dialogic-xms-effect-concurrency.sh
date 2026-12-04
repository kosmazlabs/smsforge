#!/usr/bin/env bash
set -euo pipefail

# Two independent sessions prove that create completion and reservation share
# one effect->binding lock order. No connection secret is accepted on argv.
xms_race_psql_user="${XMS_RACE_PSQL_USER:-supabase_admin}"
xms_race_psql_database="${XMS_RACE_PSQL_DATABASE:-postgres}"
xms_race_tmp_dir="$(mktemp -d /tmp/dialogic-xms-race.XXXXXX)"

cleanup_xms_race() {
    case "$xms_race_tmp_dir" in
        /tmp/dialogic-xms-race.*) rm -rf -- "$xms_race_tmp_dir" ;;
        *) printf 'refusing unsafe XMS race cleanup path\n' >&2 ;;
    esac
}
trap cleanup_xms_race EXIT HUP INT TERM

xms_race_psql=(
    psql -X -q -v ON_ERROR_STOP=1
    -U "$xms_race_psql_user" -d "$xms_race_psql_database"
)

PGOPTIONS='-c lock_timeout=10s -c statement_timeout=15s' \
"${xms_race_psql[@]}" <<'SQL'
BEGIN;
SET LOCAL session_replication_role = replica;
WITH fixtures(session_id, idempotency_key, attempt_id, request_hash) AS (
    VALUES
      ('a6500000-0000-4000-8000-000000000201'::uuid,
       'a6500000-0000-4000-8000-000000000202',
       'a6500000-0000-4000-8000-000000000203', repeat('61', 32)),
      ('a6500000-0000-4000-8000-000000000211'::uuid,
       'a6500000-0000-4000-8000-000000000212',
       'a6500000-0000-4000-8000-000000000213', repeat('62', 32)),
      ('a6500000-0000-4000-8000-000000000221'::uuid,
       'a6500000-0000-4000-8000-000000000222',
       'a6500000-0000-4000-8000-000000000223', repeat('63', 32)),
      ('a6500000-0000-4000-8000-000000000231'::uuid,
       'a6500000-0000-4000-8000-000000000232',
       'a6500000-0000-4000-8000-000000000233', repeat('64', 32))
), documents AS (
    SELECT fixture.*,
           jsonb_build_object(
             'schema_version', 1,
             'tenant_id', '40000000-0000-4000-8000-00000000000a',
             'aggregate_id', fixture.session_id::text,
             'idempotency_key', fixture.idempotency_key,
             'request_hash', fixture.request_hash,
             'deployment_id', '30000000-0000-4000-8000-000000000001',
             'deployment_epoch', 7, 'site_id', 'site-primary',
             'provider_id', 'dialogic_xms',
             'profile_id', 'dialogic_xms_2_public_call_resource',
             'session_id', fixture.session_id::text,
             'attempt_id', fixture.attempt_id,
             'codec_policy_snapshot_id',
                'a6500000-0000-4000-8000-000000000241',
             'consent_policy_snapshot_id',
                'a6500000-0000-4000-8000-000000000242',
             'route_policy_snapshot_id',
                'a6500000-0000-4000-8000-000000000243',
             'max_duration_seconds', 300, 'answer_timeout_seconds', 30,
             'media_kind', 'audio', 'signaling', 'sip_1pcc',
             'transport', 'rtp_rtcp', 'security', 'srtp_sdes',
             'audio_codec', 'opus', 'video_codec', '',
             'origin_endpoint_token_sha256', repeat('31', 32),
             'destination_endpoint_token_sha256', repeat('32', 32)
           ) AS request_document
      FROM fixtures AS fixture
)
INSERT INTO media.xms_effect_operations (
    deployment_id, tenant_id, site_id, deployment_epoch, provider_id,
    profile_id, operation, session_id, idempotency_key, request_hash,
    request_document, effect_binding_document, completion_document,
    claimed_at, completed_at
)
SELECT '30000000-0000-4000-8000-000000000001',
       '40000000-0000-4000-8000-00000000000a',
       'site-primary', 7, 'dialogic_xms',
       'dialogic_xms_2_public_call_resource', 'create', session_id,
       idempotency_key, request_hash, request_document, NULL, NULL,
       statement_timestamp(), NULL
  FROM documents;
INSERT INTO media.xms_session_bindings (
    deployment_id, tenant_id, session_id, provider_id, profile_id,
    reservation_site_id, reservation_epoch, idempotency_key, request_hash,
    reservation_document, created_binding_document, binding_document,
    version, created_at_nanos, lifecycle_watermark_nanos,
    quality_watermark_nanos, reserved_at, updated_at
)
SELECT deployment_id, tenant_id, session_id, provider_id, profile_id,
       site_id, deployment_epoch, idempotency_key, request_hash,
       request_document, NULL, NULL, 0, NULL, NULL, NULL,
       claimed_at, claimed_at
  FROM media.xms_effect_operations
 WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
   AND tenant_id = '40000000-0000-4000-8000-00000000000a'
   AND operation = 'create'
   AND session_id IN (
     'a6500000-0000-4000-8000-000000000211',
     'a6500000-0000-4000-8000-000000000221',
     'a6500000-0000-4000-8000-000000000231'
   );
COMMIT;
SQL

xms_wait_for_marker() {
    local marker="$1"
    local attempt
    for attempt in $(seq 1 200); do
        [ -f "$marker" ] && return 0
        sleep 0.02
    done
    printf 'XMS race holder did not acquire its lock\n' >&2
    return 1
}

xms_complete() {
    local session_id="$1"
    local idempotency_key="$2"
    local request_hash="$3"
    local output_file="$4"
    local error_file="${5:-/dev/stderr}"
    PGAPPNAME="xms-race-complete-$session_id" \
    PGOPTIONS='-c lock_timeout=10s -c statement_timeout=15s' \
    "${xms_race_psql[@]}" -At >"$output_file" 2>"$error_file" <<SQL
\set ON_ERROR_STOP off
BEGIN;
SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true),
       set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true),
       set_config('app.actor_id', '96000000-0000-4000-8000-000000000065', true),
       set_config('app.request_id', '$session_id', true)
\g /dev/null
SET LOCAL ROLE svc_media_gateway;
SELECT media.complete_xms_effect_v1(
    '40000000-0000-4000-8000-00000000000a', 'site-primary', 7,
    'dialogic_xms', 'dialogic_xms_2_public_call_resource', 'create',
    '$session_id', '$idempotency_key', '$request_hash',
    jsonb_build_object(
      'schema_version', 1,
      'result', jsonb_build_object(
        'outcome', 'rejected',
        'session', jsonb_build_object(
          'tenant_id', '', 'deployment_id', '', 'deployment_epoch', 0,
          'site_id', '', 'provider_id', '', 'profile_id', '',
          'attempt_id', '', 'max_duration_seconds', 0, 'session_id', '',
          'state', '', 'media_kind', '', 'signaling', '', 'transport', '',
          'security', '', 'audio_codec', '', 'video_codec', '',
          'node_token', '', 'failover_count', 0,
          'created_at', '0001-01-01T00:00:00Z',
          'updated_at', '0001-01-01T00:00:00Z',
          'ended_at', '0001-01-01T00:00:00Z',
          'observed_duration_seconds', 0, 'termination_code', '',
          'reconciliation_required', false
        ),
        'canonical_error', 'integration_permanently_rejected',
        'retry_after_nanoseconds', 0
      ),
      'binding', NULL,
      'adapter_error', jsonb_build_object(
        'code', 'integration_permanently_rejected', 'kind', 'permanent',
        'retryable', false, 'ambiguous', false, 'committed', false,
        'retry_after_nanoseconds', 0
      )
    ), statement_timestamp()
);
\if :ERROR
\echo :SQLSTATE
ROLLBACK;
\else
COMMIT;
\endif
SQL
}

xms_reserve() {
    local session_id="$1"
    local idempotency_key="$2"
    local request_hash="$3"
    local output_file="$4"
    local error_file="$5"
    PGAPPNAME="xms-race-reserve-$session_id" \
    PGOPTIONS='-c lock_timeout=10s -c statement_timeout=15s' \
    "${xms_race_psql[@]}" -At >"$output_file" 2>"$error_file" <<SQL
\set ON_ERROR_STOP off
BEGIN;
SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true),
       set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true),
       set_config('app.actor_id', '96000000-0000-4000-8000-000000000066', true),
       set_config('app.request_id', '$session_id', true),
       set_config(
         'test.xms_race_request',
         (SELECT request_document::text
            FROM media.xms_effect_operations
           WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
             AND tenant_id = '40000000-0000-4000-8000-00000000000a'
             AND operation = 'create' AND session_id = '$session_id'),
         true
       )
\g /dev/null
SET LOCAL ROLE svc_media_gateway;
SELECT media.reserve_xms_create_v1(
    '40000000-0000-4000-8000-00000000000a', 'site-primary', 7,
    'dialogic_xms', 'dialogic_xms_2_public_call_resource', '$session_id',
    '$idempotency_key', '$request_hash',
    current_setting('test.xms_race_request')::jsonb,
    statement_timestamp()
);
\if :ERROR
\echo :SQLSTATE
ROLLBACK;
\else
COMMIT;
\endif
SQL
}

xms_save_created() {
    local session_id="$1" attempt_id="$2" request_hash="$3"
    local vendor_call_id="$4" created_at="$5" output_file="$6" error_file="$7"
    PGAPPNAME="xms-race-save-$session_id" \
    PGOPTIONS='-c lock_timeout=10s -c statement_timeout=15s' \
    "${xms_race_psql[@]}" -At >"$output_file" 2>"$error_file" <<SQL
\set ON_ERROR_STOP off
BEGIN;
SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true),
       set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true),
       set_config('app.actor_id', '96000000-0000-4000-8000-000000000068', true),
       set_config('app.request_id', '$session_id', true),
       set_config(
         'test.xms_race_created_nanos',
         media.xms_timestamp_nanos('$created_at')::text,
         true
       )
\g /dev/null
SET LOCAL ROLE svc_media_gateway;
SELECT media.save_xms_created_v1(
  '40000000-0000-4000-8000-00000000000a', 'site-primary', 7,
  'dialogic_xms', 'dialogic_xms_2_public_call_resource', '$session_id',
  '$request_hash',
  jsonb_build_object(
    'schema_version', 1,
    'profile_id', 'dialogic_xms_2_public_call_resource',
    'profile_evidence_sha256', repeat('33', 32),
    'video_only_3pcc_profile_id', '',
    'video_only_3pcc_evidence_sha256', '',
    'production_create_safety_profile_id', 'safety-profile',
    'production_create_safety_evidence_sha256', repeat('44', 32),
    'control_route_sha256', repeat('45', 32),
    'app_id', 'safe-app', 'request_hash', '$request_hash',
    'vendor_call_id', '$vendor_call_id', 'version', 1,
    'last_confirmed_state', 'active',
    'session', jsonb_build_object(
      'tenant_id', '40000000-0000-4000-8000-00000000000a',
      'deployment_id', '30000000-0000-4000-8000-000000000001',
      'deployment_epoch', 7, 'site_id', 'site-primary',
      'provider_id', 'dialogic_xms',
      'profile_id', 'dialogic_xms_2_public_call_resource',
      'attempt_id', '$attempt_id', 'max_duration_seconds', 300,
      'session_id', '$session_id', 'state', 'active',
      'media_kind', 'audio', 'signaling', 'sip_1pcc',
      'transport', 'rtp_rtcp', 'security', 'srtp_sdes',
      'audio_codec', 'opus', 'video_codec', '',
      'node_token', 'race-node-alpha', 'failover_count', 0,
      'created_at', '$created_at', 'updated_at', '$created_at',
      'ended_at', '0001-01-01T00:00:00Z',
      'observed_duration_seconds', 0, 'termination_code', '',
      'reconciliation_required', false
    )
  ), current_setting('test.xms_race_created_nanos')::bigint,
  current_setting('test.xms_race_created_nanos')::bigint,
  statement_timestamp());
\if :ERROR
\echo :SQLSTATE
ROLLBACK;
\else
COMMIT;
\endif
SQL
}

xms_hold_effect_then_complete() {
    local session_id="$1" idempotency_key="$2" request_hash="$3"
    local marker="$4" output_file="$5" expected_waiter_app="$6"
    PGOPTIONS='-c lock_timeout=10s -c statement_timeout=15s' \
    "${xms_race_psql[@]}" -At >"$output_file" <<SQL
SELECT pg_advisory_lock(hashtextextended(
  '30000000-0000-4000-8000-000000000001:xms-effect:create:$session_id',
  491889588020650001::bigint));
SELECT pg_advisory_lock(hashtextextended(
  '30000000-0000-4000-8000-000000000001:40000000-0000-4000-8000-00000000000a:xms-effect:create:$session_id',
  491889588020650002::bigint));
\! touch '$marker'
DO \$wait\$
DECLARE
    wait_deadline timestamptz := clock_timestamp() + interval '5 seconds';
BEGIN
    LOOP
        PERFORM pg_catalog.pg_stat_clear_snapshot();
        EXIT WHEN EXISTS (
            SELECT 1
              FROM pg_catalog.pg_stat_activity
             WHERE application_name = '$expected_waiter_app'
               AND pid <> pg_catalog.pg_backend_pid()
               AND state = 'active'
               AND wait_event_type = 'Lock'
               AND wait_event = 'advisory'
        );
        IF clock_timestamp() >= wait_deadline THEN
            RAISE EXCEPTION 'XMS race waiter did not block on advisory lock';
        END IF;
        PERFORM pg_catalog.pg_sleep(0.02);
    END LOOP;
END;
\$wait\$;
BEGIN;
SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true),
       set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true),
       set_config('app.actor_id', '96000000-0000-4000-8000-000000000065', true),
       set_config('app.request_id', '$session_id', true)
\g /dev/null
SET LOCAL ROLE svc_media_gateway;
SELECT media.complete_xms_effect_v1(
    '40000000-0000-4000-8000-00000000000a', 'site-primary', 7,
    'dialogic_xms', 'dialogic_xms_2_public_call_resource', 'create',
    '$session_id', '$idempotency_key', '$request_hash',
    jsonb_build_object(
      'schema_version', 1,
      'result', jsonb_build_object(
        'outcome', 'rejected',
        'session', jsonb_build_object(
          'tenant_id', '', 'deployment_id', '', 'deployment_epoch', 0,
          'site_id', '', 'provider_id', '', 'profile_id', '',
          'attempt_id', '', 'max_duration_seconds', 0, 'session_id', '',
          'state', '', 'media_kind', '', 'signaling', '', 'transport', '',
          'security', '', 'audio_codec', '', 'video_codec', '',
          'node_token', '', 'failover_count', 0,
          'created_at', '0001-01-01T00:00:00Z',
          'updated_at', '0001-01-01T00:00:00Z',
          'ended_at', '0001-01-01T00:00:00Z',
          'observed_duration_seconds', 0, 'termination_code', '',
          'reconciliation_required', false
        ),
        'canonical_error', 'integration_permanently_rejected',
        'retry_after_nanoseconds', 0
      ),
      'binding', NULL,
      'adapter_error', jsonb_build_object(
        'code', 'integration_permanently_rejected', 'kind', 'permanent',
        'retryable', false, 'ambiguous', false, 'committed', false,
        'retry_after_nanoseconds', 0
      )
    ), statement_timestamp()
);
COMMIT;
SELECT pg_advisory_unlock_all();
SQL
}

# Completion holds the graph lock first. Missing reservation waits, then sees
# the completed effect and must fail before any FK-backed insert is attempted.
xms_complete_marker="$xms_race_tmp_dir/complete-locked"
xms_hold_effect_then_complete \
  'a6500000-0000-4000-8000-000000000201' \
  'a6500000-0000-4000-8000-000000000202' "$(printf '61%.0s' {1..32})" \
  "$xms_complete_marker" "$xms_race_tmp_dir/complete-first" \
  'xms-race-reserve-a6500000-0000-4000-8000-000000000201' &
xms_complete_pid=$!
xms_wait_for_marker "$xms_complete_marker"
xms_reserve \
  'a6500000-0000-4000-8000-000000000201' \
  'a6500000-0000-4000-8000-000000000202' "$(printf '61%.0s' {1..32})" \
  "$xms_race_tmp_dir/reserve-after-complete" \
  "$xms_race_tmp_dir/reserve-after-complete.err"
wait "$xms_complete_pid"
grep -qx '42501' "$xms_race_tmp_dir/reserve-after-complete"
grep -q 'xms reservation has no live claim' \
  "$xms_race_tmp_dir/reserve-after-complete.err"
grep -qx 't' "$xms_race_tmp_dir/complete-first"

xms_complete_first_snapshot="$(PGOPTIONS='-c statement_timeout=15s' \
  "${xms_race_psql[@]}" -At -c "
SELECT (effect.completion_document IS NOT NULL)::text || '|' ||
       (binding.session_id IS NULL)::text
  FROM media.xms_effect_operations AS effect
  LEFT JOIN media.xms_session_bindings AS binding
    USING (deployment_id, tenant_id, session_id)
 WHERE effect.deployment_id = '30000000-0000-4000-8000-000000000001'
   AND effect.tenant_id = '40000000-0000-4000-8000-00000000000a'
   AND effect.operation = 'create'
   AND effect.session_id = 'a6500000-0000-4000-8000-000000000201';")"
[ "$xms_complete_first_snapshot" = 'true|true' ] || {
    printf 'XMS complete-first graph mismatch: %s\n' \
      "$xms_complete_first_snapshot" >&2
    exit 1
}

# Reserve holds the same effect locks first. Completion waits, then records a
# null failure against the exact version-zero reservation.
xms_reserve_marker="$xms_race_tmp_dir/reserve-locked"
PGOPTIONS='-c lock_timeout=10s -c statement_timeout=15s' \
"${xms_race_psql[@]}" -At >"$xms_race_tmp_dir/reserve-first" <<SQL &
SELECT pg_advisory_lock(hashtextextended(
  '30000000-0000-4000-8000-000000000001:xms-effect:create:a6500000-0000-4000-8000-000000000211',
  491889588020650001::bigint));
SELECT pg_advisory_lock(hashtextextended(
  '30000000-0000-4000-8000-000000000001:40000000-0000-4000-8000-00000000000a:xms-effect:create:a6500000-0000-4000-8000-000000000211',
  491889588020650002::bigint));
\! touch '$xms_reserve_marker'
DO \$wait\$
DECLARE
    wait_deadline timestamptz := clock_timestamp() + interval '5 seconds';
BEGIN
    LOOP
        PERFORM pg_catalog.pg_stat_clear_snapshot();
        EXIT WHEN EXISTS (
            SELECT 1
              FROM pg_catalog.pg_stat_activity
             WHERE application_name =
                    'xms-race-complete-a6500000-0000-4000-8000-000000000211'
               AND pid <> pg_catalog.pg_backend_pid()
               AND state = 'active'
               AND wait_event_type = 'Lock'
               AND wait_event = 'advisory'
        );
        IF clock_timestamp() >= wait_deadline THEN
            RAISE EXCEPTION 'XMS race waiter did not block on advisory lock';
        END IF;
        PERFORM pg_catalog.pg_sleep(0.02);
    END LOOP;
END;
\$wait\$;
BEGIN;
SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true),
       set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true),
       set_config('app.actor_id', '96000000-0000-4000-8000-000000000066', true),
       set_config('app.request_id', 'a6500000-0000-4000-8000-000000000211', true),
       set_config('test.xms_race_request', (SELECT request_document::text
         FROM media.xms_effect_operations
        WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
          AND tenant_id = '40000000-0000-4000-8000-00000000000a'
          AND operation = 'create'
          AND session_id = 'a6500000-0000-4000-8000-000000000211'), true)
\g /dev/null
SET LOCAL ROLE svc_media_gateway;
SELECT media.reserve_xms_create_v1(
  '40000000-0000-4000-8000-00000000000a', 'site-primary', 7,
  'dialogic_xms', 'dialogic_xms_2_public_call_resource',
  'a6500000-0000-4000-8000-000000000211',
  'a6500000-0000-4000-8000-000000000212', '$(printf '62%.0s' {1..32})',
  current_setting('test.xms_race_request')::jsonb, statement_timestamp());
COMMIT;
SELECT pg_advisory_unlock_all();
SQL
xms_reserve_pid=$!
xms_wait_for_marker "$xms_reserve_marker"
xms_complete \
  'a6500000-0000-4000-8000-000000000211' \
  'a6500000-0000-4000-8000-000000000212' "$(printf '62%.0s' {1..32})" \
  "$xms_race_tmp_dir/complete-after-reserve" &
xms_second_complete_pid=$!
wait "$xms_reserve_pid"
wait "$xms_second_complete_pid"
grep -qx 't' "$xms_race_tmp_dir/reserve-first"
grep -qx 't' "$xms_race_tmp_dir/complete-after-reserve"

xms_reserve_first_snapshot="$(PGOPTIONS='-c statement_timeout=15s' \
  "${xms_race_psql[@]}" -At -c "
SELECT (effect.completion_document IS NOT NULL)::text || '|' ||
       binding.version::text || '|' ||
       (binding.binding_document IS NULL)::text
  FROM media.xms_effect_operations AS effect
  JOIN media.xms_session_bindings AS binding
    USING (deployment_id, tenant_id, session_id)
 WHERE effect.deployment_id = '30000000-0000-4000-8000-000000000001'
   AND effect.tenant_id = '40000000-0000-4000-8000-00000000000a'
   AND effect.operation = 'create'
   AND effect.session_id = 'a6500000-0000-4000-8000-000000000211';")"
[ "$xms_reserve_first_snapshot" = 'true|0|true' ] || {
    printf 'XMS reserve-first graph mismatch: %s\n' \
      "$xms_reserve_first_snapshot" >&2
    exit 1
}

# SaveCreated holds the same effect locks and wins the v0->v1 projection. The
# concurrent null failure waits, then must lose with the exact graph conflict;
# neither a contradictory completion nor a deadlock is permitted.
xms_save_created_at="$(PGOPTIONS='-c statement_timeout=15s' \
  "${xms_race_psql[@]}" -At -c \
  "SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"');")"
xms_save_marker="$xms_race_tmp_dir/save-locked"
PGOPTIONS='-c lock_timeout=10s -c statement_timeout=15s' \
"${xms_race_psql[@]}" -At >"$xms_race_tmp_dir/save-first" <<SQL &
SELECT pg_advisory_lock(hashtextextended(
  '30000000-0000-4000-8000-000000000001:xms-effect:create:a6500000-0000-4000-8000-000000000221',
  491889588020650001::bigint));
SELECT pg_advisory_lock(hashtextextended(
  '30000000-0000-4000-8000-000000000001:40000000-0000-4000-8000-00000000000a:xms-effect:create:a6500000-0000-4000-8000-000000000221',
  491889588020650002::bigint));
\! touch '$xms_save_marker'
DO \$wait\$
DECLARE
    wait_deadline timestamptz := clock_timestamp() + interval '5 seconds';
BEGIN
    LOOP
        PERFORM pg_catalog.pg_stat_clear_snapshot();
        EXIT WHEN EXISTS (
            SELECT 1
              FROM pg_catalog.pg_stat_activity
             WHERE application_name =
                    'xms-race-complete-a6500000-0000-4000-8000-000000000221'
               AND pid <> pg_catalog.pg_backend_pid()
               AND state = 'active'
               AND wait_event_type = 'Lock'
               AND wait_event = 'advisory'
        );
        IF clock_timestamp() >= wait_deadline THEN
            RAISE EXCEPTION 'XMS race waiter did not block on advisory lock';
        END IF;
        PERFORM pg_catalog.pg_sleep(0.02);
    END LOOP;
END;
\$wait\$;
BEGIN;
SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true),
       set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true),
       set_config('app.actor_id', '96000000-0000-4000-8000-000000000067', true),
       set_config('app.request_id', 'a6500000-0000-4000-8000-000000000221', true),
       set_config(
         'test.xms_race_created_nanos',
         media.xms_timestamp_nanos('$xms_save_created_at')::text,
         true
       )
\g /dev/null
SET LOCAL ROLE svc_media_gateway;
SELECT media.save_xms_created_v1(
  '40000000-0000-4000-8000-00000000000a', 'site-primary', 7,
  'dialogic_xms', 'dialogic_xms_2_public_call_resource',
  'a6500000-0000-4000-8000-000000000221', '$(printf '63%.0s' {1..32})',
  jsonb_build_object(
    'schema_version', 1,
    'profile_id', 'dialogic_xms_2_public_call_resource',
    'profile_evidence_sha256', repeat('33', 32),
    'video_only_3pcc_profile_id', '',
    'video_only_3pcc_evidence_sha256', '',
    'production_create_safety_profile_id', 'safety-profile',
    'production_create_safety_evidence_sha256', repeat('44', 32),
    'control_route_sha256', repeat('45', 32),
    'app_id', 'safe-app', 'request_hash', repeat('63', 32),
    'vendor_call_id', 'race-call-alpha', 'version', 1,
    'last_confirmed_state', 'active',
    'session', jsonb_build_object(
      'tenant_id', '40000000-0000-4000-8000-00000000000a',
      'deployment_id', '30000000-0000-4000-8000-000000000001',
      'deployment_epoch', 7, 'site_id', 'site-primary',
      'provider_id', 'dialogic_xms',
      'profile_id', 'dialogic_xms_2_public_call_resource',
      'attempt_id', 'a6500000-0000-4000-8000-000000000223',
      'max_duration_seconds', 300,
      'session_id', 'a6500000-0000-4000-8000-000000000221',
      'state', 'active', 'media_kind', 'audio', 'signaling', 'sip_1pcc',
      'transport', 'rtp_rtcp', 'security', 'srtp_sdes',
      'audio_codec', 'opus', 'video_codec', '', 'node_token', 'race-node-alpha',
      'failover_count', 0, 'created_at', '$xms_save_created_at',
      'updated_at', '$xms_save_created_at',
      'ended_at', '0001-01-01T00:00:00Z',
      'observed_duration_seconds', 0, 'termination_code', '',
      'reconciliation_required', false
    )
  ), current_setting('test.xms_race_created_nanos')::bigint,
  current_setting('test.xms_race_created_nanos')::bigint,
  statement_timestamp());
COMMIT;
SELECT pg_advisory_unlock_all();
SQL
xms_save_pid=$!
xms_wait_for_marker "$xms_save_marker"
xms_complete \
  'a6500000-0000-4000-8000-000000000221' \
  'a6500000-0000-4000-8000-000000000222' "$(printf '63%.0s' {1..32})" \
  "$xms_race_tmp_dir/complete-after-save" \
  "$xms_race_tmp_dir/complete-after-save.err" &
xms_save_complete_pid=$!
wait "$xms_save_pid"
wait "$xms_save_complete_pid"
grep -qx 't' "$xms_race_tmp_dir/save-first"
grep -qx '23514' "$xms_race_tmp_dir/complete-after-save"
grep -q 'xms create failure conflicts with created binding' \
  "$xms_race_tmp_dir/complete-after-save.err"

xms_save_first_snapshot="$(PGOPTIONS='-c statement_timeout=15s' \
  "${xms_race_psql[@]}" -At -c "
SELECT (effect.completion_document IS NULL)::text || '|' ||
       binding.version::text || '|' ||
       (binding.created_binding_document = binding.binding_document)::text
  FROM media.xms_effect_operations AS effect
  JOIN media.xms_session_bindings AS binding
    USING (deployment_id, tenant_id, session_id)
 WHERE effect.deployment_id = '30000000-0000-4000-8000-000000000001'
   AND effect.tenant_id = '40000000-0000-4000-8000-00000000000a'
   AND effect.operation = 'create'
   AND effect.session_id = 'a6500000-0000-4000-8000-000000000221';")"
[ "$xms_save_first_snapshot" = 'true|1|true' ] || {
    printf 'XMS SaveCreated-first graph mismatch: %s\n' \
      "$xms_save_first_snapshot" >&2
    exit 1
}

# Reverse the same v0 graph race. Completion owns the effect locks, persists
# the null failure, and the waiting SaveCreated must lose without a projection.
xms_complete_save_marker="$xms_race_tmp_dir/complete-before-save-locked"
xms_hold_effect_then_complete \
  'a6500000-0000-4000-8000-000000000231' \
  'a6500000-0000-4000-8000-000000000232' "$(printf '64%.0s' {1..32})" \
  "$xms_complete_save_marker" "$xms_race_tmp_dir/complete-before-save" \
  'xms-race-save-a6500000-0000-4000-8000-000000000231' &
xms_complete_save_pid=$!
xms_wait_for_marker "$xms_complete_save_marker"
xms_save_created \
  'a6500000-0000-4000-8000-000000000231' \
  'a6500000-0000-4000-8000-000000000233' "$(printf '64%.0s' {1..32})" \
  'race-call-beta' "$xms_save_created_at" \
  "$xms_race_tmp_dir/save-after-complete" \
  "$xms_race_tmp_dir/save-after-complete.err" &
xms_reverse_save_pid=$!
wait "$xms_complete_save_pid"
wait "$xms_reverse_save_pid"
grep -qx 't' "$xms_race_tmp_dir/complete-before-save"
grep -qx '23514' "$xms_race_tmp_dir/save-after-complete"
grep -q 'xms save-created effect conflict' \
  "$xms_race_tmp_dir/save-after-complete.err"

xms_complete_before_save_snapshot="$(PGOPTIONS='-c statement_timeout=15s' \
  "${xms_race_psql[@]}" -At -c "
SELECT (effect.completion_document IS NOT NULL)::text || '|' ||
       binding.version::text || '|' ||
       (binding.created_binding_document IS NULL)::text || '|' ||
       (binding.binding_document IS NULL)::text
  FROM media.xms_effect_operations AS effect
  JOIN media.xms_session_bindings AS binding
    USING (deployment_id, tenant_id, session_id)
 WHERE effect.deployment_id = '30000000-0000-4000-8000-000000000001'
   AND effect.tenant_id = '40000000-0000-4000-8000-00000000000a'
   AND effect.operation = 'create'
   AND effect.session_id = 'a6500000-0000-4000-8000-000000000231';")"
[ "$xms_complete_before_save_snapshot" = 'true|0|true|true' ] || {
    printf 'XMS Complete-first SaveCreated graph mismatch: %s\n' \
      "$xms_complete_before_save_snapshot" >&2
    exit 1
}

PGOPTIONS='-c statement_timeout=15s' "${xms_race_psql[@]}" <<'SQL'
BEGIN;
SET LOCAL session_replication_role = replica;
DELETE FROM media.xms_session_bindings
 WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
   AND tenant_id = '40000000-0000-4000-8000-00000000000a'
   AND session_id IN (
     'a6500000-0000-4000-8000-000000000201',
     'a6500000-0000-4000-8000-000000000211',
     'a6500000-0000-4000-8000-000000000221',
     'a6500000-0000-4000-8000-000000000231'
   );
DELETE FROM media.xms_effect_operations
 WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
   AND tenant_id = '40000000-0000-4000-8000-00000000000a'
   AND operation = 'create'
   AND session_id IN (
     'a6500000-0000-4000-8000-000000000201',
     'a6500000-0000-4000-8000-000000000211',
     'a6500000-0000-4000-8000-000000000221',
     'a6500000-0000-4000-8000-000000000231'
   );
COMMIT;
SQL

printf 'Dialogic XMS effect concurrency: passed (advisory_wait_observed=true, complete-first reservation=no-binding, reserve-first=version-zero, SaveCreated/Complete both orders conflict-free, deadlock=false)\n'
