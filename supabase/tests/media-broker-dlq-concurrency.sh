#!/usr/bin/env bash
set -euo pipefail

# Real independent PostgreSQL sessions exercise the deployment-wide DLQ
# identity fence.  No connection secret is accepted on the command line.
media_dlq_psql_user="${MEDIA_DLQ_PSQL_USER:-supabase_admin}"
media_dlq_psql_database="${MEDIA_DLQ_PSQL_DATABASE:-postgres}"
media_dlq_tmp_dir="$(mktemp -d)"

cleanup_media_dlq_concurrency() {
    case "$media_dlq_tmp_dir" in
        /tmp/*) rm -rf -- "$media_dlq_tmp_dir" ;;
        *) printf 'refusing unsafe media DLQ cleanup path\n' >&2 ;;
    esac
}
trap cleanup_media_dlq_concurrency EXIT HUP INT TERM

media_dlq_psql=(
    psql -X -q -v ON_ERROR_STOP=1
    -U "$media_dlq_psql_user" -d "$media_dlq_psql_database"
)

media_dlq_exact_worker() {
    local request_id="$1"
    local offset_seconds="$2"
    local output_file="$3"

    "${media_dlq_psql[@]}" -At \
        -v request_id="$request_id" \
        -v offset_seconds="$offset_seconds" \
        >"$output_file" <<'SQL'
BEGIN;
SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true),
       set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true),
       set_config('app.actor_id', '96000000-0000-4000-8000-000000000064', true),
       set_config('app.request_id', :'request_id', true)
\g /dev/null
SET LOCAL ROLE svc_media_gateway;
WITH input AS (
    SELECT statement_timestamp()
           + (:'offset_seconds'::integer * interval '1 second') AS failed_at
)
SELECT messaging.store_media_dead_letter_v1(
           '40000000-0000-4000-8000-00000000000a',
           'a6400000-0000-4000-8000-000000000101',
           'media-gateway.action.v1',
           'a6400000-0000-4000-8000-000000000102',
           'media.action_requested', 1, 'UNKNOWN_SCHEMA_MAJOR',
           convert_to('{"race":"exact"}', 'UTF8'), input.failed_at
       ) || '|' || extract(epoch FROM input.failed_at)::text
  FROM input;
COMMIT;
SQL
}

media_dlq_exact_worker \
    'a6400000-0000-4000-8000-000000000111' -1 \
    "$media_dlq_tmp_dir/exact-a" &
media_dlq_exact_pid_a=$!
media_dlq_exact_worker \
    'a6400000-0000-4000-8000-000000000112' 1 \
    "$media_dlq_tmp_dir/exact-b" &
media_dlq_exact_pid_b=$!
wait "$media_dlq_exact_pid_a"
wait "$media_dlq_exact_pid_b"

media_dlq_exact_decisions="$(
    cut -d '|' -f 1 "$media_dlq_tmp_dir/exact-a" "$media_dlq_tmp_dir/exact-b" \
        | sed '/^$/d' | sort
)"
media_dlq_exact_expected="$(printf 'new\nreplay')"
if [[ "$media_dlq_exact_decisions" != "$media_dlq_exact_expected" ]]; then
    printf 'media DLQ exact-race decisions mismatch: %s\n' \
        "$media_dlq_exact_decisions" >&2
    exit 1
fi

media_dlq_winner_epoch="$(
    awk -F '|' '$1 == "new" { print $2 }' \
        "$media_dlq_tmp_dir/exact-a" "$media_dlq_tmp_dir/exact-b"
)"
media_dlq_exact_snapshot="$("${media_dlq_psql[@]}" -At <<'SQL'
SELECT count(*) || '|' || min(attempt_count)::text || '|' ||
       min(extract(epoch FROM first_failed_at))::text || '|' ||
       min(extract(epoch FROM last_failed_at))::text || '|' ||
       bool_and(replayed_at IS NULL)::text || '|' ||
       bool_and(stack_fingerprint IS NULL)::text
  FROM messaging.dead_letters
 WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
   AND id = 'a6400000-0000-4000-8000-000000000101';
SQL
)"
if [[ "$media_dlq_exact_snapshot" != \
      "1|1|${media_dlq_winner_epoch}|${media_dlq_winner_epoch}|true|true" ]]; then
    printf 'media DLQ exact-race durable state mismatch: %s\n' \
        "$media_dlq_exact_snapshot" >&2
    exit 1
fi

media_dlq_conflict_worker() {
    local request_id="$1"
    local dead_letter_id="$2"
    local event_id="$3"
    local failure_class="$4"
    local payload_label="$5"
    local output_file="$6"
    local error_file="$7"

    case "$failure_class" in
        UNKNOWN_SCHEMA_MAJOR|INVALID_V1) ;;
        *) printf 'unsafe media DLQ failure-class fixture\n' >&2; return 1 ;;
    esac
    case "$payload_label" in
        raw-a|raw-b|class-same) ;;
        *) printf 'unsafe media DLQ payload fixture\n' >&2; return 1 ;;
    esac

    "${media_dlq_psql[@]}" -At \
        -v request_id="$request_id" \
        -v dead_letter_id="$dead_letter_id" \
        -v event_id="$event_id" \
        -v failure_class="$failure_class" \
        -v payload_label="$payload_label" \
        >"$output_file" 2>"$error_file" <<'SQL'
\set ON_ERROR_STOP off
BEGIN;
SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true),
       set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true),
       set_config('app.actor_id', '96000000-0000-4000-8000-000000000064', true),
       set_config('app.request_id', :'request_id', true)
\g /dev/null
SET LOCAL ROLE svc_media_gateway;
SELECT messaging.store_media_dead_letter_v1(
    '40000000-0000-4000-8000-00000000000a',
    :'dead_letter_id'::uuid,
    'media-gateway.action.v1', :'event_id'::uuid,
    'media.action_requested', 1, :'failure_class',
    convert_to(format('{"race":"%s"}', :'payload_label'), 'UTF8'),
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

media_dlq_run_conflict_race() {
    local race_name="$1"
    local dead_letter_id="$2"
    local event_id="$3"
    local class_a="$4"
    local payload_a="$5"
    local class_b="$6"
    local payload_b="$7"

    media_dlq_conflict_worker \
        "a6400000-0000-4000-8000-0000000002${race_name}1" \
        "$dead_letter_id" "$event_id" "$class_a" "$payload_a" \
        "$media_dlq_tmp_dir/${race_name}-a" \
        "$media_dlq_tmp_dir/${race_name}-a.err" &
    local pid_a=$!
    media_dlq_conflict_worker \
        "a6400000-0000-4000-8000-0000000002${race_name}2" \
        "$dead_letter_id" "$event_id" "$class_b" "$payload_b" \
        "$media_dlq_tmp_dir/${race_name}-b" \
        "$media_dlq_tmp_dir/${race_name}-b.err" &
    local pid_b=$!
    wait "$pid_a"
    wait "$pid_b"

    local outcomes
    outcomes="$(
        sort "$media_dlq_tmp_dir/${race_name}-a" \
             "$media_dlq_tmp_dir/${race_name}-b" | sed '/^$/d'
    )"
    local expected
    expected="$(printf '23514\nnew')"
    if [[ "$outcomes" != "$expected" ]]; then
        printf 'media DLQ %s-race outcomes mismatch: %s\n' \
            "$race_name" "$outcomes" >&2
        sed -n '1,20p' "$media_dlq_tmp_dir/${race_name}-a.err" >&2
        sed -n '1,20p' "$media_dlq_tmp_dir/${race_name}-b.err" >&2
        exit 1
    fi
}

media_dlq_run_conflict_race \
    1 'a6400000-0000-4000-8000-000000000201' \
    'a6400000-0000-4000-8000-000000000202' \
    UNKNOWN_SCHEMA_MAJOR raw-a UNKNOWN_SCHEMA_MAJOR raw-b

media_dlq_raw_snapshot="$("${media_dlq_psql[@]}" -At <<'SQL'
SELECT count(*) || '|' || min(attempt_count)::text || '|' ||
       min(failure_class) || '|' ||
       min(convert_from(original_event, 'UTF8')) || '|' ||
       bool_and(first_failed_at = last_failed_at)::text || '|' ||
       bool_and(replayed_at IS NULL)::text
  FROM messaging.dead_letters
 WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
   AND id = 'a6400000-0000-4000-8000-000000000201';
SQL
)"
case "$media_dlq_raw_snapshot" in
    '1|1|UNKNOWN_SCHEMA_MAJOR|{"race":"raw-a"}|true|true'|\
    '1|1|UNKNOWN_SCHEMA_MAJOR|{"race":"raw-b"}|true|true') ;;
    *) printf 'media DLQ raw-race durable state mismatch: %s\n' \
           "$media_dlq_raw_snapshot" >&2; exit 1 ;;
esac

media_dlq_run_conflict_race \
    2 'a6400000-0000-4000-8000-000000000211' \
    'a6400000-0000-4000-8000-000000000212' \
    UNKNOWN_SCHEMA_MAJOR class-same INVALID_V1 class-same

media_dlq_class_snapshot="$("${media_dlq_psql[@]}" -At <<'SQL'
SELECT count(*) || '|' || min(attempt_count)::text || '|' ||
       min(failure_class) || '|' ||
       min(convert_from(original_event, 'UTF8')) || '|' ||
       bool_and(first_failed_at = last_failed_at)::text || '|' ||
       bool_and(replayed_at IS NULL)::text
  FROM messaging.dead_letters
 WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
   AND id = 'a6400000-0000-4000-8000-000000000211';
SQL
)"
case "$media_dlq_class_snapshot" in
    '1|1|UNKNOWN_SCHEMA_MAJOR|{"race":"class-same"}|true|true'|\
    '1|1|INVALID_V1|{"race":"class-same"}|true|true') ;;
    *) printf 'media DLQ class-race durable state mismatch: %s\n' \
           "$media_dlq_class_snapshot" >&2; exit 1 ;;
esac

printf '%s\n' \
    'Media broker DLQ concurrency: passed (exact=new+replay raw=23514+new class=23514+new rows=3 attempts=1)'
