#!/usr/bin/env bash
set -euo pipefail

# Two independent sessions apply the same immutable routing event.  The stage
# RPC serializes inbox, message, receipt, and outbox writes so the broker
# commit-loss replay observes one durable result without repeating effects.
pipeline_psql_user="${PHASE3_PSQL_USER:-supabase_admin}"
pipeline_psql_database="${PHASE3_PSQL_DATABASE:-postgres}"
pipeline_tmp_dir="$(mktemp -d)"

cleanup_pipeline_concurrency() {
    case "$pipeline_tmp_dir" in
        /tmp/*) rm -rf -- "$pipeline_tmp_dir" ;;
        *) printf 'refusing unsafe Phase 3 pipeline cleanup path\n' >&2 ;;
    esac
}
trap cleanup_pipeline_concurrency EXIT HUP INT TERM

pipeline_psql=(psql -X -q -v ON_ERROR_STOP=1 -U "$pipeline_psql_user" -d "$pipeline_psql_database")

"${pipeline_psql[@]}" <<'SQL'
BEGIN;
SET LOCAL app.deployment_id TO '30000000-0000-4000-8000-000000000001';
SET LOCAL app.tenant_id TO '40000000-0000-4000-8000-00000000000a';
SET LOCAL app.actor_id TO '50000000-0000-4000-8000-00000000000a';
SET LOCAL app.request_id TO 'a3920000-0000-4000-8000-000000000001';
INSERT INTO messaging.messages (
    deployment_id, tenant_id, id, destination_token,
    encrypted_destination_ref, encrypted_body_ref, message_class,
    encoding, encoded_units, segments, state, duplicate_policy, request_hash,
    route_id, provider_id, price_version, quote_snapshot_hash,
    quoted_amount_minor, quoted_currency
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a3920000-0000-4000-8000-000000000010',
    decode(repeat('92', 32), 'hex'),
    'enc://phase3/pipeline-concurrency/destination',
    'enc://phase3/pipeline-concurrency/body',
    'transactional', 'gsm7', 10, 1, 'FUNDED', 'prefer_no_duplicate',
    decode(repeat('a9', 32), 'hex'),
    'a3920000-0000-4000-8000-000000000031',
    'a3920000-0000-4000-8000-000000000032',
    'price-v1', decode(repeat('b9', 32), 'hex'), 7, 'TRY'
);
COMMIT;
SQL

pipeline_worker() {
    local request_id="$1"
    local output_file="$2"
    "${pipeline_psql[@]}" -At >"$output_file" <<SQL
BEGIN;
SET LOCAL app.deployment_id TO '30000000-0000-4000-8000-000000000001';
SET LOCAL app.tenant_id TO '40000000-0000-4000-8000-00000000000a';
SET LOCAL app.actor_id TO '50000000-0000-4000-8000-00000000000a';
SET LOCAL app.request_id TO '$request_id';
SET LOCAL ROLE svc_routing;
SELECT messaging.apply_pipeline_routing_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a3920000-0000-4000-8000-000000000103',
    'message.funded', 1,
    'a3920000-0000-4000-8000-000000000010',
    decode(repeat('39', 32), 'hex'),
    jsonb_build_object(
        'outcome', 'dispatch_ready', 'reason_code', 'funding_confirmed',
        'attempt_id', 'a3920000-0000-4000-8000-000000000033',
        'attempt_number', 1,
        'route_id', 'a3920000-0000-4000-8000-000000000031',
        'provider_id', 'a3920000-0000-4000-8000-000000000032',
        'deployment_epoch', 9
    ),
    'a3920000-0000-4000-8000-000000000133',
    'messages.dispatch.v1',
    convert_to(jsonb_build_object(
        'event_id', 'a3920000-0000-4000-8000-000000000133',
        'event_type', 'message.dispatch', 'schema_version', 1,
        'deployment_id', '30000000-0000-4000-8000-000000000001',
        'tenant_id', '40000000-0000-4000-8000-00000000000a',
        'aggregate_id', 'a3920000-0000-4000-8000-000000000010',
        'correlation_id', 'a3920000-0000-4000-8000-000000000001',
        'causation_id', 'a3920000-0000-4000-8000-000000000103',
        'occurred_at', '2026-08-24T12:00:00Z', 'traceparent', NULL,
        'payload', jsonb_build_object(
            'message_id', 'a3920000-0000-4000-8000-000000000010',
            'attempt_id', 'a3920000-0000-4000-8000-000000000033',
            'attempt_number', 1,
            'route_id', 'a3920000-0000-4000-8000-000000000031',
            'provider_id', 'a3920000-0000-4000-8000-000000000032',
            'message_class', 'transactional',
            'duplicate_policy', 'prefer_no_duplicate',
            'request_hash', repeat('a9', 32),
            'deployment_epoch', 9,
            'ready_at', '2026-08-24T12:00:00Z'
        )
    )::text, 'UTF8')
);
COMMIT;
SQL
}

pipeline_worker 'a3920000-0000-4000-8000-000000000002' "$pipeline_tmp_dir/worker-a" &
pipeline_pid_a=$!
pipeline_worker 'a3920000-0000-4000-8000-000000000003' "$pipeline_tmp_dir/worker-b" &
pipeline_pid_b=$!
wait "$pipeline_pid_a"
wait "$pipeline_pid_b"

pipeline_decisions="$(sort "$pipeline_tmp_dir/worker-a" "$pipeline_tmp_dir/worker-b" | sed '/^$/d')"
pipeline_expected="$(printf 'applied\nreplay')"
if [[ "$pipeline_decisions" != "$pipeline_expected" ]]; then
    printf 'Phase 3 pipeline concurrency decisions mismatch:\n%s\n' "$pipeline_decisions" >&2
    exit 1
fi

pipeline_snapshot="$("${pipeline_psql[@]}" -At <<'SQL'
SET app.deployment_id TO '30000000-0000-4000-8000-000000000001';
SET app.tenant_id TO '40000000-0000-4000-8000-00000000000a';
SELECT
    (SELECT state || '|' || state_version::text || '|' || deployment_epoch::text
       FROM messaging.messages
      WHERE id = 'a3920000-0000-4000-8000-000000000010') || '|' ||
    (SELECT count(*) FROM messaging.consumer_inbox
      WHERE consumer = 'pipeline.routing.v1'
        AND event_id = 'a3920000-0000-4000-8000-000000000103') || '|' ||
    (SELECT count(*) FROM messaging.pipeline_stage_receipts
      WHERE stage = 'routing'
        AND event_id = 'a3920000-0000-4000-8000-000000000103'
        AND outbox_id = 'a3920000-0000-4000-8000-000000000133') || '|' ||
    (SELECT count(*) FROM messaging.outbox
      WHERE id = 'a3920000-0000-4000-8000-000000000133');
SQL
)"

if [[ "$pipeline_snapshot" != 'DISPATCH_READY|1|9|1|1|1' ]]; then
    printf 'Phase 3 pipeline concurrency state mismatch: %s\n' "$pipeline_snapshot" >&2
    exit 1
fi

printf 'Phase 3 pipeline concurrency: passed (applied=1 replay=1 inbox=1 receipt=1 outbox=1)\n'
