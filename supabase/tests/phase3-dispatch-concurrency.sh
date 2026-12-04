#!/usr/bin/env bash
set -euo pipefail

# Two independent PostgreSQL sessions race the same immutable broker event.
# Exactly one may receive the provider-I/O lease; the waiter must atomically
# turn the uncertain in-flight attempt into reconciliation instead of claiming
# a second external call.
phase3_psql_user="${PHASE3_PSQL_USER:-supabase_admin}"
phase3_psql_database="${PHASE3_PSQL_DATABASE:-postgres}"
phase3_tmp_dir="$(mktemp -d)"

cleanup_phase3_dispatch() {
    case "$phase3_tmp_dir" in
        /tmp/*) rm -rf -- "$phase3_tmp_dir" ;;
        *) printf 'refusing unsafe Phase 3 cleanup path\n' >&2 ;;
    esac
}
trap cleanup_phase3_dispatch EXIT HUP INT TERM

phase3_psql=(psql -X -q -v ON_ERROR_STOP=1 -U "$phase3_psql_user" -d "$phase3_psql_database")

"${phase3_psql[@]}" <<'SQL'
BEGIN;
SET LOCAL app.deployment_id TO '30000000-0000-4000-8000-000000000001';
SET LOCAL app.tenant_id TO '40000000-0000-4000-8000-00000000000a';
SET LOCAL app.actor_id TO '50000000-0000-4000-8000-00000000000a';
SET LOCAL app.request_id TO 'a3810000-0000-4000-8000-000000000001';
INSERT INTO messaging.messages (
    deployment_id, tenant_id, id, destination_token,
    encrypted_destination_ref, encrypted_body_ref, message_class,
    encoding, encoded_units, segments, state, state_version, deployment_epoch,
    duplicate_policy, request_hash, route_id, provider_id
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a3810000-0000-4000-8000-000000000010',
    decode(repeat('31', 32), 'hex'),
    'enc://phase3/concurrency/destination', 'enc://phase3/concurrency/body',
    'commercial', 'gsm7', 10, 1, 'DISPATCH_READY', 0, 9,
    'prefer_no_duplicate', decode(repeat('c3', 32), 'hex'),
    'route-concurrent', 'provider-concurrent'
);
COMMIT;
SQL

phase3_worker() {
    local request_id="$1"
    local output_file="$2"
    "${phase3_psql[@]}" -At >"$output_file" <<SQL
BEGIN;
SET LOCAL app.deployment_id TO '30000000-0000-4000-8000-000000000001';
SET LOCAL app.tenant_id TO '40000000-0000-4000-8000-00000000000a';
SET LOCAL app.actor_id TO '50000000-0000-4000-8000-00000000000a';
SET LOCAL app.request_id TO '$request_id';
SET LOCAL ROLE svc_routing;
SELECT decision FROM messaging.claim_dispatch_attempt_v2(
    '40000000-0000-4000-8000-00000000000a',
    'a3810000-0000-4000-8000-000000000101',
    'a3810000-0000-4000-8000-000000000011',
    'a3810000-0000-4000-8000-000000000010', 1,
    'route-concurrent', 'provider-concurrent', 'commercial', 'prefer_no_duplicate',
    decode(repeat('c3', 32), 'hex'), 9
);
COMMIT;
SQL
}

phase3_worker 'a3810000-0000-4000-8000-000000000002' "$phase3_tmp_dir/worker-a" &
phase3_pid_a=$!
phase3_worker 'a3810000-0000-4000-8000-000000000003' "$phase3_tmp_dir/worker-b" &
phase3_pid_b=$!
wait "$phase3_pid_a"
wait "$phase3_pid_b"

phase3_decisions="$(sort "$phase3_tmp_dir/worker-a" "$phase3_tmp_dir/worker-b" | sed '/^$/d')"
phase3_expected="$(printf 'claimed\nin_flight_unknown')"
if [[ "$phase3_decisions" != "$phase3_expected" ]]; then
    printf 'Phase 3 dispatch concurrency decisions mismatch:\n%s\n' "$phase3_decisions" >&2
    exit 1
fi

phase3_snapshot="$("${phase3_psql[@]}" -At <<'SQL'
SET app.deployment_id TO '30000000-0000-4000-8000-000000000001';
SET app.tenant_id TO '40000000-0000-4000-8000-00000000000a';
SELECT
    (SELECT count(*) FROM messaging.submit_attempts
      WHERE id = 'a3810000-0000-4000-8000-000000000011') || '|' ||
    (SELECT state || '|' || in_flight::text FROM messaging.submit_attempts
      WHERE id = 'a3810000-0000-4000-8000-000000000011') || '|' ||
    (SELECT count(*) FROM messaging.reconciliation_cases
      WHERE attempt_id = 'a3810000-0000-4000-8000-000000000011');
SQL
)"

if [[ "$phase3_snapshot" != '1|AMBIGUOUS|false|1' ]]; then
    printf 'Phase 3 dispatch concurrency state mismatch: %s\n' "$phase3_snapshot" >&2
    exit 1
fi

printf 'Phase 3 dispatch concurrency: passed (claimed=1 in_flight_unknown=1 attempts=1 reconciliation=1)\n'
