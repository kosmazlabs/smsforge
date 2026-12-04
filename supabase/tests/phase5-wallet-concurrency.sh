#!/usr/bin/env bash
set -euo pipefail

# T29 is deliberately a real database-session test. The caller must provide a
# disposable, fully migrated PostgreSQL 17 database. No connection secret is
# accepted on the command line; libpq environment/passfile or local peer auth is
# used. Every worker owns an independent psql connection and transaction.
phase5_psql_user="${PHASE5_PSQL_USER:-supabase_admin}"
phase5_psql_database="${PHASE5_PSQL_DATABASE:-postgres}"
phase5_worker_count=100
phase5_tmp_dir="$(mktemp -d)"

cleanup_phase5_concurrency() {
    rm -rf -- "$phase5_tmp_dir"
}
trap cleanup_phase5_concurrency EXIT HUP INT TERM

phase5_psql=(psql -X -q -v ON_ERROR_STOP=1 -U "$phase5_psql_user" -d "$phase5_psql_database")

"${phase5_psql[@]}" <<'SQL'
BEGIN;
SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.actor_id', '93000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.request_id', '96000000-0000-4000-8000-000000000001', true);
SET LOCAL ROLE svc_billing;
SELECT billing.ledger_open_wallet(
    '40000000-0000-4000-8000-00000000000a',
    'b6000000-0000-4000-8000-000000000001',
    'XTS', '93000000-0000-4000-8000-00000000000a',
    'T29 concurrency wallet', statement_timestamp()
);
SELECT * FROM billing.ledger_top_up(
    '40000000-0000-4000-8000-00000000000a',
    'b6000000-0000-4000-8000-000000000001',
    't29-topup', 't29-payment', 10, 'XTS',
    '93000000-0000-4000-8000-00000000000a',
    'T29 deterministic funding', statement_timestamp()
);
COMMIT;
SQL

for phase5_worker in $(seq 1 "$phase5_worker_count"); do
    phase5_hold_id="$(printf 'b6100000-0000-4000-8000-%012d' "$phase5_worker")"
    phase5_business_reference="$(printf 't29-hold-%03d' "$phase5_worker")"
    phase5_log="$phase5_tmp_dir/worker-$(printf '%03d' "$phase5_worker").log"
    (
        if "${phase5_psql[@]}" \
            -v phase5_hold_id="$phase5_hold_id" \
            -v phase5_business_reference="$phase5_business_reference" \
            >"$phase5_log" 2>&1 <<'SQL'
BEGIN;
SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.actor_id', '93000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.request_id', '96000000-0000-4000-8000-000000000002', true);
SET LOCAL ROLE svc_billing;
SELECT pg_sleep(1);
SELECT * FROM billing.wallet_reserve(
    '40000000-0000-4000-8000-00000000000a',
    :'phase5_hold_id'::uuid,
    'b6000000-0000-4000-8000-000000000001',
    :'phase5_business_reference', :'phase5_business_reference',
    1, 'XTS', decode(repeat('6a', 32), 'hex'),
    statement_timestamp() + interval '1 hour',
    '93000000-0000-4000-8000-00000000000a',
    'T29 concurrent reservation', statement_timestamp()
);
COMMIT;
SQL
        then
            : >"$phase5_tmp_dir/worker-$(printf '%03d' "$phase5_worker").ok"
        elif grep -q 'insufficient available balance' "$phase5_log"; then
            : >"$phase5_tmp_dir/worker-$(printf '%03d' "$phase5_worker").insufficient"
        else
            : >"$phase5_tmp_dir/worker-$(printf '%03d' "$phase5_worker").unexpected"
        fi
    ) &
done
wait

phase5_successes="$(find "$phase5_tmp_dir" -maxdepth 1 -name '*.ok' -print | wc -l | tr -d ' ')"
phase5_insufficient="$(find "$phase5_tmp_dir" -maxdepth 1 -name '*.insufficient' -print | wc -l | tr -d ' ')"
phase5_unexpected="$(find "$phase5_tmp_dir" -maxdepth 1 -name '*.unexpected' -print | wc -l | tr -d ' ')"

if [[ "$phase5_successes" != '10' || "$phase5_insufficient" != '90' || "$phase5_unexpected" != '0' ]]; then
    printf 'T29 failed: success=%s insufficient=%s unexpected=%s\n' \
        "$phase5_successes" "$phase5_insufficient" "$phase5_unexpected" >&2
    for phase5_unexpected_log in "$phase5_tmp_dir"/*.unexpected; do
        [[ -e "$phase5_unexpected_log" ]] || continue
        phase5_log_prefix="${phase5_unexpected_log%.unexpected}"
        sed -n '1,40p' "$phase5_log_prefix.log" >&2
    done
    exit 1
fi

phase5_snapshot="$("${phase5_psql[@]}" -At <<'SQL'
BEGIN;
SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.actor_id', '93000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.request_id', '96000000-0000-4000-8000-000000000003', true);
SET LOCAL ROLE svc_billing;
SELECT available_minor || '|' || held_minor
  FROM billing.wallet_snapshot(
      '40000000-0000-4000-8000-00000000000a',
      'b6000000-0000-4000-8000-000000000001'
  );
ROLLBACK;
SQL
)"

if [[ "$phase5_snapshot" != *$'0|10'* ]]; then
    printf 'T29 failed: unexpected wallet snapshot %q\n' "$phase5_snapshot" >&2
    exit 1
fi

printf 'T29 PostgreSQL concurrency: passed (sessions=%s success=%s insufficient=%s available=0 held=10)\n' \
    "$phase5_worker_count" "$phase5_successes" "$phase5_insufficient"
