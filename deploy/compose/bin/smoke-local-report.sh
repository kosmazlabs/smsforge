#!/usr/bin/env bash

set -euo pipefail
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$SCRIPT_DIR/lib.sh"

readonly profile=${1:-full}
readonly deployment_id=30000000-0000-4000-8000-000000000001
readonly tenant_id=40000000-0000-4000-8000-00000000000a
readonly actor_id=70000000-0000-4000-8000-000000000007
readonly timeout_seconds=${SMOKE_TIMEOUT_SECONDS:-120}

[ "$#" -le 1 ] || die "usage: $0 [full]"
[ "$profile" = full ] || die "local report smoke requires the full profile"
case "$timeout_seconds" in
  ''|*[!0-9]*|0[0-9]*) die "SMOKE_TIMEOUT_SECONDS must be an integer between 10 and 300" ;;
esac
[ "$timeout_seconds" -ge 10 ] && [ "$timeout_seconds" -le 300 ] || \
  die "SMOKE_TIMEOUT_SECONDS must be an integer between 10 and 300"

require_command cmp
require_command docker
require_command jq
require_command openssl
require_command sha256sum
require_command timeout
require_command wc
readonly deadline=$((SECONDS + timeout_seconds))

run_bounded() {
  local remaining
  remaining=$((deadline - SECONDS))
  [ "$remaining" -gt 0 ] || return 124
  timeout --foreground --kill-after=5s "${remaining}s" "$@"
}

[ -f "$ENV_FILE" ] || die "local environment is missing; run bin/bootstrap.sh full"
run_bounded "$SCRIPT_DIR/guard-local.sh" || die "local report environment guard failed or timed out"
run_bounded "$SCRIPT_DIR/scan-default-secrets.sh" "$ENV_FILE" || \
  die "local report default-secret scan failed or timed out"
run_bounded "$SCRIPT_DIR/scan-demo-credentials.sh" \
  "$(env_value LOCAL_DEMO_CREDENTIALS_FILE)" >/dev/null || \
  die "local report demo-credential scan failed or timed out"
umask 077

container_for() {
  local service=$1 value
  value=$(run_bounded "$SCRIPT_DIR/compose.sh" full ps -q "$service" 2>/dev/null) || \
    die "required local report service is unavailable"
  case "$value" in
    *$'\n'*|'') die "required local report service is unavailable" ;;
    *[!0-9a-f]*) die "required local report service is unavailable" ;;
  esac
  [ "${#value}" -ge 12 ] && [ "${#value}" -le 64 ] || \
    die "required local report service is unavailable"
  printf '%s\n' "$value"
}

require_healthy() {
  local container=$1 state
  state=$(run_bounded docker inspect --format '{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' \
    "$container" 2>/dev/null) || die "required local report service is unavailable"
  case "$state" in
    running\|healthy|running\|none) ;;
    *) die "required local report service is unavailable" ;;
  esac
}

valid_uuid() {
  [[ $1 =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]]
}

new_uuid() {
  local raw
  raw=$(run_bounded openssl rand -hex 16) || die "local report run identity generation failed"
  [[ $raw =~ ^[0-9a-f]{32}$ ]] || die "local report run identity generation failed"
  printf '%s-%s-4%s-8%s-%s\n' \
    "${raw:0:8}" "${raw:8:4}" "${raw:12:3}" "${raw:16:3}" "${raw:20:12}"
  raw=
  unset raw
}

derived_uuid() {
  local seed=$1 digest variant
  digest=$(printf '%s' "$seed" | sha256sum) || die "local report worker identity derivation failed"
  digest=${digest%% *}
  [[ $digest =~ ^[0-9a-f]{64}$ ]] || die "local report worker identity derivation failed"
  variant=${digest:16:1}
  case "$variant" in
    0|4|8|c) variant=8 ;;
    1|5|9|d) variant=9 ;;
    2|6|a|e) variant=a ;;
    3|7|b|f) variant=b ;;
    *) die "local report worker identity derivation failed" ;;
  esac
  printf '%s-%s-5%s-%s%s-%s\n' \
    "${digest:0:8}" "${digest:8:4}" "${digest:13:3}" \
    "$variant" "${digest:17:3}" "${digest:20:12}"
}

readonly db_container=$(container_for db)
readonly report_container=$(container_for report-worker)
readonly clickhouse_container=$(container_for clickhouse)
readonly object_store_container=$(container_for object-store)
require_healthy "$db_container"
require_healthy "$report_container"
require_healthy "$clickhouse_container"
require_healthy "$object_store_container"

export_id=$(new_uuid)
request_id=$(new_uuid)
replay_request_id=$(new_uuid)
valid_uuid "$export_id" || die "local report export identity generation failed"
valid_uuid "$request_id" || die "local report request identity generation failed"
valid_uuid "$replay_request_id" || die "local report replay identity generation failed"
readonly export_id request_id replay_request_id
readonly insert_id=export:$export_id:v1
worker_request_id=$(derived_uuid "report-work:$export_id:1")
valid_uuid "$worker_request_id" || die "local report worker identity derivation failed"
readonly worker_request_id

work_dir=$(mktemp -d /tmp/sms-local-report.XXXXXX)
case "$work_dir" in
  /tmp/sms-local-report.*) ;;
  *) die "refusing unsafe local report work directory" ;;
esac
cleanup() {
  local status=$?
  trap - EXIT HUP INT TERM
  case "$work_dir" in
    /tmp/sms-local-report.*) rm -rf -- "$work_dir" ;;
  esac
  exit "$status"
}
trap cleanup EXIT HUP INT TERM
chmod 700 "$work_dir"

runtime_password=$(env_value RUNTIME_CONTROL_API_PASSWORD) || \
  die "local control runtime credential is unavailable"
enqueue_result=$(PGPASSWORD="$runtime_password" run_bounded docker exec -i -e PGPASSWORD "$db_container" \
  psql -X -qAt -v ON_ERROR_STOP=1 -h 127.0.0.1 \
  -U sms_local_control_api -d postgres \
  -v deployment_id="$deployment_id" -v tenant_id="$tenant_id" \
  -v actor_id="$actor_id" -v request_id="$request_id" -v export_id="$export_id" <<'SQL'
BEGIN;
SELECT
  set_config('app.deployment_id', :'deployment_id', true) AS deployment_context,
  set_config('app.tenant_id', :'tenant_id', true) AS tenant_context,
  set_config('app.actor_id', :'actor_id', true) AS actor_context,
  set_config('app.request_id', :'request_id', true) AS request_context
\gset
SELECT reporting.control_enqueue_export(
  :'deployment_id'::uuid,
  :'tenant_id'::uuid,
  :'actor_id'::uuid,
  :'request_id'::uuid,
  :'export_id'::uuid,
  'cost',
  'csv',
  pg_catalog.jsonb_build_object(
    'from', '2026-01-01T00:00:00Z',
    'until', '2026-01-02T00:00:00Z'
  ),
  'local-report-smoke:' || :'export_id',
  'local_report_smoke',
  statement_timestamp()
);
COMMIT;
SQL
) || die "local report enqueue RPC failed"
runtime_password=
unset runtime_password

printf '%s' "$enqueue_result" | jq -e --arg export_id "$export_id" '
  type == "object" and
  (keys | sort) == ["format","id","replayed","report_code","requested_at","status"] and
  .id == $export_id and .report_code == "cost" and .format == "csv" and
  .status == "pending" and .replayed == false and
  (.requested_at | type == "string" and length >= 20 and length <= 64)
' >/dev/null || die "local report enqueue RPC returned an invalid contract"
enqueue_requested_at=$(printf '%s' "$enqueue_result" | jq -er '.requested_at') || \
  die "local report enqueue RPC returned an invalid requested_at"
readonly enqueue_requested_at
enqueue_result=
unset enqueue_result

db_read() {
  run_bounded docker exec -i -e PGOPTIONS='-c default_transaction_read_only=on' "$db_container" \
    psql -X -qAt -v ON_ERROR_STOP=1 -U postgres -d postgres \
    -v deployment_id="$deployment_id" -v tenant_id="$tenant_id" \
    -v export_id="$export_id" "$@" 2>/dev/null
}

job_status=pending
while [ "$SECONDS" -lt "$deadline" ]; do
  job_status=$(db_read <<'SQL'
SELECT COALESCE((
  SELECT job.status
  FROM reporting.export_jobs AS job
  WHERE job.deployment_id = :'deployment_id'::uuid
    AND job.tenant_id = :'tenant_id'::uuid
    AND job.id = :'export_id'::uuid
), 'missing');
SQL
  ) || die "local report status probe is unavailable"
  case "$job_status" in
    completed) break ;;
    pending|running) run_bounded sleep 1 || die "local report worker did not complete within the bounded timeout" ;;
    failed)
      safe_error=$(db_read <<'SQL'
SELECT COALESCE(job.safe_error_code, 'unknown')
FROM reporting.export_jobs AS job
WHERE job.deployment_id = :'deployment_id'::uuid
  AND job.tenant_id = :'tenant_id'::uuid
  AND job.id = :'export_id'::uuid;
SQL
      ) || safe_error=unknown
      case "$safe_error" in
        ''|*[!a-z0-9_]*) safe_error=unknown ;;
      esac
      die "local report worker failed with safe code: $safe_error"
      ;;
    *) die "local report worker returned an invalid durable state" ;;
  esac
done
[ "$job_status" = completed ] || die "local report worker did not complete within the bounded timeout"

runtime_password=$(env_value RUNTIME_CONTROL_API_PASSWORD) || \
  die "local control runtime credential is unavailable"
replay_result=$(PGPASSWORD="$runtime_password" run_bounded docker exec -i -e PGPASSWORD "$db_container" \
  psql -X -qAt -v ON_ERROR_STOP=1 -h 127.0.0.1 \
  -U sms_local_control_api -d postgres \
  -v deployment_id="$deployment_id" -v tenant_id="$tenant_id" \
  -v actor_id="$actor_id" -v request_id="$replay_request_id" -v export_id="$export_id" <<'SQL'
BEGIN;
SELECT
  set_config('app.deployment_id', :'deployment_id', true) AS deployment_context,
  set_config('app.tenant_id', :'tenant_id', true) AS tenant_context,
  set_config('app.actor_id', :'actor_id', true) AS actor_context,
  set_config('app.request_id', :'request_id', true) AS request_context
\gset
SELECT reporting.control_enqueue_export(
  :'deployment_id'::uuid,
  :'tenant_id'::uuid,
  :'actor_id'::uuid,
  :'request_id'::uuid,
  :'export_id'::uuid,
  'cost',
  'csv',
  pg_catalog.jsonb_build_object(
    'from', '2026-01-01T00:00:00Z',
    'until', '2026-01-02T00:00:00Z'
  ),
  'local-report-smoke:' || :'export_id',
  'local_report_smoke',
  statement_timestamp()
);
COMMIT;
SQL
) || die "local report post-completion replay RPC failed"
runtime_password=
unset runtime_password

printf '%s' "$replay_result" | jq -e --arg export_id "$export_id" \
  --arg requested_at "$enqueue_requested_at" '
  type == "object" and
  (keys | sort) == ["format","id","replayed","report_code","requested_at","status"] and
  .id == $export_id and .report_code == "cost" and .format == "csv" and
  .status == "completed" and .replayed == true and
  .requested_at == $requested_at
' >/dev/null || die "local report post-completion replay returned an invalid contract"
replay_result=
unset replay_result

evidence=$(db_read <<'SQL'
SELECT pg_catalog.jsonb_build_object(
  'status', job.status,
  'attempt_count', job.attempt_count,
  'requested_by', job.requested_by,
  'request_id', job.request_id,
  'filters', job.filters,
  'result_object_id', job.result_object_id,
  'result_content_sha256', pg_catalog.encode(job.result_content_hash, 'hex'),
  'delivery_token_sha256', pg_catalog.encode(job.delivery_token_hash, 'hex'),
  'completed_at', job.completed_at,
  'snapshot_rows', snapshot.rows_json,
  'snapshot_row_count', snapshot.row_count,
  'snapshot_sha256', pg_catalog.encode(snapshot.snapshot_hash, 'hex'),
  'snapshot_from', snapshot.source_from,
  'snapshot_until', snapshot.source_until,
  'projection_insert_id', receipt.insert_id,
  'projection_batch_sha256', pg_catalog.encode(receipt.batch_hash, 'hex'),
  'projection_row_count', receipt.row_count,
  'object_bucket', object.bucket,
  'object_category', object.category,
  'object_key', object.object_key,
  'object_size', object.byte_size,
  'object_content_sha256', pg_catalog.encode(object.content_sha256, 'hex'),
  'object_mime', object.detected_mime,
  'object_state', object.state,
  'object_scan_status', object.scan_status,
  'object_metadata', object.encryption_metadata,
  'outbox_event_id', event.id,
  'outbox_topic', event.topic,
  'outbox_partition_key', event.partition_key,
  'outbox_payload', pg_catalog.convert_from(event.payload, 'UTF8')::jsonb,
  'idempotency_key', job.idempotency_key,
  'export_job_count', (
    SELECT count(*)
    FROM reporting.export_jobs AS replay_job
    WHERE replay_job.deployment_id = job.deployment_id
      AND replay_job.tenant_id = job.tenant_id
      AND replay_job.idempotency_key = job.idempotency_key
  ),
  'snapshot_count', (
    SELECT count(*)
    FROM reporting.export_snapshots AS replay_snapshot
    WHERE replay_snapshot.tenant_id = job.tenant_id
      AND replay_snapshot.export_job_id = job.id
  ),
  'projection_receipt_count', (
    SELECT count(*)
    FROM reporting.export_projection_receipts AS replay_receipt
    WHERE replay_receipt.tenant_id = job.tenant_id
      AND replay_receipt.export_job_id = job.id
  ),
  'object_count', (
    SELECT count(*)
    FROM objectstore.objects AS replay_object
    WHERE replay_object.tenant_id = job.tenant_id
      AND replay_object.id = job.result_object_id
  ),
  'completion_outbox_count', (
    SELECT count(*)
    FROM messaging.outbox AS replay_event
    WHERE replay_event.deployment_id = job.deployment_id
      AND replay_event.tenant_id = job.tenant_id
      AND replay_event.aggregate_type = 'export'
      AND replay_event.aggregate_id = job.id
      AND replay_event.topic = 'exports.completed.v1'
  ),
  'source_transaction_count', (
    SELECT count(*)
    FROM billing.ledger_transactions AS transaction
    WHERE transaction.deployment_id = :'deployment_id'::uuid
      AND transaction.tenant_id = :'tenant_id'::uuid
      AND transaction.occurred_at >= '2026-01-01T00:00:00Z'::timestamptz
      AND transaction.occurred_at < '2026-01-02T00:00:00Z'::timestamptz
  ),
  'ledger_reconciled', NOT EXISTS (
    SELECT 1
    FROM billing.ledger_transactions AS transaction
    LEFT JOIN billing.ledger_postings AS posting
      ON posting.deployment_id = transaction.deployment_id
     AND posting.tenant_id = transaction.tenant_id
     AND posting.transaction_id = transaction.id
    WHERE transaction.deployment_id = :'deployment_id'::uuid
      AND transaction.tenant_id = :'tenant_id'::uuid
      AND transaction.occurred_at >= '2026-01-01T00:00:00Z'::timestamptz
      AND transaction.occurred_at < '2026-01-02T00:00:00Z'::timestamptz
    GROUP BY transaction.id, transaction.amount_minor
    HAVING count(posting.id) < 2
       OR sum(posting.debit_minor) <> sum(posting.credit_minor)
       OR sum(posting.debit_minor) <> transaction.amount_minor
  )
)
FROM reporting.export_jobs AS job
JOIN reporting.export_snapshots AS snapshot
  ON snapshot.tenant_id = job.tenant_id AND snapshot.export_job_id = job.id
JOIN reporting.export_projection_receipts AS receipt
  ON receipt.tenant_id = job.tenant_id AND receipt.export_job_id = job.id
JOIN objectstore.objects AS object
  ON object.tenant_id = job.tenant_id AND object.id = job.result_object_id
JOIN messaging.outbox AS event
  ON event.deployment_id = job.deployment_id
 AND event.tenant_id = job.tenant_id
 AND event.aggregate_type = 'export'
 AND event.aggregate_id = job.id
 AND event.topic = 'exports.completed.v1'
WHERE job.deployment_id = :'deployment_id'::uuid
  AND job.tenant_id = :'tenant_id'::uuid
  AND job.id = :'export_id'::uuid;
SQL
) || die "local report durable evidence query failed"

printf '%s' "$evidence" | jq -e \
  --arg deployment_id "$deployment_id" --arg tenant_id "$tenant_id" \
  --arg actor_id "$actor_id" --arg request_id "$request_id" \
  --arg worker_request_id "$worker_request_id" \
  --arg export_id "$export_id" --arg insert_id "$insert_id" '
  type == "object" and
  .status == "completed" and .attempt_count == 1 and
  .requested_by == $actor_id and .request_id == $request_id and
  .idempotency_key == ("local-report-smoke:" + $export_id) and
  .export_job_count == 1 and .snapshot_count == 1 and
  .projection_receipt_count == 1 and .object_count == 1 and
  .completion_outbox_count == 1 and
  .filters == {"from":"2026-01-01T00:00:00Z","until":"2026-01-02T00:00:00Z"} and
  (.result_object_id | type == "string") and
  (.result_content_sha256 | test("^[0-9a-f]{64}$")) and
  (.delivery_token_sha256 | test("^[0-9a-f]{64}$")) and
  .snapshot_row_count == 2 and (.snapshot_rows | length) == 2 and
  ([.snapshot_rows[] | select(
    .currency == "USD" and .event_type == "top_up" and
    .transaction_count == 1 and .amount_minor == 100000
  )] | length) == 1 and
  ([.snapshot_rows[] | select(
    .currency == "TRY" and .event_type == "top_up" and
    .transaction_count == 1 and .amount_minor == 1000000
  )] | length) == 1 and
  (.snapshot_sha256 | test("^[0-9a-f]{64}$")) and
  .snapshot_from == "2026-01-01T00:00:00+00:00" and
  .snapshot_until == "2026-01-02T00:00:00+00:00" and
  .projection_insert_id == $insert_id and .projection_row_count == 2 and
  (.projection_batch_sha256 | test("^[0-9a-f]{64}$")) and
  .object_bucket == "exports" and .object_category == "report-export" and
  .object_key == ($tenant_id + "/report-export/" + .result_object_id) and
  .object_size > 0 and .object_size <= 67108864 and
  .object_content_sha256 == .result_content_sha256 and
  .object_mime == "text/csv" and .object_state == "available" and
  .object_scan_status == "clean" and
  .object_metadata == {"mode":"local_fixture","transport":"minio","encrypted":false} and
  .outbox_topic == "exports.completed.v1" and
  .outbox_partition_key == ($tenant_id + ":" + $export_id) and
  .outbox_payload.event_id == .outbox_event_id and
  .outbox_payload.event_type == "reporting.export_completed" and
  .outbox_payload.schema_version == 1 and
  .outbox_payload.deployment_id == $deployment_id and
  .outbox_payload.tenant_id == $tenant_id and
  .outbox_payload.aggregate_id == $export_id and
  .outbox_payload.correlation_id == $worker_request_id and
  .outbox_payload.payload.object_id == .result_object_id and
  .outbox_payload.payload.content_sha256 == .result_content_sha256 and
  .outbox_payload.payload.format == "csv" and
  .outbox_payload.payload.delivery_ready == true and
  .source_transaction_count == 2 and .ledger_reconciled == true
' >/dev/null || die "local report durable evidence did not reconcile"

object_id=$(printf '%s' "$evidence" | jq -er '.result_object_id')
object_key=$(printf '%s' "$evidence" | jq -er '.object_key')
content_sha256=$(printf '%s' "$evidence" | jq -er '.result_content_sha256')
projection_sha256=$(printf '%s' "$evidence" | jq -er '.projection_batch_sha256')
object_size=$(printf '%s' "$evidence" | jq -er '.object_size')
valid_uuid "$object_id" || die "local report object identity is invalid"
[[ $content_sha256 =~ ^[0-9a-f]{64}$ ]] || die "local report content hash is invalid"
[[ $projection_sha256 =~ ^[0-9a-f]{64}$ ]] || die "local report projection hash is invalid"
case "$object_size" in
  ''|*[!0-9]*) die "local report object size is invalid" ;;
esac
readonly object_id object_key content_sha256 projection_sha256 object_size

clickhouse_query='SELECT tenant_id, `projection` AS projection_name, projection_version, insert_id, batch_hash, row_count, row_kind, row_key, toString(toUnixTimestamp64Nano(occurred_at)) AS occurred_at_unix_nano, values_json FROM sms.reporting_projections_v1 WHERE tenant_id='
clickhouse_query+="'$tenant_id' AND insert_id='$insert_id' FORMAT JSONEachRow"
if ! run_bounded docker exec -i -e SMOKE_CLICKHOUSE_QUERY="$clickhouse_query" "$clickhouse_container" \
  /bin/sh -ec 'exec clickhouse-client --user sms --query "$SMOKE_CLICKHOUSE_QUERY"' \
  >"$work_dir/clickhouse.jsonl" 2>"$work_dir/clickhouse.err"; then
  die "local report ClickHouse evidence query failed"
fi
clickhouse_query=
unset clickhouse_query

jq -s -e --arg tenant_id "$tenant_id" --arg insert_id "$insert_id" \
  --arg export_id "$export_id" --arg projection_sha256 "$projection_sha256" '
  length == 3 and
  all(.[];
    .tenant_id == $tenant_id and .projection_name == "export_cost" and
    .projection_version == 1 and .insert_id == $insert_id and
    .batch_hash == $projection_sha256 and .row_count == 2
  ) and
  ([.[] | select(.row_kind == "receipt" and .row_key == "" and .values_json == "{}")] | length) == 1 and
  ([.[] | select(.row_kind == "data")] | length) == 2 and
  ([.[] | select(.row_kind == "data") | .row_key] | sort) ==
    [($export_id + ":00000"), ($export_id + ":00001")] and
  all(.[] | select(.row_kind == "data"); .occurred_at_unix_nano == "1767312000000000000") and
  ([.[] | select(.row_kind == "data") | .values_json | fromjson |
    select(.currency == "USD" and .event_type == "top_up" and
      .transaction_count == "1" and .amount_minor == "100000")] | length) == 1 and
  ([.[] | select(.row_kind == "data") | .values_json | fromjson |
    select(.currency == "TRY" and .event_type == "top_up" and
      .transaction_count == "1" and .amount_minor == "1000000")] | length) == 1
' "$work_dir/clickhouse.jsonl" >/dev/null || \
  die "local report ClickHouse projection did not match PostgreSQL evidence"

artifact_file=$work_dir/report.csv
if ! run_bounded "$SCRIPT_DIR/compose.sh" full run --rm --no-deps -T \
  -e SMOKE_OBJECT_KEY="$object_key" --entrypoint /bin/sh object-store-init -ec \
  'MC_HOST_local="http://${OBJECT_STORE_ACCESS_KEY}:${OBJECT_STORE_SECRET_KEY}@object-store:9000"
   export MC_HOST_local
   unset OBJECT_STORE_ACCESS_KEY OBJECT_STORE_SECRET_KEY
   exec mc cat "local/exports/$SMOKE_OBJECT_KEY"' \
  >"$artifact_file" 2>"$work_dir/minio.err"; then
  die "local report MinIO artifact read failed"
fi
artifact_size=$(wc -c <"$artifact_file")
artifact_sha256=$(sha256sum "$artifact_file")
artifact_sha256=${artifact_sha256%% *}
[ "$artifact_size" = "$object_size" ] || die "local report MinIO artifact size did not reconcile"
[ "$artifact_sha256" = "$content_sha256" ] || die "local report MinIO artifact hash did not reconcile"
if ! printf '%s\r\n' 'amount_minor,currency,event_type,transaction_count' \
  '1000000,TRY,top_up,1' '100000,USD,top_up,1' | cmp -s - "$artifact_file"; then
  die "local report MinIO CSV content did not reconcile"
fi

evidence=
artifact_sha256=
unset evidence artifact_sha256
printf '%s\n' 'local_report_fixture=passed scope=report_worker_data_plane http_auth=not_tested export_completed=true post_completion_replay=true single_durable_artifact_references=true postgres_snapshot=true clickhouse_projection=true minio_artifact=true csv_content=true ledger_reconciled=true'
