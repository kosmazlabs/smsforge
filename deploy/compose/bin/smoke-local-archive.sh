#!/usr/bin/env bash

set -euo pipefail
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$SCRIPT_DIR/lib.sh"

readonly profile=${1:-full}
readonly deployment_id=30000000-0000-4000-8000-000000000001
readonly tenant_id=40000000-0000-4000-8000-00000000000a
readonly actor_id=70000000-0000-4000-8000-000000000002
readonly brand_id=80000000-0000-4000-8000-000000000001
readonly timeout_seconds=${SMOKE_TIMEOUT_SECONDS:-120}

[ "$#" -le 1 ] || die "usage: $0 [full]"
[ "$profile" = full ] || die "local archive smoke requires the full profile"
case "$timeout_seconds" in
  ''|*[!0-9]*|0[0-9]*) die "SMOKE_TIMEOUT_SECONDS must be an integer between 10 and 300" ;;
esac
[ "$timeout_seconds" -ge 10 ] && [ "$timeout_seconds" -le 300 ] || \
  die "SMOKE_TIMEOUT_SECONDS must be an integer between 10 and 300"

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
run_bounded "$SCRIPT_DIR/guard-local.sh" || die "local archive environment guard failed or timed out"
run_bounded "$SCRIPT_DIR/scan-default-secrets.sh" "$ENV_FILE" || \
  die "local archive default-secret scan failed or timed out"
run_bounded "$SCRIPT_DIR/scan-demo-credentials.sh" \
  "$(env_value LOCAL_DEMO_CREDENTIALS_FILE)" >/dev/null || \
  die "local archive demo-credential scan failed or timed out"
umask 077

container_for() {
  local service=$1 value
  value=$(run_bounded "$SCRIPT_DIR/compose.sh" full ps -q "$service" 2>/dev/null) || \
    die "required local archive service is unavailable"
  case "$value" in
    *$'\n'*|'') die "required local archive service is unavailable" ;;
    *[!0-9a-f]*) die "required local archive service is unavailable" ;;
  esac
  [ "${#value}" -ge 12 ] && [ "${#value}" -le 64 ] || \
    die "required local archive service is unavailable"
  printf '%s\n' "$value"
}

require_healthy() {
  local container=$1 state
  state=$(run_bounded docker inspect --format '{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' \
    "$container" 2>/dev/null) || die "required local archive service is unavailable"
  case "$state" in
    running\|healthy|running\|none) ;;
    *) die "required local archive service is unavailable" ;;
  esac
}

valid_uuid() {
  [[ $1 =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]]
}

new_uuid() {
  local raw
  raw=$(run_bounded openssl rand -hex 16) || die "local archive run identity generation failed"
  [[ $raw =~ ^[0-9a-f]{32}$ ]] || die "local archive run identity generation failed"
  printf '%s-%s-4%s-8%s-%s\n' \
    "${raw:0:8}" "${raw:8:4}" "${raw:12:3}" "${raw:16:3}" "${raw:20:12}"
  raw=
  unset raw
}

derived_uuid() {
  local seed=$1 digest variant
  digest=$(printf '%s' "$seed" | sha256sum) || die "local archive worker identity derivation failed"
  digest=${digest%% *}
  [[ $digest =~ ^[0-9a-f]{64}$ ]] || die "local archive worker identity derivation failed"
  variant=${digest:16:1}
  case "$variant" in
    0|4|8|c) variant=8 ;;
    1|5|9|d) variant=9 ;;
    2|6|a|e) variant=a ;;
    3|7|b|f) variant=b ;;
    *) die "local archive worker identity derivation failed" ;;
  esac
  printf '%s-%s-5%s-%s%s-%s\n' \
    "${digest:0:8}" "${digest:8:4}" "${digest:13:3}" \
    "$variant" "${digest:17:3}" "${digest:20:12}"
}

readonly db_container=$(container_for db)
readonly archive_container=$(container_for archive-worker)
readonly object_store_container=$(container_for object-store)
require_healthy "$db_container"
require_healthy "$archive_container"
require_healthy "$object_store_container"

db_read() {
  run_bounded docker exec -i -e PGOPTIONS='-c default_transaction_read_only=on' "$db_container" \
    psql -X -qAt -v ON_ERROR_STOP=1 -U postgres -d postgres \
    -v deployment_id="$deployment_id" -v tenant_id="$tenant_id" \
    -v actor_id="$actor_id" "$@" 2>/dev/null
}

permission_count=$(db_read <<'SQL'
SELECT count(*)
FROM iam.memberships AS membership
JOIN iam.roles AS role ON role.id = membership.role_id
JOIN iam.role_permissions AS role_permission ON role_permission.role_id = role.id
JOIN iam.permissions AS permission ON permission.id = role_permission.permission_id
WHERE membership.user_id = :'actor_id'::uuid
  AND membership.tenant_id = :'tenant_id'::uuid
  AND membership.status = 'active'
  AND membership.valid_from <= statement_timestamp()
  AND (membership.valid_until IS NULL OR membership.valid_until > statement_timestamp())
  AND role.status = 'active'
  AND permission.code = 'compliance.consent.manage';
SQL
) || die "local archive actor permission preflight is unavailable"
[ "$permission_count" = 1 ] || die "local archive actor lacks exactly one active consent-manage grant"

request_id=$(new_uuid)
consent_id=$(new_uuid)
iys_job_id=$(new_uuid)
ret_event_id=$(new_uuid)
suppression_id=$(new_uuid)
consent_outbox_id=$(new_uuid)
recipient_token=$(run_bounded openssl rand -hex 32) || die "local archive recipient token generation failed"
for value in "$request_id" "$consent_id" "$iys_job_id" "$ret_event_id" \
  "$suppression_id" "$consent_outbox_id"; do
  valid_uuid "$value" || die "local archive run identity generation failed"
done
[[ $recipient_token =~ ^[0-9a-f]{64}$ ]] || die "local archive recipient token generation failed"
readonly request_id consent_id iys_job_id ret_event_id suppression_id consent_outbox_id recipient_token

invoke_ret() {
  local runtime_password result
  runtime_password=$(env_value RUNTIME_CONTROL_API_PASSWORD) || \
    die "local control runtime credential is unavailable"
  result=$(PGPASSWORD="$runtime_password" run_bounded docker exec -i -e PGPASSWORD "$db_container" \
    psql -X -qAt -v ON_ERROR_STOP=1 -h 127.0.0.1 \
    -U sms_local_control_api -d postgres \
    -v deployment_id="$deployment_id" -v tenant_id="$tenant_id" \
    -v actor_id="$actor_id" -v request_id="$request_id" -v brand_id="$brand_id" \
    -v recipient_token="$recipient_token" -v consent_id="$consent_id" \
    -v iys_job_id="$iys_job_id" -v ret_event_id="$ret_event_id" \
    -v suppression_id="$suppression_id" -v consent_outbox_id="$consent_outbox_id" <<'SQL'
BEGIN;
SELECT
  set_config('app.deployment_id', :'deployment_id', true) AS deployment_context,
  set_config('app.tenant_id', :'tenant_id', true) AS tenant_context,
  set_config('app.actor_id', :'actor_id', true) AS actor_context,
  set_config('app.request_id', :'request_id', true) AS request_context
\gset
SELECT compliance.control_apply_ret(
  :'deployment_id'::uuid,
  :'tenant_id'::uuid,
  :'actor_id'::uuid,
  :'request_id'::uuid,
  :'brand_id'::uuid,
  pg_catalog.decode(:'recipient_token', 'hex'),
  statement_timestamp(),
  :'consent_id'::uuid,
  :'iys_job_id'::uuid,
  :'ret_event_id'::uuid,
  :'suppression_id'::uuid,
  :'consent_outbox_id'::uuid
);
COMMIT;
SQL
  ) || die "local archive RET RPC failed"
  runtime_password=
  unset runtime_password
  printf '%s\n' "$result"
  result=
  unset result
}

ret_result=$(invoke_ret)
printf '%s' "$ret_result" | jq -e \
  --arg event_id "$ret_event_id" --arg brand_id "$brand_id" '
  type == "object" and
  (keys | sort) == ["brand_id","cancelled_recipient_count","committed_at","id","occurred_at","replayed","source","status"] and
  .id == $event_id and .brand_id == $brand_id and .status == "RET" and
  .source == "consent_api" and .replayed == false and
  (.cancelled_recipient_count | type == "number" and . >= 0) and
  (.occurred_at | type == "string" and length >= 20 and length <= 64) and
  (.committed_at | type == "string" and length >= 20 and length <= 64)
' >/dev/null || die "local archive RET RPC returned an invalid contract"
ret_result=
unset ret_result

replay_result=$(invoke_ret)
printf '%s' "$replay_result" | jq -e \
  --arg event_id "$ret_event_id" --arg brand_id "$brand_id" '
  type == "object" and .id == $event_id and .brand_id == $brand_id and
  .status == "RET" and .source == "consent_api" and .replayed == true
' >/dev/null || die "local archive RET RPC replay returned an invalid contract"
replay_result=
unset replay_result

job_status=pending
archive_job_id=
while [ "$SECONDS" -lt "$deadline" ]; do
  status_row=$(db_read -v request_id="$request_id" -v ret_event_id="$ret_event_id" <<'SQL'
SELECT job.status || '|' || job.id::text || '|' || COALESCE(job.safe_error_code, '')
FROM audit.events AS event
JOIN audit.archive_jobs AS job ON job.audit_event_id = event.id
WHERE event.deployment_id = :'deployment_id'::uuid
  AND event.tenant_id = :'tenant_id'::uuid
  AND event.request_id = :'request_id'::uuid
  AND event.event_type = 'compliance.consent_ret_recorded'
  AND event.target_type = 'opt_out_event'
  AND event.target_id = :'ret_event_id'::uuid;
SQL
  ) || die "local archive status probe is unavailable"
  case "$status_row" in
    pending\|*|running\|*|completed\|*|failed\|*) ;;
    '') run_bounded sleep 1 || die "local archive worker did not complete within the bounded timeout"; continue ;;
    *) die "local archive worker returned an invalid durable state" ;;
  esac
  IFS='|' read -r job_status archive_job_id safe_error <<EOF
$status_row
EOF
  valid_uuid "$archive_job_id" || die "local archive job identity is invalid"
  case "$job_status" in
    completed) break ;;
    pending|running) run_bounded sleep 1 || die "local archive worker did not complete within the bounded timeout" ;;
    failed)
      case "$safe_error" in
        ''|*[!a-z0-9_]*) safe_error=unknown ;;
      esac
      die "local archive worker failed with safe code: $safe_error"
      ;;
    *) die "local archive worker returned an invalid durable state" ;;
  esac
done
[ "$job_status" = completed ] || die "local archive worker did not complete within the bounded timeout"
readonly archive_job_id

worker_request_id=$(derived_uuid "archive-work:$archive_job_id:1")
valid_uuid "$worker_request_id" || die "local archive worker identity derivation failed"
readonly worker_request_id

evidence=$(db_read -v request_id="$request_id" -v ret_event_id="$ret_event_id" \
  -v archive_job_id="$archive_job_id" <<'SQL'
SELECT pg_catalog.jsonb_build_object(
  'audit_event_id', event.id,
  'audit_event_type', event.event_type,
  'audit_target_type', event.target_type,
  'audit_target_id', event.target_id,
  'audit_actor_id', event.actor_id,
  'audit_request_id', event.request_id,
  'audit_occurred_at', event.occurred_at,
  'audit_recorded_at', event.recorded_at,
  'job_status', job.status,
  'job_attempt_count', job.attempt_count,
  'job_requested_at', job.requested_at,
  'job_completed_at', job.completed_at,
  'job_payload_sha256', pg_catalog.encode(job.payload_hash, 'hex'),
  'manifest_id', manifest.id,
  'manifest_evidence_id', manifest.evidence_id,
  'manifest_sequence', manifest.sequence,
  'manifest_event_type', manifest.event_type,
  'manifest_aggregate_type', manifest.aggregate_type,
  'manifest_aggregate_id', manifest.aggregate_id,
  'manifest_event_occurred_at', manifest.event_occurred_at,
  'manifest_requested_at', manifest.requested_at,
  'manifest_generated_at', manifest.generated_at,
  'manifest_payload_sha256', pg_catalog.encode(manifest.payload_hash, 'hex'),
  'manifest_previous_sha256', pg_catalog.encode(manifest.previous_hash, 'hex'),
  'manifest_chain_sha256', pg_catalog.encode(manifest.chain_hash, 'hex'),
  'manifest_version_token_sha256', pg_catalog.encode(manifest.object_version_token, 'hex'),
  'manifest_retention_until', manifest.retention_until,
  'manifest_legal_hold', manifest.legal_hold,
  'chain_valid', manifest.chain_hash = extensions.digest(
      COALESCE(manifest.previous_hash, pg_catalog.decode(repeat('00', 32), 'hex'))
      || job.payload_hash
      || pg_catalog.convert_to(manifest.evidence_id, 'UTF8')
      || pg_catalog.int8send(manifest.sequence), 'sha256'),
  'previous_link_valid', manifest.previous_hash IS NOT DISTINCT FROM (
      SELECT previous.chain_hash
      FROM audit.evidence_manifests AS previous
      WHERE previous.deployment_id = manifest.deployment_id
        AND previous.tenant_id = manifest.tenant_id
        AND previous.sequence = manifest.sequence - 1),
  'object_id', object.id,
  'object_bucket', object.bucket,
  'object_category', object.category,
  'object_key', object.object_key,
  'object_mime', object.detected_mime,
  'object_size', object.byte_size,
  'object_content_sha256', pg_catalog.encode(object.content_sha256, 'hex'),
  'object_state', object.state,
  'object_scan_status', object.scan_status,
  'object_metadata', object.encryption_metadata,
  'object_retention_until', object.retention_until,
  'object_retention_wire', pg_catalog.to_char(
      object.retention_until AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
  'object_legal_hold', object.legal_hold,
  'outbox_event_id', outbox.id,
  'outbox_topic', outbox.topic,
  'outbox_partition_key', outbox.partition_key,
  'outbox_payload', pg_catalog.convert_from(outbox.payload, 'UTF8')::jsonb
) || pg_catalog.jsonb_build_object(
  'ret_event_count', (
      SELECT count(*) FROM compliance.opt_out_events AS ret
      WHERE ret.deployment_id = :'deployment_id'::uuid
        AND ret.tenant_id = :'tenant_id'::uuid
        AND ret.source_event_id = :'request_id'),
  'audit_event_count', (
      SELECT count(*) FROM audit.events AS replay_event
      WHERE replay_event.deployment_id = :'deployment_id'::uuid
        AND replay_event.tenant_id = :'tenant_id'::uuid
        AND replay_event.request_id = :'request_id'::uuid
        AND replay_event.event_type = 'compliance.consent_ret_recorded'),
  'archive_job_count', (
      SELECT count(*) FROM audit.archive_jobs AS replay_job
      WHERE replay_job.deployment_id = :'deployment_id'::uuid
        AND replay_job.tenant_id = :'tenant_id'::uuid
        AND replay_job.audit_event_id = event.id),
  'manifest_count', (
      SELECT count(*) FROM audit.evidence_manifests AS replay_manifest
      WHERE replay_manifest.deployment_id = :'deployment_id'::uuid
        AND replay_manifest.tenant_id = :'tenant_id'::uuid
        AND replay_manifest.evidence_id = 'audit:' || job.id::text),
  'object_count', (
      SELECT count(*) FROM objectstore.objects AS replay_object
      WHERE replay_object.deployment_id = :'deployment_id'::uuid
        AND replay_object.tenant_id = :'tenant_id'::uuid
        AND replay_object.id = object.id),
  'archive_outbox_count', (
      SELECT count(*) FROM messaging.outbox AS replay_outbox
      WHERE replay_outbox.deployment_id = :'deployment_id'::uuid
        AND replay_outbox.tenant_id = :'tenant_id'::uuid
        AND replay_outbox.aggregate_type = 'evidence'
        AND replay_outbox.aggregate_id = job.id
        AND replay_outbox.topic = 'audit.evidence.archived.v1')
)
FROM audit.events AS event
JOIN audit.archive_jobs AS job ON job.audit_event_id = event.id
JOIN audit.evidence_manifests AS manifest
  ON manifest.tenant_id = job.tenant_id AND manifest.id = job.evidence_manifest_id
JOIN objectstore.objects AS object
  ON object.tenant_id = manifest.tenant_id AND object.id = manifest.evidence_object_id
JOIN messaging.outbox AS outbox
  ON outbox.deployment_id = job.deployment_id
 AND outbox.tenant_id = job.tenant_id
 AND outbox.aggregate_type = 'evidence'
 AND outbox.aggregate_id = job.id
 AND outbox.topic = 'audit.evidence.archived.v1'
WHERE event.deployment_id = :'deployment_id'::uuid
  AND event.tenant_id = :'tenant_id'::uuid
  AND event.request_id = :'request_id'::uuid
  AND event.target_id = :'ret_event_id'::uuid
  AND job.id = :'archive_job_id'::uuid;
SQL
) || die "local archive durable evidence query failed"

printf '%s' "$evidence" | jq -e \
  --arg deployment_id "$deployment_id" --arg tenant_id "$tenant_id" \
  --arg actor_id "$actor_id" --arg request_id "$request_id" \
  --arg ret_event_id "$ret_event_id" --arg archive_job_id "$archive_job_id" \
  --arg worker_request_id "$worker_request_id" '
  type == "object" and
  .audit_event_id == $archive_job_id and
  .audit_event_type == "compliance.consent_ret_recorded" and
  .audit_target_type == "opt_out_event" and .audit_target_id == $ret_event_id and
  .audit_actor_id == $actor_id and .audit_request_id == $request_id and
  .audit_occurred_at == .audit_recorded_at and
  .job_status == "completed" and .job_attempt_count == 1 and
  .job_requested_at == .audit_recorded_at and
  .job_completed_at >= .job_requested_at and
  (.job_payload_sha256 | test("^[0-9a-f]{64}$")) and
  .manifest_evidence_id == ("audit:" + $archive_job_id) and
  (.manifest_id | type == "string") and .manifest_sequence >= 1 and
  .manifest_event_type == .audit_event_type and
  .manifest_aggregate_type == "consent" and .manifest_aggregate_id == $ret_event_id and
  .manifest_event_occurred_at == .audit_occurred_at and
  .manifest_requested_at == .job_requested_at and
  .manifest_generated_at == .job_completed_at and
  .manifest_payload_sha256 == .job_payload_sha256 and
  (.manifest_chain_sha256 | test("^[0-9a-f]{64}$")) and
  (.manifest_version_token_sha256 | test("^[0-9a-f]{64}$")) and
  .chain_valid == true and .previous_link_valid == true and
  .manifest_retention_until == .object_retention_until and
  .manifest_legal_hold == true and .object_legal_hold == true and
  .object_bucket == "audit-evidence" and .object_category == "audit-manifest" and
  .object_key == ($tenant_id + "/audit-manifest/" + .object_id) and
  .object_mime == "application/json" and .object_size > 0 and .object_size <= 16777216 and
  (.object_content_sha256 | test("^[0-9a-f]{64}$")) and
  .object_state == "available" and .object_scan_status == "clean" and
  .object_metadata == {"mode":"local_fixture","envelope":"hmac-sha256"} and
  .outbox_topic == "audit.evidence.archived.v1" and
  .outbox_partition_key == ($tenant_id + ":" + $archive_job_id) and
  .outbox_payload.event_id == .outbox_event_id and
  .outbox_payload.event_type == "audit.evidence_archived" and
  .outbox_payload.schema_version == 1 and
  .outbox_payload.deployment_id == $deployment_id and
  .outbox_payload.tenant_id == $tenant_id and
  .outbox_payload.aggregate_id == $archive_job_id and
  .outbox_payload.correlation_id == $worker_request_id and
  .outbox_payload.payload.manifest_id == .manifest_id and
  .outbox_payload.payload.chain_sha256 == .manifest_chain_sha256 and
  .outbox_payload.payload.sequence == .manifest_sequence and
  .ret_event_count == 1 and .audit_event_count == 1 and
  .archive_job_count == 1 and .manifest_count == 1 and
  .object_count == 1 and .archive_outbox_count == 1
' >/dev/null || die "local archive durable evidence did not reconcile"

object_key=$(printf '%s' "$evidence" | jq -er '.object_key')
object_id=$(printf '%s' "$evidence" | jq -er '.object_id')
object_size=$(printf '%s' "$evidence" | jq -er '.object_size')
object_sha256=$(printf '%s' "$evidence" | jq -er '.object_content_sha256')
retention_wire=$(printf '%s' "$evidence" | jq -er '.object_retention_wire')
case "$object_size" in
  ''|*[!0-9]*) die "local archive object size is invalid" ;;
esac
[[ $object_sha256 =~ ^[0-9a-f]{64}$ ]] || die "local archive object hash is invalid"
readonly object_key object_id object_size object_sha256 retention_wire

work_dir=$(mktemp -d /tmp/sms-local-archive.XXXXXX)
case "$work_dir" in
  /tmp/sms-local-archive.*) ;;
  *) die "refusing unsafe local archive work directory" ;;
esac
cleanup() {
  local status=$?
  trap - EXIT HUP INT TERM
  case "$work_dir" in
    /tmp/sms-local-archive.*) rm -rf -- "$work_dir" ;;
  esac
  exit "$status"
}
trap cleanup EXIT HUP INT TERM
chmod 700 "$work_dir"

if ! run_bounded "$SCRIPT_DIR/compose.sh" full run --rm --no-deps -T \
  -e SMOKE_OBJECT_KEY="$object_key" --entrypoint /bin/sh object-store-init -ec \
  'MC_HOST_local="http://${OBJECT_STORE_ACCESS_KEY}:${OBJECT_STORE_SECRET_KEY}@object-store:9000"
   export MC_HOST_local
   unset OBJECT_STORE_ACCESS_KEY OBJECT_STORE_SECRET_KEY
   exec mc stat --json "local/audit-evidence/$SMOKE_OBJECT_KEY"' \
  >"$work_dir/stat.json" 2>"$work_dir/stat.err"; then
  die "local archive MinIO Object Lock stat failed"
fi

if ! run_bounded "$SCRIPT_DIR/compose.sh" full run --rm --no-deps -T \
  -e SMOKE_OBJECT_KEY="$object_key" --entrypoint /bin/sh object-store-init -ec \
  'MC_HOST_local="http://${OBJECT_STORE_ACCESS_KEY}:${OBJECT_STORE_SECRET_KEY}@object-store:9000"
   export MC_HOST_local
   unset OBJECT_STORE_ACCESS_KEY OBJECT_STORE_SECRET_KEY
   exec mc cat "local/audit-evidence/$SMOKE_OBJECT_KEY"' \
  >"$work_dir/artifact.worm" 2>"$work_dir/cat.err"; then
  die "local archive MinIO artifact read failed"
fi

artifact_size=$(wc -c <"$work_dir/artifact.worm")
artifact_sha256=$(run_bounded sha256sum "$work_dir/artifact.worm") || \
  die "local archive MinIO artifact hash failed"
artifact_sha256=${artifact_sha256%% *}
[ "$artifact_size" = "$object_size" ] || die "local archive MinIO artifact size did not reconcile"
[ "$artifact_sha256" = "$object_sha256" ] || die "local archive MinIO artifact hash did not reconcile"

run_bounded jq -e --arg object_id "$object_id" --arg retention "$retention_wire" \
  --argjson object_size "$object_size" '
  .status == "success" and .type == "file" and .name == $object_id and .size == $object_size and
  (.versionID | type == "string" and length >= 1 and length <= 1024) and
  (.checksum.SHA256 | type == "string" and length >= 1 and length <= 256) and
  .metadata["X-Amz-Object-Lock-Legal-Hold"] == "ON" and
  .metadata["X-Amz-Object-Lock-Mode"] == "COMPLIANCE" and
  .metadata["X-Amz-Object-Lock-Retain-Until-Date"] == $retention
' "$work_dir/stat.json" >/dev/null || die "local archive MinIO Object Lock evidence did not reconcile"

header=$(run_bounded sed -n '1p' "$work_dir/artifact.worm") || \
  die "local archive fixture envelope read failed"
payload=$(run_bounded sed -n '2p' "$work_dir/artifact.worm") || \
  die "local archive fixture envelope read failed"
signature=$(run_bounded sed -n '3p' "$work_dir/artifact.worm") || \
  die "local archive fixture envelope read failed"
[ "$header" = 'SMS-LOCAL-WORM-V1' ] || die "local archive fixture envelope is invalid"
[[ $payload =~ ^[A-Za-z0-9+/]+$ ]] || die "local archive fixture payload is invalid"
[[ $signature =~ ^[0-9a-f]{64}$ ]] || die "local archive fixture signature is invalid"

evidence=
payload=
signature=
artifact_sha256=
unset evidence payload signature artifact_sha256
printf '%s\n' 'local_archive_fixture=passed scope=archive_worker_data_plane http_auth=not_tested production_worm=not_tested authorized_ret_rpc=true rpc_replay=true audit_allowlist=true archive_completed=true hash_chain=true immutable_manifest=true object_lock_compliance=true legal_hold=true versioned_minio_artifact=true outbox_reconciled=true single_durable_artifact_references=true local_fixture_sealer=true'
