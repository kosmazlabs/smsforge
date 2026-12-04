#!/usr/bin/env bash

set -euo pipefail
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$SCRIPT_DIR/lib.sh"

readonly profile=${1:-full}
readonly deployment_id=30000000-0000-4000-8000-000000000001
readonly tenant_id=40000000-0000-4000-8000-00000000000a
readonly subject_id=70000000-0000-4000-8000-000000000002
readonly brand_id=80000000-0000-4000-8000-000000000001
readonly header_id=81000000-0000-4000-8000-000000000001
readonly webhook_endpoint_id=91800000-0000-4000-8000-000000000002
readonly provider_id=f2000000-0000-4000-8000-000000000001
readonly timeout_seconds=${SMOKE_TIMEOUT_SECONDS:-120}

[ "$#" -le 1 ] || die "usage: $0 [full]"
[ "$profile" = full ] || die "local message-flow smoke requires the full profile"
case "$timeout_seconds" in
  ''|*[!0-9]*) die "SMOKE_TIMEOUT_SECONDS must be an integer between 10 and 300" ;;
esac
[ "$timeout_seconds" -ge 10 ] && [ "$timeout_seconds" -le 300 ] || \
  die "SMOKE_TIMEOUT_SECONDS must be an integer between 10 and 300"

require_command base64
require_command curl
require_command date
require_command docker
require_command jq
require_command mktemp
require_command wc
[ -f "$ENV_FILE" ] || die "local environment is missing; run bin/bootstrap.sh full"
"$SCRIPT_DIR/guard-local.sh"
"$SCRIPT_DIR/scan-default-secrets.sh" "$ENV_FILE"
credential_file=$(env_value LOCAL_DEMO_CREDENTIALS_FILE) || \
  die "local demo credential path is unavailable"
[ ! -L "$credential_file" ] || die "local demo credential path must not be a symlink"
readonly credential_file
"$SCRIPT_DIR/scan-demo-credentials.sh" "$credential_file" >/dev/null
umask 077

container_for_optional() {
  local service=$1 value
  value=$("$SCRIPT_DIR/compose.sh" full ps -q "$service" 2>/dev/null) || return 1
  case "$value" in
    *$'\n'*|''|*[!0-9a-f]*) return 1 ;;
  esac
  [ "${#value}" -ge 12 ] && [ "${#value}" -le 64 ] || return 1
  printf '%s\n' "$value"
}

container_is_running() {
  local container=$1
  [ "$(docker inspect --format '{{.State.Status}}' "$container" 2>/dev/null || true)" = running ]
}

environment_has_exact() {
  local container=$1 expected=$2 observed
  observed=$(docker inspect --format \
    "{{range .Config.Env}}{{if eq . \"$expected\"}}matched{{end}}{{end}}" \
    "$container" 2>/dev/null) || return 1
  [ "$observed" = matched ]
}

# These checks intentionally run before application health/login. Missing IAM
# v2 makes message-api unready; reporting that reviewed blocker is more useful
# and less variable than surfacing a downstream health or HTTP error.
db_container=$(container_for_optional db || true)
iam_ready=false
wallet_ready=false
if [ -n "$db_container" ] && container_is_running "$db_container"; then
  catalog=$(
    docker exec -i "$db_container" psql -X -qAt -v ON_ERROR_STOP=1 \
      -U postgres -d postgres -v tenant_id="$tenant_id" 2>/dev/null <<'SQL'
WITH required_ingest(signature) AS (
  VALUES
    ('iam.control_auth_session_state_v1(uuid,uuid,timestamptz)'),
    ('iam.control_bff_session_find_v2(bytea)'),
    ('iam.control_api_key_find_v2(text)'),
    ('iam.control_api_key_mark_last_used_v2(uuid,timestamptz,inet)'),
    ('iam.control_resolve_active_membership_v2(uuid,uuid,timestamptz)')
), resolved_ingest AS (
  SELECT signature, pg_catalog.to_regprocedure(signature) AS procedure_oid
  FROM required_ingest
), compliance_writer AS (
  SELECT pg_catalog.to_regprocedure('compliance.pipeline_evaluate_message_decision_v1(uuid,uuid)') AS procedure_oid
)
SELECT
  CASE WHEN (
    SELECT count(*) FILTER (
      WHERE procedure_oid IS NOT NULL
        AND pg_catalog.has_function_privilege('sms_local_ingest', procedure_oid, 'EXECUTE')
    ) = 5 FROM resolved_ingest
  ) AND (
    SELECT procedure_oid IS NOT NULL
       AND pg_catalog.has_function_privilege('sms_local_compliance', procedure_oid, 'EXECUTE')
    FROM compliance_writer
  ) THEN 'iam-ready' ELSE 'iam-blocked' END || '|' ||
  CASE WHEN (
    SELECT count(*) = 1 AND min(ledger_balance_minor - held_minor) > 0
    FROM billing.wallet_balances
    WHERE deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
      AND tenant_id = :'tenant_id'::uuid
      AND currency = 'TRY'
  ) THEN 'wallet-ready' ELSE 'wallet-blocked' END;
SQL
  ) || catalog=
  case "$catalog" in
    iam-ready\|wallet-ready) iam_ready=true; wallet_ready=true ;;
    iam-ready\|wallet-blocked) iam_ready=true ;;
    iam-blocked\|wallet-ready) wallet_ready=true ;;
  esac
fi

provider_ready=false
quote_container=$(container_for_optional quote-worker || true)
routing_container=$(container_for_optional routing-worker || true)
provider_container=$(container_for_optional provider-gateway || true)
if [ -n "$quote_container" ] && [ -n "$routing_container" ] && [ -n "$provider_container" ] && \
   container_is_running "$quote_container" && container_is_running "$routing_container" && \
   container_is_running "$provider_container" && \
   environment_has_exact "$quote_container" "PIPELINE_PROVIDER_ID=$provider_id" && \
   environment_has_exact "$routing_container" "PIPELINE_PROVIDER_ID=$provider_id" && \
   environment_has_exact "$provider_container" "PROVIDER_ID=$provider_id" && \
   environment_has_exact "$provider_container" 'PROVIDER_MODE=mock'; then
  provider_ready=true
fi

preflight_blocked=0
if [ "$iam_ready" != true ]; then
  note 'blocked: reviewer-approved IAM v2 runtime surface is unavailable'
  preflight_blocked=1
fi
if [ "$wallet_ready" != true ]; then
  note 'blocked: tenant-A TRY wallet fixture is unavailable'
  preflight_blocked=1
fi
if [ "$provider_ready" != true ]; then
  note 'blocked: local provider identity alignment is unavailable'
  preflight_blocked=1
fi

if [ "$preflight_blocked" -ne 0 ]; then
  exit 1
fi

# The implementation below is deliberately unreachable while the source-level
# guard above is present. It is kept complete so that the eventual reviewed
# writer change enables a real HTTP/broker/provider path, not a DB mutation
# shortcut.
readonly provider_group=provider-gateway-dispatch-v1
readonly required_services='auth message-api pipeline-worker storage-scan-worker quote-worker billing-worker routing-worker provider-gateway pipeline-webhook local-webhook-receiver redpanda local-gateway'
for service in $required_services; do
  container=$(container_for_optional "$service") || die "required local message-flow service is unavailable"
  state=$(docker inspect --format '{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' \
    "$container" 2>/dev/null) || die "required local message-flow service is unavailable"
  case "$state" in
    running\|healthy|running\|none) ;;
    *) die "required local message-flow service is unavailable" ;;
  esac
done
receiver_container=$(container_for_optional local-webhook-receiver) || die "required local message-flow service is unavailable"
redpanda_container=$(container_for_optional redpanda) || die "required local message-flow service is unavailable"
readonly receiver_container redpanda_container

valid_uuid() {
  [[ $1 =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]]
}

credential_value() {
  local key=$1 count
  count=$(awk -v wanted="$key" 'index($0, wanted "=") == 1 { count++ } END { print count + 0 }' \
    "$credential_file")
  [ "$count" -eq 1 ] || die "local demo credential file is malformed"
  env_value "$key" "$credential_file"
}

db_query() {
  docker exec -i -e PGOPTIONS='-c default_transaction_read_only=on' "$db_container" \
    psql -X -qAt -v ON_ERROR_STOP=1 \
    -U postgres -d postgres -v tenant_id="$tenant_id" "$@" 2>/dev/null
}

wait_for() {
  local description=$1
  shift
  local deadline=$((SECONDS + timeout_seconds))
  until "$@"; do
    [ "$SECONDS" -lt "$deadline" ] || die "$description timed out"
    sleep 1
  done
}

work_dir=$(mktemp -d /tmp/sms-local-message-flow.XXXXXX)
case "$work_dir" in
  /tmp/sms-local-message-flow.*) ;;
  *) die "refusing unsafe local message-flow work directory" ;;
esac
cleanup() {
  local status=$?
  trap - EXIT HUP INT TERM
  case "$work_dir" in
    /tmp/sms-local-message-flow.*) rm -rf -- "$work_dir" ;;
  esac
  exit "$status"
}
trap cleanup EXIT HUP INT TERM
chmod 700 "$work_dir"

request_id=$(db_query <<'SQL'
SELECT extensions.gen_random_uuid()::text;
SQL
) || die "local message-flow identity generation failed"
case "$request_id" in
  *$'\n'*|'') die "local message-flow identity generation failed" ;;
esac
valid_uuid "$request_id" || die "local message-flow identity generation failed"
readonly request_id
readonly idempotency_key=local-message-flow-$request_id

demo_password=$(credential_value LOCAL_DEMO_PASSWORD)
publishable_key=$(env_value SUPABASE_PUBLISHABLE_KEY) || die "local publishable key is unavailable"
[[ $publishable_key =~ ^sb_publishable_[A-Za-z0-9_-]{22}_[A-Za-z0-9_-]{8}$ ]] || \
  die "local publishable key is malformed"
jq -cn --arg email 'owner@tenant-a.sms.example.invalid' --arg password "$demo_password" \
  '{email:$email,password:$password}' >"$work_dir/login-request.json"
demo_password=
unset demo_password
chmod 600 "$work_dir/login-request.json"
printf '%s\n' \
  'silent' \
  'show-error' \
  'connect-timeout = 2' \
  'max-time = 15' \
  'request = "POST"' \
  'header = "Host: api.sms.localhost:8080"' \
  "header = \"apikey: $publishable_key\"" \
  'header = "Content-Type: application/json"' \
  'url = "http://127.0.0.1:8080/auth/v1/token?grant_type=password"' \
  >"$work_dir/login-curl.conf"
chmod 600 "$work_dir/login-curl.conf"
login_status=$(curl --config "$work_dir/login-curl.conf" \
  --data-binary @"$work_dir/login-request.json" --output "$work_dir/login-response.json" \
  --write-out '%{http_code}') || die "local password login request failed"
[ "$login_status" = 200 ] || die "local password login failed"
access_token=$(jq -er --arg subject "$subject_id" '
  select(.user.id == $subject) | .access_token |
  select(type == "string" and length > 100 and test("^[A-Za-z0-9_-]+[.][A-Za-z0-9_-]+[.][A-Za-z0-9_-]+$"))
' "$work_dir/login-response.json") || die "local password login returned an invalid identity"

jq -cn --arg brand "$brand_id" --arg header "$header_id" \
  '{brand_id:$brand,header_id:$header,message_class:"transactional",body:"LOCAL MESSAGE FLOW SMOKE",duplicate_policy:"prefer_no_duplicate",recipients:[{msisdn:"+905551110001"}]}' \
  >"$work_dir/message-request.json"
chmod 600 "$work_dir/message-request.json"
printf '%s\n' \
  'silent' \
  'show-error' \
  'connect-timeout = 2' \
  'max-time = 20' \
  'request = "POST"' \
  'header = "Host: api.sms.localhost:8080"' \
  "header = \"apikey: $publishable_key\"" \
  "header = \"Authorization: Bearer $access_token\"" \
  "header = \"X-Tenant-Id: $tenant_id\"" \
  "header = \"X-Request-Id: $request_id\"" \
  "header = \"Idempotency-Key: $idempotency_key\"" \
  'header = "Content-Type: application/json"' \
  'url = "http://127.0.0.1:8080/v1/messages"' \
  >"$work_dir/message-curl.conf"
chmod 600 "$work_dir/message-curl.conf"
access_token=
publishable_key=
unset access_token publishable_key

post_message() {
  local suffix=$1
  curl --config "$work_dir/message-curl.conf" \
    --data-binary @"$work_dir/message-request.json" \
    --dump-header "$work_dir/message-$suffix.headers" \
    --output "$work_dir/message-$suffix.json" --write-out '%{http_code}'
}

first_status=$(post_message first) || die "local message POST failed"
second_status=$(post_message replay) || die "local message replay POST failed"
[ "$first_status" = 202 ] && [ "$second_status" = 202 ] || \
  die "local message POST did not return the accepted replay contract"
awk 'BEGIN { IGNORECASE=1 } /^Idempotent-Replayed:/ { count++ } END { exit count == 0 ? 0 : 1 }' \
  "$work_dir/message-first.headers" || die "first local message POST was unexpectedly marked replayed"
awk 'BEGIN { IGNORECASE=1 } /^Idempotent-Replayed:[[:space:]]*true\r?$/ { count++ } END { exit count == 1 ? 0 : 1 }' \
  "$work_dir/message-replay.headers" || die "local message replay header is invalid"
jq -S -c . "$work_dir/message-first.json" >"$work_dir/message-first.canonical"
jq -S -c . "$work_dir/message-replay.json" >"$work_dir/message-replay.canonical"
cmp -s "$work_dir/message-first.canonical" "$work_dir/message-replay.canonical" || \
  die "local message replay response changed"

response_identity=$(jq -er '
  select(.accepted_count == 1 and .rejected_count == 0 and (.items | length) == 1) |
  select(.items[0].index == 0 and .items[0].status == "accepted") |
  .batch_id + "|" + .items[0].message_id
' "$work_dir/message-first.json") || die "local message response is invalid"
batch_id=${response_identity%%|*}
message_id=${response_identity#*|}
response_identity=
unset response_identity
valid_uuid "$batch_id" && valid_uuid "$message_id" || die "local message response identities are invalid"
readonly batch_id message_id

mock_delivery_ready() {
  local record
  record=$(db_query -v request_id="$request_id" -v batch_id="$batch_id" -v message_id="$message_id" \
    -v idempotency_key="$idempotency_key" <<'SQL'
SELECT attempt.id::text || '|' || attempt.provider_message_id_normalized || '|' ||
       delivery.event_id::text || '|' || ingest.provider_event_key
FROM messaging.messages AS message
JOIN messaging.submit_attempts AS attempt
  ON attempt.deployment_id = message.deployment_id
 AND attempt.tenant_id = message.tenant_id AND attempt.message_id = message.id
JOIN messaging.provider_message_ids AS provider_message
  ON provider_message.deployment_id = attempt.deployment_id
 AND provider_message.tenant_id = attempt.tenant_id
 AND provider_message.message_id = message.id AND provider_message.attempt_id = attempt.id
JOIN messaging.delivery_receipts AS delivery
  ON delivery.deployment_id = attempt.deployment_id
 AND delivery.tenant_id = attempt.tenant_id
 AND delivery.message_id = message.id AND delivery.attempt_id = attempt.id
JOIN messaging.provider_ingest_receipts AS ingest
  ON ingest.deployment_id = delivery.deployment_id
 AND ingest.tenant_id = delivery.tenant_id AND ingest.id = delivery.event_id
WHERE message.deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
  AND message.tenant_id = :'tenant_id'::uuid
  AND message.id = :'message_id'::uuid AND message.batch_id = :'batch_id'::uuid
  AND message.sender_header_id = '81000000-0000-4000-8000-000000000001'::uuid
  AND message.brand_id = '80000000-0000-4000-8000-000000000001'::uuid
  AND message.state = 'DELIVERED' AND message.terminal_at IS NOT NULL
  AND message.provider_id = 'f2000000-0000-4000-8000-000000000001'
  AND attempt.attempt_number = 1 AND attempt.state = 'ACCEPTED'
  AND attempt.provider_id = 'f2000000-0000-4000-8000-000000000001'
  AND attempt.provider_message_id_normalized ~ '^[0-9]{1,128}$'
  AND provider_message.provider_id = attempt.provider_id
  AND provider_message.normalized_id = attempt.provider_message_id_normalized
  AND provider_message.raw_id = attempt.provider_message_id_raw
  AND delivery.provider_id = attempt.provider_id
  AND delivery.provider_message_id_raw = attempt.provider_message_id_raw
  AND delivery.provider_message_id_normalized = attempt.provider_message_id_normalized
  AND delivery.canonical_status = 'DELIVERED' AND delivery.applied
  AND delivery.stale_reason IS NULL
  AND delivery.provider_occurred_at = delivery.received_at
  AND delivery.evidence_ref ~ '^evidence://mock/[0-9a-f]{24}$'
  AND ingest.provider_id = attempt.provider_id AND ingest.callback_kind = 'delivery'
  AND ingest.provider_event_key ~ '^dlr_[0-9a-f]{24}$'
  AND ingest.outcome = 'applied' AND ingest.resource_id = delivery.event_id
  AND ingest.received_at = delivery.received_at
  AND octet_length(ingest.request_hash) = 32
  AND (SELECT count(*) = 1 FROM messaging.message_status_history AS history
       WHERE history.deployment_id = message.deployment_id
         AND history.tenant_id = message.tenant_id AND history.message_id = message.id
         AND history.from_state = 'ACCEPTED_BY_PROVIDER' AND history.to_state = 'DELIVERED'
         AND history.event_id = delivery.event_id
         AND history.provider_occurred_at = delivery.provider_occurred_at
         AND history.metadata = jsonb_build_object(
           'attempt_id', attempt.id, 'provider_id', attempt.provider_id))
  AND (SELECT count(*) = 1 FROM messaging.idempotency_records
       WHERE deployment_id = message.deployment_id AND tenant_id = message.tenant_id
         AND endpoint = '/v1/messages'
         AND key_hash = extensions.digest(:'idempotency_key', 'sha256')
         AND principal_id = '70000000-0000-4000-8000-000000000002'::uuid
         AND status = 'complete' AND response_code = 202 AND resource_id = :'batch_id'::uuid);
SQL
  ) || return 1
  case "$record" in *$'\n'*|'') return 1 ;; esac
  printf '%s\n' "$record" >"$work_dir/mock-delivery.record"
}

wait_for "local synchronous mock provider delivery" mock_delivery_ready
mock_delivery_record=$(<"$work_dir/mock-delivery.record")
IFS='|' read -r attempt_id provider_message_id callback_resource_id provider_event_id extra \
  <<<"$mock_delivery_record"
mock_delivery_record=
unset mock_delivery_record
valid_uuid "$attempt_id" && valid_uuid "$callback_resource_id" && [ -z "$extra" ] || \
  die "local synchronous mock delivery identities are invalid"
[[ $provider_message_id =~ ^[0-9]{1,128}$ ]] || \
  die "local mock provider message identity is invalid"
[[ $provider_event_id =~ ^dlr_[0-9a-f]{24}$ ]] || \
  die "local mock provider event identity is invalid"
readonly attempt_id provider_message_id callback_resource_id provider_event_id

durable_flow_complete() {
  local snapshot
  snapshot=$(db_query -v request_id="$request_id" -v message_id="$message_id" \
    -v attempt_id="$attempt_id" -v provider_message_id="$provider_message_id" \
    -v provider_event_id="$provider_event_id" \
    -v callback_resource_id="$callback_resource_id" <<'SQL'
SELECT CASE WHEN
  (SELECT count(*) = 1 FROM messaging.messages
    WHERE deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
      AND tenant_id = :'tenant_id'::uuid
      AND id = :'message_id'::uuid AND state = 'DELIVERED' AND terminal_at IS NOT NULL)
  AND (SELECT count(*) = 1 FROM messaging.submit_attempts
    WHERE deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
      AND tenant_id = :'tenant_id'::uuid
      AND id = :'attempt_id'::uuid AND message_id = :'message_id'::uuid
      AND attempt_number = 1 AND state = 'ACCEPTED'
      AND provider_id = 'f2000000-0000-4000-8000-000000000001'
      AND provider_message_id_raw = :'provider_message_id'
      AND provider_message_id_normalized = :'provider_message_id')
  AND (SELECT count(*) = 1
       FROM messaging.provider_ingest_receipts AS ingest
       JOIN messaging.delivery_receipts AS receipt
         ON receipt.deployment_id = ingest.deployment_id
        AND receipt.tenant_id = ingest.tenant_id AND receipt.event_id = ingest.id
       WHERE ingest.deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
         AND ingest.tenant_id = :'tenant_id'::uuid
         AND ingest.id = :'callback_resource_id'::uuid
         AND ingest.provider_id = 'f2000000-0000-4000-8000-000000000001'
         AND ingest.callback_kind = 'delivery'
         AND ingest.provider_event_key = :'provider_event_id'
         AND ingest.provider_event_key = 'dlr_' || substring(
           pg_catalog.encode(extensions.digest(
             '36:' || :'attempt_id' || '7:DELIVRD2:1s', 'sha256'), 'hex'), 1, 24)
         AND ingest.outcome = 'applied' AND ingest.resource_id = ingest.id
         AND ingest.received_at = receipt.received_at
         AND pg_catalog.octet_length(ingest.request_hash) = 32
         AND receipt.message_id = :'message_id'::uuid
         AND receipt.attempt_id = :'attempt_id'::uuid
         AND receipt.provider_id = ingest.provider_id
         AND receipt.provider_message_id_raw = :'provider_message_id'
         AND receipt.provider_message_id_normalized = :'provider_message_id'
         AND receipt.canonical_status = 'DELIVERED' AND receipt.applied
         AND receipt.stale_reason IS NULL
         AND receipt.provider_occurred_at = receipt.received_at
         AND receipt.evidence_ref = 'evidence://mock/' || substring(
           pg_catalog.encode(extensions.digest(
             pg_catalog.length(:'provider_event_id')::text || ':' || :'provider_event_id',
             'sha256'), 'hex'), 1, 24))
  AND (SELECT count(*) = 1
       FROM messaging.outbox AS event
       JOIN messaging.delivery_receipts AS receipt
         ON receipt.deployment_id = event.deployment_id
        AND receipt.tenant_id = event.tenant_id
        AND receipt.message_id = event.aggregate_id
        AND receipt.event_id = :'callback_resource_id'::uuid
       CROSS JOIN LATERAL (
         SELECT pg_catalog.convert_from(event.payload, 'UTF8')::jsonb AS body
       ) AS decoded
       WHERE event.deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
         AND event.tenant_id = :'tenant_id'::uuid
         AND event.aggregate_type = 'delivery' AND event.aggregate_id = :'message_id'::uuid
         AND event.topic = 'deliveries.received.v1'
         AND event.partition_key = :'tenant_id' || ':' || :'message_id'
         AND event.deployment_epoch IS NULL
         AND pg_catalog.jsonb_object_length(decoded.body) = 11
         AND decoded.body ?& ARRAY[
           'event_id','event_type','schema_version','deployment_id','tenant_id',
           'aggregate_id','correlation_id','causation_id','occurred_at',
           'traceparent','payload'
         ]
         AND decoded.body->>'event_id' = event.id::text
         AND decoded.body->>'event_type' = 'delivery.received'
         AND decoded.body->'schema_version' = '1'::jsonb
         AND decoded.body->>'deployment_id' = event.deployment_id::text
         AND decoded.body->>'tenant_id' = event.tenant_id::text
         AND decoded.body->>'aggregate_id' = :'message_id'
         AND decoded.body->>'correlation_id' = :'request_id'
         AND decoded.body->>'causation_id' = :'callback_resource_id'
         AND (decoded.body->>'occurred_at')::timestamptz = event.created_at
         AND decoded.body->'traceparent' = 'null'::jsonb
         AND pg_catalog.jsonb_object_length(decoded.body->'payload') = 8
         AND decoded.body->'payload' ?& ARRAY[
           'attempt_id','provider_id','provider_message_token','delivery_status',
           'canonical_error','provider_occurred_at','received_at','evidence_ref'
         ]
         AND decoded.body->'payload'->>'attempt_id' = :'attempt_id'
         AND decoded.body->'payload'->>'provider_id' =
           'f2000000-0000-4000-8000-000000000001'
         AND decoded.body->'payload'->>'provider_message_token' =
           pg_catalog.encode(extensions.digest(:'provider_message_id', 'sha256'), 'hex')
         AND decoded.body->'payload'->>'delivery_status' = 'delivered'
         AND decoded.body->'payload'->'canonical_error' = 'null'::jsonb
         AND (decoded.body->'payload'->>'provider_occurred_at')::timestamptz =
           receipt.provider_occurred_at
         AND (decoded.body->'payload'->>'received_at')::timestamptz =
           receipt.received_at
         AND decoded.body->'payload'->>'evidence_ref' = receipt.evidence_ref)
  AND (SELECT count(*) = 1
       FROM messaging.message_wallet_holds AS binding
       JOIN billing.wallet_holds AS hold
         ON hold.deployment_id = binding.deployment_id AND hold.tenant_id = binding.tenant_id
        AND hold.id = binding.hold_id
       JOIN billing.ledger_transactions AS transaction
         ON transaction.deployment_id = hold.deployment_id AND transaction.tenant_id = hold.tenant_id
        AND transaction.id = hold.charge_transaction_id
       WHERE binding.deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
         AND binding.tenant_id = :'tenant_id'::uuid
         AND binding.message_id = :'message_id'::uuid AND hold.status = 'captured'
         AND hold.close_reason = 'message_delivered'
         AND hold.closed_request_id = :'request_id'::uuid
         AND transaction.business_reference = 'delivery:' || :'callback_resource_id' || ':capture'
         AND transaction.external_reference = :'message_id'
         AND transaction.event_type = 'message_charge'
         AND transaction.reason_code = 'message_delivered'
         AND transaction.request_id = :'request_id'::uuid
         AND transaction.currency = hold.currency AND transaction.amount_minor = hold.amount_minor
         AND (SELECT count(*) = 2 AND sum(posting.debit_minor) = transaction.amount_minor
                     AND sum(posting.credit_minor) = transaction.amount_minor
              FROM billing.ledger_postings AS posting
              WHERE posting.deployment_id = transaction.deployment_id
                AND posting.tenant_id = transaction.tenant_id
                AND posting.transaction_id = transaction.id))
  AND (SELECT count(*) = 1
       FROM messaging.webhook_deliveries AS delivery
       JOIN messaging.delivery_receipts AS receipt
         ON receipt.deployment_id = delivery.deployment_id
        AND receipt.tenant_id = delivery.tenant_id
        AND receipt.event_id = delivery.webhook_event_id
       CROSS JOIN LATERAL (
         SELECT pg_catalog.convert_from(delivery.payload, 'UTF8')::jsonb AS body
       ) AS decoded
       WHERE delivery.deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
         AND delivery.tenant_id = :'tenant_id'::uuid
         AND delivery.endpoint_id = '91800000-0000-4000-8000-000000000002'::uuid
         AND delivery.webhook_event_id = :'callback_resource_id'::uuid
         AND delivery.customer_event_type = 'message.delivered'
         AND delivery.resource_id = :'message_id'::uuid
         AND delivery.site_id = '30000000-0000-4000-8000-000000000002'::uuid
         AND delivery.deployment_epoch = 1
         AND delivery.state = 'succeeded' AND delivery.attempt_count = 1
         AND delivery.completed_at IS NOT NULL
         AND delivery.payload_hash = extensions.digest(delivery.payload, 'sha256')
         AND pg_catalog.jsonb_object_length(decoded.body) = 7
         AND decoded.body ?& ARRAY[
           'event_id','event_type','api_version','tenant_id',
           'resource_id','occurred_at','data'
         ]
         AND decoded.body->>'event_id' = :'callback_resource_id'
         AND decoded.body->>'event_type' = 'message.delivered'
         AND decoded.body->>'api_version' = '2026-08-23'
         AND decoded.body->>'tenant_id' = :'tenant_id'
         AND decoded.body->>'resource_id' = :'message_id'
         AND (decoded.body->>'occurred_at')::timestamptz = receipt.provider_occurred_at
         AND pg_catalog.jsonb_object_length(decoded.body->'data') = 4
         AND decoded.body->'data' ?& ARRAY[
           'attempt_id','provider_id','provider_message_token','delivery_status'
         ]
         AND decoded.body->'data'->>'attempt_id' = :'attempt_id'
         AND decoded.body->'data'->>'provider_id' =
           'f2000000-0000-4000-8000-000000000001'
         AND decoded.body->'data'->>'provider_message_token' =
           pg_catalog.encode(extensions.digest(:'provider_message_id', 'sha256'), 'hex')
         AND decoded.body->'data'->>'delivery_status' = 'delivered')
  AND (SELECT count(*) = 1
       FROM messaging.outbox AS event
       JOIN messaging.webhook_deliveries AS delivery
         ON delivery.deployment_id = event.deployment_id
        AND delivery.tenant_id = event.tenant_id
        AND delivery.endpoint_id = event.aggregate_id
        AND delivery.webhook_event_id = :'callback_resource_id'::uuid
       CROSS JOIN LATERAL (
         SELECT pg_catalog.convert_from(event.payload, 'UTF8')::jsonb AS body
       ) AS decoded
       WHERE event.deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
         AND event.tenant_id = :'tenant_id'::uuid
         AND event.aggregate_type = 'webhook'
         AND event.aggregate_id = '91800000-0000-4000-8000-000000000002'::uuid
         AND event.topic = 'webhooks.pending.v1'
         AND event.partition_key = :'tenant_id' || ':91800000-0000-4000-8000-000000000002'
         AND event.deployment_epoch IS NULL
         AND pg_catalog.jsonb_object_length(decoded.body) = 11
         AND decoded.body ?& ARRAY[
           'event_id','event_type','schema_version','deployment_id','tenant_id',
           'aggregate_id','correlation_id','causation_id','occurred_at',
           'traceparent','payload'
         ]
         AND decoded.body->>'event_id' = event.id::text
         AND decoded.body->>'event_type' = 'webhook.pending'
         AND decoded.body->'schema_version' = '1'::jsonb
         AND decoded.body->>'deployment_id' = event.deployment_id::text
         AND decoded.body->>'tenant_id' = event.tenant_id::text
         AND decoded.body->>'aggregate_id' = event.aggregate_id::text
         AND decoded.body->>'correlation_id' = :'request_id'
         AND decoded.body->>'causation_id' = :'callback_resource_id'
         AND (decoded.body->>'occurred_at')::timestamptz = event.created_at
         AND decoded.body->'traceparent' = 'null'::jsonb
         AND pg_catalog.jsonb_object_length(decoded.body->'payload') = 5
         AND decoded.body->'payload' ?& ARRAY[
           'webhook_event_id','endpoint_id','customer_event_type','payload_ref','due_at'
         ]
         AND decoded.body->'payload'->>'webhook_event_id' = :'callback_resource_id'
         AND decoded.body->'payload'->>'endpoint_id' =
           '91800000-0000-4000-8000-000000000002'
         AND decoded.body->'payload'->>'customer_event_type' = 'message.delivered'
         AND decoded.body->'payload'->>'payload_ref' =
           'db://webhook-deliveries/' || delivery.id::text
         AND (decoded.body->'payload'->>'due_at')::timestamptz = event.available_at)
  AND (SELECT count(*) = 1 FROM messaging.webhook_delivery_attempts AS attempt
       JOIN messaging.webhook_deliveries AS delivery
         ON delivery.deployment_id = attempt.deployment_id
        AND delivery.tenant_id = attempt.tenant_id AND delivery.id = attempt.delivery_id
       WHERE delivery.deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
         AND delivery.tenant_id = :'tenant_id'::uuid
         AND delivery.endpoint_id = '91800000-0000-4000-8000-000000000002'::uuid
         AND delivery.webhook_event_id = :'callback_resource_id'::uuid
         AND delivery.resource_id = :'message_id'::uuid
         AND attempt.attempt_number = 1 AND attempt.action = 'success'
         AND attempt.http_status BETWEEN 200 AND 299)
THEN 'ready' ELSE 'wait' END;
SQL
  ) || return 1
  [ "$snapshot" = ready ]
}

receiver_observed_once() {
  local expected_hash observation
  expected_hash=$(db_query -v message_id="$message_id" \
    -v callback_resource_id="$callback_resource_id" <<'SQL'
SELECT pg_catalog.encode(payload_hash, 'hex')
FROM messaging.webhook_deliveries
WHERE deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
  AND tenant_id = :'tenant_id'::uuid
  AND endpoint_id = '91800000-0000-4000-8000-000000000002'::uuid
  AND webhook_event_id = :'callback_resource_id'::uuid
  AND customer_event_type = 'message.delivered' AND resource_id = :'message_id'::uuid
  AND state = 'succeeded' AND attempt_count = 1;
SQL
  ) || return 1
  [[ $expected_hash =~ ^[0-9a-f]{64}$ ]] || return 1
  observation=$(docker exec "$receiver_container" /app/receiver probe "$callback_resource_id" 2>/dev/null) || return 1
  [ "${#observation}" -le 4096 ] || return 1
  printf '%s' "$observation" | jq -e --arg event "$callback_resource_id" \
    --arg expected_hash "$expected_hash" '
    type == "object" and (keys | sort) == ["body_sha256","delivery_count","event_id"] and
    .event_id == $event and .delivery_count == 1 and
    .body_sha256 == $expected_hash
  ' >/dev/null 2>&1
}

provider_topic_caught_up() {
  docker exec "$redpanda_container" rpk group describe "$provider_group" --format json \
    -X brokers=redpanda:9092 2>/dev/null | jq -e --arg topic messages.dispatch.v1 '
      (if type == "array" then if length == 1 then .[0] else error("group count") end else . end) as $group |
      ($group.partitions | type == "array" and length > 0) and
      ([ $group.partitions[] | select(.topic == $topic) ] | length > 0) and
      ([ $group.partitions[] | select(.topic == $topic) |
          (.lag | select(type == "number" and . >= 0)) ] | add == 0)
    ' >/dev/null 2>&1
}

dispatch_replay_consumed() {
  docker exec "$redpanda_container" rpk group describe "$provider_group" --format json \
    -X brokers=redpanda:9092 2>/dev/null |
    jq -e --arg topic messages.dispatch.v1 \
      --argjson partition "$dispatch_replay_partition" \
      --argjson offset "$dispatch_replay_offset" '
      (if type == "array" then if length == 1 then .[0] else error("group count") end else . end) as $group |
      ([ $group.partitions[] |
          select(.topic == $topic and .partition == $partition) |
          select(.current_offset | type == "number") |
          select(.log_end_offset | type == "number") |
          select(.lag | type == "number") |
          (.current_offset > $offset and
           .log_end_offset >= .current_offset and .lag == 0) ] == [true])
    ' >/dev/null 2>&1
}

wait_for "local message durable DLR/ledger/webhook flow" durable_flow_complete
wait_for "local message webhook receiver observation" receiver_observed_once
wait_for "local provider dispatch consumer catch-up" provider_topic_caught_up

dispatch_replay_record=$(db_query -v request_id="$request_id" -v message_id="$message_id" \
  -v attempt_id="$attempt_id" <<'SQL'
SELECT event.id::text || '|' || history.event_id::text || '|' || event.partition_key || '|' ||
       attempt.route_id || '|' || attempt.deployment_epoch::text || '|' ||
       pg_catalog.encode(attempt.request_hash, 'hex') || '|' ||
       pg_catalog.replace(pg_catalog.encode(event.payload, 'base64'), E'\n', '')
FROM messaging.outbox AS event
JOIN messaging.submit_attempts AS attempt
  ON attempt.deployment_id = event.deployment_id
 AND attempt.tenant_id = event.tenant_id
 AND attempt.message_id = event.aggregate_id AND attempt.dispatch_event_id = event.id
JOIN messaging.messages AS message
  ON message.deployment_id = attempt.deployment_id
 AND message.tenant_id = attempt.tenant_id AND message.id = attempt.message_id
JOIN messaging.message_status_history AS history
  ON history.deployment_id = message.deployment_id
 AND history.tenant_id = message.tenant_id AND history.message_id = message.id
 AND history.from_state = 'FUNDED' AND history.to_state = 'DISPATCH_READY'
CROSS JOIN LATERAL (
  SELECT pg_catalog.convert_from(event.payload, 'UTF8')::jsonb AS body
) AS decoded
WHERE event.deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
  AND event.tenant_id = :'tenant_id'::uuid
  AND event.aggregate_type = 'message' AND event.aggregate_id = :'message_id'::uuid
  AND event.topic = 'messages.dispatch.v1'
  AND event.partition_key = :'tenant_id' || ':' || :'message_id'
  AND event.deployment_epoch = attempt.deployment_epoch
  AND event.deployment_epoch = message.deployment_epoch
  AND event.published_at IS NOT NULL AND event.dead_lettered_at IS NULL
  AND message.state = 'DELIVERED' AND message.message_class = 'transactional'
  AND message.duplicate_policy = 'prefer_no_duplicate'
  AND attempt.id = :'attempt_id'::uuid AND attempt.attempt_number = 1
  AND attempt.state = 'ACCEPTED'
  AND attempt.route_id = message.route_id AND attempt.provider_id = message.provider_id
  AND attempt.provider_id = 'f2000000-0000-4000-8000-000000000001'
  AND attempt.request_hash = message.request_hash
  AND attempt.duplicate_policy = message.duplicate_policy
  AND history.event_id IS NOT NULL AND history.reason_code = 'funding_confirmed'
  AND history.metadata = pg_catalog.jsonb_build_object(
    'attempt_id', attempt.id, 'attempt_number', attempt.attempt_number,
    'route_id', attempt.route_id, 'provider_id', attempt.provider_id,
    'deployment_epoch', attempt.deployment_epoch)
  AND pg_catalog.jsonb_object_length(decoded.body) = 11
  AND decoded.body ?& ARRAY[
    'event_id','event_type','schema_version','deployment_id','tenant_id',
    'aggregate_id','correlation_id','causation_id','occurred_at',
    'traceparent','payload'
  ]
  AND decoded.body->>'event_id' = event.id::text
  AND decoded.body->>'event_type' = 'message.dispatch'
  AND decoded.body->'schema_version' = '1'::jsonb
  AND decoded.body->>'deployment_id' = event.deployment_id::text
  AND decoded.body->>'tenant_id' = event.tenant_id::text
  AND decoded.body->>'aggregate_id' = message.id::text
  AND decoded.body->>'correlation_id' = :'request_id'
  AND decoded.body->>'causation_id' = history.event_id::text
  AND (
    decoded.body->'traceparent' = 'null'::jsonb
    OR (
      pg_catalog.jsonb_typeof(decoded.body->'traceparent') = 'string'
      AND decoded.body->>'traceparent' ~ '^00-[0-9a-f]{32}-[0-9a-f]{16}-0[01]$'
      AND pg_catalog.substring(decoded.body->>'traceparent' FROM 4 FOR 32)
          <> pg_catalog.repeat('0', 32)
      AND pg_catalog.substring(decoded.body->>'traceparent' FROM 37 FOR 16)
          <> pg_catalog.repeat('0', 16)
    )
  )
  AND (decoded.body->>'occurred_at')::timestamptz <= event.created_at
  AND pg_catalog.jsonb_object_length(decoded.body->'payload') = 10
  AND decoded.body->'payload' ?& ARRAY[
    'message_id','attempt_id','attempt_number','route_id','provider_id',
    'message_class','duplicate_policy','request_hash','deployment_epoch','ready_at'
  ]
  AND decoded.body->'payload'->>'message_id' = message.id::text
  AND decoded.body->'payload'->>'attempt_id' = attempt.id::text
  AND decoded.body->'payload'->>'attempt_number' = attempt.attempt_number::text
  AND decoded.body->'payload'->>'route_id' = attempt.route_id
  AND decoded.body->'payload'->>'provider_id' = attempt.provider_id
  AND decoded.body->'payload'->>'message_class' = message.message_class
  AND decoded.body->'payload'->>'duplicate_policy' = message.duplicate_policy
  AND decoded.body->'payload'->>'request_hash' =
      pg_catalog.encode(attempt.request_hash, 'hex')
  AND decoded.body->'payload'->>'deployment_epoch' = attempt.deployment_epoch::text
  AND (decoded.body->'payload'->>'ready_at')::timestamptz =
      (decoded.body->>'occurred_at')::timestamptz;
SQL
) || die "local dispatch replay fixture is unavailable"
case "$dispatch_replay_record" in
  *$'\n'*|'') die "local dispatch replay fixture is invalid" ;;
esac
IFS='|' read -r dispatch_event_id dispatch_causation_id dispatch_replay_key \
  dispatch_route_id dispatch_epoch dispatch_request_hash dispatch_replay_payload extra \
  <<<"$dispatch_replay_record"
valid_uuid "$dispatch_event_id" && valid_uuid "$dispatch_causation_id" && [ -z "$extra" ] || \
  die "local dispatch replay fixture is invalid"
[ "$dispatch_replay_key" = "$tenant_id:$message_id" ] || \
  die "local dispatch replay fixture is invalid"
[[ $dispatch_route_id =~ ^[A-Za-z0-9._:-]{1,128}$ ]] || \
  die "local dispatch replay fixture is invalid"
[[ $dispatch_epoch =~ ^[1-9][0-9]{0,18}$ ]] || \
  die "local dispatch replay fixture is invalid"
[[ $dispatch_request_hash =~ ^[0-9a-f]{64}$ ]] || \
  die "local dispatch replay fixture is invalid"
[ -n "$dispatch_replay_payload" ] && [ "${#dispatch_replay_payload}" -le 2000000 ] || \
  die "local dispatch replay fixture is invalid"
case "$dispatch_replay_payload" in
  *[!A-Za-z0-9+/=]*) die "local dispatch replay fixture is invalid" ;;
esac
printf '%s' "$dispatch_replay_payload" | base64 -d >"$work_dir/dispatch-replay.json" 2>/dev/null || \
  die "local dispatch replay fixture is invalid"
dispatch_replay_payload=
dispatch_replay_record=
unset dispatch_replay_payload dispatch_replay_record
chmod 600 "$work_dir/dispatch-replay.json"
[ "$(wc -c <"$work_dir/dispatch-replay.json")" -le 1048576 ] || \
  die "local dispatch replay fixture is invalid"
jq -e --arg event "$dispatch_event_id" --arg deployment "$deployment_id" \
  --arg tenant "$tenant_id" --arg message "$message_id" --arg correlation "$request_id" \
  --arg causation "$dispatch_causation_id" --arg attempt "$attempt_id" \
  --arg route "$dispatch_route_id" --arg provider "$provider_id" \
  --arg request_hash "$dispatch_request_hash" --argjson epoch "$dispatch_epoch" '
    type == "object" and
    (keys | sort) == [
      "aggregate_id","causation_id","correlation_id","deployment_id","event_id",
      "event_type","occurred_at","payload","schema_version","tenant_id","traceparent"
    ] and
    .event_id == $event and .event_type == "message.dispatch" and .schema_version == 1 and
    .deployment_id == $deployment and .tenant_id == $tenant and .aggregate_id == $message and
    .correlation_id == $correlation and .causation_id == $causation and
    (.traceparent == null or (
      ((.traceparent | type) == "string") and
      (.traceparent | test("^00-[0-9a-f]{32}-[0-9a-f]{16}-0[01]$")) and
      .traceparent[3:35] != "00000000000000000000000000000000" and
      .traceparent[36:52] != "0000000000000000"
    )) and
    ((.occurred_at | type) == "string") and
    (.payload | type) == "object" and
    (.payload | keys | sort) == [
      "attempt_id","attempt_number","deployment_epoch","duplicate_policy","message_class",
      "message_id","provider_id","ready_at","request_hash","route_id"
    ] and
    .payload.message_id == $message and .payload.attempt_id == $attempt and
    .payload.attempt_number == 1 and .payload.route_id == $route and
    .payload.provider_id == $provider and .payload.message_class == "transactional" and
    .payload.duplicate_policy == "prefer_no_duplicate" and
    .payload.request_hash == $request_hash and .payload.deployment_epoch == $epoch and
    ((.payload.ready_at | type) == "string") and .payload.ready_at == .occurred_at
  ' "$work_dir/dispatch-replay.json" >/dev/null || die "local dispatch replay fixture is invalid"

dispatch_produce_result=$(docker exec -i "$redpanda_container" \
  rpk topic produce messages.dispatch.v1 --key "$dispatch_replay_key" \
  --format '%v' --compression none --output-format '%p|%o\n' \
  -X brokers=redpanda:9092 <"$work_dir/dispatch-replay.json" 2>/dev/null) || \
  die "local dispatch replay publication failed"
[[ $dispatch_produce_result =~ ^([0-9]+)\|([0-9]+)$ ]] || \
  die "local dispatch replay publication returned an invalid offset"
dispatch_replay_partition=${BASH_REMATCH[1]}
dispatch_replay_offset=${BASH_REMATCH[2]}
readonly dispatch_replay_partition dispatch_replay_offset
dispatch_produce_result=
unset dispatch_produce_result

wait_for "local provider dispatch replay consumption" dispatch_replay_consumed

# A same-process CompletedReplay must reuse the cached mock fixture and leave
# every durable delivery, capture, outbox, webhook, and receiver invariant at one.
durable_flow_complete || die "local broker replay changed durable exactly-once state"
receiver_observed_once || die "local broker replay caused a duplicate webhook delivery"

printf '%s\n' \
  'local_message_flow=passed http_replay=true broker_replay=true synchronous_mock_dlr=true hold_capture=true ledger_balanced=true webhook_count=1'
