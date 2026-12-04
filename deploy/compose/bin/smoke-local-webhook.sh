#!/usr/bin/env bash

set -euo pipefail
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$SCRIPT_DIR/lib.sh"

readonly profile=${1:-full}
readonly deployment_id=30000000-0000-4000-8000-000000000001
readonly tenant_id=40000000-0000-4000-8000-00000000000a
readonly endpoint_id=91800000-0000-4000-8000-000000000002
readonly seed_webhook_event_id=91810000-0000-4000-8000-000000000001
readonly seed_delivery_id=91820000-0000-4000-8000-000000000001
readonly seed_broker_event_id=91830000-0000-4000-8000-000000000001
readonly seed_correlation_id=91840000-0000-4000-8000-000000000001
readonly provider_id=f2000000-0000-4000-8000-000000000001
readonly endpoint_url=http://127.0.0.1:18088/hooks/local-message
readonly secret_ref=secret://local/webhooks/tenant-a/message-flow-v1
readonly site_id=30000000-0000-4000-8000-000000000002
readonly expected_partition_key=$tenant_id:$endpoint_id
readonly webhook_group=pipeline-webhook-v1
readonly timeout_seconds=${SMOKE_TIMEOUT_SECONDS:-90}

[ "$#" -le 1 ] || die "usage: $0 [full]"
[ "$profile" = full ] || die "local webhook smoke requires the full profile"
case "$timeout_seconds" in
  ''|*[!0-9]*) die "SMOKE_TIMEOUT_SECONDS must be an integer between 5 and 300" ;;
esac
[ "$timeout_seconds" -ge 5 ] && [ "$timeout_seconds" -le 300 ] || \
  die "SMOKE_TIMEOUT_SECONDS must be an integer between 5 and 300"

require_command base64
require_command curl
require_command docker
require_command jq
require_command openssl
require_command wc
[ -f "$ENV_FILE" ] || die "local environment is missing; run bin/bootstrap.sh full"
"$SCRIPT_DIR/guard-local.sh"
"$SCRIPT_DIR/scan-default-secrets.sh" "$ENV_FILE"
"$SCRIPT_DIR/scan-demo-credentials.sh" "$(env_value LOCAL_DEMO_CREDENTIALS_FILE)" >/dev/null
umask 077

container_for() {
  local service=$1 value
  value=$("$SCRIPT_DIR/compose.sh" full ps -q "$service" 2>/dev/null) || \
    die "required local webhook service is unavailable"
  case "$value" in
    *$'\n'*|'') die "required local webhook service is unavailable" ;;
    *[!0-9a-f]*) die "required local webhook service is unavailable" ;;
  esac
  [ "${#value}" -ge 12 ] && [ "${#value}" -le 64 ] || \
    die "required local webhook service is unavailable"
  printf '%s\n' "$value"
}

require_healthy() {
  local container=$1 state
  state=$(docker inspect --format '{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' \
    "$container" 2>/dev/null) || die "required local webhook service is unavailable"
  case "$state" in
    running\|healthy|running\|none) ;;
    *) die "required local webhook service is unavailable" ;;
  esac
}

readonly db_container=$(container_for db)
readonly outbox_container=$(container_for pipeline-worker)
readonly webhook_container=$(container_for pipeline-webhook)
readonly receiver_container=$(container_for local-webhook-receiver)
readonly redpanda_container=$(container_for redpanda)
readonly provider_container=$(container_for provider-gateway)
require_healthy "$db_container"
require_healthy "$outbox_container"
require_healthy "$webhook_container"
require_healthy "$receiver_container"
require_healthy "$redpanda_container"
require_healthy "$provider_container"

webhook_runtime_id=$(docker inspect --format '{{.Id}}' "$webhook_container" 2>/dev/null) || \
  die "current local webhook worker identity is unavailable"
receiver_network_mode=$(docker inspect --format '{{.HostConfig.NetworkMode}}' \
  "$receiver_container" 2>/dev/null) || \
  die "local webhook receiver network binding is unavailable"
case "$webhook_runtime_id" in
  *[!0-9a-f]*|'') die "current local webhook worker identity is unavailable" ;;
esac
[ "${#webhook_runtime_id}" -eq 64 ] || \
  die "current local webhook worker identity is unavailable"
[ "$receiver_network_mode" = "container:$webhook_runtime_id" ] || \
  die "local webhook receiver is not attached to the current worker network namespace; recreate both services"
readonly webhook_runtime_id receiver_network_mode

db_query() {
  docker exec -i -e PGOPTIONS='-c default_transaction_read_only=on' "$db_container" \
    psql -X -qAt -v ON_ERROR_STOP=1 \
    -U postgres -d postgres -v tenant_id="$tenant_id" \
    -v expected_partition_key="$expected_partition_key" "$@" 2>/dev/null
}

seed_contract=$(db_query <<'SQL'
SELECT CASE WHEN
  (SELECT count(*) = 1 FROM messaging.webhook_endpoints
    WHERE deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
      AND tenant_id = :'tenant_id'::uuid
      AND id = '91800000-0000-4000-8000-000000000002'::uuid
      AND endpoint_url = 'http://127.0.0.1:18088/hooks/local-message'
      AND secret_ref = 'secret://local/webhooks/tenant-a/message-flow-v1'
      AND subscribed_events @> ARRAY['message.delivered','message.failed','inbound.received']::text[]
      AND subscribed_events <@ ARRAY['message.delivered','message.failed','inbound.received']::text[]
      AND site_id = '30000000-0000-4000-8000-000000000002'::uuid
      AND deployment_epoch = 1 AND status = 'verified')
  AND (SELECT count(*) = 1 FROM messaging.webhook_deliveries
    WHERE deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
      AND tenant_id = :'tenant_id'::uuid
      AND id = '91820000-0000-4000-8000-000000000001'::uuid
      AND endpoint_id = '91800000-0000-4000-8000-000000000002'::uuid
      AND webhook_event_id = '91810000-0000-4000-8000-000000000001'::uuid
      AND customer_event_type = 'message.delivered'
      AND resource_id = '91100000-0000-4000-8000-000000000001'::uuid
      AND octet_length(payload_hash) = 32
      AND payload_hash = extensions.digest(payload, 'sha256')
      AND pg_catalog.convert_from(payload, 'UTF8')::jsonb = pg_catalog.jsonb_build_object(
        'event_id', '91810000-0000-4000-8000-000000000001',
        'event_type', 'message.delivered', 'api_version', '2026-08-23',
        'tenant_id', :'tenant_id',
        'resource_id', '91100000-0000-4000-8000-000000000001',
        'occurred_at', '2026-01-01T07:31:00Z',
        'data', pg_catalog.jsonb_build_object(
          'status', 'delivered', 'delivered_at', '2026-01-01T07:31:00Z', 'segments', 1))
      AND site_id = '30000000-0000-4000-8000-000000000002'::uuid
      AND deployment_epoch = 1
      AND state IN ('pending','in_flight','succeeded')
      AND ((state = 'succeeded' AND completed_at IS NOT NULL AND attempt_count = 1
            AND lease_request_id IS NULL AND leased_until IS NULL AND last_error_code IS NULL
            AND (SELECT count(*) = 1 FROM messaging.webhook_delivery_events
                 WHERE deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
                   AND tenant_id = :'tenant_id'::uuid
                   AND event_id = '91830000-0000-4000-8000-000000000001'::uuid
                   AND delivery_id = '91820000-0000-4000-8000-000000000001'::uuid)
            AND (SELECT count(*) = 1 FROM messaging.webhook_delivery_attempts
                 WHERE deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
                   AND tenant_id = :'tenant_id'::uuid
                   AND delivery_id = '91820000-0000-4000-8000-000000000001'::uuid
                   AND attempt_number = 1 AND action = 'success'
                   AND http_status BETWEEN 200 AND 299 AND error_code IS NULL))
        OR (state <> 'succeeded' AND completed_at IS NULL)))
  AND (SELECT count(*) = 1 FROM messaging.outbox
    WHERE deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
      AND tenant_id = :'tenant_id'::uuid
      AND id = '91830000-0000-4000-8000-000000000001'::uuid
      AND aggregate_id = '91800000-0000-4000-8000-000000000002'::uuid
      AND topic = 'webhooks.pending.v1'
      AND partition_key = :'expected_partition_key'
      AND pg_catalog.convert_from(payload, 'UTF8')::jsonb ->> 'event_id' = '91830000-0000-4000-8000-000000000001'
      AND pg_catalog.convert_from(payload, 'UTF8')::jsonb ->> 'event_type' = 'webhook.pending'
      AND pg_catalog.convert_from(payload, 'UTF8')::jsonb ->> 'schema_version' = '1'
      AND pg_catalog.convert_from(payload, 'UTF8')::jsonb ->> 'deployment_id' = '30000000-0000-4000-8000-000000000001'
      AND pg_catalog.convert_from(payload, 'UTF8')::jsonb ->> 'tenant_id' = :'tenant_id'
      AND pg_catalog.convert_from(payload, 'UTF8')::jsonb ->> 'aggregate_id' = '91800000-0000-4000-8000-000000000002'
      AND pg_catalog.convert_from(payload, 'UTF8')::jsonb ->> 'correlation_id' = '91840000-0000-4000-8000-000000000001'
      AND pg_catalog.convert_from(payload, 'UTF8')::jsonb ->> 'causation_id' = '91810000-0000-4000-8000-000000000001'
      AND pg_catalog.convert_from(payload, 'UTF8')::jsonb ->> 'occurred_at' = '2026-01-01T07:31:00Z'
      AND pg_catalog.convert_from(payload, 'UTF8')::jsonb -> 'traceparent' = 'null'::jsonb
      AND pg_catalog.convert_from(payload, 'UTF8')::jsonb -> 'payload' ->> 'webhook_event_id' = '91810000-0000-4000-8000-000000000001'
      AND pg_catalog.convert_from(payload, 'UTF8')::jsonb -> 'payload' ->> 'endpoint_id' = '91800000-0000-4000-8000-000000000002'
      AND pg_catalog.convert_from(payload, 'UTF8')::jsonb -> 'payload' ->> 'customer_event_type' = 'message.delivered'
      AND pg_catalog.convert_from(payload, 'UTF8')::jsonb -> 'payload' ->> 'payload_ref' = 'db://webhook-deliveries/91820000-0000-4000-8000-000000000001'
      AND pg_catalog.convert_from(payload, 'UTF8')::jsonb -> 'payload' ->> 'due_at' = '2026-01-01T07:31:00Z')
THEN 'ready' ELSE 'invalid' END;
SQL
) || die "local webhook fixture probe is unavailable"
[ "$seed_contract" = ready ] || die "local webhook seed fixture does not match the reviewed contract"

valid_uuid() {
  [[ $1 =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]]
}

work_dir=$(mktemp -d /tmp/sms-local-webhook.XXXXXX)
case "$work_dir" in
  /tmp/sms-local-webhook.*) ;;
  *) die "refusing unsafe local webhook work directory" ;;
esac
cleanup() {
  local status=$?
  trap - EXIT HUP INT TERM
  case "$work_dir" in
    /tmp/sms-local-webhook.*) rm -rf -- "$work_dir" ;;
  esac
  exit "$status"
}
trap cleanup EXIT HUP INT TERM
chmod 700 "$work_dir"

nonce=$(openssl rand -hex 16) || die "local webhook run identity generation failed"
[[ $nonce =~ ^[0-9a-f]{32}$ ]] || die "local webhook run identity generation failed"
provider_inbound_id=local-webhook-$nonce
source_token=local-source-$nonce
encrypted_source_ref=enc://local/provider-callback/source-$nonce
encrypted_body_ref=enc://local/provider-callback/body-$nonce
readonly provider_inbound_id source_token encrypted_source_ref encrypted_body_ref
readonly received_at=2026-01-01T00:00:00Z
nonce=
unset nonce

fixture_key=$(env_value PROVIDER_CALLBACK_FIXTURE_KEY) || \
  die "provider callback fixture key is missing"
case "$fixture_key" in
  *[!abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-]*|'')
    die "provider callback fixture key is malformed"
    ;;
esac
[ "${#fixture_key}" -eq 43 ] || die "provider callback fixture key is malformed"

curl_config=$work_dir/curl.conf
callback_response=$work_dir/callback-response.json
callback_body=$work_dir/inbound-callback.json
printf '%s\n' \
  'silent' \
  'show-error' \
  'connect-timeout = 2' \
  'max-time = 10' \
  'header = "Content-Type: application/json"' \
  "header = \"X-Provider-Fixture-Key: $fixture_key\"" \
  "header = \"X-Provider-Fixture-Tenant: $tenant_id\"" \
  >"$curl_config"
chmod 600 "$curl_config"
fixture_key=
unset fixture_key

jq -cn --arg provider_inbound_id "$provider_inbound_id" \
  --arg source_token "$source_token" \
  --arg encrypted_source_ref "$encrypted_source_ref" \
  --arg encrypted_body_ref "$encrypted_body_ref" \
  --arg received_at "$received_at" '{
    provider_inbound_id: $provider_inbound_id,
    short_code: "TEST01",
    source_token: $source_token,
    encrypted_source_ref: $encrypted_source_ref,
    encrypted_body_ref: $encrypted_body_ref,
    action: "MESSAGE",
    received_at: $received_at
  }' >"$callback_body" || die "local webhook callback body construction failed"
chmod 600 "$callback_body"
callback_body_size=$(wc -c <"$callback_body")
[ "$callback_body_size" -ge 2 ] && [ "$callback_body_size" -le 4096 ] || \
  die "local webhook callback body construction failed"

invoke_callback() {
  local status
  status=$(curl --config "$curl_config" --output "$callback_response" --write-out '%{http_code}' \
    --request POST --data-binary "@$callback_body" \
    http://127.0.0.1:58084/internal/v1/provider/callbacks/inbound) || \
    die "provider inbound callback request failed"
  [ "$status" = 200 ] || die "provider inbound callback returned a non-success status"
  [ "$(wc -c <"$callback_response")" -le 4096 ] || \
    die "provider inbound callback returned an invalid response"
}

invoke_callback
webhook_event_id=$(jq -er '
  if type == "object" and (keys | sort) == ["outcome","resource_id"] and
     .outcome == "applied" and (.resource_id | type == "string")
  then .resource_id else empty end
' "$callback_response") || die "provider inbound callback was not durably applied"
valid_uuid "$webhook_event_id" || die "provider inbound callback returned an invalid resource identity"
readonly webhook_event_id

invoke_callback
jq -e --arg resource_id "$webhook_event_id" '
  type == "object" and (keys | sort) == ["outcome","resource_id"] and
  .outcome == "replay" and .resource_id == $resource_id
' "$callback_response" >/dev/null || die "provider inbound callback replay was not idempotent"

run_record=$(db_query -v provider_id="$provider_id" \
  -v provider_inbound_id="$provider_inbound_id" -v source_token="$source_token" \
  -v encrypted_source_ref="$encrypted_source_ref" -v encrypted_body_ref="$encrypted_body_ref" \
  -v received_at="$received_at" -v webhook_event_id="$webhook_event_id" <<'SQL'
WITH run AS (
  SELECT
    delivery.id AS delivery_id,
    webhook_outbox.id AS broker_event_id,
    inbound_outbox.id AS inbound_broker_event_id,
    pg_catalog.encode(delivery.payload_hash, 'hex') AS body_sha256,
    webhook_envelope.body ->> 'correlation_id' AS correlation_id
  FROM messaging.provider_ingest_receipts AS receipt
  JOIN messaging.inbound_messages AS inbound
    ON inbound.deployment_id = receipt.deployment_id
   AND inbound.tenant_id = receipt.tenant_id
   AND inbound.id = receipt.resource_id
  JOIN messaging.outbox AS inbound_outbox
    ON inbound_outbox.deployment_id = inbound.deployment_id
   AND inbound_outbox.tenant_id = inbound.tenant_id
   AND inbound_outbox.aggregate_type = 'inbound'
   AND inbound_outbox.aggregate_id = inbound.id
   AND inbound_outbox.topic = 'inbound.received.v1'
  CROSS JOIN LATERAL (
    SELECT pg_catalog.convert_from(inbound_outbox.payload, 'UTF8')::jsonb AS body
  ) AS inbound_envelope
  JOIN messaging.webhook_deliveries AS delivery
    ON delivery.deployment_id = inbound.deployment_id
   AND delivery.tenant_id = inbound.tenant_id
   AND delivery.endpoint_id = '91800000-0000-4000-8000-000000000002'::uuid
   AND delivery.webhook_event_id = inbound.id
   AND delivery.customer_event_type = 'inbound.received'
   AND delivery.resource_id = inbound.id
  CROSS JOIN LATERAL (
    SELECT pg_catalog.convert_from(delivery.payload, 'UTF8')::jsonb AS body
  ) AS customer_envelope
  JOIN messaging.outbox AS webhook_outbox
    ON webhook_outbox.deployment_id = delivery.deployment_id
   AND webhook_outbox.tenant_id = delivery.tenant_id
   AND webhook_outbox.aggregate_type = 'webhook'
   AND webhook_outbox.aggregate_id = delivery.endpoint_id
   AND webhook_outbox.topic = 'webhooks.pending.v1'
  CROSS JOIN LATERAL (
    SELECT pg_catalog.convert_from(webhook_outbox.payload, 'UTF8')::jsonb AS body
  ) AS webhook_envelope
  WHERE receipt.deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
    AND receipt.tenant_id = :'tenant_id'::uuid
    AND receipt.id = :'webhook_event_id'::uuid
    AND receipt.provider_id = :'provider_id'
    AND receipt.callback_kind = 'inbound'
    AND receipt.provider_event_key = :'provider_inbound_id'
    AND receipt.outcome = 'applied'
    AND receipt.resource_id = :'webhook_event_id'::uuid
    AND octet_length(receipt.request_hash) = 32
    AND receipt.received_at = :'received_at'::timestamptz
    AND inbound.provider_id = :'provider_id'
    AND inbound.provider_inbound_id = :'provider_inbound_id'
    AND inbound.short_code = 'TEST01'
    AND inbound.source_token = extensions.digest(:'source_token', 'sha256')
    AND inbound.encrypted_source_ref = :'encrypted_source_ref'
    AND inbound.encrypted_body_ref = :'encrypted_body_ref'
    AND inbound.action = 'message'
    AND inbound.received_at = :'received_at'::timestamptz
    AND inbound_outbox.partition_key = :'tenant_id' || ':' || :'webhook_event_id'
    AND inbound_outbox.deployment_epoch IS NULL
    AND inbound_envelope.body ->> 'event_id' = inbound_outbox.id::text
    AND inbound_envelope.body ->> 'event_type' = 'inbound.received'
    AND inbound_envelope.body ->> 'schema_version' = '1'
    AND inbound_envelope.body ->> 'deployment_id' = receipt.deployment_id::text
    AND inbound_envelope.body ->> 'tenant_id' = receipt.tenant_id::text
    AND inbound_envelope.body ->> 'aggregate_id' = inbound.id::text
    AND inbound_envelope.body ->> 'causation_id' = inbound.id::text
    AND (inbound_envelope.body ->> 'occurred_at')::timestamptz = :'received_at'::timestamptz
    AND inbound_envelope.body -> 'traceparent' = 'null'::jsonb
    AND inbound_envelope.body -> 'payload' ->> 'inbound_id' = inbound.id::text
    AND inbound_envelope.body -> 'payload' ->> 'msisdn_token'
        = pg_catalog.encode(inbound.source_token, 'hex')
    AND inbound_envelope.body -> 'payload' ->> 'keyword' = 'OTHER'
    AND inbound_envelope.body -> 'payload' ->> 'action' = 'forward'
    AND inbound_envelope.body -> 'payload' ->> 'body_object_ref' = :'encrypted_body_ref'
    AND (inbound_envelope.body -> 'payload' ->> 'received_at')::timestamptz
        = :'received_at'::timestamptz
    AND customer_envelope.body ->> 'event_id' = inbound.id::text
    AND customer_envelope.body ->> 'event_type' = 'inbound.received'
    AND customer_envelope.body ->> 'api_version' = '2026-08-23'
    AND customer_envelope.body ->> 'tenant_id' = receipt.tenant_id::text
    AND customer_envelope.body ->> 'resource_id' = inbound.id::text
    AND (customer_envelope.body ->> 'occurred_at')::timestamptz = :'received_at'::timestamptz
    AND customer_envelope.body -> 'data' ->> 'short_code_id'
        = inbound_envelope.body -> 'payload' ->> 'short_code_id'
    AND customer_envelope.body -> 'data' ->> 'msisdn_token'
        = pg_catalog.encode(inbound.source_token, 'hex')
    AND customer_envelope.body -> 'data' ->> 'keyword' = 'OTHER'
    AND customer_envelope.body -> 'data' ->> 'action' = 'forward'
    AND delivery.payload_hash = extensions.digest(delivery.payload, 'sha256')
    AND delivery.site_id = '30000000-0000-4000-8000-000000000002'::uuid
    AND delivery.deployment_epoch = 1
    AND webhook_outbox.partition_key = :'expected_partition_key'
    AND webhook_outbox.deployment_epoch IS NULL
    AND webhook_envelope.body ->> 'event_id' = webhook_outbox.id::text
    AND webhook_envelope.body ->> 'event_type' = 'webhook.pending'
    AND webhook_envelope.body ->> 'schema_version' = '1'
    AND webhook_envelope.body ->> 'deployment_id' = receipt.deployment_id::text
    AND webhook_envelope.body ->> 'tenant_id' = receipt.tenant_id::text
    AND webhook_envelope.body ->> 'aggregate_id' = delivery.endpoint_id::text
    AND webhook_envelope.body ->> 'correlation_id'
        = inbound_envelope.body ->> 'correlation_id'
    AND webhook_envelope.body ->> 'causation_id' = inbound.id::text
    AND webhook_envelope.body -> 'traceparent' = 'null'::jsonb
    AND webhook_envelope.body -> 'payload' ->> 'webhook_event_id' = inbound.id::text
    AND webhook_envelope.body -> 'payload' ->> 'endpoint_id' = delivery.endpoint_id::text
    AND webhook_envelope.body -> 'payload' ->> 'customer_event_type' = 'inbound.received'
    AND webhook_envelope.body -> 'payload' ->> 'payload_ref'
        = 'db://webhook-deliveries/' || delivery.id::text
)
SELECT delivery_id::text || '|' || broker_event_id::text || '|' ||
       inbound_broker_event_id::text || '|' || body_sha256 || '|' || correlation_id
FROM run
WHERE (SELECT count(*) FROM messaging.provider_ingest_receipts
        WHERE deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
          AND tenant_id = :'tenant_id'::uuid AND provider_id = :'provider_id'
          AND callback_kind = 'inbound' AND provider_event_key = :'provider_inbound_id') = 1
  AND (SELECT count(*) FROM messaging.inbound_messages
        WHERE deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
          AND tenant_id = :'tenant_id'::uuid AND provider_id = :'provider_id'
          AND provider_inbound_id = :'provider_inbound_id') = 1
  AND (SELECT count(*) FROM messaging.outbox
        WHERE deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
          AND tenant_id = :'tenant_id'::uuid AND aggregate_type = 'inbound'
          AND aggregate_id = :'webhook_event_id'::uuid AND topic = 'inbound.received.v1') = 1
  AND (SELECT count(*) FROM messaging.webhook_deliveries
        WHERE deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
          AND tenant_id = :'tenant_id'::uuid
          AND endpoint_id = '91800000-0000-4000-8000-000000000002'::uuid
          AND webhook_event_id = :'webhook_event_id'::uuid
          AND customer_event_type = 'inbound.received') = 1;
SQL
) || die "provider inbound durable webhook identities are unavailable"
case "$run_record" in
  *$'\n'*|'') die "provider inbound durable webhook identities are invalid" ;;
esac
delivery_id=${run_record%%|*}
run_record_tail=${run_record#*|}
broker_event_id=${run_record_tail%%|*}
run_record_tail=${run_record_tail#*|}
inbound_broker_event_id=${run_record_tail%%|*}
run_record_tail=${run_record_tail#*|}
expected_body_sha256=${run_record_tail%%|*}
correlation_id=${run_record_tail#*|}
run_record=
run_record_tail=
unset run_record run_record_tail
valid_uuid "$delivery_id" && valid_uuid "$broker_event_id" && \
  valid_uuid "$inbound_broker_event_id" && valid_uuid "$correlation_id" || \
  die "provider inbound durable webhook identities are invalid"
[[ $expected_body_sha256 =~ ^[0-9a-f]{64}$ ]] || \
  die "provider inbound customer payload hash is invalid"
readonly delivery_id broker_event_id inbound_broker_event_id expected_body_sha256 correlation_id

delivery_succeeded_once() {
  local snapshot
  snapshot=$(db_query -v webhook_event_id="$webhook_event_id" -v delivery_id="$delivery_id" \
    -v broker_event_id="$broker_event_id" -v inbound_broker_event_id="$inbound_broker_event_id" \
    -v correlation_id="$correlation_id" -v provider_id="$provider_id" \
    -v provider_inbound_id="$provider_inbound_id" <<'SQL'
SELECT CASE WHEN
  (SELECT count(*) = 1 FROM messaging.webhook_deliveries
    WHERE deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
      AND tenant_id = :'tenant_id'::uuid
      AND id = :'delivery_id'::uuid
      AND endpoint_id = '91800000-0000-4000-8000-000000000002'::uuid
      AND webhook_event_id = :'webhook_event_id'::uuid
      AND customer_event_type = 'inbound.received'
      AND resource_id = :'webhook_event_id'::uuid
      AND site_id = '30000000-0000-4000-8000-000000000002'::uuid
      AND deployment_epoch = 1 AND state = 'succeeded' AND attempt_count = 1
      AND lease_request_id IS NULL AND leased_until IS NULL
      AND completed_at IS NOT NULL AND last_error_code IS NULL)
  AND (SELECT count(*) = 1 FROM messaging.webhook_delivery_attempts
    WHERE deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
      AND tenant_id = :'tenant_id'::uuid
      AND delivery_id = :'delivery_id'::uuid
      AND attempt_number = 1 AND action = 'success'
      AND http_status BETWEEN 200 AND 299 AND error_code IS NULL)
  AND (SELECT count(*) = 1 FROM messaging.webhook_delivery_events
    WHERE deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
      AND tenant_id = :'tenant_id'::uuid
      AND event_id = :'broker_event_id'::uuid
      AND delivery_id = :'delivery_id'::uuid)
  AND (SELECT count(*) = 1 FROM messaging.outbox
    WHERE deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
      AND tenant_id = :'tenant_id'::uuid
      AND id = :'broker_event_id'::uuid
      AND aggregate_id = '91800000-0000-4000-8000-000000000002'::uuid
      AND topic = 'webhooks.pending.v1'
      AND partition_key = :'expected_partition_key'
      AND published_at IS NOT NULL
      AND pg_catalog.convert_from(payload, 'UTF8')::jsonb ->> 'event_id' = :'broker_event_id'
      AND pg_catalog.convert_from(payload, 'UTF8')::jsonb ->> 'correlation_id' = :'correlation_id'
      AND pg_catalog.convert_from(payload, 'UTF8')::jsonb -> 'payload' ->> 'webhook_event_id' = :'webhook_event_id'
      AND pg_catalog.convert_from(payload, 'UTF8')::jsonb -> 'payload' ->> 'customer_event_type' = 'inbound.received'
      AND pg_catalog.convert_from(payload, 'UTF8')::jsonb -> 'payload' ->> 'payload_ref' = 'db://webhook-deliveries/' || :'delivery_id')
  AND (SELECT count(*) = 1 FROM messaging.outbox
    WHERE deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
      AND tenant_id = :'tenant_id'::uuid
      AND id = :'inbound_broker_event_id'::uuid
      AND aggregate_type = 'inbound'
      AND aggregate_id = :'webhook_event_id'::uuid
      AND topic = 'inbound.received.v1'
      AND partition_key = :'tenant_id' || ':' || :'webhook_event_id'
      AND published_at IS NOT NULL
      AND pg_catalog.convert_from(payload, 'UTF8')::jsonb ->> 'event_id' = :'inbound_broker_event_id'
      AND pg_catalog.convert_from(payload, 'UTF8')::jsonb ->> 'correlation_id' = :'correlation_id'
      AND pg_catalog.convert_from(payload, 'UTF8')::jsonb -> 'payload' ->> 'inbound_id' = :'webhook_event_id')
  AND (SELECT count(*) = 1 FROM messaging.provider_ingest_receipts
    WHERE deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
      AND tenant_id = :'tenant_id'::uuid
      AND provider_id = :'provider_id' AND callback_kind = 'inbound'
      AND provider_event_key = :'provider_inbound_id'
      AND outcome = 'applied' AND resource_id = :'webhook_event_id'::uuid)
  AND (SELECT count(*) = 1 FROM messaging.inbound_messages
    WHERE deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
      AND tenant_id = :'tenant_id'::uuid
      AND provider_id = :'provider_id'
      AND provider_inbound_id = :'provider_inbound_id'
      AND id = :'webhook_event_id'::uuid)
THEN 'ready' ELSE 'wait' END;
SQL
  ) || return 1
  [ "$snapshot" = ready ]
}

receiver_observed_once() {
  local observation
  observation=$(docker exec "$receiver_container" /app/receiver probe "$webhook_event_id" 2>/dev/null) || return 1
  [ "${#observation}" -le 4096 ] || return 1
  printf '%s' "$observation" | jq -e --arg event "$webhook_event_id" \
    --arg expected_hash "$expected_body_sha256" '
    type == "object" and (keys | sort) == ["body_sha256","delivery_count","event_id"] and
    .event_id == $event and .delivery_count == 1 and
    .body_sha256 == $expected_hash
  ' >/dev/null 2>&1
}

topic_caught_up() {
  docker exec "$redpanda_container" rpk group describe "$webhook_group" --format json \
    -X brokers=redpanda:9092 2>/dev/null | jq -e --arg topic webhooks.pending.v1 '
      (if type == "array" then if length == 1 then .[0] else error("group count") end else . end) as $group |
      ($group.partitions | type == "array" and length > 0) and
      ([ $group.partitions[] | select(.topic == $topic) ] | length > 0) and
      ([ $group.partitions[] | select(.topic == $topic) |
          (.lag | select(type == "number" and . >= 0)) ] | add == 0)
    ' >/dev/null 2>&1
}

replay_consumed() {
  docker exec "$redpanda_container" rpk group describe "$webhook_group" --format json \
    -X brokers=redpanda:9092 2>/dev/null |
    jq -e --arg topic webhooks.pending.v1 --argjson partition "$replay_partition" \
      --argjson offset "$replay_offset" '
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

wait_for() {
  local description=$1
  shift
  local deadline=$((SECONDS + timeout_seconds))
  until "$@"; do
    [ "$SECONDS" -lt "$deadline" ] || die "$description timed out"
    sleep 1
  done
}

wait_for "local webhook delivery" delivery_succeeded_once
wait_for "local webhook receiver observation" receiver_observed_once
wait_for "local webhook consumer catch-up" topic_caught_up

replay_record=$(db_query -v broker_event_id="$broker_event_id" -v delivery_id="$delivery_id" <<'SQL'
SELECT partition_key || '|' || replace(pg_catalog.encode(payload, 'base64'), E'\n', '')
FROM messaging.outbox
WHERE deployment_id = '30000000-0000-4000-8000-000000000001'::uuid
  AND tenant_id = :'tenant_id'::uuid
  AND id = :'broker_event_id'::uuid
  AND aggregate_id = '91800000-0000-4000-8000-000000000002'::uuid
  AND topic = 'webhooks.pending.v1'
  AND pg_catalog.convert_from(payload, 'UTF8')::jsonb -> 'payload' ->> 'payload_ref'
      = 'db://webhook-deliveries/' || :'delivery_id';
SQL
) || die "local webhook replay fixture is unavailable"
case "$replay_record" in
  *$'\n'*|'') die "local webhook replay fixture is invalid" ;;
esac
replay_key=${replay_record%%|*}
replay_payload=${replay_record#*|}
[ "$replay_key" = "$expected_partition_key" ] || die "local webhook replay fixture is invalid"
[ "$replay_payload" != "$replay_record" ] && [ "${#replay_payload}" -le 2000000 ] || \
  die "local webhook replay fixture is invalid"
case "$replay_payload" in
  *[!A-Za-z0-9+/=]*) die "local webhook replay fixture is invalid" ;;
esac
printf '%s' "$replay_payload" | base64 -d >"$work_dir/replay.json" 2>/dev/null || \
  die "local webhook replay fixture is invalid"
replay_payload=
replay_record=
unset replay_payload replay_record
chmod 600 "$work_dir/replay.json"
[ "$(wc -c <"$work_dir/replay.json")" -le 1048576 ] || die "local webhook replay fixture is invalid"
jq -e --arg event "$broker_event_id" --arg deployment "$deployment_id" \
  --arg tenant "$tenant_id" --arg endpoint "$endpoint_id" --arg correlation "$correlation_id" \
  --arg webhook_event "$webhook_event_id" --arg delivery "$delivery_id" '
    .event_id == $event and .event_type == "webhook.pending" and .schema_version == 1 and
    .deployment_id == $deployment and .tenant_id == $tenant and .aggregate_id == $endpoint and
    .correlation_id == $correlation and .payload.webhook_event_id == $webhook_event and
    .causation_id == $webhook_event and .payload.endpoint_id == $endpoint and
    .payload.customer_event_type == "inbound.received" and
    .payload.payload_ref == ("db://webhook-deliveries/" + $delivery)
  ' "$work_dir/replay.json" >/dev/null || die "local webhook replay fixture is invalid"

produce_result=$(docker exec -i "$redpanda_container" rpk topic produce webhooks.pending.v1 \
  --key "$replay_key" --format '%v' --compression none --output-format '%p|%o\n' \
  -X brokers=redpanda:9092 \
  <"$work_dir/replay.json" 2>/dev/null) || \
  die "local webhook replay publication failed"
[[ $produce_result =~ ^([0-9]+)\|([0-9]+)$ ]] || \
  die "local webhook replay publication returned an invalid offset"
replay_partition=${BASH_REMATCH[1]}
replay_offset=${BASH_REMATCH[2]}
readonly replay_partition replay_offset
produce_result=
unset produce_result

wait_for "local webhook replay consumption" replay_consumed
delivery_succeeded_once || die "local webhook replay changed durable exactly-once state"
receiver_observed_once || die "local webhook replay caused a duplicate receiver delivery"

printf '%s\n' \
  "local_webhook_fixture=passed callback_applied=true callback_replay=true inbound_exact=true endpoint_exact=true receiver_count=1 broker_replay=true"
