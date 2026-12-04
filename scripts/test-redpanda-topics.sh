#!/usr/bin/env bash
set -euo pipefail

readonly root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly compose="$root/deploy/compose/bin/compose.sh"
readonly run_id="${COMPOSE_TEST_RUN_ID:-redpanda-topics-$$}"

case "$run_id" in
  ''|*[!A-Za-z0-9_-]*)
    printf 'COMPOSE_TEST_RUN_ID contains unsafe characters\n' >&2
    exit 2
    ;;
esac
if [ "${#run_id}" -gt 48 ]; then
  printf 'COMPOSE_TEST_RUN_ID is too long\n' >&2
  exit 2
fi

cleanup() {
  local status=$?
  trap - EXIT HUP INT TERM
  COMPOSE_TEST_RUN_ID="$run_id" "$compose" test down --remove-orphans >/dev/null 2>&1 || true
  exit "$status"
}
trap cleanup EXIT HUP INT TERM

export COMPOSE_TEST_RUN_ID="$run_id"
"$compose" test up -d --wait redpanda redpanda-topic-init

readonly init_container="$("$compose" test ps -q redpanda-topic-init)"
if [ -z "$init_container" ]; then
  printf 'Redpanda topic-init container is missing\n' >&2
  exit 1
fi
readonly init_exit="$(docker wait "$init_container")"
if [ "$init_exit" != '0' ]; then
  "$compose" test logs --no-color redpanda-topic-init >&2 || true
  printf 'Redpanda topic-init exited non-zero\n' >&2
  exit 1
fi

readonly expected='audit.events.dlq.v1 2 1
audit.events.v1 4 1
audit.evidence.archived.dlq.v1 1 1
audit.evidence.archived.v1 4 1
campaigns.run.requested.dlq.v1 2 1
campaigns.run.requested.v1 4 1
consents.changed.dlq.v1 2 1
consents.changed.v1 2 1
deliveries.received.dlq.v1 2 1
deliveries.received.v1 8 1
exports.completed.dlq.v1 1 1
exports.completed.v1 4 1
inbound.received.dlq.v1 2 1
inbound.received.v1 2 1
media.action_completed.dlq.v1 4 1
media.action_completed.v1 4 1
media.action_requested.dlq.v1 4 1
media.action_requested.v1 4 1
media.asset_accessed.dlq.v1 4 1
media.asset_accessed.v1 4 1
media.asset_grant_issued.dlq.v1 4 1
media.asset_grant_issued.v1 4 1
media.asset_grant_revoked.dlq.v1 4 1
media.asset_grant_revoked.v1 4 1
media.asset_registered.dlq.v1 4 1
media.asset_registered.v1 4 1
media.asset_retired.dlq.v1 4 1
media.asset_retired.v1 4 1
media.playback_event_received.dlq.v1 4 1
media.playback_event_received.v1 4 1
media.playback_operation_completed.dlq.v1 4 1
media.playback_operation_completed.v1 4 1
media.playback_operation_requested.dlq.v1 4 1
media.playback_operation_requested.v1 4 1
media.playback_requested.dlq.v1 4 1
media.playback_requested.v1 4 1
messages.accepted.dlq.v1 2 1
messages.accepted.v1 4 1
messages.cleared.dlq.v1 2 1
messages.cleared.v1 4 1
messages.dispatch.dlq.v1 2 1
messages.dispatch.v1 8 1
messages.funded.dlq.v1 2 1
messages.funded.v1 4 1
messages.priority.otp.dlq.v1 2 1
messages.priority.otp.v1 4 1
messages.quoted.dlq.v1 2 1
messages.quoted.v1 4 1
provider.ingest.quarantined.dlq.v1 2 1
provider.ingest.quarantined.v1 2 1
webhooks.pending.dlq.v1 2 1
webhooks.pending.v1 4 1'

topic_matrix() {
  "$compose" test exec -T redpanda rpk topic list -X brokers=redpanda:9092 |
    awk 'NR > 1 { print $1 " " $2 " " $3 }' |
    LC_ALL=C sort
}

topic_compression_matrix() {
  "$compose" test exec -T redpanda \
    rpk topic describe -r '.*' --format json -X brokers=redpanda:9092 |
    python3 -c '
import json
import sys

try:
    topics = json.load(sys.stdin)
    if not isinstance(topics, list):
        raise ValueError("topic describe root is not a list")
    rows = []
    for topic in topics:
        name = topic["summary"]["name"]
        configs = topic["configs"]
        values = [entry.get("value") for entry in configs if entry.get("key") == "compression.type"]
        if not isinstance(name, str) or len(values) != 1 or values[0] != "producer":
            raise ValueError("topic compression policy drifted")
        rows.append((name, values[0]))
    if len({name for name, _ in rows}) != len(rows):
        raise ValueError("duplicate topic description")
    for name, value in sorted(rows):
        print(name, value)
except (KeyError, TypeError, ValueError, json.JSONDecodeError):
    print("invalid Redpanda topic config response", file=sys.stderr)
    raise SystemExit(1)
'
}

topic_compression_value() {
  local topic=$1
  "$compose" test exec -T redpanda \
    rpk topic describe "$topic" --format json -X brokers=redpanda:9092 |
    python3 -c '
import json
import sys

expected_name = sys.argv[1]
try:
    topics = json.load(sys.stdin)
    if not isinstance(topics, list) or len(topics) != 1:
        raise ValueError("topic describe root is not one topic")
    topic = topics[0]
    if topic["summary"]["name"] != expected_name:
        raise ValueError("topic describe returned another topic")
    values = [
        entry.get("value")
        for entry in topic["configs"]
        if entry.get("key") == "compression.type"
    ]
    if len(values) != 1 or not isinstance(values[0], str):
        raise ValueError("topic compression value is missing")
    print(values[0])
except (KeyError, TypeError, ValueError, json.JSONDecodeError):
    print("invalid Redpanda topic config response", file=sys.stderr)
    raise SystemExit(1)
' "$topic"
}

actual="$(topic_matrix)"
if [ "$actual" != "$expected" ]; then
  printf 'Redpanda topic matrix differs from the reviewed local fixture\n' >&2
  diff -u <(printf '%s\n' "$expected") <(printf '%s\n' "$actual") >&2 || true
  exit 1
fi

expected_compression="$(printf '%s\n' "$expected" | awk '{ print $1 " producer" }')"
actual_compression="$(topic_compression_matrix)"
if [ "$actual_compression" != "$expected_compression" ]; then
  printf 'Redpanda topic compression policy differs from producer passthrough\n' >&2
  diff -u <(printf '%s\n' "$expected_compression") <(printf '%s\n' "$actual_compression") >&2 || true
  exit 1
fi

auto_create="$("$compose" test exec -T redpanda rpk cluster config get auto_create_topics_enabled -X admin.hosts=redpanda:9644)"
if [ "$auto_create" != 'false' ]; then
  printf 'Redpanda automatic topic creation is not disabled\n' >&2
  exit 1
fi

"$compose" test run --rm --no-deps redpanda-topic-init >/dev/null
if [ "$(topic_matrix)" != "$expected" ]; then
  printf 'Redpanda topic provisioning is not idempotent\n' >&2
  exit 1
fi
if [ "$(topic_compression_matrix)" != "$expected_compression" ]; then
  printf 'Redpanda idempotent provisioning changed topic compression policy\n' >&2
  exit 1
fi

readonly drift_topic='messages.accepted.v1'
"$compose" test exec -T redpanda \
  rpk topic alter-config "$drift_topic" --no-confirm \
  --set compression.type=gzip -X brokers=redpanda:9092 >/dev/null
if [ "$(topic_compression_value "$drift_topic")" != 'gzip' ]; then
  printf 'Redpanda compression drift fixture was not applied\n' >&2
  exit 1
fi

"$compose" test run --rm --no-deps redpanda-topic-init >/dev/null
if [ "$(topic_matrix)" != "$expected" ]; then
  printf 'Redpanda drift reconciliation changed the topic matrix\n' >&2
  exit 1
fi
if [ "$(topic_compression_value "$drift_topic")" != 'producer' ]; then
  printf 'Redpanda topic provisioning did not repair compression drift\n' >&2
  exit 1
fi
if [ "$(topic_compression_matrix)" != "$expected_compression" ]; then
  printf 'Redpanda drift reconciliation did not restore the exact compression policy\n' >&2
  exit 1
fi

printf 'Redpanda topic provisioning integration test: passed\n'

