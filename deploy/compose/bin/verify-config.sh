#!/bin/sh

set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$SCRIPT_DIR/lib.sh"

"$SCRIPT_DIR/scan-default-secrets.sh" "$ENV_FILE"
"$SCRIPT_DIR/guard-local.sh"
require_command python3
PYTHONDONTWRITEBYTECODE=1 python3 "$SCRIPT_DIR/validate-image-contract.py"

PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s "$COMPOSE_DIR/tests" -p 'test_*.py'

for script in "$SCRIPT_DIR"/*.sh; do
  if head -n 1 "$script" | grep -q 'bash'; then
    bash -n "$script"
  else
    sh -n "$script"
  fi
done

for profile in core full test observability offline; do
  python3 "$SCRIPT_DIR/validate-rendered-config.py" --profile "$profile" --producer \
    "$SCRIPT_DIR/compose.sh" "$profile" config --format json
done

grep -F 'required_before_use' "$COMPOSE_DIR/compose.yaml" >/dev/null || die "production digest guard label is missing"
grep -F 'not_available_until_phase' "$COMPOSE_DIR/compose.yaml" >/dev/null || die "unfinished capability labels are missing"
grep -F 'PGRST_DB_SCHEMAS: api,graphql_public' "$COMPOSE_DIR/compose.yaml" >/dev/null || die "reviewed PostgREST schema list is missing"
grep -F 'condition: service_completed_successfully' "$COMPOSE_DIR/compose.yaml" >/dev/null || die "one-shot database dependency ordering is missing"
grep -F 'auto_create_topics_enabled false' "$COMPOSE_DIR/compose.yaml" >/dev/null || die "Redpanda automatic topic creation is not disabled"
grep -F 'rpk topic alter-config --no-confirm' "$COMPOSE_DIR/compose.yaml" >/dev/null || \
  die "Redpanda topic compression reconciliation is missing"
grep -F 'run --rm --no-deps redpanda-topic-init' "$SCRIPT_DIR/start.sh" >/dev/null || \
  die "Redpanda topic policy is not reconciled on every local start"
required_topics='messages.accepted.v1 messages.cleared.v1 messages.quoted.v1 messages.funded.v1 messages.dispatch.v1 messages.priority.otp.v1 deliveries.received.v1 inbound.received.v1 provider.ingest.quarantined.v1 media.action_requested.v1 media.action_completed.v1 media.asset_registered.v1 media.asset_registered.dlq.v1 media.asset_retired.v1 media.asset_retired.dlq.v1 media.asset_grant_issued.v1 media.asset_grant_issued.dlq.v1 media.asset_grant_revoked.v1 media.asset_grant_revoked.dlq.v1 media.asset_accessed.v1 media.asset_accessed.dlq.v1 media.playback_requested.v1 media.playback_requested.dlq.v1 media.playback_operation_requested.v1 media.playback_operation_requested.dlq.v1 media.playback_operation_completed.v1 media.playback_operation_completed.dlq.v1 media.playback_event_received.v1 media.playback_event_received.dlq.v1 consents.changed.v1 audit.events.v1 webhooks.pending.v1 campaigns.run.requested.v1 exports.completed.v1 audit.evidence.archived.v1 messages.accepted.dlq.v1 messages.dispatch.dlq.v1 deliveries.received.dlq.v1 inbound.received.dlq.v1 provider.ingest.quarantined.dlq.v1 media.action_requested.dlq.v1 media.action_completed.dlq.v1 consents.changed.dlq.v1 audit.events.dlq.v1 webhooks.pending.dlq.v1 campaigns.run.requested.dlq.v1 exports.completed.dlq.v1 audit.evidence.archived.dlq.v1'
for required_topic in $required_topics; do
  grep -F "$required_topic" "$COMPOSE_DIR/compose.yaml" >/dev/null ||
    die "Redpanda topic provisioning is missing: $required_topic"
done
if grep -F 'DATABASE_URL: postgres://postgres:' "$COMPOSE_DIR/compose.yaml" >/dev/null 2>&1; then
  die "an application service still uses the PostgreSQL superuser"
fi
for runtime_binding in \
  'sms_local_control_api:${RUNTIME_CONTROL_API_PASSWORD}' \
  'sms_local_ingest:${RUNTIME_INGEST_PASSWORD}' \
  'sms_local_routing:${RUNTIME_ROUTING_PASSWORD}' \
  'sms_local_compliance:${RUNTIME_COMPLIANCE_PASSWORD}'; do
  grep -F "$runtime_binding" "$COMPOSE_DIR/compose.yaml" >/dev/null || \
    die "least-privilege database binding is missing: $runtime_binding"
done
grep -F 'RUNTIME_MEDIA_GATEWAY_PASSWORD: ${RUNTIME_MEDIA_GATEWAY_PASSWORD}' \
  "$COMPOSE_DIR/compose.yaml" >/dev/null || \
  die "runtime-role-runner media gateway secret binding is missing"
grep -F "('sms_local_media_gateway', '\$RUNTIME_MEDIA_GATEWAY_PASSWORD', 'svc_media_gateway')" \
  "$SCRIPT_DIR/provision-runtime-roles.sh" >/dev/null || \
  die "media gateway runtime login provisioning mapping is missing"
grep -F "('sms_local_media_gateway', 'svc_media_gateway')" \
  "$SCRIPT_DIR/provision-runtime-roles.sh" >/dev/null || \
  die "media gateway runtime login verification mapping is missing"
grep -F 'RUNTIME_MEDIA_OBJECT_GATEWAY_PASSWORD: ${RUNTIME_MEDIA_OBJECT_GATEWAY_PASSWORD}' \
  "$COMPOSE_DIR/compose.yaml" >/dev/null || \
  die "runtime-role-runner media object gateway secret binding is missing"
grep -F "('sms_local_media_object_gateway', '\$RUNTIME_MEDIA_OBJECT_GATEWAY_PASSWORD', 'svc_media_object_gateway')" \
  "$SCRIPT_DIR/provision-runtime-roles.sh" >/dev/null || \
  die "media object gateway runtime login provisioning mapping is missing"
grep -F "('sms_local_media_object_gateway', 'svc_media_object_gateway')" \
  "$SCRIPT_DIR/provision-runtime-roles.sh" >/dev/null || \
  die "media object gateway runtime login verification mapping is missing"
grep -F 'RUNTIME_STANDBY_READINESS_PASSWORD: ${RUNTIME_STANDBY_READINESS_PASSWORD}' \
  "$COMPOSE_DIR/compose.yaml" >/dev/null || \
  die "runtime-role-runner standby readiness secret binding is missing"
grep -F "('sms_local_standby_readiness', '\$RUNTIME_STANDBY_READINESS_PASSWORD', 'svc_standby_readiness')" \
  "$SCRIPT_DIR/provision-runtime-roles.sh" >/dev/null || \
  die "standby readiness runtime login provisioning mapping is missing"
grep -F "('sms_local_standby_readiness', 'svc_standby_readiness')" \
  "$SCRIPT_DIR/provision-runtime-roles.sh" >/dev/null || \
  die "standby readiness runtime login verification mapping is missing"
grep -F 'SET default_transaction_read_only = on;' \
  "$SCRIPT_DIR/provision-runtime-roles.sh" >/dev/null || \
  die "standby readiness login read-only default is missing"
grep -F 'sms_local_scheduler:${RUNTIME_SCHEDULER_PASSWORD}' "$COMPOSE_DIR/compose.yaml" >/dev/null || \
  die "least-privilege scheduler database binding is missing"
grep -F 'sms_local_archive:${RUNTIME_ARCHIVE_PASSWORD}' "$COMPOSE_DIR/compose.yaml" >/dev/null || \
  die "least-privilege report/archive database binding is missing"
grep -F 'This directory is a local/test manifest' "$COMPOSE_DIR/IMAGE_SOURCES.md" >/dev/null || die "local-only image provenance note is missing"

if grep -R -E '(^|[[:space:]])image:[[:space:]]+[^#[:space:]]+:(latest|stable|edge)([[:space:]]|$)' \
  "$COMPOSE_DIR" --exclude-dir=supabase >/dev/null 2>&1; then
  die "a floating image tag exists outside the untouched Supabase vendor directory"
fi

"$SCRIPT_DIR/verify-auth-config.sh"
note "all local Compose profiles passed static validation"
