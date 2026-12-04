#!/usr/bin/env bash

set -euo pipefail
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$SCRIPT_DIR/lib.sh"

readonly profile=${1:-test}
readonly deployment_id=30000000-0000-4000-8000-000000000001
readonly tenant_id=40000000-0000-4000-8000-00000000000a
readonly actor_id=f0000000-0000-4000-8000-000000000001
readonly provider_id=f2000000-0000-4000-8000-000000000001
readonly provider_group=provider-gateway-dispatch-v1
readonly standby_site_id=30000000-0000-4000-8000-000000000003
readonly standby_invalid_scenario=warm_standby_invalid_if_constructed
readonly standby_observation_seconds=8
readonly fixture_sql="$COMPOSE_DIR/fixtures/provider-reconciliation-smoke.sql"
readonly timeout_seconds=${SMOKE_TIMEOUT_SECONDS:-300}
readonly lifecycle_budget_seconds=90

[ "$#" -le 1 ] || die "usage: $0 [test]"
[ "$profile" = test ] || die "provider-reconciliation smoke requires the isolated test profile"
case "$timeout_seconds" in
  ''|*[!0-9]*|0[0-9]*) die "SMOKE_TIMEOUT_SECONDS must be an integer between 180 and 300" ;;
esac
[ "$timeout_seconds" -ge 180 ] && [ "$timeout_seconds" -le 300 ] || \
  die "SMOKE_TIMEOUT_SECONDS must be an integer between 180 and 300"

require_command cmp
require_command date
require_command docker
require_command grep
require_command install
require_command jq
require_command mktemp
require_command openssl
require_command realpath
require_command sha256sum
require_command stat
require_command stdbuf
require_command timeout
require_command wc
readonly deadline=$((SECONDS + timeout_seconds))

run_bounded() {
  local remaining
  remaining=$((deadline - SECONDS))
  [ "$remaining" -gt 0 ] || return 124
  timeout --foreground --kill-after=5s "${remaining}s" "$@"
}

[ -f "$ENV_FILE" ] || die "local environment is missing; run bin/bootstrap.sh test"
[ -f "$fixture_sql" ] || die "local provider-reconciliation fixture is unavailable"
[ ! -L "$fixture_sql" ] || die "provider-reconciliation fixture must not be a symlink"
fixture_real=$(run_bounded realpath -e -- "$fixture_sql") || \
  die "provider-reconciliation fixture canonical path is unavailable"
[ "$fixture_real" = "$fixture_sql" ] || \
  die "provider-reconciliation fixture path is not canonical"
fixture_metadata=$(run_bounded stat -c '%u|%a|%d:%i' -- "$fixture_sql") || \
  die "provider-reconciliation fixture metadata is unavailable"
IFS='|' read -r fixture_owner fixture_mode fixture_identity extra <<<"$fixture_metadata"
[[ $fixture_owner =~ ^[0-9]+$ ]] && [ "$fixture_owner" = "$EUID" ] || \
  die "provider-reconciliation fixture must be owned by the invoking user"
[[ $fixture_mode =~ ^[0-7]{3,4}$ ]] || \
  die "provider-reconciliation fixture mode is invalid"
fixture_mode_octal=$((8#$fixture_mode))
(( (fixture_mode_octal & 0022) == 0 )) || \
  die "provider-reconciliation fixture must not be group/world writable"
(( (fixture_mode_octal & 07111) == 0 )) || \
  die "provider-reconciliation fixture must not be executable or have special mode bits"
[[ $fixture_identity =~ ^[0-9]+:[0-9]+$ ]] && [ -z "$extra" ] || \
  die "provider-reconciliation fixture metadata is invalid"
exec {fixture_fd}<"$fixture_sql" || die "provider-reconciliation fixture cannot be opened safely"
fixture_fd_metadata=$(run_bounded stat -Lc '%u|%a|%d:%i' -- "/proc/$$/fd/$fixture_fd") || \
  die "provider-reconciliation fixture descriptor is unavailable"
[ "$fixture_fd_metadata" = "$fixture_metadata" ] || \
  die "provider-reconciliation fixture changed while it was opened"
readonly fixture_fd
run_bounded "$SCRIPT_DIR/guard-local.sh" || \
  die "provider-reconciliation environment guard failed or timed out"
run_bounded "$SCRIPT_DIR/scan-default-secrets.sh" "$ENV_FILE" || \
  die "provider-reconciliation default-secret scan failed or timed out"
credential_file=$(env_value LOCAL_DEMO_CREDENTIALS_FILE) || \
  die "local demo credential path is unavailable"
[ ! -L "$credential_file" ] || die "local demo credential path must not be a symlink"
run_bounded "$SCRIPT_DIR/scan-demo-credentials.sh" "$credential_file" >/dev/null || \
  die "provider-reconciliation demo-credential scan failed or timed out"
[ -z "${COMPOSE_PROJECT_NAME:-}" ] || \
  die "COMPOSE_PROJECT_NAME must be unset for the isolated provider-reconciliation smoke"
umask 077

valid_uuid() {
  [[ $1 =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]]
}

new_uuid() {
  local raw
  raw=$(run_bounded openssl rand -hex 16) || die "provider-reconciliation identity generation failed"
  [[ $raw =~ ^[0-9a-f]{32}$ ]] || die "provider-reconciliation identity generation failed"
  printf '%s-%s-4%s-8%s-%s\n' \
    "${raw:0:8}" "${raw:8:4}" "${raw:12:3}" "${raw:16:3}" "${raw:20:12}"
  raw=
  unset raw
}

run_nonce=$(run_bounded openssl rand -hex 8) || \
  die "isolated provider-reconciliation project identity generation failed"
[[ $run_nonce =~ ^[0-9a-f]{16}$ ]] || \
  die "isolated provider-reconciliation project identity generation failed"
readonly run_id=provider-reconcile-$run_nonce
readonly expected_project=sms-platform-test-$run_id
readonly standby_name=$expected_project-provider-warm-standby
[[ $run_id =~ ^[A-Za-z0-9_-]{1,48}$ ]] || \
  die "isolated provider-reconciliation project identity is invalid"
[[ $expected_project =~ ^sms-platform-test-[A-Za-z0-9_-]{1,48}$ ]] || \
  die "isolated provider-reconciliation Compose project is invalid"
[[ $standby_name =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{1,127}$ ]] || \
  die "isolated warm-standby container name is invalid"
export COMPOSE_TEST_RUN_ID="$run_id"
export COMPOSE_PROJECT_NAME="$expected_project"
export PROVIDER_MOCK_SCENARIO=timeout_after_commit

container_for() {
  local service=$1 value ownership
  value=$(run_bounded "$SCRIPT_DIR/compose.sh" test ps -q "$service" 2>/dev/null) || \
    die "required isolated provider-reconciliation service is unavailable"
  case "$value" in
    *$'\n'*|''|*[!0-9a-f]*) die "required isolated provider-reconciliation service is unavailable" ;;
  esac
  [ "${#value}" -ge 12 ] && [ "${#value}" -le 64 ] || \
    die "required isolated provider-reconciliation service is unavailable"
  ownership=$(run_bounded docker inspect --format \
    '{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.service"}}' \
    "$value" 2>/dev/null) || die "isolated provider-reconciliation service ownership is unavailable"
  [ "$ownership" = "$expected_project|$service" ] || \
    die "isolated provider-reconciliation service ownership is invalid"
  printf '%s\n' "$value"
}

oneoff_container_for() {
  local name=$1 service=$2 value ownership
  value=$(run_bounded docker inspect --format '{{.Id}}' "$name" 2>/dev/null) || \
    die "required isolated one-off service is unavailable"
  case "$value" in
    *$'\n'*|''|*[!0-9a-f]*) die "required isolated one-off service is unavailable" ;;
  esac
  [ "${#value}" -ge 12 ] && [ "${#value}" -le 64 ] || \
    die "required isolated one-off service is unavailable"
  ownership=$(run_bounded docker inspect --format \
    '{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.service"}}|{{index .Config.Labels "com.docker.compose.oneoff"}}' \
    "$value" 2>/dev/null) || die "isolated one-off service ownership is unavailable"
  [ "$ownership" = "$expected_project|$service|True" ] || \
    die "isolated one-off service ownership is invalid"
  printf '%s\n' "$value"
}

container_healthy() {
  local container=$1 state
  state=$(run_bounded docker inspect --format \
    '{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' \
    "$container" 2>/dev/null) || return 1
  [ "$state" = 'running|healthy' ]
}

require_healthy() {
  container_healthy "$1" || \
    die "required isolated provider-reconciliation service is not healthy"
}

require_stopped() {
  local container=$1 state
  state=$(run_bounded docker inspect --format '{{.State.Status}}' \
    "$container" 2>/dev/null) || die "required isolated service is unavailable"
  [ "$state" = exited ] || die "required isolated service did not stop"
}

callback_routes_absent() {
  local container=$1 response
  if response=$(run_bounded docker exec "$container" wget -S -O /dev/null \
    http://127.0.0.1:8084/internal/v1/provider/callbacks/delivery 2>&1); then
    return 1
  fi
  [[ $response == *'HTTP/1.1 404 Not Found'* ]] &&
    [[ $response != *'405 Method Not Allowed'* ]]
}

environment_has_exact() {
  local container=$1 expected=$2 observed
  observed=$(run_bounded docker inspect --format \
    "{{range .Config.Env}}{{if eq . \"$expected\"}}matched{{end}}{{end}}" \
    "$container" 2>/dev/null) || return 1
  [ "$observed" = matched ]
}

db_read() {
  run_bounded docker exec -i -e PGOPTIONS='-c default_transaction_read_only=on' "$db_container" \
    psql -X -qAt -v ON_ERROR_STOP=1 -U postgres -d postgres \
    -v deployment_id="$deployment_id" -v tenant_id="$tenant_id" \
    -v message_id="$message_id" -v attempt_id="$attempt_id" \
    -v event_id="$event_id" -v provider_id="$provider_id" \
    -v request_hash="$request_hash" "$@" 2>/dev/null
}

wait_for() {
  local description=$1
  shift
  until "$@"; do
    [ "$SECONDS" -lt "$deadline" ] || die "$description timed out"
    run_bounded sleep 1 || die "$description timed out"
  done
}

provider_group_ready() {
  local group
  group=$(run_bounded docker exec "$redpanda_container" \
    rpk group describe "$provider_group" --format json \
    -X brokers=redpanda:9092 2>/dev/null) || return 1
  printf '%s' "$group" | jq -e --arg topic messages.dispatch.v1 '
    (if type == "array" then if length == 1 then .[0] else error("group count") end else . end) as $group |
    $group.state == "Stable" and $group.members == 1 and $group.total_lag == 0 and
    ($group.members_details | type == "array" and length == 1) and
    $group.members_details[0].client_id == "sms-provider-gateway" and
    ($group.partitions | type == "array" and length > 0) and
    ([ $group.partitions[] | select(.topic == $topic) ] | length > 0) and
    ([ $group.partitions[] | select(.topic == $topic) |
       select(.client_id == "sms-provider-gateway") ] | length > 0)
  ' >/dev/null 2>&1
}

provider_group_empty() {
  local group
  group=$(run_bounded docker exec "$redpanda_container" \
    rpk group describe "$provider_group" --format json \
    -X brokers=redpanda:9092 2>/dev/null) || return 1
  printf '%s' "$group" | jq -e '
    (if type == "array" then if length == 1 then .[0] else error("group count") end else . end) as $group |
    $group.members == 0 and
    ($group.members_details | type == "array" and length == 0)
  ' >/dev/null 2>&1
}

record_unconsumed() {
  local partition=$1 offset=$2 group
  group=$(run_bounded docker exec "$redpanda_container" \
    rpk group describe "$provider_group" --format json \
    -X brokers=redpanda:9092 2>/dev/null) || return 1
  printf '%s' "$group" | jq -e --arg topic messages.dispatch.v1 \
    --argjson partition "$partition" --argjson offset "$offset" '
    (if type == "array" then if length == 1 then .[0] else error("group count") end else . end) as $group |
    $group.members == 0 and
    ($group.members_details | type == "array" and length == 0) and
    ([ $group.partitions[] |
      select(.topic == $topic and .partition == $partition) |
      select(.current_offset | type == "number") |
      select(.log_end_offset | type == "number") |
      select(.lag | type == "number") |
      (.current_offset <= $offset and .log_end_offset > $offset and .lag > 0)
    ] == [true])
  ' >/dev/null 2>&1
}

record_consumed() {
  local partition=$1 offset=$2 group
  group=$(run_bounded docker exec "$redpanda_container" \
    rpk group describe "$provider_group" --format json \
    -X brokers=redpanda:9092 2>/dev/null) || return 1
  printf '%s' "$group" | jq -e --arg topic messages.dispatch.v1 \
    --argjson partition "$partition" --argjson offset "$offset" '
    (if type == "array" then if length == 1 then .[0] else error("group count") end else . end) as $group |
    $group.state == "Stable" and $group.members == 1 and $group.total_lag == 0 and
    ([ $group.partitions[] |
      select(.topic == $topic and .partition == $partition) |
      select(.client_id == "sms-provider-gateway") |
      select(.current_offset | type == "number") |
      select(.log_end_offset | type == "number") |
      select(.lag | type == "number") |
      (.current_offset > $offset and .log_end_offset >= .current_offset and .lag == 0)
    ] == [true])
  ' >/dev/null 2>&1
}

work_dir=$(mktemp -d /tmp/sms-local-provider-reconciliation.XXXXXX)
case "$work_dir" in
  /tmp/sms-local-provider-reconciliation.*) ;;
  *) die "refusing unsafe provider-reconciliation work directory" ;;
esac
chmod 700 "$work_dir"
seed_material_dir=$work_dir/seed-material
seed_material_file=$seed_material_dir/seed-material.env
readonly seed_material_dir seed_material_file
cleanup_authorized=false
project_started=false
smoke_completed=false
fixture_session_pid=
fixture_backend=
fixture_application=
db_container=
redpanda_container=
provider_container=
standby_container=

cleanup() {
  local status=$? cleanup_failed=0 owned_db remaining_containers remaining_networks remaining_volumes
  trap - EXIT HUP INT TERM

  if [[ $fixture_backend =~ ^[1-9][0-9]*$ ]] && \
     [[ $fixture_application =~ ^sms-reconcile-[0-9a-f]{24}$ ]] && \
     [[ $db_container =~ ^[0-9a-f]{12,64}$ ]]; then
    owned_db=$(timeout --foreground --kill-after=5s 15s docker inspect --format \
      '{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.service"}}|{{.State.Status}}' \
      "$db_container" 2>/dev/null) || owned_db=
    if [ "$owned_db" = "$expected_project|db|running" ]; then
      timeout --foreground --kill-after=5s 15s docker exec -i "$db_container" \
        psql -X -qAt -v ON_ERROR_STOP=1 -U supabase_admin -d postgres \
        -v backend_pid="$fixture_backend" -v application_name="$fixture_application" \
        >/dev/null 2>&1 <<'SQL' || true
SELECT pg_catalog.pg_terminate_backend(activity.pid)
FROM pg_catalog.pg_stat_activity AS activity
WHERE activity.pid = :'backend_pid'::integer
  AND activity.application_name = :'application_name'
  AND activity.pid <> pg_catalog.pg_backend_pid();
SQL
    fi
  fi
  if [[ $fixture_session_pid =~ ^[1-9][0-9]*$ ]]; then
    kill "$fixture_session_pid" >/dev/null 2>&1 || true
    wait "$fixture_session_pid" >/dev/null 2>&1 || true
  fi

  if [ "$cleanup_authorized" = true ] && [ "$project_started" = true ]; then
    timeout --foreground --kill-after=5s 120s \
      "$SCRIPT_DIR/compose.sh" test down --remove-orphans >/dev/null 2>&1 || cleanup_failed=1
    remaining_containers=$(timeout --foreground --kill-after=5s 15s docker ps -aq \
      --filter "label=com.docker.compose.project=$expected_project" 2>/dev/null) || {
      remaining_containers=unknown
      cleanup_failed=1
    }
    remaining_networks=$(timeout --foreground --kill-after=5s 15s docker network ls -q \
      --filter "label=com.docker.compose.project=$expected_project" 2>/dev/null) || {
      remaining_networks=unknown
      cleanup_failed=1
    }
    remaining_volumes=$(timeout --foreground --kill-after=5s 15s docker volume ls -q \
      --filter "label=com.docker.compose.project=$expected_project" 2>/dev/null) || {
      remaining_volumes=unknown
      cleanup_failed=1
    }
    [ -z "$remaining_containers" ] || cleanup_failed=1
    [ -z "$remaining_networks" ] || cleanup_failed=1
    [ -z "$remaining_volumes" ] || cleanup_failed=1
  fi

  case "$work_dir" in
    /tmp/sms-local-provider-reconciliation.*)
      if [ -e "$seed_material_file" ] || [ -L "$seed_material_file" ]; then
        rm -f -- "$seed_material_file" || cleanup_failed=1
      fi
      if [ -d "$seed_material_dir" ] && [ ! -L "$seed_material_dir" ]; then
        rmdir -- "$seed_material_dir" 2>/dev/null || cleanup_failed=1
      elif [ -e "$seed_material_dir" ] || [ -L "$seed_material_dir" ]; then
        cleanup_failed=1
      fi
      rm -f -- "$work_dir/fixture.status" "$work_dir/dispatch.json" \
        "$work_dir/settled.before" "$work_dir/settled.after" \
        "$work_dir/settled.standby" || cleanup_failed=1
      rmdir -- "$work_dir" 2>/dev/null || cleanup_failed=1
      ;;
    *)
      cleanup_failed=1
      ;;
  esac
  if [ "$cleanup_failed" -ne 0 ]; then
    note "isolated provider-reconciliation Compose project cleanup failed: $expected_project"
    [ "$status" -ne 0 ] || status=1
  fi
  if [ "$status" -eq 0 ] && [ "$cleanup_failed" -eq 0 ] && \
     [ "$smoke_completed" = true ]; then
    printf '%s\n' \
      'scope=reconciliation_worker_data_plane fixture_setup=privileged_ephemeral_ci ephemeral_test_project=true tmpfs_system_of_record=true http_auth=not_tested iam=not_tested compliance=not_tested' \
      'ambiguous_submit=true provider_query_outcome=true worker_site_role_observed=primary atomic_settlement=true broker_replay_consumed=true single_submit_attempt_row=true observed_reconciliation_snapshot_unchanged=true' \
      'warm_standby_scope=isolated_negative_runtime standby_site_role_observed=warm_standby standby_provider_graph_constructed=false standby_consumer_joined=false standby_callback_routes_mounted=false automatic_promotion_observed=false post_primary_stop_replay_consumed=false standby_observation_snapshot_unchanged=true production_failover=not_tested'
  elif [ "$status" -eq 0 ]; then
    status=1
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

run_bounded install -d -m 700 -- "$seed_material_dir" || \
  die "isolated seed-material directory setup failed"
run_bounded install -m 600 -- /dev/null "$seed_material_file" || \
  die "isolated seed-material file setup failed"
[ ! -L "$seed_material_dir" ] && [ ! -L "$seed_material_file" ] || \
  die "isolated seed-material path must not contain symlinks"
seed_directory_metadata=$(run_bounded stat -c '%u|%a' -- "$seed_material_dir") || \
  die "isolated seed-material directory metadata is unavailable"
seed_file_metadata=$(run_bounded stat -c '%u|%a' -- "$seed_material_file") || \
  die "isolated seed-material file metadata is unavailable"
[ "$seed_directory_metadata" = "$EUID|700" ] && [ "$seed_file_metadata" = "$EUID|600" ] || \
  die "isolated seed-material ownership or mode is invalid"
export LOCAL_DEMO_SEED_MATERIAL_DIR="$seed_material_dir"

preexisting_containers=$(run_bounded docker ps -aq \
  --filter "label=com.docker.compose.project=$expected_project") || \
  die "isolated provider-reconciliation project preflight failed"
preexisting_networks=$(run_bounded docker network ls -q \
  --filter "label=com.docker.compose.project=$expected_project") || \
  die "isolated provider-reconciliation network preflight failed"
preexisting_volumes=$(run_bounded docker volume ls -q \
  --filter "label=com.docker.compose.project=$expected_project") || \
  die "isolated provider-reconciliation volume preflight failed"
[ -z "$preexisting_containers" ] || \
  die "isolated provider-reconciliation project already has containers"
[ -z "$preexisting_networks" ] || \
  die "isolated provider-reconciliation project already has networks"
[ -z "$preexisting_volumes" ] || \
  die "isolated provider-reconciliation project already has volumes"
cleanup_authorized=true
project_started=true
run_bounded "$SCRIPT_DIR/compose.sh" test up -d --build --wait provider-gateway >/dev/null || \
  die "isolated timeout-after-commit provider-gateway startup failed"

db_container=$(container_for db)
redpanda_container=$(container_for redpanda)
provider_container=$(container_for provider-gateway)
readonly db_container redpanda_container provider_container
require_healthy "$db_container"
require_healthy "$redpanda_container"
require_healthy "$provider_container"
environment_has_exact "$provider_container" 'APP_ENV=ci' || \
  die "isolated provider-gateway is not in the CI environment"
environment_has_exact "$provider_container" 'PROVIDER_MOCK_SCENARIO=timeout_after_commit' || \
  die "timeout-after-commit mock scenario is not active from startup"
environment_has_exact "$provider_container" 'PROVIDER_MODE=mock' || \
  die "isolated provider-gateway is not using the mock adapter"
environment_has_exact "$provider_container" "PROVIDER_ID=$provider_id" || \
  die "isolated provider identity is not canonical"
environment_has_exact "$provider_container" "DEPLOYMENT_ID=$deployment_id" || \
  die "isolated provider deployment is not canonical"
environment_has_exact "$provider_container" 'PROVIDER_MOCK_DEPLOYMENT_EPOCH=1' || \
  die "isolated provider mock deployment epoch is not canonical"
environment_has_exact "$provider_container" "PROVIDER_MAINTENANCE_TENANT_ID=$tenant_id" || \
  die "isolated provider maintenance tenant is not canonical"
environment_has_exact "$provider_container" 'SITE_ROLE=primary' || \
  die "isolated provider-gateway is not the primary-site worker"
environment_has_exact "$provider_container" 'REAL_SEND_ENABLED=false' || \
  die "isolated provider-gateway enabled real sends"

run_bounded "$SCRIPT_DIR/compose.sh" test run -d --no-deps \
  --name "$standby_name" \
  -e "SITE_ID=$standby_site_id" \
  -e SITE_ROLE=warm_standby \
  -e "PROVIDER_MOCK_SCENARIO=$standby_invalid_scenario" \
  -e REDPANDA_BROKERS=127.0.0.1:1 \
  -e PROVIDER_CALLBACK_FIXTURE_KEY= \
  -e PROVIDER_CALLBACK_TENANT_ID= \
  -e PROVIDER_MAINTENANCE_TENANT_ID= \
  provider-gateway >/dev/null || \
  die "isolated warm-standby provider-gateway startup failed"
standby_container=$(oneoff_container_for "$standby_name" provider-gateway)
readonly standby_container
wait_for "isolated warm-standby provider-gateway readiness" \
  container_healthy "$standby_container"
require_healthy "$standby_container"
environment_has_exact "$standby_container" 'APP_ENV=ci' || \
  die "isolated warm standby is not in the CI environment"
environment_has_exact "$standby_container" "SITE_ID=$standby_site_id" || \
  die "isolated warm-standby site identity is not canonical"
environment_has_exact "$standby_container" 'SITE_ROLE=warm_standby' || \
  die "isolated provider-gateway is not the warm-standby worker"
environment_has_exact "$standby_container" 'REAL_SEND_ENABLED=false' || \
  die "isolated warm standby enabled real sends"
environment_has_exact "$standby_container" "PROVIDER_MOCK_SCENARIO=$standby_invalid_scenario" || \
  die "isolated warm standby did not retain the fail-if-constructed provider scenario"
environment_has_exact "$standby_container" 'REDPANDA_BROKERS=127.0.0.1:1' || \
  die "isolated warm standby did not retain the unreachable broker guard"
environment_has_exact "$standby_container" 'PROVIDER_CALLBACK_FIXTURE_KEY=' || \
  die "isolated warm standby received a callback fixture credential"
environment_has_exact "$standby_container" 'PROVIDER_CALLBACK_TENANT_ID=' || \
  die "isolated warm standby received a callback tenant"
environment_has_exact "$standby_container" 'PROVIDER_MAINTENANCE_TENANT_ID=' || \
  die "isolated warm standby received a maintenance tenant"
callback_routes_absent "$standby_container" || \
  die "isolated warm standby mounted a provider callback route"
wait_for "single isolated provider-gateway consumer readiness" provider_group_ready

message_id=$(new_uuid)
attempt_id=$(new_uuid)
event_id=$(new_uuid)
correlation_id=$(new_uuid)
for value in "$message_id" "$attempt_id" "$event_id" "$correlation_id"; do
  valid_uuid "$value" || die "provider-reconciliation identity generation failed"
done
request_hash=$(run_bounded openssl rand -hex 32) || \
  die "provider-reconciliation request hash generation failed"
[[ $request_hash =~ ^[0-9a-f]{64}$ ]] || \
  die "provider-reconciliation request hash generation failed"
fixture_at=$(run_bounded date -u '+%Y-%m-%dT%H:%M:%SZ') || \
  die "provider-reconciliation timestamp generation failed"
[[ $fixture_at =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] || \
  die "provider-reconciliation timestamp generation failed"
fixture_nonce=$(run_bounded openssl rand -hex 12) || \
  die "provider-reconciliation fixture identity generation failed"
[[ $fixture_nonce =~ ^[0-9a-f]{24}$ ]] || \
  die "provider-reconciliation fixture identity generation failed"
fixture_application=sms-reconcile-$fixture_nonce
readonly message_id attempt_id event_id correlation_id request_hash fixture_at fixture_application

hold_seconds=$((timeout_seconds + 60))
(
  remaining=$((deadline - SECONDS))
  [ "$remaining" -gt 0 ] || exit 124
  timeout --foreground --kill-after=5s "${remaining}s" stdbuf -oL docker exec -i \
    -e PGAPPNAME="$fixture_application" "$db_container" \
    psql -X -qAt -v ON_ERROR_STOP=1 -U supabase_admin -d postgres \
    -v fixture_environment=ci -v real_send_enabled=false \
    -v deployment_id="$deployment_id" -v tenant_id="$tenant_id" \
    -v actor_id="$actor_id" -v provider_id="$provider_id" \
    -v message_id="$message_id" -v request_hash="$request_hash" \
    -v fixture_at="$fixture_at" -v hold_seconds="$hold_seconds" -f - \
    <&"$fixture_fd"
) >"$work_dir/fixture.status" 2>&1 &
fixture_session_pid=$!

while ! grep -Fx 'fixture_ready' "$work_dir/fixture.status" >/dev/null 2>&1; do
  [ "$SECONDS" -lt "$deadline" ] || die "provider-reconciliation fixture setup timed out"
  kill -0 "$fixture_session_pid" >/dev/null 2>&1 || \
    die "provider-reconciliation fixture setup failed"
  run_bounded sleep 1 || die "provider-reconciliation fixture setup timed out"
done
fixture_backend=$(sed -n 's/^fixture_backend=//p' "$work_dir/fixture.status")
[[ $fixture_backend =~ ^[1-9][0-9]*$ ]] || \
  die "provider-reconciliation fixture backend is invalid"

fixture_snapshot=$(db_read <<'SQL'
SELECT CASE WHEN
  (SELECT count(*) = 1
     FROM messaging.messages AS message
    WHERE message.deployment_id = :'deployment_id'::uuid
      AND message.tenant_id = :'tenant_id'::uuid
      AND message.id = :'message_id'::uuid
      AND message.state = 'DISPATCH_READY'
      AND message.state_version = 0
      AND message.route_id = 'local.reconciliation'
      AND message.provider_id = :'provider_id'
      AND message.request_hash = pg_catalog.decode(:'request_hash', 'hex'))
  AND (SELECT count(*) = 0
     FROM messaging.submit_attempts
    WHERE deployment_id = :'deployment_id'::uuid
      AND tenant_id = :'tenant_id'::uuid
      AND (id = :'attempt_id'::uuid OR message_id = :'message_id'::uuid))
  AND (SELECT count(*) = 0
     FROM messaging.reconciliation_cases
    WHERE deployment_id = :'deployment_id'::uuid
      AND tenant_id = :'tenant_id'::uuid
      AND (id = :'event_id'::uuid OR message_id = :'message_id'::uuid))
THEN 'ready' ELSE 'invalid' END;
SQL
) || die "local provider-reconciliation fixture preflight is unavailable"
[ "$fixture_snapshot" = ready ] || die "local provider-reconciliation fixture preflight is invalid"

remaining_lifecycle_seconds=$((deadline - SECONDS))
[ "$remaining_lifecycle_seconds" -ge "$lifecycle_budget_seconds" ] || \
  die "insufficient provider-reconciliation lifecycle budget before publication"

jq -cn --arg event "$event_id" --arg deployment "$deployment_id" \
  --arg tenant "$tenant_id" --arg message "$message_id" \
  --arg correlation "$correlation_id" --arg attempt "$attempt_id" \
  --arg provider "$provider_id" --arg request_hash "$request_hash" \
  --arg occurred_at "$fixture_at" '
  {
    event_id:$event,event_type:"message.dispatch",schema_version:1,
    deployment_id:$deployment,tenant_id:$tenant,aggregate_id:$message,
    correlation_id:$correlation,causation_id:null,occurred_at:$occurred_at,
    traceparent:null,
    payload:{
      message_id:$message,attempt_id:$attempt,attempt_number:1,
      route_id:"local.reconciliation",provider_id:$provider,
      message_class:"transactional",duplicate_policy:"prefer_no_duplicate",
      request_hash:$request_hash,deployment_epoch:1,ready_at:$occurred_at
    }
  }
' >"$work_dir/dispatch.json"
chmod 600 "$work_dir/dispatch.json"
event_bytes=$(wc -c <"$work_dir/dispatch.json")
[[ $event_bytes =~ ^[1-9][0-9]*$ ]] && [ "$event_bytes" -le 1048576 ] || \
  die "local provider-reconciliation dispatch event is invalid"
jq -e --arg event "$event_id" --arg deployment "$deployment_id" \
  --arg tenant "$tenant_id" --arg message "$message_id" \
  --arg correlation "$correlation_id" --arg attempt "$attempt_id" \
  --arg provider "$provider_id" --arg request_hash "$request_hash" '
  type == "object" and
  (keys | sort) == [
    "aggregate_id","causation_id","correlation_id","deployment_id","event_id",
    "event_type","occurred_at","payload","schema_version","tenant_id","traceparent"
  ] and .event_id == $event and .event_type == "message.dispatch" and
  .schema_version == 1 and .deployment_id == $deployment and
  .tenant_id == $tenant and .aggregate_id == $message and
  .correlation_id == $correlation and .causation_id == null and .traceparent == null and
  (.payload | keys | sort) == [
    "attempt_id","attempt_number","deployment_epoch","duplicate_policy","message_class",
    "message_id","provider_id","ready_at","request_hash","route_id"
  ] and .payload.message_id == $message and .payload.attempt_id == $attempt and
  .payload.attempt_number == 1 and .payload.route_id == "local.reconciliation" and
  .payload.provider_id == $provider and .payload.message_class == "transactional" and
  .payload.duplicate_policy == "prefer_no_duplicate" and
  .payload.request_hash == $request_hash and .payload.deployment_epoch == 1 and
  .payload.ready_at == .occurred_at
' "$work_dir/dispatch.json" >/dev/null || \
  die "local provider-reconciliation dispatch event is invalid"

produce_event() {
  local produced
  produced=$(run_bounded docker exec -i "$redpanda_container" \
    rpk topic produce messages.dispatch.v1 --key "$tenant_id:$message_id" \
    --format '%v' --compression none --output-format '%p|%o\n' \
    -X brokers=redpanda:9092 <"$work_dir/dispatch.json" 2>/dev/null) || return 1
  [[ $produced =~ ^([0-9]+)\|([0-9]+)$ ]] || return 1
  printf '%s|%s\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
}

produced=$(produce_event) || die "local provider-reconciliation dispatch publication failed"
IFS='|' read -r dispatch_partition dispatch_offset extra <<<"$produced"
[[ $dispatch_partition =~ ^[0-9]+$ ]] && [[ $dispatch_offset =~ ^[0-9]+$ ]] && \
  [ -z "$extra" ] || die "local provider-reconciliation dispatch offset is invalid"
readonly dispatch_partition dispatch_offset

initial_record_consumed() {
  record_consumed "$dispatch_partition" "$dispatch_offset"
}

ambiguous_state_ready() {
  local snapshot
  snapshot=$(db_read <<'SQL'
SELECT CASE WHEN
  message.state = 'SUBMITTING'
  AND message.state_version = 1
  AND message.terminal_at IS NULL
  AND attempt.message_id = message.id
  AND attempt.id = :'attempt_id'::uuid
  AND attempt.attempt_number = 1
  AND attempt.state = 'AMBIGUOUS'
  AND NOT attempt.in_flight
  AND attempt.provider_id = :'provider_id'
  AND attempt.route_id = 'local.reconciliation'
  AND attempt.request_hash = pg_catalog.decode(:'request_hash', 'hex')
  AND attempt.dispatch_event_id = :'event_id'::uuid
  AND pg_catalog.octet_length(attempt.dispatch_claim_hash) = 32
  AND attempt.provider_message_id_raw = attempt.provider_message_id_normalized
  AND attempt.provider_message_id_normalized ~ '^[0-9]{1,128}$'
  AND attempt.canonical_error = 'INTEGRATION_OUTCOME_UNKNOWN'
  AND attempt.reconciliation_after > attempt.submitting_at
  AND candidate.id = :'event_id'::uuid
  AND candidate.attempt_id = attempt.id
  AND candidate.message_id = message.id
  AND candidate.state = 'open'
  AND candidate.check_count = 0
  AND candidate.next_check_at = attempt.reconciliation_after
  AND candidate.resolution IS NULL
  AND candidate.resolution_event_id IS NULL
  AND (SELECT count(*) = 2 FROM messaging.message_status_history AS history
       WHERE history.deployment_id = message.deployment_id
         AND history.tenant_id = message.tenant_id
         AND history.message_id = message.id)
THEN 'ambiguous'
WHEN message.state = 'ACCEPTED_BY_PROVIDER'
 AND attempt.state = 'ACCEPTED'
 AND candidate.state = 'resolved'
THEN 'settled_before_observation'
ELSE 'wait' END
FROM messaging.messages AS message
JOIN messaging.submit_attempts AS attempt
  ON attempt.deployment_id = message.deployment_id
 AND attempt.tenant_id = message.tenant_id
 AND attempt.message_id = message.id
JOIN messaging.reconciliation_cases AS candidate
  ON candidate.deployment_id = attempt.deployment_id
 AND candidate.tenant_id = attempt.tenant_id
 AND candidate.attempt_id = attempt.id
WHERE message.deployment_id = :'deployment_id'::uuid
  AND message.tenant_id = :'tenant_id'::uuid
  AND message.id = :'message_id'::uuid;
SQL
  ) || return 1
  case "$snapshot" in
    ambiguous) return 0 ;;
    settled_before_observation)
      die "durable ambiguous-submit observation was missed before settlement"
      ;;
    *) return 1 ;;
  esac
}
wait_for "durable ambiguous-submit state" ambiguous_state_ready

wait_for "local provider dispatch consumption" initial_record_consumed
settled_snapshot() {
  db_read <<'SQL'
SELECT pg_catalog.jsonb_build_object(
  'message_xmin', message.xmin::text,
  'attempt_xmin', attempt.xmin::text,
  'case_xmin', candidate.xmin::text,
  'binding_xmin', binding.xmin::text,
  'history_xmin', resolution_history.xmin::text,
  'message_state', message.state,
  'message_version', message.state_version,
  'attempt_state', attempt.state,
  'case_state', candidate.state,
  'resolution', candidate.resolution,
  'resolution_event_id', candidate.resolution_event_id,
  'provider_message_id', attempt.provider_message_id_normalized,
  'evidence_ref', candidate.evidence_ref,
  'history_states', (
    SELECT pg_catalog.jsonb_agg(history.to_state ORDER BY history.state_version)
      FROM messaging.message_status_history AS history
     WHERE history.deployment_id = message.deployment_id
       AND history.tenant_id = message.tenant_id
       AND history.message_id = message.id
  )
)::text
FROM messaging.messages AS message
JOIN messaging.submit_attempts AS attempt
  ON attempt.deployment_id = message.deployment_id
 AND attempt.tenant_id = message.tenant_id
 AND attempt.message_id = message.id
JOIN messaging.reconciliation_cases AS candidate
  ON candidate.deployment_id = attempt.deployment_id
 AND candidate.tenant_id = attempt.tenant_id
 AND candidate.attempt_id = attempt.id
JOIN messaging.provider_message_ids AS binding
  ON binding.deployment_id = attempt.deployment_id
 AND binding.tenant_id = attempt.tenant_id
 AND binding.attempt_id = attempt.id
JOIN messaging.message_status_history AS resolution_history
  ON resolution_history.deployment_id = message.deployment_id
 AND resolution_history.tenant_id = message.tenant_id
 AND resolution_history.message_id = message.id
 AND resolution_history.state_version = 2
WHERE message.deployment_id = :'deployment_id'::uuid
  AND message.tenant_id = :'tenant_id'::uuid
  AND message.id = :'message_id'::uuid
  AND message.state = 'ACCEPTED_BY_PROVIDER'
  AND message.state_version = 2
  AND message.terminal_at IS NULL
  AND attempt.id = :'attempt_id'::uuid
  AND attempt.attempt_number = 1
  AND attempt.state = 'ACCEPTED'
  AND NOT attempt.in_flight
  AND attempt.provider_id = :'provider_id'
  AND attempt.route_id = 'local.reconciliation'
  AND attempt.request_hash = pg_catalog.decode(:'request_hash', 'hex')
  AND attempt.dispatch_event_id = :'event_id'::uuid
  AND pg_catalog.octet_length(attempt.dispatch_claim_hash) = 32
  AND attempt.provider_message_id_raw = attempt.provider_message_id_normalized
  AND attempt.provider_message_id_normalized ~ '^[0-9]{1,128}$'
  AND attempt.canonical_error IS NULL
  AND attempt.reconciled_at IS NOT NULL
  AND candidate.id = :'event_id'::uuid
  AND candidate.message_id = message.id
  AND candidate.state = 'resolved'
  AND candidate.resolution = 'accepted'
  AND candidate.check_count = 1
  AND candidate.resolution_event_id IS NOT NULL
  AND candidate.resolution_event_id <> :'event_id'::uuid
  AND candidate.resolution_provider_message_id_raw = attempt.provider_message_id_raw
  AND candidate.resolution_provider_message_id_normalized = attempt.provider_message_id_normalized
  AND candidate.evidence_ref ~ '^evidence://mock/reconciliation/[0-9a-f]{32}$'
  AND candidate.resolution_delivery_status IS NULL
  AND candidate.resolution_provider_occurred_at IS NULL
  AND candidate.resolution_retry_at IS NULL
  AND candidate.resolution_outbox_id IS NULL
  AND candidate.resolved_at IS NOT NULL
  AND binding.provider_id = attempt.provider_id
  AND binding.normalized_id = attempt.provider_message_id_normalized
  AND binding.raw_id = attempt.provider_message_id_raw
  AND binding.message_id = message.id
  AND resolution_history.from_state = 'SUBMITTING'
  AND resolution_history.to_state = 'ACCEPTED_BY_PROVIDER'
  AND resolution_history.event_id = candidate.resolution_event_id
  AND message.xmin = attempt.xmin
  AND message.xmin = candidate.xmin
  AND message.xmin = binding.xmin
  AND message.xmin = resolution_history.xmin
  AND (SELECT count(*) = 1 FROM messaging.messages
       WHERE deployment_id = :'deployment_id'::uuid
         AND tenant_id = :'tenant_id'::uuid AND id = :'message_id'::uuid)
  AND (SELECT count(*) = 1 FROM messaging.submit_attempts
       WHERE deployment_id = :'deployment_id'::uuid
         AND tenant_id = :'tenant_id'::uuid AND message_id = :'message_id'::uuid)
  AND (SELECT count(*) = 1 FROM messaging.reconciliation_cases
       WHERE deployment_id = :'deployment_id'::uuid
         AND tenant_id = :'tenant_id'::uuid AND message_id = :'message_id'::uuid)
  AND (SELECT count(*) = 1 FROM messaging.provider_message_ids
       WHERE deployment_id = :'deployment_id'::uuid
         AND tenant_id = :'tenant_id'::uuid AND message_id = :'message_id'::uuid)
  AND (SELECT count(*) = 3 FROM messaging.message_status_history
       WHERE deployment_id = :'deployment_id'::uuid
         AND tenant_id = :'tenant_id'::uuid AND message_id = :'message_id'::uuid)
  AND (SELECT pg_catalog.jsonb_agg(history.to_state ORDER BY history.state_version)
       FROM messaging.message_status_history AS history
       WHERE history.deployment_id = :'deployment_id'::uuid
         AND history.tenant_id = :'tenant_id'::uuid
         AND history.message_id = :'message_id'::uuid)
      = '["DISPATCH_READY","SUBMITTING","ACCEPTED_BY_PROVIDER"]'::jsonb
  AND (SELECT count(*) = 0 FROM messaging.delivery_receipts
       WHERE deployment_id = :'deployment_id'::uuid
         AND tenant_id = :'tenant_id'::uuid AND attempt_id = :'attempt_id'::uuid);
SQL
}

settled_ready() {
  local snapshot
  snapshot=$(settled_snapshot) || return 1
  [ -n "$snapshot" ] && [ "${#snapshot}" -le 8192 ] || return 1
  printf '%s\n' "$snapshot" >"$work_dir/settled.before"
}
wait_for "primary maintenance-worker reconciliation settlement" settled_ready
provider_group_ready || die "single provider-gateway consumer invariant changed after settlement"

before_hash=$(sha256sum "$work_dir/settled.before")
[[ $before_hash =~ ^[0-9a-f]{64}[[:space:]] ]] || \
  die "local provider-reconciliation settlement snapshot hash is invalid"

replayed=$(produce_event) || die "local provider-reconciliation broker replay publication failed"
IFS='|' read -r replay_partition replay_offset extra <<<"$replayed"
[[ $replay_partition =~ ^[0-9]+$ ]] && [[ $replay_offset =~ ^[0-9]+$ ]] && \
  [ -z "$extra" ] || die "local provider-reconciliation replay offset is invalid"
replay_record_consumed() {
  record_consumed "$replay_partition" "$replay_offset"
}
wait_for "local provider dispatch replay consumption" replay_record_consumed
settled_snapshot >"$work_dir/settled.after" || \
  die "local broker replay removed the reconciliation settlement"
cmp -s "$work_dir/settled.before" "$work_dir/settled.after" || \
  die "local broker replay changed the durable reconciliation effect"
provider_group_ready || die "single provider-gateway consumer invariant changed after replay"

run_bounded "$SCRIPT_DIR/compose.sh" test stop -t 10 provider-gateway >/dev/null || \
  die "isolated primary provider-gateway stop failed"
require_stopped "$provider_container"
require_healthy "$standby_container"
callback_routes_absent "$standby_container" || \
  die "isolated warm standby mounted a callback route after primary stop"
wait_for "primary provider-gateway consumer-group departure" provider_group_empty

standby_result=$(produce_event) || \
  die "local warm-standby negative replay publication failed"
IFS='|' read -r standby_partition standby_offset extra <<<"$standby_result"
[[ $standby_partition =~ ^[0-9]+$ ]] && [[ $standby_offset =~ ^[0-9]+$ ]] && \
  [ -z "$extra" ] || die "local warm-standby negative replay offset is invalid"
run_bounded sleep "$standby_observation_seconds" || \
  die "local warm-standby negative observation timed out"
record_unconsumed "$standby_partition" "$standby_offset" || \
  die "isolated warm standby consumed dispatch work after primary stop"
require_stopped "$provider_container"
require_healthy "$standby_container"
callback_routes_absent "$standby_container" || \
  die "isolated warm standby mounted a callback route during passive observation"
settled_snapshot >"$work_dir/settled.standby" || \
  die "warm-standby observation removed the reconciliation settlement"
cmp -s "$work_dir/settled.after" "$work_dir/settled.standby" || \
  die "warm-standby observation changed the durable reconciliation effect"

smoke_completed=true
