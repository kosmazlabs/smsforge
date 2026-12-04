#!/usr/bin/env bash

set -euo pipefail
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$SCRIPT_DIR/lib.sh"

profile=${1:-${PROFILE:-core}}
require_profile "$profile"
[ "$#" -le 1 ] || die "usage: $0 [core|full|test|observability|offline]"

startup_timeout=${STARTUP_TIMEOUT_SECONDS:-300}
case "$startup_timeout" in
  ''|*[!0-9]*) die "STARTUP_TIMEOUT_SECONDS must be a positive integer" ;;
esac
[ "$startup_timeout" -gt 0 ] || die "STARTUP_TIMEOUT_SECONDS must be greater than zero"

"$SCRIPT_DIR/doctor.sh"
"$SCRIPT_DIR/bootstrap.sh" "$profile"

# Run project DDL and broker policy provisioning on every start so a newly
# added migration or repaired topic policy cannot be skipped merely because
# Compose retained an earlier exited one-shot container.
"$SCRIPT_DIR/compose.sh" "$profile" up -d --wait \
  --wait-timeout "$startup_timeout" db auth redpanda
"$SCRIPT_DIR/compose.sh" "$profile" run --rm --no-deps migration-runner
"$SCRIPT_DIR/compose.sh" "$profile" run --rm --no-deps runtime-role-runner
"$SCRIPT_DIR/compose.sh" "$profile" run --rm --no-deps local-auth-user-runner
"$SCRIPT_DIR/compose.sh" "$profile" run --rm --no-deps seed-runner
"$SCRIPT_DIR/compose.sh" "$profile" run --rm --no-deps redpanda-topic-init

up_args=(up -d)
if [ "$profile" != "offline" ]; then
  up_args+=(--build)
fi
"$SCRIPT_DIR/compose.sh" "$profile" "${up_args[@]}"

active_services=$("$SCRIPT_DIR/compose.sh" "$profile" config --services)
expected_services=$(printf '%s\n' "$active_services" | wc -l)
deadline=$((SECONDS + startup_timeout))

while :; do
  container_ids=$("$SCRIPT_DIR/compose.sh" "$profile" ps --all -q)
  seen=0
  waiting=0
  failed_service=
  failed_state=

  if [ -n "$container_ids" ]; then
    states=$(docker inspect \
      --format '{{index .Config.Labels "com.docker.compose.service"}}|{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}|{{.State.ExitCode}}' \
      $container_ids)
    while IFS='|' read -r service status health exit_code; do
      [ -n "$service" ] || continue
      printf '%s\n' "$active_services" | grep -Fx "$service" >/dev/null || continue
      seen=$((seen + 1))
      case "$service" in
        migration-runner|runtime-role-runner|local-auth-user-runner|seed-runner|object-store-init|redpanda-topic-init)
          if [ "$status" = "exited" ] && [ "$exit_code" = "0" ]; then
            :
          elif [ "$status" = "created" ] || [ "$status" = "running" ]; then
            waiting=$((waiting + 1))
          else
            failed_service=$service
            failed_state="$status/exit-$exit_code"
          fi
          ;;
        *)
          if [ "$status" = "running" ] && { [ "$health" = "healthy" ] || [ "$health" = "none" ]; }; then
            :
          elif [ "$status" = "created" ] || [ "$status" = "restarting" ] || \
               { [ "$status" = "running" ] && [ "$health" = "starting" ]; }; then
            waiting=$((waiting + 1))
          else
            failed_service=$service
            failed_state="$status/$health/exit-$exit_code"
          fi
          ;;
      esac
    done <<EOF
$states
EOF
  fi

  if [ -n "$failed_service" ]; then
    "$SCRIPT_DIR/compose.sh" "$profile" ps --all >&2 || true
    die "service failed during startup: $failed_service ($failed_state)"
  fi
  if [ "$seen" -eq "$expected_services" ] && [ "$waiting" -eq 0 ]; then
    note "local Compose profile is ready: $profile ($seen services)"
    exit 0
  fi
  if [ "$SECONDS" -ge "$deadline" ]; then
    "$SCRIPT_DIR/compose.sh" "$profile" ps --all >&2 || true
    die "startup timed out after ${startup_timeout}s ($seen/$expected_services containers created)"
  fi
  sleep 2
done
