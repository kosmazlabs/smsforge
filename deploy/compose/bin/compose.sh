#!/usr/bin/env bash

set -euo pipefail
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$SCRIPT_DIR/lib.sh"

profile=${PROFILE:-core}
if [ "$#" -gt 0 ] && valid_profile "$1"; then
  profile=$1
  shift
fi
require_profile "$profile"

[ "$#" -gt 0 ] || set -- config
[ -f "$ENV_FILE" ] || die "local environment is missing; run bin/bootstrap.sh $profile"

"$SCRIPT_DIR/guard-local.sh"
"$SCRIPT_DIR/scan-default-secrets.sh" "$ENV_FILE"
"$SCRIPT_DIR/scan-demo-credentials.sh" "$(env_value LOCAL_DEMO_CREDENTIALS_FILE)" >/dev/null
require_command docker

if [ "$profile" = "test" ]; then
  export APP_ENV=ci
fi
if [ "$profile" = "observability" ] || [ "$profile" = "offline" ]; then
  export OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318
fi

compose_args=(
  --env-file "$ENV_FILE"
  -f "$COMPOSE_DIR/supabase/docker-compose.yml"
  -f "$COMPOSE_DIR/supabase/docker-compose.pg17.yml"
  -f "$COMPOSE_DIR/compose.yaml"
)
if [ "$profile" = "test" ]; then
  compose_args+=(-f "$COMPOSE_DIR/compose.test.yaml")
fi
if [ "$profile" = "offline" ]; then
  compose_args+=(-f "$COMPOSE_DIR/compose.offline.yaml")
fi

command_args=("$@")
if [ "$profile" = "offline" ] && [ "${command_args[0]}" = "up" ]; then
  command_args=(up --no-build "${command_args[@]:1}")
fi

exec docker compose "${compose_args[@]}" --profile "$profile" "${command_args[@]}"
