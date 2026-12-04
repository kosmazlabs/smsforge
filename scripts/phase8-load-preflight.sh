#!/bin/sh

set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
PROJECT_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd -P)
COMPOSE_BIN_DIR=$PROJECT_ROOT/deploy/compose/bin
. "$COMPOSE_BIN_DIR/lib.sh"

require_command curl
require_command docker
require_command jq

[ -f "$ENV_FILE" ] || die "local environment is missing; run make prepare-local first"
"$COMPOSE_BIN_DIR/scan-default-secrets.sh" "$ENV_FILE" >/dev/null
credential_file=$(env_value LOCAL_DEMO_CREDENTIALS_FILE)
"$COMPOSE_BIN_DIR/scan-demo-credentials.sh" "$credential_file" >/dev/null

temporary_dir=$(mktemp -d /tmp/sms-phase8-preflight.XXXXXX)
case "$temporary_dir" in
  /tmp/sms-phase8-preflight.*) ;;
  *) die "temporary credential directory escaped the guarded prefix" ;;
esac
chmod 700 "$temporary_dir"
umask 077
login_body_file=$temporary_dir/login.json
login_response_file=$temporary_dir/login-response.json
bearer_file=$temporary_dir/bearer

cleanup() {
  for sensitive_file in "$login_body_file" "$login_response_file" "$bearer_file"; do
    if [ -f "$sensitive_file" ]; then
      : > "$sensitive_file"
      rm -f "$sensitive_file"
    fi
  done
  rmdir "$temporary_dir" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

credential_value() {
  key=$1
  count=$(awk -v wanted="$key" 'index($0, wanted "=") == 1 { count++ } END { print count + 0 }' "$credential_file")
  [ "$count" -eq 1 ] || die "local demo credential file is malformed"
  env_value "$key" "$credential_file"
}

# The password travels only over this pipe and the guarded 0600 request file;
# it is never a process argument, environment variable, log or evidence field.
credential_value LOCAL_DEMO_PASSWORD | jq -Rsc \
  '{email:"owner@tenant-a.sms.example.invalid",password:rtrimstr("\n")}' > "$login_body_file"

publishable_key=$(env_value SUPABASE_PUBLISHABLE_KEY)
curl -fsS --connect-timeout 5 --max-time 15 \
  'http://api.sms.localhost:8080/auth/v1/token?grant_type=password' \
  -H "apikey: $publishable_key" -H 'Content-Type: application/json' \
  --data-binary "@$login_body_file" > "$login_response_file" || \
  die "local password login failed; ensure the core stack is healthy"
publishable_key=
unset publishable_key

jq -er '.access_token | select(type == "string" and length > 100)' \
  "$login_response_file" > "$bearer_file" || die "local password login returned no access token"
chmod 600 "$bearer_file"

go_image=${GO_IMAGE:-golang:1.26.7-bookworm}
docker run --rm --network host --read-only --user "$(id -u):$(id -g)" \
  --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 2048 \
  --tmpfs /tmp:rw,noexec,nosuid,size=512m \
  -e GOCACHE=/tmp/go-build -e GOFLAGS=-mod=vendor -e GOTOOLCHAIN=local \
  -v "$PROJECT_ROOT:/workspace:ro" -v "$temporary_dir:/run/sms-phase8:ro" \
  -w /workspace "$go_image" \
  go run ./cmd/phase8-load-driver \
    --profile preflight \
    --credential-file /run/sms-phase8/bearer
