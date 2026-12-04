#!/bin/sh

set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$SCRIPT_DIR/lib.sh"

profile=${1:-core}
require_profile "$profile"
require_command curl
require_command grep
umask 077

"$SCRIPT_DIR/guard-local.sh"
fixture_key=$(env_value PROVIDER_CALLBACK_FIXTURE_KEY) || die "provider callback fixture key is missing"
case "$fixture_key" in
  *[!abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-]*|'')
    die "provider callback fixture key is malformed"
    ;;
esac
[ "${#fixture_key}" -eq 43 ] || die "provider callback fixture key is malformed"

work_dir=$(mktemp -d /tmp/sms-provider-callback.XXXXXX)
case "$work_dir" in
  /tmp/sms-provider-callback.*) ;;
  *) die "refusing unsafe provider callback work directory" ;;
esac
cleanup() {
  case "$work_dir" in
    /tmp/sms-provider-callback.*) rm -rf -- "$work_dir" ;;
  esac
}
trap cleanup EXIT HUP INT TERM
chmod 700 "$work_dir"

curl_config=$work_dir/curl.conf
response=$work_dir/response.json
printf '%s\n' \
  'silent' \
  'show-error' \
  'connect-timeout = 2' \
  'max-time = 10' \
  'header = "Content-Type: application/json"' \
  "header = \"X-Provider-Fixture-Key: $fixture_key\"" \
  'header = "X-Provider-Fixture-Tenant: 40000000-0000-4000-8000-00000000000a"' \
  >"$curl_config"
chmod 600 "$curl_config"
fixture_key=
unset fixture_key

# Fixed encrypted references and an old non-future timestamp keep this replay
# fixture byte-identical across invocations. It contains no MSISDN or body.
body='{"provider_inbound_id":"local-provider-callback-e2e-v1","short_code":"TEST01","source_token":"tenant-scoped-fixture-token","encrypted_source_ref":"enc://local/provider-callback/source-v1","encrypted_body_ref":"enc://local/provider-callback/body-v1","action":"MESSAGE","received_at":"2026-01-01T00:00:00Z"}'
url=http://127.0.0.1:58084/internal/v1/provider/callbacks/inbound

invoke_callback() {
  status=$(curl --config "$curl_config" --output "$response" --write-out '%{http_code}' \
    --request POST --data-binary "$body" "$url") || die "provider callback request failed"
  [ "$status" = 200 ] || die "provider callback returned a non-success status"
}

invoke_callback
grep -E '"outcome":"(applied|replay)"' "$response" >/dev/null || \
  die "provider callback returned an invalid durable outcome"
invoke_callback
grep -F '"outcome":"replay"' "$response" >/dev/null || \
  die "provider callback replay was not idempotent"

note "provider callback smoke passed (authenticated durable replay, tenant fixed by local fixture header)"
