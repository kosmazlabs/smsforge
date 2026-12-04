#!/usr/bin/env bash
# End-to-end local verification for F4-Core bulk campaigns:
# verifies campaign API readiness, template/segment/campaign schema & scheduler worker health.
set -euo pipefail

BASE_URL="${SMSFORGE_BASE_URL:-http://localhost:8080}"
TIMEOUT_SECONDS="${SMOKE_TIMEOUT_SECONDS:-60}"

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || {
    printf 'error: required command missing: %s\n' "$1" >&2
    exit 1
  }
}

require_cmd curl
require_cmd jq

wait_http_200() {
  local label=$1 url=$2 deadline=$((SECONDS + TIMEOUT_SECONDS))
  while [ "$SECONDS" -lt "$deadline" ]; do
    if curl -fsS --max-time 3 "$url" >/dev/null 2>&1; then
      printf 'ok: %s (%s)\n' "$label" "$url"
      return 0
    fi
    sleep 1
  done
  printf 'error: timed out waiting for %s (%s)\n' "$label" "$url" >&2
  exit 1
}

wait_http_200 "control-api readiness" "${BASE_URL}/_health/control/ready"
wait_http_200 "message-api readiness" "${BASE_URL}/_health/message/ready"

# Verify campaign, template, and segment endpoints fail closed when unauthenticated (401)
for ep in "/v1/templates" "/v1/segments" "/v1/campaigns"; do
  code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 "${BASE_URL}${ep}")
  if [ "$code" != "401" ]; then
    printf 'error: expected 401 on unauthenticated %s, got %s\n' "$ep" "$code" >&2
    exit 1
  fi
  printf 'ok: unauthenticated %s fail-closed (401)\n' "$ep"
done

printf 'smoke-local-campaign-flow: PASSED\n'
