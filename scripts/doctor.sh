#!/usr/bin/env bash
set -euo pipefail

failed=0

require() {
  if command -v "$1" >/dev/null 2>&1; then
    printf 'ok   %-18s %s\n' "$1" "$(command -v "$1")"
  else
    printf 'fail %-18s missing\n' "$1"
    failed=1
  fi
}

printf 'SMS platform environment doctor\n'
printf 'architecture          %s\n' "$(uname -m)"
printf 'kernel                %s\n' "$(uname -sr)"

case "$(uname -m)" in
  x86_64|aarch64) ;;
  *)
    printf 'fail architecture       only linux/amd64 and linux/arm64 are supported\n'
    failed=1
    ;;
esac

require docker
require git
require make
require openssl
require curl
require jq
require python3

if docker compose version >/dev/null 2>&1; then
  printf 'ok   %-18s %s\n' 'docker compose' "$(docker compose version --short)"
else
  printf 'fail %-18s unavailable\n' 'docker compose'
  failed=1
fi

if deploy/compose/bin/guard-docker-local.sh; then
  printf 'ok   %-18s Unix endpoint policy, Server Engine 28.0.0+\n' 'docker daemon'
else
  printf 'fail %-18s must pass Unix endpoint policy with Server Engine 28.0.0+\n' 'docker daemon'
  failed=1
fi

if python3 -c 'import yaml' >/dev/null 2>&1; then
  printf 'ok   %-18s available\n' 'python yaml'
else
  printf 'fail %-18s install PyYAML for contract/config lint\n' 'python yaml'
  failed=1
fi

free_gb="$(df -Pk . | awk 'NR==2 {print int($4/1024/1024)}')"
printf 'disk free             %s GB\n' "$free_gb"
if [ "$free_gb" -lt 20 ]; then
  printf 'fail disk               at least 20 GB free is required\n'
  failed=1
fi

local_env='deploy/compose/.local/.env'
configured_port() {
  name=$1
  fallback=$2
  value=
  if [ -f "$local_env" ]; then
    value=$(awk -F= -v wanted="$name" '
      $1 == wanted && $2 ~ /^[0-9]+$/ { count++; selected = $2 }
      END { if (count == 1) print selected }
    ' "$local_env")
  fi
  case "$value" in
    ''|*[!0-9]*) printf '%s' "$fallback" ;;
    *) printf '%s' "$value" ;;
  esac
}

# Check only ports that the root Compose file publishes on loopback. Internal
# container ports (for example API gateway :8000, PostgreSQL :5432 and
# Redpanda :9092) must not create false host-conflict warnings.
for binding in \
  "local-http:$(configured_port LOCAL_HTTP_PORT 8080)" \
  "local-smpp:$(configured_port LOCAL_SMPP_PORT 2775)" \
  "supabase-http:$(configured_port SUPABASE_HTTP_PORT 54321)" \
  "supabase-db:$(configured_port SUPABASE_DB_PORT 54322)" \
  "supabase-pooler:$(configured_port SUPABASE_POOLER_PORT 6543)"
do
  label=${binding%%:*}
  port=${binding##*:}
  if command -v ss >/dev/null 2>&1 && ss -H -ltn "sport = :$port" 2>/dev/null | grep -q .; then
    printf 'warn %-18s port %s already in use\n' "$label" "$port"
  fi
done

if [ "$failed" -ne 0 ]; then
  printf 'doctor: failed\n'
  exit 1
fi

printf 'doctor: passed\n'
