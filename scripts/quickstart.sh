#!/usr/bin/env bash
# One-command local Quickstart helper for SMSForge.
# Automatically generates an ephemeral, mode-0600 `.env` (gitignored) with fresh
# random passwords and an ES256 JWK keypair on first run, then launches Compose.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

ACTION="${1:-up}"
ENV_FILE="$ROOT/.env"
NODE_IMAGE="${NODE_IMAGE:-node:24.19.0-bookworm-slim}"

generate_env() {
  if [ -f "$ENV_FILE" ]; then
    return 0
  fi
  umask 077
  printf 'Generating fresh local quickstart secrets in %s (mode 0600)...\n' "$ENV_FILE"
  hex48() { openssl rand -hex 24; }

  local_http_port="${HTTP_PORT:-8080}"
  local_smpp_port="${SMPP_PORT:-2775}"

  # Generate a real ES256 P-256 JWK + local-only service_role admin JWT via Node
  # (365-day local convenience TTL; never use quickstart secrets in production).
  jwk_and_token=$(
    docker run --rm --network none -e "LOCAL_HTTP_PORT=${local_http_port}" "$NODE_IMAGE" node -e '
      const crypto = require("node:crypto");
      const port = process.env.LOCAL_HTTP_PORT || "8080";
      const { privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
      const jwk = { ...privateKey.export({ format: "jwk" }), alg: "ES256", kid: crypto.randomUUID(), use: "sig", key_ops: ["sign", "verify"] };
      const enc = (v) => Buffer.from(JSON.stringify(v)).toString("base64url");
      const now = Math.floor(Date.now() / 1000);
      const unsigned = `${enc({ alg: "ES256", typ: "JWT", kid: jwk.kid })}.${enc({ role: "service_role", iss: `http://localhost:${port}/auth/v1`, iat: now, exp: now + 86400 * 365 })}`;
      const token = `${unsigned}.${crypto.sign("SHA256", Buffer.from(unsigned), { key: privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url")}`;
      console.log(JSON.stringify([jwk]));
      console.log(token);
    '
  )
  gotrue_jwk=$(printf '%s\n' "$jwk_and_token" | sed -n '1p')
  gotrue_admin_token=$(printf '%s\n' "$jwk_and_token" | sed -n '2p')

  cat >"$ENV_FILE" <<EOF
APP_ENV=local
DEMO_SEED=true
DEPLOYMENT_ID=30000000-0000-4000-8000-000000000001
JURISDICTION_PROFILE=INTL
HTTP_PORT=${local_http_port}
SMPP_PORT=${local_smpp_port}
POSTGRES_PASSWORD=$(hex48)
REDIS_PASSWORD=$(hex48)
JWT_SECRET=$(hex48)
GOTRUE_JWT_KEYS='${gotrue_jwk}'
GOTRUE_ADMIN_TOKEN=${gotrue_admin_token}
API_SECRET=$(hex48)
OBJECT_STORE_ACCESS_KEY=$(hex48)
OBJECT_STORE_SECRET_KEY=$(hex48)
PROVIDER_CALLBACK_FIXTURE_KEY=$(hex48)
RUNTIME_CONTROL_API_PASSWORD=$(hex48)
RUNTIME_INGEST_PASSWORD=$(hex48)
RUNTIME_COMPLIANCE_PASSWORD=$(hex48)
RUNTIME_BILLING_PASSWORD=$(hex48)
RUNTIME_ROUTING_PASSWORD=$(hex48)
RUNTIME_SCHEDULER_PASSWORD=$(hex48)
RUNTIME_DLR_PASSWORD=$(hex48)
RUNTIME_ARCHIVE_PASSWORD=$(hex48)
RUNTIME_AUDIT_WRITER_PASSWORD=$(hex48)
RUNTIME_MEDIA_GATEWAY_PASSWORD=$(hex48)
RUNTIME_MEDIA_OBJECT_GATEWAY_PASSWORD=$(hex48)
RUNTIME_STANDBY_READINESS_PASSWORD=$(hex48)
EOF
  chmod 600 "$ENV_FILE"
}

case "$ACTION" in
  up)
    generate_env
    # Read effective HTTP_PORT/SMPP_PORT from .env if not overridden in environment
    effective_http_port="${HTTP_PORT:-$(awk -F= '/^HTTP_PORT=/{print $2; exit}' "$ENV_FILE" 2>/dev/null || echo 8080)}"
    effective_smpp_port="${SMPP_PORT:-$(awk -F= '/^SMPP_PORT=/{print $2; exit}' "$ENV_FILE" 2>/dev/null || echo 2775)}"
    docker compose --profile cli build smsforge-cli
    docker compose up -d --build --wait
    printf '\nSMSForge Quickstart is ready:\n'
    printf '  Web Console & API : http://localhost:%s\n' "${effective_http_port:-8080}"
    printf '  SMPP v3.4 Server  : localhost:%s\n' "${effective_smpp_port:-2775}"
    printf '\nCreate your initial platform administrator:\n'
    printf '  docker compose run --rm smsforge-cli bootstrap-admin --email admin@example.com --generate-password\n'
    ;;
  down)
    docker compose down --remove-orphans
    ;;
  reset)
    docker compose down -v --remove-orphans
    rm -f "$ENV_FILE"
    printf 'SMSForge local quickstart volumes and .env removed.\n'
    ;;
  status)
    docker compose ps
    ;;
  logs)
    shift || true
    docker compose logs -f "$@"
    ;;
  *)
    printf 'Usage: %s {up|down|status|logs|reset}\n' "$0" >&2
    exit 2
    ;;
esac
