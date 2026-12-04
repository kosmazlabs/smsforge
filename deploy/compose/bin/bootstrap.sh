#!/bin/sh

set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$SCRIPT_DIR/lib.sh"

profile=${1:-${PROFILE:-core}}
require_profile "$profile"
require_command openssl
require_command awk
require_command docker
"$SCRIPT_DIR/guard-docker-local.sh"

local_deployment_id=30000000-0000-4000-8000-000000000001

umask 077
mkdir -p "$LOCAL_DIR"
chmod 700 "$LOCAL_DIR"
credential_file=$LOCAL_DIR/demo-credentials.env
seed_material_dir=$LOCAL_DIR/seed-material
local_webhook_secret_dir=$LOCAL_DIR/webhook-secrets
local_webhook_secret_name=d617983df00416e1361e3330774db064248b1876ac72456a55ba8139642f0566.secret
local_webhook_secret_file=$local_webhook_secret_dir/$local_webhook_secret_name
local_host_uid=$(id -u)
local_host_gid=$(id -g)
[ "$local_host_uid" -ne 0 ] || die "local Compose bootstrap requires a non-root host user"
mkdir -p "$seed_material_dir"
chmod 700 "$seed_material_dir"
if [ ! -e "$seed_material_dir/seed-material.env" ]; then
  : >"$seed_material_dir/seed-material.env"
  chmod 600 "$seed_material_dir/seed-material.env"
fi
[ -f "$seed_material_dir/seed-material.env" ] || die "seed material target must be a regular file"
[ ! -L "$local_webhook_secret_dir" ] || die "local webhook secret directory must not be a symbolic link"
mkdir -p "$local_webhook_secret_dir"
chmod 700 "$local_webhook_secret_dir"

random_hex() {
  openssl rand -hex "$1"
}

random_base64url() {
  openssl rand -base64 "$1" | tr -d '\n=' | tr '+/' '-_'
}

valid_local_webhook_secret_file() {
  candidate=$1
  [ -f "$candidate" ] && [ ! -L "$candidate" ] || return 1
  [ "$(stat -c '%a' "$candidate" 2>/dev/null || true)" = "600" ] || return 1
  [ "$(stat -c '%u' "$candidate" 2>/dev/null || true)" = "$local_host_uid" ] || return 1
  [ "$(stat -c '%g' "$candidate" 2>/dev/null || true)" = "$local_host_gid" ] || return 1
  candidate_size=$(stat -c '%s' "$candidate" 2>/dev/null || true)
  case "$candidate_size" in
    ''|*[!0-9]*) return 1 ;;
  esac
  [ "$candidate_size" -ge 100 ] && [ "$candidate_size" -le 512 ] || return 1
  awk '
    NR == 1 { valid = ($0 == "local-message-v1") }
    NR == 2 { valid = valid && ($0 == "2026-01-01T00:00:00Z") }
    NR == 3 { valid = valid && ($0 == "2099-01-01T00:00:00Z") }
    NR == 4 {
      encoded = substr($0, 1, 43)
      valid = valid && length($0) == 44 && substr($0, 44, 1) == "=" &&
        encoded !~ /[^A-Za-z0-9+\/]/
    }
    END { exit !(NR == 4 && valid) }
  ' "$candidate" >/dev/null 2>&1
}

if [ ! -e "$local_webhook_secret_file" ]; then
  local_webhook_secret_tmp=$(mktemp "$local_webhook_secret_dir/.local-webhook.secret.tmp.XXXXXX")
  trap 'rm -f "${local_webhook_secret_tmp:-}"' EXIT HUP INT TERM
  {
    printf '%s\n' \
      'local-message-v1' \
      '2026-01-01T00:00:00Z' \
      '2099-01-01T00:00:00Z'
    openssl rand -base64 32 | tr -d '\n'
    printf '\n'
  } >"$local_webhook_secret_tmp"
  chmod 600 "$local_webhook_secret_tmp"
  valid_local_webhook_secret_file "$local_webhook_secret_tmp" || \
    die "generated local webhook secret failed structural validation"
  mv "$local_webhook_secret_tmp" "$local_webhook_secret_file"
  trap - EXIT HUP INT TERM
fi
valid_local_webhook_secret_file "$local_webhook_secret_file" || \
  die "local webhook projected secret failed structural validation"

base64url() {
  openssl base64 -A | tr -d '=' | tr '+/' '-_'
}

sign_jwt() {
  role=$1
  header=$(printf '%s' '{"alg":"HS256","typ":"JWT"}' | base64url)
  payload=$(printf '{"role":"%s","iss":"sms-platform-local","iat":1767225600,"exp":3471292800}' "$role" | base64url)
  unsigned="$header.$payload"
  signature=$(printf '%s' "$unsigned" | openssl dgst -sha256 -hmac "$jwt_secret" -binary | base64url)
  printf '%s.%s' "$unsigned" "$signature"
}

if [ ! -f "$credential_file" ]; then
  credential_tmp=$(mktemp "$LOCAL_DIR/demo-credentials.env.tmp.XXXXXX")
  trap 'rm -f "${credential_tmp:-}"' EXIT HUP INT TERM
  cat >"$credential_tmp" <<EOF
LOCAL_DEMO_PASSWORD=LocalDemo-$(random_base64url 32)!A7
LOCAL_DEMO_API_KEY=smsk_v1_$(random_base64url 9)_$(random_base64url 32)
LOCAL_DEMO_SMPP_PASSWORD=Smpp-$(random_base64url 32)!A7
EOF
  chmod 600 "$credential_tmp"
  mv "$credential_tmp" "$credential_file"
  trap - EXIT HUP INT TERM
fi
"$SCRIPT_DIR/scan-demo-credentials.sh" "$credential_file" >/dev/null

if [ ! -f "$ENV_FILE" ]; then
  jwt_secret=$(random_hex 32)
  anon_key=$(sign_jwt anon)
  service_role_key=$(sign_jwt service_role)
  postgres_password=$(random_hex 24)
  dashboard_password=$(random_base64url 32)
  secret_key_base=$(random_base64url 48)
  realtime_db_enc_key=$(random_hex 8)
  vault_enc_key=$(random_hex 16)
  pg_meta_crypto_key=$(random_base64url 32)
  logflare_public_token=$(random_base64url 32)
  logflare_private_token=$(random_base64url 32)
  s3_protocol_access=$(random_hex 16)
  s3_protocol_secret=$(random_hex 32)
  pooler_tenant=$(random_hex 12)
  api_secret=$(random_base64url 32)
  redis_password=$(random_hex 24)
  clickhouse_password=$(random_hex 24)
  object_access_key="local$(random_hex 10)"
  object_secret_key=$(random_hex 32)
  grafana_password=$(random_base64url 32)
  smtp_password=$(random_base64url 24)
  runtime_control_api_password=$(random_hex 24)
  runtime_ingest_password=$(random_hex 24)
  runtime_compliance_password=$(random_hex 24)
  runtime_billing_password=$(random_hex 24)
  runtime_routing_password=$(random_hex 24)
  runtime_scheduler_password=$(random_hex 24)
  runtime_dlr_password=$(random_hex 24)
  runtime_archive_password=$(random_hex 24)
  runtime_audit_writer_password=$(random_hex 24)
  runtime_media_gateway_password=$(random_hex 24)
  runtime_media_object_gateway_password=$(random_hex 24)
  runtime_standby_readiness_password=$(random_hex 24)
  provider_callback_fixture_key=$(random_base64url 32)

  env_tmp=$(mktemp "$LOCAL_DIR/.env.tmp.XXXXXX")
  trap 'rm -f "${env_tmp:-}" "${runtime_tmp:-}"' EXIT HUP INT TERM
  empty_value=''

  cat >"$env_tmp" <<EOF
COMPOSE_FILE=docker-compose.yml
APP_ENV=local
REAL_SEND_ENABLED=false
DEPLOYMENT_ID=$local_deployment_id
LOCAL_DEMO_CREDENTIALS_FILE=$credential_file
LOCAL_DEMO_SEED_MATERIAL_DIR=$seed_material_dir
LOCAL_WEBHOOK_SECRET_DIRECTORY=$local_webhook_secret_dir
LOCAL_HOST_UID=$local_host_uid
LOCAL_HOST_GID=$local_host_gid
SITE_ID=30000000-0000-4000-8000-000000000002
SITE_ROLE=primary
DEPLOYMENT_EPOCH_SOURCE=local-static
JURISDICTION_PROFILE=TR
PROVIDER_MODE=mock
PROVIDER_CALLBACK_FIXTURE_KEY=$provider_callback_fixture_key
IYS_MODE=fake
KEP_MODE=fake
ESIGN_MODE=fake
PAYMENT_MODE=fake
INVOICE_MODE=fake
REGISTRY_MODE=fake

POSTGRES_PASSWORD=$postgres_password
JWT_SECRET=$jwt_secret
ANON_KEY=$anon_key
SERVICE_ROLE_KEY=$service_role_key
ANON_KEY_ASYMMETRIC=
SERVICE_ROLE_KEY_ASYMMETRIC=
SUPABASE_PUBLISHABLE_KEY=
SUPABASE_SECRET_KEY=
JWT_KEYS=
JWT_JWKS=
DASHBOARD_USERNAME=localadmin
DASHBOARD_PASSWORD=$dashboard_password
SECRET_KEY_BASE=$secret_key_base
REALTIME_DB_ENC_KEY=$realtime_db_enc_key
VAULT_ENC_KEY=$vault_enc_key
PG_META_CRYPTO_KEY=$pg_meta_crypto_key
LOGFLARE_PUBLIC_ACCESS_TOKEN=$logflare_public_token
LOGFLARE_PRIVATE_ACCESS_TOKEN=$logflare_private_token
S3_PROTOCOL_ACCESS_KEY_ID=$s3_protocol_access
S3_PROTOCOL_ACCESS_KEY_SECRET=$s3_protocol_secret

SUPABASE_PUBLIC_URL=http://api.sms.localhost:8080
API_EXTERNAL_URL=http://api.sms.localhost:8080/auth/v1
SITE_URL=http://app.sms.localhost:8080
ADDITIONAL_REDIRECT_URLS=http://app.sms.localhost:8080/**
API_GW_HTTP_PORT=54321
KONG_HTTP_PORT=54321
KONG_HTTPS_PORT=54443
LOCAL_HTTP_PORT=8080
SUPABASE_HTTP_PORT=54321
SUPABASE_DB_PORT=54322
SUPABASE_POOLER_PORT=6543

POSTGRES_HOST=db
POSTGRES_DB=postgres
POSTGRES_PORT=5432
POOLER_PROXY_PORT_TRANSACTION=6543
POOLER_DEFAULT_POOL_SIZE=20
POOLER_MAX_CLIENT_CONN=100
POOLER_TENANT_ID=$pooler_tenant
POOLER_DB_POOL_SIZE=5

STUDIO_DEFAULT_ORGANIZATION=SMS Local
STUDIO_DEFAULT_PROJECT=SMS Platform
OPENAI_API_KEY=$empty_value
JWT_EXPIRY=3600
DISABLE_SIGNUP=false
ENABLE_EMAIL_SIGNUP=true
ENABLE_EMAIL_AUTOCONFIRM=true
ENABLE_ANONYMOUS_USERS=false
ENABLE_PHONE_SIGNUP=false
ENABLE_PHONE_AUTOCONFIRM=false
MAILER_URLPATHS_CONFIRMATION=/auth/v1/verify
MAILER_URLPATHS_INVITE=/auth/v1/verify
MAILER_URLPATHS_RECOVERY=/auth/v1/verify
MAILER_URLPATHS_EMAIL_CHANGE=/auth/v1/verify
SMTP_ADMIN_EMAIL=admin@sms.localhost
SMTP_HOST=mailpit
SMTP_PORT=1025
SMTP_USER=local-smtp
SMTP_PASS=$smtp_password
SMTP_SENDER_NAME=SMS Local

FUNCTIONS_VERIFY_JWT=true
GLOBAL_S3_BUCKET=sms-local
REGION=local
MINIO_ROOT_USER=$object_access_key
MINIO_ROOT_PASSWORD=$object_secret_key
OBJECT_STORE_ACCESS_KEY=$object_access_key
OBJECT_STORE_SECRET_KEY=$object_secret_key
STORAGE_TENANT_ID=sms-local
PGRST_DB_SCHEMAS=api,graphql_public
PGRST_DB_MAX_ROWS=1000
PGRST_DB_EXTRA_SEARCH_PATH=public
IMGPROXY_AUTO_WEBP=true

API_SECRET=$api_secret
REDIS_PASSWORD=$redis_password
CLICKHOUSE_PASSWORD=$clickhouse_password
GRAFANA_ADMIN_PASSWORD=$grafana_password
OTEL_EXPORTER_OTLP_ENDPOINT=

RUNTIME_CONTROL_API_PASSWORD=$runtime_control_api_password
RUNTIME_INGEST_PASSWORD=$runtime_ingest_password
RUNTIME_COMPLIANCE_PASSWORD=$runtime_compliance_password
RUNTIME_BILLING_PASSWORD=$runtime_billing_password
RUNTIME_ROUTING_PASSWORD=$runtime_routing_password
RUNTIME_SCHEDULER_PASSWORD=$runtime_scheduler_password
RUNTIME_DLR_PASSWORD=$runtime_dlr_password
RUNTIME_ARCHIVE_PASSWORD=$runtime_archive_password
RUNTIME_AUDIT_WRITER_PASSWORD=$runtime_audit_writer_password
RUNTIME_MEDIA_GATEWAY_PASSWORD=$runtime_media_gateway_password
RUNTIME_MEDIA_OBJECT_GATEWAY_PASSWORD=$runtime_media_object_gateway_password
RUNTIME_STANDBY_READINESS_PASSWORD=$runtime_standby_readiness_password

APP_IMAGE_PREFIX=sms-platform-local
APP_IMAGE_TAG=dev
APP_VERSION=dev
APP_COMMIT=unknown
APP_BUILD_TIME=unknown
GO_IMAGE=golang:1.26.7-bookworm
NODE_IMAGE=node:24.19.0-bookworm-slim
PNPM_VERSION=11.23.0

DOCKER_SOCKET_LOCATION=/var/run/docker.sock
GOOGLE_PROJECT_ID=
GOOGLE_PROJECT_NUMBER=
PROXY_DOMAIN=sms.localhost
CERTBOT_EMAIL=
EOF

  chmod 600 "$env_tmp"
  mv "$env_tmp" "$ENV_FILE"
  trap - EXIT HUP INT TERM
else
  mode=$(stat -c '%a' "$ENV_FILE" 2>/dev/null || true)
  [ "$mode" = "600" ] || die "existing local environment must have mode 0600"
fi

# Upgrade an existing local environment without rotating any existing secret.
# Missing role passwords are appended once; an empty/malformed existing value
# fails closed and requires an explicit operator decision.
upgrade_tmp=$(mktemp "$LOCAL_DIR/.env.upgrade.XXXXXX")
trap 'if [ -n "${upgrade_tmp:-}" ]; then rm -f "$upgrade_tmp" "$upgrade_tmp.rewritten"; fi' EXIT HUP INT TERM
cp "$ENV_FILE" "$upgrade_tmp"
upgrade_changed=0

if deployment_id=$(env_value DEPLOYMENT_ID "$upgrade_tmp" 2>/dev/null); then
  case "$deployment_id" in
    "$local_deployment_id") ;;
    sms-local-development)
      awk -v replacement="DEPLOYMENT_ID=$local_deployment_id" '
        index($0, "DEPLOYMENT_ID=") == 1 { print replacement; next }
        { print }
      ' "$upgrade_tmp" >"$upgrade_tmp.rewritten"
      mv "$upgrade_tmp.rewritten" "$upgrade_tmp"
      upgrade_changed=1
      ;;
    *) die "DEPLOYMENT_ID must equal the seeded local deployment UUID" ;;
  esac
else
  printf 'DEPLOYMENT_ID=%s\n' "$local_deployment_id" >>"$upgrade_tmp"
  upgrade_changed=1
fi

local_site_id=30000000-0000-4000-8000-000000000002
if site_id=$(env_value SITE_ID "$upgrade_tmp" 2>/dev/null); then
  case "$site_id" in
    "$local_site_id") ;;
    local-site)
      awk -v replacement="SITE_ID=$local_site_id" '
        index($0, "SITE_ID=") == 1 { print replacement; next }
        { print }
      ' "$upgrade_tmp" >"$upgrade_tmp.rewritten"
      mv "$upgrade_tmp.rewritten" "$upgrade_tmp"
      upgrade_changed=1
      ;;
    *) die "SITE_ID must equal the guarded local site UUID" ;;
  esac
else
  printf 'SITE_ID=%s\n' "$local_site_id" >>"$upgrade_tmp"
  upgrade_changed=1
fi

ensure_runtime_secret() {
  runtime_key=$1
  if runtime_value=$(env_value "$runtime_key" "$upgrade_tmp" 2>/dev/null); then
    case "$runtime_value" in
      *[!0-9a-f]*|'') die "$runtime_key must be exactly 48 lowercase hexadecimal characters" ;;
    esac
    [ "${#runtime_value}" -eq 48 ] || \
      die "$runtime_key must be exactly 48 lowercase hexadecimal characters"
    return
  fi

  printf '%s=%s\n' "$runtime_key" "$(random_hex 24)" >>"$upgrade_tmp"
  upgrade_changed=1
}

ensure_runtime_secret RUNTIME_CONTROL_API_PASSWORD
ensure_runtime_secret RUNTIME_INGEST_PASSWORD
ensure_runtime_secret RUNTIME_COMPLIANCE_PASSWORD
ensure_runtime_secret RUNTIME_BILLING_PASSWORD
ensure_runtime_secret RUNTIME_ROUTING_PASSWORD
ensure_runtime_secret RUNTIME_SCHEDULER_PASSWORD
ensure_runtime_secret RUNTIME_DLR_PASSWORD
ensure_runtime_secret RUNTIME_ARCHIVE_PASSWORD
ensure_runtime_secret RUNTIME_AUDIT_WRITER_PASSWORD
ensure_runtime_secret RUNTIME_MEDIA_GATEWAY_PASSWORD
ensure_runtime_secret RUNTIME_MEDIA_OBJECT_GATEWAY_PASSWORD
ensure_runtime_secret RUNTIME_STANDBY_READINESS_PASSWORD

ensure_callback_fixture_key() {
  if fixture=$(env_value PROVIDER_CALLBACK_FIXTURE_KEY "$upgrade_tmp" 2>/dev/null); then
    case "$fixture" in
      *[!abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-]*|'')
        die "PROVIDER_CALLBACK_FIXTURE_KEY must be exactly 43 base64url characters"
        ;;
    esac
    [ "${#fixture}" -eq 43 ] || \
      die "PROVIDER_CALLBACK_FIXTURE_KEY must be exactly 43 base64url characters"
    return
  fi
  printf 'PROVIDER_CALLBACK_FIXTURE_KEY=%s\n' "$(random_base64url 32)" >>"$upgrade_tmp"
  upgrade_changed=1
}

ensure_callback_fixture_key

ensure_local_setting() {
  setting_key=$1
  expected_value=$2
  if setting_value=$(env_value "$setting_key" "$upgrade_tmp" 2>/dev/null); then
    [ "$setting_value" = "$expected_value" ] || \
      die "$setting_key does not match the guarded local bootstrap value"
    return
  fi
  printf '%s=%s\n' "$setting_key" "$expected_value" >>"$upgrade_tmp"
  upgrade_changed=1
}

ensure_local_setting LOCAL_DEMO_CREDENTIALS_FILE "$credential_file"
ensure_local_setting LOCAL_DEMO_SEED_MATERIAL_DIR "$seed_material_dir"
ensure_local_setting LOCAL_WEBHOOK_SECRET_DIRECTORY "$local_webhook_secret_dir"
ensure_local_setting LOCAL_HOST_UID "$local_host_uid"
ensure_local_setting LOCAL_HOST_GID "$local_host_gid"

if [ "$upgrade_changed" -eq 1 ]; then
  chmod 600 "$upgrade_tmp"
  mv "$upgrade_tmp" "$ENV_FILE"
else
  rm -f "$upgrade_tmp"
fi
trap - EXIT HUP INT TERM

"$SCRIPT_DIR/ensure-auth-keys.sh" "$profile"
publishable_key=$(env_value SUPABASE_PUBLISHABLE_KEY)
runtime_tmp=$(mktemp "$LOCAL_DIR/runtime-config.json.tmp.XXXXXX")
trap 'rm -f "${runtime_tmp:-}"' EXIT HUP INT TERM
cat >"$runtime_tmp" <<EOF
{
  "environment": "local",
  "apiBaseUrl": "http://app.sms.localhost:8080",
  "supabaseUrl": "http://app.sms.localhost:8080",
  "supabasePublishableKey": "$publishable_key"
}
EOF
chmod 644 "$runtime_tmp"
mv "$runtime_tmp" "$LOCAL_DIR/runtime-config.json"
trap - EXIT HUP INT TERM

"$SCRIPT_DIR/scan-default-secrets.sh" "$ENV_FILE"
"$SCRIPT_DIR/scan-demo-credentials.sh" "$credential_file" >/dev/null
"$SCRIPT_DIR/guard-local.sh"
"$SCRIPT_DIR/compose.sh" "$profile" config --quiet

note "local Compose configuration is ready for profile: $profile"
