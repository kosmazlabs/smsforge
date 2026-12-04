#!/bin/sh

set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$SCRIPT_DIR/lib.sh"

require_command openssl

scan_file=${1:-$ENV_FILE}
[ -f "$scan_file" ] || die "secret scan target does not exist"

required_keys='POSTGRES_PASSWORD JWT_SECRET ANON_KEY SERVICE_ROLE_KEY SUPABASE_PUBLISHABLE_KEY SUPABASE_SECRET_KEY ANON_KEY_ASYMMETRIC SERVICE_ROLE_KEY_ASYMMETRIC JWT_KEYS JWT_JWKS DASHBOARD_PASSWORD SECRET_KEY_BASE REALTIME_DB_ENC_KEY VAULT_ENC_KEY PG_META_CRYPTO_KEY S3_PROTOCOL_ACCESS_KEY_ID S3_PROTOCOL_ACCESS_KEY_SECRET API_SECRET REDIS_PASSWORD CLICKHOUSE_PASSWORD OBJECT_STORE_ACCESS_KEY OBJECT_STORE_SECRET_KEY GRAFANA_ADMIN_PASSWORD RUNTIME_CONTROL_API_PASSWORD RUNTIME_INGEST_PASSWORD RUNTIME_COMPLIANCE_PASSWORD RUNTIME_BILLING_PASSWORD RUNTIME_ROUTING_PASSWORD RUNTIME_SCHEDULER_PASSWORD RUNTIME_DLR_PASSWORD RUNTIME_ARCHIVE_PASSWORD RUNTIME_AUDIT_WRITER_PASSWORD RUNTIME_MEDIA_GATEWAY_PASSWORD RUNTIME_MEDIA_OBJECT_GATEWAY_PASSWORD RUNTIME_STANDBY_READINESS_PASSWORD'

failed=0
for key in $required_keys; do
  if ! value=$(env_value "$key" "$scan_file") || [ -z "$value" ]; then
    note "unsafe local environment: $key is missing or empty"
    failed=1
  fi
done

for marker in \
  'your-super-secret' \
  'supabase-demo' \
  'this_password_is_insecure' \
  'secret1234' \
  'change-me' \
  '<generated-' \
  'sk-proj-xxxxxxxx' \
  'your-tenant-id' \
  'fake_mail_password'; do
  if grep -F -i "$marker" "$scan_file" >/dev/null 2>&1; then
    note "unsafe local environment: a known placeholder/default marker was detected"
    failed=1
  fi
done

if grep -E '^REAL_SEND_ENABLED=(true|1|yes)$' "$scan_file" >/dev/null 2>&1; then
  note "unsafe local environment: real sending is enabled"
  failed=1
fi

jwt_secret=$(env_value JWT_SECRET "$scan_file" 2>/dev/null || true)
postgres_password=$(env_value POSTGRES_PASSWORD "$scan_file" 2>/dev/null || true)
object_secret=$(env_value OBJECT_STORE_SECRET_KEY "$scan_file" 2>/dev/null || true)
[ "${#jwt_secret}" -ge 32 ] || { note "unsafe local environment: JWT_SECRET is too short"; failed=1; }
[ "${#postgres_password}" -ge 24 ] || { note "unsafe local environment: POSTGRES_PASSWORD is too short"; failed=1; }
[ "${#object_secret}" -ge 24 ] || { note "unsafe local environment: OBJECT_STORE_SECRET_KEY is too short"; failed=1; }

for key in RUNTIME_CONTROL_API_PASSWORD RUNTIME_INGEST_PASSWORD \
  RUNTIME_COMPLIANCE_PASSWORD RUNTIME_BILLING_PASSWORD \
  RUNTIME_ROUTING_PASSWORD RUNTIME_SCHEDULER_PASSWORD RUNTIME_DLR_PASSWORD RUNTIME_ARCHIVE_PASSWORD \
  RUNTIME_AUDIT_WRITER_PASSWORD RUNTIME_MEDIA_GATEWAY_PASSWORD \
  RUNTIME_MEDIA_OBJECT_GATEWAY_PASSWORD RUNTIME_STANDBY_READINESS_PASSWORD; do
  value=$(env_value "$key" "$scan_file" 2>/dev/null || true)
  case "$value" in
    *[!0-9a-f]*|'')
      note "unsafe local environment: $key must be 48 lowercase hexadecimal characters"
      failed=1
      ;;
  esac
  [ "${#value}" -eq 48 ] || {
    note "unsafe local environment: $key must be 48 lowercase hexadecimal characters"
    failed=1
  }
done

mode=$(stat -c '%a' "$scan_file" 2>/dev/null || true)
[ "$mode" = "600" ] || { note "unsafe local environment: secret file mode must be 0600"; failed=1; }

credential_file=$(env_value LOCAL_DEMO_CREDENTIALS_FILE "$scan_file" 2>/dev/null || true)
seed_material_dir=$(env_value LOCAL_DEMO_SEED_MATERIAL_DIR "$scan_file" 2>/dev/null || true)
local_webhook_secret_dir=$(env_value LOCAL_WEBHOOK_SECRET_DIRECTORY "$scan_file" 2>/dev/null || true)
host_uid=$(env_value LOCAL_HOST_UID "$scan_file" 2>/dev/null || true)
host_gid=$(env_value LOCAL_HOST_GID "$scan_file" 2>/dev/null || true)
[ "$credential_file" = "$LOCAL_DIR/demo-credentials.env" ] || {
  note "unsafe local environment: demo credential path escaped the guarded local directory"
  failed=1
}
[ "$seed_material_dir" = "$LOCAL_DIR/seed-material" ] || {
  note "unsafe local environment: seed material path escaped the guarded local directory"
  failed=1
}
[ "$local_webhook_secret_dir" = "$LOCAL_DIR/webhook-secrets" ] || {
  note "unsafe local environment: webhook secret path escaped the guarded local directory"
  failed=1
}
case "$host_uid" in
  ''|*[!0-9]*) note "unsafe local environment: host uid mapping is malformed"; failed=1 ;;
  0) note "unsafe local environment: host uid mapping must be non-root"; failed=1 ;;
esac
case "$host_gid" in
  ''|*[!0-9]*) note "unsafe local environment: host gid mapping is malformed"; failed=1 ;;
  0) note "unsafe local environment: host gid mapping must be non-root"; failed=1 ;;
esac
[ -d "$seed_material_dir" ] && [ "$(stat -c '%a' "$seed_material_dir" 2>/dev/null || true)" = "700" ] || {
  note "unsafe local environment: seed material directory must have mode 0700"
  failed=1
}
[ "$(stat -c '%u' "$seed_material_dir" 2>/dev/null || true)" = "$host_uid" ] || {
  note "unsafe local environment: seed material directory owner does not match LOCAL_HOST_UID"
  failed=1
}
seed_material_file=$seed_material_dir/seed-material.env
[ -f "$seed_material_file" ] && [ "$(stat -c '%a' "$seed_material_file" 2>/dev/null || true)" = "600" ] || {
  note "unsafe local environment: seed material file must be a regular 0600 file"
  failed=1
}
[ "$(stat -c '%u' "$seed_material_file" 2>/dev/null || true)" = "$host_uid" ] || {
  note "unsafe local environment: seed material file owner does not match LOCAL_HOST_UID"
  failed=1
}

[ -d "$local_webhook_secret_dir" ] && [ ! -L "$local_webhook_secret_dir" ] \
  && [ "$(stat -c '%a' "$local_webhook_secret_dir" 2>/dev/null || true)" = "700" ] || {
  note "unsafe local environment: webhook secret directory must be a non-symlink 0700 directory"
  failed=1
}
[ "$(stat -c '%u' "$local_webhook_secret_dir" 2>/dev/null || true)" = "$host_uid" ] \
  && [ "$(stat -c '%g' "$local_webhook_secret_dir" 2>/dev/null || true)" = "$host_gid" ] || {
  note "unsafe local environment: webhook secret directory owner does not match the host mapping"
  failed=1
}
local_webhook_secret_name=d617983df00416e1361e3330774db064248b1876ac72456a55ba8139642f0566.secret
local_webhook_secret_file=$local_webhook_secret_dir/$local_webhook_secret_name
[ -f "$local_webhook_secret_file" ] && [ ! -L "$local_webhook_secret_file" ] \
  && [ "$(stat -c '%a' "$local_webhook_secret_file" 2>/dev/null || true)" = "600" ] || {
  note "unsafe local environment: webhook projected secret must be a regular non-symlink 0600 file"
  failed=1
}
[ "$(stat -c '%u' "$local_webhook_secret_file" 2>/dev/null || true)" = "$host_uid" ] \
  && [ "$(stat -c '%g' "$local_webhook_secret_file" 2>/dev/null || true)" = "$host_gid" ] || {
  note "unsafe local environment: webhook projected secret owner does not match the host mapping"
  failed=1
}
webhook_secret_size=$(stat -c '%s' "$local_webhook_secret_file" 2>/dev/null || true)
case "$webhook_secret_size" in
  ''|*[!0-9]*)
    note "unsafe local environment: webhook projected secret size is malformed"
    failed=1
    ;;
  *)
    [ "$webhook_secret_size" -ge 100 ] && [ "$webhook_secret_size" -le 512 ] || {
      note "unsafe local environment: webhook projected secret size does not match local policy"
      failed=1
    }
    ;;
esac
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
' "$local_webhook_secret_file" >/dev/null 2>&1 || {
  note "unsafe local environment: webhook projected secret metadata is malformed"
  failed=1
}
webhook_decoded_bytes=$(awk 'NR == 4 { print; exit }' "$local_webhook_secret_file" 2>/dev/null \
  | openssl base64 -d -A 2>/dev/null | wc -c | tr -d '[:space:]')
[ "$webhook_decoded_bytes" = "32" ] || {
  note "unsafe local environment: webhook projected key cannot be decoded"
  failed=1
}
unexpected_webhook_entry=$(find "$local_webhook_secret_dir" -mindepth 1 -maxdepth 1 \
  ! -name "$local_webhook_secret_name" -print -quit 2>/dev/null || true)
[ -z "$unexpected_webhook_entry" ] || {
  note "unsafe local environment: webhook secret directory contains an unexpected entry"
  failed=1
}

[ "$failed" -eq 0 ] || die "local secret scan failed (values were not printed)"
