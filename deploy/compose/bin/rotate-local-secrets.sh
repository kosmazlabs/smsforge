#!/bin/sh

set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$SCRIPT_DIR/lib.sh"

profile=${PROFILE:-core}
require_profile "$profile"
[ "${CONFIRM:-}" = "rotate-local-only" ] || \
  die "secret rotation requires CONFIRM=rotate-local-only"

require_command sha256sum
require_command mktemp
[ -f "$ENV_FILE" ] || die "local environment is missing; run bin/bootstrap.sh first"

# Prove this is the guarded fake/local deployment before removing any data.
"$SCRIPT_DIR/guard-local.sh"

old_env_hash=$(sha256sum "$ENV_FILE" | awk '{print $1}')
runtime_file=$LOCAL_DIR/runtime-config.json
credential_file=$LOCAL_DIR/demo-credentials.env
seed_material_dir=$LOCAL_DIR/seed-material
local_webhook_secret_dir=$LOCAL_DIR/webhook-secrets
local_webhook_secret_name=d617983df00416e1361e3330774db064248b1876ac72456a55ba8139642f0566.secret
local_webhook_secret_file=$local_webhook_secret_dir/$local_webhook_secret_name
[ -f "$credential_file" ] || die "local demo credential file is missing"
[ -f "$local_webhook_secret_file" ] && [ ! -L "$local_webhook_secret_file" ] || \
  die "local webhook projected secret is missing or unsafe"
old_credential_hash=$(sha256sum "$credential_file" | awk '{print $1}')
old_webhook_secret_hash=$(sha256sum "$local_webhook_secret_file" | awk '{print $1}')
quarantine_dir=
rotation_complete=false

restore_on_failure() {
  [ "$rotation_complete" = true ] && return 0
  [ -n "$quarantine_dir" ] || return 0

  # A failed bootstrap may have produced a partial replacement. Remove only
  # the explicitly scoped generated files, then restore the originals.
  rm -f "$ENV_FILE" "$runtime_file" "$credential_file" \
    "$seed_material_dir/seed-material.env" "$local_webhook_secret_file"
  rmdir "$seed_material_dir" 2>/dev/null || true
  rmdir "$local_webhook_secret_dir" 2>/dev/null || true
  if [ -f "$quarantine_dir/.env" ]; then
    mv "$quarantine_dir/.env" "$ENV_FILE"
  fi
  if [ -f "$quarantine_dir/runtime-config.json" ]; then
    mv "$quarantine_dir/runtime-config.json" "$runtime_file"
  fi
  if [ -f "$quarantine_dir/demo-credentials.env" ]; then
    mv "$quarantine_dir/demo-credentials.env" "$credential_file"
  fi
  if [ -d "$quarantine_dir/seed-material" ]; then
    mv "$quarantine_dir/seed-material" "$seed_material_dir"
  fi
  if [ -d "$quarantine_dir/webhook-secrets" ]; then
    mv "$quarantine_dir/webhook-secrets" "$local_webhook_secret_dir"
  fi
  rmdir "$quarantine_dir" 2>/dev/null || true
}
trap restore_on_failure EXIT HUP INT TERM

# The Compose project name and local-only guard are fixed by compose.sh. This
# removes only volumes belonging to this local project; no host path is used.
"$SCRIPT_DIR/compose.sh" "$profile" down --volumes --remove-orphans

quarantine_dir=$(mktemp -d "$LOCAL_DIR/.secret-rotation.XXXXXX")
chmod 700 "$quarantine_dir"
mv "$ENV_FILE" "$quarantine_dir/.env"
if [ -f "$runtime_file" ]; then
  mv "$runtime_file" "$quarantine_dir/runtime-config.json"
fi
if [ -f "$credential_file" ]; then
  mv "$credential_file" "$quarantine_dir/demo-credentials.env"
fi
if [ -d "$seed_material_dir" ]; then
  mv "$seed_material_dir" "$quarantine_dir/seed-material"
fi
if [ -d "$local_webhook_secret_dir" ]; then
  mv "$local_webhook_secret_dir" "$quarantine_dir/webhook-secrets"
fi

"$SCRIPT_DIR/bootstrap.sh" "$profile"
[ -f "$ENV_FILE" ] || die "secret rotation did not produce a replacement environment"
[ "$(stat -c '%a' "$ENV_FILE" 2>/dev/null || true)" = "600" ] || \
  die "replacement local environment must have mode 0600"
"$SCRIPT_DIR/guard-local.sh"
new_env_hash=$(sha256sum "$ENV_FILE" | awk '{print $1}')
[ "$new_env_hash" != "$old_env_hash" ] || die "secret rotation produced identical material"
new_credential_hash=$(sha256sum "$credential_file" | awk '{print $1}')
[ "$new_credential_hash" != "$old_credential_hash" ] || \
  die "secret rotation produced identical demo credential material"
new_webhook_secret_hash=$(sha256sum "$local_webhook_secret_file" | awk '{print $1}')
[ "$new_webhook_secret_hash" != "$old_webhook_secret_hash" ] || \
  die "secret rotation produced identical webhook signing material"

# New material is complete and validated. The quarantined compromised copy is
# now invalidated by the volume reset and can be removed from local storage.
rm -f "$quarantine_dir/.env" "$quarantine_dir/runtime-config.json" \
  "$quarantine_dir/demo-credentials.env" \
  "$quarantine_dir/seed-material/seed-material.env" \
  "$quarantine_dir/webhook-secrets/$local_webhook_secret_name"
rmdir "$quarantine_dir/seed-material" 2>/dev/null || true
rmdir "$quarantine_dir/webhook-secrets" 2>/dev/null || true
rmdir "$quarantine_dir"
rotation_complete=true
trap - EXIT HUP INT TERM

note "local volumes were reset and all generated local secrets were rotated"
