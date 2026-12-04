#!/bin/sh

set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$SCRIPT_DIR/lib.sh"

for auth_binding in \
  'GOTRUE_JWT_KEYS: ${JWT_KEYS}' \
  'PGRST_JWT_SECRET: ${JWT_JWKS}' \
  'API_JWT_JWKS: ${JWT_JWKS}' \
  'JWT_JWKS: ${JWT_JWKS}'; do
  grep -F "$auth_binding" "$COMPOSE_DIR/compose.yaml" >/dev/null || \
    die "required asymmetric Supabase binding is missing: $auth_binding"
done

common_app_env=$(sed -n '/^x-app-environment:/,/^x-app-base:/p' "$COMPOSE_DIR/compose.yaml")
if printf '%s\n' "$common_app_env" | grep -E 'JWT_SECRET:|SUPABASE_SERVICE_ROLE_KEY:' >/dev/null; then
  die "legacy JWT or service-role secret leaked into the common application environment"
fi

for auth_script in auth-keys.js validate-auth-keys.js ensure-auth-keys.sh smoke-es256.sh; do
  [ -x "$SCRIPT_DIR/$auth_script" ] || die "required executable auth helper is missing: $auth_script"
done

note "local asymmetric Auth bindings and app secret scope passed static validation"
