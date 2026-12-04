#!/bin/sh

set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$SCRIPT_DIR/lib.sh"

[ -f "$ENV_FILE" ] || die "local environment is missing; run bin/bootstrap.sh"

app_env=$(env_value APP_ENV) || die "APP_ENV is missing"
case "$app_env" in
  local|ci) ;;
  *) die "this manifest is local-only; APP_ENV must be local or ci" ;;
esac

[ "$(env_value REAL_SEND_ENABLED)" = "false" ] || die "REAL_SEND_ENABLED must be false"
[ "$(env_value SITE_ROLE)" = "primary" ] || die "local SITE_ROLE must be primary"
[ "$(env_value DEPLOYMENT_EPOCH_SOURCE)" = "local-static" ] || die "local fencing source was changed"

[ "$(env_value PROVIDER_MODE)" = "mock" ] || die "local PROVIDER_MODE must remain mock"
provider_callback_fixture_key=$(env_value PROVIDER_CALLBACK_FIXTURE_KEY) || \
  die "PROVIDER_CALLBACK_FIXTURE_KEY is missing"
case "$provider_callback_fixture_key" in
  *[!abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-]*|'')
    die "PROVIDER_CALLBACK_FIXTURE_KEY must be exactly 43 base64url characters"
    ;;
esac
[ "${#provider_callback_fixture_key}" -eq 43 ] || \
  die "PROVIDER_CALLBACK_FIXTURE_KEY must be exactly 43 base64url characters"
provider_callback_fixture_key=
unset provider_callback_fixture_key
for key in IYS_MODE KEP_MODE ESIGN_MODE PAYMENT_MODE INVOICE_MODE REGISTRY_MODE; do
  [ "$(env_value "$key")" = "fake" ] || die "$key must remain fake in local Compose"
done

case "$ENV_FILE" in
  "$LOCAL_DIR"/*|/tmp/*) ;;
  *) die "refusing an environment file outside the configured local directory or /tmp" ;;
esac

"$SCRIPT_DIR/guard-docker-local.sh"
