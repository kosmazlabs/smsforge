#!/bin/sh

set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$SCRIPT_DIR/lib.sh"

[ -f "$ENV_FILE" ] || die "local environment is missing; run bootstrap first"
credential_file=$(env_value LOCAL_DEMO_CREDENTIALS_FILE)
case "$credential_file" in
  /*) ;;
  *) die "LOCAL_DEMO_CREDENTIALS_FILE must be absolute" ;;
esac
[ "$credential_file" = "$LOCAL_DIR/demo-credentials.env" ] || \
  die "local demo credential path does not match the guarded Compose directory"
if ! "$SCRIPT_DIR/scan-demo-credentials.sh" "$credential_file" >/dev/null 2>&1; then
  die "local demo credential file failed guarded validation"
fi
printf '%s\n' "$credential_file"
