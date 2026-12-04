#!/bin/sh

set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$SCRIPT_DIR/lib.sh"

profile=${PROFILE:-core}
require_profile "$profile"
[ "${CONFIRM:-}" = "local-only" ] || die "reset requires CONFIRM=local-only"

"$SCRIPT_DIR/guard-local.sh"
"$SCRIPT_DIR/compose.sh" "$profile" down --volumes --remove-orphans
note "local project volumes were removed; generated secrets were preserved"

