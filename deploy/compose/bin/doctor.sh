#!/bin/sh

set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$SCRIPT_DIR/lib.sh"

require_command docker
require_command openssl
require_command awk
require_command grep
require_command stat

compose_version=$(docker compose version --short 2>/dev/null | sed 's/^v//') || die "Docker Compose plugin is unavailable"
minimum=2.24.4
first=$(printf '%s\n%s\n' "$minimum" "$compose_version" | sort -V | head -n 1)
[ "$first" = "$minimum" ] || die "Docker Compose $minimum or newer is required (found $compose_version)"

"$SCRIPT_DIR/guard-docker-local.sh"

case "$(uname -m)" in
  x86_64|amd64|aarch64|arm64) ;;
  *) die "supported local architectures are linux/amd64 and linux/arm64" ;;
esac

available_kb=$(df -Pk "$REPO_ROOT" | awk 'NR == 2 { print $4 }')
if [ "${available_kb:-0}" -lt 8388608 ]; then
  note "warning: less than 8 GiB free; the full/observability profile may fail"
fi

note "local Compose prerequisites are available (Docker Server Engine 28.0.0+, Compose $compose_version)"
