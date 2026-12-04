#!/bin/sh

set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$SCRIPT_DIR/lib.sh"

require_command docker

# A remote daemon can receive local build contexts, bind-mount paths and
# generated fixture secrets. Only local Unix-socket transports are supported.
case "${DOCKER_HOST:-}" in
  *[[:space:]]*) die "DOCKER_HOST is invalid" ;;
esac
case "${DOCKER_HOST:-}" in
  ""|unix:///*) ;;
  *) die "local Compose refuses a non-Unix DOCKER_HOST" ;;
esac

context_name=$(docker context show 2>/dev/null) || die "Docker context cannot be resolved"
[ -n "$context_name" ] || die "Docker context cannot be resolved"
case "$context_name" in
  *[[:space:]]*) die "Docker context name is invalid" ;;
esac
context_endpoint=$(docker context inspect "$context_name" \
  --format '{{(index .Endpoints "docker").Host}}' 2>/dev/null) || \
  die "Docker context endpoint cannot be resolved"
case "$context_endpoint" in
  unix:///*) ;;
  *) die "local Compose refuses a non-Unix Docker context endpoint" ;;
esac
case "$context_endpoint" in
  *[[:space:]]*) die "Docker context endpoint is invalid" ;;
esac
context_endpoint=
context_name=
unset context_endpoint context_name

engine_version=$(docker version --format '{{.Server.Version}}' 2>/dev/null) || \
  die "Docker daemon is not reachable"
engine_core=$(printf '%s\n' "$engine_version" | awk '
  NR == 1 && /^[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*(\+[A-Za-z0-9.-]+)?$/ {
    split($0, metadata, "+")
    print metadata[1]
    found = 1
  }
  NR > 1 { invalid = 1 }
  END { if (!found || invalid) exit 1 }
') || die "Docker Server Engine version is not a supported stable semantic version"

if ! awk -v found="$engine_core" -v minimum="28.0.0" '
  BEGIN {
    split(found, have, ".")
    split(minimum, need, ".")
    for (part = 1; part <= 3; part++) {
      if ((have[part] + 0) > (need[part] + 0)) exit 0
      if ((have[part] + 0) < (need[part] + 0)) exit 1
    }
    exit 0
  }
'; then
  die "Docker Server Engine 28.0.0 or newer is required (found $engine_version)"
fi

engine_core=
engine_version=
unset engine_core engine_version
