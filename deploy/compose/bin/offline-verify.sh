#!/bin/sh

set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$SCRIPT_DIR/lib.sh"

"$SCRIPT_DIR/guard-local.sh"
images=$("$SCRIPT_DIR/compose.sh" offline config --images | sort -u)
[ -n "$images" ] || die "offline profile resolved no images"

missing=0
for ref in $images; do
  if ! docker image inspect "$ref" >/dev/null 2>&1; then
    note "offline cache is missing image: $ref"
    missing=1
  fi
done
[ "$missing" -eq 0 ] || die "offline image verification failed; import the signed OCI bundle"

note "all offline profile images are available locally"

