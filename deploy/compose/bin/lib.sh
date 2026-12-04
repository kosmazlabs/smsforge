#!/bin/sh

set -eu

SCRIPT_DIR=${SCRIPT_DIR:-$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)}
COMPOSE_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd -P)
REPO_ROOT=$(CDPATH= cd -- "$COMPOSE_DIR/../.." && pwd -P)
LOCAL_DIR=${SMS_COMPOSE_LOCAL_DIR:-$COMPOSE_DIR/.local}
ENV_FILE=${SMS_COMPOSE_ENV_FILE:-$LOCAL_DIR/.env}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

note() {
  printf '%s\n' "$*" >&2
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || die "required command is missing: $1"
}

env_value() {
  key=$1
  file=${2:-$ENV_FILE}
  awk -v wanted="$key" '
    index($0, wanted "=") == 1 {
      print substr($0, length(wanted) + 2)
      found = 1
      exit
    }
    END { if (!found) exit 1 }
  ' "$file"
}

valid_profile() {
  case "$1" in
    core|full|test|observability|offline) return 0 ;;
    *) return 1 ;;
  esac
}

require_profile() {
  valid_profile "$1" || die "unsupported profile '$1' (core|full|test|observability|offline)"
}

