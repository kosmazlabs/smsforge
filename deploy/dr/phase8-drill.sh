#!/usr/bin/env bash
set -euo pipefail

readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly MODE="${1:-plan}"
readonly STAGE="${2:-database}"

case "${MODE}" in
  validate)
    exec "${SCRIPT_DIR}/phase8-promote.sh" check "${STAGE}"
    ;;
  plan)
    exec "${SCRIPT_DIR}/phase8-promote.sh" plan "${STAGE}"
    ;;
  *)
    printf '%s\n' 'phase8-drill supports only validate or plan; promotion execute is a separate explicit command.' >&2
    exit 2
    ;;
esac
