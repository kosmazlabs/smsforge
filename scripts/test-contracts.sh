#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

test -d contracts || { printf 'contracts directory is missing\n' >&2; exit 1; }
python3 scripts/lint-structured-files.py
python3 scripts/validate-contracts.py
