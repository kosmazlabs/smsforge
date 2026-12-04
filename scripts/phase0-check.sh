#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

bash scripts/doctor.sh
bash scripts/lint.sh
bash scripts/test-contracts.sh
bash scripts/test-unit.sh

for directory in apps cmd internal contracts docs/adr docs/evidence docs/runbooks tests supabase deploy; do
  test -d "$directory" || { printf 'missing planned directory: %s\n' "$directory" >&2; exit 1; }
done

test -f .github/CODEOWNERS
test -f CONTRIBUTING.md

printf 'phase 0 repository check: passed\n'
