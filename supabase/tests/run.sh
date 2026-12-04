#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

if ! command -v psql >/dev/null 2>&1; then
  printf 'psql is required. Use the pinned supabase/postgres container or install the PostgreSQL 17 client.\n' >&2
  exit 1
fi

if [[ -z "${PGSERVICE:-}" && ( -z "${PGHOST:-}" || -z "${PGDATABASE:-}" || -z "${PGUSER:-}" ) ]]; then
  printf 'Set PGSERVICE or PGHOST, PGDATABASE, and PGUSER. Supply secrets through libpq environment/passfile, not command arguments.\n' >&2
  exit 1
fi

for test_file in "${project_dir}"/supabase/tests/[0-9][0-9][0-9]_*.sql; do
  printf 'Running %s\n' "${test_file#"${project_dir}"/}"
  psql -X --set=ON_ERROR_STOP=1 --file="${test_file}"
done
