#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

required=(
  README.md
  versions.lock
  data-classification.yaml
  .gitignore
)

for path in "${required[@]}"; do
  test -s "$path" || { printf 'missing required file: %s\n' "$path" >&2; exit 1; }
done

python3 scripts/lint-structured-files.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.tests.test_branding_hardcodes
PYTHONDONTWRITEBYTECODE=1 python3 scripts/check_branding_hardcodes.py
python3 -m unittest scripts.tests.test_migration_release_integrity
python3 -m unittest scripts.tests.test_generate_database_dictionary
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.tests.test_security_scan_contract
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.tests.test_ci_workflow_contract
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s deploy/compose/tests -p 'test_*.py'
python3 scripts/generate-contract-index.py --check
python3 scripts/generate_database_dictionary.py --check

while IFS= read -r script; do
  bash -n "$script"
done < <(find scripts deploy -type f -name '*.sh' -not -path 'deploy/compose/supabase/*' -print)

if grep -rnE '^(<<<<<<<|=======|>>>>>>>)' --exclude-dir=.git --exclude-dir=vendor --exclude-dir=node_modules --exclude-dir=.cache --exclude-dir=.pnpm-store --exclude-dir=.corepack .; then
  printf 'merge conflict marker found\n' >&2
  exit 1
fi

if grep -rnE '(^|[[:space:]])image:[[:space:]]*[^#[:space:]]*:latest([[:space:]]|$)|FROM[[:space:]]+[^[:space:]]+:latest' deploy --exclude-dir=.local 2>/dev/null; then
  printf 'floating latest image found\n' >&2
  exit 1
fi

if grep -rnE '(SERVICE_ROLE|SUPABASE_SECRET_KEY|POSTGRES_PASSWORD|DATABASE_URL|JWT_SECRET|PRIVATE_KEY)' apps/web/src 2>/dev/null; then
  printf 'server secret name found in frontend sources\n' >&2
  exit 1
fi

if [ -f docker-compose.yml ] && [ -f .env.example ]; then
  docker compose --env-file .env.example config --quiet
fi

printf 'static lint: passed\n'
