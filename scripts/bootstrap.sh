#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

profile="${1:-core}"
case "$profile" in
  core|full|observability|test|offline) ;;
  *) printf 'unsupported profile: %s\n' "$profile" >&2; exit 2 ;;
esac

compose=(deploy/compose/bin/compose.sh "$profile")

deploy/compose/bin/doctor.sh
deploy/compose/bin/bootstrap.sh "$profile"

if [ "$profile" = "offline" ]; then
  deploy/compose/bin/offline-verify.sh
  "${compose[@]}" up -d --wait
else
  "${compose[@]}" up -d --build --wait
fi

# The initial dependency graph already applies migrations, least-privilege
# runtime login roles, and reviewed seeds. Replaying all three proves that the
# full database bootstrap remains deterministic.
"${compose[@]}" run --rm migration-runner
"${compose[@]}" run --rm runtime-role-runner
"${compose[@]}" run --rm local-auth-user-runner
"${compose[@]}" run --rm seed-runner

"${compose[@]}" ps
printf 'bootstrap: profile %s is healthy and migration/role/auth-user/seed replay is clean\n' "$profile"
