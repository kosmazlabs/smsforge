#!/usr/bin/env bash

set -euo pipefail

readonly ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly COMPOSE_BIN="${ROOT_DIR}/deploy/compose/bin/compose.sh"
readonly BOOTSTRAP_BIN="${ROOT_DIR}/deploy/compose/bin/bootstrap.sh"
readonly PROFILE_NAME="${PROFILE:-core}"
readonly OPERATION="${1:-}"

case "${OPERATION}" in
  status|migrate-up|seed) ;;
  *)
    printf '%s\n' 'usage: scripts/local-db-operation.sh status|migrate-up|seed' >&2
    exit 2
    ;;
esac

case "${PROFILE_NAME}" in
  core|full|test|observability|offline) ;;
  *)
    printf 'error: unsupported PROFILE: %s\n' "${PROFILE_NAME}" >&2
    exit 2
    ;;
esac

"${BOOTSTRAP_BIN}" "${PROFILE_NAME}"
"${COMPOSE_BIN}" "${PROFILE_NAME}" up -d --wait db auth

run_migration_status() {
  "${COMPOSE_BIN}" "${PROFILE_NAME}" run --rm --no-deps \
    --entrypoint /runner/migration-status.sh \
    migration-runner
}

run_migrations() {
  "${COMPOSE_BIN}" "${PROFILE_NAME}" run --rm --no-deps migration-runner
  "${COMPOSE_BIN}" "${PROFILE_NAME}" run --rm --no-deps runtime-role-runner
}

case "${OPERATION}" in
  status)
    run_migration_status
    ;;
  migrate-up)
    run_migrations
    run_migration_status
    ;;
  seed)
    run_migrations
    "${COMPOSE_BIN}" "${PROFILE_NAME}" run --rm --no-deps local-auth-user-runner
    "${COMPOSE_BIN}" "${PROFILE_NAME}" run --rm --no-deps seed-runner
    run_migration_status
    ;;
esac
