#!/usr/bin/env bash

set -euo pipefail

readonly ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly COMPOSE_DIR="${ROOT_DIR}/deploy/compose"
readonly COMPOSE_BIN="${COMPOSE_DIR}/bin/compose.sh"
readonly BOOTSTRAP_BIN="${COMPOSE_DIR}/bin/bootstrap.sh"
readonly PROFILE_NAME="${PROFILE:-core}"
readonly BACKUP_ROOT="${BACKUP_DIR:-${COMPOSE_DIR}/.local/backups}"

case "${PROFILE_NAME}" in
  core|full|observability|offline) ;;
  *)
    printf '%s\n' 'error: backup-local supports core, full, observability, or offline profiles' >&2
    exit 2
    ;;
esac

"${BOOTSTRAP_BIN}" "${PROFILE_NAME}"
"${COMPOSE_BIN}" "${PROFILE_NAME}" up -d --wait db
"${COMPOSE_DIR}/bin/guard-local.sh"

mkdir -p "${BACKUP_ROOT}"
chmod 700 "${BACKUP_ROOT}"
[ -d "${BACKUP_ROOT}" ] && [ ! -L "${BACKUP_ROOT}" ] || {
  printf '%s\n' 'error: BACKUP_DIR must be a real directory, not a symlink' >&2
  exit 1
}
readonly BACKUP_ROOT_REAL="$(cd -- "${BACKUP_ROOT}" && pwd -P)"

readonly DB_CONTAINER="$(${COMPOSE_BIN} "${PROFILE_NAME}" ps -q db)"
[ -n "${DB_CONTAINER}" ] || {
  printf '%s\n' 'error: local database container is not running' >&2
  exit 1
}
[ "$(docker inspect --format '{{index .Config.Labels "sms.platform.manifest_scope"}}' "${DB_CONTAINER}")" = local_only ] && \
  [ "$(docker inspect --format '{{index .Config.Labels "sms.platform.real_send"}}' "${DB_CONTAINER}")" = forbidden ] || {
  printf '%s\n' 'error: refusing to back up a container without both local-only and real-send-forbidden labels' >&2
  exit 1
}

readonly RUN_TOKEN="$(openssl rand -hex 6)"
case "${RUN_TOKEN}" in
  *[!0-9a-f]*|'') printf '%s\n' 'error: failed to create a safe backup token' >&2; exit 1 ;;
esac
readonly CONTAINER_DUMP="/tmp/sms-local-backup-${RUN_TOKEN}.dump"
readonly STAGING_DIR="$(mktemp -d "${BACKUP_ROOT_REAL}/.backup-stage.XXXXXX")"
readonly CREATED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
readonly FILE_STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
readonly ARCHIVE_NAME="sms-local-postgres-${FILE_STAMP}-${RUN_TOKEN}.tar"
readonly FINAL_ARCHIVE="${BACKUP_ROOT_REAL}/${ARCHIVE_NAME}"
readonly FINAL_CHECKSUM="${FINAL_ARCHIVE}.sha256"
readonly PARTIAL_ARCHIVE="${BACKUP_ROOT_REAL}/.${ARCHIVE_NAME}.partial"
readonly PARTIAL_CHECKSUM="${PARTIAL_ARCHIVE}.sha256"

cleanup() {
  docker exec "${DB_CONTAINER}" rm -f "${CONTAINER_DUMP}" >/dev/null 2>&1 || true
  case "${STAGING_DIR}" in
    "${BACKUP_ROOT_REAL}"/.backup-stage.*) rm -rf -- "${STAGING_DIR}" ;;
    *) printf '%s\n' 'refusing unsafe backup staging cleanup path' >&2 ;;
  esac
  rm -f -- "${PARTIAL_ARCHIVE}" "${PARTIAL_CHECKSUM}"
}
trap cleanup EXIT HUP INT TERM

[ ! -e "${FINAL_ARCHIVE}" ] && [ ! -e "${FINAL_CHECKSUM}" ] || {
  printf '%s\n' 'error: backup output already exists' >&2
  exit 1
}

docker exec --user postgres "${DB_CONTAINER}" \
  pg_dump --username=supabase_admin --dbname=postgres \
  --format=custom --compress=6 --no-owner --no-privileges \
  --file="${CONTAINER_DUMP}"
docker cp "${DB_CONTAINER}:${CONTAINER_DUMP}" "${STAGING_DIR}/database.dump" >/dev/null

ledger_rows=$(docker exec "${DB_CONTAINER}" psql -X --no-psqlrc --tuples-only --no-align \
  --field-separator='|' --set=ON_ERROR_STOP=1 --username=supabase_admin --dbname=postgres \
  --command="SELECT version, migration_name, checksum FROM supabase_migrations.sms_project_migrations ORDER BY version")
[ -n "${ledger_rows}" ] || {
  printf '%s\n' 'error: project migration ledger is empty; no restorable application database exists' >&2
  exit 1
}
printf '%s\n' "${ledger_rows}" >"${STAGING_DIR}/migration-ledger.tsv"
role_rows=$(docker exec "${DB_CONTAINER}" psql -X --no-psqlrc --tuples-only --no-align \
  --field-separator='|' --set=ON_ERROR_STOP=1 --username=supabase_admin --dbname=postgres \
  --command="SELECT rolname, rolinherit, rolbypassrls FROM pg_roles
    WHERE rolname ~ '^(app|owner|svc)_[a-z0-9_]+$' AND NOT rolcanlogin
    ORDER BY rolname")
[ -n "${role_rows}" ] || {
  printf '%s\n' 'error: application NOLOGIN role inventory is empty' >&2
  exit 1
}
printf '%s\n' "${role_rows}" >"${STAGING_DIR}/application-roles.tsv"
chmod 600 "${STAGING_DIR}/database.dump" "${STAGING_DIR}/migration-ledger.tsv" \
  "${STAGING_DIR}/application-roles.tsv"

dump_sha256=$(sha256sum "${STAGING_DIR}/database.dump" | awk '{print $1}')
ledger_sha256=$(sha256sum "${STAGING_DIR}/migration-ledger.tsv" | awk '{print $1}')
roles_sha256=$(sha256sum "${STAGING_DIR}/application-roles.tsv" | awk '{print $1}')
migration_count=$(printf '%s\n' "${ledger_rows}" | awk 'NF {count++} END {print count + 0}')
role_count=$(printf '%s\n' "${role_rows}" | awk 'NF {count++} END {print count + 0}')
latest_version=$(printf '%s\n' "${ledger_rows}" | awk -F'|' 'NF {version=$1} END {print version}')
server_version=$(docker exec "${DB_CONTAINER}" psql -X --no-psqlrc --tuples-only --no-align \
  --set=ON_ERROR_STOP=1 --username=supabase_admin --dbname=postgres \
  --command="SHOW server_version")
image_id=$(docker inspect --format '{{.Image}}' "${DB_CONTAINER}")

case "${dump_sha256}${ledger_sha256}${roles_sha256}" in
  *[!0-9a-f]*) printf '%s\n' 'error: invalid backup content checksum' >&2; exit 1 ;;
esac
case "${migration_count}" in
  ''|*[!0-9]*) printf '%s\n' 'error: invalid migration count' >&2; exit 1 ;;
esac
case "${role_count}" in
  ''|*[!0-9]*) printf '%s\n' 'error: invalid application role count' >&2; exit 1 ;;
esac
case "${latest_version}" in
  [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) ;;
  *) printf '%s\n' 'error: invalid latest migration version' >&2; exit 1 ;;
esac

{
  printf 'format_version=2\n'
  printf 'scope=postgres_system_of_record\n'
  printf 'created_at=%s\n' "${CREATED_AT}"
  printf 'database=postgres\n'
  printf 'server_version=%s\n' "${server_version}"
  printf 'image_id=%s\n' "${image_id}"
  printf 'migration_count=%s\n' "${migration_count}"
  printf 'application_role_count=%s\n' "${role_count}"
  printf 'latest_migration_version=%s\n' "${latest_version}"
  printf 'dump_sha256=%s\n' "${dump_sha256}"
  printf 'ledger_sha256=%s\n' "${ledger_sha256}"
  printf 'roles_sha256=%s\n' "${roles_sha256}"
} >"${STAGING_DIR}/manifest.env"
chmod 600 "${STAGING_DIR}/manifest.env"

tar --format=ustar --owner=0 --group=0 --numeric-owner \
  -C "${STAGING_DIR}" -cf "${PARTIAL_ARCHIVE}" \
  manifest.env migration-ledger.tsv application-roles.tsv database.dump
chmod 600 "${PARTIAL_ARCHIVE}"
archive_sha256=$(sha256sum "${PARTIAL_ARCHIVE}" | awk '{print $1}')
printf '%s  %s\n' "${archive_sha256}" "${ARCHIVE_NAME}" >"${PARTIAL_CHECKSUM}"
chmod 600 "${PARTIAL_CHECKSUM}"

mv "${PARTIAL_ARCHIVE}" "${FINAL_ARCHIVE}"
mv "${PARTIAL_CHECKSUM}" "${FINAL_CHECKSUM}"
trap - EXIT HUP INT TERM
cleanup

printf 'BACKUP=%s\n' "${FINAL_ARCHIVE}"
printf 'CHECKSUM=%s\n' "${FINAL_CHECKSUM}"
printf '%s\n' 'scope note: production object storage and external dependency backups are separate operator gates' >&2
