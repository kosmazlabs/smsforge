#!/usr/bin/env bash

set -euo pipefail

readonly ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly DEFAULT_BACKUP_DIR="${ROOT_DIR}/deploy/compose/.local/backups"
readonly DB_IMAGE="${RLS_DB_IMAGE:-supabase/postgres:17.6.1.136}"
readonly ARCHIVE_VALIDATOR="${ROOT_DIR}/scripts/validate_local_backup_archive.py"
readonly MIGRATION_DIR="${ROOT_DIR}/supabase/migrations"
readonly EXPECTED_APPLICATION_TABLE_COUNT=169
readonly EXPECTED_APPLICATION_SCHEMAS="audit
billing
campaign
compliance
contacts
iam
media
messaging
objectstore
onboarding
platform
reporting"

backup_path=${BACKUP:-}
if [ -z "${backup_path}" ]; then
  [ -d "${DEFAULT_BACKUP_DIR}" ] || {
    printf '%s\n' 'error: no local backup directory exists; run make backup-local' >&2
    exit 2
  }
  backup_path=$(find "${DEFAULT_BACKUP_DIR}" -maxdepth 1 -type f \
    -name 'sms-local-postgres-*.tar' -print | sort | tail -n 1)
  [ -n "${backup_path}" ] || {
    printf '%s\n' 'error: no local PostgreSQL backup exists; run make backup-local' >&2
    exit 2
  }
fi

[ -f "${backup_path}" ] && [ ! -L "${backup_path}" ] || {
  printf '%s\n' 'error: BACKUP must be a regular non-symlink .tar file' >&2
  exit 2
}
case "${backup_path}" in
  *.tar) ;;
  *) printf '%s\n' 'error: BACKUP must end in .tar' >&2; exit 2 ;;
esac
readonly BACKUP_PATH="$(cd -- "$(dirname -- "${backup_path}")" && pwd -P)/$(basename -- "${backup_path}")"
readonly CHECKSUM_PATH="${BACKUP_PATH}.sha256"
[ -f "${CHECKSUM_PATH}" ] && [ ! -L "${CHECKSUM_PATH}" ] || {
  printf '%s\n' 'error: backup checksum sidecar is missing or unsafe' >&2
  exit 1
}

readonly BACKUP_BASENAME="$(basename -- "${BACKUP_PATH}")"
expected_archive_sha=$(awk -v name="${BACKUP_BASENAME}" '
  NF == 2 && $1 ~ /^[0-9a-f]{64}$/ && $2 == name { print $1; count++ }
  END { if (count != 1) exit 1 }
' "${CHECKSUM_PATH}") || {
  printf '%s\n' 'error: invalid backup checksum sidecar' >&2
  exit 1
}
actual_archive_sha=$(sha256sum "${BACKUP_PATH}" | awk '{print $1}')
[ "${actual_archive_sha}" = "${expected_archive_sha}" ] || {
  printf '%s\n' 'error: backup archive checksum mismatch' >&2
  exit 1
}

readonly WORK_DIR="$(mktemp -d /tmp/sms-restore-verify.XXXXXX)"
readonly CONTAINER_NAME="sms-restore-verify-$(id -u)-$$"
started=0

case "${CONTAINER_NAME}" in
  sms-restore-verify-[0-9]*-[0-9]*) ;;
  *) printf '%s\n' 'error: unsafe restore verification container name' >&2; exit 1 ;;
esac

cleanup() {
  if [ "${started}" -eq 1 ]; then
    docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
  fi
  case "${WORK_DIR}" in
    /tmp/sms-restore-verify.*) rm -rf -- "${WORK_DIR}" ;;
    *) printf '%s\n' 'refusing unsafe restore verification cleanup path' >&2 ;;
  esac
}
trap cleanup EXIT HUP INT TERM

python3 "${ARCHIVE_VALIDATOR}" \
  --archive "${BACKUP_PATH}" --destination "${WORK_DIR}" || {
  printf '%s\n' 'error: backup archive failed bounded pre-extraction validation' >&2
  exit 1
}

readonly EXPECTED_TABLES_FILE="${WORK_DIR}/expected-application-tables.txt"
readonly RESTORED_TABLES_FILE="${WORK_DIR}/restored-application-tables.txt"
LC_ALL=C rg --no-filename --only-matching \
  '^CREATE TABLE [a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*' \
  "${MIGRATION_DIR}"/*.sql \
  | sed 's/^CREATE TABLE //' \
  | LC_ALL=C sort >"${EXPECTED_TABLES_FILE}"
chmod 600 "${EXPECTED_TABLES_FILE}"
if uniq -d "${EXPECTED_TABLES_FILE}" | grep -q .; then
  printf '%s\n' 'error: source migrations define duplicate application tables' >&2
  exit 1
fi
source_table_count=$(wc -l <"${EXPECTED_TABLES_FILE}")
[ "${source_table_count}" = "${EXPECTED_APPLICATION_TABLE_COUNT}" ] || {
  printf 'error: source application table count is %s, expected %s\n' \
    "${source_table_count}" "${EXPECTED_APPLICATION_TABLE_COUNT}" >&2
  exit 1
}
application_schemas=$(cut -d. -f1 "${EXPECTED_TABLES_FILE}" | LC_ALL=C sort -u)
[ "${application_schemas}" = "${EXPECTED_APPLICATION_SCHEMAS}" ] || {
  printf '%s\n' 'error: source application schema inventory differs from the reviewed set' >&2
  exit 1
}
application_schema_sql=$(printf '%s\n' "${application_schemas}" | awk '
  BEGIN { separator = "" }
  { printf "%s\047%s\047", separator, $0; separator = "," }
')
[ -n "${application_schema_sql}" ] || {
  printf '%s\n' 'error: source application schema inventory is empty' >&2
  exit 1
}

manifest_value() {
  local key=$1
  awk -F= -v wanted="${key}" '
    $1 == wanted { print substr($0, length(wanted) + 2); count++ }
    END { if (count != 1) exit 1 }
  ' "${WORK_DIR}/manifest.env"
}

[ "$(manifest_value format_version)" = 2 ] || {
  printf '%s\n' 'error: unsupported backup format version' >&2
  exit 1
}
[ "$(manifest_value scope)" = postgres_system_of_record ] || {
  printf '%s\n' 'error: unexpected backup scope' >&2
  exit 1
}
[ "$(manifest_value database)" = postgres ] || {
  printf '%s\n' 'error: unexpected backup database' >&2
  exit 1
}
recorded_dump_sha=$(manifest_value dump_sha256)
recorded_ledger_sha=$(manifest_value ledger_sha256)
recorded_roles_sha=$(manifest_value roles_sha256)
[ "$(sha256sum "${WORK_DIR}/database.dump" | awk '{print $1}')" = "${recorded_dump_sha}" ] || {
  printf '%s\n' 'error: database dump content checksum mismatch' >&2
  exit 1
}
[ "$(sha256sum "${WORK_DIR}/migration-ledger.tsv" | awk '{print $1}')" = "${recorded_ledger_sha}" ] || {
  printf '%s\n' 'error: migration ledger content checksum mismatch' >&2
  exit 1
}
[ "$(sha256sum "${WORK_DIR}/application-roles.tsv" | awk '{print $1}')" = "${recorded_roles_sha}" ] || {
  printf '%s\n' 'error: application role inventory checksum mismatch' >&2
  exit 1
}

docker image inspect "${DB_IMAGE}" >/dev/null 2>&1 || {
  printf 'error: missing %s; pull the pinned restore image first\n' "${DB_IMAGE}" >&2
  exit 1
}
restore_password=$(openssl rand -hex 24)
docker run -d --rm --name "${CONTAINER_NAME}" --network none --shm-size 256m \
  --tmpfs /var/lib/postgresql/data:rw,nosuid,nodev,noexec,size=1g \
  -e POSTGRES_PASSWORD="${restore_password}" "${DB_IMAGE}" >/dev/null
unset restore_password
started=1

ready_streak=0
for attempt in $(seq 1 120); do
  if docker exec "${CONTAINER_NAME}" psql -X -Atq -v ON_ERROR_STOP=1 \
    -U supabase_admin -d postgres -c 'SELECT 1' 2>/dev/null | grep -qx '1'; then
    ready_streak=$((ready_streak + 1))
    if [ "${ready_streak}" -ge 5 ]; then
      break
    fi
  else
    ready_streak=0
  fi
  if [ "${attempt}" -eq 120 ]; then
    docker logs "${CONTAINER_NAME}" >&2
    printf '%s\n' 'error: restore verification database did not become ready' >&2
    exit 1
  fi
  sleep 1
done

docker cp "${WORK_DIR}/database.dump" "${CONTAINER_NAME}:/tmp/database.dump" >/dev/null
docker exec "${CONTAINER_NAME}" chown postgres:postgres /tmp/database.dump
docker exec "${CONTAINER_NAME}" chmod 600 /tmp/database.dump
while IFS='|' read -r role_name role_inherit role_bypass; do
  [[ "${role_name}" =~ ^(app|owner|svc)_[a-z0-9_]+$ ]] || {
    printf 'error: unsafe application role in backup: %s\n' "${role_name}" >&2
    exit 1
  }
  case "${role_inherit}|${role_bypass}" in
    t\|t|t\|f|f\|t|f\|f) ;;
    *) printf 'error: invalid role attributes for %s\n' "${role_name}" >&2; exit 1 ;;
  esac
  inherit_clause=NOINHERIT
  bypass_clause=NOBYPASSRLS
  [ "${role_inherit}" = t ] && inherit_clause=INHERIT
  [ "${role_bypass}" = t ] && bypass_clause=BYPASSRLS
  docker exec "${CONTAINER_NAME}" psql -X --no-psqlrc --set=ON_ERROR_STOP=1 \
    --username=supabase_admin --dbname=postgres \
    --command="CREATE ROLE ${role_name} NOLOGIN ${inherit_clause} NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION ${bypass_clause}"
done <"${WORK_DIR}/application-roles.tsv"
docker exec --user postgres "${CONTAINER_NAME}" pg_restore \
  --username=supabase_admin --dbname=postgres --clean --if-exists \
  --no-owner --no-privileges --exit-on-error /tmp/database.dump

restored_ledger=$(docker exec "${CONTAINER_NAME}" psql -X --no-psqlrc --tuples-only --no-align \
  --field-separator='|' --set=ON_ERROR_STOP=1 --username=supabase_admin --dbname=postgres \
  --command="SELECT version, migration_name, checksum FROM supabase_migrations.sms_project_migrations ORDER BY version")
printf '%s\n' "${restored_ledger}" >"${WORK_DIR}/restored-ledger.tsv"
cmp -s "${WORK_DIR}/migration-ledger.tsv" "${WORK_DIR}/restored-ledger.tsv" || {
  printf '%s\n' 'error: restored migration ledger differs from backup evidence' >&2
  exit 1
}

docker exec "${CONTAINER_NAME}" psql -X --no-psqlrc --tuples-only --no-align \
  --set=ON_ERROR_STOP=1 --username=supabase_admin --dbname=postgres \
  --command="SELECT namespace.nspname || '.' || relation.relname
    FROM pg_class relation
    JOIN pg_namespace namespace ON namespace.oid = relation.relnamespace
    WHERE namespace.nspname IN (${application_schema_sql})
      AND relation.relkind = 'r'
    ORDER BY namespace.nspname, relation.relname" >"${RESTORED_TABLES_FILE}"
chmod 600 "${RESTORED_TABLES_FILE}"
cmp -s "${EXPECTED_TABLES_FILE}" "${RESTORED_TABLES_FILE}" || {
  printf '%s\n' 'error: restored application table inventory differs from source migrations' >&2
  exit 1
}

ledger_relation_exists=$(docker exec "${CONTAINER_NAME}" psql -X --no-psqlrc --tuples-only --no-align \
  --set=ON_ERROR_STOP=1 --username=supabase_admin --dbname=postgres \
  --command="SELECT to_regclass('billing.ledger_postings') IS NOT NULL")
unbalanced_count=0
if [ "${ledger_relation_exists}" = t ]; then
  unbalanced_count=$(docker exec "${CONTAINER_NAME}" psql -X --no-psqlrc --tuples-only --no-align \
    --set=ON_ERROR_STOP=1 --username=supabase_admin --dbname=postgres \
    --command="SELECT count(*) FROM (
      SELECT tenant_id, transaction_id
      FROM billing.ledger_postings
      GROUP BY tenant_id, transaction_id
      HAVING sum(debit_minor) <> sum(credit_minor)
    ) AS unbalanced")
fi

summary=$(docker exec "${CONTAINER_NAME}" psql -X --no-psqlrc --tuples-only --no-align \
  --field-separator='|' --set=ON_ERROR_STOP=1 --username=supabase_admin --dbname=postgres \
  --command="SELECT current_setting('server_version'),
    (SELECT count(*) FROM platform.tenants),
    (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname IN (${application_schema_sql})
        AND c.relkind = 'r'),
    (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname IN (${application_schema_sql})
        AND c.relkind = 'r' AND (NOT c.relrowsecurity OR NOT c.relforcerowsecurity)),
    (SELECT count(*) FROM pg_constraint constraint_row
      JOIN pg_class relation ON relation.oid = constraint_row.conrelid
      JOIN pg_namespace namespace ON namespace.oid = relation.relnamespace
      WHERE namespace.nspname IN (${application_schema_sql})
        AND NOT constraint_row.convalidated)")
IFS='|' read -r server_version tenant_count table_count non_force_rls_count invalid_constraint_count <<<"${summary}"
case "${server_version}" in
  17.*) ;;
  *) printf 'error: restored PostgreSQL major is not 17: %s\n' "${server_version}" >&2; exit 1 ;;
esac
[ "${table_count}" = "${EXPECTED_APPLICATION_TABLE_COUNT}" ] || {
  printf 'error: restored application table count is %s, expected %s\n' \
    "${table_count}" "${EXPECTED_APPLICATION_TABLE_COUNT}" >&2
  exit 1
}
[ "${non_force_rls_count}" = 0 ] || {
  printf 'error: restored application tables missing FORCE RLS: %s\n' "${non_force_rls_count}" >&2
  exit 1
}
[ "${unbalanced_count}" = 0 ] || {
  printf 'error: restored ledger contains unbalanced transactions: %s\n' "${unbalanced_count}" >&2
  exit 1
}
[ "${invalid_constraint_count}" = 0 ] || {
  printf 'error: restored application constraints are not validated: %s\n' "${invalid_constraint_count}" >&2
  exit 1
}

printf 'restore verification: passed (PostgreSQL %s, tenants=%s, tables=%s, FORCE-RLS gaps=0)\n' \
  "${server_version}" "${tenant_count}" "${table_count}"
printf 'verified backup: %s\n' "${BACKUP_PATH}"
