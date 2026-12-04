#!/bin/sh

set -eu

case "${APP_ENV:-}" in
  local|ci) ;;
  *)
    printf '%s\n' 'error: migration status is restricted to local/ci Compose' >&2
    exit 1
    ;;
esac

: "${PGHOST:?PGHOST is required}"
: "${PGPORT:?PGPORT is required}"
: "${PGDATABASE:?PGDATABASE is required}"
: "${PGUSER:?PGUSER is required}"
: "${PGPASSWORD:?PGPASSWORD is required}"

source_dir=/workspace/supabase/migrations
[ -d "$source_dir" ] || {
  printf '%s\n' 'error: migration source directory is missing' >&2
  exit 1
}

umask 077
pass_file=$(mktemp /tmp/sms-migration-status-pgpass.XXXXXX)
trap 'rm -f "$pass_file"' EXIT HUP INT TERM

escape_pgpass() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/:/\\:/g'
}

printf '%s:%s:%s:%s:%s\n' \
  "$(escape_pgpass "$PGHOST")" \
  "$(escape_pgpass "$PGPORT")" \
  "$(escape_pgpass "$PGDATABASE")" \
  "$(escape_pgpass "$PGUSER")" \
  "$(escape_pgpass "$PGPASSWORD")" >"$pass_file"
chmod 600 "$pass_file"
unset PGPASSWORD
export PGPASSFILE="$pass_file"
export PGSSLMODE=disable

psql_cmd() {
  psql -X --no-psqlrc --set=ON_ERROR_STOP=1 --quiet "$@"
}

source_count=0
pending_count=0
drift_count=0
previous_version=
ledger_exists=$(psql_cmd --tuples-only --no-align <<'SQL'
SELECT CASE
    WHEN to_regclass('supabase_migrations.sms_project_migrations') IS NULL THEN 'false'
    ELSE 'true'
END;
SQL
)

for migration_file in "$source_dir"/*.sql; do
  [ -f "$migration_file" ] || continue
  source_count=$((source_count + 1))
  migration_name=${migration_file##*/}
  version=${migration_name%%_*}
  description=${migration_name#*_}

  case "$version" in
    *[!0-9]*|'')
      printf 'error: invalid migration version: %s\n' "$migration_name" >&2
      exit 1
      ;;
  esac
  [ "${#version}" -eq 14 ] && [ "$description" != "$migration_name" ] || {
    printf 'error: migration filename must be 14_digits_name.sql: %s\n' "$migration_name" >&2
    exit 1
  }
  case "$migration_name" in
    *[!A-Za-z0-9_.-]*)
      printf 'error: unsafe migration filename: %s\n' "$migration_name" >&2
      exit 1
      ;;
  esac
  [ "$version" != "$previous_version" ] || {
    printf 'error: duplicate source migration version: %s\n' "$version" >&2
    exit 1
  }
  previous_version=$version

  checksum=$(sha256sum "$migration_file" | awk '{print $1}')
  if [ "$ledger_exists" = false ]; then
    printf 'pending  %s\n' "$migration_name"
    pending_count=$((pending_count + 1))
    continue
  fi

  applied=$(psql_cmd --tuples-only --no-align --field-separator='|' <<SQL
SELECT migration_name, checksum
FROM supabase_migrations.sms_project_migrations
WHERE version = '$version';
SQL
)
  if [ -z "$applied" ]; then
    printf 'pending  %s\n' "$migration_name"
    pending_count=$((pending_count + 1))
    continue
  fi

  applied_name=${applied%%|*}
  applied_checksum=${applied#*|}
  if [ "$applied_name" != "$migration_name" ] || [ "$applied_checksum" != "$checksum" ]; then
    printf 'drift    %s (database name/checksum differs)\n' "$migration_name" >&2
    drift_count=$((drift_count + 1))
  else
    printf 'applied  %s\n' "$migration_name"
  fi
done

[ "$source_count" -gt 0 ] || {
  printf '%s\n' 'error: no project migrations were found' >&2
  exit 1
}

applied_count=0
orphan_count=0
if [ "$ledger_exists" = true ]; then
  applied_count=$(psql_cmd --tuples-only --no-align <<'SQL'
SELECT count(*) FROM supabase_migrations.sms_project_migrations;
SQL
)
  for applied_version in $(psql_cmd --tuples-only --no-align <<'SQL'
SELECT version
FROM supabase_migrations.sms_project_migrations
ORDER BY version;
SQL
  ); do
    matches=0
    for migration_file in "$source_dir/$applied_version"_*.sql; do
      [ -f "$migration_file" ] && matches=$((matches + 1))
    done
    if [ "$matches" -ne 1 ]; then
      printf 'orphan   database migration %s has %s matching source files\n' "$applied_version" "$matches" >&2
      orphan_count=$((orphan_count + 1))
    fi
  done
fi

printf 'summary: source=%s applied=%s pending=%s drift=%s orphan=%s\n' \
  "$source_count" "$applied_count" "$pending_count" "$drift_count" "$orphan_count"

[ "$drift_count" -eq 0 ] && [ "$orphan_count" -eq 0 ] || {
  printf '%s\n' 'error: migration ledger integrity check failed' >&2
  exit 1
}
