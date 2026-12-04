#!/bin/sh

set -eu

case "${APP_ENV:-}" in
  local|ci) ;;
  *)
    printf '%s\n' 'error: project migrations are restricted to local/ci Compose' >&2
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
work_dir=$(mktemp -d /tmp/sms-migrations.XXXXXX)
pass_file=$(mktemp /tmp/sms-pgpass.XXXXXX)
trap 'rm -rf "$work_dir"; rm -f "$pass_file"' EXIT HUP INT TERM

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
export HOME="$work_dir"

psql_cmd() {
  psql -X --no-psqlrc --set=ON_ERROR_STOP=1 --quiet "$@"
}

# Project migration evidence is independent from Supabase's internal ledger.
# Checksums make editing an already-applied one-way migration fail closed.
psql_cmd <<'SQL'
CREATE SCHEMA IF NOT EXISTS supabase_migrations;
CREATE TABLE IF NOT EXISTS supabase_migrations.sms_project_migrations (
    version text PRIMARY KEY CHECK (version ~ '^[0-9]{14}$'),
    migration_name text NOT NULL UNIQUE,
    checksum text NOT NULL CHECK (checksum ~ '^[0-9a-f]{64}$'),
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON TABLE supabase_migrations.sms_project_migrations FROM PUBLIC;
SQL

found=0
for migration_file in "$source_dir"/*.sql; do
  [ -f "$migration_file" ] || continue
  found=1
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

  checksum=$(sha256sum "$migration_file" | awk '{print $1}')
  existing=$(psql_cmd --tuples-only --no-align <<SQL
SELECT checksum
FROM supabase_migrations.sms_project_migrations
WHERE version = '$version';
SQL
)
  if [ -n "$existing" ]; then
    [ "$existing" = "$checksum" ] || {
      printf 'error: applied migration checksum changed: %s\n' "$migration_name" >&2
      exit 1
    }
    printf 'migration already applied: %s\n' "$migration_name" >&2
    continue
  fi

  transaction_file="$work_dir/$migration_name"
  awk -v version="$version" -v migration_name="$migration_name" -v checksum="$checksum" '
    {
      lines[NR] = $0
      if ($0 !~ /^[[:space:]]*$/ && $0 !~ /^[[:space:]]*--/) {
        if (first == 0) first = NR
        last = NR
      }
    }
    END {
      if (first == 0 || lines[first] !~ /^[[:space:]]*BEGIN[[:space:]]*;[[:space:]]*$/) exit 65
      if (last == 0 || lines[last] !~ /^[[:space:]]*COMMIT[[:space:]]*;[[:space:]]*$/) exit 66
      quote = sprintf("%c", 39)

      print "BEGIN;"
      print "SELECT pg_advisory_xact_lock(hashtextextended(" quote "sms-project-migrations" quote ", 0));"
      print "SELECT NOT EXISTS (SELECT 1 FROM supabase_migrations.sms_project_migrations WHERE version = " quote version quote ") AS sms_migration_needed \\gset"
      print "\\if :sms_migration_needed"
      for (i = first + 1; i < last; i++) print lines[i]
      print "INSERT INTO supabase_migrations.sms_project_migrations (version, migration_name, checksum) VALUES (" quote version quote ", " quote migration_name quote ", " quote checksum quote ");"
      print "\\endif"
      print "COMMIT;"
    }
  ' "$migration_file" >"$transaction_file" || {
    printf 'error: migration must contain a top-level BEGIN/COMMIT pair: %s\n' "$migration_name" >&2
    exit 1
  }

  psql_cmd --file="$transaction_file"
  printf 'migration applied and recorded: %s\n' "$migration_name" >&2
done

[ "$found" -eq 1 ] || {
  printf '%s\n' 'error: no project migrations were found' >&2
  exit 1
}

for applied_version in $(psql_cmd --tuples-only --no-align <<'SQL'
SELECT version
FROM supabase_migrations.sms_project_migrations
ORDER BY version;
SQL
); do
  known=0
  for migration_file in "$source_dir/$applied_version"_*.sql; do
    [ -f "$migration_file" ] && known=1
  done
  [ "$known" -eq 1 ] || {
    printf 'error: applied migration is missing from the repository: %s\n' "$applied_version" >&2
    exit 1
  }
done

printf '%s\n' 'project migrations are current' >&2
