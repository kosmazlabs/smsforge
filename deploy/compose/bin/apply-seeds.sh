#!/bin/sh

set -eu

case "${APP_ENV:-}" in
  local|ci) ;;
  *)
    printf '%s\n' 'error: development seeds are restricted to local/ci Compose' >&2
    exit 1
    ;;
esac
[ "${REAL_SEND_ENABLED:-}" = "false" ] || {
  printf '%s\n' 'error: local seeds require real sending to remain disabled' >&2
  exit 1
}

: "${PGHOST:?PGHOST is required}"
: "${PGPORT:?PGPORT is required}"
: "${PGDATABASE:?PGDATABASE is required}"
: "${PGUSER:?PGUSER is required}"
: "${PGPASSWORD:?PGPASSWORD is required}"
: "${LOCAL_DEMO_CREDENTIALS_FILE:?LOCAL_DEMO_CREDENTIALS_FILE is required}"
: "${LOCAL_DEMO_SEED_MATERIAL_FILE:?LOCAL_DEMO_SEED_MATERIAL_FILE is required}"

[ -f "$LOCAL_DEMO_CREDENTIALS_FILE" ] && [ -f "$LOCAL_DEMO_SEED_MATERIAL_FILE" ] || {
  printf '%s\n' 'error: local demo credential or seed material file is missing' >&2
  exit 1
}

private_value() {
  key=$1
  file=$2
  count=$(awk -v wanted="$key" 'index($0, wanted "=") == 1 { count++ } END { print count + 0 }' "$file")
  [ "$count" -eq 1 ] || return 1
  awk -v wanted="$key" 'index($0, wanted "=") == 1 { print substr($0, length(wanted) + 2); exit }' "$file"
}

smpp_password=$(private_value LOCAL_DEMO_SMPP_PASSWORD "$LOCAL_DEMO_CREDENTIALS_FILE" 2>/dev/null || true)
api_key_prefix=$(private_value LOCAL_DEMO_API_KEY_VISIBLE_PREFIX "$LOCAL_DEMO_SEED_MATERIAL_FILE" 2>/dev/null || true)
api_key_digest=$(private_value LOCAL_DEMO_API_KEY_DIGEST_HEX "$LOCAL_DEMO_SEED_MATERIAL_FILE" 2>/dev/null || true)
[ "${#smpp_password}" -ge 24 ] && [ "${#smpp_password}" -le 72 ] || {
  printf '%s\n' 'error: local SMPP credential material is malformed' >&2
  exit 1
}
printf '%s' "$smpp_password" | grep -Eq '^[A-Za-z0-9_!@%+=.,:-]+$' || {
  printf '%s\n' 'error: local SMPP credential material contains unsupported bytes' >&2
  exit 1
}
printf '%s' "$api_key_prefix" | grep -Eq '^smsk_v1_[A-Za-z0-9_-]{12}$' || {
  printf '%s\n' 'error: local API key prefix material is malformed' >&2
  exit 1
}
printf '%s' "$api_key_digest" | grep -Eq '^[0-9a-f]{64}$' || {
  printf '%s\n' 'error: local API key digest material is malformed' >&2
  exit 1
}

source_dir=/workspace/supabase/seeds
[ -d "$source_dir" ] || {
  printf '%s\n' 'error: seed source directory is missing' >&2
  exit 1
}

umask 077
work_dir=$(mktemp -d /tmp/sms-seeds.XXXXXX)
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

psql_base="psql -X --no-psqlrc --set=ON_ERROR_STOP=1 --quiet"

smpp_password_base64=$(printf '%s' "$smpp_password" | base64 | tr -d '\n')
smpp_password_hash=$($psql_base --tuples-only --no-align <<SQL
SELECT extensions.crypt(
    pg_catalog.convert_from(pg_catalog.decode('$smpp_password_base64', 'base64'), 'UTF8'),
    extensions.gen_salt('bf', 12)
);
SQL
)
smpp_password=
smpp_password_base64=
unset smpp_password smpp_password_base64
printf '%s' "$smpp_password_hash" | grep -Eq '^\$2[aby]\$1[012]\$[./A-Za-z0-9]{53}$' || {
  printf '%s\n' 'error: database did not produce an approved SMPP bcrypt hash' >&2
  exit 1
}

# The seed ledger is separate from the project migration ledger. Seeds remain
# deliberately non-idempotent; this table is the durable one-shot evidence.
$psql_base <<'SQL'
CREATE SCHEMA IF NOT EXISTS supabase_migrations;
CREATE TABLE IF NOT EXISTS supabase_migrations.seed_history (
    seed_name text PRIMARY KEY,
    checksum text NOT NULL CHECK (checksum ~ '^[0-9a-f]{64}$'),
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON TABLE supabase_migrations.seed_history FROM PUBLIC;
SQL

found=0
for seed_file in "$source_dir"/*.sql; do
  [ -f "$seed_file" ] || continue
  found=1
  seed_name=${seed_file##*/}
  case "$seed_name" in
    *[!A-Za-z0-9_.-]*)
      printf 'error: unsafe seed filename: %s\n' "$seed_name" >&2
      exit 1
      ;;
  esac

  checksum=$(sha256sum "$seed_file" | awk '{print $1}')
  existing=$($psql_base --tuples-only --no-align <<SQL
SELECT checksum
FROM supabase_migrations.seed_history
WHERE seed_name = '$seed_name';
SQL
)
  if [ -n "$existing" ]; then
    [ "$existing" = "$checksum" ] || {
      printf 'error: applied seed checksum changed: %s\n' "$seed_name" >&2
      exit 1
    }
    printf 'seed already applied: %s\n' "$seed_name" >&2
    continue
  fi

  transaction_file="$work_dir/$seed_name"
  awk -v seed_name="$seed_name" -v checksum="$checksum" '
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
      print "SELECT pg_advisory_xact_lock(hashtextextended(" quote seed_name quote ", 0));"
      print "SELECT NOT EXISTS (SELECT 1 FROM supabase_migrations.seed_history WHERE seed_name = " quote seed_name quote ") AS sms_seed_needed \\gset"
      print "\\if :sms_seed_needed"
      for (i = first + 1; i < last; i++) print lines[i]
      print "INSERT INTO supabase_migrations.seed_history (seed_name, checksum) VALUES (" quote seed_name quote ", " quote checksum quote ");"
      print "\\endif"
      print "COMMIT;"
    }
  ' "$seed_file" >"$transaction_file" || {
    printf 'error: seed must contain a top-level BEGIN/COMMIT pair: %s\n' "$seed_name" >&2
    exit 1
  }

  $psql_base \
    --set=local_api_key_visible_prefix="$api_key_prefix" \
    --set=local_api_key_digest_hex="$api_key_digest" \
    --set=local_smpp_password_hash="$smpp_password_hash" \
    --file="$transaction_file"
  printf 'seed applied and recorded: %s\n' "$seed_name" >&2
done

[ "$found" -eq 1 ] || {
  printf '%s\n' 'error: no project seeds were found' >&2
  exit 1
}

printf '%s\n' 'project seeds are current' >&2
