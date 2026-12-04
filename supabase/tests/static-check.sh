#!/usr/bin/env bash
set -euo pipefail

supabase_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
migrations_dir="${supabase_dir}/migrations"

mapfile -t migrations < <(find "${migrations_dir}" -maxdepth 1 -type f -name '*.sql' -printf '%f\n' | sort)
if (( ${#migrations[@]} == 0 )); then
  printf 'No migrations found.\n' >&2
  exit 1
fi

if [[ "$(printf '%s\n' "${migrations[@]}" | uniq -d)" != '' ]]; then
  printf 'Duplicate migration names found.\n' >&2
  exit 1
fi

for migration in "${migrations[@]}"; do
  migration_path="${migrations_dir}/${migration}"
  if [[ "$(sed -n '/[^[:space:]]/{p;q;}' "${migration_path}")" != 'BEGIN;' ]]; then
    printf '%s does not begin with BEGIN;.\n' "${migration}" >&2
    exit 1
  fi
  if [[ "$(sed -n '/[^[:space:]]/h;${x;p;}' "${migration_path}")" != 'COMMIT;' ]]; then
    printf '%s does not end with COMMIT;.\n' "${migration}" >&2
    exit 1
  fi
done

if grep -rnEi 'grant[[:space:]].*[[:space:]]to[[:space:]]+(public|anon)([[:space:]]|;|,)' "${migrations_dir}"; then
  printf 'A migration grants application privileges to PUBLIC or anon.\n' >&2
  exit 1
fi

if grep -rnEi 'create[[:space:]]+table[[:space:]]+public\.' "${migrations_dir}"; then
  printf 'Application table found in public schema.\n' >&2
  exit 1
fi

if grep -rnEi 'create[[:space:]]+role[[:space:]]+svc_[^;]*(login|bypassrls|superuser)' "${migrations_dir}" \
  | grep -Ev 'NOLOGIN|NOBYPASSRLS|NOSUPERUSER'; then
  printf 'Unsafe runtime role attributes found.\n' >&2
  exit 1
fi

# The checksum-locked migration ledger is deployment metadata, contains no
# tenant/application rows, and is denied to every runtime role. All application
# tables remain subject to the unconditional ENABLE+FORCE RLS count below.
table_count="$(grep -HnE '^CREATE TABLE ' "${migrations_dir}"/*.sql \
  | grep -Ev 'CREATE TABLE (IF NOT EXISTS )?supabase_migrations\.sms_project_migrations' \
  | awk 'END {print NR + 0}')"
enable_count="$(grep -HcF ' ENABLE ROW LEVEL SECURITY;' "${migrations_dir}"/*.sql | awk -F: '{total += $2} END {print total + 0}')"
force_count="$(grep -HcF ' FORCE ROW LEVEL SECURITY;' "${migrations_dir}"/*.sql | awk -F: '{total += $2} END {print total + 0}')"
if [[ "${table_count}" != "${enable_count}" || "${table_count}" != "${force_count}" ]]; then
  printf 'RLS mismatch: tables=%s enable=%s force=%s.\n' "${table_count}" "${enable_count}" "${force_count}" >&2
  exit 1
fi

if ! grep -rqE 'CREATE FUNCTION iam\.has_permission' "${migrations_dir}" \
  || ! grep -qF 'SECURITY DEFINER' "${migrations_dir}/20260823000500_integrity_and_authz_helpers.sql" \
  || ! grep -qF "SET search_path = ''" "${migrations_dir}/20260823000500_integrity_and_authz_helpers.sql"; then
  printf 'Hardened iam.has_permission definition is missing.\n' >&2
  exit 1
fi

if grep -nEi '^[[:space:]]*(api_key|plaintext|secret|secret_value|key_value)[[:space:]]+' \
  "${migrations_dir}/20260823000300_iam.sql"; then
  printf 'Potential plaintext API key column found.\n' >&2
  exit 1
fi

printf 'Static Supabase SQL checks passed (%s migrations, %s protected tables).\n' \
  "${#migrations[@]}" "${table_count}"
