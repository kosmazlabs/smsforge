#!/bin/sh

set -eu

case "${APP_ENV:-}" in
  local|ci) ;;
  *)
    printf '%s\n' 'error: runtime-role provisioning is restricted to local/ci Compose' >&2
    exit 1
    ;;
esac

: "${PGHOST:?PGHOST is required}"
: "${PGPORT:?PGPORT is required}"
: "${PGDATABASE:?PGDATABASE is required}"
: "${PGUSER:?PGUSER is required}"
: "${PGPASSWORD:?PGPASSWORD is required}"
: "${RUNTIME_CONTROL_API_PASSWORD:?RUNTIME_CONTROL_API_PASSWORD is required}"
: "${RUNTIME_INGEST_PASSWORD:?RUNTIME_INGEST_PASSWORD is required}"
: "${RUNTIME_COMPLIANCE_PASSWORD:?RUNTIME_COMPLIANCE_PASSWORD is required}"
: "${RUNTIME_BILLING_PASSWORD:?RUNTIME_BILLING_PASSWORD is required}"
: "${RUNTIME_ROUTING_PASSWORD:?RUNTIME_ROUTING_PASSWORD is required}"
: "${RUNTIME_SCHEDULER_PASSWORD:?RUNTIME_SCHEDULER_PASSWORD is required}"
: "${RUNTIME_DLR_PASSWORD:?RUNTIME_DLR_PASSWORD is required}"
: "${RUNTIME_ARCHIVE_PASSWORD:?RUNTIME_ARCHIVE_PASSWORD is required}"
: "${RUNTIME_AUDIT_WRITER_PASSWORD:?RUNTIME_AUDIT_WRITER_PASSWORD is required}"
: "${RUNTIME_MEDIA_GATEWAY_PASSWORD:?RUNTIME_MEDIA_GATEWAY_PASSWORD is required}"
: "${RUNTIME_MEDIA_OBJECT_GATEWAY_PASSWORD:?RUNTIME_MEDIA_OBJECT_GATEWAY_PASSWORD is required}"
: "${RUNTIME_STANDBY_READINESS_PASSWORD:?RUNTIME_STANDBY_READINESS_PASSWORD is required}"

validate_secret() {
  secret_name=$1
  secret_value=$2
  case "$secret_value" in
    *[!0-9a-f]*|'')
      printf 'error: %s must be exactly 48 lowercase hexadecimal characters\n' "$secret_name" >&2
      exit 1
      ;;
  esac
  [ "${#secret_value}" -eq 48 ] || {
    printf 'error: %s must be exactly 48 lowercase hexadecimal characters\n' "$secret_name" >&2
    exit 1
  }
}

validate_secret RUNTIME_CONTROL_API_PASSWORD "$RUNTIME_CONTROL_API_PASSWORD"
validate_secret RUNTIME_INGEST_PASSWORD "$RUNTIME_INGEST_PASSWORD"
validate_secret RUNTIME_COMPLIANCE_PASSWORD "$RUNTIME_COMPLIANCE_PASSWORD"
validate_secret RUNTIME_BILLING_PASSWORD "$RUNTIME_BILLING_PASSWORD"
validate_secret RUNTIME_ROUTING_PASSWORD "$RUNTIME_ROUTING_PASSWORD"
validate_secret RUNTIME_SCHEDULER_PASSWORD "$RUNTIME_SCHEDULER_PASSWORD"
validate_secret RUNTIME_DLR_PASSWORD "$RUNTIME_DLR_PASSWORD"
validate_secret RUNTIME_ARCHIVE_PASSWORD "$RUNTIME_ARCHIVE_PASSWORD"
validate_secret RUNTIME_AUDIT_WRITER_PASSWORD "$RUNTIME_AUDIT_WRITER_PASSWORD"
validate_secret RUNTIME_MEDIA_GATEWAY_PASSWORD "$RUNTIME_MEDIA_GATEWAY_PASSWORD"
validate_secret RUNTIME_MEDIA_OBJECT_GATEWAY_PASSWORD "$RUNTIME_MEDIA_OBJECT_GATEWAY_PASSWORD"
validate_secret RUNTIME_STANDBY_READINESS_PASSWORD "$RUNTIME_STANDBY_READINESS_PASSWORD"

umask 077
pass_file=$(mktemp /tmp/sms-runtime-role-pgpass.XXXXXX)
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

# The values are lowercase hex validated above before interpolation.  The
# temporary table is transaction-local and psql never receives a secret in its
# argv.  Every run repairs attributes and direct memberships deterministically.
psql_cmd <<SQL
BEGIN;
SELECT pg_advisory_xact_lock(hashtextextended('sms-local-runtime-roles', 0));
SET LOCAL password_encryption = 'scram-sha-256';

CREATE TEMPORARY TABLE desired_runtime_roles (
    login_name name PRIMARY KEY,
    login_password text NOT NULL,
    group_name name NOT NULL UNIQUE
) ON COMMIT DROP;

INSERT INTO desired_runtime_roles (login_name, login_password, group_name) VALUES
    ('sms_local_control_api', '$RUNTIME_CONTROL_API_PASSWORD', 'svc_control_api'),
    ('sms_local_ingest', '$RUNTIME_INGEST_PASSWORD', 'svc_ingest'),
    ('sms_local_compliance', '$RUNTIME_COMPLIANCE_PASSWORD', 'svc_compliance'),
    ('sms_local_billing', '$RUNTIME_BILLING_PASSWORD', 'svc_billing'),
    ('sms_local_routing', '$RUNTIME_ROUTING_PASSWORD', 'svc_routing'),
    ('sms_local_scheduler', '$RUNTIME_SCHEDULER_PASSWORD', 'svc_scheduler'),
    ('sms_local_dlr', '$RUNTIME_DLR_PASSWORD', 'svc_dlr'),
    ('sms_local_archive', '$RUNTIME_ARCHIVE_PASSWORD', 'svc_archive'),
    ('sms_local_audit_writer', '$RUNTIME_AUDIT_WRITER_PASSWORD', 'svc_audit_writer'),
    ('sms_local_media_gateway', '$RUNTIME_MEDIA_GATEWAY_PASSWORD', 'svc_media_gateway'),
    ('sms_local_media_object_gateway', '$RUNTIME_MEDIA_OBJECT_GATEWAY_PASSWORD', 'svc_media_object_gateway'),
    ('sms_local_standby_readiness', '$RUNTIME_STANDBY_READINESS_PASSWORD', 'svc_standby_readiness');

SELECT format(
    'CREATE ROLE %I LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 30 PASSWORD %L',
    desired.login_name,
    desired.login_password
)
FROM desired_runtime_roles AS desired
WHERE NOT EXISTS (
    SELECT 1 FROM pg_roles AS role_entry WHERE role_entry.rolname = desired.login_name
)
\gexec

SELECT format(
    'ALTER ROLE %I LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 30 PASSWORD %L VALID UNTIL %L',
    desired.login_name,
    desired.login_password,
    'infinity'
)
FROM desired_runtime_roles AS desired
\gexec

SELECT format('REVOKE %I FROM %I', parent.rolname, member.rolname)
FROM desired_runtime_roles AS desired
JOIN pg_roles AS member ON member.rolname = desired.login_name
JOIN pg_auth_members AS membership ON membership.member = member.oid
JOIN pg_roles AS parent ON parent.oid = membership.roleid
ORDER BY member.rolname, parent.rolname
\gexec

SELECT format(
    'GRANT %I TO %I WITH ADMIN FALSE, INHERIT TRUE, SET TRUE',
    desired.group_name,
    desired.login_name
)
FROM desired_runtime_roles AS desired
ORDER BY desired.login_name
\gexec

ALTER ROLE sms_local_standby_readiness RESET ALL;
ALTER ROLE sms_local_standby_readiness
SET default_transaction_read_only = on;

COMMIT;
SQL

invalid_count=$(psql_cmd --tuples-only --no-align <<'SQL'
WITH desired(login_name, group_name) AS (
    VALUES
        ('sms_local_control_api', 'svc_control_api'),
        ('sms_local_ingest', 'svc_ingest'),
        ('sms_local_compliance', 'svc_compliance'),
        ('sms_local_billing', 'svc_billing'),
        ('sms_local_routing', 'svc_routing'),
        ('sms_local_scheduler', 'svc_scheduler'),
        ('sms_local_dlr', 'svc_dlr'),
        ('sms_local_archive', 'svc_archive'),
        ('sms_local_audit_writer', 'svc_audit_writer'),
        ('sms_local_media_gateway', 'svc_media_gateway'),
        ('sms_local_media_object_gateway', 'svc_media_object_gateway'),
        ('sms_local_standby_readiness', 'svc_standby_readiness')
)
SELECT count(*)
FROM desired
LEFT JOIN pg_roles AS member ON member.rolname = desired.login_name
WHERE member.oid IS NULL
   OR NOT member.rolcanlogin
   OR NOT member.rolinherit
   OR member.rolsuper
   OR member.rolcreatedb
   OR member.rolcreaterole
   OR member.rolreplication
   OR member.rolbypassrls
   OR member.rolconnlimit <> 30
   OR 1 <> (
       SELECT count(*)
       FROM pg_auth_members AS membership
       JOIN pg_roles AS parent ON parent.oid = membership.roleid
       WHERE membership.member = member.oid
         AND parent.rolname = desired.group_name
         AND NOT membership.admin_option
         AND membership.inherit_option
         AND membership.set_option
   )
   OR 1 <> (
       SELECT count(*)
       FROM pg_auth_members AS membership
       WHERE membership.member = member.oid
   )
   OR (
       desired.login_name = 'sms_local_standby_readiness'
       AND NOT EXISTS (
           SELECT 1
           FROM pg_db_role_setting AS setting
           WHERE setting.setrole = member.oid
             AND setting.setdatabase = 0
             AND setting.setconfig =
                 ARRAY['default_transaction_read_only=on']::text[]
       )
   );
SQL
)

[ "$invalid_count" = "0" ] || {
  printf '%s\n' 'error: runtime login role verification failed' >&2
  exit 1
}

printf '%s\n' 'least-privilege local runtime login roles are current' >&2
