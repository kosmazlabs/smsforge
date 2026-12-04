#!/usr/bin/env bash
set -euo pipefail

# Only the disposable RLS database. No real credential is created or revealed.
sms_key_race_dir=$(mktemp -d /tmp/sms-key-v2-race.XXXXXX)
cleanup() {
    case "$sms_key_race_dir" in
        /tmp/sms-key-v2-race.*)
            rm -f -- "$sms_key_race_dir/a" "$sms_key_race_dir/b"
            rmdir -- "$sms_key_race_dir"
            ;;
        *) printf 'refusing unsafe API-key race cleanup\n' >&2 ;;
    esac
}
trap cleanup EXIT HUP INT TERM
sms_key_psql=(psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres)

create_key() {
    "${sms_key_psql[@]}" <<'SQL'
BEGIN;
CREATE FUNCTION pg_temp.create_once() RETURNS boolean LANGUAGE plpgsql SECURITY INVOKER AS $$
BEGIN
    RETURN iam.control_api_key_create_v2(
        'a0802000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
        '50000000-0000-4000-8000-00000000000a','smsk_v1_f1b_race',decode(repeat('8c',32),'hex'),
        1,ARRAY['tenant.read'],ARRAY['192.0.2.0/24'],NULL,NULL,
        statement_timestamp()+interval '1 hour',statement_timestamp()-interval '2 minutes');
EXCEPTION WHEN unique_violation THEN RETURN false;
END;
$$;
DO $$
DECLARE ns text;
BEGIN
    SELECT nspname INTO STRICT ns FROM pg_namespace WHERE oid=pg_my_temp_schema();
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO svc_control_api',ns);
    EXECUTE format('GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA %I TO svc_control_api',ns);
END;
$$;
SET LOCAL app.deployment_id='30000000-0000-4000-8000-000000000001';
SET LOCAL app.actor_id='70000000-0000-4000-8000-000000000002';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.create_once();
COMMIT;
SQL
}
create_key >"$sms_key_race_dir/a" &
sms_key_pid_a=$!
create_key >"$sms_key_race_dir/b" &
sms_key_pid_b=$!
wait "$sms_key_pid_a"
wait "$sms_key_pid_b"
[ "$(sort "$sms_key_race_dir/a" "$sms_key_race_dir/b")" = $'f\nt' ] || {
    printf 'API-key create did not produce exactly one committed key\n' >&2
    exit 1
}

mark_usage() {
    local sms_key_time_delta=$1 sms_key_remote=$2
    "${sms_key_psql[@]}" <<SQL
BEGIN;
SET LOCAL app.deployment_id='30000000-0000-4000-8000-000000000001';
SET LOCAL app.actor_id='';
SET LOCAL ROLE svc_control_api;
SELECT iam.control_api_key_mark_last_used_v2(
    'a0802000-0000-4000-8000-000000000001',statement_timestamp()+interval '$sms_key_time_delta seconds',
    '$sms_key_remote'::inet);
COMMIT;
SQL
}
mark_usage -30 192.0.2.1 >"$sms_key_race_dir/a" &
sms_key_pid_a=$!
mark_usage 1 192.0.2.2 >"$sms_key_race_dir/b" &
sms_key_pid_b=$!
wait "$sms_key_pid_a"
wait "$sms_key_pid_b"
[ "$(sort "$sms_key_race_dir/a" "$sms_key_race_dir/b")" = $'t\nt' ] || {
    printf 'API-key concurrent allowed usage failed\n' >&2
    exit 1
}
sms_key_snapshot=$("${sms_key_psql[@]}" <<'SQL'
SELECT (SELECT count(*) FROM iam.api_keys WHERE id='a0802000-0000-4000-8000-000000000001')||'|'||
       (SELECT count(*) FROM audit.events WHERE target_id='a0802000-0000-4000-8000-000000000001'
           AND event_type='developer.api_key_created')||'|'||
       (SELECT host(last_used_ip) FROM iam.api_keys WHERE id='a0802000-0000-4000-8000-000000000001');
SQL
)
[ "$sms_key_snapshot" = '1|1|192.0.2.2' ] || {
    printf 'API-key race durable key/audit/latest-IP mismatch\n' >&2
    exit 1
}
sms_key_revoked_usage=$("${sms_key_psql[@]}" <<'SQL'
BEGIN;
SET LOCAL app.deployment_id='30000000-0000-4000-8000-000000000001';
SET LOCAL app.actor_id='70000000-0000-4000-8000-000000000002';
SET LOCAL ROLE svc_control_api;
SELECT iam.control_api_key_revoke('a0802000-0000-4000-8000-000000000001',statement_timestamp());
COMMIT;
BEGIN;
SET LOCAL app.deployment_id='30000000-0000-4000-8000-000000000001';
SET LOCAL app.actor_id='';
SET LOCAL ROLE svc_control_api;
SELECT iam.control_api_key_mark_last_used_v2('a0802000-0000-4000-8000-000000000001',statement_timestamp(),'192.0.2.3');
COMMIT;
SQL
)
[ "$sms_key_revoked_usage" = $'t\nf' ] || {
    printf 'API-key post-revocation usage did not fail closed\n' >&2
    exit 1
}
"${sms_key_psql[@]}" -c "DELETE FROM iam.api_keys WHERE id='a0802000-0000-4000-8000-000000000001'"
printf 'IAM API-key v2 concurrency: passed (one key/audit, monotonic latest IP, revoked use denied)\n'
