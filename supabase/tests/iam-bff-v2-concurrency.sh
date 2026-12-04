#!/usr/bin/env bash
set -euo pipefail

# Disposable SQL-test database only. Two independent PostgreSQL connections
# consume the same credential; exactly one replacement may be committed.
sms_iam_test_dir=$(mktemp -d /tmp/sms-iam-v2-race.XXXXXX)
cleanup() {
    case "$sms_iam_test_dir" in
        /tmp/sms-iam-v2-race.*)
            rm -f -- "$sms_iam_test_dir/a" "$sms_iam_test_dir/b"
            rmdir -- "$sms_iam_test_dir"
            ;;
        *) printf 'refusing unsafe IAM test cleanup\n' >&2 ;;
    esac
}
trap cleanup EXIT HUP INT TERM
sms_iam_psql=(psql -X -q -v ON_ERROR_STOP=1 -U supabase_admin -d postgres)

"${sms_iam_psql[@]}" <<'SQL'
BEGIN;
INSERT INTO auth.users(id) VALUES ('a0792000-0000-4000-8000-000000000001');
INSERT INTO iam.profiles(id) VALUES ('a0792000-0000-4000-8000-000000000001');
SET LOCAL app.deployment_id = '30000000-0000-4000-8000-000000000001';
SET LOCAL app.actor_id = 'a0792000-0000-4000-8000-000000000001';
SET LOCAL ROLE svc_control_api;
SELECT iam.control_bff_session_create_v2(
    decode(repeat('91',32),'hex'),decode(repeat('92',32),'hex'),
    'a0792000-0000-4000-8000-000000000001','a0792000-0000-4000-8000-000000000002',
    statement_timestamp(),statement_timestamp()+interval '1 hour');
COMMIT;
SQL

rotate() {
    local session_byte=$1 csrf_byte=$2
    "${sms_iam_psql[@]}" -At <<SQL
BEGIN;
SET LOCAL app.deployment_id = '30000000-0000-4000-8000-000000000001';
SET LOCAL app.actor_id = '';
SET LOCAL ROLE svc_control_api;
SELECT iam.control_bff_session_rotate_v2(
    decode(repeat('91',32),'hex'),decode(repeat('$session_byte',32),'hex'),
    decode(repeat('$csrf_byte',32),'hex'),statement_timestamp(),statement_timestamp()+interval '1 hour');
COMMIT;
SQL
}
rotate 93 94 >"$sms_iam_test_dir/a" &
sms_iam_pid_a=$!
rotate 95 96 >"$sms_iam_test_dir/b" &
sms_iam_pid_b=$!
wait "$sms_iam_pid_a"
wait "$sms_iam_pid_b"
sms_iam_results=$(sort "$sms_iam_test_dir/a" "$sms_iam_test_dir/b")
[ "$sms_iam_results" = $'f\nt' ] || {
    printf 'IAM v2 concurrent rotation did not produce exactly one winner\n' >&2
    exit 1
}
sms_iam_snapshot=$("${sms_iam_psql[@]}" -At <<'SQL'
SELECT count(*)||'|'||count(*) FILTER (WHERE revoked_at IS NULL)||'|'||
       count(*) FILTER (WHERE rotated_from_hash=decode(repeat('91',32),'hex'))||'|'||
       count(*) FILTER (WHERE subject_id='a0792000-0000-4000-8000-000000000001'
                         AND auth_session_id='a0792000-0000-4000-8000-000000000002')
FROM iam.bff_sessions WHERE subject_id='a0792000-0000-4000-8000-000000000001';
SQL
)
[ "$sms_iam_snapshot" = '2|1|1|2' ] || {
    printf 'IAM v2 concurrent rotation durable state mismatch\n' >&2
    exit 1
}
"${sms_iam_psql[@]}" <<'SQL'
BEGIN;
DELETE FROM iam.bff_sessions WHERE subject_id='a0792000-0000-4000-8000-000000000001'
    AND rotated_from_hash IS NOT NULL;
DELETE FROM iam.bff_sessions WHERE subject_id='a0792000-0000-4000-8000-000000000001';
DELETE FROM iam.profiles WHERE id='a0792000-0000-4000-8000-000000000001';
DELETE FROM auth.users WHERE id='a0792000-0000-4000-8000-000000000001';
COMMIT;
SQL
printf 'IAM v2 concurrent rotation: passed (one winner, one active replacement, unchanged subject/session)\n'
