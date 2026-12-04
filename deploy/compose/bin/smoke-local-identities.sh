#!/bin/sh

set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$SCRIPT_DIR/lib.sh"

profile=${1:-core}
require_profile "$profile"
require_command docker
require_command jq
require_command openssl

[ -f "$ENV_FILE" ] || die "local environment is missing"
"$SCRIPT_DIR/scan-default-secrets.sh" "$ENV_FILE"
credential_file=$(env_value LOCAL_DEMO_CREDENTIALS_FILE)
"$SCRIPT_DIR/scan-demo-credentials.sh" "$credential_file" >/dev/null

probe_id=$("$SCRIPT_DIR/compose.sh" "$profile" ps -q object-store)
auth_id=$("$SCRIPT_DIR/compose.sh" "$profile" ps -q auth)
db_id=$("$SCRIPT_DIR/compose.sh" "$profile" ps -q db)
[ -n "$probe_id" ] && [ -n "$auth_id" ] && [ -n "$db_id" ] || \
  die "local identity smoke dependencies are not running"

credential_value() {
  key=$1
  count=$(awk -v wanted="$key" 'index($0, wanted "=") == 1 { count++ } END { print count + 0 }' "$credential_file")
  [ "$count" -eq 1 ] || die "local demo credential file is malformed"
  env_value "$key" "$credential_file"
}

demo_password=$(credential_value LOCAL_DEMO_PASSWORD)
publishable_key=$(env_value SUPABASE_PUBLISHABLE_KEY)
login_body=$(jq -cn --arg email 'owner@tenant-a.sms.example.invalid' --arg password "$demo_password" \
  '{email:$email,password:$password}')
demo_password=
unset demo_password

login=$(printf '%s' "$login_body" | docker exec -i "$probe_id" curl -fsS \
  'http://api-gw:8000/auth/v1/token?grant_type=password' \
  -H "apikey: $publishable_key" -H 'Content-Type: application/json' \
  --data-binary @-)
login_body=
unset login_body
access_token=$(printf '%s' "$login" | jq -er '.access_token | select(type == "string" and length > 100)') || \
  die "deterministic owner password login did not return an access token"
subject=$(printf '%s' "$login" | jq -er '.user.id') || die "password login user is missing"
[ "$subject" = '70000000-0000-4000-8000-000000000002' ] || \
  die "password login returned a non-deterministic subject"
login=
unset login

header_segment=${access_token%%.*}
case $((${#header_segment} % 4)) in
  0) padding= ;;
  2) padding='==' ;;
  3) padding='=' ;;
  *) die "local session JWT header has invalid base64url length" ;;
esac
header=$(printf '%s%s' "$header_segment" "$padding" | tr '_-' '/+' | openssl base64 -d -A 2>/dev/null)
[ "$(printf '%s' "$header" | jq -r '.alg // empty')" = ES256 ] || \
  die "deterministic password session is not signed with ES256"
[ -n "$(printf '%s' "$header" | jq -r '.kid // empty')" ] || \
  die "deterministic password session has no signing key id"
header=
unset header

# Exercise the real gateway -> PostgREST -> auth.uid()/RLS path with the
# password-issued JWT. These bounded, read-only API calls prove that the
# authenticated subject resolves only its own profile/membership/permissions;
# a direct SQL check alone would not cover JWT propagation through PostgREST.
#
# The bearer is streamed to a short-lived shell inside the probe container and
# read before curl starts. It is never placed in host or container process argv.
postgrest_get() {
  [ "$#" -eq 1 ] || die "invalid PostgREST GET probe"
  printf '%s\n' "$access_token" | docker exec -i "$probe_id" sh -ceu '
    IFS= read -r token
    exec curl -fsS "$1" \
      -H "apikey: $2" \
      -H "Authorization: Bearer $token"
  ' postgrest-get "$1" "$publishable_key"
}

postgrest_post() {
  [ "$#" -eq 2 ] || die "invalid PostgREST POST probe"
  {
    printf '%s\n' "$access_token"
    printf '%s' "$2"
  } | docker exec -i "$probe_id" sh -ceu '
    IFS= read -r token
    exec curl -fsS "$1" \
      -H "apikey: $2" \
      -H "Authorization: Bearer $token" \
      -H "Content-Type: application/json" --data-binary @-
  ' postgrest-post "$1" "$publishable_key"
}

readonly tenant_a_id=40000000-0000-4000-8000-00000000000a
readonly tenant_b_id=40000000-0000-4000-8000-00000000000b

profile=$(postgrest_get 'http://api-gw:8000/rest/v1/my_profile?select=id')
[ "$(printf '%s' "$profile" | jq -er --arg subject "$subject" \
  'if type == "array" and length == 1 and .[0].id == $subject then "owned" else empty end')" = owned ] || \
  die "PostgREST profile scope did not resolve exactly the authenticated subject"

memberships=$(postgrest_post 'http://api-gw:8000/rest/v1/rpc/my_memberships' '{}')
[ "$(printf '%s' "$memberships" | jq -er --arg tenant_id "$tenant_a_id" \
  'if type == "array" and length == 1 and .[0].tenant_id == $tenant_id and .[0].role_code == "tenant_owner" then "scoped" else empty end')" = scoped ] || \
  die "PostgREST membership scope was not exactly tenant A owner"

tenant_a_body=$(jq -cn --arg tenant_id "$tenant_a_id" '{p_tenant_id:$tenant_id}')
tenant_a_permissions=$(postgrest_post \
  'http://api-gw:8000/rest/v1/rpc/my_permissions' "$tenant_a_body")
printf '%s' "$tenant_a_permissions" | jq -e \
  'type == "array" and any(.[]; .permission_code == "contacts.read")' >/dev/null || \
  die "PostgREST did not return the seeded tenant A contact permission"

tenant_b_body=$(jq -cn --arg tenant_id "$tenant_b_id" '{p_tenant_id:$tenant_id}')
tenant_b_permissions=$(postgrest_post \
  'http://api-gw:8000/rest/v1/rpc/my_permissions' "$tenant_b_body")
printf '%s' "$tenant_b_permissions" | jq -e 'type == "array" and length == 0' >/dev/null || \
  die "PostgREST permissions crossed into tenant B"

access_token=
profile=
memberships=
tenant_a_body=
tenant_a_permissions=
tenant_b_body=
tenant_b_permissions=
unset access_token profile memberships tenant_a_body tenant_a_permissions tenant_b_body tenant_b_permissions

runtime_password=$(env_value RUNTIME_CONTROL_API_PASSWORD)
membership_result=$(docker exec -i -e PGPASSWORD="$runtime_password" "$db_id" \
  psql -X -At -F '|' -v ON_ERROR_STOP=1 -h 127.0.0.1 -U sms_local_control_api -d postgres <<'SQL'
BEGIN;
SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.actor_id', '70000000-0000-4000-8000-000000000002', true);
SELECT 'tenant_a', count(*) FROM iam.control_resolve_active_membership(
  '70000000-0000-4000-8000-000000000002',
  '40000000-0000-4000-8000-00000000000a', statement_timestamp()
);
SELECT 'tenant_b', count(*) FROM iam.control_resolve_active_membership(
  '70000000-0000-4000-8000-000000000002',
  '40000000-0000-4000-8000-00000000000b', statement_timestamp()
);
SELECT 'tenant_pending', count(*) FROM iam.control_resolve_active_membership(
  '70000000-0000-4000-8000-000000000002',
  '40000000-0000-4000-8000-00000000000c', statement_timestamp()
);
COMMIT;
SQL
)
runtime_password=
unset runtime_password
printf '%s\n' "$membership_result" | grep -qx 'tenant_a|1' || \
  die "owner membership was not resolved for its authoritative tenant"
printf '%s\n' "$membership_result" | grep -qx 'tenant_b|0' || \
  die "owner membership crossed into tenant B"
printf '%s\n' "$membership_result" | grep -qx 'tenant_pending|0' || \
  die "owner membership crossed into the pending tenant"

printf '%s\n' 'deterministic_password_login=success token_alg=ES256 subject_exact=true'
printf '%s\n' 'membership_scope=tenant_a:1 tenant_b:0 tenant_pending:0'
printf '%s\n' 'postgrest_identity_scope=profile:1 memberships:tenant_a_only permissions:tenant_b_empty'
