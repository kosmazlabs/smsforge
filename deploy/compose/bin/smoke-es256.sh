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

probe_id=$("$SCRIPT_DIR/compose.sh" "$profile" ps -q object-store)
auth_id=$("$SCRIPT_DIR/compose.sh" "$profile" ps -q auth)
db_id=$("$SCRIPT_DIR/compose.sh" "$profile" ps -q db)
[ -n "$probe_id" ] && [ -n "$auth_id" ] && [ -n "$db_id" ] || die "Auth smoke dependencies are not running"

docker exec "$auth_id" sh -c 'test -n "$GOTRUE_JWT_KEYS"' || die "Auth does not have asymmetric signing keys"
anon_key=$(env_value ANON_KEY)
api_base=http://api-gw:8000

jwks=$(docker exec "$probe_id" curl -fsS "$api_base/auth/v1/.well-known/jwks.json")
ec_p256=$(printf '%s' "$jwks" | jq '[.keys[] | select(.kty == "EC" and .crv == "P-256" and .alg == "ES256" and (.x | length) > 0 and (.y | length) > 0)] | length')
private_or_oct=$(printf '%s' "$jwks" | jq '[.keys[] | select(has("d") or .kty == "oct")] | length')
[ "$ec_p256" -ge 1 ] || die "public JWKS does not contain an EC P-256 ES256 key"
[ "$private_or_oct" -eq 0 ] || die "public JWKS exposed private or symmetric key material"

smoke_email="es256-smoke-$(date +%s)-$$@example.test"
smoke_password="Local-Smoke-$(openssl rand -hex 12)"
cleanup_user() {
  docker exec "$db_id" psql -X -U supabase_admin -d postgres \
    -c "DELETE FROM auth.users WHERE email LIKE 'es256-smoke-%@example.test';" >/dev/null 2>&1 || true
}
trap cleanup_user EXIT HUP INT TERM

signup=$(docker exec "$probe_id" curl -sS "$api_base/auth/v1/signup" \
  -H "apikey: $anon_key" \
  -H 'Content-Type: application/json' \
  --data "{\"email\":\"$smoke_email\",\"password\":\"$smoke_password\"}")
[ -n "$(printf '%s' "$signup" | jq -r '.user.id // empty')" ] || die "local Auth signup smoke failed"

login=$(docker exec "$probe_id" curl -sS "$api_base/auth/v1/token?grant_type=password" \
  -H "apikey: $anon_key" \
  -H 'Content-Type: application/json' \
  --data "{\"email\":\"$smoke_email\",\"password\":\"$smoke_password\"}")
access_token=$(printf '%s' "$login" | jq -r '.access_token // empty')
[ -n "$access_token" ] || die "local Auth password login smoke failed"

header_segment=${access_token%%.*}
case $((${#header_segment} % 4)) in
  0) padding= ;;
  2) padding='==' ;;
  3) padding='=' ;;
  *) die "session JWT header has invalid base64url length" ;;
esac
header=$(printf '%s%s' "$header_segment" "$padding" | tr '_-' '/+' | openssl base64 -d -A 2>/dev/null)
algorithm=$(printf '%s' "$header" | jq -r '.alg // empty')
kid=$(printf '%s' "$header" | jq -r '.kid // empty')
[ "$algorithm" = ES256 ] || die "session JWT algorithm is not strict ES256"
[ -n "$kid" ] || die "session JWT does not identify its asymmetric signing key"

rest_status=$(docker exec "$probe_id" curl -sS -o /dev/null -w '%{http_code}' "$api_base/rest/v1/" \
  -H "apikey: $anon_key" \
  -H "Authorization: Bearer $access_token")
[ "$rest_status" != 401 ] && [ "$rest_status" != 500 ] || die "PostgREST rejected the ES256 session signature"

printf 'jwks_http=200 ec_p256_es256_keys=%s private_or_oct_keys=%s\n' "$ec_p256" "$private_or_oct"
printf 'password_login=success token_alg=ES256 token_kid_present=true\n'
printf 'postgrest_session_token_http=%s (signature accepted; authorization may be policy-limited)\n' "$rest_status"
