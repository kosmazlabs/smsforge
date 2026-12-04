#!/bin/sh

set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$SCRIPT_DIR/lib.sh"

credential_file=${1:-${LOCAL_DEMO_CREDENTIALS_FILE:-$LOCAL_DIR/demo-credentials.env}}
[ -f "$credential_file" ] || die "local demo credential file is missing"
[ "$(stat -c '%a' "$credential_file" 2>/dev/null || true)" = "600" ] || \
  die "local demo credential file must have mode 0600"
[ "$(stat -c '%u' "$credential_file" 2>/dev/null || true)" = "$(id -u)" ] || \
  die "local demo credential file must be owned by the invoking local user"

credential_value() {
  key=$1
  count=$(awk -v wanted="$key" 'index($0, wanted "=") == 1 { count++ } END { print count + 0 }' "$credential_file")
  [ "$count" -eq 1 ] || return 1
  env_value "$key" "$credential_file"
}

password=$(credential_value LOCAL_DEMO_PASSWORD 2>/dev/null || true)
api_key=$(credential_value LOCAL_DEMO_API_KEY 2>/dev/null || true)
smpp_password=$(credential_value LOCAL_DEMO_SMPP_PASSWORD 2>/dev/null || true)

[ "$(awk 'END { print NR + 0 }' "$credential_file")" -eq 3 ] || \
  die "local demo credential file must contain exactly three entries"
[ "${#password}" -ge 28 ] && [ "${#password}" -le 128 ] || \
  die "LOCAL_DEMO_PASSWORD does not meet the length contract"
printf '%s' "$password" | grep -Eq '[A-Z]' || die "LOCAL_DEMO_PASSWORD requires uppercase"
printf '%s' "$password" | grep -Eq '[a-z]' || die "LOCAL_DEMO_PASSWORD requires lowercase"
printf '%s' "$password" | grep -Eq '[0-9]' || die "LOCAL_DEMO_PASSWORD requires a digit"
printf '%s' "$password" | grep -Eq '[!@%+=.,:-]' || die "LOCAL_DEMO_PASSWORD requires punctuation"
printf '%s' "$password" | grep -Eq '^[A-Za-z0-9_!@%+=.,:-]+$' || \
  die "LOCAL_DEMO_PASSWORD contains unsupported bytes"

printf '%s' "$api_key" | grep -Eq '^smsk_v1_[A-Za-z0-9_-]{12}_[A-Za-z0-9_-]{43}$' || \
  die "LOCAL_DEMO_API_KEY has an invalid shape"
[ "${#smpp_password}" -ge 24 ] && [ "${#smpp_password}" -le 72 ] || \
  die "LOCAL_DEMO_SMPP_PASSWORD does not meet the length contract"
printf '%s' "$smpp_password" | grep -Eq '^[A-Za-z0-9_!@%+=.,:-]+$' || \
  die "LOCAL_DEMO_SMPP_PASSWORD contains unsupported bytes"

for marker in change-me password123 secret123 generated-by-bootstrap; do
  if grep -F -i "$marker" "$credential_file" >/dev/null 2>&1; then
    die "local demo credential file contains a forbidden placeholder"
  fi
done

note "local demo credential file passed shape and permission checks (values not printed)"
