#!/bin/sh

set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$SCRIPT_DIR/lib.sh"

profile=${1:-core}
require_profile "$profile"
require_command awk
require_command docker
require_command id

[ -f "$ENV_FILE" ] || die "local environment is missing"
[ "$(stat -c '%a' "$ENV_FILE" 2>/dev/null || true)" = "600" ] || die "local environment must have mode 0600"

node_image=$(env_value NODE_IMAGE "$ENV_FILE" 2>/dev/null || printf '%s' 'node:24.19.0-bookworm-slim')
runtime_uid=$(id -u)
runtime_gid=$(id -g)

node_ok() {
  command -v node >/dev/null 2>&1 || return 1
  major=$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || true)
  [ -n "$major" ] && [ "$major" -ge 16 ] 2>/dev/null
}

ensure_node_image() {
  if docker image inspect "$node_image" >/dev/null 2>&1; then
    return 0
  fi
  [ "$profile" != "offline" ] || die "offline ES256 bootstrap requires preloaded image: $node_image"
  note "pulling exact Node image required for one-time local ES256 bootstrap"
  docker pull "$node_image" >/dev/null
}

run_node() {
  script=$1
  shift
  if node_ok; then
    node "$SCRIPT_DIR/$script" "$@"
    return
  fi
  ensure_node_image
  docker run --rm -i \
    --network none \
    --read-only \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    --pids-limit 64 \
    --memory 256m \
    --user "$runtime_uid:$runtime_gid" \
    -v "$SCRIPT_DIR:/scripts:ro" \
    "$node_image" node "/scripts/$script" "$@"
}

validate_env() {
  file=$1
  if node_ok; then
    node "$SCRIPT_DIR/validate-auth-keys.js" "$file"
    return
  fi
  ensure_node_image
  docker run --rm \
    --network none \
    --read-only \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    --pids-limit 64 \
    --memory 256m \
    --user "$runtime_uid:$runtime_gid" \
    -v "$SCRIPT_DIR:/scripts:ro" \
    -v "$file:/input.env:ro" \
    "$node_image" node /scripts/validate-auth-keys.js /input.env
}

auth_key_names='SUPABASE_PUBLISHABLE_KEY SUPABASE_SECRET_KEY ANON_KEY_ASYMMETRIC SERVICE_ROLE_KEY_ASYMMETRIC JWT_KEYS JWT_JWKS'
present=0
missing=0
for key in $auth_key_names; do
  value=$(env_value "$key" "$ENV_FILE" 2>/dev/null || true)
  if [ -n "$value" ]; then
    present=$((present + 1))
  else
    missing=$((missing + 1))
  fi
done

if [ "$missing" -eq 0 ]; then
  validate_env "$ENV_FILE"
  exit 0
fi

[ "$present" -eq 0 ] || die "ES256 auth key set is partial; refusing implicit rotation or repair"
jwt_secret=$(env_value JWT_SECRET "$ENV_FILE" 2>/dev/null || true)
[ "${#jwt_secret}" -ge 32 ] || die "JWT_SECRET must exist before ES256 auth keys are generated"

umask 077
auth_tmp=$(mktemp "$LOCAL_DIR/.auth-keys.tmp.XXXXXX")
env_tmp=$(mktemp "$LOCAL_DIR/.env.es256.tmp.XXXXXX")
cleanup() {
  rm -f "$auth_tmp" "$env_tmp"
}
trap cleanup EXIT HUP INT TERM

printf '%s' "$jwt_secret" | run_node auth-keys.js >"$auth_tmp"
chmod 600 "$auth_tmp"

awk -v required="$auth_key_names" '
  NR == FNR {
    separator = index($0, "=")
    if (separator > 1) {
      key = substr($0, 1, separator - 1)
      generated[key] = substr($0, separator + 1)
    }
    next
  }
  {
    separator = index($0, "=")
    key = separator > 1 ? substr($0, 1, separator - 1) : ""
    if (key in generated) {
      print key "=" generated[key]
      seen[key] = 1
    } else {
      print
    }
  }
  END {
    count = split(required, names, " ")
    for (i = 1; i <= count; i++) {
      key = names[i]
      if (!(key in generated)) exit 65
      if (!(key in seen)) print key "=" generated[key]
    }
  }
' "$auth_tmp" "$ENV_FILE" >"$env_tmp"

chmod 600 "$env_tmp"
validate_env "$env_tmp"
mv "$env_tmp" "$ENV_FILE"
env_tmp=
rm -f "$auth_tmp"
auth_tmp=
trap - EXIT HUP INT TERM
note "generated replay-safe local ES256 auth key material"
