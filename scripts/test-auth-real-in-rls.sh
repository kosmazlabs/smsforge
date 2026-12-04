#!/usr/bin/env bash
set -euo pipefail
set +x
umask 077
sms_auth_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
sms_auth_db=${1:?runner-owned disposable RLS container required}
[[ "$sms_auth_db" =~ ^sms-platform-rls-$(id -u)-[0-9]+$ ]] || { printf 'refusing non-RLS database\n' >&2; exit 1; }
[ "$(docker inspect "$sms_auth_db" --format '{{.HostConfig.NetworkMode}}')" = none ] || {
    printf 'Auth acceptance requires a network-none database namespace\n' >&2; exit 1;
}
sms_auth_dir=$(mktemp -d /tmp/sms-auth-real.XXXXXX)
sms_auth_container="sms-auth-real-$(id -u)-$$"
sms_auth_started=0
cleanup() {
    if [ "$sms_auth_started" -eq 1 ]; then docker rm -f "$sms_auth_container" >/dev/null 2>&1 || true; fi
    case "$sms_auth_dir" in /tmp/sms-auth-real.*) rm -rf -- "$sms_auth_dir" ;; esac
}
trap cleanup EXIT HUP INT TERM
sms_auth_image="${AUTH_IMAGE:-supabase/gotrue:v2.189.0}"
sms_go_image="${GO_IMAGE:-golang:1.26.7-bookworm}"
sms_node_image="${NODE_IMAGE:-node:24.19.0-bookworm-slim}"
mkdir -p "$sms_auth_root/.cache/go-build"
for sms_test_image in "$sms_auth_image" "$sms_go_image" "$sms_node_image"; do
    docker image inspect "$sms_test_image" >/dev/null 2>&1 || { printf 'required offline test image unavailable\n' >&2; exit 1; }
done
docker run --rm --network none --user "$(id -u):$(id -g)" --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --mount "type=bind,source=$sms_auth_root/tests/auth-real,target=/source,readonly" \
    --mount "type=bind,source=$sms_auth_dir,target=/run/auth-real" \
    "$sms_node_image" node /source/generate-config.cjs /run/auth-real
docker exec -i "$sms_auth_db" psql -X -q -v ON_ERROR_STOP=1 -U supabase_admin -d postgres < "$sms_auth_dir/setup.sql"
docker run -d --rm --name "$sms_auth_container" --network "container:$sms_auth_db" \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true --cpus 2 --memory 512m \
    --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m --env-file "$sms_auth_dir/auth.env" "$sms_auth_image" >/dev/null
sms_auth_started=1
docker run --rm --network "container:$sms_auth_db" --user "$(id -u):$(id -g)" --read-only \
    --cap-drop ALL --security-opt no-new-privileges:true --cpus 4 --memory 4g \
    --tmpfs /tmp:rw,exec,nosuid,size=2g \
    --mount "type=bind,source=$sms_auth_root,target=/workspace,readonly" \
    --mount "type=bind,source=$sms_auth_dir,target=/run/auth-real,readonly" \
    --mount "type=bind,source=$sms_auth_root/.cache/go-build,target=/go-cache" \
    --env GOCACHE=/go-cache --env GOPROXY=off --env GOSUMDB=off --env SMS_REAL_AUTH_TEST=1 \
    --workdir /workspace "$sms_go_image" go test -count=1 -v -timeout=10m ./tests/auth-real
printf 'Real GoTrue + PostgreSQL + normal Go Auth runtime acceptance: passed (no host ports, no external network)\n'
