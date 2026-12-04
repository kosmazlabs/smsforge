#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

platforms="${PLATFORMS:-linux/amd64,linux/arm64}"
case "$platforms" in
  linux/amd64,linux/arm64|linux/arm64,linux/amd64) ;;
  *) printf 'PLATFORMS must contain exactly linux/amd64 and linux/arm64\n' >&2; exit 2 ;;
esac

command -v docker >/dev/null 2>&1 || { printf 'docker is required\n' >&2; exit 1; }
docker buildx version >/dev/null

builder="sms-platform-multiarch-$$"
cleanup() {
  docker buildx rm "$builder" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

docker buildx create --name "$builder" --driver docker-container >/dev/null
docker buildx inspect --builder "$builder" --bootstrap >/dev/null

build=(docker buildx build --builder "$builder" --platform "$platforms" --output type=cacheonly)

for service in control-api message-api pipeline-worker provider-gateway smpp-server integration-gateway smsforge-cli; do
  "${build[@]}" \
    --file deploy/compose/Dockerfile.backend \
    --build-arg "SERVICE=$service" \
    --build-arg "VERSION=ci" \
    --build-arg "COMMIT=${GITHUB_SHA:-local}" \
    --build-arg "BUILD_TIME=reproducible" \
    .
done

"${build[@]}" --file deploy/compose/Dockerfile.web .

printf 'multi-architecture build: passed (%s; 7 Go services and web)\n' "$platforms"
