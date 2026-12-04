#!/usr/bin/env bash
set -euo pipefail

sms_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
sms_node_image="${NODE_IMAGE:-node:24.19.0-bookworm-slim}"
sms_pnpm_version="${PNPM_VERSION:-11.23.0}"
sms_offline="${OFFLINE:-0}"

test -f "$sms_root/pnpm-lock.yaml" || {
  printf 'pnpm-lock.yaml is required; dependency bootstrap never creates an unlocked graph\n' >&2
  exit 1
}

docker image inspect "$sms_node_image" >/dev/null 2>&1 || {
  printf 'missing %s; run make toolchain-pull first\n' "$sms_node_image" >&2
  exit 1
}

mkdir -p "$sms_root/.cache" "$sms_root/.corepack" "$sms_root/.pnpm-bin" "$sms_root/.pnpm-store"

network_args=()
if [ "$sms_offline" = "1" ]; then
  network_args=(--network none)
elif [ "$sms_offline" != "0" ]; then
  printf 'OFFLINE must be 0 or 1\n' >&2
  exit 1
fi

docker run --rm "${network_args[@]}" --user "$(id -u):$(id -g)" -e CI=true -e COREPACK_HOME=/workspace/.corepack -e PNPM_HOME=/workspace/.pnpm-bin -e XDG_CACHE_HOME=/workspace/.cache -e SMS_PNPM_VERSION="$sms_pnpm_version" -e SMS_PNPM_OFFLINE="$sms_offline" -v "$sms_root:/workspace" -w /workspace "$sms_node_image" sh -ec '
  corepack prepare "pnpm@$SMS_PNPM_VERSION" --activate
  test "$(corepack pnpm --version)" = "$SMS_PNPM_VERSION"
  sms_offline_flag=
  if [ "$SMS_PNPM_OFFLINE" = "1" ]; then
    sms_offline_flag=--offline
  fi
  corepack pnpm install --frozen-lockfile --store-dir /workspace/.pnpm-store $sms_offline_flag
  corepack pnpm fetch --frozen-lockfile --store-dir /workspace/.pnpm-store $sms_offline_flag
'

printf 'frontend dependency cache: ready (offline=%s)\n' "$sms_offline"
