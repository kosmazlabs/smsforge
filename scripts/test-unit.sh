#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
go_image="${GO_IMAGE:-golang:1.26.7-bookworm}"
node_image="${NODE_IMAGE:-node:24.19.0-bookworm-slim}"
work_dir="$(mktemp -d /tmp/sms-platform-unit.XXXXXX)"

cleanup() {
  case "$work_dir" in
    /tmp/sms-platform-unit.*) rm -rf -- "$work_dir" ;;
    *) printf 'refusing unsafe unit-test cleanup path\n' >&2 ;;
  esac
}
trap cleanup EXIT HUP INT TERM

docker image inspect "$go_image" >/dev/null 2>&1 || {
  printf 'missing %s; run make toolchain-pull\n' "$go_image" >&2
  exit 1
}

mkdir -p "$work_dir/go"
cp -a "$root/go.mod" "$root/go.sum" "$root/vendor" "$root/cmd" "$root/internal" "$work_dir/go/"
mkdir -p "$work_dir/go/tests"
cp "$root/tests/phase8-load-profiles.json" "$work_dir/go/tests/"

docker run --rm \
  --network none \
  --user "$(id -u):$(id -g)" \
  -e GOCACHE=/tmp/go-cache \
  -e GOMODCACHE=/tmp/go-mod-cache \
  -v "$work_dir/go:/workspace:ro" \
  -w /workspace \
  "$go_image" sh -ec '
    unformatted="$(gofmt -l cmd internal)"
    test -z "$unformatted" || {
      printf "gofmt required:\n%s\n" "$unformatted" >&2
      exit 1
    }
    go vet -mod=vendor ./...
    go test -mod=vendor -race ./...
  '

if [ -f "$root/apps/web/package.json" ]; then
  docker image inspect "$node_image" >/dev/null 2>&1 || {
    printf 'missing %s; run make toolchain-pull\n' "$node_image" >&2
    exit 1
  }
  test -f "$root/pnpm-lock.yaml" || {
    printf 'pnpm-lock.yaml is required before frontend unit tests can run\n' >&2
    exit 1
  }
  test -d "$root/.pnpm-store" || {
    printf 'offline pnpm store is missing; run the dependency bootstrap target first\n' >&2
    exit 1
  }
  test -d "$root/.corepack" || {
    printf 'pinned Corepack cache is missing; run the dependency bootstrap target first\n' >&2
    exit 1
  }
  test -d "$root/.cache/pnpm" || {
    printf 'offline pnpm metadata cache is missing; run the dependency bootstrap target first\n' >&2
    exit 1
  }
  mkdir -p "$work_dir/web/apps/web"
  cp "$root/pnpm-workspace.yaml" "$root/pnpm-lock.yaml" "$work_dir/web/"
  mkdir -p "$work_dir/web/.cache"
  cp -a "$root/.cache/pnpm" "$work_dir/web/.cache/"
  tar -C "$root/apps/web" --exclude='./node_modules' --exclude='./dist' -cf - . \
    | tar -C "$work_dir/web/apps/web" -xf -
  docker run --rm \
    --network none \
    --user "$(id -u):$(id -g)" \
    -e COREPACK_HOME=/workspace/.corepack \
    -e XDG_CACHE_HOME=/workspace/.cache \
    -v "$work_dir/web:/workspace" \
    -v "$root/.pnpm-store:/workspace/.pnpm-store" \
    -v "$root/.corepack:/workspace/.corepack" \
    -w /workspace \
    "$node_image" sh -ec '
      test "$(corepack pnpm --version)" = "11.23.0"
      corepack pnpm install --offline --frozen-lockfile --store-dir /workspace/.pnpm-store
      corepack pnpm --filter @sms-platform/web typecheck
      corepack pnpm --filter @sms-platform/web test
      corepack pnpm --filter @sms-platform/web build
    '
fi
