#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NODE_IMAGE="${NODE_IMAGE:-node:24.19.0-bookworm-slim}"
BROWSER_IMAGE="${BROWSER_IMAGE:-zenika/alpine-chrome:with-puppeteer}"
WORK_DIR="$(mktemp -d /tmp/sms-platform-e2e.XXXXXX)"

cleanup() {
  case "${WORK_DIR}" in
    /tmp/sms-platform-e2e.*) rm -rf -- "${WORK_DIR}" ;;
    *) printf '%s\n' 'refusing unsafe e2e cleanup path' >&2 ;;
  esac
}
trap cleanup EXIT HUP INT TERM

for required in \
  "${PROJECT_ROOT}/pnpm-workspace.yaml" \
  "${PROJECT_ROOT}/pnpm-lock.yaml" \
  "${PROJECT_ROOT}/tests/e2e/browser.cjs"; do
  if [[ ! -f "${required}" ]]; then
    printf 'E2E fixture is missing: %s\n' "${required}" >&2
    exit 2
  fi
done
for required_dir in \
  "${PROJECT_ROOT}/.pnpm-store" \
  "${PROJECT_ROOT}/.corepack" \
  "${PROJECT_ROOT}/.cache/pnpm"; do
  if [[ ! -d "${required_dir}" ]]; then
    printf '%s\n' 'Offline frontend dependency cache is missing. Run make deps first.' >&2
    exit 2
  fi
done

mkdir -p "${WORK_DIR}/apps/web" "${WORK_DIR}/tests/e2e" "${WORK_DIR}/.cache"
cp "${PROJECT_ROOT}/pnpm-workspace.yaml" "${PROJECT_ROOT}/pnpm-lock.yaml" "${WORK_DIR}/"
cp "${PROJECT_ROOT}/tests/e2e/browser.cjs" "${WORK_DIR}/tests/e2e/"
cp -a "${PROJECT_ROOT}/.cache/pnpm" "${WORK_DIR}/.cache/"
tar -C "${PROJECT_ROOT}/apps/web" --exclude='./node_modules' --exclude='./dist' -cf - . |
  tar -C "${WORK_DIR}/apps/web" -xf -

if ! docker image inspect "${NODE_IMAGE}" >/dev/null 2>&1; then
  printf 'Missing %s; run make toolchain-pull\n' "${NODE_IMAGE}" >&2
  exit 2
fi

docker run --rm --network none --user "$(id -u):$(id -g)" \
  -e COREPACK_HOME=/workspace/.corepack \
  -e XDG_CACHE_HOME=/workspace/.cache \
  -v "${WORK_DIR}:/workspace" \
  -v "${PROJECT_ROOT}/.pnpm-store:/workspace/.pnpm-store" \
  -v "${PROJECT_ROOT}/.corepack:/workspace/.corepack" \
  -w /workspace \
  "${NODE_IMAGE}" \
  sh -ec '
    node --check /workspace/tests/e2e/browser.cjs
    test "$(corepack pnpm --version)" = "11.23.0"
    corepack pnpm install --offline --frozen-lockfile --store-dir /workspace/.pnpm-store
    corepack pnpm --filter @sms-platform/web typecheck
    corepack pnpm --filter @sms-platform/web build
  '

docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
  --shm-size 256m --tmpfs /tmp:rw,nosuid,nodev,size=256m \
  -v "${WORK_DIR}:/workspace:ro" \
  -w /workspace/tests/e2e \
  "${BROWSER_IMAGE}" \
  node browser.cjs
