#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HELM_VERSION="${HELM_VERSION:-4.2.3}"
HELM_CACHE_ROOT="${HELM_CACHE_ROOT:-${PROJECT_ROOT}/.cache/toolchains/helm}"
DESTINATION="${HELM_CACHE_ROOT}/v${HELM_VERSION}/helm"

if [[ "${HELM_VERSION}" != "4.2.3" ]]; then
  printf '%s\n' 'HELM_VERSION must match the reviewed version 4.2.3 in versions.lock.' >&2
  exit 2
fi

case "$(uname -m)" in
  x86_64)
    archive_arch=amd64
    expected_sha256=e9b88b4ee95b18c706839c28d3a0220e5bc470e9cd9262410c90793c45ff8b7c
    ;;
  aarch64|arm64)
    archive_arch=arm64
    expected_sha256=21abd9354d39b2cd79a8d76be6912cd137a983cbf997193503fb8a6a6e2f2785
    ;;
  *)
    printf 'Unsupported Helm toolchain architecture: %s\n' "$(uname -m)" >&2
    exit 2
    ;;
esac

if [[ -x "${DESTINATION}" ]]; then
  actual_version="$(${DESTINATION} version --short)"
  if [[ "${actual_version}" == "v${HELM_VERSION}+g43e8b7f" ]]; then
    printf 'Helm toolchain already verified: %s\n' "${DESTINATION}"
    exit 0
  fi
  printf 'Cached Helm binary has unexpected version: %s\n' "${actual_version}" >&2
  exit 1
fi

command -v curl >/dev/null 2>&1 || {
  printf '%s\n' 'curl is required to bootstrap the pinned Helm toolchain.' >&2
  exit 1
}

temporary_directory="$(mktemp -d -t sms-platform-helm.XXXXXX)"
cleanup() {
  rm -rf -- "${temporary_directory}"
}
trap cleanup EXIT

archive="${temporary_directory}/helm-v${HELM_VERSION}-linux-${archive_arch}.tar.gz"
curl --fail --location --proto '=https' --tlsv1.2 \
  "https://get.helm.sh/helm-v${HELM_VERSION}-linux-${archive_arch}.tar.gz" \
  --output "${archive}"

actual_sha256="$(sha256sum "${archive}" | awk '{print $1}')"
if [[ "${actual_sha256}" != "${expected_sha256}" ]]; then
  printf 'Helm archive checksum mismatch: expected %s, got %s\n' \
    "${expected_sha256}" "${actual_sha256}" >&2
  exit 1
fi

tar -xzf "${archive}" -C "${temporary_directory}"
mkdir -p -- "$(dirname "${DESTINATION}")"
install -m 0755 "${temporary_directory}/linux-${archive_arch}/helm" "${DESTINATION}"

actual_version="$(${DESTINATION} version --short)"
if [[ "${actual_version}" != "v${HELM_VERSION}+g43e8b7f" ]]; then
  printf 'Installed Helm binary has unexpected version: %s\n' "${actual_version}" >&2
  exit 1
fi
printf 'Helm toolchain verified: %s\n' "${DESTINATION}"
