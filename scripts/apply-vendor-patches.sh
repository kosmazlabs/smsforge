#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd -P)"
TARGET="${REPOSITORY_ROOT}/vendor/github.com/twmb/franz-go/pkg/kgo/source.go"
PATCH_FILE="${REPOSITORY_ROOT}/patches/franz-go-v1.21.6-codec-none-preflight.patch"
MODULES_FILE="${REPOSITORY_ROOT}/vendor/modules.txt"

if [[ ! -f "${TARGET}" || ! -f "${PATCH_FILE}" || ! -f "${MODULES_FILE}" ]]; then
  printf '%s\n' 'vendor tree or pinned patch is missing; run go mod vendor first' >&2
  exit 2
fi
if ! grep -Fqx '# github.com/twmb/franz-go v1.21.6' "${MODULES_FILE}"; then
  printf '%s\n' 'refusing to patch an unreviewed franz-go version' >&2
  exit 2
fi

markers=(
  'func preflightRawRecords(in []byte) (int, error) {'
  'invalid record header count'
  'declared record count %d does not match framed count %d'
)
present=0
for marker in "${markers[@]}"; do
  if grep -Fq -- "${marker}" "${TARGET}"; then
    present=$((present + 1))
  fi
done

if (( present == ${#markers[@]} )); then
  printf '%s\n' 'franz-go codec-none preflight patch already present'
  exit 0
fi
if (( present != 0 )); then
  printf '%s\n' 'refusing to modify a partially patched franz-go source file' >&2
  exit 2
fi
if ! command -v patch >/dev/null 2>&1; then
  printf '%s\n' 'the patch utility is required to restore reviewed vendor changes' >&2
  exit 2
fi

cd -- "${REPOSITORY_ROOT}"
patch --batch --forward -p1 < "${PATCH_FILE}"

for marker in "${markers[@]}"; do
  if ! grep -Fq -- "${marker}" "${TARGET}"; then
    printf '%s\n' 'vendor patch completed without all required markers' >&2
    exit 2
  fi
done
printf '%s\n' 'restored franz-go v1.21.6 codec-none preflight patch'
