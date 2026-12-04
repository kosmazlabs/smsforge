#!/usr/bin/env bash

set -euo pipefail

readonly ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly GO_IMAGE_NAME="${GO_IMAGE:-golang:1.26.7-bookworm}"
readonly VECTOR_FILE="${ROOT_DIR}/internal/smsencoding/testdata/golden_vectors.json"

python3 - "${VECTOR_FILE}" <<'PY'
import json
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
vectors = json.loads(path.read_text(encoding="utf-8"))
if not isinstance(vectors, list) or len(vectors) < 200:
    raise SystemExit("golden vector set must contain at least 200 cases")
names = [item.get("name") for item in vectors if isinstance(item, dict)]
if len(names) != len(vectors) or any(not isinstance(name, str) or not name for name in names):
    raise SystemExit("every golden vector must have a non-empty name")
if len(set(names)) != len(names):
    raise SystemExit("golden vector names must be unique")
print(f"golden vector inventory: {len(vectors)} cases")
PY

docker image inspect "${GO_IMAGE_NAME}" >/dev/null 2>&1 || {
  printf 'error: missing %s; run make toolchain-pull\n' "${GO_IMAGE_NAME}" >&2
  exit 1
}

docker run --rm \
  --network none \
  --user "$(id -u):$(id -g)" \
  -e GOCACHE=/tmp/go-cache \
  -e GOMODCACHE=/tmp/go-mod-cache \
  -v "${ROOT_DIR}:/workspace:ro" \
  -w /workspace \
  "${GO_IMAGE_NAME}" \
  go test -mod=vendor -race -count=1 ./internal/smsencoding
