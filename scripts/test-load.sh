#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GO_IMAGE="${GO_IMAGE:-golang:1.26.7-bookworm}"
LOAD_DURATION="${LOAD_DURATION:-5s}"
LOAD_CPUS="${LOAD_CPUS:-4}"

if [[ ! "${LOAD_DURATION}" =~ ^[1-9][0-9]*s$ ]]; then
  printf '%s\n' 'LOAD_DURATION must be a positive whole number of seconds, for example 5s.' >&2
  exit 2
fi
if [[ ! "${LOAD_CPUS}" =~ ^[1-9][0-9]*$ ]] || (( LOAD_CPUS > 256 )); then
  printf '%s\n' 'LOAD_CPUS must be an integer from 1 through 256.' >&2
  exit 2
fi

docker run --rm --network none --user 1000:1000 \
  -e GOCACHE=/tmp/go-build \
  -v "${PROJECT_ROOT}:/workspace:ro" \
  -w /workspace \
  "${GO_IMAGE}" \
  go test -mod=vendor ./internal/messaging/worker -run '^$' \
    -bench '^BenchmarkMessageAcceptance$' -benchmem \
    -benchtime="${LOAD_DURATION}" -cpu="${LOAD_CPUS}" -count=1
