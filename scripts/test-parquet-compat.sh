#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
go_image="${GO_IMAGE:-golang:1.26.7-bookworm}"
duckdb_image="${DUCKDB_IMAGE:-duckdb/duckdb:1.5.5@sha256:d17f30055ff2eeb7f45c7ac2b7e574542b91cfc7f41b73c049b99e40f5dc5b73}"
duckdb_version="${DUCKDB_VERSION:-1.5.5}"
work_dir="$(mktemp -d /tmp/sms-platform-parquet.XXXXXX)"

cleanup() {
  case "$work_dir" in
    /tmp/sms-platform-parquet.*) rm -rf -- "$work_dir" ;;
    *) printf 'refusing unsafe Parquet-test cleanup path\n' >&2 ;;
  esac
}
trap cleanup EXIT HUP INT TERM

docker image inspect "$go_image" >/dev/null 2>&1 || {
  printf 'missing %s; run make toolchain-pull\n' "$go_image" >&2
  exit 1
}
docker image inspect "$duckdb_image" >/dev/null 2>&1 || {
  printf 'missing %s; run make toolchain-pull\n' "$duckdb_image" >&2
  exit 1
}

mkdir -p "$work_dir/output"
docker run --rm \
  --network none \
  --user "$(id -u):$(id -g)" \
  -e GOCACHE=/tmp/go-cache \
  -e GOMODCACHE=/tmp/go-mod-cache \
  -e PARQUET_VERIFY_PATH=/output/rows.parquet \
  -e PARQUET_EMPTY_VERIFY_PATH=/output/empty.parquet \
  -v "$root:/workspace:ro" \
  -v "$work_dir/output:/output" \
  -w /workspace \
  "$go_image" \
  go test -mod=vendor -count=1 \
    -run '^(TestParquetRendererProducesDeterministicBoundedFile|TestParquetRendererSupportsEmptyResultWithoutInventingRows)$' \
    ./internal/reporting

duckdb() {
  docker run --rm \
    --network none \
    -v "$work_dir/output:/fixtures:ro" \
    "$duckdb_image" \
    duckdb -init /dev/null "$@"
}

actual_version="$(duckdb -csv -noheader -c 'SELECT version();')"
test "$actual_version" = "v$duckdb_version" || {
  printf 'DuckDB version mismatch: got %s want v%s\n' "$actual_version" "$duckdb_version" >&2
  exit 1
}

actual_schema="$(duckdb -csv -header -c \
  "SELECT column_name, column_type FROM (DESCRIBE SELECT * FROM read_parquet('/fixtures/rows.parquet')) ORDER BY column_name;")"
expected_schema=$'column_name,column_type\namount_minor,VARCHAR\ncurrency,VARCHAR\nevent_type,VARCHAR\nnote,VARCHAR'
test "$actual_schema" = "$expected_schema" || {
  printf 'independent Parquet schema mismatch\n%s\n' "$actual_schema" >&2
  exit 1
}

actual_rows="$(duckdb -csv -header -c \
  "SELECT amount_minor, currency, event_type, note FROM read_parquet('/fixtures/rows.parquet') ORDER BY CAST(amount_minor AS BIGINT) DESC;")"
expected_rows=$'amount_minor,currency,event_type,note\n12345,TRY,usage,"İstanbul 📨"\n7,TRY,refund,'
test "$actual_rows" = "$expected_rows" || {
  printf 'independent Parquet row round-trip mismatch\n%s\n' "$actual_rows" >&2
  exit 1
}

actual_empty="$(duckdb -csv -header -c \
  "SELECT COUNT(*) AS row_count FROM read_parquet('/fixtures/empty.parquet');")"
test "$actual_empty" = $'row_count\n0' || {
  printf 'independent empty Parquet result mismatch\n%s\n' "$actual_empty" >&2
  exit 1
}

actual_empty_schema="$(duckdb -csv -header -c \
  "SELECT column_name, column_type FROM (DESCRIBE SELECT * FROM read_parquet('/fixtures/empty.parquet')) ORDER BY column_name;")"
test "$actual_empty_schema" = $'column_name,column_type\n_empty,VARCHAR' || {
  printf 'independent empty Parquet schema mismatch\n%s\n' "$actual_empty_schema" >&2
  exit 1
}

printf 'Parquet interoperability verified with DuckDB v%s (network disabled).\n' "$duckdb_version"
