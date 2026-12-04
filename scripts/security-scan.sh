#!/usr/bin/env bash
set -euo pipefail
set +x
umask 077

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$root"

gitleaks_image_pin="zricethezav/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"
if [ -n "${GITLEAKS_IMAGE:-}" ] && [ "$GITLEAKS_IMAGE" != "$gitleaks_image_pin" ]; then
  printf 'Gitleaks image override does not match the reviewed digest\n' >&2
  exit 2
fi
gitleaks_image="$gitleaks_image_pin"
trivy_image="${TRIVY_IMAGE:-aquasec/trivy@sha256:62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969}"
trivy_cache="$root/.cache/trivy"
live_edge_source="$root/deploy/compose/supabase/volumes/functions/main"
source_snapshot_builder="$root/scripts/security-source-snapshot.py"
docker_local_guard="$root/deploy/compose/bin/guard-docker-local.sh"
live_scan_output_validator="$root/scripts/validate-security-scan-output.py"
live_trivy_db_validator="$root/scripts/validate-trivy-db-cache.py"
live_trivy_db_lock="$root/security/trivy-db-lock.json"

for command_name in docker find findmnt git id mktemp python3 stat timeout; do
  command -v "$command_name" >/dev/null 2>&1 || {
    printf 'required security scan command is unavailable: %s\n' \
      "$command_name" >&2
    exit 2
  }
done

test -x "$docker_local_guard" || {
  printf 'local Docker daemon guard is missing or not executable\n' >&2
  exit 2
}
"$docker_local_guard"

for image in "$gitleaks_image" "$trivy_image"; do
  case "$image" in
    *@sha256:*) ;;
    *) printf 'scanner image must be digest-pinned\n' >&2; exit 2 ;;
  esac
  docker image inspect "$image" >/dev/null 2>&1 || {
    printf 'pinned scanner image is unavailable locally\n' >&2
    exit 2
  }
done

test -d "$live_edge_source" || {
  printf 'custom Edge Functions source directory is missing\n' >&2
  exit 2
}
test -f "$root/.gitleaks.toml" || {
  printf 'root secret policy is missing\n' >&2
  exit 2
}
test -f "$root/.gitleaks-edge.toml" || {
  printf 'custom Edge Functions secret policy is missing\n' >&2
  exit 2
}
test -f "$source_snapshot_builder" || {
  printf 'security source snapshot builder is missing\n' >&2
  exit 2
}
test -f "$live_scan_output_validator" || {
  printf 'security scanner output validator is missing\n' >&2
  exit 2
}
test -f "$live_trivy_db_validator" || {
  printf 'Trivy DB cache validator is missing\n' >&2
  exit 2
}
test -f "$live_trivy_db_lock" || {
  printf 'Trivy DB trusted lock is missing\n' >&2
  exit 2
}
[ "$(findmnt -n -o FSTYPE -T /dev/shm)" = tmpfs ] || {
  printf 'security source snapshot requires /dev/shm tmpfs\n' >&2
  exit 2
}

run_uid=$(id -u)
run_gid=$(id -g)
case "$run_uid:$run_gid" in
  0:*|*:0|*[!0-9:]*|'')
    printf 'security scan refuses root or invalid uid/gid\n' >&2
    exit 2 ;;
esac

source_snapshot=
source_snapshot_identity=
result_directory=
result_directory_identity=

cleanup() {
  status=$?
  trap - EXIT HUP INT TERM
  set +e
  cleanup_failed=0
  if [ -n "$result_directory" ]; then
    case "$result_directory" in
      /dev/shm/sms-security-results.*) ;;
      *) cleanup_failed=1 ;;
    esac
    if [ "$cleanup_failed" -eq 0 ] && [ -d "$result_directory" ] &&
       [ ! -L "$result_directory" ] &&
       [ "$(stat -c '%d:%i:%u:%g' "$result_directory" 2>/dev/null)" = "$result_directory_identity" ]; then
      find "$result_directory" -xdev -depth -delete || cleanup_failed=1
    else
      cleanup_failed=1
    fi
  fi
  if [ -n "$source_snapshot" ]; then
    case "$source_snapshot" in
      /dev/shm/sms-security-source.*) ;;
      *) cleanup_failed=1 ;;
    esac
    if [ -d "$source_snapshot" ] && [ ! -L "$source_snapshot" ] &&
       [ "$(stat -c '%d:%i:%u:%g' "$source_snapshot" 2>/dev/null)" = "$source_snapshot_identity" ]; then
      find "$source_snapshot" -xdev -type d -exec chmod 0700 {} + ||
        cleanup_failed=1
      find "$source_snapshot" -xdev -depth -delete || cleanup_failed=1
    else
      cleanup_failed=1
    fi
  fi
  if [ "$cleanup_failed" -ne 0 ]; then
    printf 'security scan cleanup failed closed\n' >&2
    status=2
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

source_snapshot=$(mktemp -d /dev/shm/sms-security-source.XXXXXXXX) || exit 2
chmod 0700 "$source_snapshot"
source_snapshot_identity=$(stat -c '%d:%i:%u:%g' "$source_snapshot") || exit 2
result_directory=$(mktemp -d /dev/shm/sms-security-results.XXXXXXXX) || exit 2
chmod 0700 "$result_directory"
result_directory_identity=$(stat -c '%d:%i:%u:%g' "$result_directory") || exit 2

source_summary=$(python3 "$source_snapshot_builder" build \
  --root "$root" --output "$source_snapshot") || exit 2
IFS='|' read -r source_files source_bytes source_sha256 tracked_files \
  untracked_files ignored_source_files excluded_artifacts head_present \
  <<<"$source_summary"
case "$source_files:$source_bytes:$tracked_files:$untracked_files:$ignored_source_files:$excluded_artifacts:$head_present" in
  *[!0-9:]*|'') printf 'security source summary is invalid\n' >&2; exit 2 ;;
esac
case "$source_sha256" in
  *[!0-9a-f]*|'') printf 'security source digest is invalid\n' >&2; exit 2 ;;
esac
[ "${#source_sha256}" -eq 64 ] || {
  printf 'security source digest length is invalid\n' >&2
  exit 2
}
verify_source_snapshot() {
  python3 "$source_snapshot_builder" verify \
    --output "$source_snapshot" \
    --expected-files "$source_files" \
    --expected-bytes "$source_bytes" \
    --expected-sha256 "$source_sha256" >/dev/null
}

verify_source_snapshot || {
  printf 'security source snapshot failed initial verification\n' >&2
  exit 2
}
printf 'security source snapshot: files=%s bytes=%s sha256=%s tracked=%s untracked=%s ignored_source=%s excluded_artifacts=%s head_present=%s\n' \
  "$source_files" "$source_bytes" "$source_sha256" "$tracked_files" \
  "$untracked_files" "$ignored_source_files" "$excluded_artifacts" \
  "$head_present"

edge_functions_source="$source_snapshot/deploy/compose/supabase/volumes/functions/main"
edge_gitleaks_config="$source_snapshot/.gitleaks-edge.toml"
scan_output_validator="$source_snapshot/scripts/validate-security-scan-output.py"
trivy_db_validator="$source_snapshot/scripts/validate-trivy-db-cache.py"
trivy_db_lock="$source_snapshot/security/trivy-db-lock.json"
test -d "$edge_functions_source" &&
  test -f "$edge_gitleaks_config" &&
  test -f "$scan_output_validator" &&
  test -f "$trivy_db_validator" &&
  test -f "$trivy_db_lock" || {
  printf 'snapshotted security inputs are missing\n' >&2
  exit 2
}

validate_trivy_cache() {
  python3 "$trivy_db_validator" \
    --cache-dir "$trivy_cache" \
    --lock-file "$trivy_db_lock" \
    --expected-uid "$run_uid" \
    --expected-gid "$run_gid" \
    --expected-trivy-image "$trivy_image" \
    --minimum-valid-seconds 1800
}

validate_scan_output() {
  scanner=$1
  report_file=$2
  log_file=$3
  python3 "$scan_output_validator" \
    --scanner "$scanner" \
    --report "$report_file" \
    --log "$log_file" \
    --result-directory "$result_directory" \
    --expected-uid "$run_uid" \
    --expected-gid "$run_gid"
}

security_findings=0
security_operational_failure=0

classify_scan_result() {
  scanner_status=$1
  scanner_findings=$2
  scanner_coverage_warning=$3
  case "$scanner_status:$scanner_findings:$scanner_coverage_warning" in
    *[!0-9:]*|'')
      security_operational_failure=1
      return ;;
  esac
  if [ "$scanner_status" -eq 0 ] &&
     [ "$scanner_findings" -eq 0 ] &&
     [ "$scanner_coverage_warning" -eq 0 ]; then
    return
  fi
  if [ "$scanner_status" -eq 1 ] &&
     [ "$scanner_findings" -gt 0 ] &&
     [ "$scanner_coverage_warning" -eq 0 ]; then
    security_findings=1
    return
  fi
  security_operational_failure=1
}

root_gitleaks_log="$result_directory/root-gitleaks.log"
root_gitleaks_report="$result_directory/root-gitleaks.json"
: >"$root_gitleaks_log"
: >"$root_gitleaks_report"
chmod 0600 "$root_gitleaks_log" "$root_gitleaks_report"
set +e
timeout --foreground --kill-after=5s 300s docker run --rm --pull never \
  --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --pids-limit 256 --memory 512m \
  --user "$run_uid:$run_gid" \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m --env HOME=/tmp \
  --volume "$source_snapshot:/workspace:ro" --workdir /workspace \
  "$gitleaks_image" dir /workspace --config /workspace/.gitleaks.toml \
  --no-banner --no-color --redact --exit-code 1 --report-format json \
  --report-path - >"$root_gitleaks_report" 2>"$root_gitleaks_log"
root_gitleaks_status=$?
set -e
root_gitleaks_findings=unavailable
root_coverage_warning=unavailable
if root_output_summary=$(validate_scan_output \
  gitleaks "$root_gitleaks_report" "$root_gitleaks_log"); then
  IFS='|' read -r root_gitleaks_findings root_coverage_warning \
    <<<"$root_output_summary"
  case "$root_gitleaks_findings:$root_coverage_warning" in
    *[!0-9:]*|'')
      root_gitleaks_findings=unavailable
      root_coverage_warning=unavailable ;;
  esac
fi
classify_scan_result \
  "$root_gitleaks_status" "$root_gitleaks_findings" "$root_coverage_warning"
printf 'root-gitleaks: exit=%s findings=%s coverage_warning=%s\n' \
  "$root_gitleaks_status" "$root_gitleaks_findings" "$root_coverage_warning"
verify_source_snapshot || {
  printf 'security source snapshot drifted after root Gitleaks\n' >&2
  exit 2
}

edge_gitleaks_log="$result_directory/edge-gitleaks.log"
edge_gitleaks_report="$result_directory/edge-gitleaks.json"
: >"$edge_gitleaks_log"
: >"$edge_gitleaks_report"
chmod 0600 "$edge_gitleaks_log" "$edge_gitleaks_report"
set +e
timeout --foreground --kill-after=5s 300s docker run --rm --pull never \
  --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --pids-limit 128 --memory 256m \
  --user "$run_uid:$run_gid" \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m --env HOME=/tmp \
  --volume "$edge_functions_source:/workspace-edge:ro" \
  --volume "$edge_gitleaks_config:/policy/gitleaks.toml:ro" \
  --workdir /workspace-edge \
  "$gitleaks_image" dir /workspace-edge --config /policy/gitleaks.toml \
  --no-banner --no-color --redact --exit-code 1 --report-format json \
  --report-path - >"$edge_gitleaks_report" 2>"$edge_gitleaks_log"
edge_gitleaks_status=$?
set -e
edge_gitleaks_findings=unavailable
edge_coverage_warning=unavailable
if edge_output_summary=$(validate_scan_output \
  gitleaks "$edge_gitleaks_report" "$edge_gitleaks_log"); then
  IFS='|' read -r edge_gitleaks_findings edge_coverage_warning \
    <<<"$edge_output_summary"
  case "$edge_gitleaks_findings:$edge_coverage_warning" in
    *[!0-9:]*|'')
      edge_gitleaks_findings=unavailable
      edge_coverage_warning=unavailable ;;
  esac
fi
classify_scan_result \
  "$edge_gitleaks_status" "$edge_gitleaks_findings" "$edge_coverage_warning"
printf 'edge-gitleaks: exit=%s findings=%s coverage_warning=%s\n' \
  "$edge_gitleaks_status" "$edge_gitleaks_findings" "$edge_coverage_warning"
verify_source_snapshot || {
  printf 'security source snapshot drifted after Edge Gitleaks\n' >&2
  exit 2
}

trivy_log="$result_directory/trivy.log"
trivy_report="$result_directory/trivy.json"
trivy_db_summary=$(validate_trivy_cache) || {
  printf 'Trivy DB cache failed validation after both Gitleaks passes\n' >&2
  exit 2
}
printf 'Trivy DB cache: %s\n' "$trivy_db_summary"
: >"$trivy_log"
: >"$trivy_report"
chmod 0600 "$trivy_log" "$trivy_report"
set +e
timeout --foreground --kill-after=5s 600s docker run --rm --pull never \
  --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --pids-limit 512 --memory 2g \
  --user "$run_uid:$run_gid" \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=512m --env HOME=/tmp \
  --env TRIVY_CACHE_DIR=/trivy-cache \
  --volume "$trivy_cache:/trivy-cache:ro" \
  --volume "$source_snapshot:/workspace:ro" --workdir /workspace \
  "$trivy_image" fs --scanners vuln --pkg-types library --include-dev-deps \
  --severity HIGH,CRITICAL --exit-code 1 --cache-backend memory \
  --offline-scan --disable-telemetry --skip-version-check \
  --skip-vex-repo-update --skip-db-update --skip-java-db-update \
  --list-all-pkgs=false --quiet --format json \
  --skip-dirs /workspace/deploy/compose/supabase /workspace \
  >"$trivy_report" 2>"$trivy_log"
trivy_status=$?
set -e
trivy_findings=unavailable
trivy_coverage_warning=unavailable
if trivy_output_summary=$(validate_scan_output \
  trivy "$trivy_report" "$trivy_log"); then
  IFS='|' read -r trivy_findings trivy_coverage_warning \
    <<<"$trivy_output_summary"
  case "$trivy_findings:$trivy_coverage_warning" in
    *[!0-9:]*|'')
      trivy_findings=unavailable
      trivy_coverage_warning=unavailable ;;
  esac
fi
classify_scan_result \
  "$trivy_status" "$trivy_findings" "$trivy_coverage_warning"
printf 'trivy-library: exit=%s findings=%s coverage_warning=%s\n' \
  "$trivy_status" "$trivy_findings" "$trivy_coverage_warning"
verify_source_snapshot || {
  printf 'security source snapshot drifted after Trivy\n' >&2
  exit 2
}
validate_trivy_cache >/dev/null || {
  printf 'Trivy DB cache drifted or expired during the scan\n' >&2
  exit 2
}

if [ "$security_operational_failure" -ne 0 ]; then
  printf 'security scan: one or more scanner coverage/operation gates failed; private reports were discarded\n' >&2
  exit 2
fi
if [ "$security_findings" -ne 0 ]; then
  printf 'security scan: one or more source/dependency findings remain; private redacted reports were discarded\n' >&2
  exit 1
fi

printf 'security scan: no source secret or high/critical application dependency finding\n'
