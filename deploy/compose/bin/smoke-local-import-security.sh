#!/usr/bin/env bash

set -euo pipefail
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$SCRIPT_DIR/lib.sh"

profile=test
if [ "$#" -eq 1 ]; then
  profile=$1
elif [ "$#" -gt 1 ]; then
  die "usage: $0 [test]"
fi
[ "$profile" = test ] || die "import-security smoke requires the isolated test profile"

timeout_seconds=$(printenv SMOKE_TIMEOUT_SECONDS 2>/dev/null || true)
[ -n "$timeout_seconds" ] || timeout_seconds=600
case "$timeout_seconds" in
  ''|*[!0-9]*|0[0-9]*) die "SMOKE_TIMEOUT_SECONDS must be an integer between 180 and 900" ;;
esac
[ "$timeout_seconds" -ge 180 ] && [ "$timeout_seconds" -le 900 ] || \
  die "SMOKE_TIMEOUT_SECONDS must be an integer between 180 and 900"

require_command chmod
require_command docker
require_command install
require_command mktemp
require_command openssl
require_command printenv
require_command rmdir
require_command stat
require_command timeout
readonly deadline=$((SECONDS + timeout_seconds))

run_bounded() {
  local remaining duration
  remaining=$((deadline - SECONDS))
  [ "$remaining" -gt 0 ] || return 124
  duration=$remaining"s"
  timeout --foreground --kill-after=5s "$duration" "$@"
}

[ -f "$ENV_FILE" ] || die "local environment is missing; run bin/bootstrap.sh test"
run_bounded "$SCRIPT_DIR/guard-local.sh" || \
  die "import-security environment guard failed or timed out"
run_bounded "$SCRIPT_DIR/scan-default-secrets.sh" "$ENV_FILE" || \
  die "import-security default-secret scan failed or timed out"
credential_file=$(env_value LOCAL_DEMO_CREDENTIALS_FILE) || \
  die "local demo credential path is unavailable"
[ ! -L "$credential_file" ] || die "local demo credential path must not be a symlink"
run_bounded "$SCRIPT_DIR/scan-demo-credentials.sh" "$credential_file" >/dev/null || \
  die "import-security demo-credential scan failed or timed out"
[ -z "$(printenv COMPOSE_PROJECT_NAME 2>/dev/null || true)" ] || \
  die "COMPOSE_PROJECT_NAME must be unset for the isolated import-security smoke"

umask 077
run_nonce=$(run_bounded openssl rand -hex 8) || \
  die "isolated import-security project identity generation failed"
[[ $run_nonce =~ ^[0-9a-f]{16}$ ]] || \
  die "isolated import-security project identity generation failed"
readonly run_id=import-security-$run_nonce
readonly expected_project=sms-platform-test-$run_id
readonly smoke_image=sms-platform-local/import-security-smoke:$run_id
[[ $run_id =~ ^[A-Za-z0-9_-]{1,48}$ ]] || \
  die "isolated import-security project identity is invalid"
[[ $expected_project =~ ^sms-platform-test-[A-Za-z0-9_-]{1,64}$ ]] || \
  die "isolated import-security Compose project is invalid"
[[ $smoke_image =~ ^sms-platform-local/import-security-smoke:import-security-[0-9a-f]{16}$ ]] || \
  die "isolated import-security smoke image identity is invalid"
export COMPOSE_TEST_RUN_ID="$run_id"
export COMPOSE_PROJECT_NAME="$expected_project"

work_dir=$(mktemp -d /tmp/sms-local-import-security.XXXXXX)
case "$work_dir" in
  /tmp/sms-local-import-security.*) ;;
  *) die "refusing unsafe import-security work directory" ;;
esac
chmod 700 "$work_dir"
seed_material_dir=$work_dir/seed-material
seed_material_file=$seed_material_dir/seed-material.env
readonly seed_material_dir seed_material_file
cleanup_authorized=false
project_started=false
smoke_completed=false

cleanup() {
  local status=$? cleanup_failed=0 ids id owner image_owner
  trap - EXIT HUP INT TERM

  if [ "$cleanup_authorized" = true ] && [ "$project_started" = true ]; then
    ids=$(timeout --foreground --kill-after=5s 15s docker ps -aq \
      --filter "label=com.docker.compose.project=$expected_project" 2>/dev/null) || {
      ids=
      cleanup_failed=1
    }
    for id in $ids; do
      owner=$(timeout --foreground --kill-after=5s 15s docker inspect --format \
        '{{index .Config.Labels "com.docker.compose.project"}}' "$id" 2>/dev/null) || {
        owner=
        cleanup_failed=1
      }
      if [ "$owner" = "$expected_project" ]; then
        timeout --foreground --kill-after=5s 30s docker rm -f "$id" >/dev/null 2>&1 || \
          cleanup_failed=1
      else
        cleanup_failed=1
      fi
    done

    ids=$(timeout --foreground --kill-after=5s 15s docker network ls -q \
      --filter "label=com.docker.compose.project=$expected_project" 2>/dev/null) || {
      ids=
      cleanup_failed=1
    }
    for id in $ids; do
      owner=$(timeout --foreground --kill-after=5s 15s docker network inspect --format \
        '{{index .Labels "com.docker.compose.project"}}' "$id" 2>/dev/null) || {
        owner=
        cleanup_failed=1
      }
      if [ "$owner" = "$expected_project" ]; then
        timeout --foreground --kill-after=5s 30s docker network rm "$id" >/dev/null 2>&1 || \
          cleanup_failed=1
      else
        cleanup_failed=1
      fi
    done

    ids=$(timeout --foreground --kill-after=5s 15s docker volume ls -q \
      --filter "label=com.docker.compose.project=$expected_project" 2>/dev/null) || {
      ids=
      cleanup_failed=1
    }
    for id in $ids; do
      owner=$(timeout --foreground --kill-after=5s 15s docker volume inspect --format \
        '{{index .Labels "com.docker.compose.project"}}' "$id" 2>/dev/null) || {
        owner=
        cleanup_failed=1
      }
      if [ "$owner" = "$expected_project" ]; then
        timeout --foreground --kill-after=5s 30s docker volume rm "$id" >/dev/null 2>&1 || \
          cleanup_failed=1
      else
        cleanup_failed=1
      fi
    done

    ids=$(timeout --foreground --kill-after=5s 15s docker ps -aq \
      --filter "label=com.docker.compose.project=$expected_project" 2>/dev/null) || {
      ids=unknown
      cleanup_failed=1
    }
    [ -z "$ids" ] || cleanup_failed=1
    ids=$(timeout --foreground --kill-after=5s 15s docker network ls -q \
      --filter "label=com.docker.compose.project=$expected_project" 2>/dev/null) || {
      ids=unknown
      cleanup_failed=1
    }
    [ -z "$ids" ] || cleanup_failed=1
    ids=$(timeout --foreground --kill-after=5s 15s docker volume ls -q \
      --filter "label=com.docker.compose.project=$expected_project" 2>/dev/null) || {
      ids=unknown
      cleanup_failed=1
    }
    [ -z "$ids" ] || cleanup_failed=1

    if timeout --foreground --kill-after=5s 15s \
      docker image inspect "$smoke_image" >/dev/null 2>&1; then
      image_owner=$(timeout --foreground --kill-after=5s 15s docker image inspect \
        --format '{{index .Config.Labels "sms.platform.import_security_smoke_run"}}' \
        "$smoke_image" 2>/dev/null) || {
        image_owner=
        cleanup_failed=1
      }
      if [ "$image_owner" = "$run_id" ]; then
        timeout --foreground --kill-after=5s 30s docker image rm \
          "$smoke_image" >/dev/null 2>&1 || cleanup_failed=1
      else
        cleanup_failed=1
      fi
    fi
  fi

  case "$work_dir" in
    /tmp/sms-local-import-security.*)
      if [ -e "$seed_material_file" ] || [ -L "$seed_material_file" ]; then
        rm -f -- "$seed_material_file" || cleanup_failed=1
      fi
      if [ -d "$seed_material_dir" ] && [ ! -L "$seed_material_dir" ]; then
        rmdir -- "$seed_material_dir" 2>/dev/null || cleanup_failed=1
      elif [ -e "$seed_material_dir" ] || [ -L "$seed_material_dir" ]; then
        cleanup_failed=1
      fi
      rmdir -- "$work_dir" 2>/dev/null || cleanup_failed=1
      ;;
    *)
      cleanup_failed=1
      ;;
  esac

  if [ "$cleanup_failed" -ne 0 ]; then
    note "isolated import-security Compose project cleanup failed: $expected_project"
    [ "$status" -ne 0 ] || status=1
  fi
  if [ "$status" -eq 0 ] && [ "$cleanup_failed" -eq 0 ] && \
     [ "$smoke_completed" = true ]; then
    printf '%s\n' \
      "scope=worker_repository_data_plane fixture_setup=canonical_local_migrations_roles_gotrue_seeds compose_project=$expected_project ephemeral_test_project=true database_object_data_ephemeral_tmpfs=true clamav_signature_volume=ephemeral_image_copy_up" \
      'clean_csv_source_verified=true clean_clamav=true clean_runner_transaction=true clean_job_completed=true' \
      'eicar_scan_rejected=true eicar_source_not_ready=true eicar_job_write=false' \
      'tamper_source_sha256_rejected=true tamper_runner_reached=false tamper_runner_transaction=not_tested' \
      'scan_engine_provenance=fixture_label_not_measured scan_signature_provenance=fixture_label_not_measured signature_freshness=not_tested http_auth=not_tested iam=not_tested browser_upload=not_tested production_s3_tls=not_tested failover=not_tested'
  elif [ "$status" -eq 0 ]; then
    status=1
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

run_bounded install -d -m 700 -- "$seed_material_dir" || \
  die "isolated seed-material directory setup failed"
run_bounded install -m 600 -- /dev/null "$seed_material_file" || \
  die "isolated seed-material file setup failed"
[ ! -L "$seed_material_dir" ] && [ ! -L "$seed_material_file" ] || \
  die "isolated seed-material path must not contain symlinks"
seed_directory_metadata=$(run_bounded stat -c '%u|%a' -- "$seed_material_dir") || \
  die "isolated seed-material directory metadata is unavailable"
seed_file_metadata=$(run_bounded stat -c '%u|%a' -- "$seed_material_file") || \
  die "isolated seed-material file metadata is unavailable"
[ "$seed_directory_metadata" = "$EUID|700" ] && [ "$seed_file_metadata" = "$EUID|600" ] || \
  die "isolated seed-material ownership or mode is invalid"
export LOCAL_DEMO_SEED_MATERIAL_DIR="$seed_material_dir"

preexisting_containers=$(run_bounded docker ps -aq \
  --filter "label=com.docker.compose.project=$expected_project") || \
  die "isolated import-security project preflight failed"
preexisting_networks=$(run_bounded docker network ls -q \
  --filter "label=com.docker.compose.project=$expected_project") || \
  die "isolated import-security network preflight failed"
preexisting_volumes=$(run_bounded docker volume ls -q \
  --filter "label=com.docker.compose.project=$expected_project") || \
  die "isolated import-security volume preflight failed"
[ -z "$preexisting_containers" ] || die "isolated import-security project already has containers"
[ -z "$preexisting_networks" ] || die "isolated import-security project already has networks"
[ -z "$preexisting_volumes" ] || die "isolated import-security project already has volumes"
if run_bounded docker image inspect "$smoke_image" >/dev/null 2>&1; then
  die "isolated import-security smoke image tag already exists"
fi
cleanup_authorized=true
project_started=true

run_bounded "$SCRIPT_DIR/compose.sh" test up -d --build --wait \
  db auth object-store clamav >/dev/null || \
  die "isolated import-security dependency startup failed"
for runner in migration-runner runtime-role-runner local-auth-user-runner seed-runner object-store-init; do
  run_bounded "$SCRIPT_DIR/compose.sh" test run --rm --no-deps -T "$runner" >/dev/null || \
    die "isolated import-security fixture runner failed: $runner"
done
run_bounded "$SCRIPT_DIR/compose.sh" test build import-security-smoke >/dev/null || \
  die "isolated import-security smoke image build failed"
run_bounded "$SCRIPT_DIR/compose.sh" test run --rm --no-deps -T import-security-smoke || \
  die "isolated MinIO-ClamAV-PostgreSQL import-security evidence failed"

smoke_completed=true
