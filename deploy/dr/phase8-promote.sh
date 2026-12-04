#!/usr/bin/env bash
set -euo pipefail

readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd -P)"
readonly MODE="${1:-check}"
readonly STAGE="${2:-database}"

die() {
  printf 'phase8-promote: %s\n' "$*" >&2
  exit 2
}

require_value() {
  local variable_name="$1"
  [[ -n "${!variable_name:-}" ]] || die "${variable_name} is required"
}

case "${MODE}" in
  check|plan|execute) ;;
  *) die 'mode must be check, plan, or execute' ;;
esac

case "${STAGE}" in
  database|api|provider-canary|provider|async) ;;
  *) die 'stage must be database, api, provider-canary, provider, or async' ;;
esac

for variable_name in \
  PHASE8_EVIDENCE_DIR \
  PHASE8_DEPLOYMENT_ID \
  PHASE8_SOURCE_SITE \
  PHASE8_TARGET_SITE \
  PHASE8_REQUESTER_ID \
  PHASE8_APPROVER_ID \
  PHASE8_CURRENT_EPOCH \
  PHASE8_REQUESTED_EPOCH; do
  require_value "${variable_name}"
done

[[ "${PHASE8_SOURCE_SITE}" != "${PHASE8_TARGET_SITE}" ]] || die 'source and target sites must differ'
[[ "${PHASE8_SOURCE_SITE}" == 'production-primary' ]] || die 'source site must be exactly production-primary'
[[ "${PHASE8_TARGET_SITE}" == 'production-dr' ]] || die 'target site must be exactly production-dr'
[[ "${PHASE8_REQUESTER_ID}" != "${PHASE8_APPROVER_ID}" ]] || die 'requester and approver must be distinct people'
[[ "${PHASE8_CURRENT_EPOCH}" =~ ^[1-9][0-9]{0,18}$ ]] || die 'PHASE8_CURRENT_EPOCH must be a positive canonical integer'
[[ "${PHASE8_REQUESTED_EPOCH}" =~ ^[1-9][0-9]{0,18}$ ]] || die 'PHASE8_REQUESTED_EPOCH must be a positive canonical integer'

python3 "${REPO_ROOT}/scripts/phase8_validate_dr_evidence.py" \
  --evidence-dir "${PHASE8_EVIDENCE_DIR}" \
  --expected-deployment "${PHASE8_DEPLOYMENT_ID}" \
  --expected-source-site "${PHASE8_SOURCE_SITE}" \
  --expected-target-site "${PHASE8_TARGET_SITE}" \
  --expected-requester "${PHASE8_REQUESTER_ID}" \
  --expected-approver "${PHASE8_APPROVER_ID}" \
  --expected-current-epoch "${PHASE8_CURRENT_EPOCH}" \
  --expected-requested-epoch "${PHASE8_REQUESTED_EPOCH}" \
  --stage "${STAGE}"

if [[ "${MODE}" == 'check' ]]; then
  printf 'Read-only check complete. No cluster or provider mutation was attempted.\n'
  exit 0
fi

case "${STAGE}" in
  database|api) external_side_effects='false' ;;
  provider-canary|provider|async) external_side_effects='true' ;;
esac

printf 'Promotion plan: deployment=%s source=%s target=%s stage=%s epoch=%s->%s externalSideEffects=%s\n' \
  "${PHASE8_DEPLOYMENT_ID}" "${PHASE8_SOURCE_SITE}" "${PHASE8_TARGET_SITE}" \
  "${STAGE}" "${PHASE8_CURRENT_EPOCH}" "${PHASE8_REQUESTED_EPOCH}" "${external_side_effects}"
printf 'Only this single activation stage would be applied; later stages require fresh evidence.\n'

if [[ "${MODE}" == 'plan' ]]; then
  printf 'Dry run complete. No cluster or provider mutation was attempted.\n'
  exit 0
fi

[[ "${CONFIRM:-}" == "promote-${PHASE8_TARGET_SITE}" ]] || \
  die "execute requires CONFIRM=promote-${PHASE8_TARGET_SITE}"

for variable_name in \
  PHASE8_KUBE_CONTEXT \
  PHASE8_SITE_VALUES_FILE \
  PHASE8_RELEASE_NAME \
  PHASE8_NAMESPACE; do
  require_value "${variable_name}"
done

[[ "${PHASE8_NAMESPACE}" == 'sms-platform' ]] || die 'PHASE8_NAMESPACE must be exactly sms-platform'
[[ "${PHASE8_RELEASE_NAME}" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ ]] || die 'invalid release name'
[[ "${PHASE8_KUBE_CONTEXT}" =~ ^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$ ]] || die 'invalid Kubernetes context'
[[ "${PHASE8_SITE_VALUES_FILE}" == /* ]] || die 'PHASE8_SITE_VALUES_FILE must be absolute'
[[ -f "${PHASE8_SITE_VALUES_FILE}" && ! -L "${PHASE8_SITE_VALUES_FILE}" ]] || \
  die 'PHASE8_SITE_VALUES_FILE must be a regular non-symlink local file'

# Snapshot once so pathname replacement or in-place mutation after validation
# cannot change the values later consumed by Helm. The validator creates the
# snapshot exclusively, verifies stable source metadata, fsyncs it, and checks
# owned 0400 file / owned 0700 directory boundaries.
umask 077
site_values_snapshot_dir="$(mktemp -d /tmp/sms-platform-phase8.XXXXXXXXXX)" || \
  die 'could not create the site-values snapshot directory'
site_values_snapshot="${site_values_snapshot_dir}/site-values.yaml"
cleanup_site_values_snapshot() {
  if [[ -f "${site_values_snapshot}" && ! -L "${site_values_snapshot}" ]]; then
    rm -f -- "${site_values_snapshot}"
  fi
  if [[ -d "${site_values_snapshot_dir}" && ! -L "${site_values_snapshot_dir}" ]]; then
    rmdir -- "${site_values_snapshot_dir}"
  fi
}
trap cleanup_site_values_snapshot EXIT

# Validate the exact promoted primary-site snapshot before any kubectl/Helm access.
# The later --set values select only the one authorized activation transition;
# they do not replace the immutable artifact/dependency/component review.
python3 "${REPO_ROOT}/scripts/phase8_validate_deployment.py" \
  --site-values "${PHASE8_SITE_VALUES_FILE}" \
  --site-role primary \
  --expected-deployment-epoch "${PHASE8_REQUESTED_EPOCH}" \
  --snapshot-output "${site_values_snapshot}"

# Bind the validated inode to a read-only descriptor, then remove its pathname.
# Both local render and upgrade reopen this same unlinked inode through /proc;
# later source-path replacement and ordinary snapshot writes cannot alter it.
exec {site_values_snapshot_fd}<"${site_values_snapshot}" || \
  die 'could not open the validated site-values snapshot read-only'
rm -f -- "${site_values_snapshot}"
rmdir -- "${site_values_snapshot_dir}"
site_values_snapshot="/proc/$$/fd/${site_values_snapshot_fd}"

command -v helm >/dev/null 2>&1 || die 'helm is required for execute mode'
command -v kubectl >/dev/null 2>&1 || die 'kubectl is required for execute mode'

helm_value_args=(
  --values "${site_values_snapshot}"
  --values "${REPO_ROOT}/deploy/helm/sms-platform/values-primary.yaml"
  --set-string global.environment=production-primary
  --set-string global.siteRole=primary
  --set-string global.activationStage="${STAGE}"
  --set-string global.deploymentID="${PHASE8_DEPLOYMENT_ID}"
  --set-string global.siteID="${PHASE8_TARGET_SITE}"
  --set-string global.deploymentEpoch="${PHASE8_REQUESTED_EPOCH}"
  --set global.externalSideEffectsEnabled="${external_side_effects}"
)

# Render the exact merge and activation tuple locally before any cluster read or
# mutation. The upgrade below reuses this single argument array verbatim.
helm template "${PHASE8_RELEASE_NAME}" \
  "${REPO_ROOT}/deploy/helm/sms-platform" \
  --namespace "${PHASE8_NAMESPACE}" \
  "${helm_value_args[@]}" \
  >/dev/null

can_patch="$(kubectl --context "${PHASE8_KUBE_CONTEXT}" auth can-i patch deployments.apps \
  --namespace "${PHASE8_NAMESPACE}")"
[[ "${can_patch}" == 'yes' ]] || die 'current Kubernetes identity cannot patch deployments in the exact namespace'

case "${STAGE}" in
  database) expected_previous_stage='standby'; expected_previous_role='warm_standby'; expected_release_epoch="${PHASE8_CURRENT_EPOCH}" ;;
  api) expected_previous_stage='database'; expected_previous_role='primary'; expected_release_epoch="${PHASE8_REQUESTED_EPOCH}" ;;
  provider-canary) expected_previous_stage='api'; expected_previous_role='primary'; expected_release_epoch="${PHASE8_REQUESTED_EPOCH}" ;;
  provider) expected_previous_stage='provider-canary'; expected_previous_role='primary'; expected_release_epoch="${PHASE8_REQUESTED_EPOCH}" ;;
  async) expected_previous_stage='provider'; expected_previous_role='primary'; expected_release_epoch="${PHASE8_REQUESTED_EPOCH}" ;;
esac

release_state="$(helm get values "${PHASE8_RELEASE_NAME}" \
  --namespace "${PHASE8_NAMESPACE}" \
  --kube-context "${PHASE8_KUBE_CONTEXT}" \
  --all \
  --output json)" || die 'the exact warm-DR Helm release must already exist'
IFS=$'\t' read -r current_stage current_deployment current_site current_role current_epoch < <(
  python3 -c 'import json,sys; v=json.load(sys.stdin); g=v.get("global", {}); print(g.get("activationStage", ""), g.get("deploymentID", ""), g.get("siteID", ""), g.get("siteRole", ""), g.get("deploymentEpoch", ""), sep="\t")' \
    <<<"${release_state}"
)
unset release_state
[[ "${current_stage}" == "${expected_previous_stage}" ]] || \
  die "current release stage must be exactly ${expected_previous_stage}"
[[ "${current_deployment}" == "${PHASE8_DEPLOYMENT_ID}" ]] || die 'current release deployment ID mismatch'
[[ "${current_site}" == "${PHASE8_TARGET_SITE}" ]] || die 'current release site ID mismatch'
[[ "${current_role}" == "${expected_previous_role}" ]] || die 'current release site role mismatch'
[[ "${current_epoch}" == "${expected_release_epoch}" ]] || die 'current release deployment epoch mismatch'

# This command changes only the selected Helm activation stage. Database/object
# promotion and epoch advancement are intentionally external, manual controls
# and must already be evidenced before the database stage is invoked.
helm upgrade "${PHASE8_RELEASE_NAME}" "${REPO_ROOT}/deploy/helm/sms-platform" \
  --namespace "${PHASE8_NAMESPACE}" \
  --kube-context "${PHASE8_KUBE_CONTEXT}" \
  "${helm_value_args[@]}" \
  --atomic \
  --wait \
  --timeout 10m

printf '%s\n' \
  'The selected Helm stage completed. This is not provider-canary, business-flow, RPO, or RTO proof.'
