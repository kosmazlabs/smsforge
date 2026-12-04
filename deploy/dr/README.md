# Phase 8 warm-DR control package

This directory implements the fail-closed control envelope from ADR-0005. It
does not automate failover. The licensed deployment has one writable primary
and one warm standby. The standby Helm release uses `values-dr.yaml`, has zero
business/API/worker/SMPP/integration replicas, no provider secret reference, and
no allowed-gateway egress. A separate closed allowlist prewarms one static web
replica and one DB-integrity-only provider-gateway replica; the latter can reach
only database and OTel dependencies.

Promotion is deliberately split into five separately authorized stages:

1. `database`: operators externally promote PostgreSQL/object storage and
   advance the deployment epoch, then record evidence before enabling the chart.
2. `api`: enable API and web workloads after epoch distribution is proven.
3. `provider-canary`: enable the single canary gateway route only.
4. `provider`: enable normal provider/SMPP paths after submit and DLR evidence.
5. `async`: enable schedulers, outbox, webhooks, payments, invoices and reports.

Every stage requires fresh `stage-readiness.json`, including immutable evidence
for its exact previous stage. Execute mode also reads the existing Helm release
and refuses a skipped/out-of-order transition. The script never advances more
than one stage. There is no automatic promotion or health-triggered mutation.

## Two deliberately separate commands

`make drill-dr STAGE=database` is only a read-only structural validation of an
operator-supplied production evidence envelope. It requires the `PHASE8_*`
variables described below. It does not create evidence, fence a site, promote a
database, replay an outbox, exercise failback, or constitute an isolated DR
rehearsal.

`make drill-dr-local` runs
`phase8_local_rehearsal.py`, a deterministic local-only state-machine rehearsal
inside an owned temporary directory under `/tmp`. It calls no Docker,
Kubernetes, Helm, database, provider, or network endpoint and deletes the work
directory on exit. Both its positive path and its expected rejections are
executable checks for:

- an epoch that advances monotonically by exactly one;
- external side effects owned by only the current, unfenced primary epoch;
- promotion rejection without an incident, two distinct authorizers, and two
  independently controlled fence records;
- exact `standby -> database -> api -> provider-canary -> provider -> async`
  activation order;
- idempotent outbox replay and deduplicated application on repeated
  reconciliation; and
- rejection of directly reopening the old primary as failback.

The local result explicitly records that no production mutation was attempted,
RPO/RTO was not measured, and site acceptance was not proven. It is a regression
test of the repository's safety model, not evidence for T36 or a production
promotion/failback runbook execution.

## Evidence envelope

Copy `templates/evidence/*.json` into an absolute, operator-controlled directory
and replace every placeholder. Required files are:

- `incident.json`, including a concrete incident and two distinct people;
- `fence-1.json` and `fence-2.json`, using different mechanisms and control
  domains;
- `lag.json`, with a measured lag no greater than 60 seconds;
- `snapshot.json` and exact `snapshot.sha256`;
- `dependency-readiness.json`, covering all eight external dependencies;
- `stage-readiness.json`, specific to the one requested activation stage.

Run a read-only validation or dry plan:

```bash
export PHASE8_EVIDENCE_DIR=/absolute/operator/evidence/INC-123
export PHASE8_DEPLOYMENT_ID=deployment-uuid
export PHASE8_SOURCE_SITE=production-primary
export PHASE8_TARGET_SITE=production-dr
export PHASE8_REQUESTER_ID=operator-a
export PHASE8_APPROVER_ID=operator-b
export PHASE8_CURRENT_EPOCH=8
export PHASE8_REQUESTED_EPOCH=9
deploy/dr/phase8-drill.sh validate database
deploy/dr/phase8-drill.sh plan database
```

Mutation additionally requires the exact Kubernetes context, namespace,
release, a primary-site values file, and a stage-specific confirmation token.
Credentials and secrets must come from the operator's standard Kubernetes and
external-secret environment; they are never command arguments.

```bash
export PHASE8_KUBE_CONTEXT=production-dr-admin
export PHASE8_NAMESPACE=sms-platform
export PHASE8_RELEASE_NAME=sms-platform
export PHASE8_SITE_VALUES_FILE=/absolute/operator/production-dr-promoted.yaml
export CONFIRM=promote-production-dr
deploy/dr/phase8-promote.sh execute database
```

Do not use `values-dr.yaml` for the promoted release: that file intentionally
pins component scaling to zero and permits only its two passive standby replicas.
The promotion values file must carry the same
digest-pinned artifacts and external dependency contract that was independently
reviewed in the evidence envelope.

Execute mode binds `incident.json` current/requested epochs, the merged site
`global.deploymentEpoch`, the live Helm release epoch and the upgrade override
to the same `current -> current+1` tuple. It copies site values into an owned,
fsynced mode-0400 snapshot, opens that inode read-only, removes its pathname and
uses the same descriptor and argument array for a local exact-release-name Helm
render and the later upgrade. The local render occurs before any cluster read.

Still open and therefore a production stop condition: evidence timestamps have
no bounded freshness/ordering policy, and dependency-readiness artifact/
configuration tuples are not cryptographically or semantically bound to the
site-values snapshot/render digest. Until a reviewed canonical authorization
manifest closes those bindings, structural validation must not be reported as
production promotion authorization. The signed chart/primary-overlay source is
also not snapshotted into the site-values inode, and Helm has no release-revision
compare-and-swap between `helm get values` and `helm upgrade`; immutable signed
source plus externally enforced single-writer promotion serialization remain
mandatory target controls.

A zero exit status proves only local evidence structure or Helm completion. RPO
and RTO may be recorded as met only after a real drill with authoritative source
timestamps, data-loss measurement, provider canary/DLR evidence and business
flow verification.
