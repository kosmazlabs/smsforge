# Phase 8 production deployment runbook

## Purpose and safety boundary

Deploy one licensed SMS Platform instance as a single writable
`production-primary` site with a separate `production-dr` warm standby. This
runbook deploys application workloads only. PostgreSQL, Redis, Redpanda,
ClickHouse, S3-compatible object storage, OTel, ingress, external-secret
delivery, deployment-epoch authority and provider gateways are independently
operated data-plane prerequisites. The chart intentionally installs none of
them.

Never put a credential in Git, a values file, a command argument, a ConfigMap or
an evidence document. Values contain only names of pre-provisioned Secrets.
Kubernetes/registry credentials come from the operator's standard environment.

## Risks and stop conditions

- A floating image tag, missing digest, missing configuration checksum, empty
  readiness reference or broad `0.0.0.0/0`/`::/0` network range is a stop.
- A dependency that is installed but has no immutable artifact digest and
  configuration checksum is not ready.
- A Pod that needs root, a writable root filesystem, service-account token,
  extra Linux capabilities, host namespace or host path is not approved by this
  package.
- A render that creates a Secret, LoadBalancer Service or unlisted egress path is
  a stop.
- The warm-standby release must never use primary values or replicas outside the
  exact web=1/passive-provider-gateway=1 allowlist.
- Do not infer readiness from a Helm exit code alone.

## Diagnosis and preflight

1. Record the deployment UUID, site ID, change ticket, requester and reviewer.
2. Independently obtain each prerequisite's release/version, artifact digest,
   configuration checksum, explicit CIDRs/ports, Secret reference and readiness
   evidence. Validate the evidence against
   `deploy/kubernetes/external-dependencies.schema.json`.
3. Verify backend and web manifests by digest and record both `amd64` and `arm64`
   platform digests, SBOMs and signature-verification results.
4. Derive release migration evidence from the exact signed source checkout. Copy
   both values into the reviewed site values as
   `global.expectedMigrationVersion` and
   `global.expectedRLSMigrationChecksum`. Do not calculate them from a live
   database and do not hand-edit the output:

   ```bash
   make migration-integrity
   ```

   Every production process reads the independently computed database ledger
   chain through `platform.runtime_integrity()` before readiness. A version or
   SHA-256 mismatch keeps the process unavailable.
5. Run local static checks:

   ```bash
   python3 scripts/phase8_validate_deployment.py \
     --site-values "$PRIMARY_SITE_VALUES" --site-role primary
   python3 -m unittest discover -s scripts/tests -p 'test_phase8_*.py'
   bash -n deploy/dr/phase8-promote.sh deploy/dr/phase8-drill.sh
   ```

6. On an approved tooling host with pinned Helm/Kubernetes validators, render
   `values.yaml`, the reviewed site values and `values-primary.yaml`. Run schema
   validation, policy validation and Kubernetes server-side dry-run. Store the
   rendered-manifest SHA-256 and outputs. The local repository has no right to
   claim this gate when Helm or a cluster is absent.
7. Confirm NetworkPolicy enforcement is supported by the site's CNI and perform
   deny/allow probes from disposable Pods. A NetworkPolicy object without an
   enforcing CNI is not evidence.

## Controlled mutation

Apply the namespace baseline first:

```bash
kubectl --context "$KUBE_CONTEXT" apply --server-side \
  --field-manager=phase8-platform \
  --filename deploy/kubernetes/namespace-baseline.yaml
```

Install the primary initially at `database` with external side effects disabled.
The site values file supplies identifiers, digests, dependency contracts and
external Secret names. It contains no secret values.

```bash
helm upgrade --install sms-platform deploy/helm/sms-platform \
  --kube-context "$KUBE_CONTEXT" \
  --namespace sms-platform \
  --values "$PRIMARY_SITE_VALUES" \
  --values deploy/helm/sms-platform/values-primary.yaml \
  --atomic --wait --timeout 10m
```

Install the independently reviewed warm standby with its site file and the DR
overlay last. This creates one static web replica and one passive
provider-gateway replica. The latter receives only DB/OTel keys; all component
scales remain zero and no workload-runtime/provider/payload/webhook material is
projected:

```bash
python3 scripts/phase8_validate_deployment.py \
  --site-values "$DR_SITE_VALUES" --site-role dr
helm upgrade --install sms-platform deploy/helm/sms-platform \
  --kube-context "$DR_KUBE_CONTEXT" \
  --namespace sms-platform \
  --values "$DR_SITE_VALUES" \
  --values deploy/helm/sms-platform/values-dr.yaml \
  --atomic --wait --timeout 10m
```

Advance exactly one reviewed activation stage per change:

1. `database`: data stores, object storage and epoch authority are ready; no app
   replica is started.
2. `api`: control API, message API and web become available; provider/async
   workloads remain at zero and allowed-gateway egress remains closed.
3. `provider-canary`: set external side effects to boolean `true`; authorize
   only the canary route and obtain submit plus DLR evidence.
4. `provider`: enable normal provider/SMPP/integration paths after the canary.
5. `async`: enable outbox, scheduler, webhook, finance/payment/invoice and
   reporting workers last.

Never script automatic advancement through these stages. The reviewed values
and rendered manifest for every stage are separate release evidence.

## Verification

For every active Deployment verify digest-only image IDs, ready replicas,
startup/readiness/liveness probes, requests/limits, restricted security context,
PDB, zone spread and host anti-affinity. Verify ServiceAccounts do not mount
tokens and Services are ClusterIP. Exercise default-deny and each explicit DNS,
database, Redis, Redpanda, ClickHouse, S3, OTel, epoch-authority and provider
gateway path.

At the canary stage, prove that only the approved canary can submit and receive a
DLR. At provider and async stages, reconcile nonterminal messages, outbox lag,
webhook retries, payment/invoice jobs and reporting jobs before declaring the
release healthy. Record operator verification results in your deployment log
(see [Production Readiness Checklist](../guides/release-handover-checklist.md)).

## Rollback

Stop external side effects first: return to the last reviewed `api` manifest with
`externalSideEffectsEnabled=false`, revoke provider routes externally and verify
the fence. Roll application images back only to a previously signed,
schema-compatible digest. Do not automatically reverse database migrations or
rewrite ledgers/outboxes; use their domain correction and restore runbooks.
Reconcile accepted-but-nonterminal work before re-enabling any egress.

## Escalation

Escalate to incident command, security and the relevant data-plane owner for a
signature mismatch, epoch disagreement, NetworkPolicy bypass, Secret exposure,
replication lag, provider duplicate risk, ledger mismatch or object-lock failure.
Do not activate DR merely because a primary rollout failed; ADR-0005 fencing and
two-person promotion controls still apply.

## Follow-up

Attach immutable manifests, checksums, policy results, live probe outputs,
provider canary evidence, reviewer identities and rollback decision to the
change record. Schedule a real warm-DR drill. This runbook itself is not RPO/RTO
evidence.
