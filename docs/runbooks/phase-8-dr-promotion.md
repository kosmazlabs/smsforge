# Phase 8 warm-DR promotion runbook

## Purpose and invariant

Recover the single licensed production deployment at `production-dr` without
creating two writable/provider-active sites. The DR site is a warm standby, not
active-active. In normal state public writes, provider/SMPP outbound, schedulers,
outbox, webhooks, payment, invoice and reporting workers are disabled. The only
nonzero workloads are one static web and one passive provider-gateway replica.
The gateway receives exact DB/OTel keys for integrity/readiness, but no
provider/payload/webhook/runtime Secret; public ingress, broker/epoch/provider
egress and allowed-gateway egress are absent.

There is no automatic promotion. A real incident, two distinct people and at
least two independently controlled fences are mandatory.

## Risks and stop conditions

Stop if the old primary can still accept writes or reach a provider; if either
fence is unverified; if both fences use the same mechanism/control domain; if
requester equals approver; if deployment/site/epoch identifiers differ; if lag
is unknown or measured above 60 seconds; if snapshot checksum/object lock/key
evidence is missing; or if any external dependency is unready. Uncertainty is a
failed gate, not permission to continue.

Also stop unless `PHASE8_CURRENT_EPOCH` and `PHASE8_REQUESTED_EPOCH` are the
exact incident tuple with `requested=current+1`, the promoted site file carries
the requested epoch, and the live release carries current epoch for `database`
or requested epoch for later stages.

The `RPO <= 60 seconds` and `RTO <= 15 minutes` objectives may be marked met only
from a real drill/incident evidence timeline. Pre-promotion lag alone is not RPO,
and a successful Helm command is not RTO.

## Diagnosis and read-only preparation

1. Declare an incident and assign incident command. Record deployment UUID,
   source/target sites and current/requested epoch.
2. Assign requester and a different approver.
3. Fence the primary through two independent control domains, for example:
   provider route/credential disablement and primary network isolation. Retain
   immutable evidence from each control owner.
4. Measure PostgreSQL replication lag/LSNs, object replication state and the
   last acknowledged business write. Capture a locked encrypted snapshot and an
   exact SHA-256 of `snapshot.json`.
5. Copy `deploy/dr/templates/evidence` to an absolute, access-controlled incident
   directory, replace every placeholder and set only the requested stage's
   readiness checks.
6. Validate and preview without mutation:

   ```bash
   deploy/dr/phase8-drill.sh validate database
   deploy/dr/phase8-drill.sh plan database
   ```

The required environment variables are documented in `deploy/dr/README.md`.
They contain identifiers and local paths only, never credentials.

## Controlled mutation

The external data-plane owners first perform and evidence the database/object
promotion and deployment-epoch advance. They must prove stale-epoch rejection.
This repository does not invent those operator-specific commands.

Then invoke one chart stage with an exact confirmation token:

```bash
export CONFIRM=promote-production-dr
deploy/dr/phase8-promote.sh execute database
```

For each later stage, collect fresh `stage-readiness.json` with the exact previous
stage evidence, obtain approval, run `check` and `plan`, then explicitly execute
only that stage. Execute mode also checks the current Helm release stage,
deployment ID, target site, role and stage-appropriate epoch before mutating it.
It validates one fsynced read-only snapshot and uses that same unlinked inode
plus the same values argument array for an exact-release-name local render and
the eventual upgrade:

1. `database` — externally promoted DB/object store, epoch advanced, stale epoch
   rejected; chart still runs no application.
2. `api` — DB and epoch paths verified; enable API/web.
3. `provider-canary` — authorize one canary route and enable provider egress.
4. `provider` — require successful canary submit and DLR; enable provider/SMPP
   paths.
5. `async` — require provider egress/reconciliation readiness; enable outbox,
   scheduler, webhooks, finance/payment/invoice and reporting last.

Never pass kubeconfig data, tokens, passwords or provider keys as arguments.
Never use `values-dr.yaml` after promotion because it intentionally pins every
component replica to zero and permits only the two passive standby replicas. The
promoted values must be independently reviewed and must
carry the same pinned artifact/dependency contract as the evidence envelope.

The current structural envelope does not enforce bounded timestamp freshness or
bind dependency-readiness artifact/configuration tuples to the exact site/render
digest. Those are explicit production stop conditions pending a reviewed
canonical authorization manifest; operator comparison is not cryptographic
proof and must not be presented as such. The chart/primary overlay must also
remain in the exact signed checkout, and the target must enforce a single
promotion writer: Helm provides no revision compare-and-swap between this
script's release read and upgrade.

## Verification and objective measurement

After each stage verify epoch, exact digest, replicas, probes, NetworkPolicy and
audit events. After the canary record message ID, submit response and DLR from
authoritative systems. Before async activation reconcile accepted/nonterminal
messages, outbox, webhook attempts, payment/invoice state and ledgers.

Use `docs/evidence/phase-8-dr-drill-template.md`. Measure RPO from authoritative
last-acknowledged primary state versus recovered state, not from an estimate.
Measure RTO from declared recovery start to the predeclared critical business
flow being verified. Leave the objectives `NOT ASSESSED` unless all raw evidence
exists.

## Rollback and failback

Before provider activation, rollback means returning the target chart to
`values-dr.yaml`, disabling target ingress/egress and investigating. After any
external effect, fence the target provider routes first, disable side effects,
preserve audit evidence and reconcile all nonterminal work. Never re-enable the
old primary automatically. Failback is a new, separately approved DR operation
with new fences, new epoch and fresh snapshot/lag evidence.

## Escalation

Escalate immediately for split-brain indication, stale-epoch acceptance,
provider activity from both sites, checksum/signature mismatch, object-lock
failure, missing audit events, duplicate submissions or financial divergence.
Incident command owns stop/continue; the automation must remain stopped.

## Follow-up

Retain the evidence directory read-only/WORM, command outputs, rendered
manifests, audit logs, provider canary, reconciliation and business-flow proof.
Open corrective actions for every manual workaround or missed objective. A
tabletop exercise or local validator pass must never be reported as an achieved
RPO/RTO drill.
