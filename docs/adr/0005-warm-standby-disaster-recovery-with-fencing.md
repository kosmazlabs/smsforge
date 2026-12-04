# ADR-0005: Warm standby disaster recovery with controlled fencing

- Status: Accepted
- Date: 2026-08-23
- Owners: Architecture, operations, security
- Supersedes: Active-active multi-site proposals

## Context

The platform must survive primary-site loss with RPO at most 60 seconds and RTO at most
15 minutes. Active-active sites would make provider submission, webhook, scheduler,
payment/invoice, wallet, and consent side effects vulnerable to split brain and duplicate
execution. The user explicitly selected warm standby instead.

## Decision

Operate one active primary Turkey site and one warm standby Turkey site. The primary
site owns all writes and external side effects. PostgreSQL WAL, object data, required
configuration, keys, and evidence replicate asynchronously with measured lag. Warm
applications may run at reduced capacity, but external provider/webhook/finance/scheduler
egress and writable service roles remain disabled.

The checked-in chart currently prewarms only one static web replica and one
provider-gateway replica whose production-DR lifecycle is DB-integrity/Ping-only.
It receives no provider, payload, webhook or workload-runtime Secret and its
NetworkPolicy permits only the database and OTel dependencies. Its PostgreSQL
client sets `default_transaction_read_only=on`, but this is a mutable session
default and the existing `svc_routing` role still has primary data-plane grants.
Consequently this implementation is not evidence that the decision's disabled
writable-role condition is met. A reviewer-approved 060+ least-privilege standby
role (or an independently enforced immutable read-only login), physical standby
and target CNI tests remain promotion/readiness gates.

An authoritative monotonically increasing `deployment_epoch` identifies the only site
allowed to perform external side effects. Provider gateway, SMPP outbound action,
scheduler, webhook dispatcher, payment/invoice jobs, and other irreversible workers
must present the current epoch immediately before I/O. A stale epoch fails closed.

Promotion is controlled, not automatic merely because a health check fails:

1. declare incident and stop/fence primary compute, network egress, credentials, and
   database write path using at least one independent control,
2. establish that the primary cannot resume external effects with the old epoch,
3. measure replication position and record the RPO point,
4. promote DR PostgreSQL/object dependencies in the documented order,
5. advance the authoritative epoch and distribute/verify it,
6. restore Redis caches and republish pending outbox/nonterminal work from PostgreSQL,
7. enable APIs, then controlled canary provider egress,
8. enable scheduler, webhook, and finance jobs last,
9. validate tenant isolation, idempotency, ledger, compliance, submit/DLR, and monitoring.

DNS/LB switching and operator DR IP/VPN credentials are part of the runbook evidence,
not substitutes for fencing. Failback is another planned migration after reconciliation;
the old primary never rejoins as writable automatically.

## Capacity and recovery targets

- RPO: no more than 60 seconds of committed authoritative data at disaster declaration.
- RTO: public/API/provider service restored safely within 15 minutes.
- Warm DR is sized for average production load immediately and can reach the 3,000 TPS
  sustained/8,000 TPS peak profile within the RTO.
- Broker loss does not define RPO; PostgreSQL outbox/nonterminal state reconstructs work.
- Redis is rebuilt. ClickHouse may lag because it is an analytical projection.

## Consequences

- Normal operation is simpler and avoids cross-site write conflicts.
- Promotion requires trained humans/automation, independent fencing, carrier network
  preparation, replication observability, and quarterly drills.
- Asynchronous replication may lose up to the measured RPO; reconciliation handles
  provider effects whose local acknowledgement was in that interval.
- DR cannot be called ready until credentials, routes, TLS, object lock, keys, DNS/LB,
  and operator allowlists are tested from the standby site.

## Rejected alternatives

- Active-active: rejected due split-brain/duplicate/legal/financial risk and explicit user decision.
- Cold backup-only site: rejected because the 15-minute RTO is not credible.
- Automatic database failover that also opens external egress: rejected because DB
  reachability alone does not prove the old site is fenced.
- Broker as recovery source of truth: rejected because event retention/replication does
  not replace transactional state or ledger.

## Verification

- Quarterly full-site-loss drill proves fencing, epoch rejection, measured RPO/RTO,
  provider canary, outbox rebuild, tenant isolation, and ledger reconciliation.
- A chaos test leaves both sites reachable but partitions the control plane; only the
  current epoch can produce external bytes.
- Stale scheduler/webhook/provider/payment/invoice instances fail before I/O.
- DR drill evidence records timeline, actors, commands, replication positions, canary
  IDs, deviations, and remediation owners.
