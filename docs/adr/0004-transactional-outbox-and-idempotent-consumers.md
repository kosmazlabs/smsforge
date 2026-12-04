# ADR-0004: Transactional outbox and persistent consumer inbox

- Status: Accepted
- Date: 2026-08-23
- Owners: Messaging, data, reliability

## Context

Writing PostgreSQL state and then publishing to Redpanda creates a crash window: state
may commit without an event, or an event may publish before state commits. Broker
exactly-once labels cannot make external provider, webhook, payment, invoice, or ledger
effects automatically exactly once. Redis is not durable enough to resolve this.

## Decision

Every domain transition that emits an event inserts an immutable outbox record in the
same PostgreSQL transaction. A relay claims rows with bounded locking, publishes the
contract event keyed as declared in AsyncAPI, and records broker acknowledgement. Relay
restarts may republish the same `event_id`.

Every consumer records `(consumer_name, event_id)` in a persistent PostgreSQL inbox in
the same transaction as its business effect. Broker offset commit occurs afterward.
Duplicate events return the recorded result/no-op. Side-effecting external operations
also use durable domain idempotency identities and reconciliation because an external
timeout can remain ambiguous.

PostgreSQL is authoritative. Redpanda provides transport/backpressure/replay. Redis may
cache dedupe lookup but its loss cannot change behavior. DR promotion republishes
unpublished outbox and reconstructs nonterminal work after fencing; broker replication
is not relied on as the sole RPO mechanism.

## Required record semantics

- Outbox: event ID/type/version, tenant/deployment/aggregate/correlation/causation,
  payload or immutable payload reference, creation time, publication claim/attempt,
  acknowledgement metadata, and last non-sensitive error.
- Inbox: consumer name/version, event ID, processed time, aggregate/result reference,
  and payload hash to detect illegal event-ID reuse.
- A repeated event ID with another payload hash is quarantined and alerted, never treated
  as a normal duplicate.
- Archival/deletion follows retention and evidence policy; it cannot race an unpublished event.

## Consequences

- Event delivery is at least once; business effects are effectively once under the
  documented idempotency key and state invariants.
- Additional tables, cleanup, lag monitoring, poison-event handling, and replay tooling
  are required.
- Event consumers may not perform an untracked external side effect inside a transaction
  and assume rollback can undo it.
- APIs must not claim delivery based only on broker acknowledgement.

## Rejected alternatives

- Database commit followed by best-effort publish: rejected due event loss.
- Publish followed by database commit: rejected due ghost events.
- Redis-only idempotency: rejected due eviction/loss and financial retention needs.
- Claims of end-to-end exactly once: rejected because provider/network ambiguity exists.

## Verification

- Crash before/after domain commit, publish, broker acknowledgement, inbox commit, and
  offset commit is injected; final state/effect is correct and unique.
- Redis and broker restarts do not lose authoritative work.
- Duplicate and payload-conflicting event IDs are tested.
- Outbox lag, failure class, retry age, and DLQ have alerts and runbook links.
