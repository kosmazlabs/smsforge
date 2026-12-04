# Event contract rules

`contracts/asyncapi/platform-events-v1.yaml` declares channels and references strict
JSON Schemas under `contracts/events/`. Events provide asynchronous transport, not a
new system of record.

## Durable publication and consumption

1. A domain transaction changes the aggregate, appends its domain event, and inserts
   an outbox row atomically.
2. The outbox relay publishes with `event_id` as the producer identity and marks the
   outbox row only after broker acknowledgement.
3. A consumer inserts `(consumer_name, event_id)` into its persistent inbox in the same
   transaction as its domain effect.
4. The consumer commits its broker offset only after that transaction commits.
5. Duplicate delivery, relay restart, partition reassignment, and Redis loss therefore
   do not repeat the business effect.

The broker can be rebuilt from PostgreSQL outbox/nonterminal state after DR promotion.
Redis and Redpanda are never authoritative for message or financial state.

## Envelope invariants

- IDs are UUIDv7 values represented as standard UUID strings.
- `tenant_id` is mandatory for every current tenant event. Platform-wide events need
  a separately versioned envelope; a nil or magic tenant is forbidden.
- `correlation_id` follows the user-visible operation or batch.
- `causation_id` is the event that caused this event, or null for the root command.
- `occurred_at` records transaction time in UTC, not broker publication time.
- `traceparent` may be null but, when present, is W3C format.
- The envelope and topic key contain no complete MSISDN or message body. Stable tokens
  are keyed HMAC values scoped so that unauthorized cross-tenant correlation is not possible.
- `schema_version` is the integer event schema major and is currently `1`.

## Partition and ordering semantics

Ordering is guaranteed only inside one partition. Message pipeline topics use a stable
tenant/destination token where sequencing matters. Delivery topics use provider and
normalized provider-message tokens. A consumer must still use aggregate version or
state-transition validation because retry and cross-topic timing can reorder effects.

Increasing partition count requires an explicit ordering impact review. No algorithm
may assume that all events for a tenant share a partition forever.

## Failure handling

Every declared main topic has the `.dlq.v1` address recorded in AsyncAPI. A DLQ record
uses `dead-letter.v1.schema.json`, preserves the original event, and adds classification,
attempt count, and a non-sensitive stack fingerprint. Replaying a DLQ record preserves
the original `event_id`; it does not manufacture a new business command.

Schema-invalid events are never coerced. They go to the relevant DLQ and generate an
alert. Permanent domain rejection is recorded as a domain terminal state where the
state machine defines one, rather than disappearing into a DLQ.

## Evolution

Optional fields may be added to a v1 schema after compatibility checks. Required-field
additions, deletions, enum narrowing, type changes, or meaning changes require a v2
schema and topic. During migration, producers may dual-publish only with a written ADR,
separate outbox identities, monitoring, and a bounded removal date.
