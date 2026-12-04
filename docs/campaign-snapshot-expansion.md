# Campaign snapshot expansion: migration-free slice and production gate

## Current status

The migration-free Go domain, repository adapters, tenant HTTP surface, and
OpenAPI/AsyncAPI contracts exist. This is **not deployable or production-ready**
yet: migration `054`, the primary-only worker composition, the completion
outbox/topic wiring, and server-owned transactional classification evidence are
intentionally absent because they require explicit security approval.

The existing synchronous `POST /v1/campaigns/{campaign_id}/snapshot/finalize`
contract remains the small preview/test path. Its PostgreSQL contract is still
limited to 1,000 eligible recipients and a 2 MiB JSONB item payload. Large
campaigns use the separate asynchronous resource:

- `POST /v1/campaigns/{campaign_id}/snapshot/expansions` enqueues an idempotent,
  PII-free request and returns `202`.
- `GET /v1/campaigns/{campaign_id}/snapshot/expansions` returns only status,
  aggregate counts, and immutable hashes.
- `POST /v1/campaigns/{campaign_id}/snapshot/expansions/{expansion_id}/cancel`
  records an idempotent cancellation request.

## Implemented migration-free invariants

- A worker handles at most 1,000 contacts per call and rejects more than
  1,000,000 scanned recipients. It does not retain the full campaign in memory.
- Claims are deployment/site/epoch scoped and pass the warm-standby fencing
  guard before any work.
- Contact reads use a strict ascending keyset cursor. The worker recomputes each
  batch evidence hash from the ordered contact IDs and immutable source hashes.
- Recipient item IDs, variant assignment, variable hashes, item hashes, rolling
  hashes, and final manifest hashes are deterministic.
- An apply call carries the expected cursor, expected scanned count, prior
  manifest, bounded deltas, and bounded items. A conforming RPC commits item
  staging, counts, cursor, and manifest together, so a crash after commit is a
  safe replay.
- Recipient plaintext exists only inside `Materializer`. HTTP responses,
  completion events, logs, and telemetry may contain IDs, counts, and hashes,
  but never recipient/contact material, ciphertext, message bodies, secrets, or
  access tokens.
- Cancellation observed during load, apply, or finalize is a successful
  terminal observation, not a reason to replay recipient work.

## Required migration `054` protocol (blocked pending approval)

Migration `053` is reserved by the customer workspace. The expansion migration
must therefore be `054` or later and must be reviewed as one security-sensitive
change; it must not be split into an unreviewed workaround.

The migration must create tenant/deployment-scoped, FORCE-RLS expansion job and
staging tables. The enqueue transaction must freeze the campaign version,
segment version/rule, template and variant material, policy version, source
cutoff/evidence, and server-owned classification evidence. The current contacts
table is mutable, so `updated_at <= cutoff` alone cannot reconstruct pre-update
attributes; `054` must persist an immutable per-request source version or an
equivalent append-only contact version reference.

Only a `NOLOGIN` `svc_campaign_expander` connection role may execute the
following least-privilege SECURITY DEFINER RPCs; it receives no direct table
grants:

- `campaign.expander_claim`
- `campaign.expander_load_batch`
- `campaign.expander_apply_batch`
- `campaign.expander_finalize`
- `campaign.control_enqueue_snapshot_expansion`
- `campaign.control_get_snapshot_expansion`
- `campaign.control_cancel_snapshot_expansion`

Every RPC must validate deployment, tenant where applicable, worker, site,
epoch, lease owner/deadline, actor, and request IDs. Claim must use bounded
`FOR UPDATE SKIP LOCKED`; load must use `contact_id > cursor ORDER BY contact_id
LIMIT <= 1000`; apply must compare-and-swap cursor/scanned/prior-manifest and
make duplicate item IDs or contacts a replay rather than a second count.
Finalize must atomically create the immutable snapshot header/items, close the
job, and insert the PII-free transactional outbox event. No partially finalized
snapshot may be visible.

Active RET suppression is a live legal veto, not frozen marketing selection.
The initial safe implementation should have the RET transaction atomically set
any affected running expansion to `cancel_requested`. Load/apply/finalize must
lock and re-check that state and active suppression before commit. The whole
expansion is then cancelled and may be re-enqueued against the new suppression
state; this avoids publishing a stale eligible manifest. A finer-grained
tombstone/re-hash scheme requires a separate reviewed design.

Fresh PostgreSQL 17 tests must attack cross-tenant/deployment reads, direct
table access, forged site/epoch/lease claims, cursor races, duplicate apply,
ambiguous commit replay, cancellation/finalize races, RET/finalize races, and
two-worker claims. All must run with FORCE RLS and the exact runtime roles.

## Classification gate

`Job.MessageClass` is not authorization evidence. The migration-free local
materializer invokes the general workflow classifier, which deliberately
demotes forged `transactional` and `otp` job values to `commercial`. This keeps
the disabled path fail-closed, but also means an approved transactional
campaign cannot yet receive transactional treatment.

Before runtime enablement, `054` must load a server-owned proof that binds the
same approved template version, its verified review decision, the campaign's
closed approval workflow, tenant, and material hash. Only that proof may select
transactional. OTP remains exclusive to the dedicated OTP API workflow and is
never granted to campaign expansion. Unknown message classes must fail closed.

## Runtime and event gate

The AsyncAPI contract declares
`campaigns.snapshot.expansion.completed.v1` and its DLQ, but no producer is
wired and the topic is not provisioned. After approval, the primary-only worker
must be composed with current fencing authority, a dedicated least-privilege
pool, bounded batch/lease/poll configuration, graceful cancellation, and
payload-free metrics. Compose and Helm must keep the worker disabled on warm
standby and must provision/verify the main and DLQ topics, ACLs, 32 partitions,
and locked 30-day retention. Until then this contract/runtime drift is an
explicit release blocker.

## Verification

The acceptance test creates and processes exactly 1,000,000 synthetic
recipients in 1,000-recipient batches, checks exact counts and final hashes,
and enforces a 16 MiB retained-heap growth budget. A second 1,000,000-recipient
test simulates an ambiguous response after the first committed batch and proves
resume without duplicate counts. Tests and diagnostics emit counts/hashes only.

Relevant commands:

```sh
go test ./internal/campaign/expansion/... ./internal/campaign/postgres ./internal/controlapi/phase4 -count=1
go test -race ./internal/campaign/expansion/... ./internal/campaign/postgres ./internal/controlapi/phase4 -count=1
make test-contract
```

Production PostgreSQL/RLS, runtime, Compose/Helm, and topic tests cannot be
truthfully executed until the approved `054` and runtime wiring exist.

## Exact approval required

The reviewer requires this exact Turkish authorization before the blocked
changes are implemented:

> Campaign 054’ün svc_campaign_expander NOLOGIN rolünü, FORCE-RLS expansion job/staging tablolarını, tenant/deployment/fencing doğrulamalı SECURITY DEFINER claim/load/apply/finalize RPC grant’lerini, primary-only campaign expansion worker runtime/Compose/Helm wiring’ini ve server-owned approved-template campaign classification değişikliğini eklemeyi onaylıyorum.
