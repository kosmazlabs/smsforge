# Pipeline worker stage composition

`cmd/pipeline-worker` runs one closed `WORKER_MODE`. The durable messaging
pipeline modes are:

| Mode | Database role | Consumes | Durable result |
| --- | --- | --- | --- |
| `compliance` | `svc_compliance` | `messages.accepted.v1` | `BLOCKED`/`INVALID`, or `CLEARED` plus `messages.cleared.v1` |
| `quote` | `svc_routing` | `messages.cleared.v1` | `NO_ROUTE`, or `QUOTED` plus `messages.quoted.v1` |
| `billing` | `svc_billing` | `messages.quoted.v1` | `INSUFFICIENT_BALANCE`, or an exact wallet hold plus `FUNDED` and `messages.funded.v1` atomically |
| `routing` | `svc_routing` | `messages.funded.v1` | provider-ready ciphertext plus `DISPATCH_READY` and `messages.dispatch.v1` or `messages.priority.otp.v1`, atomically |
| `webhook` | `svc_routing` | `webhooks.pending.v1` | signed settlement, retry outbox, or durable dead-letter/audit |
| `scheduler` | `svc_scheduler` | due `campaign.schedules` rows | `scheduled -> reserving` plus one fenced `campaigns.run.requested.v1` outbox event |
| `report` | `svc_archive` | leased `reporting.export_jobs` rows | immutable PostgreSQL snapshot + idempotent ClickHouse receipt + PII-controlled object + `exports.completed.v1` |
| `archive` | `svc_archive` | allowlisted `audit.events` rows | tenant hash-chain manifest + Object-Lock WORM proof + `audit.evidence.archived.v1` |

Compliance also runs the existing storage-scan workload. Provider submission
and provider outcomes are intentionally outside these modes.
Local/CI compliance composes the explicit MinIO/ClamAV fixture. Production
currently requires a complete injected `StoragePorts` graph for S3, malware scan
and readiness; stock production therefore fails closed. A built-in production
graph using projected storage credentials, optional bounded custom CA trust and
exact-egress HTTPS S3/TLS ClamAV would change security boundaries and is not
implemented without separate risk-disclosed approval.

## Webhook delivery mode

`WORKER_MODE=webhook` uses fixed group `pipeline-webhook-v1`, disables automatic offset commits, and polls one record at a time. It accepts only strict `webhook.pending` v1 on `webhooks.pending.v1`, keyed `tenant_id:endpoint_id`. Stable broker event ID and exact envelope hash go to migration 042 SECURITY DEFINER claim RPC; there are no table mutation grants.

For a claimed delivery the worker reads the signing key afresh, verifies persisted deployment/site/epoch against a fresh authority assertion at the last possible point, signs the canonical body, performs one bounded POST, and durably settles before committing the offset. Retry uses one stable ID for both retry envelope and outbox row. Terminal failure creates tenant-scoped dead-letter and audit rows. Transient DB, secret, authority, network, and settlement failures stay uncommitted; malformed envelopes are poison and stop the workload.

Webhook settings:

- `WEBHOOK_WORKER_ACTOR_ID`: canonical principal UUID; mandatory non-locally, local fixture UUID rejected there.
- `WEBHOOK_HTTP_TIMEOUT`: default `10s`, allowed `100ms..30s`.
- `EGRESS_ALLOWED_HOSTS`: exact callback-host allowlist.
- `WEBHOOK_SECRET_DIRECTORY`: explicit projected-secret directory. Stock
  production composition accepts only `/var/run/secrets/sms-platform/webhook`;
  local/CI may use an explicit absolute fixture directory.
- `WEBHOOK_ALLOW_LOCAL_HTTP_FIXTURE=true`: local/CI loopback-HTTP opt-in. Presence, even `false`, is rejected non-locally.
- `WEBHOOK_LOCAL_DEPLOYMENT_EPOCH`: explicit positive local/CI epoch fixture.

Projected filename is `<lowercase SHA-256 of exact secret_ref>.secret`; the reference is never a path. File format is exactly version, not-before RFC3339Nano, not-after RFC3339Nano, and standard-base64 key (32..4096 decoded bytes), one per line. Reads are root-confined, bounded to 8 KiB, regular-file and mode checked, non-cached, and redact reference/key.

The stock production graph opens a root-confined `DirectorySecretResolver` only
when `WEBHOOK_SECRET_DIRECTORY` is explicitly the canonical path. Missing,
noncanonical or unopened projection fails before PostgreSQL or broker startup.
The Helm chart mounts a separately managed signing Secret only into an active
primary `pipeline-webhook` Pod; warm-standby and restore receive no env, mount or
volume. The chart does not create or populate that Secret. `BuilderWithAllPorts`
remains an explicit injection seam. When transport and authority are not
injected, the stock graph constructs a proxy-free TLS 1.2+ transport with system
roots, exact egress-host/443 enforcement, per-dial DNS resolution and
public-address-only selection, plus the same bounded HTTPS epoch authority used
by routing and the scheduler. Application host/scheme/port/redirect checks
remain a second fence. Production still fails with `ErrWebhookSecurityPorts`
when any resolver, transport or authority configuration is missing or unsafe.

Readiness requires PostgreSQL, the consumer, runtime integrity, and a fresh exact deployment/site/epoch assertion at `async_enabled`. Shutdown bounds in-flight work and closes consumer, DB, broker-secret handle, resolver, and owned transport exactly once.

## Campaign scheduler mode

`WORKER_MODE=scheduler` polls only the guarded
`campaign.scheduler_claim_due` RPC. The runtime role has no direct campaign,
snapshot, schedule, transition, or outbox table grants. Immediately before every
claim the worker obtains a fresh authority assertion and requires the exact
deployment, active site, epoch, freshness window, and `async_enabled` stage.
The RPC atomically locks due work with `SKIP LOCKED`, moves the campaign to
`reserving`, completes the one-shot schedule, appends transition evidence, and
writes one PII-free site/epoch-bound run event. A lower epoch than any prior run
event fails as rollback.

Warm standby, production DR and restore roles return `ErrInactiveSite` before
opening a scheduler database connection. Local/CI uses only an explicit positive
`PIPELINE_LOCAL_DEPLOYMENT_EPOCH`; stock staging/production composition builds a
fresh `fencing.Authority` from the exact allowlisted HTTPS
`DEPLOYMENT_EPOCH_SOURCE`. A tested distribution may still inject that port.
`CAMPAIGN_SCHEDULER_ACTOR_ID` is mandatory outside local/CI and both site and
actor identities must be canonical UUIDs.

## Report and archive modes

`report` claims at most one export lease, freezes at most 10,000 rows/8 MiB in
PostgreSQL, applies an exact per-report column allowlist, writes an idempotent
ClickHouse projection receipt, and renders bounded CSV, XLSX, PDF or Parquet.
The built-in Parquet encoder emits PLAIN BYTE_ARRAY data pages and Thrift
Compact metadata; it does not wrap arbitrary bytes with `PAR1`. Spreadsheet
formula prefixes are neutralized. Object registration, terminal export state
and the PII-free completion event settle atomically.

`archive` claims one authoritative tenant at deployment scope and serializes a
tenant chain with an advisory lock. The manifest contains hashes, identifiers
and event classification, never raw audit metadata. A fresh epoch assertion is
checked immediately before WORM I/O. Completion verifies the database-derived
chain, exact object hash/version token, COMPLIANCE mode, legal hold, retention
and the 30-minute SLA in one transaction.

The stock report composition builds a bounded ClickHouse HTTP adapter from
`CLICKHOUSE_DSN` whenever a sink is not explicitly injected. Local/CI Compose
therefore uses the real local ClickHouse HTTP service; `FakeClickHouse` remains
an explicit unit-test fixture and is rejected when injected outside local/CI.
The adapter requires HTTPS outside local/CI, rejects redirects and native DSNs,
uses Basic Auth without retaining credentials in the request URI, applies a
10-second timeout and 16 MiB request/response ceilings, verifies an idempotent
hash/count receipt before and after insert, and reports ready only when the
fixed projection table exists.

Local/CI still uses a deterministic non-secret delivery token, non-KMS manifest
fixture and a MinIO bucket created with Object Lock. Non-local composition must
call `BuilderWithProductionPorts` with encrypted artifact/token ports and an
external readiness port for report mode, plus a KMS sealer, Object-Lock WORM
store and fresh epoch authority for archive mode. The stock command injects
none of those remaining ports and therefore fails closed outside local/CI.

## Durable ordering and replay

Each consumer disables automatic offset commits and processes one bounded
record at a time. It first asks the stage-specific replay RPC for the stable
event ID and SHA-256 of the exact broker envelope. A new event is decoded with
unknown fields rejected and matched to the authoritative tenant-scoped message
snapshot. Compliance reads only immutable legal evidence; quote uses the
already persisted quote/route snapshot; billing binds that exact quote to a
tenant-currency wallet hold; routing obtains a fresh deployment epoch.

The stage-specific apply RPC then performs this order in one serializable,
tenant-scoped database transaction:

1. verify deployment, tenant, actor, request and exact runtime role;
2. claim `consumer_inbox` with the immutable event hash;
3. lock the message and validate its expected source state;
4. for routing, resolve the exact acceptance-bound source ciphertext and build
   a closed Telnyx REST/SMPP payload; no event supplies plaintext or references;
5. apply the closed state transition and insert the downstream outbox record;
   routing also inserts the authenticated provider ciphertext in this same RPC;
6. insert the immutable stage receipt binding the event, request hash, result,
   and outbox ID.

An exact retry returns `replay`; a changed event or result returns a durable
conflict. The broker offset is committed only after `applied`, `replay`, or a
durably stored tenant-scoped dead letter. Transient database, broker, and epoch
authority failures use bounded exponential delay and remain uncommitted.
Malformed input without a trustworthy tenant envelope is a fatal poison event;
the process becomes non-ready instead of guessing a tenant or acknowledging
the record.

## Runtime gates

Common database and Redpanda settings are loaded by the shared config package.
Redpanda TLS/SASL and local fixture requirements are documented in
`internal/platform/redpanda/README.md`. Stage-specific settings are:

- `PIPELINE_WORKER_ACTOR_ID`: required in production for all four message pipeline modes.
- `PIPELINE_PROVIDER_ID`: required in production for `quote` and `routing`.
- `PIPELINE_QUOTE_TTL`: optional Go duration, default `15m`, allowed `1m..24h`.
- `DEPLOYMENT_EPOCH_SOURCE`: strict HTTPS endpoint used by non-local routing and scheduler.
- `PIPELINE_LOCAL_DEPLOYMENT_EPOCH`: explicit positive local/CI fixture only.
- `PROVIDER_MODE`, `PROVIDER_CREDENTIAL_REF`, and `PROVIDER_SECRET_DIRECTORY`:
  production routing requires a non-mock provider plus the projected
  `payload-aead-key`; missing or unauthenticated source/final material fails
  before dispatch publication.
- `PROVIDER_SMPP_CONCAT_MODE`: closed `udh`, `sar_tlv`, or `provider_managed`
  strategy for generic/Telnyx SMPP provider material.
- `CAMPAIGN_SCHEDULER_ACTOR_ID`: scheduler audit principal; mandatory outside local/CI.

Local fixture actor/provider IDs are never accepted in production. Routing
readiness requires a reachable broker, database, runtime-integrity match, and a
fresh epoch-authority response. Production DR, restore, warm-standby, missing
security ports, unsafe authority URLs, wrong database roles, and unsupported
modes all fail startup or readiness closed. Shutdown stops polling, bounds the
in-flight handler, commits only a durable success, and closes broker, database,
and projected secret handles exactly once.
