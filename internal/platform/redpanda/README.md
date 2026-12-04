# Redpanda transport contract

Services use this package as their only Kafka/Redpanda producer and consumer
boundary. `pipeline-worker` with `WORKER_MODE=outbox` owns outbox publication;
provider and pipeline consumers use the manual-commit consumer. The client is
pinned in `versions.lock`, `go.mod`, `go.sum`, and `vendor/`.

## Secure runtime

Staging and production require `REDPANDA_TLS_ENABLED=true`, one explicit
`REDPANDA_SASL_MECHANISM` (`plain`, `scram-sha-256`, or `scram-sha-512`), and
an absolute `REDPANDA_SECRET_DIRECTORY` beneath `/var/run/secrets/` (default:
`/var/run/secrets/sms-platform/redpanda`). The external secret projector must
place these bounded regular files in that directory:

| File | Required | Purpose |
| --- | --- | --- |
| `tls-ca.pem` | yes | Exclusive CA trust roots for broker verification |
| `sasl-username` | yes | Dedicated least-privilege service principal |
| `sasl-password` | yes | SASL credential |
| `tls-client-cert.pem` | when `REDPANDA_MTLS_ENABLED=true` | mTLS identity |
| `tls-client-key.pem` | when `REDPANDA_MTLS_ENABLED=true` | mTLS private key |

The projector owns secret creation and rotation; the application never writes
or prints these values. Relative projected-secret symlinks are supported, but
`os.Root` prevents traversal outside the mounted directory.

Use a distinct SASL principal per deployed producer or consumer. A producer
principal may describe and produce only to its explicitly configured approved
topics, plus the cluster permission Redpanda requires for idempotent
production. A consumer principal may describe and read only its explicitly
configured non-empty subset of approved topics and access only its exact
consumer group. Neither principal may create, alter, or delete topics, use
wildcard topic ACLs, or access unrelated groups. ACL creation and live
credential rotation are external operator actions; authentication or
authorization errors fail closed as safe typed errors.

`REDPANDA_BROKERS` is both the seed list and the exact connection allowlist.
Every address learned from broker metadata passes through the same guard, so
an unexpected advertised broker cannot redirect the client. NetworkPolicy is
still an independent required egress fence.

## Local and CI fixture

Plaintext is accepted only with `APP_ENV=local|ci`,
`REDPANDA_TLS_ENABLED=false`, and the explicit
`REDPANDA_PLAINTEXT_FIXTURE=true`. The flag is a fixture declaration, not a
production downgrade switch. Other environments reject it at startup.

## Delivery and replay semantics

The producer uses all in-sync replica acknowledgements, franz-go's enabled-by-
default idempotent producer, synchronous acknowledgement, bounded record and
request limits, and no auto-topic-creation option. PostgreSQL outbox delivery
remains at-least-once: a crash after broker acknowledgement but before the
database mark may replay an event, and consumers must deduplicate by event ID.

The consumer disables auto-commit and broker-side automatic topic creation,
starts at the oldest record only when a group has no committed offset, and
blocks rebalancing while a polled record is being processed. It invokes one
bounded handler at a time and commits that record only after the handler has
durably completed. Handler or commit failures stop the run and leave the
record eligible for replay; error details and record payloads are never
returned as public readiness data. Every handler must therefore be
idempotent, using the contract's stable event or attempt identifier rather
than an in-memory delivery flag.

Consumer fetch buffering is also independent of broker count. Although the
allowlist accepts up to 32 brokers, franz-go may keep at most two fetches in
flight or buffered. At the maximum allowed `MaxPollRecords=16`, each fetch
targets at most 18 MiB, each broker response has an 18.125 MiB hard read
ceiling, and the concurrent broker-response ceiling is therefore 36.25 MiB.
The partition fetch ceiling remains 1.125 MiB and the accepted application
record ceiling remains 1 MiB.

Compression is a closed protocol decision, not a tuning knob. Every platform
producer uses exact `NoCompression`, and every topic must retain the producer
codec (`compression.type=producer`). Consumers install a project-owned
decompressor that rejects gzip, snappy, lz4 and zstd without decompression
allocation, so compressed broker data fails closed instead of expanding in
memory. Franz-go deliberately skips custom decompressors for `CodecNone`.
Before its uncompressed record parser sizes any record/header slices, the
vendored parser therefore performs an allocation-free structural pass over the
exact record length, key/value and header frames and requires the declared
record count to equal the framed count. Malformed framing and lying counts fail
closed; a structurally valid batch has no project-specific hard record-count
cap. Its wire bytes remain bounded by the 18.125 MiB broker-response ceiling
described above. Enabling any compression codec requires a new bounded decoder,
malformed/bomb tests and a reviewed producer/topic/consumer contract; removing
the custom decompressor or silently using franz-go defaults is forbidden.

`go mod vendor` replaces reviewed local changes. After every vendor refresh run
`make apply-vendor-patches` before any build or test. The command is pinned to
franz-go v1.21.6, refuses partial/unreviewed sources, and applies
`patches/franz-go-v1.21.6-codec-none-preflight.patch`. The Redpanda regression
tests are the behavioral gate; presence of patch markers alone is not evidence.

The local/CI topic initializer enforces this boundary on every `start.sh` run:
after idempotent creation it resets the codec only on the exact reviewed main
and DLQ allowlist, and an alter failure blocks startup. Its integration gate
creates a real `gzip` drift and requires a subsequent initializer run to restore
`producer` without changing the exact topic matrix.

During graceful shutdown the service first stops polling, completes or
cancels the bounded in-flight handler, commits only a successful durable
result, releases the rebalance block, and then closes the client. Readiness
must fail whenever the consumer cannot reach the exact configured broker
allowlist.
