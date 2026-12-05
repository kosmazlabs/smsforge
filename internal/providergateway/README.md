# Provider gateway runtime

This package is the composition root for `cmd/provider-gateway`. Provider
selection is a startup-only decision. An event can name only the single
configured `PROVIDER_ID`; it cannot select or override an adapter.

## Broker and database boundary

- Consumer group is fixed to `provider-gateway-dispatch-v1`.
- Subscriptions are fixed to `messages.dispatch.v1` and
  `messages.priority.otp.v1`; the OTP topic additionally requires
  `payload.message_class=otp`.
- Auto-commit is disabled. The consumer commits a record only after the
  dispatcher has durably stored or durably replayed its result.
- Envelope and payload decoding reject unknown fields, trailing JSON,
  non-canonical UUIDs, an incorrect deployment/provider, and a mismatched
  `tenant_id:aggregate_id` record key.
- PostgreSQL connects with required role `svc_routing`. Migration 038 grants
  that role only the exact SECURITY DEFINER dispatch RPCs, not table mutation.
- The DB request scope uses the configured service actor UUID and the event's
  `correlation_id`.

Only the outbound dispatch consumer is gated by real-send and both kill
switches. Authenticated Telnyx callbacks and SMPP `deliver_sm` receive paths
remain available on the active primary so a send freeze cannot discard DLR,
MO, RET, or reconciliation evidence. The side-effect-free provider outcome
maintenance loop is likewise independent of send kill switches, but it runs
only for the single explicit `PROVIDER_MAINTENANCE_TENANT_ID` and only after a
fresh provider-canary fencing check. Warm standby and restore are DB-only:
they mount no provider secret, join no consumer group, expose no callback
handler, bind no SMPP session, perform no outcome query, and perform no
provider health I/O. Production DR ignores provider-specific configuration and
uses `PROVIDER_MODE=disabled`; its pool sets session-default
`default_transaction_read_only=on` before runtime-integrity and Ping readiness.
Migration 073 gives that process the dedicated `svc_standby_readiness` role,
which can execute only `platform.runtime_integrity()` and has no application
table, sequence, data-plane RPC, owner, or definer capability. Connection
startup also rejects a writable session, a reused `svc_routing` credential,
dangerous login attributes, additional direct membership, or a parent role on
the readiness group.

## Local/CI MockProvider

The mock has no implicit success mode. A minimal local fixture must set:

```text
PROVIDER_MODE=mock
PROVIDER_MOCK_SCENARIO=immediate_delivered
PROVIDER_MOCK_DEPLOYMENT_EPOCH=1
PROVIDER_MAINTENANCE_TENANT_ID=<canonical tenant UUID>
DEPLOYMENT_ID=<canonical UUID>
SITE_ROLE=primary
REDPANDA_PLAINTEXT_FIXTURE=true
```

The database user must be or be a safe member of `svc_routing`.

Maintenance discovery is a tenant-RLS-scoped, read-only query over ambiguous
attempts. The provider lookup happens before mutation. A matching result is
then protected by one database transaction that claims the exact case and
immediately resolves or defers it; a stale/concurrent result rolls back rather
than leaving a case in `checking`. This bounded path intentionally does not
claim deployment-wide work and does not create the still-missing durable retry
dispatch source.

With `PROVIDER_MOCK_SCENARIO=immediate_delivered` and DLR bridging enabled, the
gateway applies one deterministic mock delivery after durable provider dispatch
and before returning from the broker handler. It preserves the dispatch
`correlation_id` as DB `RequestID`, and a broker ACK is possible only after the
delivery result is `applied` or `replay`. Both the first accepted effect and a
durably verified `CompletedReplay` derive the callback identity, provider
message ID and timestamps from the same persisted dispatch event. A fresh
provider/bridge process can therefore replay the same delivery without another
provider submit; the dispatch repository's claim/hash decision remains the
authority and conflicts still fail closed. This exact local/CI fixture is not a
production-provider durability, certification or soak acceptance result.
Redpanda and PostgreSQL fixtures are deployment concerns outside this package.

## Real provider configuration

`PROVIDER_MODE` is a closed enum:

| Mode | Required non-secret configuration | Stock production composition |
|---|---|---|
| `telnyx_rest` | `TELNYX_MESSAGING_PROFILE_ID` | projected directory credentials, PostgreSQL payload/inbound boundaries, callback public key when enabled, system/optional bounded CA roots and exact HTTPS epoch authority |
| `telnyx_smpp` | SMPP endpoint for local fixture; production uses `smpp.telnyx.com:2775` | projected directory credentials, PostgreSQL payload/part/inbound boundaries, system/optional bounded CA roots and exact HTTPS epoch authority |
| `generic_smpp` | `PROVIDER_ID`, exact `PROVIDER_SMPP_ENDPOINT` | the same projected credential, PostgreSQL payload/part/inbound and epoch-authority boundaries |

The stock `cmd/provider-gateway` resolves those boundaries itself. Explicit
`Ports` remain an override seam for a tested distribution; they are not a
prerequisite for the stock production graph. Live credentials, reachable
endpoints, operator certification and submit/DLR reconciliation acceptance are
still deployment and external evidence gates.

Production additionally requires an explicit canonical
`PROVIDER_GATEWAY_ACTOR_ID`, an approved `PROVIDER_CREDENTIAL_REF` using the
`vault://` or `kms://` scheme, exact provider hosts in
`EGRESS_ALLOWED_HOSTS`, and TLS for SMPP. Endpoint/TLS/redirect checks remain
inside each adapter as a second fence. Callback-capable production for `telnyx_rest` requires either a multi-tenant 1-to-1
`PROVIDER_TELNYX_TENANT_PROFILES` mapping (`<messaging_profile_uuid>=<tenant_uuid>,...`)
or a single-tenant `PROVIDER_CALLBACK_TENANT_ID` + `TELNYX_MESSAGING_PROFILE_ID` binding.
Inbound Ed25519 signatures are verified before extracting `messaging_profile_id`, and
unmapped or mismatched profiles fail closed with `401 Unauthorized` so callbacks can
never be misrouted across tenants. Outbound `telnyx_rest` submits also select each
tenant's configured `messaging_profile_id` and fail closed for unmapped tenants.
For upstream SMPP (`telnyx_smpp` / `generic_smpp`), each gateway instance binds to one
`PROVIDER_CALLBACK_TENANT_ID` and fails closed (`NO_ROUTE`) on outbound submits for any
other tenant so delivery receipts and inbound replies can never be lost or misrouted.
Every active-primary provider process also requires one explicit canonical
`PROVIDER_MAINTENANCE_TENANT_ID`; when a single callback tenant is configured the two
tenant bindings must be identical. A real adapter must supply the optional,
side-effect-free `OutcomeQuerier` extension or active-primary startup fails
closed. No callback/deployment fallback chooses the maintenance tenant.

SMPP capability controls are `PROVIDER_MAX_TPS`,
`PROVIDER_SMPP_CONCAT_MODE` (`udh`, `sar_tlv`, or `provider_managed`),
`PROVIDER_SUPPORTS_ALPHA_SENDER`, `PROVIDER_SUPPORTS_CONCAT`,
`PROVIDER_SUPPORTS_UCS2`, `PROVIDER_SUPPORTS_TR_NLI`,
`PROVIDER_SUPPORTS_DLR`, `PROVIDER_SUPPORTS_MO`, and
`PROVIDER_SUPPORTED_COUNTRIES`.

## Credential projection and fail-closed startup

Credential values are never environment variables. `CredentialBackend`
receives the approved Vault/KMS reference and one closed logical field. The
built-in directory backend is intended for a Vault Agent or an equivalent
secret projection at `PROVIDER_SECRET_DIRECTORY` (default
`/var/run/secrets/sms-platform/provider`) with these files:

```text
api-key
smpp-system-id
smpp-password
telnyx-public-key
payload-aead-key
```

Only the fields needed by the selected adapter are read. Reads are bounded,
root-confined, non-cached, copied, and zeroed. Missing backend/mount/field is a
typed `ErrCredentialBackendUnavailable` or
`ErrProviderCredentialUnavailable`; error text contains neither the secret nor
the Vault/KMS reference. The stock runtime loads system roots plus the optional
regular, bounded `PROVIDER_ROOT_CA_FILE`, disables proxy discovery, and builds
the fencing client only for the exact HTTPS authority in
`DEPLOYMENT_EPOCH_SOURCE`. Migration 048 supplies tenant-scoped, append-only
ciphertext resolution, SMPP part recording, and encrypted provider-ingest blob
RPCs. Migration 049 adds the append-only source-ciphertext boundary and the
`svc_routing` RPC that commits provider-ready ciphertext, the routing receipt,
message state, and dispatch outbox in one transaction. Provider-ready plaintext
is decrypted only at submit time and immediately zeroed; a missing, mismatched,
or unauthenticated material row fails before any provider I/O.

Acceptance encrypts the exact transport body and destination with
tenant/message/key-reference-bound AES-GCM and persists that source material in
the same transaction as the accepted message. Stock production routing resolves
only that funded message, constructs the closed Telnyx REST or SMPP payload,
reseals it with provider/message/ref/key-reference AAD, and calls
`messaging.apply_pipeline_routing_with_provider_payload_v1`. No plaintext is
placed in an event or log, and a request cannot select provider, key, sender, or
payload references. Injected `Ports` remain supported for tested distributions.

In Kubernetes, active primary `provider-canary` and `provider-gateway` Pods
receive the full externally managed provider Secret. `message-api`,
`smpp-server`, and `pipeline-routing` receive a payload-only projection whose
sole mounted Secret item is `payload-aead-key`; API/SMPP credentials and the
provider root CA are not exposed to those Pods. All mounts are read-only mode
`0440` under `/var/run/secrets/sms-platform/provider`. The chart never creates
the Secret. The API activation stage therefore requires the Secret reference
even while external provider side effects remain disabled. Warm-standby and
restore values keep the Secret name and root-CA key empty. Restore runs zero;
warm standby runs one passive provider-gateway replica with only exact DB/OTel
key projections and no provider network path.

The key reference is part of both source and provider-ready AEAD associated
data. Rotation must retain every referenced old key until accepted source
material has been transformed and every provider attempt using it has settled;
a backend that cannot serve multiple versions must use a drain-then-rotate
procedure. Changed key-reference/ciphertext replay and same-key reference
substitution are rejected by SQL and Go attack tests.

## Provider delivery and inbound callbacks

When the configured adapter advertises DLR or MO support, an active primary mounts exactly these bounded POST endpoints:

```text
/internal/v1/provider/callbacks/delivery
/internal/v1/provider/callbacks/inbound
```

The shared listener retains `/health/live` and `/health/ready`. Bodies are capped at 128 KiB, reject unknown/trailing JSON, and run under a ten-second deadline. Provider and tenant are authenticated before DB request scope; production never selects tenant from body or fixture headers. Migration 042 tenant-scoped SECURITY DEFINER RPCs atomically normalize/dedupe DLR/MO, update message/attempt and ledger effects, queue tenant SMPP delivery, and create `webhooks.pending.v1` outbox work before success. Unknown outcomes are quarantined.

Local/CI requires an explicit printable 32..128 byte `PROVIDER_CALLBACK_FIXTURE_KEY` plus `X-Provider-Fixture-Key` and canonical `X-Provider-Fixture-Tenant`. There is no implicit key; injected auth and fixture auth are mutually exclusive.

Staging/production reject the fixture env and both fixture headers. For stock
Telnyx REST, the runtime reads a fresh standard-base64 public key from
`telnyx-public-key` and verifies the official standard-base64 Ed25519 signature
over the exact `telnyx-timestamp + "|" + raw_body` bytes. It accepts exactly
one timestamp and signature header and enforces a symmetric five-minute replay
window before decoding. It then validates the nested official
`message.finalized` or `message.received` envelope against the configured
tenant/profile, stores the raw bytes only as authenticated ciphertext, and
normalizes the canonical DLR/MO command. Generic HTTP callback authentication
is not mounted for SMPP modes; their DLR/MO input is the authenticated SMPP
session instead. A distribution may inject a stricter tested `Ports.CallbackAuth`.

Callbacks are not mounted on warm standby, production DR, restore, or adapters with both capabilities disabled. A provider-send kill switch does not silently disable authenticated inbound status processing on the active primary.

Official upstream contracts:

- [Receiving Webhooks for Messaging](https://developers.telnyx.com/docs/messaging/messages/receiving-webhooks)
- [Inbound message callback](https://developers.telnyx.com/api-reference/callbacks/inbound-message)
- [Delivery update callback](https://developers.telnyx.com/api-reference/callbacks/delivery-update)
