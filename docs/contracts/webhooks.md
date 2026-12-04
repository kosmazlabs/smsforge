# Customer webhook contract

The machine-readable envelope is
`contracts/webhooks/customer-webhook.v1.schema.json`. A webhook is an at-least-once
tenant notification, not proof of provider delivery or financial settlement by itself.

## Request

```text
POST <verified endpoint URL>
Content-Type: application/json
User-Agent: sms-platform-webhook/1
X-Webhook-Id: <event UUID>
X-Webhook-Timestamp: <Unix seconds>
X-Webhook-Signature: v1=<lowercase hex HMAC-SHA256>
```

The signed bytes are exactly:

```text
decimal_unix_timestamp + "." + raw_request_body
```

The HMAC key is the endpoint's webhook secret. Receivers compare signatures in
constant time, reject timestamps outside five minutes, and persist `X-Webhook-Id`
before applying a business effect. JSON reserialization before signature verification
is incorrect.

Each attempt resolves the current endpoint secret by Vault/KMS reference and emits
one `v1=` signature. During rotation receivers may accept up to four bounded active
versions, but the sender never concatenates keys or caches plaintext secret material.
The old key is removed after the configured transition window; secrets are shown only
once and persisted only as references/encrypted material.

## Envelope and data minimization

Every event includes `event_id`, `event_type`, fixed `api_version`, `tenant_id`,
`resource_id`, `occurred_at`, and event-specific `data`. The following are prohibited:

- message body or OTP value/hash,
- complete MSISDN, TCKN, tax record, KEP body, or document content,
- API/provider/webhook secrets,
- another tenant's IDs or aggregate data,
- raw provider DLR/MO payload.

Destinations are masked. A customer can query authorized detail through the API using
the resource ID. Initial events and minimum data are:

| Event | `resource_id` | Minimum `data` |
|---|---|---|
| `message.accepted` | message | `batch_id`, `status=accepted` |
| `message.delivered` | message | `status=delivered`, `delivered_at`, `segments` |
| `message.failed` | message | terminal `status`, canonical `reason_code` |
| `campaign.started` | campaign | `status=running`, `started_at` |
| `campaign.completed` | campaign | `status=completed`, aggregate counts |
| `inbound.received` | inbound | masked source, normalized keyword/action |
| `consent.changed` | consent record | `brand_id`, `status`, `source`, `effective_at` |
| `balance.low` | wallet | decimal `available_amount`, `currency`, threshold ID |
| `tenant.suspended` | tenant | reason code and effective time |

Amounts are decimal strings. Counts are integers. Timestamps are UTC RFC 3339.

## Delivery and retry

- Any `2xx` response acknowledges the event.
- `410 Gone` disables the endpoint and creates an audit event.
- Redirects are not followed. A new endpoint URL requires verification.
- Other network/`408`/`409`/`425`/`429`/`5xx` outcomes retry with deterministic
  exponential backoff plus injected bounded jitter for at least 72 hours. The current
  v1 sender does not honor receiver `Retry-After`; adding it requires a versioned,
  bounded response contract and tests.
- Other `4xx` responses are retried only according to the versioned endpoint policy;
  the default is limited retries followed by DLQ.
- Retry and manual replay preserve `event_id`, body semantics, and tenant ownership.
- A database lease prevents concurrent worker delivery of the same durable record.
  Lease expiry, broker replay, and operator replay still make delivery at-least-once,
  so receivers must deduplicate by `X-Webhook-Id`.

Delivery attempt records include endpoint ID, event ID, response class, duration,
attempt number, timestamps, and a bounded response hash. Response bodies, DNS answers,
and headers are never logged wholesale.

## Endpoint security

Only HTTPS port 443 endpoints with valid public certificates are allowed in production.
The worker has no default network transport: production composition must inject an
SSRF-protected egress transport which re-resolves/pins the exact allowlisted hostname
on every connection and rejects loopback, RFC1918/ULA, link-local, multicast, metadata,
internal service, and DNS-rebinding targets for IPv4 and IPv6. Missing transport,
allowlist, secret resolver, or fencing authority is a startup error. URL registration
and every delivery resolve through that transport; it blocks loopback, private,
link-local, multicast, metadata, internal service, and DNS rebinding targets for IPv4
and IPv6. Ports and methods are allowlisted. Endpoint ownership is tenant-scoped and
checked again at dispatch.

Local/CI may opt into loopback HTTP with an explicitly injected transport. Production
configuration rejects loopback/IP allowlist entries and `AllowLocalHTTP`; this fixture
escape hatch is never inferred from a URL.

The fixed `pipeline-webhook-v1` consumer manually commits `webhooks.pending.v1` only
after claim plus success/retry/DLQ settlement is durable. The worker requires the
current `deployment_epoch`; warm standby never sends webhooks until fencing and
promotion complete. Rate and concurrency limits are per endpoint and tenant so one
receiver cannot exhaust the system.

## Replay

Operator replay requires permission, reason code, audit, tenant/resource validation,
and an event still covered by retention. Replay does not alter message or ledger state.
The UI and API show that it is a delivery replay, not a new domain event.

Broker replay is claimed by stable broker event ID plus SHA-256 envelope hash. The
same ID with changed bytes is an identity conflict; a current lease is not blindly
stolen. Terminal retry-window exhaustion creates both a durable DLQ record and an
append-only audit record before the broker offset can commit.
