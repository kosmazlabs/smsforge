# Integration gateway runtime

`cmd/integration-gateway` is an internal HTTP boundary over the existing IYS,
KEP, electronic-signature, payment, invoice, and registry ports. Adapter and
fixture selection happens once at startup. No URL, JSON field, or request
header can select a live provider, endpoint, credential reference, or a new
fixture scenario.

## HTTP contract

Every operation is `POST` with `Content-Type: application/json`. Requests must
carry one canonical UUID in `X-Tenant-ID` and `X-Request-ID`. Side-effecting
operations also require one `Idempotency-Key` (maximum 200 safe characters).
The server computes the canonical request hash and tenant-scoped aggregate
identity; clients cannot supply `RequestMeta`.

| Integration | Routes |
|---|---|
| IYS | `/v1/iys/check`, `/v1/iys/changes`, `/v1/iys/pull` |
| KEP | `/v1/kep/send`, `/v1/kep/inbox`, `/v1/kep/receipt` |
| E-signature | `/v1/esign/challenges`, `/v1/esign/verifications` |
| Payment | `/v1/payments/3ds/sessions`, `/v1/payments/callbacks`, `/v1/payments/refunds`, `/v1/payments/reconcile` |
| Invoice | `/v1/invoices/drafts`, `/v1/invoices/issues`, `/v1/invoices/callbacks`, `/v1/invoices/cancellations` |
| Registry | `/v1/registry/companies/lookup` |

Input uses snake-case JSON matching the port fields, with exact money objects
`{"amount":"10.25","currency":"TRY"}`. Unknown fields, duplicate object keys,
trailing JSON, query parameters, unsupported media types, and non-object bodies
are rejected. Request bodies default to 64 KiB and can never exceed 1 MiB.
Responses use only explicitly allowlisted port result fields and always set
`Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.

Canonical adapter outcomes map as follows:

| Outcome | HTTP |
|---|---|
| Success | `200` |
| Validation / idempotency conflict | `400` / `409` |
| Rate limit / transient | `429` / `503` |
| Timeout / malformed upstream | `504` / `502` |
| Permanent rejection / security rejection | `422` / `403` |
| Ambiguous or committed-without-response | `202`, `outcome=unknown` |

An ambiguous response includes only safe semantic result fields and the flags
`ambiguous` and `committed`. Retrying the same tenant, idempotency key, and
canonical body returns the stored result; changing the body returns `409`.

## Local and CI fixtures

All six platform modes default to `fake` locally. The gateway registers these
safe success scenarios when no override is supplied:

```text
IYS_FAKE_SCENARIO=onay
KEP_FAKE_SCENARIO=success
ESIGN_FAKE_SCENARIO=valid
PAYMENT_FAKE_SCENARIO=3ds_success
INVOICE_FAKE_SCENARIO=issue
REGISTRY_FAKE_SCENARIO=company_match
INTEGRATION_FIXTURE_TIME=2026-01-01T00:00:00Z
```

The complete scenario names are defined by the six packages under
`internal/integrations`. A request may set `X-Integration-Scenario` only as an
assertion that exactly matches the registered scenario. A different value is
rejected and never changes process behaviour. Fake responses expose the safe
`X-Integration-Adapter` and `X-Integration-Scenario` headers.

Request controls are bounded by `INTEGRATION_REQUEST_TIMEOUT` (50 ms to 10 s),
`INTEGRATION_READINESS_TIMEOUT` (50 ms to 10 s),
`INTEGRATION_MAX_BODY_BYTES` (1 KiB to 1 MiB), and
`INTEGRATION_MAX_IN_FLIGHT` (1 to 1024). Defaults are 5 s, 3 s, 64 KiB, and 64.

## Production fail-closed boundary

Production configuration already rejects every fake/mock/stub/local mode. The
builder repeats that fence and requires, for every selected live integration:

- an injected implementation of its existing application port;
- a `LiveBinding` whose mode equals startup config and whose exact HTTPS host
  is present in `EGRESS_ALLOWED_HOSTS` (wildcards, userinfo, query parameters,
  fragments, plaintext HTTP, and request-selected endpoints are rejected);
- an approved `vault://` or `kms://` credential reference and a bounded
  `CredentialBackend` preflight that exposes no plaintext;
- an approved KMS key reference, envelope encryption, and a bounded
  `KMSBackend` preflight;
- a tenant-bound bearer `TenantAuthorizer`, live readiness probe, authoritative
  runtime-integrity source, and graceful close function where resources exist.

The checked-in command intentionally passes empty `Ports`. Consequently a
production configuration can pass platform validation but still fails before
opening a listener with a typed, value-free startup error until a production
distribution injects certified live clients and security backends. This code
does **not** claim that any real IYS, KEP, MSSP/e-signature, POS, e-invoice, or
registry provider integration is implemented or certified.

Authorization bytes, request bodies, raw provider errors, credential values,
and Vault/KMS reference values are never logged or returned. The handler has no
request logger; adapter errors are reduced to the closed canonical error form.
Credential and health ports are called concurrently inside one bounded startup
or readiness window and therefore must be concurrency-safe and honour context
cancellation. FakeIYS pull results receive an additional gateway ownership
filter because the base fixture's change DTO carries no tenant field.
