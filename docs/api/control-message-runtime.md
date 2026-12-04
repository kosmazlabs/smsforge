# Control API and Message API runtime composition

This document records the repository-level HTTP composition that exists today.
It is not production deployment evidence and must not be used to waive a
readiness failure.

## Process roots

| Process | Database role | HTTP surface | Durable stores | Readiness |
| --- | --- | --- | --- | --- |
| `cmd/control-api` | `svc_control_api` | BFF auth, current principal/memberships, Phase 2 tenant routes, separately step-up-protected platform review routes | onboarding, contacts/imports, Phase 2 idempotency, object metadata and signed-URL evidence | database ping, runtime migration/RLS evidence, exact IAM v2 RPC surface, production security ports |
| `cmd/message-api` | `svc_ingest` | message preview/acceptance and PII-free message, event, and batch queries | messaging batch/idempotency/message/outbox repository | database ping, runtime migration/RLS evidence, exact IAM v2 RPC surface, production policy/security ports |

Both commands use `app.MainWithBuilder`. A builder failure or readiness error
happens before `net.Listen`; `Close` deterministically closes its service-specific
pool. Pool construction verifies that the login is the expected runtime role and
is not a superuser, browser role, `service_role`, owner, migrator, or privileged
definer member.

## Authentication and tenant derivation

- User bearer tokens are verified against the configured JWKS issuer/audience.
- Browser sessions are opaque `__Host-` cookies. Session mutations require the
  session-bound `X-CSRF-Token` and an exact allowlisted `Origin`.
- A user-provided `X-Tenant-ID` is only a selector. A fresh active membership
  and exact permission must resolve before a tenant transaction is opened.
- API keys are accepted only by the message data plane. Tenant, principal,
  scopes, CIDR restrictions, revocation, expiry, and time-bounded send
  authorization come from the server-side key record. No tenant header is
  needed; if supplied, it must exactly match the record.
- Transaction-local `app.deployment_id`, `app.tenant_id`, `app.actor_id`, and
  `app.request_id` are set by `platform/postgres.Pool`. Repositories still bind
  tenant identifiers in SQL and rely on FORCE RLS plus composite foreign keys as
  independent defenses.
- Platform review mutations use a physically separate handler and require a
  fresh injected step-up decision before the review-specific permission and
  database transition checks run.

## Implemented contract operations

The OpenAPI contract describes the implemented BFF exchange/logout,
`/v1/me`, `/v1/memberships`, Phase 2 onboarding/contact/import/object routes,
platform review routes, message preview/acceptance, and these bounded read
models:

- `GET /v1/messages` — HMAC keyset cursor, maximum 200, optional closed state filter;
- `GET /v1/messages/{message_id}` — PII-free single-message projection;
- `GET /v1/messages/{message_id}/events` — immutable history, maximum 200;
- `GET /v1/batches/{batch_id}` — at most 1,000 PII-free recipient outcomes.

Message bodies, complete destinations, destination tokens, ciphertext
references, client/external references, credentials, and signed URLs are not
returned by read models or problem details. JSON request and response boundaries
are capped at 1 MiB. Import creation is also JSON-only: it references a
tenant-owned, already uploaded/scanned `source_object_id`; raw file bytes,
multipart bodies, buckets, keys and URLs are not accepted by the import route.
Object bytes travel through the separately bounded signed-upload lifecycle, and
the server performs a full length/SHA-256 verified anonymous spool before the
bounded parser runs.

## Deliberate production blockers

1. The IAM v2 RPCs listed in
   `internal/onboarding/PHASE2_BLOCKERS.md` and their exact EXECUTE grants do not
   yet exist. The Go repositories call those names and readiness checks them;
   the prohibited migration was not fabricated in this slice.
2. Control API production requires injected KMS/HSM-backed PII/key material, an
   S3 presigner built from externally resolved credentials, and authoritative
   MFA/e-sign step-up. PostgreSQL object metadata and append-only signing
   evidence are composed. A bounded local MinIO/ClamAV/PostgreSQL import
   data-plane smoke passed, but production S3/Ceph/ClamAV credentials, TLS/custom
   CA, signature freshness and target-environment evidence were not exercised.
3. Message API production requires authoritative consent, route quote, balance
   reservation, API-key key material, and step-up ports. Stock payload
   protection is composed from the projected versioned AEAD key and fails
   startup if that key is absent or invalid.
   Missing ports never produce a successful response and keep production
   readiness false.
4. There is no durable principal/tenant rate-limit adapter in this repository.
   `APIRateLimitPerMinute` is therefore not claimed as enforced at these HTTP
   roots. A process-local counter is not an acceptable production substitute.
5. Campaign, template, segment, wallet, ledger, payment, invoice, reporting,
   webhook-management, API-key-management, and most operator endpoints do not
   have a tenant-scoped pgx/RPC HTTP repository surface to compose. Their
   frontend modules remain explicit unavailable workflows; no synthetic success
   response or in-memory production state was added.
6. No live PostgreSQL-through-HTTP import test, browser import E2E, external
   JWKS/KMS/S3/ClamAV test, rate-limit proof, or production restore/failover
   exercise is claimed. The local import smoke is worker/repository data-plane
   evidence only and reports HTTP auth and IAM as `not_tested`.

## Verification

Repository CI must run `make lint`, `make test-contract`, and `make test-unit`.
The focused security checkpoint is:

```sh
go vet -mod=vendor ./internal/auth/... ./internal/controlapi/... ./internal/messageapi/... ./internal/messaging/... ./cmd/control-api ./cmd/message-api
go test -mod=vendor -race ./internal/auth/... ./internal/controlapi/... ./internal/messageapi/... ./internal/messaging/... ./cmd/control-api ./cmd/message-api
```

Use only the pinned Go image from `versions.lock`/`Makefile`; passing unit tests
are repository evidence, not proof that an external dependency is correctly
provisioned.
