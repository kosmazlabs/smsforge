# Phase 5 finance and reporting control plane

This package is the authenticated HTTP boundary for the PostgreSQL-backed Phase 5
finance and reporting slice. `internal/controlapi/runtime` mounts its tenant routes
on the control API and mounts `/v1/admin/*` routes behind the shared origin, CSRF,
current-membership, MFA/step-up, and request-ID middleware.

## Implemented surface

- Tenant wallet, immutable ledger, effective pricing, effective VAT/OIV rules, and
  approved package reads.
- Tokenized 3-D Secure payment start plus token-free payment status/detail reads.
  The durable payment and attempt records are written before a response is returned;
  ambiguous adapter outcomes remain `unknown` and require reconciliation.
- Invoice metadata/detail reads. Object access is not embedded in invoice responses.
- Bounded PostgreSQL source-of-truth delivery, latency, cost, and compliance reports.
- Durable asynchronous export enqueue/list/detail metadata. No raw object key, secret,
  or signed URL is returned.
- Step-up-protected price/tax approval and settlement import/review routes for an
  authorized selected tenant. Price/tax approval requires a distinct active approver;
  settlement review requires a reviewer distinct from the import opener.

All cursors are HMAC-authenticated and tenant-bound, page size is capped at 200,
JSON mutation bodies are capped at 1 MiB, and every mutation uses the durable
PostgreSQL idempotency store in the production composition root. Tenant, actor,
deployment, and request identity are server-derived and installed transaction-locally;
JSON `tenant_id` is rejected.

Money crosses these RPCs as exact integer minor units plus an ISO-style three-letter
currency. No floating point is used. The ledger remains the financial source of truth;
ClickHouse is not read by these control RPCs.

## Environment fencing

The deterministic `FakePayment` is created only when `AllowsLocalFixtures()` is true
(`local` or `ci`). Staging, restore, and production require an injected payment adapter,
external tenant-keyed payment-token protector, API-key material, object storage ports,
step-up authorizer, and a secret-backed cursor key. Missing ports make readiness/startup
fail closed; the builder never silently substitutes a fake outside local/CI.

## Deliberately open live dependencies

- A selected, security-reviewed live PSP/3-D Secure adapter and its callback/reconcile
  ingress are not supplied by this repository. Refund initiation is also not exposed
  by this slice. Those flows must reuse the durable payment/refund state machines and
  must never accept PAN/CVV plaintext.
- Live e-Fatura/e-Arşiv issuance, cancellation, provider callback verification, and
  legal activation are not wired. The HTTP slice exposes only real persisted invoice
  read models and does not fabricate issuance success.
- The archive/export worker that renders files, records content evidence, and attaches
  a clean object is separate. Export status remains pending until that worker succeeds;
  download signing remains a separate short-lived object authorization.
- Settlement opening verifies an already available, checksum-matched, ClamAV-clean
  tenant object. Provider CDR parsing, three-way matching, and completion are worker
  responsibilities; this route does not claim that ingestion completed.
- External tax/pricing approval evidence and production legal gates remain operational
  prerequisites. The database enforces evidence hashes, dated non-overlap, permissions,
  and four-eyes separation but cannot attest an external legal decision by itself.

The security and database attack coverage is in
`supabase/tests/043_phase5_control_plane_attacks.sql`; the foundational double-entry,
idempotency, RLS, and 100-session wallet concurrency coverage remains in
`supabase/tests/040_phase5_finance_integrity.sql` and
`supabase/tests/phase5-wallet-concurrency.sh`.
