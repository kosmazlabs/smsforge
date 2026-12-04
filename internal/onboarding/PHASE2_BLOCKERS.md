# Phase 2 integration status and live blockers

The repository now contains the Phase 2 database integrity/RLS surface, pgx
repositories, authenticated tenant and separately step-up-protected
platform-review HTTP handlers, a real `cmd/control-api` composition root, an
OpenAPI 3.1 contract, tenant-facing React screens, a bounded CSV importer, a
bounded production XLSX opener, and a constrained S3-compatible SigV4
presigner/authorizer. The database owner split,
append-only review history, actor binding, retention monotonicity, and runtime
grants are enforced by migrations `011`, `012`, and `014` and their SQL attack
tests. These are repository-level facts, not evidence of a live deployment.

The following production blockers remain intentionally open:

1. **KEP and legal review:** production KEP credentials/provider configuration,
   provider conformance evidence, and the external legal acceptance gate are not
   available. Only the `integrations/kep.KepAdapter` port and deterministic
   LOCAL/CI/TEST behavior exist. A fake cannot be selected in production.
2. **Production object-storage credentials and operational evidence:** The bounded repository
   upload/quarantine/scan slice implements tenant-bound metadata creation, constrained SigV4
   upload, signed S3 HEAD plus bounded sample verification, atomic quarantine,
   one-row leased scan jobs, ClamAV INSTREAM, append-only scan evidence, and
   atomic `available`/`rejected` completion. Import creation accepts only a
   server-owned source object; the verified source performs a complete anonymous
   spool with exact length/SHA-256 before parsing, and the Runner transaction
   re-locks the job/object/clean-scan binding. `WORKER_MODE=compliance`
   owns scanning; a missing production S3 client, ClamAV scanner, or live readiness
   port keeps the process non-ready. Local Compose idempotently creates all six
   logical buckets and uses plaintext/private MinIO and ClamAV only in LOCAL/CI.
   One isolated current-source `make smoke-local-import-security` run passed the
   real local MinIO→ClamAV→PostgreSQL→contacts data plane, exact EICAR
   rejection and same-length SHA-256 tamper rejection. It did not traverse HTTP,
   JWT, IAM or a browser and did not measure ClamAV engine/signature provenance or
   freshness. No production S3/Ceph credentials, bucket policies/object-lock settings,
   ClamAV TLS/custom-CA endpoint, signature-freshness monitor, or production-like
   target acceptance has been supplied here. Private storage DNS
   must be allowlisted explicitly; arbitrary URLs, raw keys, redirects, IP literals,
   localhost, link-local, and metadata endpoints remain forbidden in production.
3. **IAM v2 runtime RPC deployment and grants:** `cmd/control-api` now uses
   `app.MainWithBuilder`, opens a role-checked `svc_control_api` pool, constructs
   auth, pgx repositories, the bounded importers, the durable PostgreSQL
   idempotency store, tenant/admin handlers, runtime-integrity evidence,
   deterministic close, and readiness. It deliberately remains non-ready until
   the exact v2 IAM RPC signatures called by the Go repositories exist and are
   executable by the service role. The prohibited migration is not synthesized
   in a handler. `cmd/message-api` has the same check for `svc_ingest`, which also
   needs narrowly scoped EXECUTE grants. See the exact list below.
4. **Production PII cryptography:** `phase2.Protector` is a fail-closed port. A
   tenant-keyed KMS/HSM-backed authenticated-encryption and deterministic-token
   implementation, key rotation, and live recovery evidence are still required.
5. **Platform review permission catalog and step-up evidence:** admin review routes are physically
   separate and require `platform.onboarding.review` or
   `platform.compliance.review`, with actor and reason enforced again in the
   database. Those two permission codes are not yet seeded in the canonical IAM
   catalog. A production adapter that verifies current MFA/e-sign evidence is
   also still required. The builder uses a fail-closed port and production
   readiness rejects its absence; tenant permissions never imply review authority.
6. **Canonical outbox integration:** the canonical `messaging.outbox` now exists
   and message acceptance writes it atomically. Phase 2 review transactions still
   persist their own application/audit events but do not yet emit through that
   canonical relay. Publication must be added without duplicating state machines.
7. **Live evidence:** repository, HTTP attack, race, frontend, contract, and
   PostgreSQL RLS tests are present. A bounded isolated local data-plane smoke now
   uses real MinIO and ClamAV services with least-privilege PostgreSQL roles; it
   is not external/production S3/Ceph/ClamAV credential, TLS, signature-freshness,
   HTTP/JWT/IAM or browser evidence. There is no live KEP/KMS evidence,
   no real PostgreSQL-through-HTTP import integration test, no full browser import E2E, and no
   production restore/failover exercise for this slice.

The earlier XLSX implementation gap is closed in the repository:
`contacts.NewStreamingWorkbookOpener` uses a mode-0600 bounded temporary spool,
streams sparse worksheet rows, caps compressed/uncompressed ZIP size, entries,
sheets, rows, columns, fields, records, and shared strings, and rejects encrypted
entries, archive traversal, external relationships, and formulas. Its attack,
cancellation, cleanup, shared-string, and sparse-row tests pass under the race
detector. `FixtureWorkbook` remains test-only. CSV additionally has a one-million
row retained-heap acceptance test; no claim is made that live customer XLSX
artifacts or storage credentials were exercised.

None of these blockers may be bypassed by selecting a fake or an in-memory
implementation in production.

## Exact IAM runtime blocker

Readiness checks `to_regprocedure` and current-role `EXECUTE` privilege for each
signature below. These are the current repository calls; aliases or similarly
named unversioned functions do not satisfy the check:

- `iam.control_bff_session_create_v2(bytea,bytea,uuid,uuid,timestamptz,timestamptz)`
- `iam.control_bff_session_find_v2(bytea)`
- `iam.control_bff_session_rotate_v2(bytea,bytea,bytea,timestamptz,timestamptz)`
- `iam.control_bff_session_revoke_v2(bytea,timestamptz,text)`
- `iam.control_bff_session_revoke_subject_v2(uuid,timestamptz,text)`
- `iam.control_api_key_create_v2(uuid,uuid,uuid,text,bytea,integer,text[],text[],uuid,timestamptz,timestamptz,timestamptz)`
- `iam.control_api_key_find_v2(text)`
- `iam.control_api_key_mark_last_used_v2(uuid,timestamptz,inet)`
- `iam.control_api_key_revoke(uuid,timestamptz)`
- `iam.control_resolve_active_membership_v2(uuid,uuid,timestamptz)`
- `iam.control_list_active_memberships_v2(uuid,timestamptz)`

The migration must also grant only the required calls to `svc_control_api` and,
for the bearer/API-key message surface, `svc_ingest`; browser roles,
`service_role`, and unrelated services must not receive this runtime surface.

## Closed repository gaps

Durable HTTP idempotency is no longer a blocker. The control API uses
`internal/controlapi/phase2/postgres`, whose bounded PostgreSQL RPC-backed store
survives process restarts and rejects cross-tenant/key/hash confusion. Production
never selects the test in-memory store.
