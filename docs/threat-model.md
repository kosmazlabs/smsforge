# Threat model

- Version: 1.0
- Date: 2026-08-23
- Last updated: 2026-08-25
- Status: Phase-0 baseline; update with every trust-boundary or external-integration change
- Method: Asset/trust-boundary analysis plus STRIDE and abuse-case review

## Scope and security objectives

This model covers the web/API/SMPP entry points, self-hosted Supabase control plane,
Go data plane, PostgreSQL, Redis, Redpanda, ClickHouse, object storage, Vault/KMS,
provider and compliance integrations, customer webhooks, primary site, and warm standby.

The highest-level objectives are:

1. one tenant cannot observe or affect another tenant;
2. an unauthenticated, password-only, revoked, or under-scoped principal cannot send;
3. no commercial TR message bypasses IYS/header/content/domain/e-sign hard gates;
4. retries, crashes, and DR do not create uncontrolled duplicate provider side effects;
5. wallet/ledger/invoice state is exact, balanced, immutable where required, and reconcilable;
6. full MSISDN, message/KEP content, OTP, identity documents, and secrets remain minimized
   and encrypted outside their narrow processing boundary;
7. audit/evidence cannot be silently altered or deleted before approved retention;
8. only the fenced primary site can send provider/webhook/payment/invoice side effects;
9. availability controls preserve the stated SLO without weakening safety controls.

The marketing site, mobile application, WhatsApp/RCS/email/voice channels, provider-level
SaaS, corporate licensing acquisition, and carrier legal decisions are outside software
scope. Their interfaces and open legal gates remain in the compliance decision register.

## Assets and impact

| Asset | Classification | Security need | Worst credible impact |
|---|---|---|---|
| Tenant membership/permissions | restricted | confidentiality, integrity, freshness | Cross-tenant takeover/send |
| API/SMPP/webhook credentials | secret | confidentiality, rotation, revocation | Fraudulent send/data exfiltration |
| Provider/IYS/KEP/payment/invoice credentials | secret | confidentiality, site/role scoping | External fraud or compliance bypass |
| MSISDN, names, identity/onboarding data | restricted personal | encryption, purpose/retention control | KVKK breach, identity harm |
| Message/KEP/OTP content | highly restricted | encryption, no logging, strict access | Confidentiality and authentication harm |
| Consent/header/signature evidence | compliance evidence | integrity, time, provenance | Illegal commercial communication |
| Messages, attempts, DLR/MO | restricted operational | integrity, ordering, dedupe | Duplicate/missed send, false reporting |
| Ledger, holds, payments, invoices | financial restricted | exactness, immutability, dual control | Monetary loss, false invoice |
| Audit manifests/evidence packages | legal evidence | tamper evidence, WORM, availability | Inability to prove action/compliance |
| Deployment epoch/DR state | critical control | integrity, availability, independent authority | Split brain and duplicate external effects |
| Source, images, SBOM, migrations | integrity-critical | provenance, review, reproducibility | Supply-chain compromise/data loss |
| Capacity and routing health | operational | integrity, freshness, availability | Outage or traffic steering attack |

## Actors

- Tenant users: owner, billing, campaign manager, compliance, developer, viewer.
- Tenant API service accounts and SMPP ESMEs.
- Platform support, NOC, finance, compliance, security, DBA, and cluster operators.
- Application and infrastructure service identities.
- External provider/operator, IYS, KEP, MSSP/e-sign, payment, invoice, registry, SMTP,
  customer webhook, OCSP/CRL/TSA systems.
- Internet attackers, credential thieves, abusive tenant insiders, compromised customer
  systems, malicious uploaded files, compromised dependencies, and compromised external providers.

No human or service is trusted merely because it is on an internal network. Platform
admin, DBA, backup, object-lock, Vault, and DR promotion capabilities are separated and
audited; high-risk operations require explicit permission and dual approval where listed.

## Trust boundaries and data flow

```text
Internet/API/SMPP
      |
  [TB-01 Edge: LB/WAF/TLS/rate limits]
      |
  web/control-api/message-api/smpp-server
      |
  [TB-02 Identity + tenant authorization]
      |
  Go domain services -------- Supabase control plane
      |
  [TB-03 Service identity + DB/topic ACL]
      |
  PostgreSQL <-> outbox -> Redpanda -> inbox/workers
      |                              |
  Redis/ClickHouse              provider/integration gateways
                                     |
                              [TB-04 egress proxy/allowlist]
                                     |
                       Providers/IYS/KEP/payment/webhooks

  PostgreSQL/object/Vault primary
      |
  [TB-05 encrypted replication + deployment_epoch fencing]
      |
  Warm standby (external side effects disabled)
```

Additional boundaries:

- TB-06 browser to private Storage upload/download authorization.
- TB-07 quarantine scanner to accepted document/import objects. Import consumers
  additionally bind the tenant-owned object row and append-only clean scan
  evidence, then verify the complete object length/SHA-256 before parsing.
- TB-08 operational/management plane to production clusters, Studio, Grafana, Vault,
  object admin, and Kubernetes API.
- TB-09 hot PostgreSQL to ClickHouse/report/export and WORM evidence projections.
- TB-10 build source to signed multi-architecture OCI image and offline bundle.

## System invariants

- The authenticated principal and current membership determine tenant; client
  `tenant_id` is never authoritative.
- Every tenant relation has reviewed RLS/composite tenant FK/index/audit/deletion rules.
- `service_role`, superuser, and table-owner identities are absent from browser and
  application service environments.
- Message state/event/outbox and consumer inbox/business effect are transactional.
- External effects use durable idempotency/reconciliation and, where site-sensitive,
  the current deployment epoch.
- Redis, Redpanda, and ClickHouse are projections/transport, never the only copy of a
  message, finance fact, consent, or idempotency record.
- Money never uses binary floating point; every ledger transaction balances debit/credit.
- Commercial IYS unknown/unavailable/stale is fail closed. RET wins every race.
- Production rejects fake adapters, default secrets, localhost, wildcard CORS/redirect/
  egress, unknown jurisdiction, and ambiguous site/epoch state.
- Secret or restricted plaintext is not a log, metric label, trace attribute, topic key,
  fixture, crash dump, config dump, or health response.

## Threat register

Priority uses P0 (catastrophic/immediate) through P3. Status `designed` means the control
is required by architecture but is not proven until the referenced tests/evidence exist.

| ID | Threat / STRIDE | Priority | Required controls | Required verification | Status |
|---|---|---:|---|---|---|
| THR-001 | Cross-tenant IDOR/RLS bypass (S/I/E) | P0 | Principal-derived tenant, deny RLS, composite tenant FK, service grants, masked existence errors | Tenant A/B matrix across API, PostgREST, Storage, SMPP, events, exports, webhook | designed |
| THR-002 | Universal backend/service-role compromise (E/I/D) | P0 | No superuser/table-owner/service-role in apps; per-service DB roles/pools/topic ACL/network policy | Credential inventory and negative privilege tests | designed |
| THR-003 | Stolen/replayed user session or password-only send (S/E) | P1 | Secure HttpOnly session/BFF, MFA, JWT/JWKS validation, current membership, e-sign purpose/expiry/revocation | T1, revoked-user, expired-key, CSRF/session fixation tests | designed |
| THR-004 | API key theft/over-scope (S/E) | P1 | One-time display, keyed hash, scopes, CIDR, expiry, last-use, dual-key rotation, rate/abuse limits | Key scope/CIDR/rotation and secret-scan tests | designed |
| THR-005 | Customer webhook SSRF/DNS rebinding (S/I/D) | P1 | HTTPS only, URL verification, SSRF egress proxy, IPv4/IPv6 private/metadata deny, no redirects, re-resolve | DNS rebinding, redirect, alternate notation, metadata tests | designed |
| THR-006 | Provider/integration credential disclosure (I/S) | P0 | Vault references, least privilege, no DB plaintext/log, egress allowlist, rotation and canary | Secret leakage scan, revoked credential, primary/DR rotation drill | designed |
| THR-007 | Duplicate send from retry/crash/ambiguous response (I/R) | P0 | PostgreSQL idempotency, attempt-before-I/O, outbox/inbox, duplicate policy, reconciliation, single capture | Crash-window suite, PAD-07/09/15, Redis loss | designed |
| THR-008 | Forged/replayed/poison broker event (S/I/D) | P1 | TLS/SASL/ACL, strict schema, event ID+hash inbox, topic ownership, DLQ, bounded retry | Duplicate/conflicting-ID/schema-invalid/ACL tests | designed |
| THR-009 | IYS or compliance bypass/fail-open (T/E) | P0 | TR immutable hard gates, fresh DB cache, two-second live miss, stale-lag stop, fail closed, policy snapshot | T3-T5, timeout/stale/cache-loss tests | designed |
| THR-010 | RET races campaign dispatch (T/I) | P0 | Local RET transaction, queued revoke, dispatch-time recheck, serialized state transition | T13 plus deterministic race/lock tests | designed |
| THR-011 | OTP pumping/enumeration/brute force (S/D/financial) | P1 | Per tenant/IP/device/destination limits, entropy, hashed code, short TTL, one-time atomic verify, anomaly/kill switch | T22 and distributed pumping simulations | designed |
| THR-012 | Phishing/forbidden content or unverified URL (T) | P1 | Normalized URL/parser, shortener deny, verified domains, similarity/pattern rules, new-tenant review, suspension | T11/T12 and Unicode/punycode/redirect fixtures | designed |
| THR-013 | Double capture/unbalanced ledger/balance cache trust (T/R) | P0 | Fixed decimal, unique business refs, deferred balance constraint, immutable postings, hold state machine, reconciliation | T16/T18, concurrency/property tests, Redis/cache corruption | designed |
| THR-014 | Forged/duplicate payment or invoice callback (S/T/R) | P0 | Signature+timestamp, amount/currency match, durable idempotency, ambiguous reconciliation, epoch, legal gate | FakePayment/FakeInvoice duplicate/timeout/mismatch cases | designed |
| THR-015 | Primary/DR split brain (S/T/D) | P0 | Warm standby, independent fencing, monotonic epoch checked before every external effect, controlled promotion | T21, both-sites-reachable partition chaos, stale-epoch negative tests | designed |
| THR-016 | Replication gap or unrecoverable backup/key (D/R) | P1 | WAL/object replication monitoring, immutable backup, separate identity, key/CA backup, restore verification | RPO measurement, monthly restore, quarterly site drill | designed |
| THR-017 | Audit/evidence tamper or retention shortening (T/R) | P0 | Append-only records, hash/Merkle chain, signature, object-lock COMPLIANCE, separated admin, legal hold | Object delete/shorten denial, manifest verification, T20 | designed |
| THR-018 | PII/secret in logs/traces/metrics/events/fixtures (I) | P0 | Field allowlists, token/mask, structured redaction, sampling policy, no raw payload, test data only | Static/dynamic leak scans and incident fixture | designed |
| THR-019 | Malicious upload/import/document (T/E/D/I) | P1 | Private quarantine, size/MIME/sniff, ClamAV, parser sandbox, server-owned import source, full-object length/SHA-256 binding, encrypted raw row, formula neutralization | EICAR/polyglot/zip bomb/CSV formula/path tests plus bounded local MinIO→ClamAV→PostgreSQL clean/EICAR/same-length-tamper smoke | local data-plane slice proven; production/browser acceptance open |
| THR-020 | Compromised dependency/image/offline bundle (T/E) | P1 | Pinned lock/digest, SBOM/provenance/signature, protected review, isolated reproducible build, vulnerability gate | amd64/arm64 signature/SBOM verification and tamper test | designed |
| THR-021 | Resource exhaustion/noisy tenant/provider flood (D) | P1 | WAF/body limits, per-IP/principal/tenant/TPS quotas, isolated pools, backpressure, autoscale, kill switches | 3k/8k load, abusive-tenant isolation, oversized body/fan-out tests | designed |
| THR-022 | Malicious/accidental platform admin action (E/T/R) | P0 | Role separation, MFA, dual approval, reason, before/after hash, immutable audit, break-glass expiry | Four-eyes negative/positive tests and quarterly access review | designed |
| THR-023 | Clock manipulation affecting signatures, OTP, consent, DLR (T/R) | P1 | Allowlisted NTP, drift alarm, server time, signed evidence/TSA, monotonic durations | Skew/jump/expired-signature tests | designed |
| THR-024 | Export/report/email data exfiltration (I) | P1 | Tenant-scoped snapshot, masked default, permission+audit, short signed URL, object expiry, SMTP allowlist | Cross-tenant export, URL expiry/reuse, mail recipient tests | designed |
| THR-025 | SMPP bind abuse, source spoofing, sequence/window flood (S/E/D) | P1 | TLS, IP allowlist, hashed credential, tenant scopes/header authorization, bind/TPS/window limits, PDU parser bounds | Invalid PDU/flood/rebind/source_addr/cross-tenant tests | designed |
| THR-026 | Raw provider DLR ID collision/misassociation (T/R) | P0 | Connection/provider/date-scoped raw+normalized IDs, unique mapping, ambiguity queue, evidence hash | T17 and collision/leading-zero/hex-date tests | designed |
| THR-027 | Fraudulent route/price/tax configuration (T/E/R) | P0 | Versioned config, permission/dual approval, immutable quote/tax snapshot, audit, canary and reconciliation | Unauthorized change, stale quote, approval and provider CDR tests | designed |
| THR-028 | Warm standby accidentally emits webhook/scheduler/finance jobs (T/R) | P0 | `SITE_ROLE`, network/credential disable, epoch check at I/O, production fail-fast | Standby startup and stale-epoch side-effect tests | designed |

STRIDE abbreviations: spoofing (S), tampering (T), repudiation (R), information
disclosure (I), denial of service (D), elevation of privilege (E).

## Detailed abuse cases

### Cross-tenant object substitution

An authenticated tenant A user replaces message, document, invoice, campaign, webhook,
or export IDs with tenant B IDs. Protection must exist at route authorization, repository
query, composite FK, RLS/Storage policy, and response serialization. A hidden UI control
or UUID entropy is not a control. Tests use known B IDs and verify response, audit, rows,
outbox, object access, and timing do not reveal B data.

### Duplicate provider side effect

An attacker or failure repeats the same HTTP/SMPP command, event, worker lease, or
provider callback; or the connection drops after provider acceptance. Durable request
hash idempotency prevents duplicate logical messages. Attempt persistence and the
duplicate policy prevent blind retries. Unknown outcomes reconcile. Multiple real
attempts preserve provider cost but customer hold capture is unique.

### Consent rollback and RET race

An older ONAY event arrives after a newer RET, a cache is flushed, or campaign snapshot
predates RET. Consent ordering uses source/effective/version rules with RET dominance;
PostgreSQL is authoritative. Dispatch repeats the hard check under a serialized
transition. Cache loss causes lookup, never a permissive default.

### Ledger manipulation

Concurrent deliveries, duplicate DLRs, refund callbacks, or admin adjustments target
the same business event. Unique references and aggregate/hold locks permit one capture.
Deferred constraints require debit equals credit. Admin cannot edit postings; correction
is a new dual-approved transaction. Balance projection corruption is detected by
reconciliation and does not authorize spending.

### Split-brain promotion

The primary is isolated from monitoring but can still reach an operator while DR is
promoted. Site health is insufficient. Promotion first independently blocks old egress/
credentials/write authority, then advances the epoch. Every irreversible worker checks
that epoch immediately before I/O. A process cannot cache authorization indefinitely.

### Malicious tenant campaign

A tenant uses valid credentials to send phishing, evade classifiers, pump OTP, exhaust
TPS, or exploit Unicode URLs. Header/domain verification, content normalization,
message class review, tenant age/risk rules, rate/anomaly limits, manual review, and
kill switches act together. Suspicion does not permit platform operators to read body
outside approved incident access; encrypted evidence and audited narrow access apply.

## Cryptography and secret handling requirements

- TLS is required externally; service, DB, Redpanda, and operator links use TLS/mTLS as
  their deployment contract specifies.
- Restricted database fields use envelope encryption. Search/dedupe uses purpose- and
  scope-specific keyed tokens, not unsalted hashes of MSISDN.
- OTP stores only a keyed verifier and metadata; it never appears in webhook/event/log.
- Passwords/API/SMPP credentials use approved password/KDF or keyed hash appropriate to
  verification and are never recoverable plaintext.
- KEKs, JWT keys, TLS CA, provider secrets, and backup recovery material have separate
  rotation, access, backup, and break-glass procedures.
- Rotation supports bounded old/new verification without indefinite dual validity.
- Algorithms, key sizes, providers, and crypto libraries require a dedicated security
  standard/ADR before production; phase 0 does not invent legal signature validity.

## Monitoring and incident signals

P0 signals include cross-tenant access, ledger invariant failure, possible split brain,
duplicate-send spike, evidence tamper, exposed secret, and compliance bypass. Signals
carry request/correlation/aggregate token, tenant/provider/site dimensions only where
safe, runbook, owner, and first-seen time. Message body/full MSISDN/secret are never labels.

Security-relevant immutable audit events include membership/role/key changes, send
authorization, header/consent/config/price/tax/route changes, campaign start/cancel,
manual replay, finance adjustment, evidence access, legal hold, secret rotation,
break-glass, backup/restore, epoch/promotion, and production kill switches.

## Security verification gates

Before any production go-live:

- automated tenant/RLS/service-role, API key/JWT/session/e-sign, webhook SSRF/signature,
  SMPP parser/bind/flood, event/outbox/inbox, state-machine, ledger, upload, redaction,
  epoch, backup/restore, and object-lock tests pass;
- SAST, dependency/container/IaC/secret scans and SBOM/signature verification have no
  open critical/high issue;
- the 3,000 sustained and 8,000 peak tests include abusive-tenant isolation and safety controls;
- a full DR drill proves RPO/RTO and no dual external side effect;
- an independent penetration test is remediated and critical/high findings are retested;
- external legal, tax, carrier, IYS, KEP, signature, payment, and invoice gates in the
  decision register have approved evidence for the exact enabled feature.

Risk acceptance cannot waive tenant isolation, ledger balance, current epoch, production
secret checks, TR hard compliance, or the ban on fake production adapters. Other
residual risk requires named owner, expiry, compensating control, evidence, and explicit
security/compliance approval.

## Review triggers

Review this model when adding a public endpoint/event, data class, database role,
provider/operator, external egress destination, admin permission, storage bucket,
cryptographic purpose, payment/invoice behavior, DR topology, or major dependency; after
an incident or pentest; and at least every six months. Changes update threat IDs,
traceability, tests, and runbooks in the same review.
