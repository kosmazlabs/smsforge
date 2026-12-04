# Data classification and handling baseline

This is a technical handling baseline, not an approved retention schedule. Exact legal
purpose, retention, erasure, transfer, and legal-hold decisions remain blocked by
LEG-014 and LEG-015.

## Classes

| Class | Meaning | Examples | Baseline handling |
|---|---|---|---|
| C0 Public | Explicitly publishable | Public API schema, product version | Integrity review; no secret/PII |
| C1 Internal | Non-public, low sensitivity | Runbook structure, aggregate metrics, non-sensitive config | Authenticated staff/service; no public bucket |
| C2 Tenant confidential | Tenant business/operational data | Campaign name, masked reports, route/price quote, aggregate delivery counts | Tenant isolation, TLS, access audit where exported |
| C3 Restricted personal/compliance/financial | Direct/indirect personal, content, legal evidence, money | MSISDN, names, message/KEP body, identity docs, consent/signature evidence, ledger/invoice | Field/object encryption, strict purpose roles, no logs/events, short access, immutable evidence where required |
| C4 Secret/key material | Authentication or cryptographic secret | API/SMPP/webhook/provider secrets, JWT private key, KEK, DB password, backup key | Vault/KMS only, one-time display where needed, rotation, no database plaintext/Git/log/export |

## Data element matrix

| Data element | Class | Storage/search representation | Forbidden locations |
|---|---:|---|---|
| Full MSISDN | C3 | Encrypted value plus purpose/tenant-scoped keyed token; masked projection | Topic key/envelope, log, metric, trace, fixture, error |
| Message body/template render | C3 | Envelope-encrypted DB/object reference; hash for integrity | Webhook, general event, log, metric, crash dump |
| OTP code/verifier | C3/C4 | Code never stored; keyed verifier with TTL and attempt metadata | Any webhook/event/log/export/support view |
| Name/contact attributes | C3 | Encrypted fields/JSON; allowlisted masked export | Event key, debug log, unrestricted analytics |
| TCKN/tax/company documents | C3 | Private quarantined/accepted object, hash, purpose metadata | Git, public URL, raw audit payload |
| KEP body/attachment | C3 | Private object/evidence hash; quarantine and scan | Log, broker payload, general support UI |
| Consent/header/e-sign evidence | C3 | Immutable/versioned record and evidence object/hash | Mutable cache as sole copy |
| Message/delivery IDs | C2; C3 when linkable | UUID/token; tenant-scoped API lookup | Cross-tenant response or metric cardinality leak |
| Ledger/postings/invoice | C3 | Fixed decimal, immutable records/document object | Float, editable audit payload, non-expiring public URL |
| API/SMPP/webhook secret | C4 | Keyed verifier or encrypted/Vault reference; one-time clear display | Browser bundle, DB plaintext, logs, metrics, backups without key separation |
| Provider/IYS/KEP/payment secret | C4 | Vault reference and key version | Tenant UI, source, config dump, database value |
| Audit hash/manifest | C2/C3 | Append-only DB plus signed WORM object | Editable operational table as only copy |
| Aggregate telemetry | C1/C2 | Bounded labels and safe IDs/tokens | Message body, full MSISDN, secret, unbounded customer input |

## Handling rules

- Collect only fields tied to a versioned purpose. Unknown/unmapped fields are rejected,
  not placed in a generic JSON dump.
- Local/CI use synthetic data. Staging uses synthetic or explicitly approved minimized
  data; production data is never copied casually into lower environments.
- Encryption keys are separated by purpose and environment. Search tokens are keyed and
  scoped so database theft cannot cheaply enumerate phone numbers or correlate tenants.
- Decryption is an application permission with audit, not a generic DBA/support feature.
- API responses mask by default; deliberate reveal requires permission, purpose, short
  session, audit, and UI anti-shoulder-surfing behavior.
- Exports are tenant-snapshotted, encrypted at rest, time-limited, single-purpose, and
  deleted according to approved policy. Spreadsheet output neutralizes formulas.
- Backups preserve encryption and use separate credentials; key recovery is tested.
- Legal hold prevents lifecycle deletion without changing the original retention evidence.
- Analytics receives minimized immutable events/tokens. ClickHouse does not become an
  uncontrolled copy of plaintext personal data.

## Logging and observability allowlist

Allowed fields include timestamp, severity, service/version/site, safe request/
correlation ID, tenant/message/attempt UUID only where access is controlled, canonical
state/error, duration, size/count, route/provider ID, and deployment epoch. Customer
input is never promoted into metric labels.

Redaction is enforced at shared logger/telemetry boundaries and tested with sentinel
secrets and synthetic PII. A developer cannot disable production redaction with log
level or feature flag. Emergency restricted debug capture requires incident approval,
bounded time/scope, encryption, access audit, and deletion/retention review.

## Retention placeholder

Infrastructure defaults may retain operational sets conservatively while LEG-015 is
open, but they must be labeled temporary and must not be represented as a legally
approved duration. No product/admin feature can shorten object-lock retention or drop
message partitions before ClickHouse/WORM verification, signed manifest, legal-hold
check, and policy approval.
