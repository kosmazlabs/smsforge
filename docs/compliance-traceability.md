# Compliance and safety traceability

This matrix connects fixed plan requirements to phase-0 design artifacts and the
evidence that must eventually prove them. `DESIGNED` means a normative contract exists,
not that code or production is complete. `EXTERNAL-BLOCKED` means software must remain
fail closed pending the linked decision record. Nothing in this file marks a go-live
gate approved.

## Architecture and tenant boundary

| Requirement | Binding rule | Design evidence | Threats | Required proof | Phase-0 status |
|---|---|---|---|---|---|
| ARC-001 | One licensed provider per deployment; routes are not tenants | ADR-0001 | THR-001/027 | Config/schema test forbids second deployment identity | DESIGNED |
| ARC-002 | Many corporate sender tenants with level-1 isolation | ADR-0001; tenant-audit review | THR-001/002 | T19 and A/B API/RLS/Storage/SMPP/event/export/webhook matrix | DESIGNED |
| ARC-003 | Supabase is self-hosted control plane; hot path direct | ADR-0002 | THR-002/021 | Control-plane saturation while 3k/8k data plane passes | DESIGNED |
| ARC-004 | Go modular monolith with isolated deployables | ADR-0003 | THR-002/021 | Import rules, per-service identities/pools, amd64/arm64 builds | DESIGNED |
| ARC-005 | PostgreSQL authoritative; Redis/Redpanda/ClickHouse not source of truth | ADR-0004; event contracts | THR-007/008/013/016 | Redis/broker loss and rebuild tests | DESIGNED |
| ARC-006 | Primary + warm standby, not active-active | ADR-0005 | THR-015/016/028 | T21, quarterly DR drill, stale-epoch chaos | DESIGNED |

## API, events, retries, and provider behavior

| Requirement | Binding rule | Design evidence | Threats | Required proof | Phase-0 status |
|---|---|---|---|---|---|
| API-001 | Preview/send and health are contract-first OpenAPI 3.1 | `contracts/openapi/public-v1.yaml` | THR-003/004/021 | Semantic lint, examples, generated client diff | DESIGNED |
| API-002 | Side-effect POST requires persistent idempotency | OpenAPI; ADR-0004 | THR-007/013 | T10; same-key same/different-hash; Redis loss | DESIGNED |
| API-003 | Canonical errors are stable and PII-safe | OpenAPI; canonical-errors.md | THR-001/018 | Response schema/error leakage tests | DESIGNED |
| API-004 | Up to 1,000 recipients; valid subset funding all-or-nothing | OpenAPI send contract; message/hold states | THR-013/021 | T18 and concurrent-balance tests | DESIGNED |
| EVT-001 | Versioned envelope/topics contain no plaintext MSISDN/body | AsyncAPI and event JSON Schemas | THR-008/018 | Schema/meta/example/PII scan | DESIGNED |
| EVT-002 | Domain state + outbox; inbox + consumer effect atomic | ADR-0004; event-contracts.md | THR-007/008 | Crash injection at every commit/ack boundary | DESIGNED |
| EVT-003 | Breaking event change uses a new major topic | contract governance/event contracts | THR-008 | Release-to-head compatibility check | DESIGNED |
| PROV-001 | Provider implementations share canonical port/errors | provider adapter YAML/docs | THR-006/007/026 | PAD-01 through PAD-15 for every adapter | DESIGNED |
| PROV-002 | Ambiguous submit is not blindly retried | provider docs; message/attempt states | THR-007 | Bind-drop/timeout/reconciliation/duplicate tests | DESIGNED |
| PROV-003 | Customer charged once; real provider costs keep every attempt | message/attempt/wallet states | THR-007/013 | Duplicate/late DLR plus ledger reconciliation | DESIGNED |
| WH-001 | Webhooks are signed, replay-safe, at least once | webhook schema/docs | THR-005/014/018 | Signature/timestamp/rotation/duplicate/replay suite | DESIGNED |
| WH-002 | Webhook egress is SSRF protected and standby fenced | webhook docs; ADR-0005 | THR-005/028 | IPv4/v6/DNS rebinding/redirect/stale-epoch tests | DESIGNED |

## State and financial integrity

| Requirement | Binding rule | Design evidence | Threats | Required proof | Phase-0 status |
|---|---|---|---|---|---|
| STM-001 | Message/attempt transition edges are explicit and transactional | state-machines.md | THR-007/009/010/026 | Unit/property/concurrency/crash tests for every edge/invalid edge | DESIGNED |
| STM-002 | Campaign snapshot immutable; RET checked at dispatch | state-machines.md | THR-009/010/012 | T13 and snapshot/hash/race tests | DESIGNED |
| STM-003 | Onboarding cannot approve without KEP/KYC/contract evidence | state-machines.md | THR-003/019 | FakeKEP/e-sign/document tests | DESIGNED; LEG-004/014 blocked |
| FIN-001 | Fixed decimal and balanced immutable double-entry ledger | state-machines.md; tenant-audit review | THR-013/027 | T16/T18 and balance/property/reconciliation tests | DESIGNED |
| FIN-002 | Holds reserve availability; capture only on delivery; final failure releases | state-machines.md | THR-007/013 | DLR duplicate/final/timeout/cancel tests | DESIGNED |
| FIN-003 | Real invoice cannot issue without approved effective tax/provider rules | invoice states; production guardrails | THR-014/027 | Gate-expiry and FakeInvoice/real provider tests | EXTERNAL-BLOCKED LEG-010/011/012 |
| FIN-004 | Payment/invoice callbacks idempotent and ambiguous outcomes reconcile | fake adapter contract; invoice states | THR-014 | Duplicate/timeout/amount/currency/signature cases | DESIGNED; real use blocked LEG-012/013 |

## TR compliance and privacy

| Requirement | Binding rule | Design evidence | Threats | Required proof | Phase-0 status |
|---|---|---|---|---|---|
| CMP-001 | TR hard gates cannot be disabled | plan; production guardrails | THR-009/010/012 | Validator/property tests and config mutation negative tests | DESIGNED; legal scope LEG-002/003/005 |
| CMP-002 | Commercial IYS uncertain/unavailable/stale is fail closed | decision LEG-005; states/errors/events | THR-009 | T3-T5, lag/cache/timeout/RET-order tests | DESIGNED; EXTERNAL-BLOCKED for live IYS |
| CMP-003 | RET immediately overrides ONAY and cancels queued work | consent event; states | THR-009/010 | T3/T13 and deterministic dispatch race | DESIGNED |
| CMP-004 | Header is unique/approved per route before send | LEG-007; tenant matrix; OpenAPI error | THR-001/012/027 | Cross-tenant header and dispatch recheck tests | EXTERNAL-BLOCKED for live headers |
| CMP-005 | URL/domain/content protections are normalized and non-bypassable | threat model | THR-012 | T11/T12 and Unicode/punycode/redirect/leetspeak fixtures | DESIGNED |
| CMP-006 | Password-only TR send is forbidden pending exact legal interpretation | LEG-003; state/API guard | THR-003 | T1 and API/SMPP/panel parity | EXTERNAL-BLOCKED |
| CMP-007 | KEP outage holds new approval and does not fabricate evidence | LEG-004; onboarding states; fake adapters | THR-019 | FakeKEP outage/duplicate/hash/scan tests | DESIGNED; live use blocked |
| PRIV-001 | PII/content/secret are classified, minimized, encrypted, and absent from telemetry/contracts | data-classification.md; schemas | THR-006/018/019/024 | Sentinel leak scans, access/reveal/export tests | DESIGNED; processing map blocked LEG-014 |
| PRIV-002 | Destructive lifecycle honors approved retention, archive, and legal hold | LEG-015; tenant matrix | THR-017/018 | Partition/object delete/hold/manifest/restore tests | EXTERNAL-BLOCKED |
| EVD-001 | Three-year/hash/Merkle/object-lock evidence target cannot be silently weakened | threat model; tenant matrix; production guardrails | THR-017 | T20, object-lock/manifest/tamper/access tests | DESIGNED; exact retention LEG-015 |

## Identity, secrets, abuse, and operations

| Requirement | Binding rule | Design evidence | Threats | Required proof | Phase-0 status |
|---|---|---|---|---|---|
| SEC-001 | No browser/app service_role, superuser, or table owner | ADR-0002; tenant matrix | THR-001/002 | Bundle/env/DB privilege tests | DESIGNED |
| SEC-002 | API/SMPP/webhook/provider credentials are scoped, hashed/reference-only, rotatable | threat model; provider/webhook docs | THR-004/006/025 | T33 plus one-time display/scope/CIDR/rotation/leak tests | DESIGNED |
| SEC-003 | Upload/import paths quarantine, scan, bind a server-owned source by full length/SHA-256, use bounded parsers, and do not log raw rows | data classification; threat model; object lifecycle | THR-019 | Malware/polyglot/zip-bomb/formula/path tests plus bounded local MinIO→ClamAV→PostgreSQL clean/EICAR/same-length-tamper smoke | LOCAL-IMPLEMENTED slice; production/browser acceptance open |
| SEC-004 | OTP resists pumping/enumeration and code leakage | threat model | THR-011/018 | T22; distributed abuse, atomic verify, TTL, log scan | DESIGNED |
| OPS-001 | Production config fails fast on fake/default/wildcard/ambiguous values | production-guardrails.md | THR-002/006/009/015/028 | PG-001 through PG-015 table-driven tests | DESIGNED |
| OPS-002 | Build/release is pinned, signed, SBOM-backed, multi-arch/offline | threat model | THR-020 | amd64/arm64 offline install, digest/signature/SBOM/tamper evidence | DESIGNED |
| OPS-003 | 3,000 sustained/8,000 peak does not bypass safety or allow noisy tenant starvation | threat model | THR-011/021 | 60-minute/5-minute load plus abusive-tenant isolation | DESIGNED |
| OPS-004 | DR RPO <=60 seconds and RTO <=15 minutes with fencing | ADR-0005 | THR-015/016/028 | T21 and quarterly evidence package | DESIGNED; carrier DR blocked LEG-009 |
| OPS-005 | Go-live requires NOC/DNS/pentest external evidence | decision register | THR-020/021/022 | Signed readiness/retest evidence | EXTERNAL-BLOCKED LEG-017/018/019 |

## External decision-to-enforcement map

| Decision | Enforcement point | Safe state/error | Enabling evidence |
|---|---|---|---|
| LEG-001/002 | global TR production guard | readiness false / send blocked | Exact entity/decision scope and approved policy |
| LEG-003 | API, panel, SMPP acceptance | `esign_required` | Channel/class/purpose/expiry interpretation and tests |
| LEG-004 | onboarding/header workflows | `KEP_PENDING` | Live KEP acceptance/evidence rules |
| LEG-005 | compliance and dispatch | `BLOCKED_IYS_UNAVAILABLE`/`consent_denied` | Company role/brand/API credentials and live acceptance |
| LEG-006 | route eligibility | `no_route_available` | Operator contract/certification per route |
| LEG-007 | header-route eligibility | `header_not_approved` | Operator approval evidence per normalized header |
| LEG-008 | quote/segment/billing | canary-only route | 1,000-message CDR calibration |
| LEG-009 | DR egress | provider send disabled in DR | Carrier-tested DR network and canary |
| LEG-010/011/012 | invoice validator/state | `ISSUANCE_BLOCKED` | Effective tax/contribution/provider evidence and golden vectors |
| LEG-013 | payment adapter selection | real payment disabled | Hosted/tokenized 3DS/PCI boundary and acceptance |
| LEG-014 | real PII onboarding | onboarding disabled outside approved flow | Data map/notices/DPA/subject-right workflow |
| LEG-015 | lifecycle/partition/object deletion | destructive job denied | Class-specific approved retention/hold policy |
| LEG-016 | package/refund/expiry | package unpublished | Approved terms and ledger/tax vectors |
| LEG-017/018/019 | global go-live readiness | false | Operations, public network, clean pentest evidence |

## Evidence acceptance

Evidence links in implementation status must point to immutable or content-addressed
artifacts: test report with command/image/commit/config hashes, schema/lint output,
signed build provenance, restore/DR timeline, provider certification/CDR reconciliation,
or external approval record with hash and validity. A green job name, screenshot without
provenance, manual statement, or passing narrow unit test is not proof of a broad gate.

This matrix must be updated when a requirement, contract, threat, decision, policy,
state edge, or test changes. A release verifier should fail if an enabled production
feature points to an `OPEN`, expired, missing, or scope-mismatched external decision.
