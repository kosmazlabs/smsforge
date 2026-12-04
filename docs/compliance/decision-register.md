# Legal, regulatory, tax, and commercial decision register

- Register version: 1.0
- Baseline date: 2026-08-23
- Status: All listed external decisions are open unless an evidence record below is completed and approved

This register prevents software from turning an assumption into a production rule. It
is not legal or tax advice. An item becomes `APPROVED` only when the evidence fields,
document SHA-256, named adviser/authority, dates, exact decision text, affected policy
version, tests, and authorized approvals are complete. A URL alone is not evidence.

## Status and evidence rules

Allowed states are `OPEN`, `IN_REVIEW`, `APPROVED`, `REJECTED`, `EXPIRED`, and
`SUPERSEDED`. Missing, expired, ambiguous, or scope-mismatched evidence is treated as
`OPEN` by production policy. Approval applies only to the recorded legal entity,
channel, API/SMPP flow, provider/operator, brand/header, geography, and validity period.

Evidence is stored in the compliance evidence bucket using object lock where required.
This file stores only a non-secret reference and SHA-256. It never stores credentials,
personal data, a full legal document, or private adviser communications.

Every state change requires actor, role, reason, request ID, before/after hash, and audit
event. `APPROVED` and `REJECTED` require legal/compliance owner approval; tax and finance
items also require the designated financial adviser/finance approver. Changes to route,
tax, retention, e-sign, or production-enable policy require dual approval.

## Summary

| ID | Decision/gate | Owner/required approver | Initial status | Fail-closed behavior while not approved |
|---|---|---|---|---|
| LEG-001 | Company legal identity, authorization type, capital/application conditions | Company + telecom counsel/BTK adviser | OPEN | Production TR send disabled |
| LEG-002 | Exact scope/transitions of decision `2025/DK-YED/399` | Telecom counsel; preferably written authority confirmation | OPEN | Apply strictest documented rule; affected send disabled when scope uncertain |
| LEG-003 | E-sign/mobile-signature requirement for panel, REST API, and SMPP send | Telecom counsel/authority | OPEN | Send without current purpose-bound e-sign authorization returns 403 |
| LEG-004 | KEP onboarding, application, notification, and archive procedure | Legal + selected KEP provider | OPEN | Onboarding/header workflow cannot reach approval |
| LEG-005 | IYS role, brand, consent types, API authority, and synchronization | Compliance/company/IYS | OPEN | Commercial/informational traffic fails closed |
| LEG-006 | Operator/provider contract, route, certification, TPS, and technical profile | Operator + operations | OPEN | Real route disabled |
| LEG-007 | Sender header ownership and per-operator approval | Operator + compliance | OPEN | Header/route pair disabled |
| LEG-008 | BXXX/suffix, NLI, segmentation, message-ID, and DLR billing behavior | Operator technical + finance | OPEN | Route limited to explicit canary; no general production billing |
| LEG-009 | DR IP/VPN/credentials and carrier standby acceptance | Operator + network/operations | OPEN | DR provider send disabled |
| LEG-010 | ÖİV/KDV rates, dates, base, rounding, and additive/multiplicative method | Financial adviser + finance | OPEN | No real fiscal invoice; FakeInvoice/test draft only |
| LEG-011 | Universal-service/BTK contribution base and reporting | Financial adviser + telecom counsel | OPEN | Finance output marked draft; no final regulatory report |
| LEG-012 | E-Invoice/e-Archive provider and live acceptance | Finance + integrator | OPEN | Real invoice adapter disabled; document marked non-fiscal draft |
| LEG-013 | Virtual POS/3DS flow and PCI responsibility boundary | Finance/security + payment provider | OPEN | Real card collection disabled |
| LEG-014 | KVKK inventory, notices, processing purposes, DPA, transfer map, data-subject flow | Privacy/legal owner | OPEN | Real-PII onboarding disabled; local/CI synthetic only |
| LEG-015 | Per-data-class retention, erasure, evidence, and legal-hold periods | Privacy/legal + finance where applicable | OPEN | No destructive shortening; conservative temporary policy and legal-hold precedence |
| LEG-016 | Credit validity, refund, expiry, and commercial terms | Finance/product/legal | OPEN | Sale package unpublished; no automatic expiry/refund |
| LEG-017 | SLA, NOC, on-call, incident, and escalation commitment | Company/operations | OPEN | No production go-live |
| LEG-018 | Production DNS/TLS/public IP/egress ownership and acceptance | IT/security/operations | OPEN | Staging only; public production readiness false |
| LEG-019 | Independent penetration test and clean retest | Security + independent tester | OPEN | No production go-live |

## Record schema

Every record below must retain these fields:

```text
id, title, status, scope, question, safe_default, owner, required_approvers,
source_url_or_reference, evidence_object_ref, evidence_sha256, adviser_or_authority,
adviser_role, advice_received_at, decision_text, decision_date, valid_from, valid_until,
next_review_at, affected_policy_version, affected_contracts, acceptance_test_refs,
approved_by, approved_at, supersedes, notes
```

Dates use UTC RFC 3339; unknown values are `UNSET`, never a guessed date. Hash is
lowercase 64-character SHA-256. Secret/private object URLs are not placed in Git.

## Open records

### LEG-001 — Legal identity and authorization

- Status: `OPEN`
- Scope/question: Which exact Turkish legal entity and authorization type may operate
  the platform, with which capital, application, notification, and ongoing obligations?
- Safe default: `REAL_SEND_ENABLED` cannot become effective for TR traffic.
- Owner/approvers: company owner; telecom counsel/BTK adviser; compliance.
- Source URL/reference: `UNSET`
- Evidence object reference / SHA-256: `UNSET` / `UNSET`
- Adviser/role and advice received: `UNSET`
- Decision text/date/validity/review: `UNSET`
- Affected policy version: `tr-legal-unapproved-v1`
- Contracts/tests: production guardrail `PG-LEGAL-001`; go-live negative test.

### LEG-002 — `2025/DK-YED/399` exact scope

- Status: `OPEN`
- Scope/question: Obtain the complete authoritative text and written interpretation of
  scope, effective/transitional dates, sender headers, links, signatures, evidence,
  interfaces, and enforcement relevant to this product.
- Safe default: strictest non-bypassable rule; reject an affected send if applicability
  cannot be proven.
- Owner/approvers: telecom counsel; compliance; preferably written authority confirmation.
- Source URL/reference: `UNSET` (a title/number without the authoritative full text is insufficient)
- Evidence object reference / SHA-256: `UNSET` / `UNSET`
- Adviser/decision/date/validity/review: `UNSET`
- Affected policy version: `tr-2025-dk-yed-399-unapproved-v1`
- Contracts/tests: message hard-gate tests and legal-policy snapshot verification.

### LEG-003 — E-sign requirement by channel

- Status: `OPEN`
- Scope/question: Define whether and how panel, REST API, SMPP, scheduled campaign,
  service account, OTP, transactional, informational, and commercial sends require NES
  or mobile signature; define purpose, duration, revocation, evidence, and delegation.
- Safe default: all TR send entry points require a current purpose/tenant/principal-bound
  authorization; password-only returns `esign_required`.
- Owner/approvers: telecom counsel/authority; compliance; security.
- Evidence/reference/hash/adviser/date/validity/review: `UNSET`
- Affected policy version: `tr-esign-strict-v1`
- Contracts/tests: OpenAPI 403; state-machine acceptance guard; T1; SMPP/API parity.

### LEG-004 — KEP procedure and archive

- Status: `OPEN`
- Scope/question: Selected KEP provider, address/protocol, application/header/contract
  purposes, valid receipts, attachment rules, archive/retention, duplicate handling.
- Safe default: application remains `KEP_PENDING`; existing authorized traffic is not
  incorrectly stopped by onboarding-only KEP downtime.
- Owner/approvers: legal/compliance; KEP provider.
- Evidence/reference/hash/adviser/date/validity/review: `UNSET`
- Affected policy version: `tr-kep-unapproved-v1`
- Contracts/tests: FakeKEP suite; onboarding state machine; evidence integrity tests.

### LEG-005 — IYS role and authority

- Status: `OPEN`
- Scope/question: Company role, brands/codes, MESAJ permission semantics, proof sources,
  write/pull/live-query authority, credential and reconciliation requirements.
- Safe default: commercial and, until classified otherwise, informational traffic fails
  closed on missing/RET/stale/error; RET always dominates.
- Owner/approvers: compliance/company/IYS.
- Evidence/reference/hash/adviser/date/validity/review: `UNSET`
- Affected policy version: `tr-iys-strict-v1`
- Contracts/tests: `iys_unavailable`, consent event, T3-T5/T13, FakeIYS suite.

### LEG-006 — Operator/provider route certification

- Status: `OPEN`
- Scope/question: Each chosen operator/route's contract, credentials, IP/VPN, bind/REST
  parameters, TPS/window, DLR/MO, support and certification acceptance.
- Safe default: route disabled; only MockProvider locally.
- Owner/approvers: operator; operations; security; finance for commercial terms.
- Evidence/reference/hash/adviser/date/validity/review: one record per route, all `UNSET`.
- Affected policy version: `routes-unapproved-v1`
- Contracts/tests: ProviderAdapter PAD suite plus carrier certification evidence.

### LEG-007 — Sender header approval

- Status: `OPEN`
- Scope/question: Normalization, ownership exclusivity, documents, per-operator status,
  validity/renewal/revocation and emergency suspension.
- Safe default: `header_not_approved`; header/route disabled.
- Owner/approvers: operator; compliance; tenant-authority reviewer.
- Evidence/reference/hash/adviser/date/validity/review: one record per normalized
  header/operator pair, all `UNSET`.
- Affected policy version: `headers-unapproved-v1`
- Contracts/tests: OpenAPI 403; dispatch recheck; cross-tenant header tests.

### LEG-008 — Suffix/segment/message-ID/DLR billing calibration

- Status: `OPEN`
- Scope/question: Exact BXXX/suffix reservation, GSM-7/TR NLI/UCS-2 tables, concat mode,
  message-ID normalization, final statuses and charged segments for each route.
- Safe default: explicit canary destinations only; no general billing or route enable.
- Owner/approvers: operator technical; platform messaging; finance.
- Evidence/reference/hash/adviser/date/validity/review: `UNSET`
- Affected policy version: `route-calibration-unapproved-v1`
- Contracts/tests: 1,000-message CDR calibration; PAD-01/02/03/08; T7-T9/T17/T48.

### LEG-009 — DR carrier connectivity

- Status: `OPEN`
- Scope/question: DR public IP/VPN, credential activation, bind/callback routing, DNS,
  canary limits, support escalation and carrier acceptance.
- Safe default: DR provider egress remains disabled after infrastructure-only promotion.
- Owner/approvers: operator; network; operations; security.
- Evidence/reference/hash/adviser/date/validity/review: `UNSET`
- Affected policy version: `dr-carrier-unapproved-v1`
- Contracts/tests: warm-standby ADR; quarterly controlled DR canary.

### LEG-010 — ÖİV/KDV method

- Status: `OPEN`
- Scope/question: Effective-dated rates, taxable base, order/compounding (including
  additive versus multiplicative question), exemptions, rounding, line/total rules,
  correction and evidence.
- Safe default: no real fiscal invoice or tax posting; FakeInvoice produces a labeled draft.
- Owner/approvers: licensed financial adviser; finance; legal where needed.
- Evidence/reference/hash/adviser/date/validity/review: `UNSET`
- Affected policy version: `tr-tax-unapproved-v1`
- Contracts/tests: invoice `ISSUANCE_BLOCKED`; golden tax vectors only after approval.

### LEG-011 — Universal service and BTK contribution

- Status: `OPEN`
- Scope/question: Applicable bases, exclusions, effective dates, accrual, reporting,
  rounding, correction, and evidence.
- Safe default: reports are draft and excluded from statutory submission.
- Owner/approvers: financial adviser; telecom counsel; finance.
- Evidence/reference/hash/adviser/date/validity/review: `UNSET`
- Affected policy version: `tr-contribution-unapproved-v1`
- Contracts/tests: effective-dated rule and reconciliation vectors after approval.

### LEG-012 — E-Invoice/e-Archive acceptance

- Status: `OPEN`
- Scope/question: Selected integrator, taxpayer routing, document types/numbering,
  signatures, delivery/cancellation, callbacks, archive, sandbox/live acceptance.
- Safe default: real adapter disabled; no document may be represented as fiscal.
- Owner/approvers: finance; integrator; security; financial adviser.
- Evidence/reference/hash/adviser/date/validity/review: `UNSET`
- Affected policy version: `invoice-provider-unapproved-v1`
- Contracts/tests: FakeInvoice contract; invoice state machine; duplicate/ambiguous callback tests.

### LEG-013 — Payment/3DS/PCI boundary

- Status: `OPEN`
- Scope/question: Selected provider, hosted/tokenized flow, data handled by platform,
  3DS, callback signature, refunds, chargebacks, reconciliation, PCI responsibility.
- Safe default: real payment collection disabled; no cardholder data enters platform.
- Owner/approvers: finance; security; payment provider; legal.
- Evidence/reference/hash/adviser/date/validity/review: `UNSET`
- Affected policy version: `payment-unapproved-v1`
- Contracts/tests: FakePayment timeout/duplicate/mismatch/refund suite.

### LEG-014 — KVKK inventory and processing map

- Status: `OPEN`
- Scope/question: Data controller/processor roles, purposes/bases, notices/consents,
  DPA, recipients/transfers, access, data-subject requests, breach flow, processors.
- Safe default: real-person onboarding/data import disabled outside an approved staging/
  production purpose; local and CI use synthetic data.
- Owner/approvers: privacy/legal owner; security; company management.
- Evidence/reference/hash/adviser/date/validity/review: `UNSET`
- Affected policy version: `kvkk-unapproved-v1`
- Contracts/tests: data classification; PII redaction and subject-access/deletion/legal-hold tests.

### LEG-015 — Retention, erasure, and legal hold

- Status: `OPEN`
- Scope/question: Exact period and trigger for every data class/table/bucket/log/backup,
  erasure/anonymization, evidence retention, finance/telecom overlap, legal hold.
- Safe default: no destructive shortening from a UI/admin API; conservative temporary
  infrastructure retention, immutable evidence, legal hold wins. This is not a legal conclusion.
- Owner/approvers: privacy/legal; finance; compliance; security.
- Evidence/reference/hash/adviser/date/validity/review: `UNSET`
- Affected policy version: `retention-temporary-v1`
- Contracts/tests: manifest/object-lock/legal-hold/partition-drop negative tests.

### LEG-016 — Credit validity and refunds

- Status: `OPEN`
- Scope/question: Expiry, refund eligibility, campaign hold release, package order,
  cancellation, tax correction, customer notices and contract wording.
- Safe default: no published sale package, automatic expiry, or automatic refund.
- Owner/approvers: finance; product; legal.
- Evidence/reference/hash/adviser/date/validity/review: `UNSET`
- Affected policy version: `credits-unapproved-v1`
- Contracts/tests: wallet/hold state machine and ledger golden vectors after approval.

### LEG-017 — SLA/NOC/escalation

- Status: `OPEN`
- Scope/question: Customer/operator SLA, exclusions, support hours, P0-P3 ownership,
  on-call contacts, notification and escalation timelines.
- Safe default: go-live readiness false.
- Owner/approvers: operations; company; legal/commercial.
- Evidence/reference/hash/adviser/date/validity/review: `UNSET`
- Affected policy version: `operations-unapproved-v1`
- Contracts/tests: alert/runbook/on-call drill evidence.

### LEG-018 — DNS/TLS/IP/egress readiness

- Status: `OPEN`
- Scope/question: Production names, certificates/owners, public and operator IPs,
  WAF/LB, redirect/CORS, egress allowlists, renewals, monitoring and DR equivalents.
- Safe default: production readiness false; staging only.
- Owner/approvers: IT/network; security; operations.
- Evidence/reference/hash/adviser/date/validity/review: `UNSET`
- Affected policy version: `public-network-unapproved-v1`
- Contracts/tests: production config validator, TLS/expiry, external exposure and DR tests.

### LEG-019 — Independent penetration test

- Status: `OPEN`
- Scope/question: Agreed production-equivalent scope across web/API/SMPP, tenant/RLS,
  integrations/SSRF, infrastructure, secrets, abuse and DR management surfaces.
- Safe default: go-live readiness false while any critical/high finding lacks clean retest.
- Owner/approvers: security; independent tester; company risk owner.
- Evidence/reference/hash/tester/date/validity/review: `UNSET`
- Affected policy version: `security-golive-unapproved-v1`
- Contracts/tests: signed report and retest references; findings remain outside Git if sensitive.

## Approval checklist

Before changing any record to `APPROVED`, verify:

1. evidence matches the exact company, feature, channel, provider/route, and environment;
2. SHA-256 is computed on the archived immutable bytes and independently verified;
3. adviser/authority name, role, date, and decision text are present;
4. effective/expiry/review dates are machine-readable and monitored;
5. policy/config version and affected contracts/state transitions are linked;
6. acceptance/golden/negative tests demonstrate both allowed and fail-closed behavior;
7. staging/canary evidence exists where external certification is needed;
8. required dual approvals and immutable audit event exist;
9. superseded rules cannot remain active in cache, DR, or long-running workers;
10. the compliance traceability matrix and go-live checklist are updated in the same change.
