# Aggregate state machines

This document is normative for the first implementation. State names are persisted as
lowercase snake case even though tables below use uppercase for readability. A state
may change only through the owning domain service/repository and, for message state,
the central `messaging.transition_message(...)` transaction boundary.

## Rules shared by every aggregate

Every transition requires aggregate ID, tenant ID, current expected version, actor or
service principal, correlation/request ID, reason code where applicable, and UTC time
from the injected `Clock`. A successful transition atomically:

1. locks or compare-and-swaps the current aggregate version,
2. validates tenant ownership, permission, guards, and allowed edge,
3. writes the new state and increments version,
4. appends an immutable domain/state event,
5. inserts the corresponding transactional outbox record,
6. writes the required audit record without plaintext PII.

A concurrent stale version returns `invalid_state_transition`/conflict and causes no
partial side effect. Repeating the same command identity returns the first result.
Terminal-state events may be replayed idempotently but do not create another state
event, wallet capture, release, charge, invoice, or webhook.

No worker updates a state column with generic SQL. Database constraints/triggers or a
privilege boundary deny transitions outside the owning function/repository role.

## Message

```text
ACCEPTED -> VALIDATED -> CLEARED -> QUOTED -> FUNDED -> DISPATCH_READY
    |           |          |          |          |             |
    v           v          v          v          v             v
 INVALID     BLOCKED    NO_ROUTE  INSUFFICIENT  REVOKED     SUBMITTING
                                      BALANCE                  |
                                                               +-> ACCEPTED_BY_PROVIDER
                                                               +-> RETRY_PENDING
                                                               +-> OUTCOME_UNKNOWN
                                                               +-> FAILED

ACCEPTED_BY_PROVIDER/OUTCOME_UNKNOWN -> DELIVERED | UNDELIVERED |
                                       EXPIRED | REJECTED_BY_PROVIDER |
                                       DLR_TIMEOUT
```

### Message transition table

| From | To | Required guard/effect |
|---|---|---|
| new | `ACCEPTED` | Authenticated tenant principal; required e-sign authorization; idempotency, message, event, and outbox commit together |
| `ACCEPTED` | `VALIDATED` | E.164, request/template render, class, body limits, and base schema valid |
| `ACCEPTED` | `INVALID` | Permanent validation reason recorded; no hold/charge |
| `VALIDATED` | `CLEARED` | Current jurisdiction hard gates pass; immutable compliance snapshot stored |
| `VALIDATED` | `BLOCKED` | Consent/header/content/domain/send-window/blacklist/legal gate fails; no hold/charge |
| `VALIDATED` | `BLOCKED_IYS_UNAVAILABLE` | Commercial/informational decision required but IYS unavailable or stale; fail closed |
| `CLEARED` | `QUOTED` | Eligible route, capability, encoding, segment, price, tax-policy references, and expiry snapshotted |
| `CLEARED` | `NO_ROUTE` | No eligible route after capability/health/policy filters; no charge |
| `QUOTED` | `FUNDED` | Exact decimal hold is atomically reserved for the complete valid subset/logical message |
| `QUOTED` | `INSUFFICIENT_BALANCE` | Reservation cannot be made; no partial valid-subset acceptance |
| `FUNDED` | `DISPATCH_READY` | Schedule/send window open; current quote usable; dispatch-time check is queued |
| `FUNDED` | `CANCELLED` | User/campaign cancellation before submit; hold released once |
| `FUNDED` | `REVOKED` | New RET/suspension/legal block; hold released once |
| `DISPATCH_READY` | `SUBMITTING` | Second compliance check passes and persisted attempt is created before provider call |
| `DISPATCH_READY` | `CANCELLED` | Cancellation wins the lock before submit; hold released |
| `DISPATCH_READY` | `REVOKED` | RET/compliance/suspension wins the lock before submit; hold released |
| `SUBMITTING` | `ACCEPTED_BY_PROVIDER` | Provider acknowledgement and raw/normalized provider ID persisted |
| `SUBMITTING` | `RETRY_PENDING` | Definite retryable non-acceptance; retry budget and duplicate policy permit a new attempt |
| `SUBMITTING` | `OUTCOME_UNKNOWN` | Request may have reached provider but no authoritative response; no blind retry |
| `SUBMITTING` | `FAILED` | Permanent local/provider failure; hold released once |
| `RETRY_PENDING` | `SUBMITTING` | A new persisted attempt and route decision exist; old attempt remains immutable |
| `OUTCOME_UNKNOWN` | `ACCEPTED_BY_PROVIDER` | Late acknowledgement/reconciliation proves acceptance |
| `ACCEPTED_BY_PROVIDER` or `OUTCOME_UNKNOWN` | `DELIVERED` | Unique normalized DLR match; hold captured and customer charged exactly once |
| same | `UNDELIVERED` | Final DLR; hold released, no customer charge |
| same | `EXPIRED` | Final DLR; hold released, no customer charge |
| same | `REJECTED_BY_PROVIDER` | Final provider rejection; hold released, no customer charge |
| same | `DLR_TIMEOUT` | 24-hour policy elapsed without authoritative delivery; hold released and reconciliation remains possible |

`CANCELLED`, `REVOKED`, `INVALID`, `BLOCKED`, `BLOCKED_IYS_UNAVAILABLE`,
`NO_ROUTE`, `INSUFFICIENT_BALANCE`, `FAILED`, `DELIVERED`, `UNDELIVERED`,
`EXPIRED`, `REJECTED_BY_PROVIDER`, and `DLR_TIMEOUT` are terminal for automated message
state. A late/conflicting DLR after a terminal state is appended as evidence and enters
reconciliation; it does not silently rewrite history or duplicate finance effects.

For `prefer_no_duplicate`, `OUTCOME_UNKNOWN` waits for late DLR/reconciliation and does
not resubmit automatically. OTP `prefer_delivery` may create at most one fallback
attempt after eight seconds with no provider ID and no DLR. All attempts remain linked;
multiple deliveries still capture/charge once.

## Submit attempt

An attempt represents one provider submission side effect. A retry creates a new
attempt ID; it does not erase or recycle the previous attempt.

| From | To | Required guard/effect |
|---|---|---|
| new | `CREATED` | Message is dispatch-ready; route/quote/request hash/epoch persisted |
| `CREATED` | `SUBMITTING` | Current primary epoch verified immediately before I/O |
| `CREATED` | `FENCED` | Epoch/site role is stale; zero provider bytes sent |
| `SUBMITTING` | `ACCEPTED_BY_PROVIDER` | Authoritative response with provider message ID |
| `SUBMITTING` | `PERMANENT_FAILURE` | Definite non-acceptance and canonical permanent error |
| `SUBMITTING` | `RETRYABLE_FAILURE` | Definite non-acceptance and canonical temporary error |
| `SUBMITTING` | `OUTCOME_UNKNOWN` | Timeout/bind loss after acceptance is possible |
| `ACCEPTED_BY_PROVIDER` | `DELIVERED` | Matched terminal DLR |
| `ACCEPTED_BY_PROVIDER` | `UNDELIVERED` | Matched terminal DLR |
| `ACCEPTED_BY_PROVIDER` | `EXPIRED` | Matched terminal DLR |
| `ACCEPTED_BY_PROVIDER` | `REJECTED` | Matched terminal DLR |
| `ACCEPTED_BY_PROVIDER` | `DLR_TIMEOUT` | 24-hour deadline elapsed |
| `OUTCOME_UNKNOWN` | `ACCEPTED_BY_PROVIDER` | Late response/reconciliation proves acceptance |
| `OUTCOME_UNKNOWN` | any terminal DLR state above | DLR itself proves provider processing |
| `OUTCOME_UNKNOWN` | `RECONCILED_NOT_ACCEPTED` | Provider evidence proves no acceptance |
| `OUTCOME_UNKNOWN` | `MANUAL_REVIEW` | Automated evidence remains ambiguous after deadline |

Attempt terminal states are immutable. Duplicate/late reports append attempt events
with their raw evidence hash and normalized meaning. They never manufacture another
attempt. `provider_cost` records each real accepted attempt independently from the
single customer charge.

## Campaign

| From | To | Required guard/effect |
|---|---|---|
| new | `DRAFT` | Tenant and creator recorded |
| `DRAFT` | `REVIEW_PENDING` | Template/version, header, brand, recipient source, schedule, class, and budget preview complete |
| `REVIEW_PENDING` | `APPROVED` | Required policy/manual review passes against recorded versions |
| `REVIEW_PENDING` | `CHANGES_REQUESTED` | Reviewer reason and audit record required |
| `CHANGES_REQUESTED` | `DRAFT` | Creator starts a new editable version |
| `APPROVED` | `SCHEDULED` | Valid e-sign authorization, active tenant/header, send window, and start time exist |
| `APPROVED` | `EXPANDING` | Immediate send requested and all guards pass |
| `SCHEDULED` | `EXPANDING` | Scheduler owns current epoch and start window opens |
| `EXPANDING` | `RUNNING` | Immutable template and recipient snapshots committed; required hold strategy succeeds |
| `EXPANDING` | `FAILED` | Snapshot/hold cannot complete atomically; no partial dispatch |
| `RUNNING` | `PAUSE_REQUESTED` | Authorized operator/user command persisted |
| `PAUSE_REQUESTED` | `PAUSED` | No new jobs dispatched; in-flight attempts remain governed by message states |
| `PAUSED` | `RUNNING` | Resume revalidates tenant, e-sign, header, consent lag, schedule window, quote/budget policy |
| `RUNNING` or `PAUSED` or `SCHEDULED` | `CANCEL_REQUESTED` | Authorized cancel persisted; queued messages marked for cancellation |
| `CANCEL_REQUESTED` | `CANCELLED` | All non-submitted work terminal; unused holds released |
| `RUNNING` | `COMPLETING` | Expansion exhausted and no dispatchable recipient remains |
| `COMPLETING` | `COMPLETED` | Message totals reconcile with immutable recipient snapshot and finance projections |
| nonterminal | `SUSPENDED` | Tenant/legal/abuse emergency control; dispatch stops immediately |
| `SUSPENDED` | prior resumable state | Dual approval where required and complete hard-gate revalidation |

`CANCELLED`, `COMPLETED`, and `FAILED` are terminal. After `EXPANDING` begins, recipient
and template/version snapshots are immutable. A new RET can still revoke a queued
recipient at dispatch. Aggregate totals are projections and must reconcile to messages,
not serve as their source of truth.

## Onboarding application and tenant activation

| From | To | Required guard/effect |
|---|---|---|
| new | `DRAFT` | Applicant identity and synthetic/real environment classification recorded |
| `DRAFT` | `DOCUMENTS_PENDING` | Required KEP/KYC/document checklist generated |
| `DOCUMENTS_PENDING` | `READY_TO_SUBMIT` | Required files are private, hashed, MIME-checked, malware-cleared, and purpose-linked |
| `READY_TO_SUBMIT` | `SUBMITTED` | Applicant declaration, policy versions, and idempotent KEP job committed |
| `SUBMITTED` | `KEP_PENDING` | KEP delivery/receipt is required and outstanding |
| `KEP_PENDING` | `KYC_REVIEW` | Valid KEP evidence received and deduplicated |
| `SUBMITTED` | `KYC_REVIEW` | KEP step is already satisfied by approved evidence |
| `KYC_REVIEW` | `CONTRACT_PENDING` | Company, authority, risk, and manual checks approved |
| `KYC_REVIEW` | `CHANGES_REQUESTED` | Missing/invalid evidence with reason and secure re-upload path |
| `CHANGES_REQUESTED` | `DOCUMENTS_PENDING` | Applicant resumes with new immutable document versions |
| `CONTRACT_PENDING` | `APPROVED` | Required contract/DPA signatures, signer authority, TSA/OCSP evidence, and validity pass |
| any preterminal | `REJECTED` | Authorized reviewer, reason, policy version, and audit evidence required |
| any preterminal applicant-owned | `WITHDRAWN` | Applicant command; retention/legal hold policy still applies |
| eligible stale state | `EXPIRED` | Versioned inactivity/evidence-expiry policy fires |

`APPROVED`, `REJECTED`, `WITHDRAWN`, and `EXPIRED` are application-terminal. Approval
does not directly make the tenant active. Tenant activation is a separate guarded
transition `PENDING -> ACTIVE` requiring approved application, active contract,
approved jurisdiction profile, at least one verified owner with MFA, compliance review,
and no unresolved go-live gate for the requested capability. Suspension is
`ACTIVE -> SUSPENDED`; reactivation requires reasoned approval and revalidation.

KEP unavailability leaves work in `KEP_PENDING`; it never fabricates approval. Real PII
onboarding remains disabled until the KVKK gate in the legal register is approved.

## Wallet and holds

Wallet lifecycle is independent from balance. Balance is derived from balanced ledger
postings; `wallet_balances` is only a checked projection.

| From | To | Required guard/effect |
|---|---|---|
| new | `PROVISIONING` | Tenant/currency ledger accounts created in one transaction |
| `PROVISIONING` | `ACTIVE` | Accounts reconcile at zero and tenant finance policy exists |
| `ACTIVE` | `SUSPENDED` | Risk/legal/admin reason recorded; new holds blocked |
| `SUSPENDED` | `ACTIVE` | Authorized release and reconciliation pass |
| `ACTIVE` or `SUSPENDED` | `CLOSING` | No new holds; refund/settlement/reconciliation workflow starts |
| `CLOSING` | `CLOSED` | No open hold, balance disposition approved, ledger reconciles |

`CLOSED` is terminal. It is never reopened; a new wallet/account set is created by an
explicit finance workflow.

Hold states:

| From | To | Required guard/effect |
|---|---|---|
| new | `RESERVED` | Wallet active; exact available decimal balance covers amount; unique business reference |
| `RESERVED` | `CAPTURED` | Delivery/business capture condition met; balanced ledger transaction created once |
| `RESERVED` | `PARTIALLY_CAPTURED` | Campaign parent hold captures a positive amount not exceeding reserved amount |
| `PARTIALLY_CAPTURED` | `PARTIALLY_CAPTURED` | Additional unique child capture; cumulative capture cannot exceed reserve |
| `PARTIALLY_CAPTURED` | `CAPTURED` | Cumulative capture equals reserve |
| `RESERVED` or `PARTIALLY_CAPTURED` | `RELEASED` | Final failure/cancel/revoke closes unused amount; captured postings remain immutable |
| `RESERVED` | `EXPIRED` | No in-flight/unknown attempt and hold deadline elapsed |

Hold creation/release is not itself ledger revenue. Delivery capture creates balanced
postings. A message uses at most one open hold; each capture/release business identity
is unique. An `OUTCOME_UNKNOWN` attempt prevents expiry until reconciliation policy
authorizes release.

## Invoice

| From | To | Required guard/effect |
|---|---|---|
| new | `DRAFT` | Immutable source transaction range, tenant legal identity, and currency selected |
| `DRAFT` | `VALIDATING` | Totals recomputed from ledger/price/tax rule references |
| `VALIDATING` | `ISSUANCE_BLOCKED` | Tax method, provider, tenant legal data, or external approval gate is absent |
| `VALIDATING` | `READY_TO_ISSUE` | Reconciliation exact; dated approved tax rule and real-provider gate present |
| `ISSUANCE_BLOCKED` | `VALIDATING` | Missing external decision/evidence is approved; no direct issue shortcut |
| `READY_TO_ISSUE` | `ISSUING` | Idempotent provider request and current primary epoch persisted |
| `ISSUING` | `ISSUED` | Provider gives authoritative document ID/hash; immutable document archived |
| `ISSUING` | `OUTCOME_UNKNOWN` | Timeout after possible issue; no second issue request until reconciliation |
| `ISSUING` | `ISSUE_FAILED` | Definite rejection/non-issue with canonical reason |
| `OUTCOME_UNKNOWN` | `ISSUED` | Reconciliation proves issue and document identity |
| `OUTCOME_UNKNOWN` | `ISSUE_FAILED` | Reconciliation proves no issue |
| `ISSUE_FAILED` | `READY_TO_ISSUE` | Corrected retry creates a new provider-attempt identity; invoice source snapshot unchanged |
| `ISSUED` | `DELIVERY_PENDING` | Customer delivery job created |
| `DELIVERY_PENDING` | `DELIVERED` | Delivery evidence recorded |
| `ISSUED` or `DELIVERY_PENDING` or `DELIVERED` | `CANCEL_PENDING` | Legally allowed cancellation requested with approval/evidence |
| `CANCEL_PENDING` | `CANCELLED` | Provider/legal cancellation confirmed; original remains immutable |
| `DRAFT` or `ISSUANCE_BLOCKED` | `VOIDED` | Authorized abandon before legal issue; reason required |

`CANCELLED` and `VOIDED` are terminal. An issued fiscal document is never edited or
deleted; later financial correction uses a separately numbered credit/refund document
and balanced ledger transaction. FakeInvoice output remains `ISSUANCE_BLOCKED` or a
clearly non-fiscal test path and can never satisfy production go-live evidence.

## Required invariant tests

- Every undeclared edge fails without changing version, event, outbox, audit, or money.
- Cross-tenant aggregate IDs fail indistinguishably and create no side effect.
- Duplicate command/event/DLR/callback produces one semantic transition and finance effect.
- Worker crash between domain commit and offset acknowledgement replays safely.
- Redis loss does not alter transitions or idempotency.
- RET racing dispatch is serialized; if RET wins, provider bytes are zero.
- Cancellation racing submit never marks a possibly submitted attempt as unsent.
- A stale `deployment_epoch` prevents provider, webhook, scheduler, payment, and invoice side effects.
- Ledger debit equals credit for every capture/refund/adjustment and no float enters the path.
- Terminal late evidence is preserved and reconciled rather than silently discarded or rewritten.
