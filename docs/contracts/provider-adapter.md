# Provider adapter contract

The normative operation/type manifest is
`contracts/providers/provider-adapter-v1.yaml`. It defines one port shared by
`MockProvider`, `TelnyxRest`, `TelnyxSmpp`, and `GenericSmpp`.

## Boundary

The adapter translates transport and provider-specific behavior. It may quote, submit,
observe health/capabilities, and normalize DLR/MO payloads. It may not:

- decide tenant authorization, IYS, content, header, or send-window policy,
- create a wallet hold, ledger entry, invoice, or campaign transition,
- write message state directly,
- select a second licensed provider deployment,
- expose a raw Telnyx/SMPP code to domain logic,
- read plaintext credentials from the database or config dump.

Credentials are Vault references. The gateway resolves the minimum credential in
memory, never logs it, and uses only allowlisted egress.

## Submission protocol

1. Routing produces an eligible immutable quote/capability snapshot.
2. Dispatch-time hard compliance is repeated.
3. The database persists the attempt in `CREATED` and then `SUBMITTING` before the
   external call.
4. The attempt carries the positive integer `deployment_epoch` persisted before it was
   queued. The gateway fetches a fresh, short-lived assertion from the independent
   HTTPS epoch authority at the last boundary before I/O and proves deployment, active
   site, epoch, freshness and activation stage all match. It never upgrades an old job
   to the newest epoch automatically.
5. The adapter submits using `attempt_id` as provider idempotency key where available.
6. The result becomes `ACCEPTED_BY_PROVIDER`, `RETRY_PENDING`, `FAILED`, or
   `OUTCOME_UNKNOWN` through the attempt state machine.

An SMPP connection loss before `submit_sm_resp` is `OUTCOME_UNKNOWN`, not a failure.
For `prefer_no_duplicate`, wait for late DLR/reconciliation and do not automatically
resubmit. For OTP `prefer_delivery`, a single fallback attempt is allowed only under
the documented timeout and no-DLR conditions. Multiple delivered attempts charge the
customer once; provider cost records every real attempt.
## Outcome reconciliation extension

`OutcomeQuerier` is an optional, side-effect-free extension; base adapters are not
required to advertise it. Every lookup is bound to the persisted deployment, tenant,
message, attempt, provider, and request hash. An identity mismatch is invalid input,
never authoritative absence. The extension cannot call or replay `Submit`, resolve
message payloads, create another attempt, apply a DLR, or mutate message, billing, or
compliance state.

Only an authoritative `not_found` result after the provider's lookup-visibility
horizon can permit creation of a new durable attempt outside the adapter.
`inconclusive` defers and `manual` never authorizes automatic retry. A generic
404, absent DLR, timeout, unsupported query facility, process-local cache miss, or
partial multipart evidence is not authoritative absence. Generic SMPP deployments
without an authoritative operator/CDR lookup must return `inconclusive` or `manual`.


## Canonical normalization

Provider callback ingress has two exact internal paths, documented in
`contracts/openapi/provider-callbacks-v1.yaml`. Tenant/provider identity comes from
deployment-bound authentication, never request JSON. The generic HMAC profile signs
`unix_timestamp + "." + callback_kind + "." + raw_body`; its secret is resolved for
that verification and zeroed without caching. Explicit local/CI fixtures may use the
fixture key and synthetic tenant header; production rejects that authenticator.

Normalized DLR application is one tenant-scoped transaction: stable provider-event
dedupe, unique attempt match, legal terminal message transition, exact funded-hold
capture/release through existing billing RPCs, canonical outbox, and subscribed
`webhook.pending`. Unknown status is quarantined; unmatched IDs enter reconciliation;
stale DLRs are retained without rewriting a newer terminal state. A repeated event ID
with different canonical bytes is a conflict, never an idempotent success.

Normalized MO/RET persistence stores only source token plus encrypted source/body
references, then creates canonical inbound outbox, webhook delivery, and tenant SMPP
delivery eligibility atomically. SMPP `deliver_sm` resolves plaintext only at the
bounded connection edge and zeroes resolved/PDU buffers. MO routing currently requires
an exact tenant credential whose previously submitted source address matches the
inbound short code; absence is retained for later reconciliation rather than delivered
to an arbitrary bind.

Provider-specific submit errors map to exactly one canonical provider error from the
manifest. Unknown codes map to `UNKNOWN_PROVIDER_ERROR`, retain an encrypted evidence
reference, increment a mapping-gap metric, and trigger review. Unknown is never mapped
optimistically to delivered or a safe retry.

Message IDs preserve raw and normalized forms. The normalizer covers leading zeros,
decimal/hex conversion, case, width, and provider/date scoping. A DLR matches a unique
provider connection and attempt; ambiguous matches enter reconciliation rather than
updating the first record found.

## Health, throttle, and capabilities

Health is sampled independently from send success and carries observation time,
latency, available TPS, and circuit state. Stale health is `unknown`, not healthy.
Capabilities are versioned snapshots used by quoting; route changes do not rewrite
already accepted message history.

SMPP window and throttle use AIMD within configured hard bounds. `TEMPORARY_THROTTLED`
honors provider delay where safe. Authentication failures open the circuit and alert;
they are never retried in a tight loop.

## Required contract cases

Every adapter executes the same suite, with transport-specific fixtures where needed:

| ID | Case | Expected invariant |
|---|---|---|
| PAD-01 | Quote GSM-7 single/multipart | Encoding, suffix, segments, decimal amount deterministic |
| PAD-02 | Quote Turkish NLI boundary | Route capability changes capacity exactly as declared |
| PAD-03 | Quote UCS-2 boundary | Multipart count deterministic |
| PAD-04 | Successful submit | Stable raw/normalized ID and accepted timestamp |
| PAD-05 | Permanent rejection | Exact canonical error, no blind retry |
| PAD-06 | Throttle/queue full | Retryable classification and bounded delay |
| PAD-07 | Connection lost before response | `unknown`, reconciliation, duplicate policy enforced |
| PAD-08 | Decimal submit ID and hexadecimal DLR | One correct attempt match |
| PAD-09 | Duplicate/late DLR | Idempotent final state and single customer charge |
| PAD-10 | No DLR timeout | Final release policy after configured 24-hour timeout |
| PAD-11 | MO/RET | Encrypted payload reference and normalized action |
| PAD-12 | Stale deployment epoch | No external request occurs |
| PAD-13 | Credential absent/expired | Circuit/health failure without secret exposure |
| PAD-14 | Malformed provider payload | Quarantine/evidence and no fabricated success |
| PAD-15 | Cancellation/restart | Persisted attempt can reconcile without duplicate side effect |
Adapters that implement `OutcomeQuerier` also execute this extension suite:

| ID | Case | Expected invariant |
|---|---|---|
| OQ-01 | Submit response lost after provider commit | Authoritative accepted; original submit count remains exactly one |
| OQ-02 | Provider proves no external effect | Authoritative not-found only after visibility horizon; retry is a new durable attempt outside the adapter |
| OQ-03 | Unsupported/eventually consistent lookup or missing DLR | Inconclusive with bounded retry; no retry authorization |
| OQ-04 | Terminal provider evidence | Authoritative delivery result with canonical terminal status and occurrence time |
| OQ-05 | Tenant/deployment/provider/message/request-hash mismatch | Typed invalid request; no accepted or not-found leakage |
| OQ-06 | Cancellation, restart, and concurrent repeated queries | Stable semantics and zero submit side effects |
| OQ-07 | Authentication, timeout, or malformed provider response | Typed error or inconclusive; never fabricated accepted/not-found |
| OQ-08 | Invalid conditional result fields | Fail-closed durable deferral; no resolution |


`MockProvider` supports every listed deterministic scenario and is the default for
local and CI. Production config validation rejects it.
