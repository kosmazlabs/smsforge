# Finance reconciliation runbook

## Purpose and authority

Use this runbook when provider payment, invoice, SMS CDR, or settlement facts do
not match immutable platform snapshots. The on-call operator may contain and
classify a difference. Only the designated finance approver may authorize a
reversal, refund completion, or adjustment. Neither role may edit ledger, quote,
invoice, provider-cost, or CDR rows directly.

Record the incident/case ID as the request reason and retain the actor, request
ID, provider evidence hash, timestamps, and every decision. Use the `svc_billing`
bounded RPC surface for finance decisions and `svc_archive` only for export job
claim/completion. Browser, `service_role`, owner, and migration identities are not
runtime remediation paths.

## Detection and containment

1. Confirm the alert identifies deployment, tenant, provider, settlement period,
   import/run ID, and count/value deltas. Do not copy raw card data or credentials
   into the case.
2. If payment state is unknown, stop automatic success/refund progression for the
   affected provider token and use provider lookup. Do not retry a capture as a
   new payment.
3. If a CDR settlement has differences, leave the run in `review_required` and
   pause only the affected automated settlement finalization. Message delivery
   facts and ledger history remain readable and immutable.
4. Hash and store provider files through the approved object/evidence path. Import
   the same provider record ID with the same content hash; a changed duplicate is
   a separate incident, not an overwrite.

## Classification

Compare each provider fact against the attempt, external message ID, price quote,
currency, segment count, provider-cost snapshot, payment attempt, and invoice
provider event. Classify it as one of:

- matched: no financial mutation;
- segment, amount, currency, or external-message mismatch: manual review;
- provider timeout/unknown: lookup reconciliation until a terminal provider fact;
- duplicate with a different hash: integrity incident and manual review;
- missing platform/provider record: incomplete evidence and manual review.

For T48, two CDR facts for the same attempt with different segment counts remain
a discrepancy even if their monetary totals happen to match.

## Resolution

1. Attach the provider response/file hash and the immutable platform snapshots to
   the approval case.
2. The finance approver selects no-change, provider dispute, refund, reversal, or
   append-only adjustment and records the business reason.
3. For a correction, call the bounded reversal/adjustment RPC with a new
   idempotent business reference. Verify the returned transaction balances and
   references the original. Never issue UPDATE or DELETE against finance tables.
4. For a payment timeout, reconcile the original provider session. Mark success
   only through the explicit reconcile path; wallet funding and provider terminal
   state must commit together.
5. For an invoice mismatch, preserve the issued document. Generate a legally
   appropriate follow-up/correction document through the certified provider flow;
   do not replace the stored object/hash.
6. Mark each settlement difference resolved with approver identity, decision
   reason, evidence reference, and any compensating transaction/document ID.

## Verification and closure

- Recalculate settlement counts and minor-unit totals from PostgreSQL truth.
- Confirm every affected ledger transaction still balances and all original rows
  retain their hashes, actor, time, and reason.
- Confirm wallet available balances are nonnegative and holds reconcile to active
  reservations.
- Confirm ClickHouse/report exports can be rebuilt using the same tenant-scoped
  insert IDs; analytics are supporting evidence, not settlement authority.
- Close the run only when all differences are matched or explicitly resolved and
  approval evidence is attached. Retain the incident timeline and export object
  hash according to the finance evidence policy.

## Escalation conditions

Escalate immediately for raw PAN exposure, cross-tenant data, an unbalanced
transaction, mutation of an immutable row, unexplained duplicate hashes, negative
available balance, missing tax approval, or provider totals that cannot be tied to
immutable attempts. Keep automatic settlement contained until integrity and
tenant scope are proven.
