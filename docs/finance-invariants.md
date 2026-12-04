# Finance invariants

This document is normative for Phase 5 finance code and schema. A caller may
add stricter validation, but may not weaken these rules.

## Monetary representation and source of truth

- PostgreSQL is the financial source of truth. Redis and ClickHouse are caches
  or rebuildable projections and never authorize a charge, refund, or payout.
- Every amount is a signed 64-bit integer in the currency's minor unit. The Go
  and SQL financial surfaces contain no floating-point amount. Currency is an
  explicit three-letter uppercase code on accounts, postings, holds, quotes,
  payments, refunds, invoice lines, provider costs, and CDR facts.
- A ledger posting has exactly one positive side: debit XOR credit. A transaction
  contains 2 through 32 postings, all in one currency, and the deferred commit
  check requires `sum(debit_minor) = sum(credit_minor)`.
- A business reference is idempotent within a tenant. Reuse with a different
  operation, wallet, amount, currency, or external reference is a conflict; it
  never becomes a second movement.

## Ledger immutability and corrections

`ledger_transactions` and `ledger_postings` are append-only. UPDATE and DELETE
are rejected for runtime, administrator, and owner paths. A correction calls
`billing.ledger_reverse`, which appends a balanced transaction with every debit
and credit swapped and records the original transaction ID. A reversal cannot
reverse another reversal. Wallet projections change in the same transaction as
the compensating entries; the original actor, request, reason, and time remain
unchanged.

The standard wallet creates these account types for one currency:

| Account | Normal finance use |
| --- | --- |
| `payment_clearing` | Debit when confirmed funds enter |
| `prepaid_liability` | Credit for customer balance; debit on message charge |
| `sms_revenue` | Credit on captured message charge |
| `refund` | Explicit refund/correction movement |
| `tax_payable` | Snapshotted invoice tax liability |
| `provider_cost` | Immutable provider cost recognition |
| `adjustment` | Approved compensating entries only |

## Wallet reservations and T18 policy

The production policy is **all-or-nothing per reservation**. The caller computes
the exact price snapshot and amount for one immutable recipient/message batch;
`wallet_reserve` either reserves that whole amount or returns insufficient funds.
It never silently shrinks a campaign or reserves a partial amount.

A product flow may offer an explicit “selected recipients” option before the RPC.
That option must create a new deterministic recipient snapshot and price quote;
the resulting selected batch is still reserved all-or-nothing. There is no
implicit fallback from “all recipients” to “some recipients.” This distinction is
the T18 decision.

Every monetary operation locks the wallet row first and then, if applicable, the
hold row. Available balance is `ledger_balance_minor - held_minor` and may never
be negative. Reserve increments held amount; capture atomically moves the whole
hold to charged and appends a balanced ledger transaction; release or expiry
removes the whole hold. Capture, release, and expiry are idempotent only for an
identical request. The 100-session T29 test is the concurrency acceptance gate.

## Prices and tax

Approved price-list versions, rules, capability snapshots, and quote hashes are
immutable. A campaign/message/package holds the quote ID and hash; later price
changes create a new quote and cannot change an existing charge (T47). Integer
multiplication is overflow-checked.

VAT and OIV rates are external professional decisions. Invoice calculation fails
closed unless one approved, effective decision supplies both rates, version,
ordering, external reference, and evidence hash. A zero rate is allowed only as
an explicit decision. Tax uses deterministic half-up integer rounding and the
issued invoice stores the full tax snapshot. Production activation requires the
organization's current tax/legal approval; the repository does not assert that a
particular statutory rate is correct.

## Payments, refunds, and invoices

- Only provider tokens and their hashes are persisted; raw PAN/card data is
  rejected and is outside system scope.
- Provider timeouts and ambiguous responses remain `unknown` and require lookup
  reconciliation. An unknown attempt cannot become successful from an ordinary
  retry. Provider success and the wallet top-up commit atomically and replay by
  the same idempotency reference.
- Refund requests are idempotent and aggregate outstanding/successful refunds
  may not exceed the captured payment. Provider completion must be reconciled
  before an append-only reversal/correction is posted.
- An issued invoice is immutable. It requires immutable line/tax snapshots, exact
  line totals, provider identifiers, an object-store UUID, and document SHA-256.
  No raw signed URL is stored.

## Provider reconciliation and reporting

Provider CDR imports are immutable and idempotent by provider record and content
hash. A difference in message ID, segments, amount, or currency creates a manual
review record. Reconciliation never edits a message attempt, quote, cost, or
ledger row. Any accepted correction is a separately authorized reversal or
adjustment with actor, request, reason, and evidence.

PostgreSQL owns projection definitions, checkpoints, insert receipts, schedules,
and export job state. A ClickHouse insert has a tenant-scoped insert ID and batch
hash; replay with different content is rejected. Export completion stores an
object UUID, content hash, and delivery-token hash, not a downloadable URL.

## Transactional events and external activation gaps

`internal/billing.AtomicCommitPort` is the transaction-side event boundary. Its
production adapter must write the business mutation and the single canonical
`messaging.outbox` row in one PostgreSQL transaction. Phase 5 deliberately does
not create another outbox. The database binding and runtime worker wiring remain
an integration gate until the messaging persistence owner supplies that adapter.

Real payment/invoice credentials, provider certification, the production
ClickHouse network client, and tax/legal sign-off are external activation gates.
Local and CI behavior is complete through environment-fenced fakes; a fake is
forbidden in production-primary and production-DR.
