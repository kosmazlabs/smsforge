# Fake integration adapter contract suite

Fake adapters are deterministic production-code implementations used only in `local`,
`ci`, and explicitly isolated test environments. They exercise the same application
ports as real adapters. Production readiness fails if any fake is selected.

## Common requirements

Each fake accepts a scenario ID and deterministic clock/ID source, records a
PII-minimized call trace, and supports success, validation rejection, timeout,
transient failure, permanent failure, duplicate callback, late callback, and malformed
response fixtures where the real protocol permits them.

Contract tests run the same behavioral assertions against fake and real-adapter test
harnesses. Fixtures contain synthetic identities only. No fake bypasses tenant,
permission, compliance, ledger, state-machine, epoch, idempotency, or audit logic.

| Port | Fake | Required deterministic cases |
|---|---|---|
| ProviderAdapter | MockProvider | All `PAD-01` through `PAD-15` in `provider-adapter.md` |
| ConsentAdapter | FakeIYS | ONAY, RET, cache miss, timeout, stale cursor, duplicate change, RET-over-ONAY |
| KepAdapter | FakeKEP | inbox/outbox success, duplicate provider ID+hash, delayed receipt, outage, malformed attachment |
| SignatureAdapter | FakeESign | valid/expired/revoked signature, signer mismatch, TSA/OCSP unavailable, replayed challenge |
| PaymentAdapter | FakePayment | 3DS success/failure, timeout before result, duplicate callback, refund, amount/currency mismatch |
| InvoiceAdapter | FakeInvoice | draft, issue, duplicate callback, provider rejection, cancellation, document hash mismatch |
| RegistryAdapter | FakeRegistry | company match/mismatch, unavailable, stale record, malformed response |
| Customer endpoint | FakeWebhookReceiver | signature accept/reject, timestamp replay, 2xx/410/429/5xx, timeout, duplicate event |

## Stable scenario protocol

Scenario selection is test configuration, not arbitrary production request input. A
fake call record contains:

```text
scenario_id, adapter_call_id, tenant_id, aggregate_id, request_hash,
called_at, completed_at, outcome, canonical_error, callback_count
```

It must not contain a full MSISDN, message body, OTP, TCKN, KEP content, document bytes,
card data, or secret. Test assertions use tokens and hashes.

Each side-effecting operation accepts a durable idempotency identity. Repeating the
same identity and request hash returns the first semantic result. Reusing it with a
different request hash returns a typed conflict. Timeouts can occur before or after the
fake commits its external effect so reconciliation paths are exercised.

For the local/CI ProviderAdapter `immediate_delivered` scenario, provider dispatch
may synchronously bridge one deterministic delivery before broker ACK. The DB
request scope preserves the dispatch correlation ID. Its 4096-entry process-local
FIFO replay cache rejects conflicts and fails closed after a miss, eviction or
restart; it is not production persistence or live-provider DLR evidence.

## ConsentAdapter cases

- A commercial cache miss followed by FakeIYS timeout produces fail-closed
  `iys_unavailable`/`BLOCKED_IYS_UNAVAILABLE` and no dispatch.
- OTP and valid transactional traffic do not require IYS but continue through every
  other hard gate.
- RET immediately wins locally, cancels nonterminal campaign work, schedules IYS
  synchronization, emits `consent.changed`, and remains idempotent on replay.
- Pull lag over ten minutes blocks commercial dispatch in tests.

## KEP and signature cases

KEP unavailability holds new onboarding/header work without disrupting an already
authorized message path. Duplicate KEP content is deduplicated by provider ID and
content hash. Attachments remain quarantined until MIME, size, and malware checks pass.

Signature tests bind challenge, principal, tenant, purpose, payload hash, and expiry.
A password session alone cannot send in the TR profile. Verification evidence is
immutable; neither fake nor real adapter can manufacture an active authorization by
updating a mutable session flag.

## Finance cases

Payment and invoice fakes never convert a draft into a real legal document. Amounts
and currency are exact decimal values. Duplicate callbacks do not create a second
ledger transaction, payment, refund, or invoice. An ambiguous payment outcome enters
reconciliation. FakeInvoice labels all output as non-fiscal test/draft material.

Until the tax method and provider acceptance gates in the decision register are
approved, the real invoice adapter cannot be enabled and the invoice state machine
cannot cross `ISSUANCE_BLOCKED`.

## Exit evidence

The contract job records adapter name/version, scenario, fixture hash, test binary
digest, start/end time, and result. The release evidence package includes all fake
tests plus live-provider certification evidence when credentials become available.
