# Phase 5 finance traceability

| Requirement | Database evidence | Go evidence | Acceptance |
| --- | --- | --- | --- |
| T18 all-or-selected policy | `billing.wallet_reserve` is one atomic full-amount RPC | `internal/ledger` reserve semantics | `040_phase5_finance_integrity.sql`; policy in `finance-invariants.md` |
| T29 no negative available balance | wallet-first row lock, balance check, atomic held update | ledger memory concurrency/property tests | `phase5-wallet-concurrency.sh`: 100 independent sessions, exactly 10 of 100 one-unit reservations against 10 units |
| Double-entry and rounding | deferred balanced-posting trigger; bigint checks | `ledger.ValidateTransaction`; integer quote/tax code | SQL unbalanced/XOR/currency attacks; billing race/fuzz tests |
| Append-only and correction | immutable triggers; `billing.ledger_reverse` | PostgreSQL repository `Reverse` only calls bounded RPC | SQL owner/admin update/delete and reversal projection assertions |
| Payment/refund replay | payment/attempt/refund unique business references and bounded RPCs | existing `FakePayment` plus billing orchestrator unknown state | SQL success/unknown/retry/double-refund assertions; billing race tests |
| Invoice/tax immutability | issued-document trigger, line/tax/object/hash checks | external tax decision port; exact half-up | SQL issue/replay/tamper assertions; billing tax tests |
| T47 price determinism | immutable approved list/rule/quote snapshots | `BuildQuote` hashes all mutable inputs | SQL V1/V2 price change test and `TestT47QuoteSnapshotIsDeterministicAcrossPriceChange` |
| T48 provider discrepancy | immutable imports/CDRs and manual settlement differences | reconciliation ingest port has no ledger mutation dependency | SQL CDR replay/difference test and `TestT48SegmentDifferenceRequiresManualReviewAndReplayIsStable` |
| T30 tenant isolation | deployment+tenant composite FKs and FORCE RLS on all Phase 5 tables | scope-bound PostgreSQL repository and tenant-bound fakes | SQL cross-tenant FK/RLS attacks; adapter scope tests |
| T31 least privilege | only bounded finance RPC EXECUTE grants; no direct table grants | production adapter queries RPC constants only | SQL privilege catalog assertions; PostgreSQL adapter query-contract tests |
| Reporting projection safety | tenant-scoped immutable snapshot/receipt/export tables and FORCE RLS | durable report worker, bounded HTTP ClickHouse adapter with hash/count receipt replay, explicit unit-test fake, bounded CSV/XLSX/PDF/Parquet, S3 artifact | `047_reporting_archive_workers.sql`; ClickHouse HTTP/report/archive race tests; rendered Compose topology tests; digest-pinned, network-disabled DuckDB Parquet schema/row/Unicode/empty-result read |
| Evidence archive | tenant-serialized lease, 30-minute SLA, server-recomputed hash chain and atomic outbox | last-moment epoch guard, KMS/WORM ports, local Object-Lock fixture | `047_reporting_archive_workers.sql`; archive KMS/epoch/WORM attack tests |

## Verification commands

Run from the repository root with the pinned images already present:

```bash
make test-rls
make test-parquet-compat
docker run --rm --network none --user 1000:1000 -e GOCACHE=/tmp/go-build \
  -v "$PWD:/workspace:ro" -w /workspace golang:1.26.7-bookworm \
  go test -mod=vendor -race -count=1 \
  ./internal/billing ./internal/ledger/postgres ./internal/reconciliation ./internal/reporting
```

`make test-rls` runs PostgreSQL 17 in a disposable, network-isolated container,
applies the ordered migrations, runs `040_phase5_finance_integrity.sql`, and then
runs the real 100-session T29 harness.

`make test-parquet-compat` first generates deterministic non-empty and empty
fixtures with the repository renderer, then mounts only those fixtures read-only
into the digest-pinned DuckDB `1.5.5` CLI with networking disabled. The gate
checks the exact UTF-8 string schema, two ordered rows including Turkish Unicode,
and a zero-row `_empty` schema. The renderer contract has required string fields;
it does not claim SQL `NULL` round-trip semantics.

## Deliberately open integration gates

- Real payment and invoice adapters require credentials and provider acceptance.
- Production VAT/OIV decisions require current professional approval evidence.
- The stock report composition now builds the bounded ClickHouse HTTP adapter
  from `CLICKHOUSE_DSN`, but production-target TLS/credentials and operational
  acceptance remain deployment work. Encrypted report artifact/token, KMS
  manifest sealer and S3 Object-Lock credential ports remain external
  integrations; the stock command fails closed outside local/CI until the
  remaining ports are supplied through `BuilderWithProductionPorts`.
- The three-year archive value is an existing technical floor, not a new legal
  retention approval; jurisdiction-specific retention still needs recorded approval.
