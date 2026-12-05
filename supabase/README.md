# Database Migrations, Roles & FORCE-RLS Verification

This directory contains SMSForge's PostgreSQL 17 schema migrations, reference/local seed files, and automated Row-Level Security (RLS) attack test suites.

## Layout

- [`migrations/`](migrations/) — **68 forward-only SQL migrations** defining schemas (`platform`, `iam`, `contacts`, `compliance`, `messaging`, `campaign`, `billing`, `reporting`, `objectstore`, `media`, `audit`), tables, constraints, triggers, `SECURITY DEFINER` RPCs, and `FORCE ROW LEVEL SECURITY` policies.
- [`seeds/`](seeds/) — Reference roles/permissions (`000_reference.sql`, `220_phase5_system_role_permissions.sql`) and synthetic local development fixtures (`100`–`500`). Never apply local dev seeds to production databases.
- [`tests/`](tests/) — Automated SQL attack, concurrency, upgrade (`N-1 -> N`), and privilege-escalation test suites verifying tenant isolation across **170+ `FORCE ROW LEVEL SECURITY` application tables**.

## Least-Privilege Role Architecture

Every runtime service connects through a dedicated login inheriting only one `NOLOGIN` / `NOINHERIT` service group role with `NOBYPASSRLS`:

| Service Group Role | Responsibility |
|---|---|
| `svc_control_api` | Control-plane API (auth/BFF, tenancy, onboarding, campaigns, billing views, console ops) |
| `svc_ingest` | High-throughput message acceptance (`message-api`, `smpp-server`) |
| `svc_compliance` | Compliance gate decisions, sender headers, suppression & consent checks |
| `svc_billing` | Double-entry wallet reservations, captures, refunds, and pricing snapshots |
| `svc_routing` | Outbox relay, route selection, provider dispatch, and webhook delivery |
| `svc_scheduler` | Scheduled campaign snapshot expansion and dispatch windows |
| `svc_dlr` | Delivery receipt and inbound MO ingestion |
| `svc_archive` | Reporting projections and evidence archiving |
| `svc_audit_writer` | Append-only audit event recording |
| `svc_standby_readiness` | Read-only warm-standby migration/checksum readiness probe (`platform.runtime_integrity()`) |

## Verification

Run the complete PostgreSQL 17 migration, upgrade, and FORCE-RLS attack suite locally:

```bash
make test-rls        # Fresh 68-migration apply, N-1 upgrade, and 80+ SQL attack suites
make test-auth-real  # Real GoTrue + PostgreSQL 17 + Go Auth BFF/MFA lifecycle E2E
```

Regenerate the migration-backed ERD and database dictionary after adding a migration:

```bash
make generate-db-docs
```
