# Contributing to SMSForge

Thank you for your interest in contributing to **SMSForge**! Whether you are fixing a bug, adding an SMPP/HTTP provider adapter, improving documentation, or translating the console, your contributions are welcome.

## Development Workflow

1. Fork the repository and create a topic branch from `main`.
2. Keep changes small, reviewable, and reversible.
3. Update OpenAPI/AsyncAPI contracts (`contracts/`) and regenerated bindings (`scripts/generate-contract-index.py`) in the same PR as API or event changes.
4. Add schema changes as forward-only SQL migrations in `supabase/migrations/` paired with negative/attack tests in `supabase/tests/`. Never hand-edit applied migrations.
5. Every tenant-scoped table must enforce `FORCE ROW LEVEL SECURITY`, same-tenant foreign keys, proper indexes, and an explicit retention/deletion policy.
6. Never use floating point arithmetic for monetary amounts; PostgreSQL double-entry ledger tables are the sole financial source of truth.
7. Never weaken, skip, or silence a security or RLS test to make CI pass.
8. If you update Go vendored dependencies (`go mod vendor`), run `scripts/apply-vendor-patches.sh` so the Redpanda codec-none framing patch remains applied and verified.

## Local Verification Commands

Run the checks relevant to your change before opening a pull request:

```bash
# Leak & static checks
bash scripts/oss-leak-check.sh
make lint

# OpenAPI / AsyncAPI contract validation
make test-contract

# Backend Go vet, race tests, and SMS encoding golden vectors
go vet ./...
go test -race ./...
make test-golden

# Frontend typecheck, unit tests, and production build
pnpm --filter @sms-platform/web typecheck
pnpm --filter @sms-platform/web test
pnpm --filter @sms-platform/web build

# PostgreSQL 17 migrations, 170+ FORCE-RLS attack tests, and GoTrue Auth E2E
bash scripts/test-rls.sh
RLS_AUTH_E2E=only bash scripts/test-rls.sh

# Headless Chromium browser E2E
make test-e2e
```

## Commit Style

Use [Conventional Commits](https://www.conventionalcommits.org/):

- `feat:` new feature or adapter
- `fix:` bug fix
- `docs:` documentation updates
- `test:` adding or hardening tests
- `refactor:` code structure change with no behavior change
- `chore:` tooling, CI, or dependency maintenance

## Licensing

By contributing to SMSForge, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE).
