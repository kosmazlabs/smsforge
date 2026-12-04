## Summary

Describe the user-visible or operational change.

## Contracts & Database

- [ ] OpenAPI / AsyncAPI contracts and generated bindings updated (or confirmed unaffected).
- [ ] Migrations, `FORCE ROW LEVEL SECURITY`, same-tenant foreign keys, and indexes reviewed.
- [ ] No floating-point math introduced for monetary values.

## Verification

- [ ] `bash scripts/oss-leak-check.sh`
- [ ] `make lint` and `make test-contract`
- [ ] Relevant Go (`go test -race`), Web (`pnpm test`), PostgreSQL RLS (`bash scripts/test-rls.sh`), or E2E checks

## Safety

- [ ] No secrets, personal data, or hardcoded credentials.
- [ ] No blind retry of an ambiguous provider submit side effect.
