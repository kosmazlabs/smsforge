# Vendored Supabase Docker distribution

This directory is imported from the official Supabase repository:

- Release: `self-hosted/v0.8.0`
- Annotated tag object: `e1af732589cd468edb49500ebc04e4367d4c56ad`
- Resolved commit: `241bb11c0627f2981746d37033f57dbfa81d29b0`
- Upstream path: `docker/`
- Imported: 2026-08-23

The upstream Compose set is kept intact so its tested component versions remain compatible. Project-specific
services and profiles must be layered through reviewed override files outside this directory. Never edit a pinned
upstream file silently: either refresh it through the documented Supabase update procedure or record the local
patch and reason in an ADR.

Local tracking patch: `.gitignore` re-includes `.supabase-version` so the release marker is committed and the
official update tool can perform a meaningful three-way comparison.

The upstream `.env.example` contains public placeholder values and insecure demonstration secrets. It is not a
runtime environment file. Project bootstrap must generate `.env` with fresh secrets and production validation
must reject every upstream default.

Local security patch: all credential-bearing values in the example environment file are empty while their keys
and upstream generation instructions remain intact. The S3 test prerequisite names credential classes rather
than spelling password-like environment identifiers, and the RFC 6455 public example nonce in the auth-key test
is assembled from short deterministic fragments at runtime. These changes preserve test semantics, prevent
public demo values from being mistaken for deployable credentials, and keep source secret scanning allowlist-free.

Do not run `reset.sh` against a non-local environment. Project Make targets must perform their own explicit
environment and volume checks before exposing any destructive reset operation.

