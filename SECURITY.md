# Security Policy

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues or pull requests.

Instead, report vulnerabilities confidentially using **GitHub Private Vulnerability Reporting**:

- Open a private advisory at: <https://github.com/kosmazlabs/smsforge/security/advisories/new>

Include as much detail as possible:
- Affected component, endpoint, migration, or service (`control-api`, `message-api`, `pipeline-worker`, `provider-gateway`, `smpp-server`, `apps/web`, or SQL/RLS policies)
- Reproduction steps or proof of concept
- Expected vs. observed security boundary behavior
- Impact assessment (tenant isolation, authentication, billing/ledger, secret exposure, etc.)

## Response Targets

- **Initial acknowledgment:** within 72 hours
- **Triage and severity assessment:** within 7 days
- **Coordinated disclosure:** once a fix and regression test are released

## Security Architecture Highlights

SMSForge enforces defense-in-depth by design:
- **PostgreSQL `FORCE ROW LEVEL SECURITY`** on every application table (170+ tables), verified by automated SQL attack suites in CI.
- **Least-privilege per-service database roles** (`svc_auth`, `svc_ingest`, `svc_compliance`, `svc_billing`, `svc_dispatch`, `svc_campaign`, `svc_reporting`, `svc_audit`) with RPC-only boundaries where required.
- **HttpOnly BFF session cookies + CSRF tokens + MFA (TOTP)** with zero browser `localStorage`/`sessionStorage` token storage.
- **Idempotency & ambiguous-submit protection** so transient provider timeouts never trigger blind duplicate SMS charges or duplicate dispatches.
- **Fail-closed production defaults:** local mock/fixture adapters are explicitly rejected when running in production mode.
