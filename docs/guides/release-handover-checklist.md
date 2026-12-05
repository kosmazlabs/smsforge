# Self-Hosted Production Readiness Checklist

Before routing real carrier traffic or billing customers on a self-hosted SMSForge deployment, verify every operational, security, and compliance boundary below. Local Quickstart defaults (`PROVIDER_MODE=mock`, `REAL_SEND_ENABLED=false`, plaintext local fixtures) are **never** safe for production.

## 1. Secrets, Identity & TLS

- [ ] Replace all local `.env` values with secrets managed by Vault, KMS, or Kubernetes External Secrets.
- [ ] Configure TLS 1.2+ on the public ingress (Web Console & REST API) and on `smpp-server` (`SMPP_ALLOW_PLAINTEXT=false`).
- [ ] Run `smsforge-cli bootstrap-admin --generate-password` once, change the initial password on first sign-in, and enroll TOTP MFA for all platform owners.
- [ ] Verify `GOTRUE_DISABLE_SIGNUP=true` and `CORS_ALLOWED_ORIGINS` matches only your production console origin.

## 2. Database & Multi-Tenant Isolation

- [ ] Run PostgreSQL 17 with TLS (`sslmode=verify-full`), automated encrypted backups, and tested point-in-time restore.
- [ ] Apply all 68 migrations (`supabase/migrations/`) and provision per-service least-privilege roles (`svc_control_api`, `svc_ingest`, `svc_compliance`, `svc_billing`, `svc_routing`, `svc_scheduler`, `svc_dlr`, `svc_archive`, `svc_audit_writer`).
- [ ] Confirm `make test-rls` passes on the exact release commit before deployment.

## 3. Upstream Provider & Multi-Tenant Callbacks

- [ ] Configure an upstream carrier in `provider-gateway` (`telnyx_rest`, `telnyx_smpp`, or `generic_smpp`) with `EGRESS_ALLOWED_HOSTS` restricted to your carrier endpoints.
- [ ] For multi-tenant Telnyx REST deployments, map each tenant's dedicated Messaging Profile via `PROVIDER_TELNYX_TENANT_PROFILES=<profile_uuid>=<tenant_uuid>,...` so outbound submits and Ed25519-signed DLR/MO callbacks isolate strictly per tenant.
- [ ] Test a canary send, delivery receipt (DLR), and inbound opt-out (`STOP`/`RET`) end-to-end before lifting `GLOBAL_KILL_SWITCH` and `PROVIDER_KILL_SWITCH`.

## 4. Regional Compliance & Billing

- [ ] Set `JURISDICTION_PROFILE=INTL` (global default) or `TR` (if operating under Turkish IYS/BTK/KEP/e-sign requirements with real external connectors configured).
- [ ] Configure tenant pricing tables and verify double-entry wallet reserve → capture / refund behavior on both delivered and permanently rejected test sends.

## 5. Observability, Backups & DR

- [ ] Export OpenTelemetry traces/metrics and configure alerts for outbox lag, DLQ depth, ambiguous-submit reconciliation backlog, and provider error rates.
- [ ] Verify database backup and restore into an isolated PostgreSQL 17 instance (`make restore-verify`).
- [ ] Document incident response, kill-switch activation, and secret rotation runbooks (`docs/runbooks/`).

## 8. Operator Sign-Off & Verification Log {#8-eğitim-ve-temiz-kullanıcı-doğrulama-kaydı}

Record your organization's pre-launch checks before going live:

| Check | Owner | Date | Status |
|---|---|---|---|
| Clean `make test-all` on release tag | | | Pending |
| Secrets & TLS verified (no local fixtures) | | | Pending |
| Provider canary + DLR + opt-out verified | | | Pending |
| Backup & restore drill verified | | | Pending |
| Monitoring & alerting live | | | Pending |
