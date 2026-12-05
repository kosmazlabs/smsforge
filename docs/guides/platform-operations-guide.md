# Platform Operations Guide

This guide covers platform-wide operations, multi-tenant carrier routing, incident controls, and disaster recovery for self-hosted SMSForge deployments.

## 1. Topology & Safety Model

- SMSForge operates as a **single writable primary** with an optional fenced **warm standby** (never active-active).
- Every runtime service connects to PostgreSQL 17 with its own dedicated least-privilege role (`svc_control_api`, `svc_ingest`, `svc_compliance`, `svc_billing`, `svc_routing`, `svc_scheduler`, `svc_dlr`, `svc_archive`, `svc_audit_writer`, `svc_standby_readiness`) under `FORCE ROW LEVEL SECURITY`.
- Never reuse local Quickstart secrets, mock provider settings, or plaintext SMPP configuration in production.

## 2. Upstream Carrier Configuration (`provider-gateway`)

| Mode | Multi-Tenancy Model | Notes |
|---|---|---|
| `mock` | Local Quickstart / CI only | Simulates delivery receipts locally (`REAL_SEND_ENABLED=false`). |
| `telnyx_rest` | Multi-tenant via `PROVIDER_TELNYX_TENANT_PROFILES` | Map `<messaging_profile_uuid>=<tenant_uuid>,...` 1-to-1. Outbound submits select the tenant's profile; inbound Ed25519-signed DLR & MO callbacks resolve the tenant exclusively from the signed `messaging_profile_id` and fail closed (`401`) on unknown profiles. |
| `telnyx_smpp` / `generic_smpp` | Single-tenant per gateway instance | Each instance binds to `PROVIDER_CALLBACK_TENANT_ID` and rejects outbound submits from any other tenant fail-closed (`NO_ROUTE`) so DLRs and MOs can never be misrouted. |

Secrets are always projected via Vault/KMS files under `PROVIDER_SECRET_DIRECTORY`, never passed as environment variables.

## 3. Incident Controls & Kill Switches

- **Global / Provider Kill Switches:** Set `GLOBAL_KILL_SWITCH=true` or `PROVIDER_KILL_SWITCH=true` to halt outbound carrier dispatch immediately without losing accepted outbox records.
- **Ambiguous Submits:** Carrier timeouts enter `AMBIGUOUS` reconciliation rather than blindly retrying; monitor reconciliation lag before re-enabling traffic.

## 4. Backups, Restore & DR

- Run checksummed backups and verify isolated restores (`make backup-local`, `make restore-verify` locally; managed PITR + encrypted off-site snapshots in production).
- Follow [Production Deployment Runbook](../runbooks/phase-8-production-deployment.md), [DR Promotion Runbook](../runbooks/phase-8-dr-promotion.md), and [Production Readiness Checklist](release-handover-checklist.md) for staged rollout and failover procedures.
