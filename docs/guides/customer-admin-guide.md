# Tenant Admin Guide

This guide summarizes tenant-level workflows available in the SMSForge Web Console (`http://localhost:8080`, English default with live **EN | TR** toggle).

## 1. First Sign-In & Security

1. Sign in with your email and initial password (in Quickstart, the account created by `smsforge-cli bootstrap-admin` holds both `platform_owner` and `tenant_owner` roles on `demo-tenant`).
2. Complete the mandatory password renewal and TOTP MFA enrollment when prompted.
3. All console API calls authenticate via rotating `HttpOnly` BFF cookies paired with CSRF protection; access tokens are never stored in browser storage.

## 2. Brands & Sender Headers

- **Brands** represent commercial entities under a tenant (`platform.brands`).
- **Sender Headers** (`compliance.sender_headers`) follow an audited approval workflow (`draft` → `submitted` → `under_review` → `approved` / `rejected`). Unapproved or suspended headers fail closed on both REST and SMPP submission.

## 3. Contacts, Lists, Segments & Suppression

- Upload CSV/XLSX contact lists through quarantined imports (`contacts.import_jobs`).
- Build reusable recipient lists and filterable segments.
- Manage opt-outs (`STOP`/`RET`) and jurisdiction consent records (`/consents`, `/inbound`). Inbound opt-out keywords automatically block future commercial sends.

## 4. Templates & Bulk Campaigns

- Create versioned GSM-7 / Turkish single-shift / UCS-2 message templates and submit them for review.
- Schedule bulk campaigns against a list or segment; SMSForge materializes a deterministic server-side audience snapshot before dispatch so concurrent list edits cannot cause duplicate or skipped recipients.

## 5. Double-Entry Wallet & Billing

- Every tenant wallet uses integer minor units (`int64`) backed by append-only double-entry `billing.ledger_transactions` and `billing.ledger_postings`.
- Outbound submits reserve funds before dispatch and either capture on delivery/acceptance or refund automatically on permanent rejection.

## 6. Developers & Webhooks

- Manage service accounts, scoped read-only API keys (`tenant.read`, `message.read`), and HMAC-signed delivery/inbound webhook subscriptions under **Developers**.
- For production cutover criteria, see [Production Readiness Checklist](release-handover-checklist.md).
