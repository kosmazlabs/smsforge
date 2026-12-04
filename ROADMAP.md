# SMSForge Roadmap

SMSForge is built to be the most reliable, security-first, self-hosted Bulk SMS & SMPP platform in open source.

## v1.0 (Shipped)

- **Core Transactional SMS & SMPP v3.4 Server/Client:** GSM-7 & UCS-2 encoding, multipart UDH segmentation, SMPP `bind_transceiver`/`submit_sm`/`deliver_sm`, delivery receipts (DLR), inbound MO messages, and provider reconciliation without blind duplicate retries.
- **Multi-Tenant Security & Isolation:** 170+ PostgreSQL tables protected with `FORCE ROW LEVEL SECURITY`, per-service least-privilege database roles, GoTrue ES256 authentication with mandatory TOTP MFA, HttpOnly BFF cookies + CSRF protection, and one-time audited admin CLI (`smsforge-cli bootstrap-admin`).
- **Contacts, Onboarding & Global Compliance:** Contacts, custom fields, lists, CSV imports, sender ID approval workflow, suppression/opt-out ledger, global `INTL` jurisdiction default, and optional regional compliance profiles (`TR` / IYS / KEP / e-sign).
- **Bulk Campaigns (Core):** Reusable templates with approval workflow, static lists and dynamic segments, deterministic server-side audience snapshots, immediate and scheduled campaign execution, and pause/resume/cancel controls.
- **Double-Entry Billing & Ledger:** Integer minor-unit wallet, ledger reservations/captures/refunds, provider cost tracking, and CSV/XLSX/PDF/Parquet reporting foundations.
- **Developer Center & Console:** OpenAPI 3.1 + AsyncAPI contracts, scoped API keys, HMAC-signed outbound webhooks, sandbox preview, and full React 19 Web Console in **English (default)** with live **Turkish (`EN | TR`)** switching.
- **3-Command Docker Compose Quickstart:** Self-contained local stack with generated random secrets, automatic migrations, demo seed, and simulated provider gateway.

## v1.1 (Planned)

- **Advanced Campaign Automation:** Multi-step drip sequences, recurring schedules (RRULE/cron), timezone-aware quiet-hour throttling, and A/B content variants with conversion reporting.
- **Encrypted Custom-Field Segmentation:** Blind-index HMAC search over encrypted contact attributes without decrypting PII at query time.
- **Standalone OTP Verification Engine:** First-class PostgreSQL-backed OTP issue/verify/rate-limit store and SDK helpers.
- **First-Class Upstream Provider Adapters:** Turnkey production HTTP & SMPP v3.4 adapters for popular global SMS aggregators and carrier binds, plus pluggable adapter SDK docs.
- **Observability Pack:** Ready-to-import Grafana dashboards and Prometheus alert rules for queue lag, DLR latency, SMPP bind health, and balance exhaustion.

## v2.0 (Planned)

- **Open-Source Voice, IVR & WebRTC Extensions:** Native integrations with open-source media servers (FreeSWITCH / Asterisk) for voice OTP, programmable IVR, call recording, and multi-channel messaging alongside SMS.
- **High-Availability Reference Architecture:** Automated warm-standby failover playbooks, multi-region Helm charts, and read-replica reporting offload.

---

Have a feature request or want to sponsor/build an adapter? Open an issue via [Feature Request](.github/ISSUE_TEMPLATE/feature_request.md)!
