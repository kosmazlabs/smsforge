# User, Developer & Operations Guides

This directory contains practical guides for installing, operating, administering, and integrating with SMSForge:

- **[Local Install & Validation](local-install-and-validation.md)** — Lightweight Quickstart (`./scripts/quickstart.sh`), Enterprise Compose profiles, verification commands, and local vs. production boundaries.
- **[Developer API Quickstart](developer-api-quickstart.md)** — Issuing API keys, calling `/v1/messages/preview`, `/v1/messages`, `/v1/campaigns`, SMPP v3.4 binds, and verifying signed webhooks.
- **[Tenant Admin Guide](customer-admin-guide.md)** — Managing brands, sender headers, contacts/lists/segments, templates, bulk campaigns, double-entry wallets, and compliance consents in the Web Console.
- **[Platform Operations Guide](platform-operations-guide.md)** — Multi-tenant administration, upstream carrier configuration (Telnyx REST multi-tenant profiles & SMPP), kill switches, monitoring, backups, and DR promotion.
- **[Production Readiness Checklist](release-handover-checklist.md)** — Security, TLS, secrets, database, carrier canary, and observability checks before live production traffic.

## Key Security Principles

- Browser sessions never store tokens in `localStorage` or `sessionStorage`; the Web Console authenticates via rotating `HttpOnly` BFF cookies paired with CSRF tokens.
- Every application table enforces PostgreSQL 17 `FORCE ROW LEVEL SECURITY` across dedicated least-privilege runtime roles.
- Local Quickstart runs with `PROVIDER_MODE=mock` and `REAL_SEND_ENABLED=false` so no real SMS traffic or carrier billing occurs locally.
