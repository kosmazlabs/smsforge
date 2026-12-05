# SMSForge

**Self-hosted, multi-tenant Bulk SMS & SMPP v3.4 gateway built in Go, React, and PostgreSQL.**

[![CI](https://github.com/kosmazlabs/smsforge/actions/workflows/ci.yml/badge.svg)](https://github.com/kosmazlabs/smsforge/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](go.mod)
[![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)](apps/web/package.json)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-17_FORCE_RLS-4169E1?logo=postgresql&logoColor=white)](supabase/migrations)

SMSForge is an open-source messaging core engineered with fail-closed security and accounting invariants for SaaS teams, telecom aggregators, and self-hosters who want full ownership of their SMS infrastructure without legacy gateway pain, silent double-charges, or bolt-on tenant isolation.

> **Release status (`v1.0.0`):** Local Quickstart boots with a built-in mock carrier simulator (`REAL_SEND_ENABLED=false`, zero external spend). Deploying to live carrier traffic requires configuring an upstream provider (e.g., Telnyx REST or SMPP v3.4), TLS, external secret management (Vault/KMS), and your own operational readiness checks — see [Production Readiness Checklist](docs/guides/release-handover-checklist.md).

---

## Why SMSForge?

Most open-source SMS gateways were built 15–20 years ago as single-tenant relays without database-enforced tenant boundaries, double-entry ledgers, or modern web consoles. SMSForge combines SMPP/HTTP dispatch with strict financial and security invariants out of the box:

| Capability | SMSForge | Legacy Gateways (Kannel / Jasmin / PlaySMS) |
|---|---|---|
| **Multi-tenant isolation** | **PostgreSQL 17 `FORCE ROW LEVEL SECURITY`** on 170+ application tables, verified by 80+ SQL attack tests | Application-level filters or separate instances |
| **Financial accuracy** | **Double-entry integer minor-unit ledger** (reserve → capture / refund), zero floats | Mutable balance counters or external billing |
| **Duplicate protection** | **Idempotency keys + ambiguous-submit reconciliation** (never blindly retries uncertain carrier timeouts) | Basic retry loops that risk duplicate SMS charges |
| **Protocols** | **REST OpenAPI 3.1 + SMPP v3.4 server & client + HMAC-signed webhooks** | SMPP / HTTP without unified typed contracts |
| **Bulk campaigns** | **Templates, lists/segments, deterministic server-side snapshots, scheduled dispatch** | Manual scripts or separate add-ons |
| **Security & Auth** | **GoTrue ES256 JWT + mandatory TOTP MFA + HttpOnly BFF cookies** (zero `localStorage` tokens) | Basic auth / PHP sessions |
| **Web Console & i18n** | **React 19 TypeScript console** — English default with live **EN \| TR** toggle | Legacy PHP / CLI-only |
| **Regional compliance** | **Global `INTL` default** + pluggable jurisdiction profiles (including optional `TR` / IYS / KEP / e-sign) | Hardcoded or absent |

---

## Architecture

```mermaid
flowchart LR
    subgraph Clients
        WEB["Web Console (React 19 · EN/TR)"]
        REST["REST API Clients"]
        SMPP_C["SMPP v3.4 ESME Clients"]
    end

    EDGE["Caddy Edge Proxy (:8080)"]

    subgraph Core["Go Services (cmd/*)"]
        CTRL["control-api<br/>Auth/BFF · Tenants · Campaigns · Billing"]
        MSG["message-api<br/>Transactional Send · Preview · DLR/MO"]
        SMPP_S["smpp-server (:2775)<br/>SMPP v3.4 Bind & Submit"]
        PIPE["pipeline-worker<br/>Compliance · Quote · Routing · Billing · Scheduler"]
        GW["provider-gateway<br/>Mock / HTTP / SMPP Upstream Dispatch"]
    end

    subgraph Data["Data & Messaging Backbone"]
        PG[("PostgreSQL 17<br/>170+ FORCE-RLS Tables<br/>Double-Entry Ledger")]
        RP[("Redpanda (Kafka)<br/>Durable Stage & DLQ Topics")]
        RD[("Redis 8<br/>Rate Limits & Locks")]
        AUTH["GoTrue Auth (ES256 + TOTP MFA)"]
    end

    WEB --> EDGE
    REST --> EDGE
    EDGE --> CTRL
    EDGE --> MSG
    EDGE --> AUTH
    SMPP_C --> SMPP_S

    CTRL --> PG
    MSG --> PG
    SMPP_S --> PG
    MSG --> RP
    SMPP_S --> RP
    PIPE <--> RP
    PIPE --> PG
    PIPE --> RD
    GW <--> RP
    GW --> PG
```

### Core Services

| Binary (`cmd/*`) | Responsibility |
|---|---|
| `control-api` | GoTrue BFF session exchange, MFA verification, tenant/onboarding management, sender IDs, contacts/lists/imports, templates, segments, campaigns, wallet/ledger, webhooks, API keys, and platform ops |
| `message-api` | Transactional SMS ingestion (`POST /v1/messages`), GSM-7/UCS-2 segment preview (`POST /v1/messages/preview`), delivery status lookup, and inbound callbacks |
| `pipeline-worker` | Asynchronous stage processor: compliance gate (`compliance.dispatch_decisions`), pricing/quoting, route selection, ledger hold/capture/refund, campaign snapshot expansion & scheduler |
| `provider-gateway` | Upstream carrier/aggregator dispatch (local mock, Telnyx REST with multi-tenant `messaging_profile_id` routing, or SMPP v3.4 client), ambiguous-submit protection, DLR ingestion, and inbound MO routing |
| `smpp-server` | Native SMPP v3.4 server (`:2775`) supporting `bind_transceiver`, `enquire_link`, `submit_sm`, and `deliver_sm` DLR push |
| `integration-gateway` | Outbound integration adapter boundary for regional compliance/payment/invoice connectors |
| `smsforge-cli` | Audited one-time administrative CLI (`bootstrap-admin`) for creating the initial platform owner safely without hardcoded credentials |

---

## Quickstart (3 Steps)

> **Prerequisites:** Docker Engine with Compose v2 (`docker compose`) and `openssl`.

### 1. Clone and boot the local Quickstart stack

```bash
git clone https://github.com/kosmazlabs/smsforge.git
cd smsforge
./scripts/quickstart.sh up
```

All local service images in `docker-compose.yml` use `pull_policy: build` and `localhost/smsforge/*` tags so Compose always builds directly from your checkout and never pulls untrusted third-party images.

`quickstart.sh` automatically:
- Generates a gitignored, mode-`0600` `.env` file with fresh cryptographically random secrets and an ES256 JWK keypair (respects custom `HTTP_PORT` and `SMPP_PORT` if set before running).
- Builds and starts PostgreSQL 17, Redis 8, Redpanda, GoTrue Auth, Caddy, the React Web Console, and all core Go services (`control-api`, `message-api`, `pipeline-worker`, `provider-gateway` in local mock mode, `smpp-server`).
- Applies all **68 forward SQL migrations**, provisions least-privilege runtime DB roles, and seeds an idempotent `INTL` demo tenant (`demo-tenant`) with a `$100.00` USD double-entry wallet, demo brand (`SMSForge Demo Brand`), service account (`demo-api-sender`), and approved sender ID (`DEMO`).

### 2. Bootstrap your first platform admin (one-time, audited)

```bash
docker compose run --rm smsforge-cli bootstrap-admin \
  --email admin@example.com \
  --generate-password
```

`bootstrap-admin` generates a strong one-time password (printed once on `stderr`), creates the initial platform owner (and attaches it as `tenant_owner` of the local Quickstart `demo-tenant`) with `password_change_required=true`, writes a redacted `auth.admin_bootstrapped` audit event, and refuses to run a second time (`already_bootstrapped`).

### 3. Issue a local API key & send your first mock SMS

1. Open the **Web Console** at <http://localhost:8080> (or your custom `HTTP_PORT`; switch live between **EN | TR** in the top bar) and sign in with `admin@example.com` and the generated password.
2. Issue a reveal-once Quickstart API key (`smsk_v1_...`) scoped to the seeded **`demo-api-sender`** service account (for local Quickstart testing; `--send` is strictly restricted to `APP_ENV=local`):
   ```bash
   API_KEY="$(docker compose --progress quiet run --rm --no-deps -T smsforge-cli create-api-key --send)"
   ```
   *(Read-only keys with `tenant.read` + `message.read` can also be created directly in the Web Console under **Developers → API Keys**.)*
3. Send a segment preview or transactional SMS using the `X-API-Key` header and seeded demo UUIDs:
   - **Demo Brand UUID:** `80000000-0000-4000-8000-000000000001`
   - **Approved `DEMO` Header UUID:** `81000000-0000-4000-8000-000000000001`
   - **API Base URL:** `http://localhost:8080/v1`
   - **SMPP v3.4 Endpoint:** `localhost:2775`

Stop or cleanly wipe the local stack at any time:

```bash
./scripts/quickstart.sh down    # Stop containers (preserves volumes)
./scripts/quickstart.sh reset   # Remove containers, volumes, and local .env
```

---

## API Examples

### Preview GSM-7 / UCS-2 encoding and segment count

```bash
curl -sS -X POST http://localhost:8080/v1/messages/preview \
  -H "X-API-Key: $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "brand_id": "80000000-0000-4000-8000-000000000001",
    "header_id": "81000000-0000-4000-8000-000000000001",
    "message_class": "transactional",
    "body": "Your SMSForge verification code is 482910.",
    "recipients": [
      { "msisdn": "+15550100100" }
    ]
  }'
```

### Send a transactional SMS with idempotency

```bash
curl -sS -X POST http://localhost:8080/v1/messages \
  -H "X-API-Key: $API_KEY" \
  -H "Idempotency-Key: <UNIQUE_REQUEST_KEY>" \
  -H "Content-Type: application/json" \
  -d '{
    "brand_id": "80000000-0000-4000-8000-000000000001",
    "header_id": "81000000-0000-4000-8000-000000000001",
    "message_class": "transactional",
    "body": "Order #84920 has shipped and arrives tomorrow.",
    "duplicate_policy": "prefer_no_duplicate",
    "recipients": [
      { "msisdn": "+15550100100" }
    ]
  }'
```

### Create a scheduled bulk campaign (using Console BFF session or user JWT)

```bash
curl -sS -X POST http://localhost:8080/v1/campaigns \
  -H "Authorization: Bearer $USER_JWT" \
  -H "Idempotency-Key: <UNIQUE_CAMPAIGN_KEY>" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Product Launch Announcement",
    "brand_id": "80000000-0000-4000-8000-000000000001",
    "header_id": "81000000-0000-4000-8000-000000000001",
    "template_version_id": "<APPROVED_TEMPLATE_VERSION_UUID>",
    "audience_type": "list",
    "list_id": "<LIST_UUID>",
    "scheduled_at": "2026-06-01T14:00:00Z"
  }'
```

Full OpenAPI 3.1, AsyncAPI 3.0, and signed webhook contracts live in [`contracts/`](contracts/).

---

## Security & Verification

SMSForge is engineered fail-closed from the database layer up:

- **170+ `FORCE ROW LEVEL SECURITY` tables** across `platform`, `iam`, `contacts`, `compliance`, `messaging`, `campaign`, `billing`, `reporting`, `objectstore`, `media`, and `audit` schemas.
- **Per-service least-privilege database roles:** `svc_control_api`, `svc_ingest`, `svc_compliance`, `svc_billing`, `svc_routing`, `svc_scheduler`, `svc_dlr`, `svc_archive`, `svc_audit_writer`, and `svc_standby_readiness` each hold only the exact grants and `SECURITY DEFINER` RPCs they require.
- **Zero browser token storage:** Auth tokens never touch `localStorage` or `sessionStorage`; browser sessions use rotating `HttpOnly` BFF cookies paired with CSRF tokens.
- **No floating-point billing:** Every balance, reservation, charge, tax, and refund uses exact `int64` minor units in a double-entry PostgreSQL ledger.
- **No blind duplicate submits:** Provider timeouts enter an explicit reconciliation state rather than blindly re-sending paid traffic.

Run the verification suites locally (see `Makefile` for all targets):

```bash
make leak-check      # Zero-leak hygiene & secret-file guard
make lint            # Structured lint, branding guard, compose & CI contract tests
make test-contract   # OpenAPI, AsyncAPI, and webhook contract validator
make test-unit       # Go race tests + Web Console typecheck, Vitest & Vite build
make test-golden     # Locked GSM-7 / Turkish single-shift / UCS-2 golden vectors
make test-rls        # 68 migrations, N-1 upgrade, and 80+ PostgreSQL FORCE-RLS attack tests
make test-auth-real  # Real GoTrue + PostgreSQL 17 + Go Auth BFF/MFA lifecycle E2E
make test-e2e        # Headless Chromium login, MFA, BFF rotation & role-matrix E2E
```

---

## Documentation & Roadmap

- **[Roadmap](ROADMAP.md)** — What is shipped in v1.0, what is coming in v1.1 (drip/recurrence, A/B testing, blind-index encrypted segments, standalone OTP store, upstream provider packs), and v2.0 (open-source Voice/IVR & WebRTC).
- **[Architecture & Design Docs](docs/)** — Database schema dictionary, state machines, threat model, financial invariants, and compliance profiles.
- **[Enterprise Compose](deploy/compose/README.md) & [Kubernetes Helm Chart](deploy/helm/sms-platform/README.md)** — Full observability/ClickHouse/MinIO Compose topology and Kubernetes deployment guide.
- **[Contributing](CONTRIBUTING.md)** — Local development workflow, migration rules, and PR checklist.
- **[Maintainers](MAINTAINERS.md)** — Created and maintained by **Cem Kosmaz** (`@cemk74`) at [Kosmaz Labs](https://kosmazlabs.com).
- **[Security Policy](SECURITY.md)** — How to report vulnerabilities privately via GitHub Security Advisories.

---

## License

SMSForge is licensed under the **[Apache License 2.0](LICENSE)** — Copyright 2026 Cem Kosmaz / [Kosmaz Labs](https://kosmazlabs.com).
