# Local Install & Validation

This guide covers booting SMSForge locally with Docker Compose and running the automated verification suites.

## 1. Prerequisites

- Docker Engine with Compose v2 (`docker compose`)
- `openssl`
- Optional for local CLI development: `make`, `python3` (`python3-jsonschema`, `python3-yaml`)

## 2. Lightweight Local Quickstart (Recommended)

```bash
./scripts/quickstart.sh up
```

All local service images in `docker-compose.yml` use `pull_policy: build` and `localhost/smsforge/*` tags, so Compose builds directly from your checkout without pulling application images from Docker Hub.

`quickstart.sh` generates an ephemeral mode-`0600` `.env` file (gitignored), applies all **68 forward SQL migrations**, provisions least-privilege runtime roles, and seeds the local `INTL` demo tenant (`demo-tenant`) with:
- Demo Brand (`80000000-0000-4000-8000-000000000001`)
- Approved `DEMO` Sender Header (`81000000-0000-4000-8000-000000000001`)
- Service Account `demo-api-sender` (`50000000-0000-4000-8000-00000000000a`)
- `$100.00` USD prepaid wallet with balanced double-entry ledger postings

Custom ports are supported automatically via `HTTP_PORT` and `SMPP_PORT` (for example, `HTTP_PORT=8089 ./scripts/quickstart.sh up`); Caddy dynamically serves `/runtime-config.json` matching your configured port.

### Create the initial admin & local API key

```bash
docker compose run --rm smsforge-cli bootstrap-admin \
  --email admin@example.com \
  --generate-password

API_KEY="$(docker compose --progress quiet run --rm --no-deps -T smsforge-cli create-api-key --send)"
```

`bootstrap-admin` creates the initial `platform_owner` and attaches it as `tenant_owner` of `demo-tenant`, writing an audited `auth.admin_bootstrapped` event.

### Stop or reset

```bash
./scripts/quickstart.sh down    # Stop containers while preserving volumes
./scripts/quickstart.sh reset   # Remove containers, volumes, and local .env
```

## 3. Enterprise Compose Stack

For ClickHouse, MinIO, ClamAV, Prometheus, Grafana, Loki, Tempo, and OpenTelemetry Collector, see [Enterprise Docker Compose](../../deploy/compose/README.md).

## 4. Verification Suites

```bash
make leak-check      # Zero-leak hygiene & secret-file guard
make lint            # Structured lint, branding guard, compose & CI contract tests
make test-contract   # OpenAPI 3.1, AsyncAPI 3.0, and webhook schema validation
make test-unit       # Go race tests + Web Console typecheck, Vitest & Vite build
make test-golden     # GSM-7, Turkish single-shift, and UCS-2 golden vectors
make test-rls        # 68 migrations, N-1 upgrade, and 80+ FORCE-RLS attack suites
make test-auth-real  # Real GoTrue + PostgreSQL 17 + BFF/MFA E2E
make test-e2e        # Headless Chromium login, MFA, BFF rotation & role matrix
```

For production Kubernetes deployment, offline bundle preparation, and DR promotion, see [Production Deployment Runbook](../runbooks/phase-8-production-deployment.md), [Offline Install Runbook](../runbooks/phase-8-offline-install.md), and [Production Readiness Checklist](release-handover-checklist.md).
