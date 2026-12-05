# Enterprise Docker Compose Stack

This directory holds the full local/staging Docker Compose topology (`deploy/compose/compose.yaml`) including optional infrastructure services beyond the lightweight root Quickstart stack (`../../docker-compose.yml`):

- **Data & Messaging:** PostgreSQL 17 (`supabase/postgres`), GoTrue Auth, Redis 8, Redpanda (Kafka), ClickHouse, MinIO (S3-compatible object store), and ClamAV attachment scanning.
- **Observability profile:** Prometheus, Grafana, Loki, Tempo, Alertmanager, and OpenTelemetry Collector.
- **Core SMSForge services:** `control-api`, `message-api`, `pipeline-worker` (outbox, compliance, quote, billing, routing, webhook, archive, report, scheduler), `provider-gateway`, `smpp-server`, `integration-gateway`, and `web`.

> **Just trying SMSForge locally?** Use the lightweight root Quickstart instead:
> ```bash
> ./scripts/quickstart.sh up
> ```

## Profiles

The Enterprise Compose stack uses Compose profiles to control which services start:

| Profile | Description |
|---|---|
| `core` | Core SMSForge services + PostgreSQL 17 + GoTrue + Redis + Redpanda + MinIO + ClickHouse + Caddy |
| `dev` | `core` plus local developer helpers (Mailpit, Supabase Studio) |
| `test` | Deterministic test profile for local integration and smoke verification |
| `observability` | `dev` plus Prometheus, Grafana, Loki, Tempo, Alertmanager, and OTel Collector |
| `offline` | Air-gapped verification profile (`pull_policy: never` with pre-loaded images) |

## Usage

```bash
# Generate local ephemeral config/secrets into deploy/compose/.local (gitignored)
make prepare-local

# Boot the selected Enterprise Compose profile (default: dev)
make bootstrap

# View logs or stop without deleting volumes
make logs SERVICE=control-api
make down

# Cleanly wipe local volumes (guarded)
make reset-local CONFIRM=local-only
```

## Security & Secret Boundaries

- Local ephemeral secrets are generated under `deploy/compose/.local/` (mode `0600`, gitignored) and must **never** be committed or reused in production.
- Every backend service runs with its own least-privilege PostgreSQL role (`svc_control_api`, `svc_ingest`, `svc_compliance`, `svc_billing`, `svc_routing`, `svc_scheduler`, `svc_dlr`, `svc_archive`, `svc_audit_writer`), read-only root filesystem, and `cap_drop: [ALL]`.
- `provider-gateway` defaults to `PROVIDER_MODE=mock` and `REAL_SEND_ENABLED=false` locally so no external carrier requests or charges occur.
- For production multi-tenant Telnyx REST deployments, configure `PROVIDER_TELNYX_TENANT_PROFILES` (`<profile_uuid>=<tenant_uuid>,...`) so outbound messages and Ed25519-signed DLR/MO callbacks bind strictly 1-to-1 per tenant.

## Validation

```bash
make lint             # Validates rendered compose profiles, schemas, and scripts
make test-rls         # Runs all 68 PostgreSQL migrations + FORCE-RLS attack suites
make test-auth-real   # Verifies real GoTrue + PostgreSQL 17 + BFF/MFA lifecycle
```
