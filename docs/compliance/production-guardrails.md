# Production configuration guardrails

This document defines the production validator contract implemented by
`internal/platform/config`. Static configuration is rejected before a listener is
opened, database integrity is checked before readiness, and request-time state is
checked immediately before an external side effect. Validation emits field-safe
reasons and never includes rejected values. Deployment admission, network and
credential controls remain independent barriers.

## Typed environment contract

| Group | Required production fields | Validation boundary |
|---|---|---|
| Identity | `APP_ENV`, `APP_VERSION`, UUID `DEPLOYMENT_ID`, `SITE_ID`, `SITE_ROLE`, `JURISDICTION_PROFILE` | startup |
| Public/Auth | HTTPS public/API/Supabase/JWKS URLs, exact CORS and redirect URIs, `COOKIE_SECURE`, exact cookie domain | startup |
| Data | verify-full `DATABASE_URL`, `rediss://` Redis, exact Redpanda brokers with `REDPANDA_TLS_ENABLED`, encrypted ClickHouse/S3, S3 region/buckets | startup |
| Encryption | `KMS_KEY_ID`, `ENVELOPE_ENCRYPTION_ENABLED` | startup plus KMS readiness |
| Integrations | real adapter modes and `*_CREDENTIAL_REF` values using bounded `vault://` or `kms://` URIs | startup; resolved only in the owning service |
| Egress/send | exact egress hosts, `REAL_SEND_ENABLED`, global/provider switches, optional exact E.164 canary destinations, epoch source | startup and request time |
| Limits | bounded upload, API and OTP limits | startup |
| Operations | telemetry and backup targets | startup plus dependency readiness |
| Release | matching running/expected OCI SHA-256 digest, expected 14-digit migration version, expected RLS checksum | startup and database readiness |

`Config.ValidateRuntimeIntegrity` receives the applied migration version and catalog
RLS checksum from the authoritative database. Merely repeating expected environment
values is not acceptable evidence. `Config.AllowsRealSend` consumes current epoch,
tenant, route, sender and e-sign/compliance facts; callers must obtain those facts from
server-side authoritative stores and must not trust request claims.

## Environment profiles

| Environment | Real external side effects | Data | Site rule |
|---|---|---|---|
| `local` | fake only | synthetic | no production identity |
| `ci` | fake only, deterministic | synthetic | isolated |
| `staging` | explicit test/canary allowlist only | synthetic/minimized approved | no production side effects by default |
| `production-primary` | only after every independent gate passes | production | current epoch required |
| `production-dr` | disabled during standby | replicated production | warm standby; stale/no epoch fails closed |
| `restore` | all egress disabled | restored production | short-lived, isolated, never promoted in place |

The same signed image runs everywhere. Source branches or hidden builds do not alter
guardrails.

## Startup fail-fast reasons

A production process is not ready, and exits when safe to do so, if any applies:

| ID | Invalid condition |
|---|---|
| PG-001 | Any fake/mock adapter selected |
| PG-002 | Placeholder/default/known-example JWT, DB, API, encryption, or adapter secret |
| PG-003 | Localhost, `.local`, example domain, or non-TLS public endpoint |
| PG-004 | Wildcard CORS, auth redirect, webhook egress, provider egress, or network policy |
| PG-005 | Missing/unknown `DEPLOYMENT_ID`, `SITE_ID`, `SITE_ROLE`, or jurisdiction profile |
| PG-006 | TR hard gate is disabled, optional, or configured fail open |
| PG-007 | RLS/migration/config schema checksum differs from signed release manifest |
| PG-008 | Image digest/version/migration set is unknown or uses `latest`/floating reference |
| PG-009 | Backup, telemetry, time synchronization, or critical evidence target absent |
| PG-010 | Secret appears directly where a Vault/KMS reference is required |
| PG-011 | App DB identity has superuser, table-owner, or forbidden bypass privilege |
| PG-012 | Management endpoint is configured on a public listener |
| PG-013 | Primary/standby epoch authority is unreachable, ambiguous, stale, or rolls backward |
| PG-014 | Restore environment has any external egress credential/network path enabled |
| PG-015 | Required object-lock/WORM capability or retention protection is absent |

Validation output contains IDs and safe metadata, never values. Failure is audit/logged
without printing connection strings or credentials.

## Real-send decision

`REAL_SEND_ENABLED=true` is necessary but never sufficient. Immediately before a
provider side effect all terms must be true:

```text
effective_real_send =
  environment == production-primary
  AND site_role == primary
  AND supplied_epoch == authoritative_current_epoch
  AND global_kill_switch == open
  AND site_kill_switch == open
  AND provider_adapter != fake
  AND provider_and_route_enabled_and_certified
  AND destination_matches_canary_policy_until_released
  AND tenant_active_and_not_suspended
  AND principal_authorized_and_not_revoked
  AND current_esign_authorization_valid
  AND jurisdiction_profile == TR
  AND header_approved_for_route
  AND current_dispatch_compliance_passed
  AND quote_and_hold_valid
  AND all_required_legal_gate_versions_approved
```

The same epoch/site pattern protects scheduler, customer webhook, payment, invoice, and
other irreversible external jobs. Each has additional domain gates; passing provider
send does not authorize payment/invoice.

Kill switches are deny semantics: `open` means allowed after all other checks, while
unknown/unreachable means stopped. No switch can disable TR compliance or tenant isolation.

## Legal gate binding

At minimum:

- TR real send depends on LEG-001/002/003 and the exact enabled provider/header gates.
- Commercial/informational send depends on LEG-005.
- Onboarding/header activation depends on LEG-004 and LEG-014.
- Each route depends on LEG-006/007/008; DR route additionally depends on LEG-009.
- Fiscal invoice depends on LEG-010/011/012.
- Real payment depends on LEG-013.
- Destructive retention depends on LEG-015.
- Sale packages/refunds depend on LEG-016.
- Go-live readiness depends on LEG-017/018/019 and every feature-specific gate.

An approval is usable only within `valid_from <= now < valid_until` when an end exists,
before `next_review_at`, for the exact affected policy version. Expired/unreadable/missing
evidence is not cached as approved.

## Required tests

- Property/table-driven test flips every boolean/unknown/expired input independently and
  proves the side effect stays zero.
- Production starts fail for every PG code without exposing a sentinel secret.
- Local/CI start only with fake adapters and cannot resolve production credentials.
- Warm standby and restore start successfully for read/verification roles but cannot
  send provider/webhook/scheduler/payment/invoice bytes.
- Epoch changes between job claim and I/O; stale worker is fenced at the last check.
- Global/site/route/tenant kill switches stop queued work and preserve reconciliation.
- An approved legal decision expires while a worker runs; the next side effect fails closed.
- DR promotion enables services in documented order and keeps finance/webhook/scheduler last.

Admission policy, network policy, Vault policy, and runtime validator tests must agree;
one permissive layer is treated as a high-severity finding.
