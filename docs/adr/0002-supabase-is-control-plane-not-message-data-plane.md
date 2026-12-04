# ADR-0002: Self-hosted Supabase is the control plane, not the hot message path

- Status: Accepted
- Date: 2026-08-23
- Owners: Architecture, platform, security

## Context

The platform needs self-hosted identity, tenant-safe administration, object access, and
PostgreSQL tooling while targeting 3,000 sustained and 8,000 peak message TPS. Routing
the hot path through generic Auth/PostgREST HTTP calls would couple message acceptance
and workers to control-plane latency, pool contention, and availability.

## Decision

Pin self-hosted Supabase `v0.8.0` with PostgreSQL 17 as the initial control-plane
baseline. Use Supabase Auth for user identity, PostgREST for explicitly reviewed
low-risk control-plane reads/writes, Storage for private tenant objects, and Studio/Meta
only on the management network.

`message-api`, pipeline workers, provider gateway, SMPP server, billing, and compliance
hot paths access PostgreSQL directly through service-specific `pgx` pools and
least-privilege roles. JWTs are verified locally using cached JWKS; current tenant
membership and permission are checked server-side. Redis/Redpanda are accessed directly
for their bounded roles. Supabase HTTP availability cannot be a dependency of an
already authenticated provider dispatch or DLR transaction.

Supabase CLI is used for migrations, schema diff/lint, type generation, and pgTAP via
explicit database URL. `supabase start` is a developer convenience, never production
runtime topology.

## Security boundaries

- The browser receives only a publishable key, never `service_role`, database owner,
  Vault, or provider credentials.
- Application services do not receive DB superuser/table-owner roles. A narrowly
  justified backend component may use a secret reference but cannot bypass domain
  authorization merely because it is server-side.
- RLS is deny-by-default for browser-visible relations. Service roles use explicit
  grants and tenant predicates rather than a universal bypass role.
- Auth, PostgREST, message data plane, and administrative workloads have separate pool
  limits so control-plane pressure cannot consume message-path capacity.

## Consequences

- The project retains Supabase's self-hosted identity/storage/tooling advantages.
- More explicit repositories, SQL, roles, pool sizing, and authorization tests are required.
- Control-plane degradation may limit login/admin work while existing safe data-plane
  processing continues.
- Schema migration remains one PostgreSQL source of truth; no duplicate Supabase-only model exists.

## Rejected alternatives

- Supabase cloud: rejected because all required platform components must be self-hosted.
- PostgREST for every domain mutation: rejected for authorization, transaction,
  performance, ledger, and state-machine reasons.
- Replacing Supabase with a custom identity stack in phase 0: rejected as unnecessary
  divergence from the fixed plan.

## Verification

- Load test demonstrates 3,000/8,000 TPS while control-plane traffic is independently saturated.
- Network tests prove Studio/Meta/database are not public.
- Browser bundle secret scan proves only publishable runtime values.
- DB-role tests prove no service has superuser, table owner, or unrestricted cross-tenant access.
