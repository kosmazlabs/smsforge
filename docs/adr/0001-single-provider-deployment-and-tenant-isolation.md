# ADR-0001: One licensed provider deployment with tenant isolation

- Status: Accepted
- Date: 2026-08-23
- Owners: Architecture, security, compliance
- Supersedes: Any provider-level SaaS or multi-provider-in-one-database interpretation

## Context

The product runs for one licensed SMS service provider while serving many corporate
sender customers. Earlier language could confuse the provider, customer tenant,
operator connection, and route. That ambiguity would leak into billing, legal identity,
RLS, keys, evidence, and disaster recovery.

## Decision

One installation has exactly one immutable `deployment_id` representing the licensed
provider. Corporate customers are tenant records identified by `tenant_id`. Operator or
upstream transport connections are `provider_id`/`operator_connection_id` and routes;
they are not tenants and do not create another licensed-provider boundary.

A second licensed provider receives a separate installation with separate database,
broker, secrets, object storage, deployment epoch, and operations plane. Reusable brand
and route configuration remains data driven, but there is no provider-level tenant.

Every tenant-owned row carries `tenant_id`; cross-table references use composite tenant
foreign keys where applicable. Browser/PostgREST access is deny-by-default RLS. Service
code also resolves membership/permission and uses least-privilege database roles.
`tenant_id` supplied in a client body/header is never an authorization source.

## Consequences

- Legal identity, compliance policy, DR epoch, system accounts, and platform-level
  financial reporting are unambiguous for the installation.
- The platform still supports many sender tenants, nested dealer/customer relationships,
  brands, headers, operators, and routes.
- Cross-tenant analytics use explicitly privileged, audited projections; ordinary
  service roles cannot disable RLS or enumerate another tenant.
- Onboarding, API/SMPP credentials, contacts, messages, webhooks, wallets, invoices,
  documents, exports, and audit evidence are all tenant scoped.
- Deployment cloning for another provider is operational work, not a runtime tenant toggle.

## Rejected alternatives

- Multiple licensed providers in one schema: rejected because it changes legal,
  billing, key-management, and blast-radius boundaries beyond the requested product.
- A single-tenant sender application: rejected because the licensed provider must
  serve many corporate customers.
- Trusting a frontend tenant selector: rejected because it permits direct object
  reference and confused-deputy attacks.

## Verification

- Two synthetic tenants exist from the first test seed.
- RLS/API/SMPP/storage/event/webhook tests attempt cross-tenant IDs and prove zero leak.
- Schema review records `tenant_id`, composite FK, RLS, index, audit, and deletion policy
  for every tenant-owned relation.
- No runtime configuration can add a second `deployment_id` to the same installation.
