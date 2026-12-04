# ADR-0003: Go modular monolith with separately scalable deployables

- Status: Accepted
- Date: 2026-08-23
- Owners: Architecture, backend, operations

## Context

The product spans identity, onboarding, contacts, campaigns, messaging, compliance,
billing, routing, integrations, audit, and reporting. Premature independent services
would multiply distributed transactions, repositories, generated clients, and offline
deployment burden. A single process would prevent independent isolation and scaling of
the latency-sensitive message API, provider I/O, SMPP ingress, and worker classes.

## Decision

Use one Go module/monorepo with domain packages and explicit application-service ports.
Build a small set of commands from the same source tree:

- `control-api`
- `message-api`
- `pipeline-worker` with separately deployed modes
- `provider-gateway`
- `smpp-server`
- `integration-gateway`

The React `web` application is a separate frontend workspace/deployable. Domain
packages do not query each other's tables arbitrarily. Cross-domain work uses a public
application interface or versioned event. Dependency rules prevent cycles and prevent
transport/database types from becoming domain APIs.

All commands share value objects for UUID, clock, fixed-decimal money, errors,
idempotency, telemetry context, and contracts. They do not share mutable singleton
state. One OCI image may expose selected command/mode entrypoints only if security,
SBOM, startup, and least-privilege requirements remain clear; deployments still use
separate identities, resources, network policy, database roles, and topic ACLs.

## Consequences

- Atomic PostgreSQL boundaries remain practical for message/event/outbox and ledger work.
- API, workers, SMPP, and gateway can scale/fail independently without creating dozens
  of repositories or release trains.
- Package ownership and import rules are essential; "monolith" is not permission to
  couple domains through internal SQL.
- A future extraction requires measured operational need, an ADR, and existing port/event
  contract; it is not a phase-0 objective.

## Rejected alternatives

- One binary/process for all workloads: rejected because fault, pool, network, and
  scaling isolation are required.
- Microservice per domain: rejected because it adds distributed failure and operational
  cost before boundaries are proven.
- Multiple languages for backend domains: rejected because it weakens shared safety
  types and offline build simplicity without current benefit.

## Verification

- Static import-boundary checks reject domain cycles and unauthorized internal imports.
- Each command starts with its own least-privilege identity and health endpoints.
- The same commit produces reproducible amd64/arm64 images and generated contract types.
- Killing/saturating control API, reporting, or one worker mode does not exhaust message
  API/provider gateway pools.
