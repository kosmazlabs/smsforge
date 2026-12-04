# Contract governance

This directory explains the normative machine-readable contracts under `contracts/`.
The implementation plan remains the product authority; these files make its first
wire contracts executable and reviewable.

## Sources of truth

| Concern | Normative source |
|---|---|
| Public HTTP request/response | `contracts/openapi/public-v1.yaml` |
| Live Auth / first-password / MFA lifecycle (public 1.3.0) | [`auth-session-lifecycle-v1.md`](auth-session-lifecycle-v1.md) |
| Internal provider callback request/response | `contracts/openapi/provider-callbacks-v1.yaml` |
| Internal event channels and ownership | `contracts/asyncapi/platform-events-v1.yaml` |
| Event payloads | `contracts/events/*.schema.json` |
| Customer webhook envelope | `contracts/webhooks/customer-webhook.v1.schema.json` |
| Provider port | `contracts/providers/provider-adapter-v1.yaml` |
| Real-time media port | `contracts/media/media-adapter-v1.yaml` |
| Aggregate transitions and invariants | `docs/state-machines.md` |
| Legal fail-closed decisions | `docs/compliance/decision-register.md` |

Generated Go or TypeScript files are outputs, never editing sources. A generated diff
after generation is a CI failure. Handwritten clients may not introduce undocumented
fields, error codes, events, or transitions.

## Compatibility policy

- OpenAPI `v1` additions must be optional and backward compatible. Removing a field,
  making an optional field required, changing meaning, or narrowing an accepted enum
  requires a new API major version.
- Event schemas within a `.v1` topic are additive-only. A consumer must ignore unknown
  optional fields. A breaking change uses a new `.v2` topic and a measured dual-publish
  migration.
- Webhook events keep the same `event_id` during retry or operator replay. Breaking
  envelope changes require another `api_version` and endpoint opt-in.
- Provider adapter implementations all pass the same contract suite. Raw provider
  codes never escape the adapter boundary.
- Database, Redis, Redpanda, and in-process types do not silently expand a public enum.
  Contract review comes first or in the same change.

## Contract review checklist

Every contract change must answer all of the following:

1. Is the change backward compatible for deployed clients and consumers?
2. Does it reveal a complete MSISDN, message content, OTP, credential, KEP content, or
   another tenant's identifier?
3. Is tenant identity derived from the authenticated principal rather than request data?
4. Are money values fixed decimal strings, never floating-point values?
5. Are retry, idempotency, ambiguous provider outcome, and duplicate-delivery semantics
   explicit?
6. Does a side effect require a current `deployment_epoch` where site fencing applies?
7. Is the matching state transition legal and audit-producing?
8. Is a fail-closed legal gate represented by a canonical error or terminal state?
9. Are examples synthetic and free of real personal or secret data?
10. Are generated clients, contract tests, and compatibility checks updated?

## Baseline validation

The repository lint target must eventually wrap, at minimum:

```text
OpenAPI 3.1 semantic lint
AsyncAPI 3 semantic lint
JSON parse and JSON Schema meta-validation
external $ref resolution from repository root
breaking-change comparison against the last release tag
example validation against referenced schemas
PII/secret pattern scan over fixtures and examples
```

The initial files can be syntax-checked without network access. Semantic linters must
be pinned and included in the offline tool image; fetching a floating package during a
production build is forbidden.

## Ownership

- API/platform team: OpenAPI and canonical errors.
- Messaging team: event schemas and state transitions.
- Integrations team: provider and webhook contracts.
- Security and compliance: data exposure, signature, fail-closed, and legal traceability.
- Finance: money fields, holds, invoice transitions, and reconciliation semantics.

No owner may approve a cross-cutting contract alone. Changes to authentication,
tenant boundary, compliance hard gates, ledger, or fencing require security/compliance
review in addition to the code owner.
