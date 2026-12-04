# Test suites

The authoritative acceptance scenarios are in Section 19 of
`TOPLU_SMS_UYGULAMA_PLANI.md`.

Implemented entry points:

- `make test-golden`: locked encoding and segmentation vectors.
- `make test-contract`: OpenAPI, AsyncAPI, event, webhook, and provider contracts.
- `make test-integration`: real PostgreSQL RLS and isolated Redpanda topic gates.
- `make test-e2e`: a real Chromium run over the production frontend bundle. It
  exercises password login, immediate access-token exchange, HttpOnly BFF
  cookie use, reload-time session rotation, tenant context revalidation, and
  CSRF-bound logout. Seven distinct authenticated BFF fixtures then cover the
  exact owner/admin/finance/compliance/operator (`platform_operator`)/analyst
  (`reporter`)/developer matrix: one representative allowed keyboard-activated
  navigation and one denied deep link per role, with a zero-request assertion
  for every denied resource endpoint. The run also checks the critical
  login/TOTP/skip-link/logout keyboard path, visible focus and forward tab
  movement, one `main` and one exact `h1`, visible control/action labels, and no
  document-level horizontal overflow at 1440×900 and 390×844 for every allowed
  role page. Its same-origin server is a deterministic local fixture; this exact
  matrix is not full WCAG/assistive-technology conformance, clean-user
  acceptance, or evidence that the complete Compose deployment passed E2E.
- `make test-load`: a short, parallel diagnostic over the real message
  acceptance service, including classification, normalization, quoting,
  protection, event construction, and an idempotency-aware durable-store
  boundary. `LOAD_DURATION` and `LOAD_CPUS` are explicit inputs. Its measured
  operations/second are host-local diagnostics, not production capacity proof.
- `make phase8-load-preflight`: a 10-second open-loop HTTP diagnostic over an
  already healthy local core stack. It calls the real `POST /v1/messages`,
  paces offered TR suffix=5 segments, bounds in-flight work, and counts accepted
  segments only from `response.items[].segments`. The helper obtains a local
  bearer from the guarded demo password file without putting either secret on
  the command line, then removes its ephemeral 0600 login/token files. Its JSON
  omits credentials, bodies, MSISDNs and provider payloads. This target is not
  included in `test-all` because it requires a running stack and mutates local
  message state.
- `make smoke-local-identities PROFILE=core`: logs the deterministic owner in
  through the running Supabase Auth service, verifies the ES256 session header,
  and sends that bearer through the real gateway/PostgREST path. It requires
  exactly the subject's own profile and tenant A membership, the seeded tenant A
  `contacts.read` permission, and an empty permission result for tenant B. The
  smoke is read-only and proves JWT identity scope; it is not the complete T19
  contacts API/browser attack ceremony.
- `make test-security`: root source secret scan, a separate no-allowlist scan of
  the project-owned Edge Functions modules under the otherwise vendored
  Supabase tree, and dependency vulnerability gates.

The production release still requires the full-stack E2E, sustained 3,000 TPS
and 8,000 TPS load stages, chaos tests, and signed evidence defined by the plan.

The exact Phase 8 rate/duration and companion-scenario contract is locked in
`phase8-load-profiles.json`. Results use
`../docs/evidence/phase-8-load-acceptance-template.md`; both default to a
non-acceptance/`NOT_RUN` state so the five-second Go benchmark cannot be
misrepresented as T39–T41 evidence.

The profile records current authoritative lane support. The general
`/v1/messages` workflow is commercial regardless of the untrusted requested
class. Transactional and OTP lanes are marked unavailable, so the full
60/30/10 plan exits before reading a credential even when its explicit
authorization and immutable identity arguments are supplied.
