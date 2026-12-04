# Tenant and audit design review

This is the phase-0 table-family review. It does not replace migration-level review.
Every concrete table added later must extend this matrix with exact keys, RLS policies,
roles, indexes, audit action, retention policy, and tests before its migration is accepted.

## Rules

- `deployment_id` identifies the single licensed-provider installation and is not a tenant.
- Tenant-owned roots have `tenant_id NOT NULL`. Children reference `(tenant_id, parent_id)`
  with a matching unique/primary key; a UUID-only FK is insufficient where substitution
  could cross tenants.
- Browser/PostgREST tables enable/force deny-by-default RLS. Policies derive tenant and
  membership from trusted auth context. A request field/header never selects authority.
- Direct service roles have only command/query grants required by that service and must
  include tenant predicates. No app is superuser, owner, or general RLS bypass.
- Append-only event/ledger/audit tables deny update/delete to application roles.
- Audit payload stores safe references/hashes, actor, request, reason, policy version,
  and before/after hashes; it does not copy plaintext PII or secrets.
- Retention/deletion is policy-driven, legal-hold aware, manifest-producing, and blocked
  while LEG-015 is open if destructive scope is not safely approved.

## Table-family matrix

| Family | Tenancy model | Integrity/RLS design | Audit/evidence | Deletion baseline |
|---|---|---|---|---|
| `platform.deployments/sites/config` | Installation-global | Platform roles only; no tenant write | Config/epoch changes dual-approved and append-only audit | Versioned; no ordinary delete |
| `iam.tenants/brands` | Tenant root | Tenant self-read constrained; platform create/activate; normalized brand uniqueness scoped correctly | Lifecycle, jurisdiction, suspension audit | Soft lifecycle; legal review |
| `iam.memberships/roles/permissions` | Tenant-owned | `(tenant_id,user_id)`; self/owner policy plus server checks; privilege escalation denied | Invite/role/revoke/MFA actor and before/after hash | Revoke, do not erase security history |
| `iam.service_accounts/api_keys/smpp_credentials` | Tenant-owned | Scope/CIDR/status tied by composite FK; clear secret never stored | Create/rotate/revoke/last-use safe audit | Revoke; verifier retained per policy |
| `onboarding.*` | Tenant/application owned; pre-tenant application gets immutable applicant scope | Private server/approved reviewer access; document path scope and purpose | Append-only application events, KEP/signature/evidence hashes | Legal/KVKK decision; holds override |
| `contacts.contacts/lists/tags/segments` | Tenant-owned | All joins/FKs composite; MSISDN token unique within tenant; no raw SQL segment | Import/list/segment changes; restricted reveal audit | Policy-driven deletion/anonymization |
| `contacts.import_*` | Tenant-owned | Quarantine path includes tenant; parser cannot select tenant; errors contain no raw row | Upload, scan, mapping, result, export access | Short-lived quarantine subject to LEG-015 |
| `campaign.templates/versions/campaigns/variants/steps` | Tenant-owned | Header/brand/template refs same tenant; immutable version/snapshot once expanding | Review/approve/schedule/pause/cancel audit | Preserve evidence; no mutation of sent snapshot |
| `campaign.recipient_snapshots/totals` | Tenant-owned | Composite tenant/message refs; projection totals not source of truth | Snapshot hash/version and reconciliation | Drop only after archive/manifest/hold check |
| `messaging.batches/messages/lookup` | Tenant-owned | API tenant derived; partition key/index includes date/tenant; lookup rechecks tenant | State events, compliance/quote/hold refs | Partition policy after ClickHouse/WORM proof |
| `messaging.message_events/outbox/inbox` | Tenant event | Append-only; producer/consumer service grants; payload schema validated | It is evidence; event/payload hash and replay history | Never before processed/archive policy |
| `messaging.submit_attempts/provider_message_ids` | Tenant-owned plus provider route | `(tenant_id,message_id)` and provider-scoped unique normalization; ambiguity blocks update | Request hash, epoch, response/DLR evidence hash | Reconciliation/finance retention applies |
| `messaging.inbound_messages` | Tenant-owned | Short-code/brand maps tenant server-side; encrypted body/source, tokenized lookup | RET/action/evidence event | LEG-015; consent evidence preserved |
| `compliance.headers/operator_status` | Tenant-owned with global uniqueness rule for approved normalized header | Tenant request, platform/operator approval; route ref verified | Documents/status/reviewer/policy version | Revoke/expire, preserve decisions |
| `compliance.iys_consents/sync_*` | Tenant+brand owned | Token scoped; RET ordering/dominance; no permissive null | Source/effective/cursor/reconciliation evidence | Approved retention/legal hold |
| `compliance.domains/content/reviews/suspensions` | Tenant or explicit global policy | Global writes privileged; tenant override cannot weaken hard rule; normalized domain uniqueness | Rule version, review, suspension dual control | Versioned; sent-decision snapshot retained |
| `compliance.kep/esign` | Tenant-owned restricted | Narrow roles; immutable validation evidence and object references | Signature/provider/TSA/hash/time | Legal retention; no ordinary delete |
| `billing.ledger_accounts/transactions/postings` | Tenant-owned accounts plus explicit platform accounts | Balanced transaction, fixed decimal, unique business reference; append-only; no browser mutation | Actor/source/reconciliation; postings themselves immutable | Never ordinary delete; finance/legal policy |
| `billing.wallets/holds/balance_projection` | Tenant-owned | Composite wallet/business refs; one open message hold; projection checked against ledger | Reserve/capture/release/expiry and mismatch alert | Holds terminal; projections rebuildable |
| `billing.prices/taxes/packages` | Tenant/global versioned rules | Effective-dated immutable versions; privilege/dual approval; no float | Approver/evidence/policy hash | Supersede, never rewrite applied snapshot |
| `billing.payments/refunds/invoices` | Tenant-owned | Callback identity/idempotency, exact amount/currency, invoice source range unique | External evidence/document hash/attempt/reconciliation | Fiscal/legal policy; issued docs immutable |
| `routing.providers/connections/routes` | Installation-global with tenant eligibility links | Platform-only writes; secret references only; tenant route assignment validated | Change/health/circuit/credential version audit | Disable/version; preserve used quote snapshot |
| `integration.webhook_*` | Tenant-owned endpoint/events/deliveries | URL SSRF validation; endpoint/secret composite ownership; safe payload ref | Rotation/delivery/replay/disable audit | Delivery retention policy; event ID retained for dedupe |
| `integration.jobs/attempts/cursors` | Tenant where applicable, installation-global jobs explicit | Adapter-specific least privilege and durable idempotency | Request/response hash, status, external evidence ref | Reconciliation/retention policy |
| `audit.records/manifests/legal_holds/evidence_packages` | Tenant-owned or explicit platform event | Append-only roles; object-lock; legal hold privileged and dual-controlled | Primary evidence with Merkle/signature chain | Object-lock and hold deny shortening/delete |
| `reporting.exports` | Tenant-owned | Query tenant snapshotted; signed URL short-lived; safe format | Request/filter/hash/download actor | Expire object/row per approved policy |

## Migration review evidence

For each table, a machine-readable inventory should eventually prove:

```text
schema.table, classification, tenant_mode, tenant_column, primary_or_unique_key,
composite_foreign_keys, rls_enabled, rls_forced, policy_names, allowed_db_roles,
append_only, encryption/token fields, audit_actions, retention_policy, legal_hold,
indexes, partitioning, tests
```

CI compares that inventory to the database catalog and fails for an unclassified table,
tenant relation without forced RLS where applicable, UUID-only cross-tenant FK, owner/
superuser grant, missing tenant-leading access index, or app update/delete grant on an
append-only relation.
