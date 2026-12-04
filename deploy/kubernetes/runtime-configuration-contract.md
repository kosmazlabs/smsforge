# External runtime configuration contract

The Helm chart creates no Secret and no ExternalSecret. Every component declares a
`components.<name>.runtimeSecretRef.name`. At the primary site every enabled
non-web component must use a non-empty Secret name that no other enabled backend
uses; the web reference must remain empty. There is no global or compatibility
fallback: the schema rejects the removed `runtimeSecretsSecretRef` field.
References are projected only into active backend Pods. The authoritative
warm-standby/restore overlay blanks every component runtime reference. Restore
keeps all replicas zero; warm standby uses a closed, separate allowlist of one
static web replica and one passive provider-gateway replica.

The local render fixture uses role-derived names for database-backed workloads
and one neutral name for `integration-gateway`. Workloads assigned the same
PostgreSQL role still receive different Secret resources, limiting unrelated
configuration and rotation blast radius. For database-backed workloads, the
reviewed `DATABASE_URL` must assume only the listed role; a name alone is not
authorization evidence. `integration-gateway` still requires its own runtime
Secret for live integration, KMS, authorization and bounded adapter settings,
but that Secret must not contain `DATABASE_URL`: its checked-in composition
opens no PostgreSQL pool and its stock production command fails closed on empty ports.
`media-gateway` is assigned `svc_media_gateway`, but its release component is
locked to zero replicas. The unique primary Secret reference is inventoried and
never projected; warm standby and restore blank it. No DMD/XMS customer
material should be placed in that Secret until a later reviewed release wires
the production composition root and a dedicated file-projection contract.

| Component | PostgreSQL role | Acceptance Secret name |
| --- | --- | --- |
| `control-api` | `svc_control_api` | `runtime-svc-control-api-control-api` |
| `message-api` | `svc_ingest` | `runtime-svc-ingest-message-api` |
| `smpp-server` | `svc_ingest` | `runtime-svc-ingest-smpp-server` |
| `integration-gateway` | none (no direct database port) | `runtime-integration-gateway` |
| `media-gateway` | `svc_media_gateway` | `runtime-svc-media-gateway-media-gateway` |
| `provider-canary` | `svc_routing` | `runtime-svc-routing-provider-canary` |
| `provider-gateway` | `svc_routing` | `runtime-svc-routing-provider-gateway` |
| `pipeline-outbox` | `svc_routing` | `runtime-svc-routing-pipeline-outbox` |
| `pipeline-compliance` | `svc_compliance` | `runtime-svc-compliance-pipeline-compliance` |
| `pipeline-quote` | `svc_routing` | `runtime-svc-routing-pipeline-quote` |
| `pipeline-routing` | `svc_routing` | `runtime-svc-routing-pipeline-routing` |
| `pipeline-archive` | `svc_archive` | `runtime-svc-archive-pipeline-archive` |
| `pipeline-scheduler` | `svc_scheduler` | `runtime-svc-scheduler-pipeline-scheduler` |
| `pipeline-webhook` | `svc_routing` | `runtime-svc-routing-pipeline-webhook` |
| `pipeline-finance` | `svc_billing` | `runtime-svc-billing-pipeline-finance` |
| `pipeline-reporting` | `svc_archive` | `runtime-svc-archive-pipeline-reporting` |

The following key list is the union allowed across workload runtime Secrets. Each
Secret must contain only the subset consumed by its owning workload; copying the
complete union into every Secret defeats the isolation boundary:


- public/security policy: `PUBLIC_BASE_URL`, `API_BASE_URL`,
  `CORS_ALLOWED_ORIGINS`, `ALLOWED_REDIRECT_URIS`, `COOKIE_DOMAIN`,
  `COOKIE_SECURE`, `JWKS_URL`, `EGRESS_ALLOWED_HOSTS`,
  `CANARY_DESTINATIONS`;
- fencing/adapters: `DEPLOYMENT_EPOCH_SOURCE`, `PROVIDER_MODE`, `IYS_MODE`,
  `KEP_MODE`, `ESIGN_MODE`, `PAYMENT_MODE`, `INVOICE_MODE`, `REGISTRY_MODE`;
- principals/webhook policy: `PROVIDER_GATEWAY_ACTOR_ID`,
  `PROVIDER_MAINTENANCE_TENANT_ID`, `PROVIDER_CALLBACK_TENANT_ID`,
  `PIPELINE_WORKER_ACTOR_ID`, `PIPELINE_PROVIDER_ID`,
  `WEBHOOK_WORKER_ACTOR_ID`, `WEBHOOK_HTTP_TIMEOUT`;
- approved Vault/KMS references: `PROVIDER_CREDENTIAL_REF`,
  `IYS_CREDENTIAL_REF`, `KEP_CREDENTIAL_REF`,
  `ESIGN_CREDENTIAL_REF`, `PAYMENT_CREDENTIAL_REF`,
  `INVOICE_CREDENTIAL_REF`, `REGISTRY_CREDENTIAL_REF`, `KMS_KEY_ID`,
  `API_SECRET`;
- data plane: `DATABASE_URL`, `REDIS_URL`, `REDPANDA_BROKERS`,
  `REDPANDA_TLS_ENABLED`, `CLICKHOUSE_DSN`, `S3_ENDPOINT`, `S3_REGION`,
  `S3_BUCKETS`, `SUPABASE_INTERNAL_URL`, `SUPABASE_PUBLIC_URL`,
  `SUPABASE_ANON_KEY`, `OTEL_EXPORTER_OTLP_ENDPOINT`, `BACKUP_ENDPOINT`,
  `ENVELOPE_ENCRYPTION_ENABLED`.

`OTEL_EXPORTER_OTLP_ENDPOINT` is an OTLP/HTTP protobuf base endpoint on port
4318. Production configuration must use HTTPS with normal certificate and
hostname verification; credentials in the URL, query parameters, fragments,
and custom cleartext endpoints are rejected. `OTEL_TRACES_SAMPLER_ARG` and
`OTEL_METRIC_EXPORT_INTERVAL` are chart-owned bounded policy values, so the
workload runtime Secret cannot silently disable or overload telemetry. The warm
standby provider exports operational telemetry through the exact OTel dependency;
web and every zero-replica component do not. Restore exports nothing. Neither
mode enables business side effects.

The provider processes receive `PROVIDER_CREDENTIAL_REF` through the single key
named by `providerCredentialsSecretRef`; the key name is fixed and projected
only while that provider Deployment is active and external effects are
explicitly enabled. The value must itself be an approved Vault/KMS reference,
not a raw provider password or private key.

The chart-owned ConfigMap is loaded after the workload runtime Secret and therefore
authoritatively overrides safety-critical identity, environment, version,
jurisdiction, migration/RLS expectations, real-send and kill-switch fields.
`HTTP_ADDR`, worker mode and running/expected image digest are explicit per-Pod
environment values and cannot be overridden by either external projection.

The web Pod consumes only the pre-provisioned ConfigMap named by
`webRuntimeConfigMapRef`, mounting exactly the `runtime-config.json` key. This
document must contain public browser configuration only. Never place a database
URL, service-role key, password, provider credential or private key in it.

The dependency Secret names/keys under `network.externalDependencies` belong to
the site readiness contract. At primary they document independently provisioned
connection sources and are not copied by the chart. Warm standby is the single
exception: OTel `OTEL_EXPORTER_OTLP_ENDPOINT` is projected from its dependency
Secret, while the database URL is projected from the separate
`standbyDatabaseSecretRef` key `STANDBY_DATABASE_URL`. The standby database,
database dependency and OTel references must be distinct Secret resources. All
secret systems must retain access/audit evidence outside Git.

The passive provider lifecycle ignores all provider configuration, opens no
provider/broker/callback/maintenance graph, and on every readiness request Pings
PostgreSQL, reloads the authoritative migration chain/checksum and validates it
against the configured runtime-integrity tuple. Its pool sets
`default_transaction_read_only=on`. Migration 073 adds the NOLOGIN, NOINHERIT,
NOBYPASSRLS `svc_standby_readiness` group with only platform schema usage and
`platform.runtime_integrity()` execution. Pool startup additionally requires a
non-dangerous login whose sole direct membership is that group, rejects parent
membership on the group and verifies a read-only session; a primary
`svc_routing` credential therefore fails closed. Physical-replica and
target-CNI proof remain open site gates. Control/message API, SMPP, integration
and every worker remain at zero until their passive startup, credential and
readiness contracts exist.

Warm DB and OTel egress is additionally bounded to exact ports `5432` and
`4318`, exact keys `STANDBY_DATABASE_URL` and
`OTEL_EXPORTER_OTLP_ENDPOINT`, at most four
CIDRs per dependency, and private canonical prefixes no broader than `/28`
(IPv4) or `/120` (IPv6). These render/static constraints are not proof that the
target CNI or perimeter firewall enforces them.

Webhook signing keys are file projections, never environment-variable values.
At active primary `async`, `webhookSigningSecretRef.name` identifies one
externally managed Secret that is distinct from every workload runtime Secret
and the provider credential Secret. The chart mounts it read-only with mode
`0440` only into `pipeline-webhook` at
`/var/run/secrets/sms-platform/webhook`; inactive workloads, all other Pods,
warm-standby and restore receive no webhook env, mount or volume. Each filename
is lowercase SHA-256 of the exact Vault/KMS `secret_ref` plus `.secret`; each
bounded file has version, not-before, not-after and base64 key on four lines.
The chart never creates the Secret or copies signing bytes into a runtime Secret.

`WEBHOOK_SECRET_DIRECTORY` is a chart-owned non-secret selector, not a signing
credential. Stock production composition accepts only the canonical directory,
opens the root-confined `webhook.DirectorySecretResolver` before PostgreSQL or
broker startup, and also constructs the SSRF/DNS-rebinding-safe HTTPS transport
plus fresh epoch authority. Missing, noncanonical or unopened projections fail
closed. Explicit injected ports remain a distribution/test seam. Provider
callbacks still require a provider-specific trusted authenticator and tenant
binding; fake/plaintext production settings remain forbidden.
