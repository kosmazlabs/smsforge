# SMS Platform production application chart

The current bounded packaging/standby/final-CDR implementation and its exact
non-production claim boundary are recorded in
[the consolidated local evidence](../../../docs/evidence/production-media-packaging-standby-cdr-local-2026-08-30.md).
That PASS does not activate the zero-replica media graph or prove a physical
standby, live Dialogic/vendor behavior, or production acceptance.

This chart deploys only the repository's application binaries and web image. It
does not install or claim ownership of PostgreSQL, Redis, Redpanda, ClickHouse,
S3, OTel, ingress, secret management, epoch authority or an egress/provider
gateway. Every external dependency must supply a pinned release, artifact
digest, configuration checksum, readiness evidence, explicit CIDRs/ports and
pre-provisioned Secret reference.

Use three layers of values in this order: `values.yaml`, a reviewed site file,
then either `values-primary.yaml` or `values-dr.yaml`. Defaults are deliberately
incomplete and fail schema/template validation until the site supplies release
identifiers, digest-only images and the external contracts.

`images` is an exact eight-image release contract: `control-api`,
`integration-gateway`, `media-gateway`, `message-api`, `pipeline-worker`,
`provider-gateway`, `smpp-server` and `web`. It uses the same names as the release-evidence
inventory. Each Go repository/digest must be built with
`deploy/compose/Dockerfile.backend` and its matching `SERVICE` build argument;
that image contains only the selected binary at `/app/service`. Every Go
Deployment therefore selects its own image and executes `/app/service`.
`provider-canary` deliberately reuses the `provider-gateway` image, and all
pipeline Deployments deliberately reuse `pipeline-worker`. The web image keeps
its nginx executable. Primary and warm-standby site files must reference the
same reviewed eight manifest digests. The standby overlay runs exactly one static
web replica and one passive provider-gateway replica; all API, worker, SMPP,
integration, media and provider-canary replicas remain zero.

Each enabled non-web component must set its own
`components.<name>.runtimeSecretRef.name` in the reviewed primary site layer.
References must be non-empty and unique; the web reference must remain empty.
The removed `runtimeSecretsSecretRef` global key is rejected by the schema, so
there is no shared or compatibility fallback. The local acceptance fixture pins
role-derived names for database workloads and a neutral integration-gateway name; the complete mapping and
Secret-content boundary are in the runtime configuration contract.
`media-gateway` has the unique acceptance reference
`runtime-svc-media-gateway-media-gateway`, but replicas are schema/template
locked to zero and the reference is not projected in this release. Its
Deployment receives only the chart-owned `DMD_MODE=disabled` selector, and its
explicit NetworkPolicy has `egress: []` in primary, warm standby and restore.
Any replica override fails before rendering; this inventories the artifact
without claiming a production-active Dialogic graph.

At the active primary `async` stage,
`webhookSigningSecretRef.name` is also mandatory. It must identify an externally
managed Secret distinct from every workload runtime Secret and from the provider
credential Secret. The chart projects it read-only with mode `0440` only into
`pipeline-webhook` at `/var/run/secrets/sms-platform/webhook` and supplies the
canonical `WEBHOOK_SECRET_DIRECTORY`. Inactive workloads, all other Pods,
warm-standby and restore receive none of that env, mount or volume; the DR site
file must keep the reference empty.

Validate the exact file before Helm rendering:

```bash
python3 scripts/phase8_validate_deployment.py \
  --site-values "$ABSOLUTE_SITE_VALUES" --site-role primary
```

Use `--site-role dr` for the standby file; the validator applies the
authoritative two-workload allowlist last and rejects noncanonical/broad CIDRs,
more than four DB or OTel CIDRs, nonzero component scaling and missing kill
switches. Every component inventory entry and every field except `replicas` and
`runtimeSecretRef` is pinned to `files/reviewed-components.yaml`; Python proves
that packaged contract is equivalent to `values.yaml`, and Helm rejects direct
immutable-field overrides even with schema validation skipped.

Before reviewing either site file, run `make migration-integrity` from the exact
signed source checkout and place its two expected values in the site's `global`
section. Application readiness independently compares those release values to
the checksum-locked database ledger; a mismatch fails closed.

The warm-DR overlay is fail closed: component replica settings and every
per-workload runtime Secret reference are zero/blank. Its separate closed
`warmStandby` allowlist starts web=1 and provider-gateway=1. Web mounts only the
reviewed public runtime ConfigMap. Provider-gateway gets exact `DATABASE_URL` and
`OTEL_EXPORTER_OTLP_ENDPOINT` keys, sets `PROVIDER_MODE=disabled`, and receives no
provider/payload/webhook material. Public ingress and every dependency egress
except DNS plus provider-gateway DB/OTel are omitted. Each DB/OTel CIDR must be
private and at least `/28` for IPv4 or `/120` for IPv6, with at most four per
dependency; both kill switches remain true and external side effects remain
false. Promotion must use
`deploy/dr/phase8-promote.sh` and must not reuse this standby overlay.

Primary activation is manual and ordered:

`database -> api -> provider-canary -> provider -> async`

The canary Deployment runs only at the exact `provider-canary` stage. Inactive
future-stage Pods receive neither runtime Secrets nor dependency/provider egress
policies. Scheduler, webhook, billing/payment/invoice and all other workers are
activated only at `async`.
`media-gateway` remains at zero even at `async`; a later reviewed release must
wire the production composition root before changing that invariant.

At the primary `api` stage, `message-api` receives only the
`payload-aead-key` item from the pre-provisioned provider Secret so acceptance
can store tenant/message-bound ciphertext while real provider side effects stay
disabled. `smpp-server` and `pipeline-routing` receive the same payload-only
projection at their activation stages. Only `provider-canary` and
`provider-gateway` receive the full provider credential projection. DR/restore
receive neither form.

See `deploy/kubernetes/runtime-configuration-contract.md` for external Secret
and web ConfigMap keys. The chart sets restricted Pod security, a read-only root
filesystem, default-deny networking, resource bounds, probes, PDBs and topology
spread. A real Helm render, Kubernetes policy/server dry-run, enforcing CNI test,
image signature verification and dependency readiness evidence remain mandatory
site gates.

## Local render acceptance

`make toolchain-pull` installs the checksum-verified official Helm v4.2.3
binary for the current linux/amd64 or linux/arm64 host into the ignored
toolchain cache. `make test-deployment` renders against Kubernetes 1.33.5 and
parses every object for the primary topology, absent provider payload material,
missing or duplicate runtime references, active async primary, and warm standby. The gate verifies the exact
per-component digest-only image/executable mapping, the exact unique runtime
Secret name for each active backend, the payload-only/full-provider Secret split,
the webhook-only signing projection and secret-separation failures, the exact
web/provider standby replica allowlist, DB/OTel-only standby egress and absence
of workload-runtime/provider/payload/webhook Secret projection in standby. The
media assertions additionally require the digest-only `media-gateway` image,
port 8087, exact `DMD_MODE=disabled`, zero replicas, no runtime Secret
projection and exactly empty egress in both primary and DR. Its
synthetic values contain references and hashes only; they are neither site
readiness evidence nor usable credentials. Kubernetes server dry-run, enforcing
CNI, signature verification, and actual dependency evidence remain site gates.

Warm standby requires a separate `standbyDatabaseSecretRef` containing only
the dedicated `svc_standby_readiness` DSN under `STANDBY_DATABASE_URL`; the
chart rejects the primary dependency Secret, the OTel Secret, a missing name,
or any other key. Every readiness request Pings PostgreSQL, reloads the
migration-ledger/checksum state and revalidates it against the expected
runtime-integrity tuple. Migration 073 grants that NOLOGIN group only the
bounded integrity RPC, while connection startup requires an exclusive,
non-dangerous login membership and a read-only session. Physical standby proof
and target CNI probes remain explicit site gates; a successful render alone
must not be described as production DR readiness.
