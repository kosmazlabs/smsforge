# Local Compose development stack

> **2026-08-31 current unified DMD T67 media-kind network matrix:**
> [`LOCAL-DMD-T67-UNIFIED-MEDIA-KIND-NETWORK-PARTIAL / PASS`](../../docs/evidence/dmd-t67-unified-media-kind-network-local-2026-08-31.md).
> `make smoke-local-dmd-t67-unified-network` produced exact v3 matrix
> `dmd-t67-unified-network-matrix-2c33aa383745ce1a` for isolated
> audio/video/audio_video runs from source snapshot
> `71877339097d73692c28fc009fad7949242b1d01597f883f5c2b382311fe499a`;
> canonical JSON SHA-256 is
> `7d0fb23eb3617db5d61cf11bed3657f02abba4b82ebf09de45c61b00a3dc30f8`.
> Every case traverses real local PostgreSQL 17.6 and Redpanda, synthetic
> loopback-TLS XMS lifecycle/playback and exact selected SRTP/SRTCP profiles.
> The matrix uses one manifest-pinned tmpfs snapshot, sequential isolated
> lifecycles, a pre-I/O warm-standby negative and zero exact run residue.
> Same-UID snapshot tampering is a trusted-boundary residual; no independent
> peer/DB/codec, live Dialogic/vendor, restart durability, raw fetch/grant/KMS,
> SMS/SMPP, final CDR/billing, ICE/TURN or production claim follows.
> The bounded current-source local diagnostic `make test-security` gate
> passes root Gitleaks (two exact generated-contract source path exclusions),
> allowlist-free Edge Gitleaks and offline Trivy HIGH/CRITICAL library checks
> at `exit/findings/coverage_warning=0/0/0`. `.local` is an intentionally
> excluded runtime artifact covered by separate guards. With no Git `HEAD`,
> this is not Compose/cluster, release, SAST/DAST, OCI-image/IaC, pentest or
> production acceptance. T67/Phase 7A remains open.
>
> **2026-08-31 prior dated unified DMD T67 audio network vertical:**
> [`LOCAL-DMD-T67-UNIFIED-AUDIO-NETWORK-PARTIAL / PASS`](../../docs/evidence/dmd-t67-unified-network-local-2026-08-31.md), exact run
> `media-network-f40c469f3f403432`. Source inventory is
> `63/20260824007700/169`, ordered checksum
> `sha256:06901b9438008f9cabdd690d5f36db2a226677a0c1d5fdb97e75ab539c6f70d2`.
> A fresh PostgreSQL 17.6 run applied all 63 migrations and passed the full
> SQL/RLS/attack/concurrency/lifecycle gate with `169/169 FORCE RLS`.
> Canonical readback:
> `{"result":"passed","run_id":"media-network-f40c469f3f403432","schema":"sms-platform.dmd-t67-unified-readback.v1","postgres_17_6":true,"production_ready":false,"final_cdr_claimed":false,"ice_turn_verified":false,"transaction_read_only":true,"live_dialogic_verified":false,"authoritative_readback_role":true,"dmd_session_xms_lifecycle_bound":true,"cdr_rows_absent_for_fixture_scope":true,"playback_grant_packet_completion_bound":true,"redpanda_consumers_observed_via_durable_state":true}`.
> Exact cleanup found zero run-scoped containers, networks, volumes, images and
> temporary directories. This is one synthetic local/CI **audio** vertical;
> final CDR, protected-object raw fetch/redemption, unified `video`/
> `audio_video`, live/vendor/customer Dialogic, production, billing, ICE/TURN,
> legal and customer acceptance remain false/open.
>
> **2026-08-31 prior dated completed-playback final-CDR authority / separate D5
> scope:**
> [Migration-075 evidence](../../docs/evidence/playback-final-cdr-authority-local-2026-08-31.md)
> is `LOCAL-PLAYBACK-FINAL-CDR-AUTHORITY-PARTIAL / PASS`; then-current inventory was
> `61/20260824007500/169`, and exact Full9 matrix
> `dmd-playback-durable-network-matrix-f3f5eae8674a0895` exited `0`/PASS.
> Three completed cases have one authorization/final CDR each; six unknown
> cases retain zero authorization/CDR. Separate D5 remains
> `LOCAL-INDEPENDENT-UDP-CODEC-PARTIAL / PASS`; Full9 remains
> `independent_peer=false` and `codec_decode_verified=false`. Live/vendor,
> production, billing, ICE/TURN, legal and unified T67 remain false/open.
>
> **2026-08-30 prior dated packaging/standby/final-CDR evidence:**
> [The consolidated local record](../../docs/evidence/production-media-packaging-standby-cdr-local-2026-08-30.md)
> is `LOCAL-PRODUCTION-MEDIA-PACKAGING-STANDBY-CDR-PARTIAL / PASS`. Five
> profile service sets are closed; offline gives every rendered service
> `pull_policy=never`; `media-gateway` remains `DMD_MODE=disabled`,
> secret-free, internal-only and without host ports. Exact DMD matrix
> `dmd-playback-durable-network-matrix-aafc4d41da9b6aa2` has three completed
> final CDRs and six unknown outcomes with zero CDR. T67 shared helpers are
> local-only/AST-guarded, but the full Docker smoke was not rerun and a unified
> overlay does not exist. This does not activate production media, prove live
> Dialogic, or prove a physical warm standby.
>
> **2026-08-30 prior durable DMD RTP three-media restart matrix (superseded by
> the later dated migration-075 final-CDR record above):**
> `make smoke-local-dmd-playback-durable-rtp-network` is
> `LOCAL-DMD-PLAYBACK-DURABLE-RTP-NETWORK-PARTIAL / PASS`. Exact v2 matrix
> `dmd-playback-durable-network-matrix-fcc5506c3eb4be6d` covers all nine
> combinations of `audio`, `video`, and `audio_video` with crash points
> `after_pin_before_claim`, `after_claim_before_effect`, and
> `after_packet_before_completion` against real local PostgreSQL and
> Redpanda, with gateway `SIGKILL`/restart. Audio and video packet-producing
> cases each emit exact 3 RTP + 1 SRTCP, combined media emits both streams, and
> all after-claim/pre-effect cases emit zero packets. See the
> [dated v2 evidence](../../docs/evidence/dmd-playback-durable-rtp-media-kind-matrix-local-2026-08-30.md).
> This is synthetic/test-only evidence with a separate same-implementation
> peer and non-independent DB verifier. It proves no live/vendor DMD wire,
> customer endpoint/key, object gateway/grant redemption/raw fetch, KMS/HSM,
> final CDR, codec decode, PostgreSQL/Redpanda restart, normal deployment, HA
> or production readiness. Dedicated CI is configured but `NOT_RUN`;
> T67/Phase 7A remain open.
>
> **2026-08-30 current Dialogic D0 customer-authority contract:**
> `make test-dialogic-authority` is
> `LOCAL-DIALOGIC-CUSTOMER-AUTHORITY-CONTRACT / PASS`; see the
> [contract](../../docs/contracts/dialogic-customer-authority.md). The
> checked-in manifest remains fail-closed with `active=false`; the required
> external customer-signed package is absent. DMD mode/runtime wiring, live
> Dialogic/RTP/CDR, HA, customer acceptance and production remain false/open.
> Active verification must use `make verify-dialogic-customer-authority` with
> the exact external package, identity bindings, verification time, OpenSSL
> binary hash and SHA-pinned customer public key or certificate.
> The dated
> [D0A I/O-hardening evidence](../../docs/evidence/dialogic-customer-authority-verifier-io-hardening-local-2026-08-30.md)
> additionally records descriptor-bound traversal/reads and sealed exact-byte
> OpenSSL execution with `28/28` local tests. V1 remains an offline gate;
> operator-supplied verification time is not a runtime clock.
>
> **2026-08-30 historical Dialogic D1 customer-authority runtime port
> (superseded locally by D2 below):**
> `LOCAL-DIALOGIC-CUSTOMER-AUTHORITY-RUNTIME-PORT-PARTIAL / PASS`; see the
> [dated evidence](../../docs/evidence/dialogic-customer-authority-runtime-port-local-2026-08-30.md).
> A mandatory injected gate enforces exact defensive `runtime_binding` before
> secrets, through all seven functional authority gates, and again immediately
> before final HTTP `client.Do` and event `ApplyEvent`. This fresh check is
> non-atomic; revocation may race afterward until the D2 authority lease/
> linearizer exists. Denials observed at the check retain HTTP `0`
> and `ApplyEvent=0` with redacted security output; nil, typed-nil, and binding
> substitution are rejected. Focused, `mediagateway`, race `count=3`, vet,
> `dialogicxms+mediagateway`, `make test-unit` (Go, web `18/197`, production
> build), D0 `28/28`, CI runner `13/13`, and contracts
> `35/1558/133/33/53` passed.
>
> This is a tested runtime-port seam, **not normal Compose wiring**. The
> checked-in manifest is still `active=false`, and the default graph fails
> closed. There is no actual customer-signed package/trust/concrete verifier,
> endpoint/IP/secret/license, live vendor/DMD/XMS/RTP, audio/video codec proof,
> SMS-triggered composition, final CDR/billing, HA, customer acceptance, or
> production evidence. Next order: customer package + trust + verifier,
> runtime/live acceptance, then warm-standby HA. T67/Phase 7A remain open.
>
> **2026-08-30 dated Dialogic customer-authority D2 runtime linearization:**
> `LOCAL-DIALOGIC-CUSTOMER-AUTHORITY-V2-RUNTIME-LINEARIZATION-PARTIAL / PASS`;
> see the [dated current evidence](../../docs/evidence/dialogic-customer-authority-v2-runtime-linearization-local-2026-08-30.md).
> Strict I-JSON/JCS, canonical base64, Ed25519, SHA-pinned external trust,
> signed revocation and eight decisions bind the full runtime/TLS identity.
> One atomic token spans DMD, Fenced, inner calls, seven wrappers, final effect
> and durable completion; reload/close drain and terminal failure is permanent.
> Migration 072 supplies the opaque FORCE-RLS nine-record high-water RPC.
> Inventory is 60 / `20260824007400` / 168 with ordered checksum
> `sha256:7d2b89293b27d5c307077a34e641b2a91712b5a82adbd7a5ce6d4c0870c048ed`.
> Full Go/RLS/contracts/audit passed. Begin-time leases have no mid-operation
> expiry or universal E2E deadline; loopback HTTP/event and bound Health shim
> are LOW limitations. This remains a production-shaped seam, **not normal
> Compose activation**: external customer v2 bytes/trust/startup, live vendor/
> RTP/SMS/CDR/codecs, KMS/HSM, HA and production acceptance remain absent.
>
> **2026-08-30 current 072B protected media-kind matrix:**
> `LOCAL-MEDIA-OBJECT-GATEWAY-AUDIO-VIDEO-MATRIX-PARTIAL / PASS` proves only
> `protected-object-gateway-audio-video-matrix-aggregate-admission-real-postgresql-minio-mtls-local-ci-only`.
> The real local PostgreSQL 17.6 + MinIO and TLS 1.3 mTLS run verified exact
> 16,044-byte `audio`, 32,768-byte `video` and 49,152-byte
> `audio_video` bodies, a 64 KiB aggregate network budget, exactly one
> pre-body rejection with stable-ID retry and three durable terminals. See the
> [dated evidence](../../docs/evidence/media-object-gateway-audio-video-matrix-local-2026-08-30.md).
> This is not real 2 GiB traffic, live Dialogic/XMS or RTP playback, codec/MIME
> acceptance, KMS/HSM, production quota/capacity, HA or customer acceptance.
> CI is configured but `NOT_RUN`; T67/Phase 7A remain open. Next is concrete
> customer Dialogic/DMD-triggered full RTP, then fenced warm-standby
> promotion/failback.
>

> **Historical 072A aggregate spool admission result:**
> `LOCAL-MEDIA-OBJECT-GATEWAY-AGGREGATE-SPOOL-PARTIAL / PASS` proves only
> `service-scoped-aggregate-spool-admission-before-object-open-local-ci-only`.
> The gateway service requires an aggregate budget between its per-object limit
> and 64 GiB; this unit fixture configures 2 GiB but sends no 2 GiB traffic. CAS reservation occurs
> after durable preparation and before object open, with conservative durable
> release, retry recovery, through-completion holding and exactly-once release.
> See the
> [dated evidence](../../docs/evidence/media-object-gateway-aggregate-spool-local-2026-08-30.md).
> Pinned Go 1.26.7 vendored network-none race `count=5` and vet passed. No real
> 2 GiB/MinIO contention, metric, process-wide multi-Service budget,
> OS/filesystem quota, live Dialogic/RTP, HA or T67 is proven. The separate
> current 072B 64 KiB network matrix is PASS; 072 as a whole remains open.
>
> **Historical 071B audio-only protected object gateway network result:**
> `make smoke-local-media-object-gateway-network` is
> `LOCAL-MEDIA-PROTECTED-OBJECT-GATEWAY-NETWORK-PARTIAL / PASS` with exact
> claim `protected-object-gateway-real-postgresql-minio-mtls-local-ci-only`.
> Migration 071 adds the RPC-only FORCE-RLS protected-object fetch journal and
> strict RPC boundary. Current source/release inventory is 57 migrations,
> high-water `20260824007100`, and 167 FORCE-RLS tables; this record makes no
> new full `make test-rls` claim. The real PostgreSQL + MinIO, TLS 1.3 mTLS run
> observed coordinated statuses `[200,409]`, one successful 16,044-byte WAV
> body with SHA-256
> `56d4af65701c26df20bd4021eda95b6e830348ce3a746086079fe89285548dc9`,
> durable served/succeeded `1/1`, locator material `false` and durable readback
> `true`. See the
> [dated evidence](../../docs/evidence/media-protected-object-gateway-network-local-2026-08-30.md).
> This is local/CI-only: external/live Dialogic, RTP playback, KMS/HSM, peer
> custody, video/`audio_video` capacity, aggregate spool/production filesystem
> quota, production HA, load/security/customer acceptance, T67 and Phase 7A
> remain open. This separate dated 071B result is unchanged and is not the
> current command's v2 claim. The current 072B matrix is recorded above; next is
> real customer Dialogic/DMD-triggered RTP, then production warm-standby HA.
>
> **Historical audio-only v1 durable playback gateway-restart matrix (2026-08-30):**
> `make smoke-local-dmd-playback-durable-rtp-network` is
> `LOCAL-DMD-PLAYBACK-DURABLE-RTP-NETWORK-PARTIAL / PASS`, matrix
> `dmd-playback-durable-network-matrix-e19de98cbe5bd39d`, with exact claim
> `gateway-process-restart-with-real-postgresql-redpanda-synthetic-playback-to-separate-srtp-peer-local-ci-only`.
> Three isolated fault cases use real PostgreSQL and Redpanda: restart after
> pin/before claim resumes to one completed effect; restart after claim/before
> packet is durably reconciled to `unknown` with no packet effect; restart
> after packet/before complete is durably reconciled to `unknown` without a
> blind second effect. The positive audio path sends and receives exact PCMU
> SRTP plus SRTCP against a separate peer process and verifies replay
> suppression. See the
> [dated evidence](../../docs/evidence/dmd-playback-durable-rtp-network-local-2026-08-30.md).
> This is bounded local/CI evidence only: `independent_peer=false`; the peer is
> a separate process but uses the same implementation. Video/`audio_video`,
> live Dialogic/vendor DMD, protected object gateway/grant redemption/raw
> fetch, database or broker restart, production HA/readiness, final CDR, codec
> decode and KMS/HSM remain false/open. T67 and Phase 7A remain open. The
> dedicated CI job is configured but `NOT_RUN`. The separate 071B result above
> is PASS and does not widen this historical 071A claim. The separate current
> 072B protected-object matrix also does not widen the RTP claim; real Dialogic
> integration and production warm-standby HA remain next. Phase 7A remains open.

> **2026-08-28 causal XMS to RTP matrix:** The three-kind matrix is
> `LOCAL-XMS-RTP-CAUSAL-PARTIAL / PASS` with machine claim
> `local_xms_control_packet_causal_partial`. Each isolated case proves one
> synthetic loopback-TLS XMS POST happened before one packet start for the same
> application action, followed by the exact selected-media packet counts.
> [Dated evidence](../../docs/evidence/dmd-xms-rtp-causal-media-kind-matrix-local-2026-08-28.md).
> This is causal orchestration only: localfixture XMS route material is not the
> actual localnet endpoint/key material. Endpoint/key binding, authenticity,
> requirement satisfaction, live/vendor, durability/CDR, codec decode,
> timeout recovery and production remain false/open; T67 and Phase 7A remain
> open. The corrected v2 rerun uses RunID-namespaced application identities and
> verifies unique run/session/action/request identities across all three cases;
> the causal matrix also verifies unique binding hashes. Pre-fix matrix IDs are
> retained only as explicitly superseded history in the dated evidence.

> **2026-08-28 matrix result:** `make smoke-local-dmd-rtp-network`
> passed `audio`, `video`, and `audio_video` in three sequential isolated
> Compose lifecycles with exact cleanup. The dated record is
> [here](../../docs/evidence/dmd-rtp-media-kind-matrix-local-2026-08-28.md).
> Any later wording that calls this matrix a target or says only
> `audio_video` is proven is historical. Scope remains local/CI-only,
> same-Pion, synthetic UDS, non-durable and non-production; warm standby is
> fenced and passive.


This directory is a local/CI integration fixture for the SMS Platform. It
layers project-owned overrides on the untouched Supabase self-hosted `v0.8.0`
distribution in `deploy/compose/supabase/`. It is not a production manifest:
real sending is locked off, host ports bind only to `127.0.0.1`, and release
images still require per-architecture digests, signatures, scans, and offline
bundle verification.

The normal `core`, `full`, `test`, `observability` and `offline`
profiles now inventory the `media-gateway` binary on its internal health port
8087. That service is deliberately inert: `DMD_MODE=disabled`,
the media-specific loader cannot read `REAL_SEND_ENABLED`, and the service is
projected no API, object-store, Redis, database or provider credential. It also
has no DMD profile/fixture selector, host port or `local_ingress` attachment. The
render validator rejects any extra environment key or topology drift. This is artifact/health packaging, not
normal Dialogic/XMS/RTP activation or production evidence.

`verify-config.sh` delegates `docker compose config --format json` execution to
the bounded Python JSON parser instead of storing rendered JSON in a shell
variable. The parser concurrently drains the producer pipes, retains at most
32 MiB plus the single limit-detection byte, kills an oversized producer, and
checks its exit status before parsing even complete-looking JSON. Producer
stderr and excess stdout are discarded without being rendered. The parser
compares every port record's service, host IP, container target, published
value, protocol and mode against an exact profile allowlist. It also validates
`networks.local_ingress` by JSON path and requires exactly five reviewed service
attachments. Required services, resolved images, callback/telemetry/storage
environment bindings, hardened tmpfs/mounts, and object-store provisioning
commands are checked structurally in that same bounded document. There is no
preflight render or secondary full YAML, `--images`, or `--services`
command-substitution capture; each profile has one Compose config producer.
Fixed diagnostics never print the JSON document, producer command, service
environment, secret values or config bodies. This proves only the rendered
local fixture's host-ingress and bridge boundary. It is not evidence of
production egress gateway, NAT, firewall or CNI deny/allow enforcement.

## Host and Docker boundary

The supported host boundary is Linux on `amd64` or `arm64`, Docker **Server
Engine 28.0.0 or newer**, and the Docker Compose plugin 2.24.4 or newer. The
server version is authoritative; a new client connected to an older daemon is
rejected. Local loopback-publishing assumptions are not accepted on Engine 27
or older.

Every local wrapper resolves both `DOCKER_HOST` and the active Docker context
before Compose receives build contexts, bind-mount paths or generated fixture
secrets. Only a `unix:///...` endpoint is accepted; TCP, SSH and other remote
transports fail closed. `bootstrap.sh` performs this check before its first
Docker use. A Unix socket may itself be implemented by an operator-controlled
proxy, which cannot be attested from the Docker CLI. Do not point an accepted
socket at a remote daemon: this fixture and its generated secrets are local/CI
only.

## First start

Run every command from the repository root:

```sh
deploy/compose/bin/start.sh core
deploy/compose/bin/compose.sh core ps
```

`start.sh` checks Docker, invokes the idempotent bootstrap, applies project
migrations, provisions least-privilege runtime login roles, provisions the
fixed local GoTrue identities, applies local seeds, reruns the Redpanda topic
policy reconciler, starts the selected profile, and waits for its services to
become ready. `bootstrap.sh` atomically
creates `deploy/compose/.local/.env` and
`deploy/compose/.local/demo-credentials.env`, both with mode `0600` and random
local-only values. The second file contains the shared demo password plus the
one-time API-key and SMPP fixtures; SQL receives only their hashes. No helper
prints secret values. Re-running bootstrap preserves both files and refreshes
only the public web runtime configuration. Every Compose invocation scans for
missing, short, placeholder, known upstream demonstration, or wrongly
permissioned secrets and refuses non-local environments.

On first creation, bootstrap also generates the official Supabase asymmetric
auth set: an EC P-256 private signing JWK plus the legacy oct key in
`JWT_KEYS`, the matching verification set in `JWT_JWKS`, opaque API keys, and
ES256 compatibility JWTs. The set is generated once and cryptographically
validated on every bootstrap; a partial set fails closed and is never silently
repaired or rotated. When host Node.js 16+ is unavailable, the exact locked
Node image runs read-only, capability-free, and without a network. Auth signs
new user sessions with ES256; PostgREST, Realtime, Storage, and Functions
receive the reviewed JWKS variables. Legacy HS256 anon/service keys remain
scoped to Supabase gateway compatibility and are not placed in the common Go
application environment.

The first database start is ordered as follows:

```text
PostgreSQL healthy -> Auth healthy -> project migrations
                    -> per-service runtime roles -> fixed GoTrue users
                    -> hash-only local seeds
                    -> PostgREST and application containers
```

The migration, runtime-role, and seed jobs use `psql` from the same exact
official Supabase PostgreSQL 17 image as the database. Migration and seed jobs
atomically record reviewed file SHA-256 values in
`supabase_migrations.sms_project_migrations` and
`supabase_migrations.seed_history`. A second run is a no-op; changing an
already-applied file is a hard failure. Both jobs receive the password through
a private passfile, never a command-line URL, and are restricted to `local` or
`ci`. `start.sh` runs these checks on every start, then accepts only healthy
services and reviewed one-shot jobs that exited zero. The role job creates
separate SCRAM login identities for control, ingest, compliance, billing,
routing, delivery receipts, archive, and audit writing. Each identity inherits
exactly one matching `svc_*` group and is denied superuser, owner, role-creation,
database-creation, replication, and RLS-bypass capabilities. Application
containers receive only their service-specific URL; the shared environment has
no PostgreSQL credential.

`local-auth-user-runner` is enabled only for `local` and `ci`. It calls the
internal GoTrue Admin API with deterministic UUID/email pairs for the platform
administrator and the owner, admin, finance, compliance, operator, analyst,
and developer demo users. A UUID/email collision fails closed. Existing exact
users are reconciled idempotently to the current local demo password. The
service-role key is scoped to this one-shot container and is never persisted
in seed SQL or emitted to logs.

## Profiles

| Profile | Purpose |
|---|---|
| `core` | PostgreSQL 17, Auth, PostgREST, Storage, Supavisor, Redis, Redpanda, internal S3 fixture, application health shells, web shell, and local gateway. |
| `full` | Core plus Studio, Realtime, Functions, Meta, ClickHouse, Mailpit, and ClamAV. |
| `test` | Core plus testable full dependencies (without operator Studio/Meta), isolated project name, random host ports, and tmpfs-backed state for CI. Set a unique `COMPOSE_TEST_RUN_ID`. |
| `observability` | Full plus OpenTelemetry Collector, Prometheus, Loki, Tempo, and Grafana. |
| `offline` | Observability topology with every pull policy set to `never` and `up --no-build`; missing imported images fail closed. |

### Standalone media evidence fixtures

#### Current protected object gateway network — 2026-08-30 local PASS

`compose.media-object-gateway-network-fixture.yaml` is a standalone,
local/CI-only evidence overlay. The guarded
`make smoke-local-media-object-gateway-network` runner pins its rendered
topology and source snapshot, uses real PostgreSQL + MinIO, starts the object
gateway with TLS 1.3 mTLS, and performs two coordinated fetch attempts against
one exact 16,044-byte WAV object. The accepted result is `[200,409]`, one body
with SHA-256
`56d4af65701c26df20bd4021eda95b6e830348ce3a746086079fe89285548dc9`,
durable served/succeeded `1/1`, no locator material, and positive durable
readback. Exact cleanup removes its containers, networks, volumes, per-run
image and tmpfs material.

This fixture proves only
`protected-object-gateway-real-postgresql-minio-mtls-local-ci-only`. It does
not prove external XMS receipt, RTP packet transmission or audible/visible
playback, live Dialogic, independent peer/key custody, production KMS/HSM,
video/`audio_video` capacity, aggregate spool budgeting, production filesystem
quota, production HA, load/security/customer acceptance, T67 or Phase 7A.
Bounded service-scoped 072A aggregate admission is separately PASS. The next
slice is 072B durable video/`audio_video`; 072 as a whole is not PASS. Real
Dialogic and production HA follow it.

**Evidence snapshot:** 2026-08-26

`compose.media-network-fixture.yaml` is an evidence-only Compose project. It is
not an overlay for, and must not be combined with, any normal `core`, `full`,
`test`, `observability`, or `offline` application profile. The guarded runner
builds an ephemeral pinned image, validates the rendered topology, and cleans
the exact containers, network, tmpfs volumes, and image after the run.

`make smoke-local-media-network` passed with a direct two-party SIP offer/answer
and bidirectional synthetic audio/video SRTP plus separately protected compound
SRTCP. The offerer and answerer were distinct processes, containers, and
network namespaces attached only to one internal, non-attachable,
no-masquerade bridge; no host port was published. Both endpoints use Pion, so
this is separate-container same-implementation evidence, not XMS 1PCC/3PCC or
independent-implementation UDP interoperability.

`make test-libsrtp-interop` separately passed Pion SRTP v3.0.12 to Cisco
libSRTP v2.8.0 crypto interoperability. Its peers are separate processes in the
same container and communicate over a pipe; it is independent-crypto evidence,
not UDP or network-namespace evidence. Neither PASS proves decodable video,
DMD-triggered orchestration, a live Dialogic/DMG/XMS node, or integration into
the ordinary local application stack.

`compose.dmd-rtp-network-fixture.yaml` is a standalone evidence project.
`make smoke-local-dmd-rtp-network` now runs the corrected sequential
`audio|video|audio_video` matrix. Each isolated lifecycle uses RunID-namespaced,
cross-case-unique session/action/request identities and binds the application
action to its exact receiver-verified packet scope; unselected media remain
absent/zero. A container-local 0600 Unix socket carries the synthetic trigger.
Offerer and answerer remain distinct processes, containers and network
namespaces on an internal no-host-port bridge, but both endpoints use Pion.
The 2026-08-26 single-`audio_video` run is historical only. Codec decode,
independent peer, durable state/final CDR, live Dialogic and production
readiness remain unproven; this project is forbidden from normal profiles.

#### Current three-kind DMD packet matrix — 2026-08-28 local PASS

The corrected bounded runner uses three sequential, isolated Compose lifecycles
rather than three actions sharing one project state. Every lifecycle gets a
fresh run/session/action/request-hash and endpoint lifecycle, verifies
its output, and completes exact container/network/volume/evidence cleanup before
the next kind starts:

| Kind | Audio per direction | Video per direction |
|---|---|---|
| `audio` | 3 PCMU RTP + 1 SRTCP | absent stream/codec; counters 0 |
| `video` | absent stream/codec; counters 0 | 3 H.264-signalled synthetic RTP + 1 SRTCP |
| `audio_video` | 3 PCMU RTP + 1 SRTCP | 3 H.264-signalled synthetic RTP + 1 SRTCP |

The accepted matrix also ran production and fenced warm-standby pre-I/O
negative probes per kind. Warm standby remains passive and is preferred over
active-active; it owns no DMD consumer/control/SIP/RTP effect before promotion.
This is same-Pion, synthetic-UDS, non-durable local evidence; it does not prove
vendor DMD/XMS transport, codec decode, final CDR, live Dialogic, promotion or
production readiness. The 2026-08-26 single-`audio_video` run is historical;
the current result is recorded in
[`dmd-rtp-media-kind-matrix-local-2026-08-28.md`](../../docs/evidence/dmd-rtp-media-kind-matrix-local-2026-08-28.md).

`REQ-MEDIA-DMD-001` remains the fail-closed discovery/profile-selection
requirement and its `dmdprofile` package is resolver-only.
`REQ-MEDIA-DMD-RTP-001` is the separate positive-delivery requirement; it stays
open until the selected DMD profile is durably orchestrated through an
audio/video session and independently reconciled media state/CDR.

### Rendered ingress contract

All six logical port records must have `host_ip=127.0.0.1`, `protocol=tcp` and
`mode=ingress`. Missing `host_ip` is rejected rather than interpreted as
`0.0.0.0`. Fixed profiles (`core`, `full`, `observability`, `offline`) and the
ephemeral test profile differ only where shown:

| Service | Target | Fixed published | Test published |
|---|---:|---:|---:|
| `api-gw` | 8000 | 54321 | ephemeral (`published` absent) |
| `local-gateway` | 8080 | 8080 | ephemeral (`published` absent) |
| `provider-gateway` | 8084 | 58084 | 58084 |
| `smpp-server` | 2775 | 2775 | 2775 |
| `supavisor` | 5432 | 54322 | ephemeral (`published` absent) |
| `supavisor` | 6543 | 6543 | ephemeral (`published` absent) |

No other port record, duplicate, UDP protocol, target, mode or extra port field
is accepted. Labels and unrelated scalar strings cannot satisfy the structural
check. `local_ingress` must render as a `bridge` with exactly
`com.docker.network.bridge.enable_ip_masquerade=false`, effective
`internal=false`, and attachments only from `api-gw`, `local-gateway`,
`provider-gateway`, `smpp-server` and `supavisor`. Compose omits an explicit
`internal: false` from normalized JSON, so absence and the JSON boolean `false`
are treated identically.

Examples:

```sh
deploy/compose/bin/start.sh full
COMPOSE_TEST_RUN_ID=pr-123 deploy/compose/bin/start.sh test
deploy/compose/bin/compose.sh observability config --quiet
deploy/compose/bin/offline-verify.sh
deploy/compose/bin/start.sh offline
```

The `observability` and `offline` wrappers select the local OTLP/HTTP base
endpoint `http://otel-collector:4318`, full trace sampling, and a five-second
metric export interval. The collector accepts protobuf traces and metrics,
applies bounded memory/batch processors, publishes metrics for Prometheus on
`otel-collector:8889`, and forwards traces to Tempo. It deliberately has no
application-log or debug exporter: JSON application logs remain on stdout and
can be correlated to Tempo with `trace_id`/`span_id`. The `core`, `full`, and
`test` profiles keep the endpoint empty, so they do not perform telemetry
network I/O.

See [the telemetry runbook](../../docs/runbooks/telemetry-pipeline.md) for the
signal catalog, PII/cardinality boundary, Explore queries, production TLS
contract, and loss/backpressure diagnosis.

The [metric producer inventory](config/prometheus/metric-producers.yaml)
is validated against all 16 Go OpenTelemetry constructors. Dashboards 01-03 and 05
and five loaded alerts are producer-backed operational surfaces. Dashboards 04 and 06-11
are tagged `planned-non-operational`; 10 source-less alert rules are loaded with
the same explicit status. Static validation is
truth-aware, while production validation with `--site-values` rejects any such
loaded non-operational safety rule. This separates a source/config check from a
production-readiness claim; it does not disable those rules.

## Local endpoints

After a healthy core start:

- Web route shell: <http://app.sms.localhost:8080>
- API route: <http://api.sms.localhost:8080>
- Direct Supabase gateway: <http://127.0.0.1:54321>
- PostgreSQL via Supavisor: `127.0.0.1:54322`
- Transaction pooler: `127.0.0.1:6543`
- Customer SMPP fixture (plaintext, local only): `127.0.0.1:2775`
- Studio in `full`: <http://studio.sms.localhost:8080>
- Mailpit in `full`: <http://mail.sms.localhost:8080>
- Grafana in `observability`: <http://grafana.sms.localhost:8080>

The customer SMPP fixture deliberately uses plaintext only inside the local
profile and binds its host port to loopback. Staging and production require a
reviewed certificate/key pair and reject this fixture flag. Real sending
remains disabled for every local profile.

The local provider callback fixture is exposed only on
`127.0.0.1:58084`. Bootstrap generates its independent random 32-byte
base64url authentication key in the guarded `0600` local environment file;
the key is never a production callback mechanism and production startup
rejects it.

`redpanda-topic-init` creates every AsyncAPI main and DLQ address before an
application starts, with the contract retention periods and replication factor
one. Because `create --if-not-exists` cannot repair an existing topic, the same
run idempotently resets `compression.type=producer` on exactly the reviewed
main/DLQ allowlist; any alter failure exits nonzero and blocks dependent
applications. `start.sh` explicitly reruns this reconciler even when Compose
retains a previously successful one-shot container. The integration gate
mutates one topic to `gzip`, reruns init, and requires the exact topic matrix
and producer codec policy to be restored. Partition counts are deliberately
reduced for the single-shard, 768 MiB local/CI fixture. The production starting
counts remain the `x-partitions` values in
`contracts/asyncapi/platform-events-v1.yaml`; production operators must
provision those counts with replication factor three and least-privilege ACLs
before workloads are enabled.

## Verification and lifecycle

```sh
# Validate scripts plus every rendered profile without starting containers.
deploy/compose/bin/verify-config.sh

# Verify public EC P-256 JWKS and a real ES256 password-login session.
deploy/compose/bin/smoke-es256.sh core

# Verify the deterministic owner login, then exercise its real JWT through the
# gateway/PostgREST profile, membership, and permission RPCs. Tenant B must
# return no effective permission for the tenant A owner.
make smoke-local-identities PROFILE=core

# Verify authenticated callback persistence and exact-replay idempotency.
make smoke-provider-callback PROFILE=core

# In full, apply a unique authenticated provider inbound callback, require its
# exact replay outcome, then prove signed receiver delivery and broker dedupe.
make smoke-local-webhook

# Run the real full-profile message-flow preflight. This currently exits
# nonzero at the explicit reviewed blockers described below.
make smoke-local-message-flow

# Reconcile one report export across PostgreSQL, ClickHouse and MinIO. This is
# a worker data-plane smoke; it does not test the HTTP/JWT boundary.
make smoke-local-report


# Through the seeded owner's existing consent RET RPC, create a fresh
# allowlisted audit event and reconcile its hash-chain manifest, archive
# outbox, and versioned MinIO Object-Lock COMPLIANCE artifact.
make smoke-local-archive

# Standalone media evidence. Prepare the guarded local test environment first;
# none of these runners becomes a service in the normal application profiles.
make prepare-local PROFILE=test
make smoke-local-dmd-rtp-application
make smoke-local-dmd-rtp-network
make smoke-local-dmd-xms-rtp-causal-network
make smoke-local-dmd-t67-unified-network
make smoke-local-media-network
make test-libsrtp-interop

# Parse all local smoke scripts and enforce their mutation, scope, replay, and redaction
# boundaries without requiring a running stack.
make test-local-smokes

# Print only the guarded credential-file path (never its contents).
make local-credentials-path

# Inspect jobs without exposing their environment.
deploy/compose/bin/compose.sh core logs migration-runner runtime-role-runner local-auth-user-runner seed-runner

# Prove migration, role, and seed idempotence against the running local database.
deploy/compose/bin/compose.sh core run --rm --no-deps migration-runner
deploy/compose/bin/compose.sh core run --rm --no-deps runtime-role-runner
deploy/compose/bin/compose.sh core run --rm --no-deps local-auth-user-runner
deploy/compose/bin/compose.sh core run --rm --no-deps seed-runner

# Stop containers while retaining named volumes and generated secrets.
deploy/compose/bin/compose.sh core down --remove-orphans

# Destructive local reset: volumes only, generated secrets are retained.
make reset-local CONFIRM=local-only PROFILE=core

# Incident recovery: delete local volumes and replace every generated secret.
make rotate-local-secrets CONFIRM=rotate-local-only PROFILE=core
```

The `smoke-local-dmd-t67-unified-network` target is strictly local/CI-only. It
is a matrix wrapper that creates one deterministic manifest-pinned tmpfs source
snapshot, generates three unique child run IDs, and runs `audio`, `video`
and `audio_video` sequentially in isolated lifecycles. Snapshot and private
input pins are checked around every case; credential digests remain private.
Only after all case output, pin, canonical-v3 and cleanup checks pass may the
wrapper print one JSON line. Each child joins the application-owned unified
T67 runner to the real local PostgreSQL
17.6 and Redpanda graph, a loopback TLS XMS control adapter, and a distinct
SRTP/SRTCP packet peer. Its read-only verifier accepts only durable rows created
through the application/broker path and checks that fixture-scoped CDR,
CDR-lineage, and playback-final-CDR-authorization rows remain absent while
`final_cdr_claimed` stays false. A separate invocation of the same runner image
uses `SITE_ROLE=warm_standby`, `network_mode:none`, no dependency graph, and no
database, broker, key, identity, media, or evidence volume; exit code `1` is
required before the primary path starts. This target is not live/vendor
Dialogic evidence, production or HA acceptance, ICE/TURN proof, codec decode
proof, or final-CDR evidence.

`same_source_snapshot_verified` is an acceptance-boundary manifest claim,
not mount immutability against a hostile same-UID process.
`resource_cleanup_verified` covers exact run-scoped Compose resources, image
tags/labels and bounded temp paths, not host-wide Docker/BuildKit caches.
Video-only uses the closed application selector `video`; the synthetic XMS
fixture's `audiovideo` wire value does not imply audio packets or vendor
compatibility.

`smoke-local-webhook` is repeatable even when its seeded canary was completed
by an earlier receiver process. Each invocation checks the exact seeded
endpoint/delivery/outbox contract, creates a fresh PII-free provider inbound
request, and calls the authenticated
`/internal/v1/provider/callbacks/inbound` boundary. The first byte-exact request
must return `applied`; the immediate duplicate must return `replay` with the
same resource ID. The callback transaction itself creates the single inbound
receipt/message, `inbound.received.v1` outbox, customer webhook delivery and
`webhooks.pending.v1` outbox. The smoke observes those records through a
read-only database session, waits for the signed receiver body hash and
`delivery_count=1`, republishes that exact webhook broker record, and requires
the durable/receiver state to remain unchanged. It never calls the internal
webhook scheduler directly, has a bounded timeout, and prints neither callback
body, customer body, callback key nor projected webhook secret. The receiver
is an internal full-profile loopback fixture, not an external endpoint or
production acceptance test.

`smoke-local-report` enqueues one export through the least-privilege report
runtime, then reconciles the durable PostgreSQL job/snapshot/receipt,
ClickHouse projection, versioned MinIO CSV object and balanced ledger under
one global deadline. Its post-completion replay must return the same durable
job identity, original `requested_at` and artifact references without duplicate
rows or objects. S3 uses the lowercase-hex SHA-256 application contract and
converts it to the required Base64 wire checksum at the presign boundary.
The success line deliberately includes
`scope=report_worker_data_plane http_auth=not_tested`; the smoke is not HTTP/JWT,
production credential/TLS/load, fiscal or production reconciliation evidence.

`smoke-local-archive` first proves that the seeded tenant owner has the active
`compliance.consent.manage` grant, then invokes only
`compliance.control_apply_ret` as the least-privilege local control runtime.
It never inserts or updates a table directly. A unique, non-routable recipient
token causes a current allowlisted `compliance.consent_ret_recorded` audit event;
the smoke requires the exact RPC replay to be idempotent and waits under one
global deadline for the archive worker. It reconciles the audit job, hash-chain
link, immutable evidence manifest, generated-object row and archive outbox,
then independently reads MinIO metadata and bytes to prove a versioned
Object-Lock `COMPLIANCE` object with legal hold and matching retention, size and
SHA-256. This is a local worker data-plane fixture with an HMAC envelope; it
does not test HTTP/JWT authorization, production KMS, production object storage,
or production WORM governance.

The live local run passed with
`scope=archive_worker_data_plane http_auth=not_tested production_worm=not_tested local_fixture_sealer=true`.
The fixture proved the versioned MinIO `COMPLIANCE`/legal-hold path; its HMAC
sealer is not production KMS and does not close production object-storage/WORM
credentials, policy, governance or target acceptance. The first live attempt
also exposed PostgreSQL `42601` from one extra `)` in the repository's
19-argument completion `SELECT`; the corrected `$19)` suffix now has a focused
query-shape regression test. The verified deployment gate is 100 Phase 8 tests
plus ten local smoke-contract tests and the pinned Helm render.

`local-webhook-receiver` shares the `pipeline-webhook` network namespace. Its
health probe therefore verifies both its own loopback listener and the
worker's `/health/ready` endpoint. The webhook smoke also compares the
receiver's Docker network binding with the current worker container ID and
fails closed if a worker-only recreate left the receiver attached to the old
namespace. Recreate this pair together after either image or service changes;
the command retains every named volume and generated secret:

```bash
deploy/compose/bin/compose.sh full up -d --no-deps --force-recreate --wait \
  pipeline-webhook local-webhook-receiver
```

`smoke-local-message-flow` performs real, redacted preflights for the exact IAM
runtime function catalog, a positive tenant-A TRY available balance, and the
same canonical provider UUID in quote, routing, and mock gateway containers.
It then fails closed with
`local compliance decision writer is not implemented/reviewed`: the repository
currently has a pipeline decision reader but no approved runtime writer
composition for `dispatch_decisions`. That writer requires privilege-bearing
SQL/RPC/grants and is reviewer-blocked security work, not an ordinary local code
gap. The script does not invent a writer or write decision rows directly.
Removing that source-level guard requires a
reviewed implementation change. Once that boundary exists, the already
bounded path uses real local password login, HTTP message idempotency replay,
the actual provider attempt/message ID, the local mock provider's synchronous
`immediate_delivered` DLR bridge, and exact hold, balanced-ledger and single
webhook-delivery observations. It then reads the exact published
`messages.dispatch.v1` outbox key/payload through a read-only session, validates
the full envelope, republishes the same bytes with `rpk`, waits for the provider
consumer offset and reasserts every durable/receiver count. This retained body
is contract-tested but currently unreachable behind the reviewed guards; it is
not a passing full message-flow or production acceptance record.

`reset.sh` rejects the request unless the explicit confirmation is present and
the generated environment still passes every local-only guard. Do not bypass
these wrappers with raw Compose commands. Secret rotation is intentionally a
separate, stronger confirmation: it irreversibly deletes this project's named
volumes and the previous local-only secret files. It first quarantines those
files, generates and validates complete replacements, restores the old files
if bootstrap fails, and removes the quarantined copies only after success. Back up
any disposable development data you need before approving this command; the
deleted volumes are not recoverable through the wrapper.

See `IMAGE_SOURCES.md` for exact development tags and the production digest
boundary. Production deployment, primary/fenced-warm-standby promotion/failback, backup/restore, and
signed OCI release manifests belong to later deployment phases, not this file.
