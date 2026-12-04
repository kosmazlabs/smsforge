# Local Compose image provenance

This directory is a local/test manifest, never a production manifest. Exact
tags below define the tested development set. Before any production use, every
tag must be resolved to a multi-architecture manifest digest and the selected
`linux/amd64` and `linux/arm64` child digests must be recorded, signed, scanned,
included in the offline OCI bundle, and exercised by restore/smoke tests.

| Component | Exact local image | Official evidence |
|---|---|---|
| Supabase | vendored `self-hosted/v0.8.0` image set | <https://github.com/supabase/supabase/tree/self-hosted/v0.8.0/docker> |
| PostgreSQL | `supabase/postgres:17.6.1.136` | vendored Supabase v0.8.0 Compose and `versions.lock` |
| ES256 bootstrap fallback | `node:24.19.0-bookworm-slim` | <https://hub.docker.com/_/node> |
| Redis | `redis:8.10.0-alpine3.23` | <https://hub.docker.com/_/redis> |
| Redpanda | `docker.redpanda.com/redpandadata/redpanda:v26.1.17` | <https://docs.redpanda.com/streaming/26.1/get-started/quick-start/> |
| ClickHouse | `clickhouse/clickhouse-server:26.3.17.110` | <https://hub.docker.com/_/clickhouse> |
| Local S3 server | `minio/minio:RELEASE.2025-07-23T15-54-02Z` | <https://github.com/minio/minio/releases/tag/RELEASE.2025-07-23T15-54-02Z> |
| Local S3 client | `minio/mc:RELEASE.2025-08-13T08-35-41Z` | <https://github.com/minio/mc/releases/tag/RELEASE.2025-08-13T08-35-41Z> |
| Mailpit | `axllent/mailpit:v1.30.7` | <https://github.com/axllent/mailpit/releases/tag/v1.30.7> |
| ClamAV | `clamav/clamav-debian:1.5.4` | <https://docs.clamav.net/manual/Installing/Docker.html>; registry manifest `sha256:967334b92d1782e4d1314ddf903ae537d26792d21c9a39adecb8ac9757980514` includes `linux/amd64` and `linux/arm64` |
| OpenTelemetry Collector | `otel/opentelemetry-collector-contrib:0.157.0` | <https://github.com/open-telemetry/opentelemetry-collector-contrib/releases/tag/v0.157.0> |
| Alertmanager | `prom/alertmanager:v0.33.1` | <https://github.com/prometheus/alertmanager/releases/tag/v0.33.1> |
| Prometheus | `prom/prometheus:v3.12.0` | <https://github.com/prometheus/prometheus/releases/tag/v3.12.0> |
| Loki | `grafana/loki:3.7.4` | <https://github.com/grafana/loki/releases/tag/v3.7.4> |
| Tempo | `grafana/tempo:3.0.2` | <https://github.com/grafana/tempo/releases/tag/v3.0.2> |
| Grafana | `grafana/grafana:13.1.4` | <https://github.com/grafana/grafana/releases/tag/v13.1.4> |

`bin/validate-image-contract.py` performs no registry or network calls. It
requires the ClamAV value in `versions.lock` and every effective Compose layer
to remain the exact official Debian `1.5.4` image above, rejects any explicit
architecture pin or legacy `clamav/clamav` name, and locks the recorded
amd64/arm64 manifest evidence. It validates repository consistency only; a
dependency refresh must still re-resolve and independently verify registry
manifests before updating the recorded digest.

The MinIO community image is intentionally restricted to an internal Docker
network with no host port. It is a compatibility fixture, not the planned
production Ceph/RGW implementation. Re-evaluate or replace this fixture during
each dependency refresh; never promote it into Kubernetes/production assets.

Application images use exact toolchains from the repository `versions.lock`.
They remain local `:dev` images until CI publishes immutable digests. The web
build uses the repository root `pnpm-lock.yaml` with `--frozen-lockfile`.
