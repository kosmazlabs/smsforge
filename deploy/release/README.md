# Release evidence inventory

The exact eight-image cross-surface audit and remaining independent OCI
promotion boundary are recorded in
[the consolidated local evidence](../../docs/evidence/production-media-packaging-standby-cdr-local-2026-08-30.md).
Its local PASS is an inventory/tooling result, not a signed candidate release
or production approval.

`scripts/phase8_build_release_evidence.py` creates a deterministic inventory for
one candidate release. It binds all eight production image names, the multi-arch
manifest and `amd64`/`arm64` digest declarations, actual SPDX/CycloneDX SBOM
bytes, the migration chain, a clean committed Git tree and the required release
evidence files into canonical JSON plus a SHA-256 sidecar.

Those eight names are also the only accepted keys under the production Helm
chart's `images` map. The seven Go images are built independently with the
matching `SERVICE` argument and each contains one executable at
`/app/service`; the web image contains nginx. Helm maps `provider-canary` to
the `provider-gateway` image and every pipeline Deployment to
`pipeline-worker`, without creating a ninth image identity. `media-gateway`
has its own image and dual-platform SBOM records; its production Deployment
remains deliberately fenced at zero replicas in this release.
SBOM parsing accepts only SPDX 2.3 or CycloneDX 1.6 JSON with their required
document identity, data-license/serial, creation metadata, subject and non-empty
package/component inventory. The described SPDX package or CycloneDX metadata
component must name the exact logical image and carry the exact `amd64`/`arm64`
architecture binding. Each platform record contains its declared image
digest and the SHA-256 of the exact validated SBOM bytes. That association is an
inventory binding, not a signed image attestation and not proof that the declared
digest was resolved from a registry.

The input and every referenced file live under one staging directory. The input
uses an absolute path whose parent chain and final component must not be symlinks;
referenced paths are canonical POSIX-relative, bounded regular files opened
without following parent or final symlinks. Traversal, duplicate paths,
placeholder/within-image repeated digests and missing production images fail
closed. Every OCI repository basename must equal its logical image name; repository,
manifest digest and per-architecture digest aliases across the eight images are
rejected. Repositories are lowercase and tag-, digest-, scheme- and query-free;
an explicit registry port is allowed. The source repository must have a real
`HEAD`, no staged, modified, deleted or untracked files, and no assume-unchanged,
skip-worktree, unmerged or submodule index entries. The working migration set and
chain must exactly equal the captured `HEAD` blobs. Output must be new, absolute
and outside that repository. Its parent must be owned by the effective user,
must not be group/world-writable and must have no symlink component. Both files
are completed and fsynced under a pinned parent dirfd; the checksum is published
with no-overwrite semantics before the manifest final name becomes visible.

At least one evidence record of each kind is mandatory:

- `build-provenance`
- `configuration`
- `license-report`
- `security-scan`
- `signature-verification`
- `test-report`

Example invocation:

```sh
make release-evidence \
  RELEASE_INPUT=/absolute/release-staging/release-input.json \
  RELEASE_OUTPUT=/absolute/release-output/release-evidence.json
```

The generated manifest says `production_release_approved=false`. Image digests
are recorded as declared rather than registry-resolved, and evidence files are
hash-bound rather than semantically accepted. A reviewer must independently
verify OCI graph resolution, signature identity/issuer/transparency policy,
scanner and test results, licensing, target configuration and operational
acceptance before signing or promoting the release.

The Helm site validator independently enforces the same eight logical repository
basenames and unique runtime image digests. This repository does not yet carry a
signed release-manifest reference in site values, so proving those Helm digests
equal the independently registry-resolved release-evidence platform graph remains
an explicit external promotion gate.
