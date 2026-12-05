# Phase 8 offline installation runbook

## Purpose and boundary

Transfer an approved production release into an isolated environment using only
pre-existing local artifacts. The repository builds and verifies a deterministic
bundle; it does not contact a registry, package service, transparency log or
cluster, and it does not install data-plane operators. Artifact acquisition,
release signing, trust-root approval and target installation happen on separately
controlled hosts.

## Risks and stop conditions

Stop for a symlink/path traversal, an existing output target, noncanonical
manifest, SHA-256 mismatch, missing `amd64` or `arm64` platform, floating image
reference, noncanonical/mismatched attestation, empty/invalid detached signature,
invalid/missing SBOM, unapproved or hash-mismatched external trust material, an
unpinned OpenSSL binary, or missing external dependency package.

## Diagnosis and preparation

1. On the connected release host, acquire every OCI archive, Helm chart/CRD and
   external operator package under change control. Record origin, digest and
   license. Export SPDX or CycloneDX JSON for both image architectures.
2. On the authorized signing system, create the exact canonical attestation from
   `deploy/offline/image-platform-attestation.schema.json` for each platform and
   sign its bytes using the approved release key and `openssl-dgst-sha256` policy.
   Record signer policy/custody evidence; do not copy the private key.
3. Place only OCI archives, SBOMs, canonical attestations, detached signatures
   and other release artifacts under one new source directory. Do not use symlinks.
   Create `bundle-input.json` from `deploy/offline/bundle-input.example.json` and
   validate it against `bundle-input.schema.json`.
4. Build to a new exact absolute target; the confirmation path must be identical:

   ```bash
   python3 scripts/phase8_build_offline_bundle.py \
     --source "$ABSOLUTE_RELEASE_SOURCE" \
     --output "$ABSOLUTE_NEW_BUNDLE" \
     --confirm-output "$ABSOLUTE_NEW_BUNDLE"
   ```

5. Build a second time into another new directory and compare bundle SHA-256
   values. A difference with identical inputs is a stop.

## Transfer and mutation

Use approved write-protected media with chain-of-custody logging. At each
boundary recompute the entire bundle SHA-256 and compare it to the approved
release record. Independently provision the reviewed OpenSSL binary and PEM
public key or certificate on the isolated verification host; neither may come
only from the bundle. Compare both to SHA-256 values obtained through the
separate trust channel, then run:

```bash
python3 scripts/phase8_verify_offline_bundle.py \
  --bundle "$ABSOLUTE_LOCAL_BUNDLE" \
  --checksum-file "$ABSOLUTE_LOCAL_BUNDLE.sha256" \
  --expected-bundle "$ABSOLUTE_LOCAL_BUNDLE" \
  --openssl-binary "$ABSOLUTE_PINNED_OPENSSL" \
  --openssl-sha256 "$APPROVED_OPENSSL_SHA256" \
  --trusted-public-key "$ABSOLUTE_EXTERNAL_RELEASE_PUBLIC_KEY" \
  --trusted-material-sha256 "$APPROVED_TRUST_MATERIAL_SHA256"
```

Use `--trusted-certificate` instead of `--trusted-public-key` only when the
reviewed external trust artifact is the exact pinned certificate. The verifier
streams without extracting the bundle and cryptographically checks every
platform attestation. A certificate is a directly pinned public-key carrier;
this tool does not validate chain, revocation, signing time or signer policy,
parse the OCI graph to resolve declared digests, apply cosign identity/transparency
policy, or authenticate non-image artifacts.
Stage artifacts only into a new, explicitly reviewed directory or local registry
namespace; never overwrite an existing release.
Compare every staged digest with `manifest.json` before making it selectable.

Install data-plane dependencies using their supplied pinned offline packages and
vendor runbooks. Record artifact/configuration checksums and real readiness
evidence. Then follow the production deployment runbook with registry/network
endpoints mapped to the isolated environment.

## Verification

Prove there were no network calls using the isolated host's network controls and
audit logs. Verify bundle and per-file hashes, both architectures, SBOM parsing,
detached signature result and pinned trust identity, external dependency readiness,
rendered Kubernetes policies,
image IDs and application/provider canary. Record verification artifacts in your
release log (see [Production Readiness Checklist](../guides/release-handover-checklist.md)).

## Rollback

Do not overwrite or delete the previous approved release. If staging fails,
quarantine the new target/media, retain hashes and logs, and keep the current
release selected. If deployment has started, disable external effects first and
follow the production rollback procedure. Never silently substitute an online
artifact.

## Escalation

Escalate any digest/signature/SBOM mismatch, unlicensed component, unexpected
network event, media custody gap, unsupported architecture or unready external
dependency to security, release engineering and the dependency owner. Treat a
trust-root ambiguity as a failure.

## Follow-up

Store the input manifest, deterministic bundle/checksum, independent rebuild
result, cryptographic verification results, media custody, staged digest report
and operator identities in immutable evidence storage. Local verification does
not prove cluster readiness, provider reachability or RPO/RTO.
