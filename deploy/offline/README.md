# Deterministic offline bundle

The current eight-image audit and the verifier's explicit OCI/top-level
metadata boundary are recorded in
[the consolidated local evidence](../../docs/evidence/production-media-packaging-standby-cdr-local-2026-08-30.md).
The local PASS is not an independently resolved or production-approved bundle.

`bundle-input.example.json` is a schema-valid, exact-eight structural template
only. Its deterministic sample digests are not registry-resolved production
identities and must never be promoted or signed as release evidence.

The Phase 8 builder consumes only files already present below one absolute local
source directory. It imports no network library, resolves no registry, downloads
nothing and never creates a key or signature. Format v2 requires exactly the eight
logical production images; every `amd64` and `arm64` platform must have an OCI
archive, strict SPDX 2.3 or CycloneDX 1.6 JSON SBOM whose subject names that exact
image and architecture,
canonical image-platform attestation and detached signature. Helm charts, CRDs
and externally supplied operator packages belong in `artifacts`.

## Signed attestation contract

Each `attestation` file must be UTF-8 JSON encoded with lexicographically sorted
keys, no insignificant whitespace, and exactly one trailing newline. Its exact
fields are defined by `image-platform-attestation.schema.json`:

- schema `sms.phase8.image-platform-attestation.v1`;
- signature algorithm `openssl-dgst-sha256`;
- image name and `amd64` or `arm64` architecture;
- declared multi-architecture manifest digest and platform OCI digest;
- SHA-256 of the actual OCI archive and actual SBOM bytes.

The detached signature is the result of signing those exact canonical bytes.
For example, an authorized release-signing system can run
`openssl dgst -sha256 -sign ...`; only the attestation and detached signature
enter the bundle source.
The private key must never be copied there. The builder recomputes the OCI and
SBOM hashes and rejects noncanonical, stale or mismatched attestations before
packaging, but intentionally does not decide whether the signing key is trusted.

The builder emits an uncompressed USTAR archive with sorted members, canonical
manifest JSON, fixed owner/mode/mtime and a sibling SHA-256 file. Output must be
a new absolute path and `--confirm-output` must match it exactly. Duplicate file
inputs, duplicate JSON keys, missing/extra image names, cross-image digest aliases,
symlinks, traversal, empty files, unsupported or mismatched-subject SBOMs
and role-specific size-limit violations fail closed.

```bash
python3 scripts/phase8_build_offline_bundle.py \
  --source /absolute/local/release-input \
  --output /absolute/local/output/sms-platform-1.0.0.tar \
  --confirm-output /absolute/local/output/sms-platform-1.0.0.tar
```

## Cryptographic verification and trust boundary

Verification requires an absolute local OpenSSL binary plus its independently
recorded SHA-256, and exactly one external PEM public key or PEM X.509
certificate plus its independently recorded SHA-256. The trusted material is a
verifier input and is never read from the bundle. A certificate is treated as a
directly pinned public-key carrier; this tool does not perform PKI chain,
revocation, transparency-log, signing-time or identity-policy validation.

```bash
python3 scripts/phase8_verify_offline_bundle.py \
  --bundle /absolute/local/output/sms-platform-1.0.0.tar \
  --checksum-file /absolute/local/output/sms-platform-1.0.0.tar.sha256 \
  --expected-bundle /absolute/local/output/sms-platform-1.0.0.tar \
  --openssl-binary /absolute/pinned/openssl \
  --openssl-sha256 "$APPROVED_OPENSSL_SHA256" \
  --trusted-public-key /absolute/external/release-public-key.pem \
  --trusted-material-sha256 "$APPROVED_TRUST_MATERIAL_SHA256"
```

Use `--trusted-certificate` instead of `--trusted-public-key` when the reviewed
trust artifact is an exact pinned certificate. The verifier checks the outer
checksum, deterministic USTAR layout, canonical manifest, every payload hash,
the exact eight-image set, both architectures, strict SBOM semantics and subject
binding, attestation field/hash consistency and every
detached signature. It invokes the absolute, hash-pinned OpenSSL binary without
a shell, with a restricted environment and timeout, and passes public bytes via
Linux memory file descriptors rather than extracting the bundle.

Successful verification proves that the bundled attestations were signed by
the private key corresponding to the exact externally supplied trust material.
It does not prove that this key was approved for production, that signing policy
or key custody was followed, or that declared digests match a parsed OCI
layout/graph or an independently resolved registry subject. It does not evaluate
cosign identity/issuer policy, transparency logs, or authenticate unsigned
top-level bundle metadata and non-image `artifacts`. An isolated installation
and production acceptance also remain release-review and target-environment
gates with separate evidence.
