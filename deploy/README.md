# Deployment assets

- `compose/`: local core/full/test/observability/offline profiles
- `kubernetes/` and `helm/`: production primary and warm-standby manifests
- `dr/`: operator-evidence validation, one-stage Helm activation controls, and
  a deterministic local-only warm-standby safety rehearsal; production
  fencing, data promotion, reconciliation, and failback remain operator-owned
- `offline/`: OCI bundle, checksums, SBOM, and verification
- `release/`: canonical release-evidence input schema and explicit claim boundary

No deployment profile is production-approved until its evidence is linked from `IMPLEMENTATION_STATUS.md`.
