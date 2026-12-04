# Kubernetes production prerequisites

Apply `namespace-baseline.yaml` before the Helm release. The application chart
does not install PostgreSQL, Redis, Redpanda, ClickHouse, S3, OTel, ingress,
secret-management, epoch-authority, or carrier gateway infrastructure. Operators
must supply their pinned release, artifact digest, configuration checksum,
explicit CIDRs, pre-provisioned Secret references, and readiness evidence.

The schema in `external-dependencies.schema.json` is an evidence contract, not a
custom resource and not a claim that any particular operator is installed. A
site-specific dependency file is reviewed outside Git if it contains topology
details. It must contain no credentials.

The namespace baseline enforces the restricted Pod Security profile and blocks
LoadBalancer Services. External traffic enters through a separately operated,
allowlisted ingress/LB. The Helm chart creates ClusterIP Services only.

`runtime-configuration-contract.md` lists the exact pre-provisioned backend
Secret and web ConfigMap boundary. The chart never creates secret material and
does not project backend runtime values into the browser workload or warm DR.
