# Object upload and malware-scan lifecycle

This slice implements a fail-closed path from tenant metadata registration to a
downloadable object. It does not accept a client-provided object key or URL.

## Tenant API sequence

1. `POST /v1/storage/objects` requires an authenticated membership with
   `storage.write`, `X-Tenant-ID`, and `Idempotency-Key`. The request contains an
   allowlisted logical bucket, bounded category, exact byte length, exact MIME,
   and lower-case SHA-256. The trusted HTTP service creates the UUID; PostgreSQL derives
   `tenant_id/category/object_id`; the response omits the raw key.
2. `POST /v1/storage/presign` signs the upload against that stored metadata. The
   length, MIME, and S3 SHA-256 checksum header are part of SigV4.
   The public v1 schema still lists `upload_part` and `abort_multipart` for wire
   compatibility, but both values are reserved and return `400 invalid_request`
   before tenant authorization or signing. There is no server-owned multipart
   upload session or completion contract, so a caller-provided `upload_id` is
   never trusted. The authorizer and S3 client independently reject both values;
   multipart support requires a complete versioned API rather than enabling
   these v1 enum members.
3. After the client uploads bytes, `POST /v1/storage/objects/{object_id}/complete`
   derives the bucket/key from the tenant-scoped row. It performs a signed S3
   `HEAD` with checksum mode and a `Range: bytes=0-511` (or the exact smaller
   object) read. Length, server-stored checksum, stored MIME, and sniffed sample
   must all match. Redirects, content encoding, oversized responses, missing S3
   checksum evidence, and metadata mismatch fail without changing state.
4. The completion RPC changes `upload_pending` to `quarantined` and inserts one
   `scan_jobs` row in the same transaction. Repeated or racing completion cannot
   create a second job.

Objects remain unavailable to download until the scan commits `available/clean`.

## Compliance worker

The existing plan-defined `pipeline-worker` mode `compliance` owns malware
scanning; no new mode was introduced. It opens a role-checked `svc_compliance`
pool and claims one due row with `FOR UPDATE SKIP LOCKED`, a bounded lease token,
and an attempt counter. The S3 source re-derives the canonical key, streams the
exact registered length into ClamAV `INSTREAM`, and verifies SHA-256 while
streaming.

`objectstore.complete_scan` validates the current tenant context, worker name,
unexpired lease token, allowlisted engine fields, and result code. In one
transaction it appends `scan_results`, changes the object state, and completes or
requeues the job:

- `clean` -> `available/clean`;
- `infected` -> `rejected/infected`;
- retryable allowlisted transport/engine errors -> `quarantined/error`, then the
  next claim changes `error` back to `pending`;
- permanent errors or the attempt limit -> `rejected/error`.

A stale worker cannot commit after lease expiry. Audit events contain the object
UUID, state, and scan status only—never an object key, signed URL, filename, MIME,
checksum, document bytes, or ClamAV detail.

## Import consumption boundary

`POST /v1/contact-imports` is JSON-only. The caller supplies a server-owned
`source_object_id` and the closed `csv|xlsx` format; the route does not accept a
multipart body, raw object key, URL, bucket or file bytes. Before a job is
created, PostgreSQL requires the exact tenant-owned `imports-quarantine` row,
canonical `tenant/imports/object` key, `available/clean` state, matching exact
CSV/XLSX MIME, positive bounded size, non-zero SHA-256 and append-only clean scan
evidence.

The runner does not parse directly from an S3 response. `VerifiedImportSource`
re-derives the canonical key, streams the complete object into an unlinked
mode-0600 temporary file, enforces the exact byte count and SHA-256, rewinds the
seekable descriptor, and only then exposes it to the bounded CSV/XLSX parser.
The import transaction re-locks the job, source object and clean scan evidence
under the tenant/deployment scope and rejects metadata binding drift before any
contact, error or job-completion write. A completed-job replay returns the
durable result without reopening the source. Metadata binding changes map to
HTTP `409 import_source_changed`; full-byte count/hash failures map to
`422 import_source_verification_failed`.

## Runtime configuration

Production uses `pipelineworker.Builder(StoragePorts{...})`. A secret-backed
`*s3.Client`, ClamAV scanner wired to that S3 source, and an authoritative live
readiness probe are all mandatory. Missing ports keep readiness false. The empty
command wiring intentionally cannot turn environment plaintext into production
credentials.

LOCAL/CI may use `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, `S3_SESSION_TOKEN`
(optional), and `CLAMAV_ADDRESS`. That path forces path-style MinIO, exact-host
private dialing, plaintext HTTP/TCP, and is rejected in production. Local Compose
creates `tenant-documents`, `imports-quarantine`, `exports`, `kep-evidence`,
`audit-evidence`, `branding`, and `media-assets` idempotently while retaining the legacy
`GLOBAL_S3_BUCKET` fixture. The control API constructs the same constrained
local S3 client only when the exact seven-bucket configuration and local secrets
are present. The ClamAV-backed `storage-scan-worker` is enabled only in the
`full`, `test`, `observability`, and `offline` profiles; `core` deliberately has
neither ClamAV nor a scan worker.

`SMOKE_TIMEOUT_SECONDS=900 make smoke-local-import-security` passed in the
isolated current-source project
`sms-platform-test-import-security-a9e76069c7ceca53`. It exercised a real local
MinIO SigV4 upload, PostgreSQL quarantine/scan evidence, ClamAV TCP `INSTREAM`,
the verified full-object copy and one clean contacts Runner transaction. It also
required the exact EICAR marker to finish `rejected/infected` with zero import
job/contact writes and rejected a same-length post-scan overwrite by SHA-256
before the Runner. The run used least-privilege `svc_control_api` and
`svc_compliance` pools and removed only its exact randomly labelled containers,
network, volume, image and temporary material.

That smoke is local worker/repository data-plane evidence, not HTTP/JWT/IAM or
browser acceptance. Its pinned image signature database was used through an
ephemeral copy-up volume, but engine/signature provenance and freshness were not
measured. Production S3/Ceph bucket policy, object lock, custom CA/TLS, projected
credentials, exact production egress, live signature monitoring and failover
remain open operational acceptance items.
