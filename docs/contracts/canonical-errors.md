# Canonical HTTP errors

The wire envelope is defined in `contracts/openapi/public-v1.yaml`. This table fixes the
initial code-to-status mapping. Error text is for people and may be localized; clients
branch only on `error.code`. `details` is allowlisted per code and never contains full
MSISDN, body, secret, OTP, or cross-tenant identifiers.

| HTTP | Code | Retryable | Required meaning |
|---:|---|---:|---|
| 400 | `invalid_request` | no | Syntax, size, or unsupported-field failure |
| 400 | `invalid_json` | no | The request body is not one bounded JSON object or contains trailing JSON data |
| 400 | `invalid_import_source` | no | The import source identifier or requested source scope is malformed |
| 401 | `unauthenticated` | no | Missing, expired, revoked, or invalid authentication |
| 403 | `permission_denied` | no | Principal lacks tenant membership or permission |
| 403 | `esign_required` | no | Current principal lacks valid send authorization |
| 403 | `header_not_approved` | no | Header is not active for the selected operator/route |
| 403 | `consent_denied` | no | Required permission is RET or otherwise absent |
| 403 | `content_policy_violation` | no | A hard content/URL rule blocks submission |
| 402 | `insufficient_balance` | no | Entire valid recipient subset cannot be reserved |
| 409 | `idempotency_conflict` | no | Same key was reused with a different canonical request hash |
| 409 | `invalid_state_transition` | no | Requested aggregate transition is not legal |
| 409 | `import_source_not_ready` | no | The server-owned import object has not reached the required `available/clean` state |
| 409 | `import_source_changed` | no | The source object or clean-scan binding changed before the import transaction committed |
| 422 | `invalid_msisdn` | no | Destination is not valid E.164 or violates destination policy |
| 422 | `invalid_template_data` | no | Template variables do not match the immutable version schema |
| 422 | `upload_verification_failed` | no | Signed-upload length, checksum, stored MIME, or bounded sniff evidence did not match |
| 422 | `import_source_format_mismatch` | no | The clean source object's exact MIME does not match the requested CSV/XLSX format |
| 422 | `import_source_verification_failed` | no | Full-object byte count or SHA-256 verification failed before parsing or commit |
| 429 | `rate_limited` | yes | Caller may retry after `Retry-After` with the same idempotency key |
| 503 | `iys_unavailable` | yes | A required commercial IYS decision cannot be obtained; fail closed |
| 503 | `no_route_available` | yes | No currently eligible and healthy route exists |
| 503 | `import_source_unavailable` | yes | The authoritative object metadata or server-side source transport is temporarily unavailable |
| 503 | `snapshot_unavailable` | yes | Campaign snapshot materialization is temporarily unavailable and no synthetic snapshot may be used |

`retryable=true` is advisory. A caller must reuse the same `Idempotency-Key` for a
retry of the same logical operation. Provider submission retries are internal and
follow the attempt state machine; the HTTP flag never authorizes a blind provider retry.

Authentication and authorization checks intentionally avoid disclosing whether a
resource exists in another tenant. Such lookups return the same outward
`permission_denied` or not-found policy selected by the API implementation, with full
detail only in tenant-safe audit records.
