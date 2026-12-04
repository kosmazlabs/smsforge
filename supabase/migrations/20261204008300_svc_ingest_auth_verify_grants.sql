BEGIN;

-- Phase 3 narrow least-privilege Auth verification grants for message-api (svc_ingest).
-- message-api authenticates incoming REST requests (JWT, BFF cookie, API key) via
-- these exact 5 read/usage-tracking RPCs; it NEVER receives BFF session mint/rotate/
-- revoke or API-key create/revoke privileges.

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

GRANT EXECUTE ON FUNCTION
    iam.control_auth_session_state_v1(uuid, uuid, timestamptz),
    iam.control_bff_session_find_v2(bytea),
    iam.control_api_key_find_v2(text),
    iam.control_api_key_mark_last_used_v2(uuid, timestamptz, inet),
    iam.control_resolve_active_membership_v2(uuid, uuid, timestamptz)
TO svc_ingest;

COMMIT;
