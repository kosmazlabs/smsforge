BEGIN;

-- Temporary cross-owner FK construction privilege; revoked before commit.
GRANT USAGE ON SCHEMA platform TO owner_objectstore;
GRANT REFERENCES ON TABLE platform.tenants TO owner_objectstore;

-- Storage lifecycle state is reachable only through the bounded RPCs below.
-- Runtime roles cannot manufacture quarantine/clean evidence with direct DML.
REVOKE INSERT ON objectstore.objects FROM svc_control_api;
REVOKE UPDATE (state) ON objectstore.objects FROM svc_control_api, svc_ingest;
REVOKE UPDATE (declared_mime, detected_mime, byte_size, content_sha256, scan_status)
    ON objectstore.objects FROM svc_ingest;
REVOKE INSERT ON objectstore.scan_results FROM svc_ingest;

GRANT EXECUTE ON FUNCTION private.current_deployment_id(),
    private.current_tenant_id(), private.current_actor_id(),
    private.current_request_id()
    TO owner_objectstore;

SET LOCAL ROLE owner_objectstore;

CREATE TABLE objectstore.scan_jobs (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    object_id uuid NOT NULL,
    status text NOT NULL DEFAULT 'queued',
    attempt_count integer NOT NULL DEFAULT 0,
    lease_token uuid,
    leased_by text,
    lease_expires_at timestamptz,
    next_attempt_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    completed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (deployment_id, tenant_id, object_id),
    CONSTRAINT scan_jobs_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT scan_jobs_object_same_tenant_fk FOREIGN KEY (tenant_id, object_id)
        REFERENCES objectstore.objects (tenant_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT scan_jobs_status CHECK (status IN ('queued', 'leased', 'completed')),
    CONSTRAINT scan_jobs_attempts CHECK (attempt_count BETWEEN 0 AND 20),
    CONSTRAINT scan_jobs_worker_format CHECK (
        leased_by IS NULL OR leased_by ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
    ),
    CONSTRAINT scan_jobs_lease_shape CHECK (
        (status = 'queued' AND lease_token IS NULL AND leased_by IS NULL
            AND lease_expires_at IS NULL AND completed_at IS NULL)
        OR (status = 'leased' AND lease_token IS NOT NULL AND leased_by IS NOT NULL
            AND lease_expires_at IS NOT NULL AND completed_at IS NULL)
        OR (status = 'completed' AND lease_token IS NULL AND leased_by IS NULL
            AND lease_expires_at IS NULL AND completed_at IS NOT NULL)
    )
);

CREATE INDEX scan_jobs_due_idx
    ON objectstore.scan_jobs (deployment_id, next_attempt_at, created_at, object_id)
    WHERE status IN ('queued', 'leased');

ALTER TABLE objectstore.scan_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE objectstore.scan_jobs FORCE ROW LEVEL SECURITY;

CREATE POLICY scan_jobs_owner_deployment
ON objectstore.scan_jobs
FOR ALL TO owner_objectstore
USING (
    deployment_id = private.current_deployment_id()
    AND (
        private.current_tenant_id() IS NULL
        OR tenant_id = private.current_tenant_id()
    )
)
WITH CHECK (
    deployment_id = private.current_deployment_id()
    AND (
        private.current_tenant_id() IS NULL
        OR tenant_id = private.current_tenant_id()
    )
);

-- FORCE RLS applies to the NOLOGIN owner too. These owner-only policies are
-- reachable only inside the exact SECURITY DEFINER functions in this migration.
CREATE POLICY objects_owner_storage_workflow
ON objectstore.objects
FOR ALL TO owner_objectstore
USING (
    deployment_id = private.current_deployment_id()
    AND (
        private.current_tenant_id() IS NULL
        OR tenant_id = private.current_tenant_id()
    )
)
WITH CHECK (
    deployment_id = private.current_deployment_id()
    AND (
        private.current_tenant_id() IS NULL
        OR tenant_id = private.current_tenant_id()
    )
);

CREATE POLICY scan_results_owner_storage_workflow
ON objectstore.scan_results
FOR INSERT TO owner_objectstore
WITH CHECK (
    deployment_id = private.current_deployment_id()
    AND tenant_id = private.current_tenant_id()
);

CREATE TRIGGER scan_jobs_touch_updated_at
BEFORE UPDATE ON objectstore.scan_jobs
FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();

CREATE TRIGGER scan_jobs_reject_scope_change
BEFORE UPDATE OF deployment_id, tenant_id ON objectstore.scan_jobs
FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();

CREATE FUNCTION objectstore.create_upload(
    p_deployment_id uuid,
    p_tenant_id uuid,
    p_actor_id uuid,
    p_request_id uuid,
    p_object_id uuid,
    p_bucket text,
    p_category text,
    p_declared_mime text,
    p_byte_size bigint,
    p_content_sha256 bytea
)
RETURNS TABLE (
    object_id uuid,
    tenant_id uuid,
    bucket text,
    object_key text,
    state text,
    scan_status text,
    declared_mime text,
    detected_mime text,
    byte_size bigint,
    content_sha256 bytea
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    caller_role text := COALESCE(pg_catalog.current_setting('role', true), 'none');
BEGIN
    IF (caller_role <> 'none' AND caller_role <> 'svc_control_api')
       OR (caller_role = 'none' AND (
            session_user IN ('postgres', 'supabase_admin', 'service_role')
            OR NOT pg_catalog.pg_has_role(session_user, 'svc_control_api', 'USAGE')
            OR EXISTS (
                SELECT 1 FROM pg_catalog.pg_roles AS forbidden
                 WHERE (forbidden.rolname LIKE 'owner\_%' ESCAPE '\'
                        OR forbidden.rolname IN (
                            'app_migrator', 'app_authz_definer',
                            'app_audit_definer', 'app_workflow_definer'
                        ))
                   AND pg_catalog.pg_has_role(session_user, forbidden.oid, 'MEMBER')
            )
       )) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'unauthorized object upload caller';
    END IF;

    IF p_deployment_id IS NULL OR p_tenant_id IS NULL OR p_actor_id IS NULL
       OR p_request_id IS NULL OR p_object_id IS NULL
       OR p_deployment_id IS DISTINCT FROM private.current_deployment_id()
       OR p_tenant_id IS DISTINCT FROM private.current_tenant_id()
       OR p_actor_id IS DISTINCT FROM private.current_actor_id()
       OR p_request_id IS DISTINCT FROM private.current_request_id()
       OR p_bucket NOT IN ('tenant-documents', 'imports-quarantine', 'branding')
       OR p_category !~ '^[a-z][a-z0-9_-]{1,62}$'
       OR p_declared_mime NOT IN (
            'application/pdf', 'text/plain', 'text/csv',
            'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
            'image/png', 'image/jpeg'
       )
       OR p_byte_size NOT BETWEEN 1 AND 5368709120
       OR p_content_sha256 IS NULL OR octet_length(p_content_sha256) <> 32 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid object upload metadata';
    END IF;

    RETURN QUERY
    INSERT INTO objectstore.objects AS object (
        id, deployment_id, tenant_id, bucket, category, declared_mime,
        byte_size, content_sha256, created_by
    ) VALUES (
        p_object_id, p_deployment_id, p_tenant_id, p_bucket, p_category,
        p_declared_mime, p_byte_size, p_content_sha256, p_actor_id
    )
    RETURNING object.id, object.tenant_id, object.bucket, object.object_key,
        object.state, object.scan_status, object.declared_mime,
        object.detected_mime, object.byte_size, object.content_sha256;
END;
$$;

CREATE FUNCTION objectstore.complete_upload(
    p_deployment_id uuid,
    p_tenant_id uuid,
    p_actor_id uuid,
    p_request_id uuid,
    p_object_id uuid,
    p_detected_mime text,
    p_byte_size bigint,
    p_content_sha256 bytea
)
RETURNS TABLE (
    object_id uuid,
    tenant_id uuid,
    bucket text,
    object_key text,
    state text,
    scan_status text,
    declared_mime text,
    detected_mime text,
    byte_size bigint,
    content_sha256 bytea
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    caller_role text := COALESCE(pg_catalog.current_setting('role', true), 'none');
    stored objectstore.objects%ROWTYPE;
BEGIN
    IF (caller_role <> 'none' AND caller_role <> 'svc_control_api')
       OR (caller_role = 'none' AND (
            session_user IN ('postgres', 'supabase_admin', 'service_role')
            OR NOT pg_catalog.pg_has_role(session_user, 'svc_control_api', 'USAGE')
            OR EXISTS (
                SELECT 1 FROM pg_catalog.pg_roles AS forbidden
                 WHERE (forbidden.rolname LIKE 'owner\_%' ESCAPE '\'
                        OR forbidden.rolname IN (
                            'app_migrator', 'app_authz_definer',
                            'app_audit_definer', 'app_workflow_definer'
                        ))
                   AND pg_catalog.pg_has_role(session_user, forbidden.oid, 'MEMBER')
            )
       )) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'unauthorized upload completion caller';
    END IF;

    IF p_deployment_id IS NULL OR p_tenant_id IS NULL OR p_actor_id IS NULL
       OR p_request_id IS NULL OR p_object_id IS NULL
       OR p_deployment_id IS DISTINCT FROM private.current_deployment_id()
       OR p_tenant_id IS DISTINCT FROM private.current_tenant_id()
       OR p_actor_id IS DISTINCT FROM private.current_actor_id()
       OR p_request_id IS DISTINCT FROM private.current_request_id()
       OR p_detected_mime NOT IN (
            'application/pdf', 'text/plain', 'text/csv',
            'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
            'image/png', 'image/jpeg'
       )
       OR p_byte_size NOT BETWEEN 1 AND 5368709120
       OR p_content_sha256 IS NULL OR octet_length(p_content_sha256) <> 32 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid upload completion';
    END IF;

    SELECT object.* INTO STRICT stored
      FROM objectstore.objects AS object
     WHERE object.deployment_id = p_deployment_id
       AND object.tenant_id = p_tenant_id
       AND object.id = p_object_id
     FOR UPDATE;

    IF stored.state <> 'upload_pending' OR stored.scan_status <> 'pending'
       OR stored.declared_mime IS DISTINCT FROM p_detected_mime
       OR stored.byte_size IS DISTINCT FROM p_byte_size
       OR stored.content_sha256 IS DISTINCT FROM p_content_sha256 THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'object upload metadata mismatch';
    END IF;

    UPDATE objectstore.objects AS object
       SET detected_mime = p_detected_mime,
           state = 'quarantined'
     WHERE object.deployment_id = p_deployment_id
       AND object.tenant_id = p_tenant_id
       AND object.id = p_object_id;

    INSERT INTO objectstore.scan_jobs (
        deployment_id, tenant_id, object_id
    ) VALUES (
        p_deployment_id, p_tenant_id, p_object_id
    ) ON CONFLICT ON CONSTRAINT scan_jobs_pkey DO NOTHING;

    RETURN QUERY
    SELECT object.id, object.tenant_id, object.bucket, object.object_key,
        object.state, object.scan_status, object.declared_mime,
        object.detected_mime, object.byte_size, object.content_sha256
      FROM objectstore.objects AS object
     WHERE object.deployment_id = p_deployment_id
       AND object.tenant_id = p_tenant_id
       AND object.id = p_object_id;
END;
$$;

CREATE FUNCTION objectstore.claim_scan(
    p_worker text,
    p_lease_seconds integer,
    p_max_attempts integer
)
RETURNS TABLE (
    object_id uuid,
    tenant_id uuid,
    bucket text,
    object_key text,
    state text,
    scan_status text,
    declared_mime text,
    detected_mime text,
    byte_size bigint,
    content_sha256 bytea,
    lease_token uuid,
    attempt_count integer
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    caller_role text := COALESCE(pg_catalog.current_setting('role', true), 'none');
    context_deployment uuid := private.current_deployment_id();
    context_actor uuid := private.current_actor_id();
    claimed objectstore.scan_jobs%ROWTYPE;
    token uuid := pg_catalog.gen_random_uuid();
BEGIN
    IF (caller_role <> 'none' AND caller_role <> 'svc_compliance')
       OR (caller_role = 'none' AND (
            session_user IN ('postgres', 'supabase_admin', 'service_role')
            OR NOT pg_catalog.pg_has_role(session_user, 'svc_compliance', 'USAGE')
            OR EXISTS (
                SELECT 1 FROM pg_catalog.pg_roles AS forbidden
                 WHERE (forbidden.rolname LIKE 'owner\_%' ESCAPE '\'
                        OR forbidden.rolname IN (
                            'app_migrator', 'app_authz_definer',
                            'app_audit_definer', 'app_workflow_definer'
                        ))
                   AND pg_catalog.pg_has_role(session_user, forbidden.oid, 'MEMBER')
            )
       )) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'unauthorized scan claim caller';
    END IF;
    IF context_deployment IS NULL OR private.current_tenant_id() IS NOT NULL
       OR context_actor IS NULL
       OR p_worker !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR p_lease_seconds NOT BETWEEN 5 AND 600
       OR p_max_attempts NOT BETWEEN 1 AND 20 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid scan claim';
    END IF;

    SELECT job.* INTO claimed
      FROM objectstore.scan_jobs AS job
      JOIN objectstore.objects AS object
        ON object.deployment_id = job.deployment_id
       AND object.tenant_id = job.tenant_id
       AND object.id = job.object_id
     WHERE job.deployment_id = context_deployment
       AND job.attempt_count < p_max_attempts
       AND job.next_attempt_at <= statement_timestamp()
       AND (
            job.status = 'queued'
            OR (job.status = 'leased' AND job.lease_expires_at <= statement_timestamp())
       )
       AND object.state = 'quarantined'
       AND object.scan_status IN ('pending', 'error')
     ORDER BY job.next_attempt_at, job.created_at, job.object_id
     LIMIT 1
     FOR UPDATE OF job SKIP LOCKED;

    IF NOT FOUND THEN
        RETURN;
    END IF;

    UPDATE objectstore.scan_jobs AS job
       SET status = 'leased', attempt_count = job.attempt_count + 1,
           lease_token = token, leased_by = p_worker,
           lease_expires_at = statement_timestamp()
               + pg_catalog.make_interval(secs => p_lease_seconds)
     WHERE job.deployment_id = claimed.deployment_id
       AND job.tenant_id = claimed.tenant_id
       AND job.object_id = claimed.object_id;

    UPDATE objectstore.objects AS object
       SET scan_status = 'pending'
     WHERE object.deployment_id = claimed.deployment_id
       AND object.tenant_id = claimed.tenant_id
       AND object.id = claimed.object_id
       AND object.scan_status = 'error';

    RETURN QUERY
    SELECT object.id, object.tenant_id, object.bucket, object.object_key,
        object.state, object.scan_status, object.declared_mime,
        object.detected_mime, object.byte_size, object.content_sha256,
        token, claimed.attempt_count + 1
      FROM objectstore.objects AS object
     WHERE object.deployment_id = claimed.deployment_id
       AND object.tenant_id = claimed.tenant_id
       AND object.id = claimed.object_id;
END;
$$;

CREATE FUNCTION objectstore.complete_scan(
    p_tenant_id uuid,
    p_object_id uuid,
    p_worker text,
    p_lease_token uuid,
    p_status text,
    p_engine text,
    p_engine_version text,
    p_signature_version text,
    p_result_code text,
    p_retryable boolean,
    p_retry_after_seconds integer,
    p_max_attempts integer
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    caller_role text := COALESCE(pg_catalog.current_setting('role', true), 'none');
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
    context_actor uuid := private.current_actor_id();
    job objectstore.scan_jobs%ROWTYPE;
    affected bigint;
BEGIN
    IF (caller_role <> 'none' AND caller_role <> 'svc_compliance')
       OR (caller_role = 'none' AND (
            session_user IN ('postgres', 'supabase_admin', 'service_role')
            OR NOT pg_catalog.pg_has_role(session_user, 'svc_compliance', 'USAGE')
            OR EXISTS (
                SELECT 1 FROM pg_catalog.pg_roles AS forbidden
                 WHERE (forbidden.rolname LIKE 'owner\_%' ESCAPE '\'
                        OR forbidden.rolname IN (
                            'app_migrator', 'app_authz_definer',
                            'app_audit_definer', 'app_workflow_definer'
                        ))
                   AND pg_catalog.pg_has_role(session_user, forbidden.oid, 'MEMBER')
            )
       )) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'unauthorized scan completion caller';
    END IF;
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_actor IS NULL
       OR p_tenant_id IS DISTINCT FROM context_tenant OR p_object_id IS NULL
       OR p_worker !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR p_lease_token IS NULL OR p_status NOT IN ('clean', 'infected', 'error')
       OR p_engine !~ '^[a-z][a-z0-9_-]{1,62}$'
       OR char_length(p_engine_version) NOT BETWEEN 1 AND 128
       OR p_engine_version ~ '[[:cntrl:]]'
       OR char_length(p_signature_version) NOT BETWEEN 1 AND 128
       OR p_signature_version ~ '[[:cntrl:]]'
       OR p_result_code !~ '^[a-z][a-z0-9_]{1,62}$'
       OR p_retry_after_seconds NOT BETWEEN 1 AND 3600
       OR p_max_attempts NOT BETWEEN 1 AND 20
       OR (p_status <> 'error' AND p_retryable) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid scan completion';
    END IF;

    SELECT candidate.* INTO job
      FROM objectstore.scan_jobs AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = context_tenant
       AND candidate.object_id = p_object_id
       AND candidate.status = 'leased'
       AND candidate.leased_by = p_worker
       AND candidate.lease_token = p_lease_token
       AND candidate.lease_expires_at > pg_catalog.clock_timestamp()
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    INSERT INTO objectstore.scan_results (
        id, deployment_id, tenant_id, object_id, engine, engine_version,
        signature_version, result, result_code, scanned_at
    ) VALUES (
        pg_catalog.gen_random_uuid(), context_deployment, context_tenant,
        p_object_id, p_engine, p_engine_version, p_signature_version,
        p_status, p_result_code, statement_timestamp()
    );

    IF p_status = 'clean' THEN
        UPDATE objectstore.objects
           SET state = 'available', scan_status = 'clean'
         WHERE deployment_id = context_deployment
           AND tenant_id = context_tenant AND id = p_object_id
           AND state = 'quarantined' AND scan_status = 'pending';
        GET DIAGNOSTICS affected = ROW_COUNT;
        IF affected <> 1 THEN
            RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'scan object state changed';
        END IF;
        UPDATE objectstore.scan_jobs
           SET status = 'completed', lease_token = NULL, leased_by = NULL,
               lease_expires_at = NULL, completed_at = statement_timestamp()
         WHERE deployment_id = context_deployment
           AND tenant_id = context_tenant AND object_id = p_object_id;
    ELSIF p_status = 'infected' THEN
        UPDATE objectstore.objects
           SET state = 'rejected', scan_status = 'infected'
         WHERE deployment_id = context_deployment
           AND tenant_id = context_tenant AND id = p_object_id
           AND state = 'quarantined' AND scan_status = 'pending';
        GET DIAGNOSTICS affected = ROW_COUNT;
        IF affected <> 1 THEN
            RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'scan object state changed';
        END IF;
        UPDATE objectstore.scan_jobs
           SET status = 'completed', lease_token = NULL, leased_by = NULL,
               lease_expires_at = NULL, completed_at = statement_timestamp()
         WHERE deployment_id = context_deployment
           AND tenant_id = context_tenant AND object_id = p_object_id;
    ELSIF p_retryable AND job.attempt_count < p_max_attempts THEN
        UPDATE objectstore.objects
           SET scan_status = 'error'
         WHERE deployment_id = context_deployment
           AND tenant_id = context_tenant AND id = p_object_id
           AND state = 'quarantined' AND scan_status = 'pending';
        GET DIAGNOSTICS affected = ROW_COUNT;
        IF affected <> 1 THEN
            RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'scan object state changed';
        END IF;
        UPDATE objectstore.scan_jobs
           SET status = 'queued', lease_token = NULL, leased_by = NULL,
               lease_expires_at = NULL,
               next_attempt_at = statement_timestamp()
                   + pg_catalog.make_interval(secs => p_retry_after_seconds)
         WHERE deployment_id = context_deployment
           AND tenant_id = context_tenant AND object_id = p_object_id;
    ELSE
        UPDATE objectstore.objects
           SET state = 'rejected', scan_status = 'error'
         WHERE deployment_id = context_deployment
           AND tenant_id = context_tenant AND id = p_object_id
           AND state = 'quarantined' AND scan_status = 'pending';
        GET DIAGNOSTICS affected = ROW_COUNT;
        IF affected <> 1 THEN
            RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'scan object state changed';
        END IF;
        UPDATE objectstore.scan_jobs
           SET status = 'completed', lease_token = NULL, leased_by = NULL,
               lease_expires_at = NULL, completed_at = statement_timestamp()
         WHERE deployment_id = context_deployment
           AND tenant_id = context_tenant AND object_id = p_object_id;
    END IF;

    RETURN true;
END;
$$;

COMMENT ON TABLE objectstore.scan_jobs IS
    'One duplicate-safe leased malware scan job per canonical object; raw keys and signed URLs are excluded from audit payloads';
COMMENT ON FUNCTION objectstore.complete_upload(uuid, uuid, uuid, uuid, uuid, text, bigint, bytea) IS
    'Atomically moves a HEAD/sample-verified upload to quarantine and enqueues exactly one malware scan';
COMMENT ON FUNCTION objectstore.complete_scan(uuid, uuid, text, uuid, text, text, text, text, text, boolean, integer, integer) IS
    'Atomically appends scan evidence and transitions the object/job; stale lease tokens return false';

RESET ROLE;

-- Append lifecycle evidence without object_key, URL, MIME, checksum, file name,
-- or any other caller-controlled identifier in audit metadata.
GRANT INSERT (reason_code, request_id) ON audit.events TO app_audit_definer;
SET LOCAL ROLE owner_private;
CREATE FUNCTION private.audit_object_lifecycle()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    event_name text;
    context_actor uuid := NULLIF(pg_catalog.current_setting('app.actor_id', true), '')::uuid;
    context_request uuid := NULLIF(pg_catalog.current_setting('app.request_id', true), '')::uuid;
    actor_kind text := CASE
        WHEN pg_catalog.pg_has_role(session_user, 'svc_control_api', 'USAGE') THEN 'user'
        ELSE 'system'
    END;
BEGIN
    IF TG_OP = 'INSERT' THEN
        event_name := 'objectstore.upload_registered';
    ELSIF NEW.state IS NOT DISTINCT FROM OLD.state
          AND NEW.scan_status IS NOT DISTINCT FROM OLD.scan_status THEN
        RETURN NEW;
    ELSIF NEW.state = 'quarantined' THEN
        event_name := 'objectstore.upload_quarantined';
    ELSIF NEW.state = 'available' THEN
        event_name := 'objectstore.scan_available';
    ELSIF NEW.state = 'rejected' THEN
        event_name := 'objectstore.scan_rejected';
    ELSE
        event_name := 'objectstore.lifecycle_changed';
    END IF;

    INSERT INTO audit.events (
        deployment_id, tenant_id, actor_type, actor_id, event_type,
        target_type, target_id, reason_code, request_id, metadata
    ) VALUES (
        NEW.deployment_id, NEW.tenant_id, actor_kind, context_actor,
        event_name, 'object', NEW.id, NEW.scan_status,
        context_request,
        pg_catalog.jsonb_build_object(
            'state', NEW.state,
            'scan_status', NEW.scan_status
        )
    );
    RETURN NEW;
END;
$$;
RESET ROLE;

ALTER FUNCTION private.audit_object_lifecycle() OWNER TO app_audit_definer;
REVOKE ALL ON FUNCTION private.audit_object_lifecycle() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION private.audit_object_lifecycle() TO owner_objectstore;

SET LOCAL ROLE owner_objectstore;
CREATE TRIGGER objects_audit_lifecycle
AFTER INSERT OR UPDATE OF state, scan_status ON objectstore.objects
FOR EACH ROW EXECUTE FUNCTION private.audit_object_lifecycle();
RESET ROLE;

REVOKE ALL ON TABLE objectstore.scan_jobs FROM PUBLIC, anon, authenticated,
    service_role, svc_control_api, svc_compliance, svc_ingest, svc_archive;
REVOKE ALL ON FUNCTION objectstore.create_upload(
    uuid, uuid, uuid, uuid, uuid, text, text, text, bigint, bytea
) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION objectstore.complete_upload(
    uuid, uuid, uuid, uuid, uuid, text, bigint, bytea
) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION objectstore.claim_scan(text, integer, integer)
    FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION objectstore.complete_scan(
    uuid, uuid, text, uuid, text, text, text, text, text, boolean, integer, integer
) FROM PUBLIC, anon, authenticated, service_role;

GRANT EXECUTE ON FUNCTION objectstore.create_upload(
    uuid, uuid, uuid, uuid, uuid, text, text, text, bigint, bytea
) TO svc_control_api;
GRANT EXECUTE ON FUNCTION objectstore.complete_upload(
    uuid, uuid, uuid, uuid, uuid, text, bigint, bytea
) TO svc_control_api;
GRANT EXECUTE ON FUNCTION objectstore.claim_scan(text, integer, integer)
    TO svc_compliance;
GRANT EXECUTE ON FUNCTION objectstore.complete_scan(
    uuid, uuid, text, uuid, text, text, text, text, text, boolean, integer, integer
) TO svc_compliance;

REVOKE REFERENCES ON TABLE platform.tenants FROM owner_objectstore;
REVOKE USAGE ON SCHEMA platform FROM owner_objectstore;

COMMIT;
