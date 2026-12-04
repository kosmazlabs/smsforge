BEGIN;

-- Durable report generation and audit archiving. Runtime services only call
-- fixed-signature SECURITY DEFINER RPCs; no Phase 5 table is directly writable.
GRANT USAGE ON SCHEMA private, extensions TO app_authz_definer;
GRANT EXECUTE ON FUNCTION private.current_deployment_id(), private.current_tenant_id(),
    private.current_actor_id(), private.current_request_id(),
    private.touch_updated_at(), extensions.digest(bytea, text)
    TO app_authz_definer;
GRANT EXECUTE ON FUNCTION private.touch_updated_at() TO owner_audit;

SET LOCAL ROLE owner_private;

CREATE FUNCTION private.require_archive_deployment_context(
    p_actor_id uuid,
    p_request_id uuid
)
RETURNS void
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
DECLARE
    caller_role text := COALESCE(pg_catalog.current_setting('role', true), 'none');
BEGIN
    IF (caller_role <> 'none' AND caller_role <> 'svc_archive')
       OR (caller_role = 'none' AND (
            session_user IN ('postgres', 'supabase_admin', 'service_role')
            OR NOT pg_catalog.pg_has_role(session_user, 'svc_archive', 'USAGE')
            OR EXISTS (
                SELECT 1 FROM pg_catalog.pg_roles AS forbidden
                 WHERE (forbidden.rolname LIKE 'owner\_%' ESCAPE '\'
                        OR forbidden.rolname IN (
                            'app_migrator', 'app_authz_definer',
                            'app_audit_definer', 'app_workflow_definer'
                        ))
                   AND pg_catalog.pg_has_role(session_user, forbidden.oid, 'MEMBER')
            )
       ))
       OR private.current_deployment_id() IS NULL
       OR private.current_tenant_id() IS NOT NULL
       OR p_actor_id IS NULL OR p_request_id IS NULL
       OR p_actor_id IS DISTINCT FROM private.current_actor_id()
       OR p_request_id IS DISTINCT FROM private.current_request_id() THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'unauthorized archive deployment context';
    END IF;
END;
$function$;

CREATE FUNCTION private.require_archive_tenant_context(
    p_tenant_id uuid,
    p_actor_id uuid,
    p_request_id uuid
)
RETURNS void
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
DECLARE
    caller_role text := COALESCE(pg_catalog.current_setting('role', true), 'none');
BEGIN
    IF (caller_role <> 'none' AND caller_role <> 'svc_archive')
       OR (caller_role = 'none' AND (
            session_user IN ('postgres', 'supabase_admin', 'service_role')
            OR NOT pg_catalog.pg_has_role(session_user, 'svc_archive', 'USAGE')
            OR EXISTS (
                SELECT 1 FROM pg_catalog.pg_roles AS forbidden
                 WHERE (forbidden.rolname LIKE 'owner\_%' ESCAPE '\'
                        OR forbidden.rolname IN (
                            'app_migrator', 'app_authz_definer',
                            'app_audit_definer', 'app_workflow_definer'
                        ))
                   AND pg_catalog.pg_has_role(session_user, forbidden.oid, 'MEMBER')
            )
       ))
       OR p_tenant_id IS NULL
       OR private.current_deployment_id() IS NULL
       OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
       OR p_actor_id IS NULL OR p_request_id IS NULL
       OR p_actor_id IS DISTINCT FROM private.current_actor_id()
       OR p_request_id IS DISTINCT FROM private.current_request_id() THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'unauthorized archive tenant context';
    END IF;
END;
$function$;

RESET ROLE;

REVOKE ALL ON FUNCTION private.require_archive_deployment_context(uuid, uuid),
    private.require_archive_tenant_context(uuid, uuid, uuid)
    FROM PUBLIC, anon, authenticated, service_role, svc_control_api,
         svc_ingest, svc_compliance, svc_billing, svc_routing, svc_dlr,
         svc_archive, svc_audit_writer;
GRANT EXECUTE ON FUNCTION private.require_archive_deployment_context(uuid, uuid),
    private.require_archive_tenant_context(uuid, uuid, uuid)
    TO app_authz_definer;

-- Report jobs gain an expiring lease. Existing in-flight jobs are made
-- reclaimable without rewriting their request or result evidence.
GRANT USAGE ON SCHEMA extensions TO owner_reporting;
GRANT EXECUTE ON FUNCTION extensions.gen_random_uuid() TO owner_reporting;
SET LOCAL ROLE owner_reporting;

ALTER TABLE reporting.export_jobs
    ADD COLUMN claim_expires_at timestamptz,
    ADD COLUMN attempt_count integer NOT NULL DEFAULT 0,
    DROP CONSTRAINT export_jobs_claim_shape;

UPDATE reporting.export_jobs
   SET claim_expires_at = COALESCE(claimed_at, statement_timestamp()) + interval '15 minutes',
       attempt_count = GREATEST(attempt_count, 1)
 WHERE status = 'running';

ALTER TABLE reporting.export_jobs
    ADD CONSTRAINT export_jobs_claim_shape CHECK (
        (status = 'pending' AND claimed_by IS NULL AND claimed_at IS NULL
            AND claim_expires_at IS NULL AND attempt_count = 0)
        OR (status = 'running' AND claimed_by IS NOT NULL AND claimed_at IS NOT NULL
            AND claim_expires_at > claimed_at AND attempt_count BETWEEN 1 AND 10)
        OR (status IN ('completed', 'failed', 'cancelled')
            AND claimed_by IS NOT NULL AND claimed_at IS NOT NULL
            AND claim_expires_at IS NULL AND attempt_count BETWEEN 1 AND 10)
    ),
    ADD CONSTRAINT export_jobs_attempt_count CHECK (attempt_count BETWEEN 0 AND 10);

-- Preserve the already-published Phase 5 claim/complete signatures. The new
-- worker supplies an explicit lease; legacy callers receive the bounded
-- default and terminal transitions always release it.
CREATE FUNCTION reporting.normalize_export_job_lease_v1()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SET search_path = ''
AS $function$
BEGIN
    IF NEW.status = 'running' AND OLD.status = 'pending'
       AND NEW.claim_expires_at IS NULL THEN
        NEW.claim_expires_at := NEW.claimed_at + interval '15 minutes';
        NEW.attempt_count := 1;
    ELSIF NEW.status IN ('completed', 'failed', 'cancelled') THEN
        NEW.claim_expires_at := NULL;
    END IF;
    RETURN NEW;
END;
$function$;
REVOKE ALL ON FUNCTION reporting.normalize_export_job_lease_v1() FROM PUBLIC;
CREATE TRIGGER export_jobs_normalize_lease_v1
BEFORE UPDATE OF status ON reporting.export_jobs
FOR EACH ROW EXECUTE FUNCTION reporting.normalize_export_job_lease_v1();

DROP INDEX reporting.export_jobs_claim_idx;
CREATE INDEX export_jobs_worker_claim_idx
    ON reporting.export_jobs (deployment_id, status, claim_expires_at, requested_at, id)
    WHERE status IN ('pending', 'running');

CREATE TABLE reporting.export_snapshots (
    id uuid PRIMARY KEY DEFAULT extensions.gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    export_job_id uuid NOT NULL,
    source_from timestamptz NOT NULL,
    source_until timestamptz NOT NULL,
    rows_json jsonb NOT NULL,
    row_count integer NOT NULL,
    snapshot_hash bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT export_snapshots_job_same_tenant_fk
        FOREIGN KEY (tenant_id, export_job_id)
        REFERENCES reporting.export_jobs (tenant_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT export_snapshots_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT export_snapshots_job_uidx UNIQUE (tenant_id, export_job_id),
    CONSTRAINT export_snapshots_range CHECK (
        source_until > source_from
        AND source_until - source_from <= interval '366 days'
    ),
    CONSTRAINT export_snapshots_rows CHECK (
        pg_catalog.jsonb_typeof(rows_json) = 'array'
        AND row_count = pg_catalog.jsonb_array_length(rows_json)
        AND row_count BETWEEN 0 AND 10000
        AND pg_catalog.pg_column_size(rows_json) <= 8388608
    ),
    CONSTRAINT export_snapshots_hash CHECK (pg_catalog.octet_length(snapshot_hash) = 32)
);

CREATE TABLE reporting.export_projection_receipts (
    id uuid PRIMARY KEY,
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    export_job_id uuid NOT NULL,
    insert_id text NOT NULL,
    batch_hash bytea NOT NULL,
    row_count integer NOT NULL,
    projected_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT export_projection_receipts_job_same_tenant_fk
        FOREIGN KEY (tenant_id, export_job_id)
        REFERENCES reporting.export_jobs (tenant_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT export_projection_receipts_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT export_projection_receipts_job_uidx UNIQUE (tenant_id, export_job_id),
    CONSTRAINT export_projection_receipts_insert_uidx UNIQUE (tenant_id, insert_id),
    CONSTRAINT export_projection_receipts_insert CHECK (
        insert_id ~ '^export:[0-9a-f-]{36}:v1$'
    ),
    CONSTRAINT export_projection_receipts_hash CHECK (
        pg_catalog.octet_length(batch_hash) = 32
    ),
    CONSTRAINT export_projection_receipts_rows CHECK (row_count BETWEEN 0 AND 10000)
);

ALTER TABLE reporting.export_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE reporting.export_snapshots FORCE ROW LEVEL SECURITY;
ALTER TABLE reporting.export_projection_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE reporting.export_projection_receipts FORCE ROW LEVEL SECURITY;

CREATE TRIGGER export_snapshots_immutable
BEFORE UPDATE OR DELETE ON reporting.export_snapshots
FOR EACH ROW EXECUTE FUNCTION reporting.reject_reporting_fact_mutation();
CREATE TRIGGER export_projection_receipts_immutable
BEFORE UPDATE OR DELETE ON reporting.export_projection_receipts
FOR EACH ROW EXECUTE FUNCTION reporting.reject_reporting_fact_mutation();

COMMENT ON TABLE reporting.export_snapshots IS
    'Bounded immutable PostgreSQL source snapshot used to reproduce every export retry';
COMMENT ON TABLE reporting.export_projection_receipts IS
    'Idempotent ClickHouse insert receipt; PostgreSQL remains source of truth';

RESET ROLE;
REVOKE EXECUTE ON FUNCTION extensions.gen_random_uuid() FROM owner_reporting;
REVOKE USAGE ON SCHEMA extensions FROM owner_reporting;

-- Archive work is derived only from the PII-minimized audit spine. Object and
-- reporting lifecycle audit events are intentionally excluded to prevent an
-- evidence artifact from recursively creating another evidence artifact.
GRANT USAGE ON SCHEMA audit TO app_authz_definer;
GRANT SELECT ON audit.events, audit.evidence_manifests TO app_authz_definer;

SET LOCAL ROLE owner_audit;

CREATE TABLE audit.archive_jobs (
    id uuid PRIMARY KEY,
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    audit_event_id uuid NOT NULL,
    payload_hash bytea NOT NULL,
    requested_at timestamptz NOT NULL,
    status text NOT NULL DEFAULT 'pending',
    claimed_by text,
    lease_token uuid,
    claimed_at timestamptz,
    claim_expires_at timestamptz,
    deployment_epoch bigint,
    attempt_count integer NOT NULL DEFAULT 0,
    evidence_manifest_id uuid,
    safe_error_code text,
    completed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT archive_jobs_event_fk FOREIGN KEY (audit_event_id)
        REFERENCES audit.events (id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT archive_jobs_manifest_same_tenant_fk
        FOREIGN KEY (tenant_id, evidence_manifest_id)
        REFERENCES audit.evidence_manifests (tenant_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT archive_jobs_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT archive_jobs_event_uidx UNIQUE (audit_event_id),
    CONSTRAINT archive_jobs_hash CHECK (pg_catalog.octet_length(payload_hash) = 32),
    CONSTRAINT archive_jobs_status CHECK (status IN ('pending', 'running', 'completed', 'failed')),
    CONSTRAINT archive_jobs_attempt CHECK (attempt_count BETWEEN 0 AND 10),
    CONSTRAINT archive_jobs_claim_shape CHECK (
        (status = 'pending' AND claimed_by IS NULL AND lease_token IS NULL
            AND claimed_at IS NULL AND claim_expires_at IS NULL
            AND deployment_epoch IS NULL AND attempt_count = 0)
        OR (status = 'running' AND claimed_by ~ '^[A-Za-z0-9._:-]{1,128}$'
            AND lease_token IS NOT NULL AND claimed_at IS NOT NULL
            AND claim_expires_at > claimed_at AND deployment_epoch >= 1
            AND attempt_count BETWEEN 1 AND 10)
        OR (status IN ('completed', 'failed') AND claimed_by ~ '^[A-Za-z0-9._:-]{1,128}$'
            AND lease_token IS NOT NULL AND claimed_at IS NOT NULL
            AND claim_expires_at IS NULL AND deployment_epoch >= 1
            AND attempt_count BETWEEN 1 AND 10)
    ),
    CONSTRAINT archive_jobs_result_shape CHECK (
        (status = 'completed' AND evidence_manifest_id IS NOT NULL
            AND safe_error_code IS NULL AND completed_at IS NOT NULL)
        OR (status = 'failed' AND evidence_manifest_id IS NULL
            AND safe_error_code ~ '^[a-z][a-z0-9_]{1,62}$' AND completed_at IS NOT NULL)
        OR (status IN ('pending', 'running') AND evidence_manifest_id IS NULL
            AND safe_error_code IS NULL AND completed_at IS NULL)
    )
);

CREATE INDEX archive_jobs_claim_idx
    ON audit.archive_jobs (deployment_id, status, claim_expires_at, requested_at, id)
    WHERE status IN ('pending', 'running');
CREATE INDEX archive_jobs_tenant_running_idx
    ON audit.archive_jobs (deployment_id, tenant_id, claim_expires_at)
    WHERE status = 'running';

ALTER TABLE audit.archive_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.archive_jobs FORCE ROW LEVEL SECURITY;

CREATE TRIGGER archive_jobs_touch_updated_at
BEFORE UPDATE ON audit.archive_jobs
FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();

COMMENT ON TABLE audit.archive_jobs IS
    'Lease-based WORM evidence queue sourced from allowlisted, PII-minimized audit events';

RESET ROLE;

GRANT INSERT ON audit.archive_jobs TO app_authz_definer;
GRANT SELECT, UPDATE (status, claimed_by, lease_token, claimed_at,
    claim_expires_at, deployment_epoch, attempt_count, evidence_manifest_id, safe_error_code,
    completed_at, updated_at)
    ON audit.archive_jobs TO app_authz_definer;
GRANT INSERT ON audit.evidence_manifests TO app_authz_definer;
GRANT SELECT, INSERT ON reporting.export_snapshots,
    reporting.export_projection_receipts TO app_authz_definer;
GRANT SELECT ON reporting.export_jobs TO app_authz_definer;
GRANT UPDATE (status, claimed_by, claimed_at, claim_expires_at, attempt_count,
    result_object_id, result_content_hash, delivery_token_hash,
    safe_error_code, completed_at)
    ON reporting.export_jobs TO app_authz_definer;

GRANT CREATE ON SCHEMA private TO app_authz_definer;
SET LOCAL ROLE app_authz_definer;

CREATE FUNCTION private.enqueue_archive_audit_event_v1()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
    calculated_hash bytea;
BEGIN
    IF NEW.tenant_id IS NULL OR NOT (
        NEW.event_type LIKE 'compliance.%'
        OR NEW.event_type LIKE 'onboarding.%'
        OR NEW.event_type LIKE 'campaign.%'
        OR NEW.event_type LIKE 'message.%'
    ) THEN
        RETURN NEW;
    END IF;
    calculated_hash := extensions.digest(
        pg_catalog.convert_to(pg_catalog.jsonb_build_object(
            'id', NEW.id,
            'deployment_id', NEW.deployment_id,
            'tenant_id', NEW.tenant_id,
            'occurred_at', NEW.occurred_at,
            'actor_type', NEW.actor_type,
            'actor_id', NEW.actor_id,
            'event_type', NEW.event_type,
            'target_type', NEW.target_type,
            'target_id', NEW.target_id,
            'reason_code', NEW.reason_code,
            'request_id', NEW.request_id,
            'before_hash', CASE WHEN NEW.before_hash IS NULL THEN NULL
                ELSE pg_catalog.encode(NEW.before_hash, 'hex') END,
            'after_hash', CASE WHEN NEW.after_hash IS NULL THEN NULL
                ELSE pg_catalog.encode(NEW.after_hash, 'hex') END,
            'metadata', NEW.metadata
        )::text, 'UTF8'), 'sha256'
    );
    INSERT INTO audit.archive_jobs (
        id, deployment_id, tenant_id, audit_event_id, payload_hash, requested_at
    ) VALUES (
        NEW.id, NEW.deployment_id, NEW.tenant_id, NEW.id,
        calculated_hash, NEW.recorded_at
    ) ON CONFLICT (audit_event_id) DO NOTHING;
    RETURN NEW;
END;
$function$;

RESET ROLE;
REVOKE CREATE ON SCHEMA private FROM app_authz_definer;
ALTER FUNCTION private.enqueue_archive_audit_event_v1() OWNER TO app_authz_definer;
REVOKE ALL ON FUNCTION private.enqueue_archive_audit_event_v1()
    FROM PUBLIC, anon, authenticated, service_role, svc_control_api,
         svc_ingest, svc_compliance, svc_billing, svc_routing, svc_dlr,
         svc_archive, svc_audit_writer;
GRANT EXECUTE ON FUNCTION private.enqueue_archive_audit_event_v1() TO owner_audit;

SET LOCAL ROLE owner_audit;
CREATE TRIGGER audit_events_enqueue_archive_v1
AFTER INSERT ON audit.events
FOR EACH ROW EXECUTE FUNCTION private.enqueue_archive_audit_event_v1();
RESET ROLE;

-- Backfill only events still capable of meeting the 30-minute SLA. Older
-- historical events require an explicitly approved offline archive procedure.
INSERT INTO audit.archive_jobs (
    id, deployment_id, tenant_id, audit_event_id, payload_hash, requested_at
)
SELECT event.id, event.deployment_id, event.tenant_id, event.id,
       extensions.digest(
           pg_catalog.convert_to(pg_catalog.jsonb_build_object(
               'id', event.id,
               'deployment_id', event.deployment_id,
               'tenant_id', event.tenant_id,
               'occurred_at', event.occurred_at,
               'actor_type', event.actor_type,
               'actor_id', event.actor_id,
               'event_type', event.event_type,
               'target_type', event.target_type,
               'target_id', event.target_id,
               'reason_code', event.reason_code,
               'request_id', event.request_id,
               'before_hash', CASE WHEN event.before_hash IS NULL THEN NULL
                   ELSE pg_catalog.encode(event.before_hash, 'hex') END,
               'after_hash', CASE WHEN event.after_hash IS NULL THEN NULL
                   ELSE pg_catalog.encode(event.after_hash, 'hex') END,
               'metadata', event.metadata
           )::text, 'UTF8'), 'sha256'
       ), event.recorded_at
  FROM audit.events AS event
 WHERE event.tenant_id IS NOT NULL
   AND event.recorded_at >= statement_timestamp() - interval '25 minutes'
   AND (
       event.event_type LIKE 'compliance.%'
       OR event.event_type LIKE 'onboarding.%'
       OR event.event_type LIKE 'campaign.%'
       OR event.event_type LIKE 'message.%'
   )
ON CONFLICT (audit_event_id) DO NOTHING;

-- Generated report/evidence objects are written by a trusted worker, but still
-- traverse the existing upload_pending -> quarantined -> available state guard.
GRANT CREATE ON SCHEMA objectstore, reporting, audit TO app_authz_definer;
GRANT INSERT (id, deployment_id, tenant_id, bucket, category, declared_mime,
    detected_mime, byte_size, content_sha256, scan_status, state,
    encryption_metadata, retention_until, legal_hold, created_by)
    ON objectstore.objects TO app_authz_definer;
GRANT UPDATE (detected_mime, byte_size, content_sha256, scan_status, state,
    encryption_metadata, retention_until, legal_hold, updated_at)
    ON objectstore.objects TO app_authz_definer;
GRANT SELECT ON objectstore.objects TO app_authz_definer;
GRANT USAGE ON SCHEMA messaging TO app_authz_definer;
GRANT INSERT (deployment_id, tenant_id, id, aggregate_type, aggregate_id,
    topic, partition_key, payload)
    ON messaging.outbox TO app_authz_definer;

SET LOCAL ROLE owner_messaging;
ALTER TABLE messaging.outbox
    DROP CONSTRAINT outbox_aggregate,
    DROP CONSTRAINT outbox_topic,
    ADD CONSTRAINT outbox_aggregate CHECK (
        aggregate_type IN (
            'message', 'attempt', 'delivery', 'inbound', 'webhook',
            'export', 'evidence', 'campaign'
        )
    ),
    ADD CONSTRAINT outbox_topic CHECK (topic IN (
        'messages.accepted.v1', 'messages.cleared.v1', 'messages.quoted.v1',
        'messages.funded.v1', 'messages.dispatch.v1', 'messages.priority.otp.v1',
        'deliveries.received.v1', 'inbound.received.v1', 'consents.changed.v1',
        'audit.events.v1', 'webhooks.pending.v1',
        'exports.completed.v1', 'audit.evidence.archived.v1',
        'campaigns.run.requested.v1'
    ));
RESET ROLE;

SET LOCAL ROLE app_authz_definer;

CREATE FUNCTION objectstore.register_generated_artifact_v1(
    p_tenant_id uuid,
    p_object_id uuid,
    p_bucket text,
    p_category text,
    p_mime text,
    p_byte_size bigint,
    p_content_hash bytea,
    p_retention_until timestamptz,
    p_legal_hold boolean,
    p_encryption_metadata jsonb,
    p_actor_id uuid,
    p_request_id uuid,
    p_at timestamptz
)
RETURNS TABLE (object_id uuid, replayed boolean)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
    deployment uuid := private.current_deployment_id();
    existing objectstore.objects%ROWTYPE;
BEGIN
    PERFORM private.require_archive_tenant_context(p_tenant_id, p_actor_id, p_request_id);
    IF p_object_id IS NULL OR p_at IS NULL
       OR p_byte_size NOT BETWEEN 1 AND 67108864
       OR pg_catalog.octet_length(p_content_hash) <> 32
       OR p_encryption_metadata IS NULL
       OR pg_catalog.jsonb_typeof(p_encryption_metadata) <> 'object'
       OR pg_catalog.pg_column_size(p_encryption_metadata) > 2048
       OR p_encryption_metadata ->> 'mode' NOT IN ('local_fixture', 'kms')
       OR NOT (
            (p_bucket = 'exports' AND p_category = 'report-export'
                AND p_mime IN (
                    'text/csv',
                    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
                    'application/pdf', 'application/vnd.apache.parquet'
                ) AND p_retention_until IS NULL AND NOT p_legal_hold)
            OR
            (p_bucket = 'audit-evidence' AND p_category = 'audit-manifest'
                AND p_mime = 'application/json'
                AND p_retention_until >= p_at + interval '3 years')
       ) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid generated artifact';
    END IF;
    SELECT object.* INTO existing
      FROM objectstore.objects AS object
     WHERE object.deployment_id = deployment
       AND object.tenant_id = p_tenant_id
       AND object.id = p_object_id;
    IF FOUND THEN
        IF existing.bucket <> p_bucket OR existing.category <> p_category
           OR existing.detected_mime <> p_mime
           OR existing.byte_size <> p_byte_size
           OR existing.content_sha256 <> p_content_hash
           OR existing.state <> 'available' OR existing.scan_status <> 'clean'
           OR existing.retention_until IS DISTINCT FROM p_retention_until
           OR existing.legal_hold IS DISTINCT FROM p_legal_hold
           OR existing.encryption_metadata <> p_encryption_metadata THEN
            RAISE EXCEPTION USING ERRCODE = '23505',
                MESSAGE = 'generated artifact identity conflict';
        END IF;
        RETURN QUERY SELECT existing.id, true;
        RETURN;
    END IF;
    INSERT INTO objectstore.objects (
        id, deployment_id, tenant_id, bucket, category, declared_mime,
        encryption_metadata, created_by
    ) VALUES (
        p_object_id, deployment, p_tenant_id, p_bucket, p_category, p_mime,
        p_encryption_metadata, p_actor_id
    );
    UPDATE objectstore.objects AS object
       SET state = 'quarantined', detected_mime = p_mime,
           byte_size = p_byte_size, content_sha256 = p_content_hash
     WHERE object.deployment_id = deployment
       AND object.tenant_id = p_tenant_id AND object.id = p_object_id;
    UPDATE objectstore.objects AS object
       SET state = 'available', scan_status = 'clean',
           retention_until = p_retention_until, legal_hold = p_legal_hold
     WHERE object.deployment_id = deployment
       AND object.tenant_id = p_tenant_id AND object.id = p_object_id;
    RETURN QUERY SELECT p_object_id, false;
END;
$function$;

CREATE FUNCTION reporting.worker_claim_export_v1(
    p_worker_id text,
    p_actor_id uuid,
    p_request_id uuid,
    p_lease_seconds integer,
    p_at timestamptz
)
RETURNS TABLE (
    tenant_id uuid,
    job_id uuid,
    report_code text,
    export_format text,
    filters jsonb,
    requested_at timestamptz,
    attempt_count integer
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
    selected_id uuid;
BEGIN
    PERFORM private.require_archive_deployment_context(p_actor_id, p_request_id);
    IF p_worker_id !~ '^[A-Za-z0-9._:-]{1,128}$'
       OR p_lease_seconds NOT BETWEEN 30 AND 900
       OR p_at IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid export claim';
    END IF;
    SELECT export.id INTO selected_id
      FROM reporting.export_jobs AS export
     WHERE export.deployment_id = private.current_deployment_id()
       AND (
           export.status = 'pending'
           OR (export.status = 'running' AND export.claim_expires_at <= p_at)
       )
       AND export.attempt_count < 10
     ORDER BY export.requested_at, export.id
     FOR UPDATE SKIP LOCKED
     LIMIT 1;
    IF selected_id IS NULL THEN
        RETURN;
    END IF;
    UPDATE reporting.export_jobs AS export
       SET status = 'running', claimed_by = p_actor_id, claimed_at = p_at,
           claim_expires_at = p_at + pg_catalog.make_interval(secs => p_lease_seconds),
           attempt_count = export.attempt_count + 1
     WHERE export.id = selected_id
       AND export.deployment_id = private.current_deployment_id();
    RETURN QUERY
    SELECT export.tenant_id, export.id, export.report_code, export.format,
           export.filters, export.requested_at, export.attempt_count
      FROM reporting.export_jobs AS export
     WHERE export.id = selected_id
       AND export.deployment_id = private.current_deployment_id();
END;
$function$;

CREATE FUNCTION reporting.worker_snapshot_export_v1(
    p_tenant_id uuid,
    p_job_id uuid,
    p_actor_id uuid,
    p_request_id uuid,
    p_at timestamptz
)
RETURNS TABLE (
    rows_json jsonb,
    snapshot_hash bytea,
    source_from timestamptz,
    source_until timestamptz,
    replayed boolean
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
    job reporting.export_jobs%ROWTYPE;
    existing reporting.export_snapshots%ROWTYPE;
    rows_value jsonb;
    range_from timestamptz;
    range_until timestamptz;
    calculated_hash bytea;
BEGIN
    PERFORM private.require_archive_tenant_context(p_tenant_id, p_actor_id, p_request_id);
    SELECT export.* INTO job
      FROM reporting.export_jobs AS export
     WHERE export.deployment_id = private.current_deployment_id()
       AND export.tenant_id = p_tenant_id AND export.id = p_job_id
     FOR UPDATE;
    IF NOT FOUND OR job.status <> 'running' OR job.claimed_by <> p_actor_id
       OR job.claim_expires_at < p_at THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'export claim unavailable';
    END IF;
    SELECT snapshot.* INTO existing
      FROM reporting.export_snapshots AS snapshot
     WHERE snapshot.tenant_id = p_tenant_id AND snapshot.export_job_id = p_job_id;
    IF FOUND THEN
        RETURN QUERY SELECT existing.rows_json, existing.snapshot_hash,
            existing.source_from, existing.source_until, true;
        RETURN;
    END IF;
    BEGIN
        range_from := COALESCE(NULLIF(job.filters ->> 'from', '')::timestamptz,
            job.requested_at - interval '30 days');
        range_until := COALESCE(NULLIF(job.filters ->> 'until', '')::timestamptz,
            job.requested_at);
    EXCEPTION WHEN OTHERS THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid export range';
    END;
    IF range_until <= range_from OR range_until - range_from > interval '366 days'
       OR range_until > p_at + interval '5 minutes' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid export range';
    END IF;
    IF job.report_code = 'delivery' THEN
        SELECT COALESCE(pg_catalog.jsonb_agg(day_row.value ORDER BY day_row.day), '[]'::jsonb)
          INTO rows_value
          FROM (
            SELECT date_trunc('day', message.accepted_at) AS day,
                   pg_catalog.jsonb_build_object(
                       'day', date_trunc('day', message.accepted_at),
                       'total', count(*),
                       'delivered', count(*) FILTER (WHERE message.state = 'DELIVERED'),
                       'undelivered', count(*) FILTER (WHERE message.state IN (
                           'UNDELIVERED', 'EXPIRED', 'REJECTED_BY_PROVIDER', 'DLR_TIMEOUT')),
                       'failed', count(*) FILTER (WHERE message.state IN (
                           'FAILED', 'INVALID', 'BLOCKED', 'NO_ROUTE', 'INSUFFICIENT_BALANCE')),
                       'pending', count(*) FILTER (WHERE message.terminal_at IS NULL)
                   ) AS value
              FROM messaging.messages AS message
             WHERE message.deployment_id = private.current_deployment_id()
               AND message.tenant_id = p_tenant_id
               AND message.accepted_at >= range_from AND message.accepted_at < range_until
             GROUP BY date_trunc('day', message.accepted_at)
          ) AS day_row;
    ELSIF job.report_code = 'latency' THEN
        SELECT pg_catalog.jsonb_build_array(pg_catalog.jsonb_build_object(
            'terminal_count', count(*),
            'average_ms', round(avg(EXTRACT(epoch FROM
                (message.terminal_at - message.accepted_at)) * 1000)::numeric, 3),
            'p50_ms', round((pg_catalog.percentile_cont(0.50) WITHIN GROUP
                (ORDER BY EXTRACT(epoch FROM
                    (message.terminal_at - message.accepted_at)) * 1000))::numeric, 3),
            'p95_ms', round((pg_catalog.percentile_cont(0.95) WITHIN GROUP
                (ORDER BY EXTRACT(epoch FROM
                    (message.terminal_at - message.accepted_at)) * 1000))::numeric, 3),
            'p99_ms', round((pg_catalog.percentile_cont(0.99) WITHIN GROUP
                (ORDER BY EXTRACT(epoch FROM
                    (message.terminal_at - message.accepted_at)) * 1000))::numeric, 3)
        )) INTO rows_value
          FROM messaging.messages AS message
         WHERE message.deployment_id = private.current_deployment_id()
           AND message.tenant_id = p_tenant_id
           AND message.accepted_at >= range_from AND message.accepted_at < range_until
           AND message.terminal_at IS NOT NULL
           AND message.terminal_at >= message.accepted_at;
    ELSIF job.report_code = 'cost' THEN
        SELECT COALESCE(pg_catalog.jsonb_agg(cost_row.value
            ORDER BY cost_row.currency, cost_row.event_type), '[]'::jsonb)
          INTO rows_value
          FROM (
            SELECT transaction.currency, transaction.event_type,
                   pg_catalog.jsonb_build_object(
                       'currency', transaction.currency,
                       'event_type', transaction.event_type,
                       'transaction_count', count(*),
                       'amount_minor', sum(transaction.amount_minor)
                   ) AS value
              FROM billing.ledger_transactions AS transaction
             WHERE transaction.deployment_id = private.current_deployment_id()
               AND transaction.tenant_id = p_tenant_id
               AND transaction.occurred_at >= range_from
               AND transaction.occurred_at < range_until
             GROUP BY transaction.currency, transaction.event_type
          ) AS cost_row;
    ELSIF job.report_code = 'compliance' THEN
        SELECT pg_catalog.jsonb_build_array(pg_catalog.jsonb_build_object(
            'consent_onay', (
                SELECT count(*) FROM compliance.iys_consents AS consent
                 WHERE consent.deployment_id = private.current_deployment_id()
                   AND consent.tenant_id = p_tenant_id AND consent.status = 'ONAY'
                   AND consent.observed_at >= range_from AND consent.observed_at < range_until),
            'consent_ret', (
                SELECT count(*) FROM compliance.iys_consents AS consent
                 WHERE consent.deployment_id = private.current_deployment_id()
                   AND consent.tenant_id = p_tenant_id AND consent.status = 'RET'
                   AND consent.observed_at >= range_from AND consent.observed_at < range_until),
            'opt_out_events', (
                SELECT count(*) FROM compliance.opt_out_events AS event
                 WHERE event.deployment_id = private.current_deployment_id()
                   AND event.tenant_id = p_tenant_id
                   AND event.occurred_at >= range_from AND event.occurred_at < range_until),
            'cancelled_recipients', (
                SELECT COALESCE(sum(event.cancelled_recipient_count), 0)
                  FROM compliance.opt_out_events AS event
                 WHERE event.deployment_id = private.current_deployment_id()
                   AND event.tenant_id = p_tenant_id
                   AND event.occurred_at >= range_from AND event.occurred_at < range_until)
        )) INTO rows_value;
    ELSE
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'unsupported export report';
    END IF;
    IF pg_catalog.jsonb_array_length(rows_value) > 10000
       OR pg_catalog.pg_column_size(rows_value) > 8388608 THEN
        RAISE EXCEPTION USING ERRCODE = '54000', MESSAGE = 'export snapshot limit exceeded';
    END IF;
    calculated_hash := extensions.digest(
        pg_catalog.convert_to(pg_catalog.jsonb_build_object(
            'job_id', p_job_id, 'report_code', job.report_code,
            'from', range_from, 'until', range_until, 'rows', rows_value
        )::text, 'UTF8'), 'sha256');
    INSERT INTO reporting.export_snapshots (
        deployment_id, tenant_id, export_job_id, source_from, source_until,
        rows_json, row_count, snapshot_hash
    ) VALUES (
        private.current_deployment_id(), p_tenant_id, p_job_id,
        range_from, range_until, rows_value,
        pg_catalog.jsonb_array_length(rows_value), calculated_hash
    );
    RETURN QUERY SELECT rows_value, calculated_hash, range_from, range_until, false;
END;
$function$;

CREATE FUNCTION reporting.worker_record_projection_v1(
    p_tenant_id uuid,
    p_job_id uuid,
    p_receipt_id uuid,
    p_insert_id text,
    p_batch_hash bytea,
    p_row_count integer,
    p_actor_id uuid,
    p_request_id uuid,
    p_at timestamptz
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
    existing reporting.export_projection_receipts%ROWTYPE;
BEGIN
    PERFORM private.require_archive_tenant_context(p_tenant_id, p_actor_id, p_request_id);
    IF p_receipt_id IS NULL OR p_insert_id IS DISTINCT FROM
        ('export:' || p_job_id::text || ':v1')
       OR pg_catalog.octet_length(p_batch_hash) <> 32
       OR p_row_count NOT BETWEEN 0 AND 10000 OR p_at IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid projection receipt';
    END IF;
    PERFORM 1 FROM reporting.export_jobs AS export
     WHERE export.deployment_id = private.current_deployment_id()
       AND export.tenant_id = p_tenant_id AND export.id = p_job_id
       AND export.status = 'running' AND export.claimed_by = p_actor_id
       AND export.claim_expires_at >= p_at;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'export claim unavailable';
    END IF;
    SELECT receipt.* INTO existing
      FROM reporting.export_projection_receipts AS receipt
     WHERE receipt.tenant_id = p_tenant_id AND receipt.export_job_id = p_job_id;
    IF FOUND THEN
        IF existing.id <> p_receipt_id OR existing.insert_id <> p_insert_id
           OR existing.batch_hash <> p_batch_hash OR existing.row_count <> p_row_count THEN
            RAISE EXCEPTION USING ERRCODE = '23505', MESSAGE = 'projection replay conflict';
        END IF;
        RETURN true;
    END IF;
    INSERT INTO reporting.export_projection_receipts (
        id, deployment_id, tenant_id, export_job_id, insert_id,
        batch_hash, row_count, projected_at
    ) VALUES (
        p_receipt_id, private.current_deployment_id(), p_tenant_id, p_job_id,
        p_insert_id, p_batch_hash, p_row_count, p_at
    );
    RETURN false;
END;
$function$;

CREATE FUNCTION reporting.worker_complete_export_v1(
    p_tenant_id uuid,
    p_job_id uuid,
    p_object_id uuid,
    p_content_hash bytea,
    p_delivery_token_hash bytea,
    p_projection_hash bytea,
    p_outbox_id uuid,
    p_outbox_payload bytea,
    p_actor_id uuid,
    p_request_id uuid,
    p_at timestamptz
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
    job reporting.export_jobs%ROWTYPE;
    event_payload jsonb;
    event_occurred_at timestamptz;
    object_hash bytea;
    object_state text;
BEGIN
    PERFORM private.require_archive_tenant_context(p_tenant_id, p_actor_id, p_request_id);
    IF p_job_id IS NULL OR p_object_id IS NULL OR p_outbox_id IS NULL
       OR pg_catalog.octet_length(p_content_hash) <> 32
       OR pg_catalog.octet_length(p_delivery_token_hash) <> 32
       OR pg_catalog.octet_length(p_projection_hash) <> 32
       OR p_outbox_payload IS NULL
       OR pg_catalog.octet_length(p_outbox_payload) NOT BETWEEN 2 AND 1048576
       OR p_at IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid export completion';
    END IF;
    BEGIN
        event_payload := pg_catalog.convert_from(p_outbox_payload, 'UTF8')::jsonb;
        event_occurred_at := (event_payload ->> 'occurred_at')::timestamptz;
    EXCEPTION WHEN OTHERS THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid export event';
    END;
    IF pg_catalog.jsonb_typeof(event_payload) <> 'object'
       OR event_payload ->> 'event_id' IS DISTINCT FROM p_outbox_id::text
       OR event_payload ->> 'event_type' IS DISTINCT FROM 'reporting.export_completed'
       OR event_payload ->> 'schema_version' IS DISTINCT FROM '1'
       OR event_payload ->> 'deployment_id' IS DISTINCT FROM private.current_deployment_id()::text
       OR event_payload ->> 'tenant_id' IS DISTINCT FROM p_tenant_id::text
       OR event_payload ->> 'aggregate_id' IS DISTINCT FROM p_job_id::text
       OR event_payload ->> 'correlation_id' IS DISTINCT FROM p_request_id::text
       OR event_occurred_at IS DISTINCT FROM p_at
       OR event_payload -> 'payload' ->> 'object_id' IS DISTINCT FROM p_object_id::text
       OR event_payload -> 'payload' ->> 'content_sha256'
            IS DISTINCT FROM pg_catalog.encode(p_content_hash, 'hex') THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'export event mismatch';
    END IF;
    SELECT export.* INTO job
      FROM reporting.export_jobs AS export
     WHERE export.deployment_id = private.current_deployment_id()
       AND export.tenant_id = p_tenant_id AND export.id = p_job_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'P0002', MESSAGE = 'export job not found';
    END IF;
    IF event_payload -> 'payload' ->> 'format' IS DISTINCT FROM job.format
       OR event_payload -> 'payload' ->> 'delivery_ready' IS DISTINCT FROM 'true' THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'export event result mismatch';
    END IF;
    IF job.status = 'completed' THEN
        IF job.result_object_id = p_object_id
           AND job.result_content_hash = p_content_hash
           AND job.delivery_token_hash = p_delivery_token_hash THEN
            RETURN true;
        END IF;
        RAISE EXCEPTION USING ERRCODE = '23505', MESSAGE = 'export completion conflict';
    END IF;
    IF job.status <> 'running' OR job.claimed_by <> p_actor_id
       OR job.claim_expires_at < p_at THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'export claim unavailable';
    END IF;
    PERFORM 1 FROM reporting.export_projection_receipts AS receipt
     WHERE receipt.tenant_id = p_tenant_id AND receipt.export_job_id = p_job_id
       AND receipt.batch_hash = p_projection_hash;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'projection receipt unavailable';
    END IF;
    SELECT object.content_sha256, object.state INTO object_hash, object_state
      FROM objectstore.objects AS object
     WHERE object.deployment_id = private.current_deployment_id()
       AND object.tenant_id = p_tenant_id AND object.id = p_object_id
       AND object.bucket = 'exports' AND object.category = 'report-export';
    IF NOT FOUND OR object_state <> 'available' OR object_hash <> p_content_hash THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'export object mismatch';
    END IF;
    UPDATE reporting.export_jobs AS export
       SET status = 'completed', result_object_id = p_object_id,
           result_content_hash = p_content_hash,
           delivery_token_hash = p_delivery_token_hash,
           claim_expires_at = NULL, completed_at = p_at
     WHERE export.deployment_id = private.current_deployment_id()
       AND export.tenant_id = p_tenant_id AND export.id = p_job_id;
    INSERT INTO messaging.outbox (
        deployment_id, tenant_id, id, aggregate_type, aggregate_id,
        topic, partition_key, payload
    ) VALUES (
        private.current_deployment_id(), p_tenant_id, p_outbox_id,
        'export', p_job_id, 'exports.completed.v1',
        p_tenant_id::text || ':' || p_job_id::text, p_outbox_payload
    );
    RETURN false;
END;
$function$;

CREATE FUNCTION reporting.worker_fail_export_v1(
    p_tenant_id uuid,
    p_job_id uuid,
    p_safe_error_code text,
    p_actor_id uuid,
    p_request_id uuid,
    p_at timestamptz
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE current_status text;
BEGIN
    PERFORM private.require_archive_tenant_context(p_tenant_id, p_actor_id, p_request_id);
    IF p_safe_error_code !~ '^[a-z][a-z0-9_]{1,62}$' OR p_at IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid export failure';
    END IF;
    SELECT export.status INTO current_status
      FROM reporting.export_jobs AS export
     WHERE export.deployment_id = private.current_deployment_id()
       AND export.tenant_id = p_tenant_id AND export.id = p_job_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'P0002', MESSAGE = 'export job not found';
    END IF;
    IF current_status = 'failed' THEN RETURN true; END IF;
    UPDATE reporting.export_jobs AS export
       SET status = 'failed', safe_error_code = p_safe_error_code,
           claim_expires_at = NULL, completed_at = p_at
     WHERE export.deployment_id = private.current_deployment_id()
       AND export.tenant_id = p_tenant_id AND export.id = p_job_id
       AND export.status = 'running' AND export.claimed_by = p_actor_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'export claim unavailable';
    END IF;
    RETURN false;
END;
$function$;

CREATE FUNCTION audit.worker_claim_archive_v1(
    p_worker_id text,
    p_actor_id uuid,
    p_request_id uuid,
    p_lease_seconds integer,
    p_deployment_epoch bigint,
    p_at timestamptz
)
RETURNS TABLE (
    tenant_id uuid,
    archive_job_id uuid,
    lease_token uuid,
    event_type text,
    target_type text,
    target_id uuid,
    event_occurred_at timestamptz,
    requested_at timestamptz,
    payload_hash bytea,
    event_metadata jsonb,
    deployment_epoch bigint,
    next_sequence bigint,
    previous_hash bytea,
    attempt_count integer
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE selected_id uuid; new_token uuid := extensions.gen_random_uuid();
BEGIN
    PERFORM private.require_archive_deployment_context(p_actor_id, p_request_id);
    IF p_worker_id !~ '^[A-Za-z0-9._:-]{1,128}$'
       OR p_lease_seconds NOT BETWEEN 30 AND 900
       OR p_deployment_epoch < 1 OR p_at IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid archive claim';
    END IF;
    SELECT job.id INTO selected_id
      FROM audit.archive_jobs AS job
     WHERE job.deployment_id = private.current_deployment_id()
       AND (job.status = 'pending'
            OR (job.status = 'running' AND job.claim_expires_at <= p_at))
       AND job.attempt_count < 10
       AND (job.deployment_epoch IS NULL OR job.deployment_epoch = p_deployment_epoch)
       AND NOT EXISTS (
           SELECT 1 FROM audit.archive_jobs AS running
            WHERE running.deployment_id = job.deployment_id
              AND running.tenant_id = job.tenant_id
              AND running.status = 'running'
              AND running.claim_expires_at > p_at
              AND running.id <> job.id
       )
       AND pg_catalog.pg_try_advisory_xact_lock(
           pg_catalog.hashtextextended(job.tenant_id::text, 47047))
     ORDER BY job.requested_at, job.id
     FOR UPDATE SKIP LOCKED
     LIMIT 1;
    IF selected_id IS NULL THEN RETURN; END IF;
    UPDATE audit.archive_jobs AS job
       SET status = 'running', claimed_by = p_worker_id, lease_token = new_token,
           claimed_at = p_at,
           claim_expires_at = p_at + pg_catalog.make_interval(secs => p_lease_seconds),
           deployment_epoch = COALESCE(job.deployment_epoch, p_deployment_epoch),
           attempt_count = job.attempt_count + 1
     WHERE job.id = selected_id
       AND job.deployment_id = private.current_deployment_id();
    RETURN QUERY
    SELECT job.tenant_id, job.id, job.lease_token, event.event_type,
           event.target_type, event.target_id, event.occurred_at,
           job.requested_at, job.payload_hash, event.metadata, job.deployment_epoch,
           COALESCE(previous.sequence, 0) + 1,
           previous.chain_hash, job.attempt_count
      FROM audit.archive_jobs AS job
      JOIN audit.events AS event ON event.id = job.audit_event_id
      LEFT JOIN LATERAL (
          SELECT manifest.sequence, manifest.chain_hash
            FROM audit.evidence_manifests AS manifest
           WHERE manifest.deployment_id = job.deployment_id
             AND manifest.tenant_id = job.tenant_id
           ORDER BY manifest.sequence DESC LIMIT 1
      ) AS previous ON true
     WHERE job.id = selected_id
       AND job.deployment_id = private.current_deployment_id();
END;
$function$;

CREATE FUNCTION audit.worker_complete_archive_v1(
    p_tenant_id uuid,
    p_archive_job_id uuid,
    p_lease_token uuid,
    p_manifest_id uuid,
    p_evidence_id text,
    p_sequence bigint,
    p_previous_hash bytea,
    p_chain_hash bytea,
    p_object_id uuid,
    p_object_hash bytea,
    p_object_version_token_hash bytea,
    p_retention_until timestamptz,
    p_legal_hold boolean,
    p_worker_id text,
    p_actor_id uuid,
    p_request_id uuid,
    p_outbox_id uuid,
    p_outbox_payload bytea,
    p_at timestamptz
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
    job audit.archive_jobs%ROWTYPE;
    source audit.events%ROWTYPE;
    latest_sequence bigint;
    latest_hash bytea;
    expected_hash bytea;
    aggregate_type_value text;
    aggregate_id_value uuid;
    object_row objectstore.objects%ROWTYPE;
    event_payload jsonb;
    event_occurred_at timestamptz;
BEGIN
    PERFORM private.require_archive_tenant_context(p_tenant_id, p_actor_id, p_request_id);
    IF p_worker_id !~ '^[A-Za-z0-9._:-]{1,128}$'
       OR p_archive_job_id IS NULL OR p_lease_token IS NULL
       OR p_manifest_id IS NULL OR p_object_id IS NULL OR p_outbox_id IS NULL
       OR p_evidence_id IS DISTINCT FROM ('audit:' || p_archive_job_id::text)
       OR p_sequence < 1
       OR (p_sequence = 1) IS DISTINCT FROM (p_previous_hash IS NULL)
       OR (p_previous_hash IS NOT NULL AND pg_catalog.octet_length(p_previous_hash) <> 32)
       OR pg_catalog.octet_length(p_chain_hash) <> 32
       OR pg_catalog.octet_length(p_object_hash) <> 32
       OR pg_catalog.octet_length(p_object_version_token_hash) <> 32
       OR p_outbox_payload IS NULL
       OR pg_catalog.octet_length(p_outbox_payload) NOT BETWEEN 2 AND 1048576
       OR p_at IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid archive completion';
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(p_tenant_id::text, 47047));
    SELECT archive.* INTO job
      FROM audit.archive_jobs AS archive
     WHERE archive.deployment_id = private.current_deployment_id()
       AND archive.tenant_id = p_tenant_id AND archive.id = p_archive_job_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'P0002', MESSAGE = 'archive job not found';
    END IF;
    IF job.status = 'completed' THEN
        IF job.evidence_manifest_id = p_manifest_id THEN RETURN true; END IF;
        RAISE EXCEPTION USING ERRCODE = '23505', MESSAGE = 'archive completion conflict';
    END IF;
    IF job.status <> 'running' OR job.claimed_by <> p_worker_id
       OR job.lease_token <> p_lease_token OR job.claim_expires_at < p_at
       OR p_at < job.requested_at OR p_at > job.requested_at + interval '30 minutes'
       OR p_retention_until < p_at + interval '3 years' THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'archive claim or SLA unavailable';
    END IF;
    SELECT event.* INTO STRICT source FROM audit.events AS event
     WHERE event.id = job.audit_event_id
       AND event.deployment_id = private.current_deployment_id()
       AND event.tenant_id = p_tenant_id;
    SELECT manifest.sequence, manifest.chain_hash
      INTO latest_sequence, latest_hash
      FROM audit.evidence_manifests AS manifest
     WHERE manifest.deployment_id = private.current_deployment_id()
       AND manifest.tenant_id = p_tenant_id
     ORDER BY manifest.sequence DESC LIMIT 1;
    IF COALESCE(latest_sequence, 0) + 1 <> p_sequence
       OR latest_hash IS DISTINCT FROM p_previous_hash THEN
        RAISE EXCEPTION USING ERRCODE = '40001', MESSAGE = 'archive chain advanced';
    END IF;
    expected_hash := extensions.digest(
        COALESCE(p_previous_hash, decode(repeat('00', 32), 'hex'))
        || job.payload_hash
        || pg_catalog.convert_to(p_evidence_id, 'UTF8')
        || pg_catalog.int8send(p_sequence), 'sha256');
    IF expected_hash <> p_chain_hash THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'archive chain hash mismatch';
    END IF;
    SELECT object.* INTO object_row
      FROM objectstore.objects AS object
     WHERE object.deployment_id = private.current_deployment_id()
       AND object.tenant_id = p_tenant_id AND object.id = p_object_id;
    IF NOT FOUND OR object_row.bucket <> 'audit-evidence'
       OR object_row.category <> 'audit-manifest'
       OR object_row.state <> 'available' OR object_row.scan_status <> 'clean'
       OR object_row.content_sha256 <> p_object_hash
       OR object_row.retention_until IS DISTINCT FROM p_retention_until
       OR object_row.legal_hold IS DISTINCT FROM p_legal_hold THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'WORM object proof mismatch';
    END IF;
    aggregate_type_value := CASE
        WHEN source.event_type LIKE 'campaign.%' THEN 'campaign'
        WHEN source.event_type LIKE '%consent%' OR source.event_type LIKE '%opt_out%' THEN 'consent'
        WHEN source.event_type LIKE '%kep%' THEN 'kep'
        WHEN source.event_type LIKE '%esign%' THEN 'esign'
        WHEN source.event_type LIKE 'message.%' THEN 'message'
        ELSE 'audit_export'
    END;
    aggregate_id_value := COALESCE(source.target_id, source.id);
    INSERT INTO audit.evidence_manifests (
        id, deployment_id, tenant_id, evidence_id, sequence, event_type,
        aggregate_type, aggregate_id, event_occurred_at, requested_at,
        generated_at, payload_hash, previous_hash, chain_hash,
        evidence_object_id, object_version_token, retention_until, legal_hold
    ) VALUES (
        p_manifest_id, private.current_deployment_id(), p_tenant_id,
        p_evidence_id, p_sequence, source.event_type, aggregate_type_value,
        aggregate_id_value, source.occurred_at, job.requested_at, p_at,
        job.payload_hash, p_previous_hash, p_chain_hash, p_object_id,
        p_object_version_token_hash, p_retention_until, p_legal_hold
    );
    BEGIN
        event_payload := pg_catalog.convert_from(p_outbox_payload, 'UTF8')::jsonb;
        event_occurred_at := (event_payload ->> 'occurred_at')::timestamptz;
    EXCEPTION WHEN OTHERS THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid archive event';
    END;
    IF event_payload ->> 'event_id' IS DISTINCT FROM p_outbox_id::text
       OR event_payload ->> 'event_type' IS DISTINCT FROM 'audit.evidence_archived'
       OR event_payload ->> 'schema_version' IS DISTINCT FROM '1'
       OR event_payload ->> 'deployment_id' IS DISTINCT FROM private.current_deployment_id()::text
       OR event_payload ->> 'tenant_id' IS DISTINCT FROM p_tenant_id::text
       OR event_payload ->> 'aggregate_id' IS DISTINCT FROM p_archive_job_id::text
       OR event_payload ->> 'correlation_id' IS DISTINCT FROM p_request_id::text
       OR event_occurred_at IS DISTINCT FROM p_at
       OR event_payload -> 'payload' ->> 'manifest_id' IS DISTINCT FROM p_manifest_id::text
       OR event_payload -> 'payload' ->> 'chain_sha256'
            IS DISTINCT FROM pg_catalog.encode(p_chain_hash, 'hex')
       OR event_payload -> 'payload' ->> 'sequence' IS DISTINCT FROM p_sequence::text THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'archive event mismatch';
    END IF;
    UPDATE audit.archive_jobs AS archive
       SET status = 'completed', evidence_manifest_id = p_manifest_id,
           claim_expires_at = NULL, completed_at = p_at
     WHERE archive.deployment_id = private.current_deployment_id()
       AND archive.tenant_id = p_tenant_id AND archive.id = p_archive_job_id;
    INSERT INTO messaging.outbox (
        deployment_id, tenant_id, id, aggregate_type, aggregate_id,
        topic, partition_key, payload
    ) VALUES (
        private.current_deployment_id(), p_tenant_id, p_outbox_id,
        'evidence', p_archive_job_id, 'audit.evidence.archived.v1',
        p_tenant_id::text || ':' || p_archive_job_id::text, p_outbox_payload
    );
    RETURN false;
END;
$function$;

CREATE FUNCTION audit.worker_fail_archive_v1(
    p_tenant_id uuid,
    p_archive_job_id uuid,
    p_lease_token uuid,
    p_worker_id text,
    p_safe_error_code text,
    p_actor_id uuid,
    p_request_id uuid,
    p_at timestamptz
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE current_status text;
BEGIN
    PERFORM private.require_archive_tenant_context(p_tenant_id, p_actor_id, p_request_id);
    IF p_worker_id !~ '^[A-Za-z0-9._:-]{1,128}$'
       OR p_safe_error_code !~ '^[a-z][a-z0-9_]{1,62}$' OR p_at IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid archive failure';
    END IF;
    SELECT archive.status INTO current_status
      FROM audit.archive_jobs AS archive
     WHERE archive.deployment_id = private.current_deployment_id()
       AND archive.tenant_id = p_tenant_id AND archive.id = p_archive_job_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'P0002', MESSAGE = 'archive job not found';
    END IF;
    IF current_status = 'failed' THEN RETURN true; END IF;
    UPDATE audit.archive_jobs AS archive
       SET status = 'failed', safe_error_code = p_safe_error_code,
           claim_expires_at = NULL, completed_at = p_at
     WHERE archive.deployment_id = private.current_deployment_id()
       AND archive.tenant_id = p_tenant_id AND archive.id = p_archive_job_id
       AND archive.status = 'running' AND archive.claimed_by = p_worker_id
       AND archive.lease_token = p_lease_token;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'archive claim unavailable';
    END IF;
    RETURN false;
END;
$function$;

RESET ROLE;
REVOKE CREATE ON SCHEMA objectstore, reporting, audit FROM app_authz_definer;

REVOKE ALL ON FUNCTION objectstore.register_generated_artifact_v1(
        uuid, uuid, text, text, text, bigint, bytea, timestamptz, boolean,
        jsonb, uuid, uuid, timestamptz),
    reporting.worker_claim_export_v1(text, uuid, uuid, integer, timestamptz),
    reporting.worker_snapshot_export_v1(uuid, uuid, uuid, uuid, timestamptz),
    reporting.worker_record_projection_v1(
        uuid, uuid, uuid, text, bytea, integer, uuid, uuid, timestamptz),
    reporting.worker_complete_export_v1(
        uuid, uuid, uuid, bytea, bytea, bytea, uuid, bytea,
        uuid, uuid, timestamptz),
    reporting.worker_fail_export_v1(uuid, uuid, text, uuid, uuid, timestamptz),
    audit.worker_claim_archive_v1(text, uuid, uuid, integer, bigint, timestamptz),
    audit.worker_complete_archive_v1(
        uuid, uuid, uuid, uuid, text, bigint, bytea, bytea, uuid, bytea,
        bytea, timestamptz, boolean, text, uuid, uuid, uuid, bytea, timestamptz),
    audit.worker_fail_archive_v1(
        uuid, uuid, uuid, text, text, uuid, uuid, timestamptz)
    FROM PUBLIC, anon, authenticated, service_role, svc_control_api,
         svc_ingest, svc_compliance, svc_billing, svc_routing, svc_dlr,
         svc_archive, svc_audit_writer;

GRANT USAGE ON SCHEMA reporting, audit, objectstore TO svc_archive;
GRANT EXECUTE ON FUNCTION objectstore.register_generated_artifact_v1(
        uuid, uuid, text, text, text, bigint, bytea, timestamptz, boolean,
        jsonb, uuid, uuid, timestamptz),
    reporting.worker_claim_export_v1(text, uuid, uuid, integer, timestamptz),
    reporting.worker_snapshot_export_v1(uuid, uuid, uuid, uuid, timestamptz),
    reporting.worker_record_projection_v1(
        uuid, uuid, uuid, text, bytea, integer, uuid, uuid, timestamptz),
    reporting.worker_complete_export_v1(
        uuid, uuid, uuid, bytea, bytea, bytea, uuid, bytea,
        uuid, uuid, timestamptz),
    reporting.worker_fail_export_v1(uuid, uuid, text, uuid, uuid, timestamptz),
    audit.worker_claim_archive_v1(text, uuid, uuid, integer, bigint, timestamptz),
    audit.worker_complete_archive_v1(
        uuid, uuid, uuid, uuid, text, bigint, bytea, bytea, uuid, bytea,
        bytea, timestamptz, boolean, text, uuid, uuid, uuid, bytea, timestamptz),
    audit.worker_fail_archive_v1(
        uuid, uuid, uuid, text, text, uuid, uuid, timestamptz)
    TO svc_archive;

REVOKE ALL ON reporting.export_snapshots,
    reporting.export_projection_receipts, audit.archive_jobs
    FROM PUBLIC, anon, authenticated, service_role, svc_control_api,
         svc_ingest, svc_compliance, svc_billing, svc_routing, svc_dlr,
         svc_archive, svc_audit_writer;

COMMENT ON FUNCTION reporting.worker_claim_export_v1(text, uuid, uuid, integer, timestamptz)
IS 'Deployment-scoped lease claim; tenant is returned from authoritative PostgreSQL state';
COMMENT ON FUNCTION audit.worker_complete_archive_v1(
    uuid, uuid, uuid, uuid, text, bigint, bytea, bytea, uuid, bytea,
    bytea, timestamptz, boolean, text, uuid, uuid, uuid, bytea, timestamptz)
IS 'Atomically verifies tenant hash-chain/WORM proof, appends evidence metadata, and emits the archive event';

COMMIT;
