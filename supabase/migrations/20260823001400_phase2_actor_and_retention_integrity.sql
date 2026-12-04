BEGIN;

-- Close audit findings at the database boundary. No runtime, login, definer,
-- superuser, or BYPASSRLS role is introduced by this migration.

-- Tenant-facing control code cannot choose its own risk score. The database
-- default is zero; only the compliance service may update the reviewed score.
REVOKE INSERT (risk_score), UPDATE (risk_score)
    ON onboarding.applications FROM svc_control_api;
GRANT UPDATE (risk_score)
    ON onboarding.applications TO svc_compliance;

-- Object retention, legal hold, and initial lifecycle state are server-owned.
-- A dedicated archive service may monotonically extend retention or enable a
-- hold, while normal control/ingest services keep their narrower lifecycle ACL.
REVOKE INSERT (state, retention_until, legal_hold)
    ON objectstore.objects FROM svc_control_api, svc_ingest;
REVOKE UPDATE (retention_until, legal_hold)
    ON objectstore.objects FROM svc_control_api, svc_ingest;
REVOKE UPDATE (
    detected_mime, byte_size, content_sha256, scan_status
) ON objectstore.objects FROM svc_control_api;

GRANT UPDATE (retention_until, legal_hold, state)
    ON objectstore.objects TO svc_archive;

-- A lift is a new compliance decision, not a rewrite of the original
-- suppression reason.  Keep its reason as immutable evidence paired with the
-- actor and timestamp.
SET LOCAL ROLE owner_contacts;
ALTER TABLE contacts.suppressions
    ADD COLUMN lift_reason_code text;
ALTER TABLE contacts.suppressions
    ADD CONSTRAINT suppressions_lift_evidence_shape CHECK (
        (lifted_at IS NULL AND lifted_by IS NULL AND lift_reason_code IS NULL)
        OR (
            lifted_at IS NOT NULL
            AND lifted_by IS NOT NULL
            AND lift_reason_code ~ '^[a-z][a-z0-9_]{1,62}$'
        )
    );
COMMENT ON COLUMN contacts.suppressions.lift_reason_code IS
    'Immutable reason for lifting the suppression; distinct from the original suppression reason';
RESET ROLE;

GRANT SELECT (lift_reason_code) ON contacts.suppressions
    TO svc_control_api, svc_compliance, svc_ingest, svc_archive;
GRANT UPDATE (lift_reason_code) ON contacts.suppressions TO svc_compliance;

GRANT USAGE ON SCHEMA private
    TO svc_control_api, svc_compliance, svc_ingest, svc_archive;

SET LOCAL ROLE owner_private;

CREATE FUNCTION private.current_request_id()
RETURNS uuid
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $$
    SELECT NULLIF(pg_catalog.current_setting('app.request_id', true), '')::uuid
$$;

CREATE FUNCTION private.enforce_phase2_actor_context()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $$
DECLARE
    context_actor uuid;
    supplied_actor text;
BEGIN
    -- app_migrator is NOLOGIN/NOBYPASSRLS and unreachable from runtime roles.
    -- It remains the only exception for deterministic seeds and migrations.
    IF pg_catalog.pg_has_role(current_user, 'app_migrator', 'USAGE') THEN
        RETURN NEW;
    END IF;

    context_actor := private.current_actor_id();
    IF context_actor IS NULL OR TG_NARGS <> 1 THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'missing Phase 2 actor context';
    END IF;

    supplied_actor := pg_catalog.to_jsonb(NEW) ->> TG_ARGV[0];
    IF supplied_actor IS NULL OR supplied_actor::uuid <> context_actor THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'Phase 2 actor does not match request context';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION private.enforce_suppression_lift()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $$
DECLARE
    context_actor uuid;
    context_request uuid;
BEGIN
    IF pg_catalog.pg_has_role(current_user, 'app_migrator', 'USAGE') THEN
        RETURN NEW;
    END IF;

    context_actor := private.current_actor_id();
    context_request := private.current_request_id();
    IF context_actor IS NULL OR context_request IS NULL THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'suppression lift requires actor and request context';
    END IF;

    IF OLD.lifted_at IS NOT NULL THEN
        IF NEW.lifted_at IS DISTINCT FROM OLD.lifted_at
           OR NEW.lifted_by IS DISTINCT FROM OLD.lifted_by
           OR NEW.lift_reason_code IS DISTINCT FROM OLD.lift_reason_code THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'suppression lift evidence is immutable';
        END IF;
        RETURN NEW;
    END IF;

    IF NEW.lifted_at IS NULL OR NEW.lifted_by IS NULL
       OR NEW.lifted_by <> context_actor
       OR NEW.lifted_at < OLD.starts_at
       OR NEW.lift_reason_code IS NULL
       OR NEW.lift_reason_code !~ '^[a-z][a-z0-9_]{1,62}$' THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'suppression lift must bind actor, time, and reason';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION private.audit_suppression_lift()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $$
DECLARE
    context_request uuid := private.current_request_id();
BEGIN
    IF OLD.lifted_at IS NULL AND NEW.lifted_at IS NOT NULL THEN
        INSERT INTO audit.events (
            deployment_id, tenant_id, occurred_at, actor_type, actor_id,
            event_type, target_type, target_id, reason_code, request_id,
            metadata
        ) VALUES (
            NEW.deployment_id, NEW.tenant_id, NEW.lifted_at, 'operator',
            NEW.lifted_by, 'contacts.suppression_lifted', 'suppression',
            NEW.id, NEW.lift_reason_code, context_request,
            pg_catalog.jsonb_build_object('source', NEW.source)
        );
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION private.enforce_object_lifecycle()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $$
BEGIN
    IF pg_catalog.pg_has_role(current_user, 'app_migrator', 'USAGE') THEN
        RETURN NEW;
    END IF;

    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'upload_pending'
           OR NEW.scan_status <> 'pending'
           OR NEW.retention_until IS NOT NULL
           OR NEW.legal_hold THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'object must start upload-pending without retention or legal hold';
        END IF;
        RETURN NEW;
    END IF;

    IF OLD.retention_until IS NOT NULL
       AND (
           NEW.retention_until IS NULL
           OR NEW.retention_until < OLD.retention_until
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'object retention may only be extended';
    END IF;
    IF NEW.retention_until IS DISTINCT FROM OLD.retention_until
       AND NEW.retention_until <= statement_timestamp() THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'new object retention must be in the future';
    END IF;
    IF OLD.legal_hold AND NOT NEW.legal_hold THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'object legal hold cannot be cleared in place';
    END IF;
    IF OLD.state = 'deleted'
       AND (
           NEW.state IS DISTINCT FROM OLD.state
           OR NEW.scan_status IS DISTINCT FROM OLD.scan_status
           OR NEW.retention_until IS DISTINCT FROM OLD.retention_until
           OR NEW.legal_hold IS DISTINCT FROM OLD.legal_hold
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'deleted object lifecycle evidence is immutable';
    END IF;
    IF NEW.state = 'deleted'
       AND (
           NEW.legal_hold
           OR (
               NEW.retention_until IS NOT NULL
               AND NEW.retention_until > statement_timestamp()
           )
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'retained or legally held object cannot be deleted';
    END IF;

    IF NEW.state IS DISTINCT FROM OLD.state
       AND NOT (
           (OLD.state = 'upload_pending'
               AND NEW.state IN ('quarantined', 'rejected', 'deleted'))
           OR (OLD.state = 'quarantined'
               AND NEW.state IN ('available', 'rejected', 'deleted'))
           OR (OLD.state IN ('available', 'rejected')
               AND NEW.state = 'deleted')
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'invalid object state transition';
    END IF;

    IF NEW.scan_status IS DISTINCT FROM OLD.scan_status
       AND NOT (
           (OLD.scan_status = 'pending'
               AND NEW.scan_status IN ('clean', 'infected', 'error'))
           OR (OLD.scan_status = 'error' AND NEW.scan_status = 'pending')
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'invalid malware scan transition';
    END IF;
    IF NEW.scan_status = 'infected' AND NEW.state <> 'rejected' THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'infected object must be rejected atomically';
    END IF;
    RETURN NEW;
END;
$$;

RESET ROLE;

REVOKE ALL ON FUNCTION private.current_request_id() FROM PUBLIC;
REVOKE ALL ON FUNCTION private.enforce_phase2_actor_context() FROM PUBLIC;
REVOKE ALL ON FUNCTION private.enforce_suppression_lift() FROM PUBLIC;
REVOKE ALL ON FUNCTION private.audit_suppression_lift() FROM PUBLIC;
REVOKE ALL ON FUNCTION private.enforce_object_lifecycle() FROM PUBLIC;

GRANT EXECUTE ON FUNCTION private.current_actor_id(),
    private.current_request_id()
    TO svc_control_api, svc_compliance, svc_ingest, svc_archive;
GRANT EXECUTE ON FUNCTION private.enforce_phase2_actor_context(),
    private.enforce_suppression_lift(),
    private.audit_suppression_lift()
    TO owner_onboarding, owner_compliance, owner_objectstore, owner_contacts;
GRANT EXECUTE ON FUNCTION private.enforce_object_lifecycle()
    TO owner_objectstore;

SET LOCAL ROLE owner_onboarding;
CREATE TRIGGER applications_enforce_actor_context
BEFORE INSERT ON onboarding.applications
FOR EACH ROW EXECUTE FUNCTION private.enforce_phase2_actor_context('created_by');
CREATE TRIGGER application_documents_enforce_actor_context
BEFORE INSERT ON onboarding.application_documents
FOR EACH ROW EXECUTE FUNCTION private.enforce_phase2_actor_context('created_by');
CREATE TRIGGER reviews_enforce_actor_context
BEFORE INSERT ON onboarding.reviews
FOR EACH ROW EXECUTE FUNCTION private.enforce_phase2_actor_context('reviewer_actor_id');
RESET ROLE;

SET LOCAL ROLE owner_compliance;
CREATE TRIGGER sender_headers_enforce_actor_context
BEFORE INSERT ON compliance.sender_headers
FOR EACH ROW EXECUTE FUNCTION private.enforce_phase2_actor_context('created_by');
CREATE TRIGGER header_reviews_enforce_actor_context
BEFORE INSERT ON compliance.header_reviews
FOR EACH ROW EXECUTE FUNCTION private.enforce_phase2_actor_context('reviewer_actor_id');
CREATE TRIGGER verified_domains_enforce_actor_context
BEFORE INSERT ON compliance.verified_domains
FOR EACH ROW EXECUTE FUNCTION private.enforce_phase2_actor_context('created_by');
CREATE TRIGGER domain_reviews_enforce_actor_context
BEFORE INSERT ON compliance.domain_reviews
FOR EACH ROW EXECUTE FUNCTION private.enforce_phase2_actor_context('reviewer_actor_id');
RESET ROLE;

SET LOCAL ROLE owner_objectstore;
CREATE TRIGGER objects_enforce_actor_context
BEFORE INSERT ON objectstore.objects
FOR EACH ROW EXECUTE FUNCTION private.enforce_phase2_actor_context('created_by');
CREATE TRIGGER signed_url_requests_enforce_actor_context
BEFORE INSERT ON objectstore.signed_url_requests
FOR EACH ROW EXECUTE FUNCTION private.enforce_phase2_actor_context('actor_id');
CREATE TRIGGER objects_enforce_lifecycle
BEFORE INSERT OR UPDATE OF state, scan_status, retention_until, legal_hold
ON objectstore.objects
FOR EACH ROW EXECUTE FUNCTION private.enforce_object_lifecycle();

CREATE POLICY objects_archive_retention_update
ON objectstore.objects
FOR UPDATE
TO svc_archive
USING (private.phase2_context_matches(deployment_id, tenant_id))
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));
RESET ROLE;

SET LOCAL ROLE owner_contacts;
CREATE TRIGGER custom_fields_enforce_actor_context
BEFORE INSERT ON contacts.custom_field_definitions
FOR EACH ROW EXECUTE FUNCTION private.enforce_phase2_actor_context('created_by');
CREATE TRIGGER contacts_enforce_actor_context
BEFORE INSERT ON contacts.contacts
FOR EACH ROW EXECUTE FUNCTION private.enforce_phase2_actor_context('created_by');
CREATE TRIGGER lists_enforce_actor_context
BEFORE INSERT ON contacts.lists
FOR EACH ROW EXECUTE FUNCTION private.enforce_phase2_actor_context('created_by');
CREATE TRIGGER list_members_enforce_actor_context
BEFORE INSERT ON contacts.list_members
FOR EACH ROW EXECUTE FUNCTION private.enforce_phase2_actor_context('added_by');
CREATE TRIGGER tags_enforce_actor_context
BEFORE INSERT ON contacts.tags
FOR EACH ROW EXECUTE FUNCTION private.enforce_phase2_actor_context('created_by');
CREATE TRIGGER contact_tags_enforce_actor_context
BEFORE INSERT ON contacts.contact_tags
FOR EACH ROW EXECUTE FUNCTION private.enforce_phase2_actor_context('added_by');
CREATE TRIGGER suppressions_enforce_actor_context
BEFORE INSERT ON contacts.suppressions
FOR EACH ROW EXECUTE FUNCTION private.enforce_phase2_actor_context('created_by');
CREATE TRIGGER import_jobs_enforce_actor_context
BEFORE INSERT ON contacts.import_jobs
FOR EACH ROW EXECUTE FUNCTION private.enforce_phase2_actor_context('created_by');
CREATE TRIGGER export_jobs_enforce_actor_context
BEFORE INSERT ON contacts.export_jobs
FOR EACH ROW EXECUTE FUNCTION private.enforce_phase2_actor_context('created_by');
CREATE TRIGGER suppressions_enforce_lift
BEFORE UPDATE OF lifted_at, lifted_by, lift_reason_code ON contacts.suppressions
FOR EACH ROW EXECUTE FUNCTION private.enforce_suppression_lift();
CREATE TRIGGER suppressions_audit_lift
AFTER UPDATE OF lifted_at, lifted_by, lift_reason_code ON contacts.suppressions
FOR EACH ROW EXECUTE FUNCTION private.audit_suppression_lift();
RESET ROLE;

SET LOCAL ROLE owner_audit;
CREATE POLICY audit_events_suppression_lift_insert
ON audit.events
FOR INSERT
TO svc_compliance
WITH CHECK (
    private.phase2_context_matches(deployment_id, tenant_id)
    AND pg_catalog.pg_trigger_depth() > 0
    AND tenant_id IS NOT NULL
    AND actor_type = 'operator'
    AND actor_id = private.current_actor_id()
    AND event_type = 'contacts.suppression_lifted'
    AND target_type = 'suppression'
    AND target_id IS NOT NULL
    AND reason_code IS NOT NULL
    AND request_id = private.current_request_id()
);
RESET ROLE;

-- Reassert the direct browser boundary after expanding private helpers.
REVOKE ALL ON FUNCTION private.current_request_id(),
    private.enforce_phase2_actor_context(),
    private.enforce_suppression_lift(),
    private.audit_suppression_lift(),
    private.enforce_object_lifecycle()
    FROM anon, authenticated, service_role;

COMMIT;
