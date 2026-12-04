BEGIN;

-- Phase 2 runtime hardening deliberately adds no LOGIN, SUPERUSER, or
-- BYPASSRLS identity.  Every function below is SECURITY INVOKER with an empty
-- search_path.  FORCE RLS therefore remains in force for the calling service.

GRANT USAGE ON SCHEMA private
    TO owner_onboarding, owner_contacts, owner_compliance, owner_objectstore;
GRANT EXECUTE ON FUNCTION private.touch_updated_at()
    TO owner_onboarding, owner_contacts, owner_compliance, owner_objectstore;

SET LOCAL ROLE owner_private;

CREATE FUNCTION private.phase2_context_matches(
    p_deployment_id uuid,
    p_tenant_id uuid
)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $$
    SELECT p_deployment_id IS NOT NULL
       AND p_tenant_id IS NOT NULL
       AND p_deployment_id = private.current_deployment_id()
       AND p_tenant_id = private.current_tenant_id()
$$;

CREATE FUNCTION private.reject_phase2_scope_reassignment()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $$
BEGIN
    IF NEW.deployment_id IS DISTINCT FROM OLD.deployment_id
       OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'deployment and tenant ownership are immutable';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION private.reject_phase2_history_mutation()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $$
BEGIN
    RAISE EXCEPTION USING
        ERRCODE = '55000',
        MESSAGE = 'Phase 2 decision and evidence history is append-only';
END;
$$;

RESET ROLE;

REVOKE ALL ON FUNCTION private.phase2_context_matches(uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION private.reject_phase2_scope_reassignment() FROM PUBLIC;
REVOKE ALL ON FUNCTION private.reject_phase2_history_mutation() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION private.phase2_context_matches(uuid, uuid)
    TO owner_onboarding, owner_contacts, owner_compliance, owner_objectstore,
       svc_control_api, svc_compliance, svc_ingest, svc_archive;
GRANT EXECUTE ON FUNCTION private.reject_phase2_scope_reassignment()
    TO owner_onboarding, owner_contacts, owner_compliance, owner_objectstore;
GRANT EXECUTE ON FUNCTION private.reject_phase2_history_mutation()
    TO owner_onboarding, owner_contacts, owner_compliance, owner_objectstore;
GRANT EXECUTE ON FUNCTION private.current_tenant_id(),
    private.current_deployment_id()
    TO svc_control_api, svc_compliance, svc_ingest, svc_archive;

SET LOCAL ROLE owner_onboarding;

CREATE FUNCTION onboarding.guard_application_transition()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $$
BEGIN
    -- Migration fixtures may be applied only by the non-login migrator group
    -- (or a database superuser, which PostgreSQL cannot constrain with RLS).
    IF pg_catalog.pg_has_role(current_user, 'app_migrator', 'USAGE') THEN
        RETURN NEW;
    END IF;

    IF TG_OP = 'INSERT' THEN
        IF NEW.status NOT IN ('draft', 'submitted')
           OR NEW.decided_at IS NOT NULL THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'application must enter through draft or submitted';
        END IF;
        RETURN NEW;
    END IF;

    -- A parent mutation issued by an AFTER review trigger is the sole runtime
    -- route into operator-owned states.  Runtime callers cannot manufacture
    -- trigger depth by calling a trigger function directly.
    IF pg_catalog.pg_trigger_depth() > 1 THEN
        RETURN NEW;
    END IF;

    IF NEW.status IS NOT DISTINCT FROM OLD.status THEN
        IF NEW.submitted_at IS DISTINCT FROM OLD.submitted_at
           OR NEW.decided_at IS DISTINCT FROM OLD.decided_at THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'application workflow timestamps require a state transition';
        END IF;
        RETURN NEW;
    END IF;

    IF (OLD.status = 'draft' AND NEW.status IN ('submitted', 'cancelled'))
       OR (OLD.status = 'submitted' AND NEW.status = 'cancelled')
       OR (OLD.status = 'correction_required'
           AND NEW.status IN ('submitted', 'cancelled')) THEN
        IF NEW.status = 'submitted' AND NEW.submitted_at IS NULL THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'submitted application requires submitted_at';
        END IF;
        RETURN NEW;
    END IF;

    RAISE EXCEPTION USING
        ERRCODE = '23514',
        MESSAGE = 'application transition requires an append-only review';
END;
$$;

CREATE FUNCTION onboarding.apply_application_review()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $$
DECLARE
    parent_id uuid;
    parent_status text;
    target_status text;
BEGIN
    IF NOT pg_catalog.pg_has_role(current_user, 'app_migrator', 'USAGE')
       AND NOT private.phase2_context_matches(NEW.deployment_id, NEW.tenant_id) THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'review context does not match its parent scope';
    END IF;

    SELECT application.id, application.status
      INTO parent_id, parent_status
      FROM onboarding.applications AS application
     WHERE application.id = NEW.application_id
       AND application.tenant_id = NEW.tenant_id
       AND application.deployment_id = NEW.deployment_id
     FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'review parent is unavailable in the current scope';
    END IF;

    target_status := CASE
        WHEN NEW.decision = 'start_review'
         AND parent_status IN ('submitted', 'correction_required')
            THEN 'under_review'
        WHEN NEW.decision = 'request_correction'
         AND parent_status = 'under_review'
            THEN 'correction_required'
        WHEN NEW.decision = 'approve'
         AND parent_status = 'under_review'
            THEN 'approved'
        WHEN NEW.decision = 'reject'
         AND parent_status = 'under_review'
            THEN 'rejected'
        ELSE NULL
    END;

    IF target_status IS NULL THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'review decision is invalid for current application state';
    END IF;

    UPDATE onboarding.applications
       SET status = target_status,
           decided_at = CASE
               WHEN target_status IN ('approved', 'rejected')
                   THEN statement_timestamp()
               ELSE NULL
           END
     WHERE id = parent_id;

    INSERT INTO onboarding.application_events (
        deployment_id, tenant_id, application_id, from_status, to_status,
        actor_type, actor_id, reason_code, request_id, occurred_at
    ) VALUES (
        NEW.deployment_id, NEW.tenant_id, NEW.application_id,
        parent_status, target_status, 'operator', NEW.reviewer_actor_id,
        NEW.reason_code, NEW.request_id, NEW.created_at
    );

    INSERT INTO audit.events (
        deployment_id, tenant_id, occurred_at, actor_type, actor_id,
        event_type, target_type, target_id, reason_code, request_id, metadata
    ) VALUES (
        NEW.deployment_id, NEW.tenant_id, NEW.created_at, 'operator',
        NEW.reviewer_actor_id, 'onboarding.application_reviewed',
        'onboarding_application', NEW.application_id, NEW.reason_code,
        NEW.request_id,
        pg_catalog.jsonb_build_object(
            'from_status', parent_status,
            'to_status', target_status,
            'decision', NEW.decision,
            'policy_version', NEW.policy_version
        )
    );

    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION onboarding.guard_application_transition() FROM PUBLIC;
REVOKE ALL ON FUNCTION onboarding.apply_application_review() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION onboarding.guard_application_transition()
    TO owner_onboarding, svc_control_api, svc_compliance;
GRANT EXECUTE ON FUNCTION onboarding.apply_application_review()
    TO owner_onboarding, svc_compliance;

CREATE TRIGGER applications_guard_transition
BEFORE INSERT OR UPDATE OF status, submitted_at, decided_at
ON onboarding.applications
FOR EACH ROW EXECUTE FUNCTION onboarding.guard_application_transition();

CREATE TRIGGER reviews_apply_atomically
AFTER INSERT ON onboarding.reviews
FOR EACH ROW EXECUTE FUNCTION onboarding.apply_application_review();

RESET ROLE;

SET LOCAL ROLE owner_compliance;

CREATE FUNCTION compliance.guard_header_transition()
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
        IF NEW.status NOT IN ('draft', 'submitted')
           OR NEW.decided_at IS NOT NULL THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'sender header must enter through draft or submitted';
        END IF;
        RETURN NEW;
    END IF;

    IF pg_catalog.pg_trigger_depth() > 1 THEN
        RETURN NEW;
    END IF;

    IF NEW.status IS NOT DISTINCT FROM OLD.status THEN
        IF NEW.submitted_at IS DISTINCT FROM OLD.submitted_at
           OR NEW.decided_at IS DISTINCT FROM OLD.decided_at THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'sender-header workflow timestamps require a state transition';
        END IF;
        RETURN NEW;
    END IF;

    IF (OLD.status = 'draft' AND NEW.status = 'submitted')
       OR (OLD.status = 'correction_required' AND NEW.status = 'submitted') THEN
        IF NEW.submitted_at IS NULL THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'submitted sender header requires submitted_at';
        END IF;
        RETURN NEW;
    END IF;

    RAISE EXCEPTION USING
        ERRCODE = '23514',
        MESSAGE = 'sender-header transition requires an append-only review';
END;
$$;

CREATE FUNCTION compliance.guard_domain_transition()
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
        IF NEW.status NOT IN ('draft', 'submitted')
           OR NEW.decided_at IS NOT NULL THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'verified domain must enter through draft or submitted';
        END IF;
        RETURN NEW;
    END IF;

    IF pg_catalog.pg_trigger_depth() > 1 THEN
        RETURN NEW;
    END IF;

    IF NEW.status IS NOT DISTINCT FROM OLD.status THEN
        IF NEW.submitted_at IS DISTINCT FROM OLD.submitted_at
           OR NEW.decided_at IS DISTINCT FROM OLD.decided_at THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'domain workflow timestamps require a state transition';
        END IF;
        RETURN NEW;
    END IF;

    IF (OLD.status = 'draft' AND NEW.status = 'submitted')
       OR (OLD.status = 'correction_required' AND NEW.status = 'submitted') THEN
        IF NEW.submitted_at IS NULL THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'submitted domain requires submitted_at';
        END IF;
        RETURN NEW;
    END IF;

    RAISE EXCEPTION USING
        ERRCODE = '23514',
        MESSAGE = 'domain transition requires an append-only review';
END;
$$;

CREATE FUNCTION compliance.apply_header_review()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $$
DECLARE
    parent_id uuid;
    parent_status text;
    target_status text;
BEGIN
    IF NOT pg_catalog.pg_has_role(current_user, 'app_migrator', 'USAGE')
       AND NOT private.phase2_context_matches(NEW.deployment_id, NEW.tenant_id) THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'header review context does not match its parent scope';
    END IF;

    SELECT header.id, header.status
      INTO parent_id, parent_status
      FROM compliance.sender_headers AS header
     WHERE header.id = NEW.header_id
       AND header.tenant_id = NEW.tenant_id
       AND header.deployment_id = NEW.deployment_id
     FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'header review parent is unavailable in the current scope';
    END IF;

    target_status := CASE
        WHEN NEW.decision = 'start_review'
         AND parent_status IN ('submitted', 'correction_required', 'suspended')
            THEN 'under_review'
        WHEN NEW.decision = 'request_correction'
         AND parent_status = 'under_review'
            THEN 'correction_required'
        WHEN NEW.decision = 'approve'
         AND parent_status = 'under_review'
            THEN 'approved'
        WHEN NEW.decision = 'reject'
         AND parent_status = 'under_review'
            THEN 'rejected'
        WHEN NEW.decision = 'suspend'
         AND parent_status = 'approved'
            THEN 'suspended'
        ELSE NULL
    END;

    IF target_status IS NULL THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'review decision is invalid for current sender-header state';
    END IF;

    UPDATE compliance.sender_headers
       SET status = target_status,
           decided_at = CASE
               WHEN target_status IN ('approved', 'rejected', 'suspended')
                   THEN statement_timestamp()
               ELSE NULL
           END
     WHERE id = parent_id;

    INSERT INTO audit.events (
        deployment_id, tenant_id, occurred_at, actor_type, actor_id,
        event_type, target_type, target_id, reason_code, request_id, metadata
    ) VALUES (
        NEW.deployment_id, NEW.tenant_id, NEW.created_at, 'operator',
        NEW.reviewer_actor_id, 'compliance.header_reviewed',
        'sender_header', NEW.header_id, NEW.reason_code, NEW.request_id,
        pg_catalog.jsonb_build_object(
            'from_status', parent_status,
            'to_status', target_status,
            'decision', NEW.decision,
            'policy_version', NEW.policy_version
        )
    );

    RETURN NEW;
END;
$$;

CREATE FUNCTION compliance.apply_domain_review()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $$
DECLARE
    parent_id uuid;
    parent_status text;
    parent_verification_status text;
    target_status text;
BEGIN
    IF NOT pg_catalog.pg_has_role(current_user, 'app_migrator', 'USAGE')
       AND NOT private.phase2_context_matches(NEW.deployment_id, NEW.tenant_id) THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'domain review context does not match its parent scope';
    END IF;

    SELECT domain_row.id, domain_row.status, domain_row.verification_status
      INTO parent_id, parent_status, parent_verification_status
      FROM compliance.verified_domains AS domain_row
     WHERE domain_row.id = NEW.domain_id
       AND domain_row.tenant_id = NEW.tenant_id
       AND domain_row.deployment_id = NEW.deployment_id
     FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'domain review parent is unavailable in the current scope';
    END IF;

    target_status := CASE
        WHEN NEW.decision = 'start_review'
         AND parent_status IN ('submitted', 'correction_required', 'suspended')
            THEN 'under_review'
        WHEN NEW.decision = 'request_correction'
         AND parent_status = 'under_review'
            THEN 'correction_required'
        WHEN NEW.decision = 'approve'
         AND parent_status = 'under_review'
            THEN 'approved'
        WHEN NEW.decision = 'reject'
         AND parent_status = 'under_review'
            THEN 'rejected'
        WHEN NEW.decision = 'suspend'
         AND parent_status = 'approved'
            THEN 'suspended'
        ELSE NULL
    END;

    IF target_status IS NULL THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'review decision is invalid for current domain state';
    END IF;

    IF target_status = 'approved'
       AND parent_verification_status <> 'verified' THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'domain approval requires completed verification';
    END IF;

    UPDATE compliance.verified_domains
       SET status = target_status,
           decided_at = CASE
               WHEN target_status IN ('approved', 'rejected', 'suspended')
                   THEN statement_timestamp()
               ELSE NULL
           END
     WHERE id = parent_id;

    INSERT INTO audit.events (
        deployment_id, tenant_id, occurred_at, actor_type, actor_id,
        event_type, target_type, target_id, reason_code, request_id, metadata
    ) VALUES (
        NEW.deployment_id, NEW.tenant_id, NEW.created_at, 'operator',
        NEW.reviewer_actor_id, 'compliance.domain_reviewed',
        'verified_domain', NEW.domain_id, NEW.reason_code, NEW.request_id,
        pg_catalog.jsonb_build_object(
            'from_status', parent_status,
            'to_status', target_status,
            'decision', NEW.decision,
            'policy_version', NEW.policy_version
        )
    );

    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION compliance.guard_header_transition() FROM PUBLIC;
REVOKE ALL ON FUNCTION compliance.guard_domain_transition() FROM PUBLIC;
REVOKE ALL ON FUNCTION compliance.apply_header_review() FROM PUBLIC;
REVOKE ALL ON FUNCTION compliance.apply_domain_review() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION compliance.guard_header_transition()
    TO owner_compliance, svc_control_api, svc_compliance;
GRANT EXECUTE ON FUNCTION compliance.guard_domain_transition()
    TO owner_compliance, svc_control_api, svc_compliance;
GRANT EXECUTE ON FUNCTION compliance.apply_header_review()
    TO owner_compliance, svc_compliance;
GRANT EXECUTE ON FUNCTION compliance.apply_domain_review()
    TO owner_compliance, svc_compliance;

CREATE TRIGGER sender_headers_guard_transition
BEFORE INSERT OR UPDATE OF status, submitted_at, decided_at
ON compliance.sender_headers
FOR EACH ROW EXECUTE FUNCTION compliance.guard_header_transition();

CREATE TRIGGER verified_domains_guard_transition
BEFORE INSERT OR UPDATE OF status, submitted_at, decided_at
ON compliance.verified_domains
FOR EACH ROW EXECUTE FUNCTION compliance.guard_domain_transition();

CREATE TRIGGER header_reviews_apply_atomically
AFTER INSERT ON compliance.header_reviews
FOR EACH ROW EXECUTE FUNCTION compliance.apply_header_review();

CREATE TRIGGER domain_reviews_apply_atomically
AFTER INSERT ON compliance.domain_reviews
FOR EACH ROW EXECUTE FUNCTION compliance.apply_domain_review();

RESET ROLE;

-- updated_at is database-owned on every mutable Phase 2 table that exposes it.
SET LOCAL ROLE owner_onboarding;
CREATE TRIGGER applications_touch_updated_at
BEFORE UPDATE ON onboarding.applications
FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();
CREATE TRIGGER contracts_touch_updated_at
BEFORE UPDATE ON onboarding.contracts
FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();
RESET ROLE;

SET LOCAL ROLE owner_compliance;
CREATE TRIGGER sender_headers_touch_updated_at
BEFORE UPDATE ON compliance.sender_headers
FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();
CREATE TRIGGER verified_domains_touch_updated_at
BEFORE UPDATE ON compliance.verified_domains
FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();
RESET ROLE;

SET LOCAL ROLE owner_objectstore;
CREATE TRIGGER objects_touch_updated_at
BEFORE UPDATE ON objectstore.objects
FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();
RESET ROLE;

SET LOCAL ROLE owner_contacts;
CREATE TRIGGER custom_fields_touch_updated_at
BEFORE UPDATE ON contacts.custom_field_definitions
FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();
CREATE TRIGGER contacts_touch_updated_at
BEFORE UPDATE ON contacts.contacts
FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();
CREATE TRIGGER lists_touch_updated_at
BEFORE UPDATE ON contacts.lists
FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();
CREATE TRIGGER tags_touch_updated_at
BEFORE UPDATE ON contacts.tags
FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();
CREATE TRIGGER import_jobs_touch_updated_at
BEFORE UPDATE ON contacts.import_jobs
FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();
CREATE TRIGGER export_jobs_touch_updated_at
BEFORE UPDATE ON contacts.export_jobs
FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();
RESET ROLE;

-- Both tenant_id and deployment_id are immutable even when a caller has UPDATE.
SET LOCAL ROLE owner_onboarding;
CREATE TRIGGER applications_reject_scope_reassignment BEFORE UPDATE OF deployment_id, tenant_id ON onboarding.applications FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
CREATE TRIGGER application_documents_reject_scope_reassignment BEFORE UPDATE OF deployment_id, tenant_id ON onboarding.application_documents FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
CREATE TRIGGER reviews_reject_scope_reassignment BEFORE UPDATE OF deployment_id, tenant_id ON onboarding.reviews FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
CREATE TRIGGER contracts_reject_scope_reassignment BEFORE UPDATE OF deployment_id, tenant_id ON onboarding.contracts FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
CREATE TRIGGER kyc_checks_reject_scope_reassignment BEFORE UPDATE OF deployment_id, tenant_id ON onboarding.kyc_checks FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
CREATE TRIGGER application_events_reject_scope_reassignment BEFORE UPDATE OF deployment_id, tenant_id ON onboarding.application_events FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
RESET ROLE;

SET LOCAL ROLE owner_compliance;
CREATE TRIGGER sender_headers_reject_scope_reassignment BEFORE UPDATE OF deployment_id, tenant_id ON compliance.sender_headers FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
CREATE TRIGGER header_reviews_reject_scope_reassignment BEFORE UPDATE OF deployment_id, tenant_id ON compliance.header_reviews FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
CREATE TRIGGER verified_domains_reject_scope_reassignment BEFORE UPDATE OF deployment_id, tenant_id ON compliance.verified_domains FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
CREATE TRIGGER domain_reviews_reject_scope_reassignment BEFORE UPDATE OF deployment_id, tenant_id ON compliance.domain_reviews FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
RESET ROLE;

SET LOCAL ROLE owner_objectstore;
CREATE TRIGGER objects_reject_scope_reassignment BEFORE UPDATE OF deployment_id, tenant_id ON objectstore.objects FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
CREATE TRIGGER scan_results_reject_scope_reassignment BEFORE UPDATE OF deployment_id, tenant_id ON objectstore.scan_results FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
CREATE TRIGGER signed_url_requests_reject_scope_reassignment BEFORE UPDATE OF deployment_id, tenant_id ON objectstore.signed_url_requests FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
RESET ROLE;

SET LOCAL ROLE owner_contacts;
CREATE TRIGGER custom_fields_reject_scope_reassignment BEFORE UPDATE OF deployment_id, tenant_id ON contacts.custom_field_definitions FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
CREATE TRIGGER contacts_reject_scope_reassignment BEFORE UPDATE OF deployment_id, tenant_id ON contacts.contacts FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
CREATE TRIGGER lists_reject_scope_reassignment BEFORE UPDATE OF deployment_id, tenant_id ON contacts.lists FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
CREATE TRIGGER list_members_reject_scope_reassignment BEFORE UPDATE OF deployment_id, tenant_id ON contacts.list_members FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
CREATE TRIGGER tags_reject_scope_reassignment BEFORE UPDATE OF deployment_id, tenant_id ON contacts.tags FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
CREATE TRIGGER contact_tags_reject_scope_reassignment BEFORE UPDATE OF deployment_id, tenant_id ON contacts.contact_tags FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
CREATE TRIGGER suppressions_reject_scope_reassignment BEFORE UPDATE OF deployment_id, tenant_id ON contacts.suppressions FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
CREATE TRIGGER import_jobs_reject_scope_reassignment BEFORE UPDATE OF deployment_id, tenant_id ON contacts.import_jobs FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
CREATE TRIGGER import_errors_reject_scope_reassignment BEFORE UPDATE OF deployment_id, tenant_id ON contacts.import_errors FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
CREATE TRIGGER export_jobs_reject_scope_reassignment BEFORE UPDATE OF deployment_id, tenant_id ON contacts.export_jobs FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
RESET ROLE;

-- Operator decisions and generated evidence are immutable after insertion.
SET LOCAL ROLE owner_onboarding;
CREATE TRIGGER reviews_reject_mutation BEFORE UPDATE OR DELETE ON onboarding.reviews FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_history_mutation();
CREATE TRIGGER application_events_reject_mutation BEFORE UPDATE OR DELETE ON onboarding.application_events FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_history_mutation();
RESET ROLE;

SET LOCAL ROLE owner_compliance;
CREATE TRIGGER header_reviews_reject_mutation BEFORE UPDATE OR DELETE ON compliance.header_reviews FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_history_mutation();
CREATE TRIGGER domain_reviews_reject_mutation BEFORE UPDATE OR DELETE ON compliance.domain_reviews FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_history_mutation();
RESET ROLE;

SET LOCAL ROLE owner_objectstore;
CREATE TRIGGER scan_results_reject_mutation BEFORE UPDATE OR DELETE ON objectstore.scan_results FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_history_mutation();
CREATE TRIGGER signed_url_requests_reject_mutation BEFORE UPDATE OR DELETE ON objectstore.signed_url_requests FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_history_mutation();
RESET ROLE;

SET LOCAL ROLE owner_contacts;
CREATE TRIGGER import_errors_reject_mutation BEFORE UPDATE OR DELETE ON contacts.import_errors FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_history_mutation();
RESET ROLE;

-- Policies are operation- and service-specific.  Every policy checks both
-- request context dimensions; no tenant-only shortcut is permitted.
SET LOCAL ROLE owner_onboarding;

CREATE POLICY applications_runtime_select ON onboarding.applications
FOR SELECT TO svc_control_api, svc_compliance, svc_ingest, svc_archive
USING (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY applications_control_insert ON onboarding.applications
FOR INSERT TO svc_control_api
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY applications_runtime_update ON onboarding.applications
FOR UPDATE TO svc_control_api, svc_compliance
USING (private.phase2_context_matches(deployment_id, tenant_id))
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));

CREATE POLICY application_documents_runtime_select ON onboarding.application_documents
FOR SELECT TO svc_control_api, svc_compliance, svc_archive
USING (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY application_documents_control_insert ON onboarding.application_documents
FOR INSERT TO svc_control_api
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));

CREATE POLICY reviews_runtime_select ON onboarding.reviews
FOR SELECT TO svc_control_api, svc_compliance, svc_archive
USING (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY reviews_compliance_insert ON onboarding.reviews
FOR INSERT TO svc_compliance
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));

CREATE POLICY contracts_runtime_select ON onboarding.contracts
FOR SELECT TO svc_control_api, svc_compliance, svc_ingest, svc_archive
USING (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY contracts_control_insert ON onboarding.contracts
FOR INSERT TO svc_control_api
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY contracts_control_update ON onboarding.contracts
FOR UPDATE TO svc_control_api
USING (private.phase2_context_matches(deployment_id, tenant_id))
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));

CREATE POLICY kyc_checks_runtime_select ON onboarding.kyc_checks
FOR SELECT TO svc_control_api, svc_compliance, svc_archive
USING (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY kyc_checks_compliance_insert ON onboarding.kyc_checks
FOR INSERT TO svc_compliance
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));

CREATE POLICY application_events_runtime_select ON onboarding.application_events
FOR SELECT TO svc_control_api, svc_compliance, svc_archive
USING (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY application_events_review_insert ON onboarding.application_events
FOR INSERT TO svc_compliance
WITH CHECK (
    private.phase2_context_matches(deployment_id, tenant_id)
    AND pg_catalog.pg_trigger_depth() > 0
    AND actor_type = 'operator'
    AND actor_id IS NOT NULL
    AND reason_code IS NOT NULL
    AND request_id IS NOT NULL
);

RESET ROLE;

SET LOCAL ROLE owner_compliance;

CREATE POLICY sender_headers_runtime_select ON compliance.sender_headers
FOR SELECT TO svc_control_api, svc_compliance, svc_ingest, svc_archive
USING (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY sender_headers_control_insert ON compliance.sender_headers
FOR INSERT TO svc_control_api
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY sender_headers_runtime_update ON compliance.sender_headers
FOR UPDATE TO svc_control_api, svc_compliance
USING (private.phase2_context_matches(deployment_id, tenant_id))
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));

CREATE POLICY header_reviews_runtime_select ON compliance.header_reviews
FOR SELECT TO svc_control_api, svc_compliance, svc_archive
USING (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY header_reviews_compliance_insert ON compliance.header_reviews
FOR INSERT TO svc_compliance
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));

CREATE POLICY verified_domains_runtime_select ON compliance.verified_domains
FOR SELECT TO svc_control_api, svc_compliance, svc_ingest, svc_archive
USING (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY verified_domains_control_insert ON compliance.verified_domains
FOR INSERT TO svc_control_api
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY verified_domains_runtime_update ON compliance.verified_domains
FOR UPDATE TO svc_control_api, svc_compliance
USING (private.phase2_context_matches(deployment_id, tenant_id))
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));

CREATE POLICY domain_reviews_runtime_select ON compliance.domain_reviews
FOR SELECT TO svc_control_api, svc_compliance, svc_archive
USING (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY domain_reviews_compliance_insert ON compliance.domain_reviews
FOR INSERT TO svc_compliance
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));

RESET ROLE;

SET LOCAL ROLE owner_objectstore;

CREATE POLICY objects_runtime_select ON objectstore.objects
FOR SELECT TO svc_control_api, svc_compliance, svc_ingest, svc_archive
USING (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY objects_runtime_insert ON objectstore.objects
FOR INSERT TO svc_control_api, svc_ingest
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY objects_runtime_update ON objectstore.objects
FOR UPDATE TO svc_control_api, svc_ingest
USING (private.phase2_context_matches(deployment_id, tenant_id))
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));

CREATE POLICY scan_results_runtime_select ON objectstore.scan_results
FOR SELECT TO svc_control_api, svc_compliance, svc_ingest, svc_archive
USING (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY scan_results_ingest_insert ON objectstore.scan_results
FOR INSERT TO svc_ingest
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));

CREATE POLICY signed_url_requests_runtime_select ON objectstore.signed_url_requests
FOR SELECT TO svc_control_api, svc_archive
USING (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY signed_url_requests_control_insert ON objectstore.signed_url_requests
FOR INSERT TO svc_control_api
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));

RESET ROLE;

SET LOCAL ROLE owner_contacts;

CREATE POLICY custom_fields_runtime_select ON contacts.custom_field_definitions
FOR SELECT TO svc_control_api, svc_ingest, svc_archive
USING (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY custom_fields_control_insert ON contacts.custom_field_definitions
FOR INSERT TO svc_control_api
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY custom_fields_control_update ON contacts.custom_field_definitions
FOR UPDATE TO svc_control_api
USING (private.phase2_context_matches(deployment_id, tenant_id))
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));

CREATE POLICY contacts_runtime_select ON contacts.contacts
FOR SELECT TO svc_control_api, svc_compliance, svc_ingest, svc_archive
USING (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY contacts_runtime_insert ON contacts.contacts
FOR INSERT TO svc_control_api, svc_ingest
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY contacts_runtime_update ON contacts.contacts
FOR UPDATE TO svc_control_api, svc_ingest
USING (private.phase2_context_matches(deployment_id, tenant_id))
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));

CREATE POLICY lists_runtime_select ON contacts.lists
FOR SELECT TO svc_control_api, svc_ingest, svc_archive
USING (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY lists_control_insert ON contacts.lists
FOR INSERT TO svc_control_api
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY lists_control_update ON contacts.lists
FOR UPDATE TO svc_control_api
USING (private.phase2_context_matches(deployment_id, tenant_id))
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));

CREATE POLICY list_members_runtime_select ON contacts.list_members
FOR SELECT TO svc_control_api, svc_ingest, svc_archive
USING (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY list_members_runtime_insert ON contacts.list_members
FOR INSERT TO svc_control_api, svc_ingest
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY list_members_runtime_delete ON contacts.list_members
FOR DELETE TO svc_control_api, svc_ingest
USING (private.phase2_context_matches(deployment_id, tenant_id));

CREATE POLICY tags_runtime_select ON contacts.tags
FOR SELECT TO svc_control_api, svc_ingest, svc_archive
USING (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY tags_control_insert ON contacts.tags
FOR INSERT TO svc_control_api
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY tags_control_update ON contacts.tags
FOR UPDATE TO svc_control_api
USING (private.phase2_context_matches(deployment_id, tenant_id))
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));

CREATE POLICY contact_tags_runtime_select ON contacts.contact_tags
FOR SELECT TO svc_control_api, svc_ingest, svc_archive
USING (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY contact_tags_runtime_insert ON contacts.contact_tags
FOR INSERT TO svc_control_api, svc_ingest
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY contact_tags_runtime_delete ON contacts.contact_tags
FOR DELETE TO svc_control_api, svc_ingest
USING (private.phase2_context_matches(deployment_id, tenant_id));

CREATE POLICY suppressions_runtime_select ON contacts.suppressions
FOR SELECT TO svc_control_api, svc_compliance, svc_ingest, svc_archive
USING (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY suppressions_compliance_insert ON contacts.suppressions
FOR INSERT TO svc_compliance
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY suppressions_compliance_update ON contacts.suppressions
FOR UPDATE TO svc_compliance
USING (private.phase2_context_matches(deployment_id, tenant_id))
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));

CREATE POLICY import_jobs_runtime_select ON contacts.import_jobs
FOR SELECT TO svc_control_api, svc_ingest, svc_archive
USING (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY import_jobs_control_insert ON contacts.import_jobs
FOR INSERT TO svc_control_api
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY import_jobs_runtime_update ON contacts.import_jobs
FOR UPDATE TO svc_control_api, svc_ingest
USING (private.phase2_context_matches(deployment_id, tenant_id))
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));

CREATE POLICY import_errors_runtime_select ON contacts.import_errors
FOR SELECT TO svc_control_api, svc_ingest, svc_archive
USING (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY import_errors_ingest_insert ON contacts.import_errors
FOR INSERT TO svc_ingest
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));

CREATE POLICY export_jobs_runtime_select ON contacts.export_jobs
FOR SELECT TO svc_control_api, svc_archive
USING (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY export_jobs_control_insert ON contacts.export_jobs
FOR INSERT TO svc_control_api
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));
CREATE POLICY export_jobs_control_update ON contacts.export_jobs
FOR UPDATE TO svc_control_api
USING (private.phase2_context_matches(deployment_id, tenant_id))
WITH CHECK (private.phase2_context_matches(deployment_id, tenant_id));

RESET ROLE;

SET LOCAL ROLE owner_audit;
CREATE POLICY audit_events_phase2_review_insert ON audit.events
FOR INSERT TO svc_compliance
WITH CHECK (
    private.phase2_context_matches(deployment_id, tenant_id)
    AND pg_catalog.pg_trigger_depth() > 0
    AND tenant_id IS NOT NULL
    AND actor_type = 'operator'
    AND actor_id IS NOT NULL
    AND event_type IN (
        'onboarding.application_reviewed',
        'compliance.header_reviewed',
        'compliance.domain_reviewed'
    )
    AND target_type IN (
        'onboarding_application',
        'sender_header',
        'verified_domain'
    )
    AND target_id IS NOT NULL
    AND reason_code IS NOT NULL
    AND request_id IS NOT NULL
);
RESET ROLE;

-- Schema visibility is role-specific; browser roles remain excluded.
GRANT USAGE ON SCHEMA onboarding, contacts, compliance, objectstore, private
    TO svc_control_api, svc_archive;
GRANT USAGE ON SCHEMA onboarding, contacts, compliance, objectstore, audit, private
    TO svc_compliance;
GRANT USAGE ON SCHEMA onboarding, contacts, compliance, objectstore, private
    TO svc_ingest;

-- Column grants below pin the current data contract.  A future sensitive column
-- is not exposed merely because it is added to an already-readable table.

-- Onboarding reads.
GRANT SELECT (
    id, deployment_id, tenant_id, source, company_identity_token,
    requested_services, risk_score, status, created_by, submitted_at,
    decided_at, created_at, updated_at
) ON onboarding.applications TO svc_control_api, svc_archive;
GRANT SELECT (
    id, deployment_id, tenant_id, requested_services, risk_score, status,
    submitted_at, decided_at, created_at, updated_at
) ON onboarding.applications TO svc_compliance;
GRANT SELECT (
    id, deployment_id, tenant_id, status
) ON onboarding.applications TO svc_ingest;

GRANT SELECT (
    id, deployment_id, tenant_id, application_id, object_id, document_type,
    content_sha256, detected_mime, scan_status, created_by, created_at
) ON onboarding.application_documents
    TO svc_control_api, svc_compliance, svc_archive;
GRANT SELECT (
    id, deployment_id, tenant_id, application_id, reviewer_actor_id,
    decision, reason_code, reason_text, policy_version, request_id, created_at
) ON onboarding.reviews TO svc_control_api, svc_compliance, svc_archive;
GRANT SELECT (
    id, deployment_id, tenant_id, application_id, object_id, contract_version,
    dpa_version, signature_manifest_sha256, tsa_evidence_sha256, status,
    signed_at, valid_from, valid_until, created_at, updated_at
) ON onboarding.contracts TO svc_control_api, svc_compliance, svc_archive;
GRANT SELECT (
    id, deployment_id, tenant_id, application_id, status, valid_from, valid_until
) ON onboarding.contracts TO svc_ingest;
GRANT SELECT (
    id, deployment_id, tenant_id, application_id, check_type, provider,
    result, result_code, evidence_object_id, checked_at
) ON onboarding.kyc_checks TO svc_control_api, svc_compliance, svc_archive;
GRANT SELECT (
    id, deployment_id, tenant_id, application_id, from_status, to_status,
    actor_type, actor_id, reason_code, request_id, occurred_at
) ON onboarding.application_events TO svc_control_api, svc_compliance, svc_archive;

-- Compliance and storage reads.
GRANT SELECT (
    id, deployment_id, tenant_id, normalized_value, display_value,
    evidence_object_id, status, created_by, submitted_at, decided_at,
    created_at, updated_at
) ON compliance.sender_headers TO svc_control_api, svc_compliance, svc_archive;
GRANT SELECT (
    id, deployment_id, tenant_id, normalized_value, status
) ON compliance.sender_headers TO svc_ingest;
GRANT SELECT (
    id, deployment_id, tenant_id, header_id, reviewer_actor_id, decision,
    reason_code, reason_text, policy_version, request_id, created_at
) ON compliance.header_reviews TO svc_control_api, svc_compliance, svc_archive;
GRANT SELECT (
    id, deployment_id, tenant_id, normalized_domain, verification_method,
    challenge_token_hash, verification_status, status, verified_at, created_by,
    submitted_at, decided_at, created_at, updated_at
) ON compliance.verified_domains TO svc_control_api, svc_compliance, svc_archive;
GRANT SELECT (
    id, deployment_id, tenant_id, normalized_domain, verification_status, status
) ON compliance.verified_domains TO svc_ingest;
GRANT SELECT (
    id, deployment_id, tenant_id, domain_id, reviewer_actor_id, decision,
    reason_code, reason_text, policy_version, request_id, created_at
) ON compliance.domain_reviews TO svc_control_api, svc_compliance, svc_archive;

GRANT SELECT (
    id, deployment_id, tenant_id, bucket, category, object_key, declared_mime,
    detected_mime, byte_size, content_sha256, scan_status, state,
    encryption_metadata, retention_until, legal_hold, created_by,
    created_at, updated_at
) ON objectstore.objects TO svc_control_api, svc_archive;
GRANT SELECT (
    id, deployment_id, tenant_id, bucket, category, object_key, declared_mime,
    detected_mime, byte_size, content_sha256, scan_status, state,
    retention_until, legal_hold, created_at, updated_at
) ON objectstore.objects TO svc_compliance, svc_ingest;
GRANT SELECT (
    id, deployment_id, tenant_id, object_id, engine, engine_version,
    signature_version, result, result_code, scanned_at
) ON objectstore.scan_results
    TO svc_control_api, svc_compliance, svc_ingest, svc_archive;
GRANT SELECT (
    id, deployment_id, tenant_id, object_id, requested_key_hash, operation,
    actor_type, actor_id, reason_code, outcome, expires_at, requested_at, request_id
) ON objectstore.signed_url_requests TO svc_control_api, svc_archive;

-- Contacts reads.  Compliance and ingest receive only the token/status fields
-- needed for suppression enforcement; decrypted PII remains outside PostgreSQL.
GRANT SELECT (
    id, deployment_id, tenant_id, field_key, display_name, data_type,
    validation_rules, status, created_by, created_at, updated_at
) ON contacts.custom_field_definitions TO svc_control_api, svc_ingest, svc_archive;
GRANT SELECT (
    id, deployment_id, tenant_id, msisdn_ciphertext, msisdn_token,
    first_name_ciphertext, last_name_ciphertext, attributes_ciphertext,
    source, status, created_by, created_at, updated_at
) ON contacts.contacts TO svc_control_api, svc_archive;
GRANT SELECT (
    id, deployment_id, tenant_id, msisdn_token, status, source,
    created_at, updated_at
) ON contacts.contacts TO svc_compliance, svc_ingest;
GRANT SELECT (
    id, deployment_id, tenant_id, name, name_normalized, description,
    status, created_by, created_at, updated_at
) ON contacts.lists TO svc_control_api, svc_ingest, svc_archive;
GRANT SELECT (
    id, deployment_id, tenant_id, list_id, contact_id, added_by, added_at
) ON contacts.list_members TO svc_control_api, svc_ingest, svc_archive;
GRANT SELECT (
    id, deployment_id, tenant_id, name, name_normalized, color,
    status, created_by, created_at, updated_at
) ON contacts.tags TO svc_control_api, svc_ingest, svc_archive;
GRANT SELECT (
    id, deployment_id, tenant_id, contact_id, tag_id, added_by, added_at
) ON contacts.contact_tags TO svc_control_api, svc_ingest, svc_archive;
GRANT SELECT (
    id, deployment_id, tenant_id, msisdn_token, reason_code, source,
    evidence_object_id, starts_at, expires_at, lifted_at, created_by,
    lifted_by, created_at
) ON contacts.suppressions
    TO svc_control_api, svc_compliance, svc_ingest, svc_archive;
GRANT SELECT (
    id, deployment_id, tenant_id, source_object_id, preview_object_id,
    error_report_object_id, format, status, mapping, duplicate_policy,
    total_rows, accepted_rows, rejected_rows, duplicate_rows, created_by,
    started_at, completed_at, created_at, updated_at
) ON contacts.import_jobs TO svc_control_api, svc_ingest, svc_archive;
GRANT SELECT (
    id, deployment_id, tenant_id, import_job_id, row_number,
    column_key, error_code, created_at
) ON contacts.import_errors TO svc_control_api, svc_ingest, svc_archive;
GRANT SELECT (
    id, deployment_id, tenant_id, output_object_id, format, status,
    filter_ast, row_count, created_by, reason_code, started_at,
    completed_at, created_at, updated_at
) ON contacts.export_jobs TO svc_control_api, svc_archive;

-- Column-narrow writes.
GRANT INSERT (
    id, deployment_id, tenant_id, source, company_identity_token,
    requested_services, risk_score, status, created_by, submitted_at
) ON onboarding.applications TO svc_control_api;
GRANT UPDATE (
    requested_services, risk_score, status, submitted_at
) ON onboarding.applications TO svc_control_api;
GRANT UPDATE (status, decided_at)
    ON onboarding.applications TO svc_compliance;
GRANT INSERT (
    id, deployment_id, tenant_id, application_id, object_id, document_type,
    content_sha256, detected_mime, scan_status, created_by
) ON onboarding.application_documents TO svc_control_api;
GRANT INSERT (
    id, deployment_id, tenant_id, application_id, reviewer_actor_id,
    decision, reason_code, reason_text, policy_version, request_id
) ON onboarding.reviews TO svc_compliance;
GRANT INSERT (
    id, deployment_id, tenant_id, application_id, object_id, contract_version,
    dpa_version, signature_manifest_sha256, tsa_evidence_sha256, status,
    signed_at, valid_from, valid_until
) ON onboarding.contracts TO svc_control_api;
GRANT UPDATE (status, signed_at, valid_from, valid_until)
    ON onboarding.contracts TO svc_control_api;
GRANT INSERT (
    id, deployment_id, tenant_id, application_id, check_type, provider,
    result, result_code, evidence_object_id, checked_at
) ON onboarding.kyc_checks TO svc_compliance;
GRANT INSERT (
    deployment_id, tenant_id, application_id, from_status, to_status,
    actor_type, actor_id, reason_code, request_id, occurred_at
) ON onboarding.application_events TO svc_compliance;

GRANT INSERT (
    id, deployment_id, tenant_id, normalized_value, display_value,
    evidence_object_id, status, created_by, submitted_at
) ON compliance.sender_headers TO svc_control_api;
GRANT UPDATE (
    display_value, evidence_object_id, status, submitted_at
) ON compliance.sender_headers TO svc_control_api;
GRANT UPDATE (status, decided_at)
    ON compliance.sender_headers TO svc_compliance;
GRANT INSERT (
    id, deployment_id, tenant_id, header_id, reviewer_actor_id, decision,
    reason_code, reason_text, policy_version, request_id
) ON compliance.header_reviews TO svc_compliance;
GRANT INSERT (
    id, deployment_id, tenant_id, normalized_domain, verification_method,
    challenge_token_hash, verification_status, status, verified_at,
    created_by, submitted_at
) ON compliance.verified_domains TO svc_control_api;
GRANT UPDATE (
    verification_method, challenge_token_hash, verification_status,
    status, verified_at, submitted_at
) ON compliance.verified_domains TO svc_control_api;
GRANT UPDATE (status, decided_at)
    ON compliance.verified_domains TO svc_compliance;
GRANT INSERT (
    id, deployment_id, tenant_id, domain_id, reviewer_actor_id, decision,
    reason_code, reason_text, policy_version, request_id
) ON compliance.domain_reviews TO svc_compliance;

GRANT INSERT (
    id, deployment_id, tenant_id, bucket, category, declared_mime,
    state, encryption_metadata, retention_until, legal_hold, created_by
) ON objectstore.objects TO svc_control_api, svc_ingest;
GRANT UPDATE (
    declared_mime, detected_mime, byte_size, content_sha256, scan_status,
    state, encryption_metadata, retention_until, legal_hold
) ON objectstore.objects TO svc_control_api, svc_ingest;
GRANT INSERT (
    id, deployment_id, tenant_id, object_id, engine, engine_version,
    signature_version, result, result_code, scanned_at
) ON objectstore.scan_results TO svc_ingest;
GRANT INSERT (
    id, deployment_id, tenant_id, object_id, requested_key_hash, operation,
    actor_type, actor_id, reason_code, outcome, expires_at, request_id
) ON objectstore.signed_url_requests TO svc_control_api;

GRANT INSERT (
    id, deployment_id, tenant_id, field_key, display_name, data_type,
    validation_rules, status, created_by
) ON contacts.custom_field_definitions TO svc_control_api;
GRANT UPDATE (display_name, validation_rules, status)
    ON contacts.custom_field_definitions TO svc_control_api;
GRANT INSERT (
    id, deployment_id, tenant_id, msisdn_ciphertext, msisdn_token,
    first_name_ciphertext, last_name_ciphertext, attributes_ciphertext,
    source, status, created_by
) ON contacts.contacts TO svc_control_api, svc_ingest;
GRANT UPDATE (
    msisdn_ciphertext, msisdn_token, first_name_ciphertext,
    last_name_ciphertext, attributes_ciphertext, status
) ON contacts.contacts TO svc_control_api, svc_ingest;
GRANT INSERT (
    id, deployment_id, tenant_id, name, name_normalized,
    description, status, created_by
) ON contacts.lists TO svc_control_api;
GRANT UPDATE (name, name_normalized, description, status)
    ON contacts.lists TO svc_control_api;
GRANT INSERT (
    id, deployment_id, tenant_id, list_id, contact_id, added_by
) ON contacts.list_members TO svc_control_api, svc_ingest;
GRANT DELETE ON contacts.list_members TO svc_control_api, svc_ingest;
GRANT INSERT (
    id, deployment_id, tenant_id, name, name_normalized,
    color, status, created_by
) ON contacts.tags TO svc_control_api;
GRANT UPDATE (name, name_normalized, color, status)
    ON contacts.tags TO svc_control_api;
GRANT INSERT (
    id, deployment_id, tenant_id, contact_id, tag_id, added_by
) ON contacts.contact_tags TO svc_control_api, svc_ingest;
GRANT DELETE ON contacts.contact_tags TO svc_control_api, svc_ingest;
GRANT INSERT (
    id, deployment_id, tenant_id, msisdn_token, reason_code, source,
    evidence_object_id, starts_at, expires_at, created_by
) ON contacts.suppressions TO svc_compliance;
GRANT UPDATE (expires_at, lifted_at, lifted_by)
    ON contacts.suppressions TO svc_compliance;
GRANT INSERT (
    id, deployment_id, tenant_id, source_object_id, preview_object_id,
    error_report_object_id, format, status, mapping, duplicate_policy,
    created_by
) ON contacts.import_jobs TO svc_control_api;
GRANT UPDATE (
    preview_object_id, error_report_object_id, status, mapping,
    duplicate_policy, total_rows, accepted_rows, rejected_rows,
    duplicate_rows, started_at, completed_at
) ON contacts.import_jobs TO svc_control_api, svc_ingest;
GRANT INSERT (
    id, deployment_id, tenant_id, import_job_id,
    row_number, column_key, error_code
) ON contacts.import_errors TO svc_ingest;
GRANT INSERT (
    id, deployment_id, tenant_id, output_object_id, format, status,
    filter_ast, row_count, created_by, reason_code, started_at, completed_at
) ON contacts.export_jobs TO svc_control_api;
GRANT UPDATE (
    output_object_id, status, filter_ast, row_count, started_at, completed_at
) ON contacts.export_jobs TO svc_control_api;

-- The compliance service can emit only trigger-bound, allowlisted review audit
-- events.  It receives no SELECT, UPDATE, or DELETE privilege on audit.events.
GRANT INSERT (
    deployment_id, tenant_id, occurred_at, actor_type, actor_id,
    event_type, target_type, target_id, reason_code, request_id, metadata
) ON audit.events TO svc_compliance;

-- Reassert the browser/service-role boundary after adding all Phase 2 objects.
REVOKE ALL ON ALL TABLES IN SCHEMA onboarding, contacts, compliance, objectstore
    FROM anon, authenticated, service_role;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA onboarding, contacts, compliance, objectstore
    FROM anon, authenticated, service_role;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA onboarding, contacts, compliance, objectstore
    FROM anon, authenticated, service_role;
REVOKE ALL ON FUNCTION private.phase2_context_matches(uuid, uuid),
    private.reject_phase2_scope_reassignment(),
    private.reject_phase2_history_mutation()
    FROM anon, authenticated, service_role;

COMMIT;
