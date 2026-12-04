BEGIN;

GRANT USAGE ON SCHEMA private TO owner_messaging, svc_ingest, svc_compliance,
    svc_billing, svc_routing, svc_dlr, svc_archive;
GRANT EXECUTE ON FUNCTION private.current_deployment_id(), private.current_tenant_id(),
    private.current_actor_id(), private.current_request_id()
    TO owner_messaging, svc_ingest, svc_compliance, svc_billing,
       svc_routing, svc_dlr, svc_archive;

SET LOCAL ROLE owner_messaging;

CREATE FUNCTION messaging.context_matches(row_deployment uuid, row_tenant uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $$
    SELECT row_deployment = private.current_deployment_id()
       AND row_tenant = private.current_tenant_id()
$$;

CREATE FUNCTION messaging.deployment_matches(row_deployment uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $$
    SELECT row_deployment = private.current_deployment_id()
$$;

CREATE FUNCTION messaging.reject_scope_or_identity_mutation()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $$
BEGIN
    IF NEW.deployment_id IS DISTINCT FROM OLD.deployment_id
       OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'messaging deployment and tenant ownership are immutable';
    END IF;
    IF to_jsonb(NEW) ? 'id' AND to_jsonb(NEW)->>'id' IS DISTINCT FROM to_jsonb(OLD)->>'id' THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'messaging record identity is immutable';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION messaging.reject_append_only_mutation()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'messaging history and dedupe evidence are append-only';
END;
$$;

CREATE FUNCTION messaging.guard_message_state_update()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $$
BEGIN
    IF NEW.state IS DISTINCT FROM OLD.state
       OR NEW.state_version IS DISTINCT FROM OLD.state_version
       OR NEW.terminal_at IS DISTINCT FROM OLD.terminal_at THEN
        IF pg_catalog.current_setting('app.messaging_transition', true) IS DISTINCT FROM 'on' THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'message state must use messaging.transition_message';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION messaging.guard_attempt_state_update()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $$
BEGIN
    IF NEW.state IS DISTINCT FROM OLD.state
       OR NEW.in_flight IS DISTINCT FROM OLD.in_flight
       OR NEW.provider_message_id_normalized IS DISTINCT FROM OLD.provider_message_id_normalized THEN
        IF pg_catalog.current_setting('app.messaging_attempt_transition', true) IS DISTINCT FROM 'on' THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'submit attempt state must use bounded messaging functions';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION messaging.guard_idempotency_update()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $$
BEGIN
    IF NEW.deployment_id IS DISTINCT FROM OLD.deployment_id
       OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.endpoint IS DISTINCT FROM OLD.endpoint
       OR NEW.key_hash IS DISTINCT FROM OLD.key_hash
       OR NEW.principal_id IS DISTINCT FROM OLD.principal_id
       OR NEW.request_hash IS DISTINCT FROM OLD.request_hash
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'idempotency identity and request hash are immutable';
    END IF;
    IF OLD.status = 'complete' AND NEW IS DISTINCT FROM OLD THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'completed idempotency response is immutable';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION messaging.guard_outbox_update()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $$
BEGIN
    IF NEW.deployment_id IS DISTINCT FROM OLD.deployment_id
       OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.id IS DISTINCT FROM OLD.id
       OR NEW.aggregate_type IS DISTINCT FROM OLD.aggregate_type
       OR NEW.aggregate_id IS DISTINCT FROM OLD.aggregate_id
       OR NEW.topic IS DISTINCT FROM OLD.topic
       OR NEW.partition_key IS DISTINCT FROM OLD.partition_key
       OR NEW.payload IS DISTINCT FROM OLD.payload
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'outbox event identity and payload are immutable';
    END IF;
    IF OLD.published_at IS NOT NULL AND NEW IS DISTINCT FROM OLD THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'published outbox event is immutable';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION messaging.append_initial_message_status()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
    INSERT INTO messaging.message_status_history (
        deployment_id, tenant_id, message_id, from_state, to_state,
        state_version, occurred_at
    ) VALUES (
        NEW.deployment_id, NEW.tenant_id, NEW.id, NULL, NEW.state,
        NEW.state_version, NEW.accepted_at
    );
    RETURN NEW;
END;
$$;

CREATE TRIGGER batches_reject_scope_mutation
BEFORE UPDATE ON messaging.batches
FOR EACH ROW EXECUTE FUNCTION messaging.reject_scope_or_identity_mutation();
CREATE TRIGGER messages_reject_scope_mutation
BEFORE UPDATE ON messaging.messages
FOR EACH ROW EXECUTE FUNCTION messaging.reject_scope_or_identity_mutation();
CREATE TRIGGER messages_guard_state
BEFORE UPDATE ON messaging.messages
FOR EACH ROW EXECUTE FUNCTION messaging.guard_message_state_update();
CREATE TRIGGER messages_append_initial_status
AFTER INSERT ON messaging.messages
FOR EACH ROW EXECUTE FUNCTION messaging.append_initial_message_status();
CREATE TRIGGER message_lookup_reject_mutation
BEFORE UPDATE OR DELETE ON messaging.message_lookup
FOR EACH ROW EXECUTE FUNCTION messaging.reject_append_only_mutation();
CREATE TRIGGER recipients_reject_scope_mutation
BEFORE UPDATE ON messaging.recipients
FOR EACH ROW EXECUTE FUNCTION messaging.reject_scope_or_identity_mutation();
CREATE TRIGGER message_status_reject_mutation
BEFORE UPDATE OR DELETE ON messaging.message_status_history
FOR EACH ROW EXECUTE FUNCTION messaging.reject_append_only_mutation();
CREATE TRIGGER submit_attempts_reject_scope_mutation
BEFORE UPDATE ON messaging.submit_attempts
FOR EACH ROW EXECUTE FUNCTION messaging.reject_scope_or_identity_mutation();
CREATE TRIGGER submit_attempts_guard_state
BEFORE UPDATE ON messaging.submit_attempts
FOR EACH ROW EXECUTE FUNCTION messaging.guard_attempt_state_update();
CREATE TRIGGER provider_message_ids_reject_mutation
BEFORE UPDATE OR DELETE ON messaging.provider_message_ids
FOR EACH ROW EXECUTE FUNCTION messaging.reject_append_only_mutation();
CREATE TRIGGER idempotency_guard_update
BEFORE UPDATE ON messaging.idempotency_records
FOR EACH ROW EXECUTE FUNCTION messaging.guard_idempotency_update();
CREATE TRIGGER outbox_guard_update
BEFORE UPDATE ON messaging.outbox
FOR EACH ROW EXECUTE FUNCTION messaging.guard_outbox_update();
CREATE TRIGGER consumer_inbox_reject_mutation
BEFORE UPDATE OR DELETE ON messaging.consumer_inbox
FOR EACH ROW EXECUTE FUNCTION messaging.reject_append_only_mutation();

-- The object owner remains subject to FORCE RLS.  Bounded SECURITY DEFINER
-- functions therefore still require valid transaction-local context.
CREATE POLICY batches_owner_context ON messaging.batches FOR ALL TO owner_messaging
USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY messages_owner_context ON messaging.messages FOR ALL TO owner_messaging
USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY message_lookup_owner_context ON messaging.message_lookup FOR ALL TO owner_messaging
USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY recipients_owner_context ON messaging.recipients FOR ALL TO owner_messaging
USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY message_status_owner_context ON messaging.message_status_history FOR ALL TO owner_messaging
USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY attempts_owner_context ON messaging.submit_attempts FOR ALL TO owner_messaging
USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY provider_message_owner_context ON messaging.provider_message_ids FOR ALL TO owner_messaging
USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY idempotency_owner_context ON messaging.idempotency_records FOR ALL TO owner_messaging
USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY outbox_owner_deployment ON messaging.outbox FOR ALL TO owner_messaging
USING (messaging.deployment_matches(deployment_id))
WITH CHECK (messaging.deployment_matches(deployment_id));
CREATE POLICY inbox_owner_context ON messaging.consumer_inbox FOR ALL TO owner_messaging
USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY dead_letters_owner_context ON messaging.dead_letters FOR ALL TO owner_messaging
USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));

CREATE POLICY batches_ingest_context ON messaging.batches FOR ALL TO svc_ingest
USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY messages_ingest_context ON messaging.messages FOR SELECT TO svc_ingest
USING (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY messages_ingest_insert ON messaging.messages FOR INSERT TO svc_ingest
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY message_lookup_ingest_context ON messaging.message_lookup FOR SELECT TO svc_ingest
USING (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY message_lookup_ingest_insert ON messaging.message_lookup FOR INSERT TO svc_ingest
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY recipients_ingest_context ON messaging.recipients FOR ALL TO svc_ingest
USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY message_status_data_plane_select ON messaging.message_status_history FOR SELECT
TO svc_ingest, svc_compliance, svc_billing, svc_routing, svc_dlr, svc_archive
USING (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY attempts_data_plane_select ON messaging.submit_attempts FOR SELECT
TO svc_ingest, svc_compliance, svc_billing, svc_routing, svc_dlr, svc_archive
USING (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY provider_message_data_plane_select ON messaging.provider_message_ids FOR SELECT
TO svc_ingest, svc_routing, svc_dlr, svc_archive
USING (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY messages_worker_select ON messaging.messages FOR SELECT
TO svc_compliance, svc_billing, svc_routing, svc_dlr, svc_archive
USING (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY idempotency_ingest_context ON messaging.idempotency_records FOR ALL TO svc_ingest
USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY outbox_ingest_insert ON messaging.outbox FOR INSERT TO svc_ingest
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY inbox_consumer_context ON messaging.consumer_inbox FOR SELECT
TO svc_compliance, svc_billing, svc_routing, svc_dlr, svc_archive
USING (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY inbox_consumer_insert ON messaging.consumer_inbox FOR INSERT
TO svc_compliance, svc_billing, svc_routing, svc_dlr, svc_archive
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY dead_letters_consumer_context ON messaging.dead_letters FOR SELECT
TO svc_compliance, svc_billing, svc_routing, svc_dlr, svc_archive
USING (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY dead_letters_consumer_insert ON messaging.dead_letters FOR INSERT
TO svc_compliance, svc_billing, svc_routing, svc_dlr, svc_archive
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));

RESET ROLE;

REVOKE ALL ON FUNCTION messaging.context_matches(uuid, uuid),
    messaging.deployment_matches(uuid), messaging.reject_scope_or_identity_mutation(),
    messaging.reject_append_only_mutation(), messaging.guard_message_state_update(),
    messaging.guard_attempt_state_update(), messaging.guard_idempotency_update(),
    messaging.guard_outbox_update(), messaging.append_initial_message_status()
    FROM PUBLIC, anon, authenticated, service_role, svc_control_api;

GRANT EXECUTE ON FUNCTION messaging.context_matches(uuid, uuid)
    TO owner_messaging, svc_ingest, svc_compliance, svc_billing,
       svc_routing, svc_dlr, svc_archive;
GRANT EXECUTE ON FUNCTION messaging.deployment_matches(uuid)
    TO owner_messaging, svc_routing;
GRANT EXECUTE ON FUNCTION messaging.reject_scope_or_identity_mutation(),
    messaging.reject_append_only_mutation(), messaging.guard_message_state_update(),
    messaging.guard_attempt_state_update(), messaging.guard_idempotency_update(),
    messaging.guard_outbox_update(), messaging.append_initial_message_status()
    TO owner_messaging;

GRANT USAGE ON SCHEMA messaging TO svc_ingest, svc_compliance, svc_billing,
    svc_routing, svc_dlr, svc_archive;

GRANT SELECT, INSERT ON messaging.batches TO svc_ingest;
GRANT SELECT, INSERT ON messaging.messages TO svc_ingest;
GRANT SELECT, INSERT ON messaging.message_lookup TO svc_ingest;
GRANT SELECT, INSERT ON messaging.recipients TO svc_ingest;
GRANT SELECT ON messaging.messages, messaging.message_status_history,
    messaging.submit_attempts
    TO svc_compliance, svc_billing, svc_routing, svc_dlr, svc_archive;
GRANT SELECT ON messaging.provider_message_ids TO svc_routing, svc_dlr, svc_archive;
GRANT SELECT, INSERT, UPDATE (status, response_code, response_body, resource_id, completed_at)
    ON messaging.idempotency_records TO svc_ingest;
GRANT INSERT ON messaging.outbox TO svc_ingest;
GRANT SELECT, INSERT ON messaging.consumer_inbox
    TO svc_compliance, svc_billing, svc_routing, svc_dlr, svc_archive;
GRANT SELECT, INSERT ON messaging.dead_letters
    TO svc_compliance, svc_billing, svc_routing, svc_dlr, svc_archive;

REVOKE ALL ON ALL TABLES IN SCHEMA messaging
    FROM PUBLIC, anon, authenticated, service_role, svc_control_api;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA messaging
    FROM PUBLIC, anon, authenticated, service_role, svc_control_api;

COMMIT;
