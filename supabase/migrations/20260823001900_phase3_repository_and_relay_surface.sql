BEGIN;

GRANT USAGE ON SCHEMA platform TO owner_messaging;
GRANT REFERENCES ON TABLE platform.tenants TO owner_messaging;

SET LOCAL ROLE owner_messaging;

CREATE TABLE messaging.webhook_replay_claims (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    event_id text NOT NULL,
    claimed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, endpoint_id, event_id),
    CONSTRAINT webhook_replay_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT webhook_replay_event_id CHECK (
        octet_length(event_id) BETWEEN 1 AND 200 AND event_id !~ '[[:space:][:cntrl:]]'
    ),
    CONSTRAINT webhook_replay_expiry CHECK (
        expires_at > claimed_at AND expires_at <= claimed_at + interval '15 minutes'
    )
);
CREATE INDEX webhook_replay_expiry_idx
    ON messaging.webhook_replay_claims (deployment_id, expires_at, tenant_id);
ALTER TABLE messaging.webhook_replay_claims ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.webhook_replay_claims FORCE ROW LEVEL SECURITY;

CREATE POLICY webhook_replay_owner_context ON messaging.webhook_replay_claims FOR ALL TO owner_messaging
USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY webhook_replay_routing_context ON messaging.webhook_replay_claims FOR SELECT TO svc_routing
USING (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY webhook_replay_routing_insert ON messaging.webhook_replay_claims FOR INSERT TO svc_routing
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));

-- Outbox relay operates deployment-wide.  This policy is reachable only by
-- NOLOGIN owner_messaging SECURITY DEFINER functions below.
CREATE POLICY dead_letters_owner_deployment ON messaging.dead_letters FOR ALL TO owner_messaging
USING (messaging.deployment_matches(deployment_id))
WITH CHECK (messaging.deployment_matches(deployment_id));

CREATE FUNCTION messaging.claim_idempotency(
    p_tenant_id uuid,
    p_endpoint text,
    p_key_hash bytea,
    p_principal_id uuid,
    p_request_hash bytea,
    p_expires_at timestamptz
)
RETURNS TABLE (
    decision text,
    response_code integer,
    response_body bytea,
    resource_id uuid
)
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
    inserted boolean := false;
    stored messaging.idempotency_records%ROWTYPE;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR p_endpoint !~ '^/[a-z0-9_./-]{2,127}$'
       OR octet_length(p_key_hash) <> 32 OR octet_length(p_request_hash) <> 32
       OR p_principal_id IS NULL
       OR p_expires_at < statement_timestamp() + interval '30 days'
       OR p_expires_at > statement_timestamp() + interval '10 years' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid idempotency claim';
    END IF;

    INSERT INTO messaging.idempotency_records (
        deployment_id, tenant_id, endpoint, key_hash, principal_id,
        request_hash, expires_at
    ) VALUES (
        context_deployment, p_tenant_id, p_endpoint, p_key_hash,
        p_principal_id, p_request_hash, p_expires_at
    ) ON CONFLICT (tenant_id, endpoint, key_hash) DO NOTHING;
    inserted := FOUND;

    SELECT * INTO STRICT stored
      FROM messaging.idempotency_records
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id
       AND endpoint = p_endpoint AND key_hash = p_key_hash
     FOR UPDATE;

    IF stored.request_hash <> p_request_hash OR stored.principal_id <> p_principal_id THEN
        RETURN QUERY SELECT 'conflict'::text, NULL::integer, NULL::bytea, NULL::uuid;
    ELSIF inserted THEN
        RETURN QUERY SELECT 'new'::text, NULL::integer, NULL::bytea, NULL::uuid;
    ELSIF stored.status = 'complete' THEN
        RETURN QUERY SELECT 'replay'::text, stored.response_code, stored.response_body, stored.resource_id;
    ELSE
        RETURN QUERY SELECT 'pending'::text, NULL::integer, NULL::bytea, NULL::uuid;
    END IF;
END;
$$;

CREATE FUNCTION messaging.complete_idempotency(
    p_tenant_id uuid,
    p_endpoint text,
    p_key_hash bytea,
    p_principal_id uuid,
    p_request_hash bytea,
    p_response_code integer,
    p_response_body bytea,
    p_resource_id uuid
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
    affected bigint;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR octet_length(p_key_hash) <> 32 OR octet_length(p_request_hash) <> 32
       OR p_response_code NOT BETWEEN 200 AND 599
       OR p_response_body IS NULL OR octet_length(p_response_body) > 262144 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid idempotency completion';
    END IF;
    UPDATE messaging.idempotency_records
       SET status = 'complete', response_code = p_response_code,
           response_body = p_response_body, resource_id = p_resource_id,
           completed_at = statement_timestamp()
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id
       AND endpoint = p_endpoint AND key_hash = p_key_hash
       AND principal_id = p_principal_id AND request_hash = p_request_hash
       AND status = 'pending';
    GET DIAGNOSTICS affected = ROW_COUNT;
    RETURN affected = 1;
END;
$$;

CREATE FUNCTION messaging.claim_outbox(
    p_worker text,
    p_limit integer,
    p_lease interval
)
RETURNS TABLE (
    id uuid,
    tenant_id uuid,
    aggregate_id uuid,
    topic text,
    partition_key text,
    payload bytea,
    deployment_epoch bigint,
    created_at timestamptz,
    claimed_until timestamptz,
    attempt_count integer
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
BEGIN
    IF context_deployment IS NULL
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE')
       OR p_worker !~ '^[A-Za-z0-9._:-]{1,128}$'
       OR p_limit NOT BETWEEN 1 AND 1000
       OR p_lease < interval '1 second' OR p_lease > interval '5 minutes' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid outbox claim';
    END IF;
    RETURN QUERY
    WITH due AS (
        SELECT candidate.deployment_id, candidate.id
          FROM messaging.outbox AS candidate
         WHERE candidate.deployment_id = context_deployment
           AND candidate.published_at IS NULL
           AND candidate.dead_lettered_at IS NULL
           AND candidate.available_at <= statement_timestamp()
           AND (candidate.claimed_until IS NULL OR candidate.claimed_until <= statement_timestamp())
         ORDER BY candidate.created_at, candidate.id
         LIMIT p_limit
         FOR UPDATE SKIP LOCKED
    )
    UPDATE messaging.outbox AS event
       SET claimed_by = p_worker,
           claimed_until = statement_timestamp() + p_lease
      FROM due
     WHERE event.deployment_id = due.deployment_id AND event.id = due.id
    RETURNING event.id, event.tenant_id, event.aggregate_id, event.topic,
              event.partition_key, event.payload, event.deployment_epoch, event.created_at,
              event.claimed_until, event.attempt_count;
END;
$$;

CREATE FUNCTION messaging.mark_outbox_published(
    p_id uuid,
    p_worker text
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    affected bigint;
BEGIN
    IF context_deployment IS NULL OR NOT pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid outbox publisher context';
    END IF;
    UPDATE messaging.outbox
       SET published_at = statement_timestamp(), claimed_by = NULL, claimed_until = NULL
     WHERE deployment_id = context_deployment AND id = p_id
       AND claimed_by = p_worker AND claimed_until >= statement_timestamp()
       AND published_at IS NULL AND dead_lettered_at IS NULL;
    GET DIAGNOSTICS affected = ROW_COUNT;
    RETURN affected = 1;
END;
$$;

CREATE FUNCTION messaging.release_outbox(
    p_id uuid,
    p_worker text
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    affected bigint;
BEGIN
    IF context_deployment IS NULL OR NOT pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid outbox publisher context';
    END IF;
    UPDATE messaging.outbox
       SET claimed_by = NULL, claimed_until = NULL
     WHERE deployment_id = context_deployment AND id = p_id
       AND claimed_by = p_worker AND published_at IS NULL AND dead_lettered_at IS NULL;
    GET DIAGNOSTICS affected = ROW_COUNT;
    RETURN affected = 1;
END;
$$;

CREATE FUNCTION messaging.fail_outbox(
    p_id uuid,
    p_worker text,
    p_error_code text,
    p_retry_after interval,
    p_max_attempts integer,
    p_dead_letter_id uuid
)
RETURNS text
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    target messaging.outbox%ROWTYPE;
    next_attempt integer;
BEGIN
    IF context_deployment IS NULL OR NOT pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE')
       OR p_error_code !~ '^[A-Z][A-Z0-9_]{2,127}$'
       OR p_retry_after < interval '100 milliseconds' OR p_retry_after > interval '1 hour'
       OR p_max_attempts NOT BETWEEN 1 AND 100 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid outbox failure';
    END IF;
    SELECT * INTO target FROM messaging.outbox
     WHERE deployment_id = context_deployment AND id = p_id
       AND claimed_by = p_worker AND published_at IS NULL AND dead_lettered_at IS NULL
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'lease_lost';
    END IF;
    next_attempt := target.attempt_count + 1;
    IF next_attempt >= p_max_attempts THEN
        INSERT INTO messaging.dead_letters (
            deployment_id, tenant_id, id, consumer, event_id, event_type,
            schema_version, failure_class, attempt_count, original_event,
            first_failed_at, last_failed_at
        ) VALUES (
            target.deployment_id, target.tenant_id, p_dead_letter_id,
            'outbox.publisher', target.id, target.topic, 1, p_error_code,
            next_attempt, target.payload, target.created_at, statement_timestamp()
        );
        UPDATE messaging.outbox
           SET attempt_count = next_attempt, last_error_code = p_error_code,
               dead_lettered_at = statement_timestamp(),
               claimed_by = NULL, claimed_until = NULL
         WHERE deployment_id = target.deployment_id AND id = target.id;
        RETURN 'dead_lettered';
    END IF;
    UPDATE messaging.outbox
       SET attempt_count = next_attempt, last_error_code = p_error_code,
           available_at = statement_timestamp() + p_retry_after,
           claimed_by = NULL, claimed_until = NULL
     WHERE deployment_id = target.deployment_id AND id = target.id;
    RETURN 'retry_scheduled';
END;
$$;

CREATE FUNCTION messaging.claim_inbox(
    p_tenant_id uuid,
    p_consumer text,
    p_event_id uuid,
    p_event_type text,
    p_schema_version integer,
    p_aggregate_id uuid,
    p_payload_hash bytea
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
    inserted boolean;
    stored messaging.consumer_inbox%ROWTYPE;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR p_consumer !~ '^[a-z][a-z0-9._-]{2,127}$'
       OR p_event_type !~ '^[a-z][a-z0-9._-]{2,127}$'
       OR p_schema_version NOT BETWEEN 1 AND 32767
       OR octet_length(p_payload_hash) <> 32 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid inbox claim';
    END IF;
    INSERT INTO messaging.consumer_inbox (
        deployment_id, tenant_id, consumer, event_id, event_type,
        schema_version, aggregate_id, payload_hash
    ) VALUES (
        context_deployment, p_tenant_id, p_consumer, p_event_id, p_event_type,
        p_schema_version, p_aggregate_id, p_payload_hash
    ) ON CONFLICT (deployment_id, consumer, event_id) DO NOTHING;
    inserted := FOUND;
    IF inserted THEN
        RETURN true;
    END IF;
    SELECT * INTO STRICT stored FROM messaging.consumer_inbox
     WHERE deployment_id = context_deployment AND consumer = p_consumer AND event_id = p_event_id;
    IF stored.tenant_id <> p_tenant_id OR stored.event_type <> p_event_type
       OR stored.schema_version <> p_schema_version OR stored.aggregate_id <> p_aggregate_id
       OR stored.payload_hash <> p_payload_hash THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'event identity replayed with different content';
    END IF;
    RETURN false;
END;
$$;

CREATE FUNCTION messaging.claim_webhook_replay(
    p_tenant_id uuid,
    p_endpoint_id uuid,
    p_event_id text,
    p_expires_at timestamptz
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR octet_length(p_event_id) NOT BETWEEN 1 AND 200
       OR p_event_id ~ '[[:space:][:cntrl:]]'
       OR p_expires_at <= statement_timestamp()
       OR p_expires_at > statement_timestamp() + interval '15 minutes' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid webhook replay claim';
    END IF;
    INSERT INTO messaging.webhook_replay_claims (
        deployment_id, tenant_id, endpoint_id, event_id, expires_at
    ) VALUES (
        context_deployment, p_tenant_id, p_endpoint_id, p_event_id, p_expires_at
    ) ON CONFLICT (tenant_id, endpoint_id, event_id) DO NOTHING;
    RETURN FOUND;
END;
$$;

CREATE FUNCTION messaging.record_inbound(
    p_tenant_id uuid,
    p_id uuid,
    p_provider_id text,
    p_provider_inbound_id text,
    p_short_code text,
    p_source_token bytea,
    p_encrypted_source_ref text,
    p_encrypted_body_ref text,
    p_action text,
    p_received_at timestamptz,
    p_outbox_id uuid,
    p_outbox_payload bytea
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_dlr', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid inbound context';
    END IF;
    INSERT INTO messaging.inbound_messages (
        deployment_id, tenant_id, id, provider_id, provider_inbound_id,
        short_code, source_token, encrypted_source_ref, encrypted_body_ref,
        action, received_at
    ) VALUES (
        context_deployment, p_tenant_id, p_id, p_provider_id, p_provider_inbound_id,
        p_short_code, p_source_token, p_encrypted_source_ref, p_encrypted_body_ref,
        p_action, p_received_at
    ) ON CONFLICT (provider_id, provider_inbound_id) DO NOTHING;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    INSERT INTO messaging.outbox (
        deployment_id, tenant_id, id, aggregate_type, aggregate_id,
        topic, partition_key, payload
    ) VALUES (
        context_deployment, p_tenant_id, p_outbox_id, 'inbound', p_id,
        'inbound.received.v1', p_tenant_id::text || ':' || p_id::text,
        p_outbox_payload
    );
    RETURN true;
END;
$$;

RESET ROLE;

REVOKE REFERENCES ON TABLE platform.tenants FROM owner_messaging;
REVOKE USAGE ON SCHEMA platform FROM owner_messaging;

REVOKE ALL ON FUNCTION messaging.claim_idempotency(uuid, text, bytea, uuid, bytea, timestamptz),
    messaging.complete_idempotency(uuid, text, bytea, uuid, bytea, integer, bytea, uuid),
    messaging.claim_outbox(text, integer, interval),
    messaging.mark_outbox_published(uuid, text), messaging.release_outbox(uuid, text),
    messaging.fail_outbox(uuid, text, text, interval, integer, uuid),
    messaging.claim_inbox(uuid, text, uuid, text, integer, uuid, bytea),
    messaging.claim_webhook_replay(uuid, uuid, text, timestamptz),
    messaging.record_inbound(uuid, uuid, text, text, text, bytea, text, text, text, timestamptz, uuid, bytea)
    FROM PUBLIC, anon, authenticated, service_role, svc_control_api;

GRANT EXECUTE ON FUNCTION messaging.claim_idempotency(uuid, text, bytea, uuid, bytea, timestamptz),
    messaging.complete_idempotency(uuid, text, bytea, uuid, bytea, integer, bytea, uuid)
    TO svc_ingest;
GRANT EXECUTE ON FUNCTION messaging.claim_outbox(text, integer, interval),
    messaging.mark_outbox_published(uuid, text), messaging.release_outbox(uuid, text),
    messaging.fail_outbox(uuid, text, text, interval, integer, uuid)
    TO svc_routing;
GRANT EXECUTE ON FUNCTION messaging.claim_inbox(uuid, text, uuid, text, integer, uuid, bytea)
    TO svc_compliance, svc_billing, svc_routing, svc_dlr, svc_archive;
GRANT EXECUTE ON FUNCTION messaging.claim_webhook_replay(uuid, uuid, text, timestamptz)
    TO svc_routing;
GRANT EXECUTE ON FUNCTION messaging.record_inbound(uuid, uuid, text, text, text, bytea, text, text, text, timestamptz, uuid, bytea)
    TO svc_dlr;

GRANT SELECT, INSERT ON messaging.webhook_replay_claims TO svc_routing;

REVOKE ALL ON messaging.webhook_replay_claims
    FROM PUBLIC, anon, authenticated, service_role, svc_control_api;

COMMIT;
