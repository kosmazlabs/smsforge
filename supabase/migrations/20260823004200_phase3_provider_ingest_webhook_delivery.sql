BEGIN;

GRANT USAGE ON SCHEMA platform TO owner_messaging;
GRANT REFERENCES ON TABLE platform.tenants TO owner_messaging;
SET LOCAL ROLE owner_messaging;

ALTER TABLE messaging.delivery_receipts
    DROP CONSTRAINT delivery_receipt_normalized_id,
    ADD CONSTRAINT delivery_receipt_normalized_id CHECK (
        provider_message_id_normalized ~ '^[A-Za-z0-9._:-]{1,128}$'
    );
ALTER TABLE messaging.provider_message_ids
    DROP CONSTRAINT provider_message_normalized_format,
    ADD CONSTRAINT provider_message_normalized_format CHECK (
        normalized_id ~ '^[A-Za-z0-9._:-]{1,128}$'
    );
ALTER TABLE messaging.inbound_messages DROP CONSTRAINT inbound_provider_event_uidx;
ALTER TABLE messaging.inbound_messages ADD CONSTRAINT inbound_provider_event_uidx
    UNIQUE (deployment_id, tenant_id, provider_id, provider_inbound_id);

-- Keep the phase-3 legacy RPC compatible with the now-correct tenant-scoped
-- provider event identity. The exact named constraint prevents a future index
-- drift from silently changing dedupe scope.
CREATE OR REPLACE FUNCTION messaging.record_inbound(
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
    ) ON CONFLICT ON CONSTRAINT inbound_provider_event_uidx DO NOTHING;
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

CREATE TABLE messaging.message_wallet_holds (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    message_id uuid NOT NULL,
    hold_id uuid NOT NULL,
    funded_event_id uuid NOT NULL,
    payload_hash bytea NOT NULL,
    bound_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (deployment_id, tenant_id, message_id),
    CONSTRAINT message_wallet_hold_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT message_wallet_hold_message_fk FOREIGN KEY (deployment_id, tenant_id, message_id)
        REFERENCES messaging.messages (deployment_id, tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT message_wallet_hold_event_fk FOREIGN KEY (deployment_id, funded_event_id)
        REFERENCES messaging.outbox (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT message_wallet_hold_unique_hold UNIQUE (deployment_id, tenant_id, hold_id),
    CONSTRAINT message_wallet_hold_hash CHECK (octet_length(payload_hash) = 32)
);

CREATE TABLE messaging.provider_ingest_receipts (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    provider_id text NOT NULL,
    callback_kind text NOT NULL,
    provider_event_key text NOT NULL,
    request_hash bytea NOT NULL,
    outcome text NOT NULL,
    resource_id uuid NOT NULL,
    received_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (deployment_id, id),
    CONSTRAINT provider_ingest_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT provider_ingest_event_uidx UNIQUE
        (deployment_id, tenant_id, provider_id, callback_kind, provider_event_key),
    CONSTRAINT provider_ingest_provider CHECK (provider_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
    CONSTRAINT provider_ingest_kind CHECK (callback_kind IN ('delivery', 'inbound')),
    CONSTRAINT provider_ingest_key CHECK (
        octet_length(provider_event_key) BETWEEN 1 AND 200
        AND provider_event_key !~ '[[:space:][:cntrl:]]'
    ),
    CONSTRAINT provider_ingest_hash CHECK (octet_length(request_hash) = 32),
    CONSTRAINT provider_ingest_outcome CHECK (outcome IN ('applied', 'stale', 'unmatched')),
    CONSTRAINT provider_ingest_received CHECK (received_at <= created_at + interval '5 minutes')
);
CREATE INDEX provider_ingest_tenant_time_idx
    ON messaging.provider_ingest_receipts (tenant_id, received_at DESC, id);

CREATE TABLE messaging.webhook_endpoints (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    endpoint_url text NOT NULL,
    secret_ref text NOT NULL,
    subscribed_events text[] NOT NULL,
    site_id uuid NOT NULL,
    deployment_epoch bigint NOT NULL,
    status text NOT NULL DEFAULT 'verified',
    verified_at timestamptz NOT NULL,
    disabled_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (deployment_id, id),
    CONSTRAINT webhook_endpoint_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT webhook_endpoint_tenant_id_uidx UNIQUE (deployment_id, tenant_id, id),
    CONSTRAINT webhook_endpoint_url CHECK (
        octet_length(endpoint_url) BETWEEN 12 AND 2048
        AND endpoint_url !~ '[[:space:][:cntrl:]]'
        AND endpoint_url ~ '^https://[A-Za-z0-9.-]+(?::443)?/[A-Za-z0-9._~!$&''()*+,;=:@%/-]*$'
    ),
    CONSTRAINT webhook_endpoint_secret_ref CHECK (
        octet_length(secret_ref) BETWEEN 12 AND 512
        AND secret_ref ~ '^(vault|kms|secret)://[A-Za-z0-9._:/-]+$'
    ),
    CONSTRAINT webhook_endpoint_events CHECK (
        cardinality(subscribed_events) BETWEEN 1 AND 9
        AND subscribed_events <@ ARRAY[
            'message.accepted','message.delivered','message.failed',
            'campaign.started','campaign.completed','inbound.received',
            'consent.changed','balance.low','tenant.suspended'
        ]::text[]
    ),
    CONSTRAINT webhook_endpoint_epoch CHECK (deployment_epoch >= 1),
    CONSTRAINT webhook_endpoint_status CHECK (status IN ('verified', 'disabled')),
    CONSTRAINT webhook_endpoint_status_shape CHECK (
        (status = 'verified' AND disabled_at IS NULL)
        OR (status = 'disabled' AND disabled_at IS NOT NULL)
    )
);
CREATE INDEX webhook_endpoint_subscription_idx
    ON messaging.webhook_endpoints USING gin (subscribed_events)
    WHERE status = 'verified';

CREATE TABLE messaging.webhook_deliveries (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    webhook_event_id uuid NOT NULL,
    customer_event_type text NOT NULL,
    resource_id uuid NOT NULL,
    payload bytea NOT NULL,
    payload_hash bytea NOT NULL,
    site_id uuid NOT NULL,
    deployment_epoch bigint NOT NULL,
    state text NOT NULL DEFAULT 'pending',
    attempt_count integer NOT NULL DEFAULT 0,
    first_attempt_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    next_attempt_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    lease_request_id uuid,
    leased_until timestamptz,
    completed_at timestamptz,
    last_error_code text,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (deployment_id, id),
    CONSTRAINT webhook_delivery_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT webhook_delivery_endpoint_fk FOREIGN KEY (deployment_id, tenant_id, endpoint_id)
        REFERENCES messaging.webhook_endpoints (deployment_id, tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT webhook_delivery_event_uidx UNIQUE
        (deployment_id, tenant_id, endpoint_id, webhook_event_id),
    CONSTRAINT webhook_delivery_payload CHECK (
        octet_length(payload) BETWEEN 2 AND 1048576 AND octet_length(payload_hash) = 32
    ),
    CONSTRAINT webhook_delivery_type CHECK (customer_event_type = ANY (ARRAY[
        'message.accepted','message.delivered','message.failed',
        'campaign.started','campaign.completed','inbound.received',
        'consent.changed','balance.low','tenant.suspended'
    ]::text[])),
    CONSTRAINT webhook_delivery_state CHECK (state IN (
        'pending','in_flight','succeeded','dlq','endpoint_disabled'
    )),
    CONSTRAINT webhook_delivery_attempts CHECK (attempt_count BETWEEN 0 AND 1000),
    CONSTRAINT webhook_delivery_epoch CHECK (deployment_epoch >= 1),
    CONSTRAINT webhook_delivery_error CHECK (
        last_error_code IS NULL OR last_error_code ~ '^[A-Z][A-Z0-9_]{2,127}$'
    ),
    CONSTRAINT webhook_delivery_shape CHECK (
        (state = 'pending' AND lease_request_id IS NULL AND leased_until IS NULL AND completed_at IS NULL)
        OR (state = 'in_flight' AND lease_request_id IS NOT NULL AND leased_until > updated_at AND completed_at IS NULL)
        OR (state IN ('succeeded','dlq','endpoint_disabled') AND lease_request_id IS NULL AND leased_until IS NULL AND completed_at IS NOT NULL)
    )
);
CREATE INDEX webhook_delivery_due_idx
    ON messaging.webhook_deliveries (deployment_id, next_attempt_at, id)
    WHERE state IN ('pending','in_flight');

CREATE TABLE messaging.webhook_delivery_events (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    event_id uuid NOT NULL,
    delivery_id uuid NOT NULL,
    request_hash bytea NOT NULL,
    claimed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (deployment_id, event_id),
    CONSTRAINT webhook_delivery_event_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT webhook_delivery_event_delivery_fk FOREIGN KEY (deployment_id, delivery_id)
        REFERENCES messaging.webhook_deliveries (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT webhook_delivery_event_hash CHECK (octet_length(request_hash) = 32)
);

CREATE TABLE messaging.webhook_delivery_attempts (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    delivery_id uuid NOT NULL,
    attempt_number integer NOT NULL,
    action text NOT NULL,
    http_status integer,
    response_hash bytea NOT NULL,
    error_code text,
    finished_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (deployment_id, delivery_id, attempt_number),
    CONSTRAINT webhook_attempt_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT webhook_attempt_delivery_fk FOREIGN KEY (deployment_id, delivery_id)
        REFERENCES messaging.webhook_deliveries (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT webhook_attempt_number CHECK (attempt_number BETWEEN 1 AND 1000),
    CONSTRAINT webhook_attempt_action CHECK (action IN ('success','retry','disable_endpoint','dlq')),
    CONSTRAINT webhook_attempt_http CHECK (http_status IS NULL OR http_status BETWEEN 100 AND 599),
    CONSTRAINT webhook_attempt_hash CHECK (octet_length(response_hash) = 32),
    CONSTRAINT webhook_attempt_error CHECK (
        error_code IS NULL OR error_code ~ '^[A-Z][A-Z0-9_]{2,127}$'
    )
);

CREATE TABLE messaging.webhook_delivery_audit (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    delivery_id uuid NOT NULL,
    action text NOT NULL,
    payload_hash bytea NOT NULL,
    reason_code text NOT NULL,
    occurred_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (deployment_id, id),
    CONSTRAINT webhook_audit_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT webhook_audit_delivery_fk FOREIGN KEY (deployment_id, delivery_id)
        REFERENCES messaging.webhook_deliveries (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT webhook_audit_action CHECK (action IN ('endpoint_disabled','dead_lettered')),
    CONSTRAINT webhook_audit_hash CHECK (octet_length(payload_hash) = 32),
    CONSTRAINT webhook_audit_reason CHECK (reason_code ~ '^[a-z][a-z0-9_]{1,62}$')
);

CREATE TABLE messaging.smpp_inbound_delivery_state (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    inbound_id uuid NOT NULL,
    credential_id uuid NOT NULL,
    state text NOT NULL DEFAULT 'pending',
    connection_id uuid,
    sequence_number integer,
    attempt_count integer NOT NULL DEFAULT 0,
    leased_until timestamptz,
    retry_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    delivered_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (deployment_id, inbound_id, credential_id),
    CONSTRAINT smpp_inbound_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT smpp_inbound_message_fk FOREIGN KEY (tenant_id, inbound_id)
        REFERENCES messaging.inbound_messages (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT smpp_inbound_state CHECK (state IN ('pending','in_flight','delivered','dead')),
    CONSTRAINT smpp_inbound_attempts CHECK (attempt_count BETWEEN 0 AND 20),
    CONSTRAINT smpp_inbound_sequence CHECK (sequence_number IS NULL OR sequence_number BETWEEN 1 AND 2147483647),
    CONSTRAINT smpp_inbound_shape CHECK (
        (state = 'pending' AND connection_id IS NULL AND sequence_number IS NULL AND leased_until IS NULL AND delivered_at IS NULL)
        OR (state = 'in_flight' AND connection_id IS NOT NULL AND sequence_number IS NOT NULL AND leased_until > updated_at AND delivered_at IS NULL)
        OR (state = 'delivered' AND connection_id IS NULL AND sequence_number IS NULL AND leased_until IS NULL AND delivered_at IS NOT NULL)
        OR (state = 'dead' AND connection_id IS NULL AND sequence_number IS NULL AND leased_until IS NULL AND delivered_at IS NULL)
    )
);
CREATE INDEX smpp_inbound_claim_idx ON messaging.smpp_inbound_delivery_state
    (deployment_id, tenant_id, credential_id, retry_at, inbound_id)
    WHERE state IN ('pending','in_flight');

ALTER TABLE messaging.webhook_endpoints DROP CONSTRAINT webhook_endpoint_url;
ALTER TABLE messaging.webhook_endpoints ADD CONSTRAINT webhook_endpoint_url CHECK (
    octet_length(endpoint_url) BETWEEN 12 AND 2048
    AND endpoint_url !~ '[[:space:][:cntrl:]]'
    AND (
        endpoint_url ~ '^https://[A-Za-z0-9.-]+(?::443)?/[A-Za-z0-9._~!$&''()*+,;=:@%/-]*$'
        OR endpoint_url ~ '^http://(localhost|127[.]0[.]0[.]1|\[::1\]):[1-9][0-9]{1,4}/[A-Za-z0-9._~!$&''()*+,;=:@%/-]*$'
    )
);

ALTER TABLE messaging.message_wallet_holds ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.message_wallet_holds FORCE ROW LEVEL SECURITY;
ALTER TABLE messaging.provider_ingest_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.provider_ingest_receipts FORCE ROW LEVEL SECURITY;
ALTER TABLE messaging.webhook_endpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.webhook_endpoints FORCE ROW LEVEL SECURITY;
ALTER TABLE messaging.webhook_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.webhook_deliveries FORCE ROW LEVEL SECURITY;
ALTER TABLE messaging.webhook_delivery_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.webhook_delivery_events FORCE ROW LEVEL SECURITY;
ALTER TABLE messaging.webhook_delivery_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.webhook_delivery_attempts FORCE ROW LEVEL SECURITY;
ALTER TABLE messaging.webhook_delivery_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.webhook_delivery_audit FORCE ROW LEVEL SECURITY;
ALTER TABLE messaging.smpp_inbound_delivery_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.smpp_inbound_delivery_state FORCE ROW LEVEL SECURITY;

CREATE POLICY message_wallet_holds_owner_context ON messaging.message_wallet_holds
FOR ALL TO owner_messaging USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY provider_ingest_owner_context ON messaging.provider_ingest_receipts
FOR ALL TO owner_messaging USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY webhook_endpoints_owner_context ON messaging.webhook_endpoints
FOR ALL TO owner_messaging USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY webhook_deliveries_owner_context ON messaging.webhook_deliveries
FOR ALL TO owner_messaging USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY webhook_delivery_events_owner_context ON messaging.webhook_delivery_events
FOR ALL TO owner_messaging USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY webhook_delivery_attempts_owner_context ON messaging.webhook_delivery_attempts
FOR ALL TO owner_messaging USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY webhook_delivery_audit_owner_context ON messaging.webhook_delivery_audit
FOR ALL TO owner_messaging USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY smpp_inbound_delivery_owner_context ON messaging.smpp_inbound_delivery_state
FOR ALL TO owner_messaging USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));

CREATE FUNCTION messaging.reject_phase3_append_only_mutation()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = '' AS $$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'phase3 evidence is append-only';
END;
$$;
CREATE TRIGGER message_wallet_holds_immutable BEFORE UPDATE OR DELETE ON messaging.message_wallet_holds
FOR EACH ROW EXECUTE FUNCTION messaging.reject_phase3_append_only_mutation();
CREATE TRIGGER provider_ingest_receipts_immutable BEFORE UPDATE OR DELETE ON messaging.provider_ingest_receipts
FOR EACH ROW EXECUTE FUNCTION messaging.reject_phase3_append_only_mutation();
CREATE TRIGGER webhook_delivery_events_immutable BEFORE UPDATE OR DELETE ON messaging.webhook_delivery_events
FOR EACH ROW EXECUTE FUNCTION messaging.reject_phase3_append_only_mutation();
CREATE TRIGGER webhook_delivery_attempts_immutable BEFORE UPDATE OR DELETE ON messaging.webhook_delivery_attempts
FOR EACH ROW EXECUTE FUNCTION messaging.reject_phase3_append_only_mutation();
CREATE TRIGGER webhook_delivery_audit_immutable BEFORE UPDATE OR DELETE ON messaging.webhook_delivery_audit
FOR EACH ROW EXECUTE FUNCTION messaging.reject_phase3_append_only_mutation();

-- Funded events are the existing authoritative message->hold contract. Capture
-- the opaque hold UUID transactionally without opening a finance-table grant.
CREATE FUNCTION messaging.capture_message_wallet_hold_v1()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = '' AS $$
DECLARE
    envelope jsonb;
    hold_value text;
BEGIN
    IF NEW.topic <> 'messages.funded.v1' THEN RETURN NEW; END IF;
    BEGIN envelope := pg_catalog.convert_from(NEW.payload, 'UTF8')::jsonb;
    EXCEPTION WHEN OTHERS THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid funded event envelope';
    END;
    hold_value := envelope -> 'payload' ->> 'hold_id';
    IF pg_catalog.jsonb_typeof(envelope) <> 'object'
       OR envelope ->> 'event_id' IS DISTINCT FROM NEW.id::text
       OR envelope ->> 'event_type' IS DISTINCT FROM 'message.funded'
       OR envelope ->> 'schema_version' IS DISTINCT FROM '1'
       OR envelope ->> 'deployment_id' IS DISTINCT FROM NEW.deployment_id::text
       OR envelope ->> 'tenant_id' IS DISTINCT FROM NEW.tenant_id::text
       OR envelope ->> 'aggregate_id' IS DISTINCT FROM NEW.aggregate_id::text
       OR envelope -> 'payload' ->> 'message_id' IS DISTINCT FROM NEW.aggregate_id::text
       OR hold_value IS NULL
       OR hold_value !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'funded event identity mismatch';
    END IF;
    INSERT INTO messaging.message_wallet_holds (
        deployment_id, tenant_id, message_id, hold_id, funded_event_id, payload_hash
    ) VALUES (
        NEW.deployment_id, NEW.tenant_id, NEW.aggregate_id, hold_value::uuid, NEW.id,
        extensions.digest(NEW.payload, 'sha256')
    ) ON CONFLICT (deployment_id, tenant_id, message_id) DO NOTHING;
    IF NOT FOUND AND NOT EXISTS (
        SELECT 1 FROM messaging.message_wallet_holds AS binding
         WHERE binding.deployment_id = NEW.deployment_id AND binding.tenant_id = NEW.tenant_id
           AND binding.message_id = NEW.aggregate_id AND binding.hold_id = hold_value::uuid
           AND binding.funded_event_id = NEW.id
           AND binding.payload_hash = extensions.digest(NEW.payload, 'sha256')
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'message hold identity conflict';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER outbox_capture_message_wallet_hold
AFTER INSERT ON messaging.outbox FOR EACH ROW
WHEN (NEW.topic = 'messages.funded.v1')
EXECUTE FUNCTION messaging.capture_message_wallet_hold_v1();

DO $$
DECLARE existing messaging.outbox%ROWTYPE;
BEGIN
    FOR existing IN SELECT * FROM messaging.outbox WHERE topic = 'messages.funded.v1' LOOP
        INSERT INTO messaging.message_wallet_holds (
            deployment_id, tenant_id, message_id, hold_id, funded_event_id, payload_hash
        ) SELECT existing.deployment_id, existing.tenant_id, existing.aggregate_id,
                 (pg_catalog.convert_from(existing.payload, 'UTF8')::jsonb -> 'payload' ->> 'hold_id')::uuid,
                 existing.id, extensions.digest(existing.payload, 'sha256')
          WHERE pg_catalog.convert_from(existing.payload, 'UTF8')::jsonb ->> 'event_type' = 'message.funded'
            AND pg_catalog.convert_from(existing.payload, 'UTF8')::jsonb ->> 'event_id' = existing.id::text
            AND pg_catalog.convert_from(existing.payload, 'UTF8')::jsonb -> 'payload' ->> 'message_id' = existing.aggregate_id::text
        ON CONFLICT (deployment_id, tenant_id, message_id) DO NOTHING;
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'existing funded event is not uniquely bindable';
        END IF;
    END LOOP;
END;
$$;

CREATE FUNCTION messaging.schedule_customer_webhooks_v1(
    p_tenant_id uuid,
    p_webhook_event_id uuid,
    p_customer_event_type text,
    p_resource_id uuid,
    p_occurred_at timestamptz,
    p_data jsonb
)
RETURNS integer LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '' AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
    context_request uuid := private.current_request_id();
    endpoint messaging.webhook_endpoints%ROWTYPE;
    delivery_id uuid;
    pending_event_id uuid;
    customer_body bytea;
    pending_body bytea;
    scheduled integer := 0;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR context_request IS NULL OR p_webhook_event_id IS NULL OR p_resource_id IS NULL
       OR p_occurred_at IS NULL OR p_data IS NULL OR pg_catalog.jsonb_typeof(p_data) <> 'object'
       OR pg_catalog.pg_column_size(p_data) > 16384
       OR p_customer_event_type <> ALL (ARRAY[
            'message.accepted','message.delivered','message.failed','campaign.started',
            'campaign.completed','inbound.received','consent.changed','balance.low','tenant.suspended'
       ]::text[])
       OR NOT (pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE')
               OR pg_catalog.pg_has_role(session_user, 'svc_dlr', 'USAGE')) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid webhook scheduling context';
    END IF;
    FOR endpoint IN
        SELECT candidate.* FROM messaging.webhook_endpoints AS candidate
         WHERE candidate.deployment_id = context_deployment AND candidate.tenant_id = p_tenant_id
           AND candidate.status = 'verified' AND p_customer_event_type = ANY(candidate.subscribed_events)
         ORDER BY candidate.id FOR UPDATE OF candidate
    LOOP
        delivery_id := extensions.gen_random_uuid();
        pending_event_id := extensions.gen_random_uuid();
        customer_body := pg_catalog.convert_to(pg_catalog.jsonb_build_object(
            'event_id', p_webhook_event_id, 'event_type', p_customer_event_type,
            'api_version', '2026-08-23', 'tenant_id', p_tenant_id,
            'resource_id', p_resource_id, 'occurred_at', p_occurred_at, 'data', p_data
        )::text, 'UTF8');
        INSERT INTO messaging.webhook_deliveries (
            deployment_id, tenant_id, id, endpoint_id, webhook_event_id,
            customer_event_type, resource_id, payload, payload_hash,
            site_id, deployment_epoch, first_attempt_at, next_attempt_at
        ) VALUES (
            context_deployment, p_tenant_id, delivery_id, endpoint.id, p_webhook_event_id,
            p_customer_event_type, p_resource_id, customer_body,
            extensions.digest(customer_body, 'sha256'), endpoint.site_id,
            endpoint.deployment_epoch, statement_timestamp(), statement_timestamp()
        );
        pending_body := pg_catalog.convert_to(pg_catalog.jsonb_build_object(
            'event_id', pending_event_id, 'event_type', 'webhook.pending', 'schema_version', 1,
            'deployment_id', context_deployment, 'tenant_id', p_tenant_id,
            'aggregate_id', endpoint.id, 'correlation_id', context_request,
            'causation_id', p_webhook_event_id, 'occurred_at', statement_timestamp(),
            'traceparent', NULL, 'payload', pg_catalog.jsonb_build_object(
                'webhook_event_id', p_webhook_event_id, 'endpoint_id', endpoint.id,
                'customer_event_type', p_customer_event_type,
                'payload_ref', 'db://webhook-deliveries/' || delivery_id::text,
                'due_at', statement_timestamp()
            )
        )::text, 'UTF8');
        INSERT INTO messaging.outbox (
            deployment_id, tenant_id, id, aggregate_type, aggregate_id,
            topic, partition_key, payload, available_at
        ) VALUES (
            context_deployment, p_tenant_id, pending_event_id, 'webhook', endpoint.id,
            'webhooks.pending.v1', p_tenant_id::text || ':' || endpoint.id::text,
            pending_body, statement_timestamp()
        );
        scheduled := scheduled + 1;
    END LOOP;
    RETURN scheduled;
END;
$$;

CREATE FUNCTION messaging.apply_provider_delivery_core_v1(
    p_tenant_id uuid,
    p_event_id uuid,
    p_provider_event_id text,
    p_provider_id text,
    p_provider_message_id_raw text,
    p_provider_message_id_normalized text,
    p_provider_message_token text,
    p_canonical_status text,
    p_provider_occurred_at timestamptz,
    p_received_at timestamptz,
    p_evidence_ref text,
    p_request_hash bytea,
    p_delivery_outbox_id uuid
)
RETURNS TABLE (outcome text, resource_id uuid, message_id uuid, attempt_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
    context_request uuid := private.current_request_id();
    stored messaging.provider_ingest_receipts%ROWTYPE;
    binding messaging.provider_message_ids%ROWTYPE;
    target messaging.messages%ROWTYPE;
    stale_reason text;
    delivery_value text;
    domain_payload bytea;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR context_request IS NULL OR p_event_id IS NULL OR p_delivery_outbox_id IS NULL
       OR NOT (pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE')
               OR pg_catalog.pg_has_role(session_user, 'svc_dlr', 'USAGE'))
       OR p_provider_event_id IS NULL OR octet_length(p_provider_event_id) NOT BETWEEN 1 AND 200
       OR p_provider_event_id ~ '[[:space:][:cntrl:]]'
       OR p_provider_id !~ '^[A-Za-z0-9._:-]{1,128}$'
       OR p_provider_message_id_raw IS NULL OR octet_length(p_provider_message_id_raw) NOT BETWEEN 1 AND 128
       OR p_provider_message_id_raw ~ '[[:space:][:cntrl:]]'
       OR p_provider_message_id_normalized !~ '^[A-Za-z0-9._:-]{1,128}$'
       OR p_provider_message_token !~ '^[0-9a-f]{64}$'
       OR p_canonical_status <> ALL (ARRAY['DELIVERED','UNDELIVERED','EXPIRED','REJECTED_BY_PROVIDER']::text[])
       OR p_provider_occurred_at IS NULL OR p_received_at IS NULL
       OR p_received_at < p_provider_occurred_at - interval '24 hours'
       OR p_received_at > statement_timestamp() + interval '5 minutes'
       OR p_evidence_ref IS NULL OR octet_length(p_evidence_ref) > 512
       OR p_evidence_ref !~ '^(evidence|vault|enc)://[A-Za-z0-9._:/-]{3}[A-Za-z0-9._:/-]*$'
       OR octet_length(p_request_hash) <> 32 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid provider delivery';
    END IF;

    SELECT candidate.* INTO stored
      FROM messaging.provider_ingest_receipts AS candidate
     WHERE candidate.deployment_id = context_deployment AND candidate.tenant_id = p_tenant_id
       AND candidate.provider_id = p_provider_id AND candidate.callback_kind = 'delivery'
       AND candidate.provider_event_key = p_provider_event_id;
    IF FOUND THEN
        IF stored.id <> p_event_id OR stored.request_hash <> p_request_hash
           OR stored.resource_id <> p_event_id THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'provider delivery replay conflict';
        END IF;
        RETURN QUERY SELECT 'replay'::text, p_event_id, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;

    SELECT candidate.* INTO binding
      FROM messaging.provider_message_ids AS candidate
     WHERE candidate.deployment_id = context_deployment AND candidate.tenant_id = p_tenant_id
       AND candidate.provider_id = p_provider_id
       AND candidate.normalized_id = p_provider_message_id_normalized;
    IF NOT FOUND THEN
        INSERT INTO messaging.provider_ingest_receipts (
            deployment_id, tenant_id, id, provider_id, callback_kind,
            provider_event_key, request_hash, outcome, resource_id, received_at
        ) VALUES (
            context_deployment, p_tenant_id, p_event_id, p_provider_id, 'delivery',
            p_provider_event_id, p_request_hash, 'unmatched', p_event_id, p_received_at
        );
        RETURN QUERY SELECT 'unmatched'::text, p_event_id, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;

    SELECT candidate.* INTO STRICT target
      FROM messaging.messages AS candidate
     WHERE candidate.deployment_id = context_deployment AND candidate.tenant_id = p_tenant_id
       AND candidate.id = binding.message_id
     FOR UPDATE OF candidate;
    IF target.state <> 'ACCEPTED_BY_PROVIDER' THEN
        stale_reason := 'message_already_terminal';
    ELSIF EXISTS (
        SELECT 1 FROM messaging.message_status_history AS history
         WHERE history.deployment_id = context_deployment AND history.tenant_id = p_tenant_id
           AND history.message_id = binding.message_id
           AND history.provider_occurred_at > p_provider_occurred_at
    ) THEN
        stale_reason := 'older_provider_event';
    END IF;

    INSERT INTO messaging.delivery_receipts (
        deployment_id, tenant_id, event_id, provider_id,
        provider_message_id_raw, provider_message_id_normalized,
        message_id, attempt_id, canonical_status, provider_occurred_at,
        received_at, evidence_ref, applied, stale_reason
    ) VALUES (
        context_deployment, p_tenant_id, p_event_id, p_provider_id,
        p_provider_message_id_raw, p_provider_message_id_normalized,
        binding.message_id, binding.attempt_id, p_canonical_status,
        p_provider_occurred_at, p_received_at, p_evidence_ref,
        stale_reason IS NULL, stale_reason
    );
    IF stale_reason IS NOT NULL THEN
        INSERT INTO messaging.provider_ingest_receipts (
            deployment_id, tenant_id, id, provider_id, callback_kind,
            provider_event_key, request_hash, outcome, resource_id, received_at
        ) VALUES (
            context_deployment, p_tenant_id, p_event_id, p_provider_id, 'delivery',
            p_provider_event_id, p_request_hash, 'stale', p_event_id, p_received_at
        );
        RETURN QUERY SELECT 'stale'::text, p_event_id, binding.message_id, binding.attempt_id;
        RETURN;
    END IF;

    PERFORM pg_catalog.set_config('app.messaging_transition', 'on', true);
    UPDATE messaging.messages AS candidate
       SET state = p_canonical_status, state_version = target.state_version + 1,
           terminal_at = statement_timestamp(), updated_at = statement_timestamp()
     WHERE candidate.deployment_id = context_deployment AND candidate.tenant_id = p_tenant_id
       AND candidate.id = binding.message_id;
    PERFORM pg_catalog.set_config('app.messaging_transition', '', true);
    INSERT INTO messaging.message_status_history (
        deployment_id, tenant_id, message_id, from_state, to_state,
        state_version, event_id, provider_occurred_at, metadata
    ) VALUES (
        context_deployment, p_tenant_id, binding.message_id, target.state,
        p_canonical_status, target.state_version + 1, p_event_id,
        p_provider_occurred_at, pg_catalog.jsonb_build_object(
            'attempt_id', binding.attempt_id, 'provider_id', p_provider_id
        )
    );
    delivery_value := CASE p_canonical_status
        WHEN 'DELIVERED' THEN 'delivered' WHEN 'UNDELIVERED' THEN 'undelivered'
        WHEN 'EXPIRED' THEN 'expired' ELSE 'rejected' END;
    domain_payload := pg_catalog.convert_to(pg_catalog.jsonb_build_object(
        'event_id', p_delivery_outbox_id, 'event_type', 'delivery.received', 'schema_version', 1,
        'deployment_id', context_deployment, 'tenant_id', p_tenant_id,
        'aggregate_id', binding.message_id, 'correlation_id', context_request,
        'causation_id', p_event_id, 'occurred_at', statement_timestamp(), 'traceparent', NULL,
        'payload', pg_catalog.jsonb_build_object(
            'attempt_id', binding.attempt_id, 'provider_id', p_provider_id,
            'provider_message_token', p_provider_message_token,
            'delivery_status', delivery_value, 'canonical_error', NULL,
            'provider_occurred_at', p_provider_occurred_at, 'received_at', p_received_at,
            'evidence_ref', p_evidence_ref
        )
    )::text, 'UTF8');
    INSERT INTO messaging.outbox (
        deployment_id, tenant_id, id, aggregate_type, aggregate_id,
        topic, partition_key, payload
    ) VALUES (
        context_deployment, p_tenant_id, p_delivery_outbox_id, 'delivery', binding.message_id,
        'deliveries.received.v1', p_tenant_id::text || ':' || binding.message_id::text,
        domain_payload
    );
    PERFORM messaging.schedule_customer_webhooks_v1(
        p_tenant_id, p_event_id,
        CASE WHEN p_canonical_status = 'DELIVERED' THEN 'message.delivered' ELSE 'message.failed' END,
        binding.message_id, p_provider_occurred_at,
        pg_catalog.jsonb_build_object(
            'attempt_id', binding.attempt_id, 'provider_id', p_provider_id,
            'provider_message_token', p_provider_message_token,
            'delivery_status', delivery_value
        )
    );
    INSERT INTO messaging.provider_ingest_receipts (
        deployment_id, tenant_id, id, provider_id, callback_kind,
        provider_event_key, request_hash, outcome, resource_id, received_at
    ) VALUES (
        context_deployment, p_tenant_id, p_event_id, p_provider_id, 'delivery',
        p_provider_event_id, p_request_hash, 'applied', p_event_id, p_received_at
    );
    RETURN QUERY SELECT 'applied'::text, p_event_id, binding.message_id, binding.attempt_id;
END;
$function$;

CREATE FUNCTION messaging.apply_provider_inbound_v1(
    p_tenant_id uuid,
    p_id uuid,
    p_provider_id text,
    p_provider_inbound_id text,
    p_short_code text,
    p_short_code_id uuid,
    p_source_token bytea,
    p_encrypted_source_ref text,
    p_encrypted_body_ref text,
    p_action text,
    p_received_at timestamptz,
    p_request_hash bytea,
    p_inbound_outbox_id uuid
)
RETURNS TABLE (outcome text, resource_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
    context_request uuid := private.current_request_id();
    stored messaging.provider_ingest_receipts%ROWTYPE;
    domain_payload bytea;
    action_value text;
    keyword_value text;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR context_request IS NULL OR private.current_actor_id() IS NULL
       OR NOT (pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE')
               OR pg_catalog.pg_has_role(session_user, 'svc_dlr', 'USAGE'))
    THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid provider inbound context';
    END IF;
    IF p_id IS NULL OR p_inbound_outbox_id IS NULL
       OR p_provider_id !~ '^[A-Za-z0-9._:-]{1,128}$'
       OR p_provider_inbound_id IS NULL OR octet_length(p_provider_inbound_id) NOT BETWEEN 1 AND 128
       OR p_provider_inbound_id ~ '[[:space:][:cntrl:]]'
       OR p_short_code !~ '^[A-Za-z0-9]{2,20}$' OR p_short_code_id IS NULL
       OR octet_length(p_source_token) <> 32
       OR p_encrypted_source_ref IS NULL OR octet_length(p_encrypted_source_ref) > 512
       OR p_encrypted_source_ref !~ '^(enc|vault)://[A-Za-z0-9._:/-]{3}[A-Za-z0-9._:/-]*$'
       OR p_encrypted_body_ref IS NULL OR octet_length(p_encrypted_body_ref) > 512
       OR p_encrypted_body_ref !~ '^(enc|vault)://[A-Za-z0-9._:/-]{3}[A-Za-z0-9._:/-]*$'
       OR p_action <> ALL (ARRAY['message','ret']::text[])
       OR p_received_at IS NULL OR p_received_at > statement_timestamp() + interval '5 minutes'
       OR octet_length(p_request_hash) <> 32 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid provider inbound';
    END IF;
    SELECT candidate.* INTO stored
      FROM messaging.provider_ingest_receipts AS candidate
     WHERE candidate.deployment_id = context_deployment AND candidate.tenant_id = p_tenant_id
       AND candidate.provider_id = p_provider_id AND candidate.callback_kind = 'inbound'
       AND candidate.provider_event_key = p_provider_inbound_id;
    IF FOUND THEN
        IF stored.id <> p_id OR stored.request_hash <> p_request_hash OR stored.resource_id <> p_id THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'provider inbound replay conflict';
        END IF;
        RETURN QUERY SELECT 'replay'::text, p_id;
        RETURN;
    END IF;
    INSERT INTO messaging.inbound_messages (
        deployment_id, tenant_id, id, provider_id, provider_inbound_id,
        short_code, source_token, encrypted_source_ref, encrypted_body_ref,
        action, received_at
    ) VALUES (
        context_deployment, p_tenant_id, p_id, p_provider_id, p_provider_inbound_id,
        p_short_code, p_source_token, p_encrypted_source_ref, p_encrypted_body_ref,
        p_action, p_received_at
    );
    action_value := CASE WHEN p_action = 'ret' THEN 'consent_revoke' ELSE 'forward' END;
    keyword_value := CASE WHEN p_action = 'ret' THEN 'RET' ELSE 'OTHER' END;
    domain_payload := pg_catalog.convert_to(pg_catalog.jsonb_build_object(
        'event_id', p_inbound_outbox_id, 'event_type', 'inbound.received', 'schema_version', 1,
        'deployment_id', context_deployment, 'tenant_id', p_tenant_id,
        'aggregate_id', p_id, 'correlation_id', context_request,
        'causation_id', p_id, 'occurred_at', p_received_at, 'traceparent', NULL,
        'payload', pg_catalog.jsonb_build_object(
            'inbound_id', p_id, 'short_code_id', p_short_code_id,
            'msisdn_token', pg_catalog.encode(p_source_token, 'hex'),
            'keyword', keyword_value, 'action', action_value,
            'body_object_ref', p_encrypted_body_ref, 'received_at', p_received_at
        )
    )::text, 'UTF8');
    INSERT INTO messaging.outbox (
        deployment_id, tenant_id, id, aggregate_type, aggregate_id,
        topic, partition_key, payload
    ) VALUES (
        context_deployment, p_tenant_id, p_inbound_outbox_id, 'inbound', p_id,
        'inbound.received.v1', p_tenant_id::text || ':' || p_id::text, domain_payload
    );
    PERFORM messaging.schedule_customer_webhooks_v1(
        p_tenant_id, p_id, 'inbound.received', p_id, p_received_at,
        pg_catalog.jsonb_build_object(
            'short_code_id', p_short_code_id,
            'msisdn_token', pg_catalog.encode(p_source_token, 'hex'),
            'keyword', keyword_value, 'action', action_value
        )
    );
    INSERT INTO messaging.provider_ingest_receipts (
        deployment_id, tenant_id, id, provider_id, callback_kind,
        provider_event_key, request_hash, outcome, resource_id, received_at
    ) VALUES (
        context_deployment, p_tenant_id, p_id, p_provider_id, 'inbound',
        p_provider_inbound_id, p_request_hash, 'applied', p_id, p_received_at
    );
    RETURN QUERY SELECT 'applied'::text, p_id;
END;
$function$;

RESET ROLE;

-- Cross-owner ledger finalization uses the existing constrained NOLOGIN
-- app_authz_definer. No finance object, policy, ACL, or schema definition is changed.
GRANT USAGE ON SCHEMA messaging TO app_authz_definer;
GRANT SELECT (deployment_id, tenant_id, message_id, hold_id)
    ON messaging.message_wallet_holds TO app_authz_definer;
GRANT EXECUTE ON FUNCTION messaging.apply_provider_delivery_core_v1(
    uuid,uuid,text,text,text,text,text,text,timestamptz,timestamptz,text,bytea,uuid
) TO app_authz_definer;
GRANT CREATE ON SCHEMA messaging TO app_authz_definer;
SET LOCAL ROLE app_authz_definer;

CREATE FUNCTION messaging.apply_provider_delivery_v1(
    p_tenant_id uuid,
    p_event_id uuid,
    p_provider_event_id text,
    p_provider_id text,
    p_provider_message_id_raw text,
    p_provider_message_id_normalized text,
    p_provider_message_token text,
    p_canonical_status text,
    p_provider_occurred_at timestamptz,
    p_received_at timestamptz,
    p_evidence_ref text,
    p_request_hash bytea,
    p_delivery_outbox_id uuid
)
RETURNS TABLE (outcome text, resource_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_actor uuid := private.current_actor_id();
    applied record;
    bound_hold uuid;
BEGIN
    IF context_deployment IS NULL OR context_actor IS NULL OR private.current_request_id() IS NULL
       OR p_tenant_id IS DISTINCT FROM private.current_tenant_id()
       OR NOT (pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE')
               OR pg_catalog.pg_has_role(session_user, 'svc_dlr', 'USAGE')) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid provider delivery context';
    END IF;
    SELECT * INTO applied FROM messaging.apply_provider_delivery_core_v1(
        p_tenant_id, p_event_id, p_provider_event_id, p_provider_id,
        p_provider_message_id_raw, p_provider_message_id_normalized,
        p_provider_message_token, p_canonical_status, p_provider_occurred_at,
        p_received_at, p_evidence_ref, p_request_hash, p_delivery_outbox_id
    );
    IF applied.outcome = 'applied' THEN
        SELECT binding.hold_id INTO bound_hold
          FROM messaging.message_wallet_holds AS binding
         WHERE binding.deployment_id = context_deployment AND binding.tenant_id = p_tenant_id
           AND binding.message_id = applied.message_id;
        IF NOT FOUND OR NOT EXISTS (
            SELECT 1 FROM billing.wallet_holds AS hold
             WHERE hold.deployment_id = context_deployment AND hold.tenant_id = p_tenant_id
               AND hold.id = bound_hold
        ) THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'message funding evidence missing';
        END IF;
        IF p_canonical_status = 'DELIVERED' THEN
            PERFORM * FROM billing.wallet_capture(
                p_tenant_id, bound_hold, 'delivery:' || p_event_id::text || ':capture',
                applied.message_id::text, context_actor, 'message_delivered', statement_timestamp()
            );
        ELSE
            PERFORM * FROM billing.wallet_close_hold(
                p_tenant_id, bound_hold, 'released', context_actor,
                'message_delivery_failed', statement_timestamp()
            );
        END IF;
    END IF;
    RETURN QUERY SELECT applied.outcome::text, applied.resource_id::uuid;
END;
$function$;

RESET ROLE;
REVOKE CREATE ON SCHEMA messaging FROM app_authz_definer;

SET LOCAL ROLE owner_messaging;

CREATE FUNCTION messaging.claim_webhook_delivery_v1(
    p_tenant_id uuid,
    p_broker_event_id uuid,
    p_webhook_event_id uuid,
    p_endpoint_id uuid,
    p_customer_event_type text,
    p_payload_ref text,
    p_request_hash bytea
)
RETURNS TABLE (
    found boolean, delivery_id uuid, endpoint_id uuid, webhook_event_id uuid,
    customer_event_type text, resource_id uuid, endpoint_url text, secret_ref text,
    payload bytea, site_id uuid, deployment_epoch bigint,
    attempt_number integer, first_attempt_at timestamptz
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
    context_actor uuid := private.current_actor_id();
    context_request uuid := private.current_request_id();
    requested_delivery uuid;
    target messaging.webhook_deliveries%ROWTYPE;
    endpoint messaging.webhook_endpoints%ROWTYPE;
    replay messaging.webhook_delivery_events%ROWTYPE;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR context_actor IS NULL OR context_request IS NULL
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE')
       OR p_broker_event_id IS NULL OR p_webhook_event_id IS NULL OR p_endpoint_id IS NULL
       OR p_customer_event_type IS NULL OR octet_length(p_request_hash) <> 32
       OR p_payload_ref !~ '^db://webhook-deliveries/[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid webhook claim context';
    END IF;
    requested_delivery := pg_catalog.substring(
        p_payload_ref, '^db://webhook-deliveries/(.*)$'
    )::uuid;
    SELECT candidate.* INTO target
      FROM messaging.webhook_deliveries AS candidate
     WHERE candidate.deployment_id = context_deployment AND candidate.tenant_id = p_tenant_id
       AND candidate.id = requested_delivery
     FOR UPDATE OF candidate;
    IF NOT FOUND OR target.endpoint_id <> p_endpoint_id
       OR target.webhook_event_id <> p_webhook_event_id
       OR target.customer_event_type <> p_customer_event_type THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'webhook claim identity conflict';
    END IF;
    INSERT INTO messaging.webhook_delivery_events (
        deployment_id, tenant_id, event_id, delivery_id, request_hash
    ) VALUES (
        context_deployment, p_tenant_id, p_broker_event_id, requested_delivery, p_request_hash
    ) ON CONFLICT (deployment_id, event_id) DO NOTHING;
    IF NOT FOUND THEN
        SELECT candidate.* INTO STRICT replay
          FROM messaging.webhook_delivery_events AS candidate
         WHERE candidate.deployment_id = context_deployment AND candidate.event_id = p_broker_event_id;
        IF replay.tenant_id <> p_tenant_id OR replay.delivery_id <> requested_delivery
           OR replay.request_hash <> p_request_hash THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'webhook event replay conflict';
        END IF;
    END IF;
    IF target.state IN ('succeeded','dlq','endpoint_disabled') THEN
        RETURN QUERY SELECT false, NULL::uuid, NULL::uuid, NULL::uuid, NULL::text,
            NULL::uuid, NULL::text, NULL::text, NULL::bytea, NULL::uuid,
            NULL::bigint, NULL::integer, NULL::timestamptz;
        RETURN;
    END IF;
    SELECT candidate.* INTO STRICT endpoint
      FROM messaging.webhook_endpoints AS candidate
     WHERE candidate.deployment_id = context_deployment AND candidate.tenant_id = p_tenant_id
       AND candidate.id = target.endpoint_id
     FOR UPDATE OF candidate;
    IF endpoint.status = 'disabled' THEN
        UPDATE messaging.webhook_deliveries AS candidate
           SET state = 'endpoint_disabled', lease_request_id = NULL, leased_until = NULL,
               completed_at = statement_timestamp(), last_error_code = 'WEBHOOK_ENDPOINT_DISABLED',
               updated_at = statement_timestamp()
         WHERE candidate.deployment_id = context_deployment AND candidate.id = target.id;
        RETURN QUERY SELECT false, NULL::uuid, NULL::uuid, NULL::uuid, NULL::text,
            NULL::uuid, NULL::text, NULL::text, NULL::bytea, NULL::uuid,
            NULL::bigint, NULL::integer, NULL::timestamptz;
        RETURN;
    END IF;
    IF (target.state = 'pending' AND target.next_attempt_at > statement_timestamp())
       OR (target.state = 'in_flight' AND target.leased_until > statement_timestamp()) THEN
        RAISE EXCEPTION USING ERRCODE = '55P03', MESSAGE = 'webhook delivery lease unavailable';
    END IF;
    IF target.attempt_count >= 1000 THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'webhook attempt ceiling requires settlement';
    END IF;
    UPDATE messaging.webhook_deliveries AS candidate
       SET state = 'in_flight', attempt_count = target.attempt_count + 1,
           lease_request_id = context_request,
           leased_until = statement_timestamp() + interval '60 seconds',
           updated_at = statement_timestamp()
     WHERE candidate.deployment_id = context_deployment AND candidate.id = target.id;
    RETURN QUERY SELECT true, target.id, target.endpoint_id, target.webhook_event_id,
        target.customer_event_type, target.resource_id, endpoint.endpoint_url,
        endpoint.secret_ref, target.payload, target.site_id, target.deployment_epoch,
        target.attempt_count + 1, target.first_attempt_at;
END;
$function$;

CREATE FUNCTION messaging.settle_webhook_delivery_v1(
    p_tenant_id uuid,
    p_delivery_id uuid,
    p_endpoint_id uuid,
    p_webhook_event_id uuid,
    p_attempt_number integer,
    p_action text,
    p_http_status integer,
    p_response_hash bytea,
    p_error_code text,
    p_finished_at timestamptz,
    p_next_attempt_at timestamptz,
    p_retry_event_id text,
    p_retry_outbox_id text,
    p_terminal_ids text
)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
    context_actor uuid := private.current_actor_id();
    context_request uuid := private.current_request_id();
    target messaging.webhook_deliveries%ROWTYPE;
    retry_event uuid;
    retry_outbox uuid;
    dead_letter uuid;
    audit_event uuid;
    pending_payload bytea;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR context_actor IS NULL OR context_request IS NULL
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE')
       OR p_delivery_id IS NULL OR p_endpoint_id IS NULL OR p_webhook_event_id IS NULL
       OR p_attempt_number NOT BETWEEN 1 AND 1000
       OR p_action <> ALL (ARRAY['success','retry','disable_endpoint','dlq']::text[])
       OR (p_http_status IS NOT NULL AND p_http_status NOT BETWEEN 100 AND 599)
       OR octet_length(p_response_hash) <> 32 OR p_finished_at IS NULL
       OR (p_error_code IS NOT NULL AND p_error_code !~ '^[A-Z][A-Z0-9_]{2,127}$') THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid webhook settlement';
    END IF;
    BEGIN
        retry_event := NULLIF(p_retry_event_id, '')::uuid;
        retry_outbox := NULLIF(p_retry_outbox_id, '')::uuid;
        dead_letter := NULLIF(pg_catalog.split_part(COALESCE(p_terminal_ids, ''), ':', 1), '')::uuid;
        audit_event := NULLIF(pg_catalog.split_part(COALESCE(p_terminal_ids, ''), ':', 2), '')::uuid;
    EXCEPTION WHEN invalid_text_representation THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid webhook settlement identity';
    END;
    IF (p_action = 'success' AND (p_next_attempt_at IS NOT NULL OR retry_event IS NOT NULL OR retry_outbox IS NOT NULL OR dead_letter IS NOT NULL OR audit_event IS NOT NULL))
       OR (p_action = 'retry' AND (p_next_attempt_at IS NULL OR retry_event IS NULL OR retry_outbox IS NULL OR retry_event <> retry_outbox OR dead_letter IS NOT NULL OR audit_event IS NOT NULL))
       OR (p_action = 'disable_endpoint' AND (p_next_attempt_at IS NOT NULL OR retry_event IS NOT NULL OR retry_outbox IS NOT NULL OR dead_letter IS NOT NULL OR audit_event IS NULL))
       OR (p_action = 'dlq' AND (p_next_attempt_at IS NOT NULL OR retry_event IS NOT NULL OR retry_outbox IS NOT NULL OR dead_letter IS NULL OR audit_event IS NULL)) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid webhook settlement shape';
    END IF;
    SELECT candidate.* INTO target
      FROM messaging.webhook_deliveries AS candidate
     WHERE candidate.deployment_id = context_deployment AND candidate.tenant_id = p_tenant_id
       AND candidate.id = p_delivery_id
     FOR UPDATE OF candidate;
    IF NOT FOUND OR target.endpoint_id <> p_endpoint_id
       OR target.webhook_event_id <> p_webhook_event_id
       OR target.state <> 'in_flight' OR target.attempt_count <> p_attempt_number
       OR target.lease_request_id <> context_request THEN
        RETURN false;
    END IF;
    INSERT INTO messaging.webhook_delivery_attempts (
        deployment_id, tenant_id, delivery_id, attempt_number, action,
        http_status, response_hash, error_code, finished_at
    ) VALUES (
        context_deployment, p_tenant_id, target.id, p_attempt_number, p_action,
        p_http_status, p_response_hash, p_error_code, p_finished_at
    );
    IF p_action = 'success' THEN
        UPDATE messaging.webhook_deliveries AS candidate
           SET state = 'succeeded', lease_request_id = NULL, leased_until = NULL,
               completed_at = p_finished_at, last_error_code = NULL, updated_at = p_finished_at
         WHERE candidate.deployment_id = context_deployment AND candidate.id = target.id;
    ELSIF p_action = 'retry' THEN
        IF p_next_attempt_at <= p_finished_at
           OR p_next_attempt_at > target.first_attempt_at + interval '72 hours' THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid webhook retry time';
        END IF;
        UPDATE messaging.webhook_deliveries AS candidate
           SET state = 'pending', lease_request_id = NULL, leased_until = NULL,
               next_attempt_at = p_next_attempt_at, last_error_code = p_error_code,
               updated_at = p_finished_at
         WHERE candidate.deployment_id = context_deployment AND candidate.id = target.id;
        pending_payload := pg_catalog.convert_to(pg_catalog.jsonb_build_object(
            'event_id', retry_event, 'event_type', 'webhook.pending', 'schema_version', 1,
            'deployment_id', context_deployment, 'tenant_id', p_tenant_id,
            'aggregate_id', target.endpoint_id, 'correlation_id', context_request,
            'causation_id', target.webhook_event_id, 'occurred_at', p_finished_at,
            'traceparent', NULL, 'payload', pg_catalog.jsonb_build_object(
                'webhook_event_id', target.webhook_event_id, 'endpoint_id', target.endpoint_id,
                'customer_event_type', target.customer_event_type,
                'payload_ref', 'db://webhook-deliveries/' || target.id::text,
                'due_at', p_next_attempt_at
            )
        )::text, 'UTF8');
        INSERT INTO messaging.outbox (
            deployment_id, tenant_id, id, aggregate_type, aggregate_id,
            topic, partition_key, payload, available_at
        ) VALUES (
            context_deployment, p_tenant_id, retry_outbox, 'webhook', target.endpoint_id,
            'webhooks.pending.v1', p_tenant_id::text || ':' || target.endpoint_id::text,
            pending_payload, p_next_attempt_at
        );
    ELSIF p_action = 'disable_endpoint' THEN
        UPDATE messaging.webhook_endpoints AS endpoint
           SET status = 'disabled', disabled_at = p_finished_at, updated_at = p_finished_at
         WHERE endpoint.deployment_id = context_deployment AND endpoint.tenant_id = p_tenant_id
           AND endpoint.id = target.endpoint_id AND endpoint.status = 'verified';
        UPDATE messaging.webhook_deliveries AS candidate
           SET state = 'endpoint_disabled', lease_request_id = NULL, leased_until = NULL,
               completed_at = p_finished_at, last_error_code = p_error_code,
               updated_at = p_finished_at
         WHERE candidate.deployment_id = context_deployment AND candidate.id = target.id;
        INSERT INTO messaging.webhook_delivery_audit (
            deployment_id, tenant_id, id, delivery_id, action,
            payload_hash, reason_code, occurred_at
        ) VALUES (
            context_deployment, p_tenant_id, audit_event, target.id, 'endpoint_disabled',
            target.payload_hash, 'endpoint_gone', p_finished_at
        );
    ELSE
        INSERT INTO messaging.dead_letters (
            deployment_id, tenant_id, id, consumer, event_id, event_type,
            schema_version, failure_class, attempt_count, stack_fingerprint,
            original_event, first_failed_at, last_failed_at
        ) VALUES (
            context_deployment, p_tenant_id, dead_letter, 'pipeline.webhook.v1',
            target.webhook_event_id, 'webhook.pending', 1,
            'WEBHOOK_RETRY_EXHAUSTED', target.attempt_count, p_response_hash,
            target.payload, target.first_attempt_at, p_finished_at
        );
        INSERT INTO messaging.webhook_delivery_audit (
            deployment_id, tenant_id, id, delivery_id, action,
            payload_hash, reason_code, occurred_at
        ) VALUES (
            context_deployment, p_tenant_id, audit_event, target.id, 'dead_lettered',
            target.payload_hash, 'retry_window_ended', p_finished_at
        );
        UPDATE messaging.webhook_deliveries AS candidate
           SET state = 'dlq', lease_request_id = NULL, leased_until = NULL,
               completed_at = p_finished_at, last_error_code = p_error_code,
               updated_at = p_finished_at
         WHERE candidate.deployment_id = context_deployment AND candidate.id = target.id;
    END IF;
    RETURN true;
END;
$function$;

CREATE FUNCTION messaging.smpp_claim_delivery_v2(
    p_tenant_id uuid,
    p_credential_id uuid,
    p_connection_id uuid,
    p_sequence_number integer
)
RETURNS TABLE (
    found boolean, delivery_kind text, event_id uuid, message_id uuid,
    service_address text, canonical_status text, provider_occurred_at timestamptz,
    encrypted_source_ref text, encrypted_body_ref text, inbound_action text,
    sequence_number integer, attempt_count integer
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    dlr record;
    candidate record;
BEGIN
    IF p_tenant_id IS DISTINCT FROM private.current_tenant_id()
       OR p_sequence_number NOT BETWEEN 1 AND 2147483647
       OR NOT iam.smpp_bind_is_live(
            p_tenant_id, private.current_actor_id(), p_credential_id, p_connection_id, true
       ) THEN
        RETURN QUERY SELECT false, NULL::text, NULL::uuid, NULL::uuid, NULL::text,
            NULL::text, NULL::timestamptz, NULL::text, NULL::text, NULL::text,
            NULL::integer, NULL::integer;
        RETURN;
    END IF;
    SELECT * INTO dlr FROM messaging.smpp_claim_delivery(
        p_tenant_id, p_credential_id, p_connection_id, p_sequence_number
    );
    IF dlr.found THEN
        RETURN QUERY SELECT true, 'dlr'::text, dlr.event_id, dlr.message_id,
            dlr.source_address, dlr.canonical_status, dlr.provider_occurred_at,
            NULL::text, NULL::text, NULL::text, dlr.sequence_number, dlr.attempt_count;
        RETURN;
    END IF;

    INSERT INTO messaging.smpp_inbound_delivery_state (
        deployment_id, tenant_id, inbound_id, credential_id
    )
    SELECT inbound.deployment_id, inbound.tenant_id, inbound.id, p_credential_id
      FROM messaging.inbound_messages AS inbound
     WHERE inbound.deployment_id = context_deployment AND inbound.tenant_id = p_tenant_id
       AND EXISTS (
            SELECT 1 FROM messaging.smpp_submissions AS submission
             WHERE submission.deployment_id = inbound.deployment_id
               AND submission.tenant_id = inbound.tenant_id
               AND submission.credential_id = p_credential_id
               AND submission.source_address = inbound.short_code
       )
    ON CONFLICT (deployment_id, inbound_id, credential_id) DO NOTHING;

    UPDATE messaging.smpp_inbound_delivery_state AS delivery
       SET state = 'dead', connection_id = NULL, sequence_number = NULL,
           leased_until = NULL, updated_at = statement_timestamp()
     WHERE delivery.deployment_id = context_deployment AND delivery.tenant_id = p_tenant_id
       AND delivery.credential_id = p_credential_id AND delivery.state = 'in_flight'
       AND delivery.leased_until <= statement_timestamp() AND delivery.attempt_count >= 20;

    SELECT delivery.inbound_id, inbound.short_code, inbound.encrypted_source_ref,
           inbound.encrypted_body_ref, inbound.action, inbound.received_at,
           delivery.attempt_count
      INTO candidate
      FROM messaging.smpp_inbound_delivery_state AS delivery
      JOIN messaging.inbound_messages AS inbound
        ON inbound.tenant_id = delivery.tenant_id AND inbound.id = delivery.inbound_id
     WHERE delivery.deployment_id = context_deployment AND delivery.tenant_id = p_tenant_id
       AND delivery.credential_id = p_credential_id AND delivery.attempt_count < 20
       AND ((delivery.state = 'pending' AND delivery.retry_at <= statement_timestamp())
            OR (delivery.state = 'in_flight' AND delivery.leased_until <= statement_timestamp()))
     ORDER BY delivery.retry_at, delivery.inbound_id
     LIMIT 1 FOR UPDATE OF delivery SKIP LOCKED;
    IF candidate.inbound_id IS NULL THEN
        RETURN QUERY SELECT false, NULL::text, NULL::uuid, NULL::uuid, NULL::text,
            NULL::text, NULL::timestamptz, NULL::text, NULL::text, NULL::text,
            NULL::integer, NULL::integer;
        RETURN;
    END IF;
    UPDATE messaging.smpp_inbound_delivery_state AS delivery
       SET state = 'in_flight', connection_id = p_connection_id,
           sequence_number = p_sequence_number, attempt_count = delivery.attempt_count + 1,
           leased_until = statement_timestamp() + interval '60 seconds',
           updated_at = statement_timestamp()
     WHERE delivery.deployment_id = context_deployment
       AND delivery.inbound_id = candidate.inbound_id
       AND delivery.credential_id = p_credential_id;
    RETURN QUERY SELECT true, 'mo'::text, candidate.inbound_id, NULL::uuid,
        candidate.short_code, NULL::text, candidate.received_at,
        candidate.encrypted_source_ref, candidate.encrypted_body_ref,
        candidate.action, p_sequence_number, candidate.attempt_count + 1;
END;
$function$;

CREATE FUNCTION messaging.smpp_settle_delivery_v2(
    p_tenant_id uuid,
    p_credential_id uuid,
    p_connection_id uuid,
    p_delivery_kind text,
    p_event_id uuid,
    p_sequence_number integer,
    p_acknowledged boolean
)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    changed integer;
BEGIN
    IF p_delivery_kind = 'dlr' THEN
        RETURN messaging.smpp_settle_delivery(
            p_tenant_id, p_credential_id, p_connection_id,
            p_event_id, p_sequence_number, p_acknowledged
        );
    END IF;
    IF p_delivery_kind <> 'mo' OR p_tenant_id IS DISTINCT FROM private.current_tenant_id()
       OR p_sequence_number NOT BETWEEN 1 AND 2147483647
       OR NOT iam.smpp_bind_is_live(
            p_tenant_id, private.current_actor_id(), p_credential_id,
            p_connection_id, true
       ) THEN
        RETURN false;
    END IF;
    IF p_acknowledged THEN
        UPDATE messaging.smpp_inbound_delivery_state AS delivery
           SET state = 'delivered', connection_id = NULL, sequence_number = NULL,
               leased_until = NULL, delivered_at = statement_timestamp(),
               updated_at = statement_timestamp()
         WHERE delivery.deployment_id = context_deployment AND delivery.tenant_id = p_tenant_id
           AND delivery.inbound_id = p_event_id AND delivery.credential_id = p_credential_id
           AND delivery.state = 'in_flight' AND delivery.connection_id = p_connection_id
           AND delivery.sequence_number = p_sequence_number;
    ELSE
        UPDATE messaging.smpp_inbound_delivery_state AS delivery
           SET state = CASE WHEN delivery.attempt_count >= 20 THEN 'dead' ELSE 'pending' END,
               connection_id = NULL, sequence_number = NULL, leased_until = NULL,
               retry_at = statement_timestamp() + LEAST(
                    interval '1 hour', interval '5 seconds' * pg_catalog.power(
                        2::double precision, LEAST(delivery.attempt_count, 10)
                    )
               ), updated_at = statement_timestamp()
         WHERE delivery.deployment_id = context_deployment AND delivery.tenant_id = p_tenant_id
           AND delivery.inbound_id = p_event_id AND delivery.credential_id = p_credential_id
           AND delivery.state = 'in_flight' AND delivery.connection_id = p_connection_id
           AND delivery.sequence_number = p_sequence_number;
    END IF;
    GET DIAGNOSTICS changed = ROW_COUNT;
    RETURN changed = 1;
END;
$function$;

RESET ROLE;

REVOKE REFERENCES ON TABLE platform.tenants FROM owner_messaging;
REVOKE USAGE ON SCHEMA platform FROM owner_messaging;

REVOKE ALL ON TABLE messaging.message_wallet_holds,
    messaging.provider_ingest_receipts, messaging.webhook_endpoints,
    messaging.webhook_deliveries, messaging.webhook_delivery_events,
    messaging.webhook_delivery_attempts, messaging.webhook_delivery_audit,
    messaging.smpp_inbound_delivery_state
    FROM PUBLIC, anon, authenticated, service_role, svc_control_api,
         svc_ingest, svc_compliance, svc_billing, svc_routing, svc_dlr,
         svc_archive, svc_audit_writer;

REVOKE ALL ON FUNCTION messaging.reject_phase3_append_only_mutation(),
    messaging.capture_message_wallet_hold_v1(),
    messaging.schedule_customer_webhooks_v1(uuid,uuid,text,uuid,timestamptz,jsonb),
    messaging.apply_provider_delivery_core_v1(
        uuid,uuid,text,text,text,text,text,text,timestamptz,timestamptz,text,bytea,uuid
    ),
    messaging.apply_provider_delivery_v1(
        uuid,uuid,text,text,text,text,text,text,timestamptz,timestamptz,text,bytea,uuid
    ),
    messaging.apply_provider_inbound_v1(
        uuid,uuid,text,text,text,uuid,bytea,text,text,text,timestamptz,bytea,uuid
    ),
    messaging.claim_webhook_delivery_v1(uuid,uuid,uuid,uuid,text,text,bytea),
    messaging.settle_webhook_delivery_v1(
        uuid,uuid,uuid,uuid,integer,text,integer,bytea,text,timestamptz,
        timestamptz,text,text,text
    ),
    messaging.smpp_claim_delivery_v2(uuid,uuid,uuid,integer),
    messaging.smpp_settle_delivery_v2(uuid,uuid,uuid,text,uuid,integer,boolean)
    FROM PUBLIC, anon, authenticated, service_role, svc_control_api,
         svc_ingest, svc_compliance, svc_billing, svc_routing, svc_dlr,
         svc_archive, svc_audit_writer;

GRANT EXECUTE ON FUNCTION messaging.apply_provider_delivery_v1(
        uuid,uuid,text,text,text,text,text,text,timestamptz,timestamptz,text,bytea,uuid
    ),
    messaging.apply_provider_inbound_v1(
        uuid,uuid,text,text,text,uuid,bytea,text,text,text,timestamptz,bytea,uuid
    ) TO svc_routing, svc_dlr;
GRANT EXECUTE ON FUNCTION messaging.claim_webhook_delivery_v1(
        uuid,uuid,uuid,uuid,text,text,bytea
    ),
    messaging.settle_webhook_delivery_v1(
        uuid,uuid,uuid,uuid,integer,text,integer,bytea,text,timestamptz,
        timestamptz,text,text,text
    ) TO svc_routing;
GRANT EXECUTE ON FUNCTION messaging.smpp_claim_delivery_v2(uuid,uuid,uuid,integer),
    messaging.smpp_settle_delivery_v2(uuid,uuid,uuid,text,uuid,integer,boolean)
    TO svc_ingest;

COMMIT;
