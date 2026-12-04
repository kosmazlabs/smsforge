BEGIN;

GRANT USAGE ON SCHEMA platform TO owner_messaging;
GRANT REFERENCES ON TABLE platform.tenants TO owner_messaging;

SET LOCAL ROLE owner_messaging;

CREATE TABLE messaging.delivery_receipts (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    event_id uuid NOT NULL,
    provider_id text NOT NULL,
    provider_message_id_raw text NOT NULL,
    provider_message_id_normalized text NOT NULL,
    message_id uuid NOT NULL,
    attempt_id uuid NOT NULL,
    canonical_status text NOT NULL,
    provider_occurred_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL,
    evidence_ref text NOT NULL,
    applied boolean NOT NULL DEFAULT false,
    stale_reason text,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (deployment_id, event_id),
    CONSTRAINT delivery_receipt_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT delivery_receipt_message_same_tenant_fk FOREIGN KEY (deployment_id, tenant_id, message_id)
        REFERENCES messaging.messages (deployment_id, tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT delivery_receipt_attempt_same_tenant_fk FOREIGN KEY (deployment_id, tenant_id, attempt_id)
        REFERENCES messaging.submit_attempts (deployment_id, tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT delivery_receipt_tenant_event_uidx UNIQUE (tenant_id, event_id),
    CONSTRAINT delivery_receipt_provider_format CHECK (provider_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
    CONSTRAINT delivery_receipt_raw_id CHECK (
        octet_length(provider_message_id_raw) BETWEEN 1 AND 128
        AND provider_message_id_raw !~ '[[:space:][:cntrl:]]'
    ),
    CONSTRAINT delivery_receipt_normalized_id CHECK (provider_message_id_normalized ~ '^[0-9]{1,128}$'),
    CONSTRAINT delivery_receipt_status CHECK (canonical_status IN (
        'DELIVERED', 'UNDELIVERED', 'EXPIRED', 'REJECTED_BY_PROVIDER'
    )),
    CONSTRAINT delivery_receipt_times CHECK (received_at >= provider_occurred_at - interval '24 hours'),
    CONSTRAINT delivery_receipt_evidence_ref CHECK (
        octet_length(evidence_ref) BETWEEN 9 AND 512
        AND evidence_ref ~ '^(evidence|vault|enc)://[A-Za-z0-9._:/-][A-Za-z0-9._:/-][A-Za-z0-9._:/-]+$'
    ),
    CONSTRAINT delivery_receipt_stale_shape CHECK (
        (applied AND stale_reason IS NULL)
        OR (
            NOT applied
            AND stale_reason ~ '^[a-z][a-z0-9_.-]{1,127}$'
        )
    )
);
CREATE INDEX delivery_receipts_message_idx
    ON messaging.delivery_receipts (tenant_id, message_id, provider_occurred_at, event_id);

CREATE TABLE messaging.reconciliation_cases (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    attempt_id uuid NOT NULL,
    message_id uuid NOT NULL,
    state text NOT NULL DEFAULT 'open',
    next_check_at timestamptz NOT NULL,
    check_count integer NOT NULL DEFAULT 0,
    resolution text,
    evidence_ref text,
    opened_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    resolved_at timestamptz,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT reconciliation_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT reconciliation_attempt_same_tenant_fk FOREIGN KEY (deployment_id, tenant_id, attempt_id)
        REFERENCES messaging.submit_attempts (deployment_id, tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT reconciliation_message_same_tenant_fk FOREIGN KEY (deployment_id, tenant_id, message_id)
        REFERENCES messaging.messages (deployment_id, tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT reconciliation_attempt_uidx UNIQUE (tenant_id, attempt_id),
    CONSTRAINT reconciliation_state CHECK (state IN ('open', 'checking', 'resolved', 'manual_review')),
    CONSTRAINT reconciliation_check_count CHECK (check_count BETWEEN 0 AND 100),
    CONSTRAINT reconciliation_resolution CHECK (
        resolution IS NULL OR resolution IN ('accepted', 'not_found', 'delivery_observed', 'manual')
    ),
    CONSTRAINT reconciliation_evidence CHECK (
        evidence_ref IS NULL OR (
            octet_length(evidence_ref) BETWEEN 9 AND 512
            AND evidence_ref ~ '^(evidence|vault|enc)://[A-Za-z0-9._:/-][A-Za-z0-9._:/-][A-Za-z0-9._:/-]+$'
        )
    ),
    CONSTRAINT reconciliation_resolution_shape CHECK (
        (state IN ('open', 'checking') AND resolution IS NULL AND resolved_at IS NULL)
        OR (state IN ('resolved', 'manual_review') AND resolution IS NOT NULL AND resolved_at IS NOT NULL)
    )
);
CREATE INDEX reconciliation_due_idx
    ON messaging.reconciliation_cases (deployment_id, next_check_at, id)
    WHERE state IN ('open', 'checking');

CREATE TABLE messaging.inbound_messages (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    provider_id text NOT NULL,
    provider_inbound_id text NOT NULL,
    short_code text NOT NULL,
    source_token bytea NOT NULL,
    encrypted_source_ref text NOT NULL,
    encrypted_body_ref text NOT NULL,
    action text NOT NULL,
    received_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT inbound_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT inbound_provider_event_uidx UNIQUE (provider_id, provider_inbound_id),
    CONSTRAINT inbound_provider_format CHECK (provider_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
    CONSTRAINT inbound_provider_id CHECK (
        octet_length(provider_inbound_id) BETWEEN 1 AND 128
        AND provider_inbound_id !~ '[[:space:][:cntrl:]]'
    ),
    CONSTRAINT inbound_short_code CHECK (short_code ~ '^[A-Za-z0-9]{2,20}$'),
    CONSTRAINT inbound_source_token_length CHECK (octet_length(source_token) = 32),
    CONSTRAINT inbound_encrypted_refs CHECK (
        octet_length(encrypted_source_ref) BETWEEN 9 AND 512
        AND encrypted_source_ref ~ '^(enc|vault)://[A-Za-z0-9._:/-][A-Za-z0-9._:/-][A-Za-z0-9._:/-]+$'
        AND octet_length(encrypted_body_ref) BETWEEN 9 AND 512
        AND encrypted_body_ref ~ '^(enc|vault)://[A-Za-z0-9._:/-][A-Za-z0-9._:/-][A-Za-z0-9._:/-]+$'
    ),
    CONSTRAINT inbound_action CHECK (action IN ('message', 'ret'))
);
CREATE INDEX inbound_messages_tenant_received_idx
    ON messaging.inbound_messages (tenant_id, received_at DESC, id);

ALTER TABLE messaging.delivery_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.delivery_receipts FORCE ROW LEVEL SECURITY;
ALTER TABLE messaging.reconciliation_cases ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.reconciliation_cases FORCE ROW LEVEL SECURITY;
ALTER TABLE messaging.inbound_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.inbound_messages FORCE ROW LEVEL SECURITY;

CREATE POLICY delivery_receipts_owner_context ON messaging.delivery_receipts FOR ALL TO owner_messaging
USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY reconciliation_owner_context ON messaging.reconciliation_cases FOR ALL TO owner_messaging
USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY inbound_owner_context ON messaging.inbound_messages FOR ALL TO owner_messaging
USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY delivery_receipts_dlr_select ON messaging.delivery_receipts FOR SELECT TO svc_dlr, svc_archive
USING (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY reconciliation_routing_select ON messaging.reconciliation_cases FOR SELECT TO svc_routing, svc_archive
USING (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY inbound_dlr_select ON messaging.inbound_messages FOR SELECT TO svc_dlr, svc_compliance, svc_archive
USING (messaging.context_matches(deployment_id, tenant_id));

CREATE FUNCTION messaging.transition_message(
    p_tenant_id uuid,
    p_message_id uuid,
    p_expected_state text,
    p_next_state text,
    p_reason_code text,
    p_event_id uuid,
    p_provider_occurred_at timestamptz,
    p_metadata jsonb,
    p_outbox_id uuid,
    p_outbox_topic text,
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
    current_state text;
    current_class text;
    current_version bigint;
    current_epoch bigint;
    next_epoch bigint;
    next_route_id text;
    next_provider_id text;
    last_provider_time timestamptz;
    terminal_time timestamptz;
    required_role text;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid messaging context';
    END IF;
    IF p_metadata IS NULL OR pg_catalog.jsonb_typeof(p_metadata) <> 'object'
       OR pg_catalog.pg_column_size(p_metadata) > 16384 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid transition metadata';
    END IF;

    required_role := CASE
        WHEN p_next_state IN ('VALIDATED', 'INVALID', 'CLEARED', 'BLOCKED', 'CANCELLED', 'REVOKED') THEN 'svc_compliance'
        WHEN p_next_state IN ('FUNDED', 'INSUFFICIENT_BALANCE') THEN 'svc_billing'
        WHEN p_next_state IN ('DELIVERED', 'UNDELIVERED', 'EXPIRED', 'REJECTED_BY_PROVIDER', 'DLR_TIMEOUT') THEN 'svc_dlr'
        ELSE 'svc_routing'
    END;
    IF NOT pg_catalog.pg_has_role(session_user, required_role, 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'messaging transition role is not authorized';
    END IF;

    SELECT message.state, message.message_class, message.state_version, message.deployment_epoch
      INTO current_state, current_class, current_version, current_epoch
      FROM messaging.messages AS message
     WHERE message.deployment_id = context_deployment
       AND message.tenant_id = p_tenant_id
       AND message.id = p_message_id
     FOR UPDATE OF message;
    IF NOT FOUND OR current_state <> p_expected_state THEN
        RETURN false;
    END IF;

    SELECT pg_catalog.max(history.provider_occurred_at)
      INTO last_provider_time
      FROM messaging.message_status_history AS history
     WHERE history.deployment_id = context_deployment
       AND history.tenant_id = p_tenant_id
       AND history.message_id = p_message_id;
    IF p_provider_occurred_at IS NOT NULL
       AND last_provider_time IS NOT NULL
       AND p_provider_occurred_at < last_provider_time THEN
        RETURN false;
    END IF;
    IF NOT (
        (current_state = 'ACCEPTED' AND p_next_state IN ('VALIDATED', 'INVALID'))
        OR (current_state = 'VALIDATED' AND p_next_state IN ('CLEARED', 'BLOCKED'))
        OR (current_state = 'CLEARED' AND p_next_state IN ('QUOTED', 'NO_ROUTE'))
        OR (current_state = 'QUOTED' AND p_next_state IN ('FUNDED', 'INSUFFICIENT_BALANCE'))
        OR (current_state = 'FUNDED' AND p_next_state IN ('DISPATCH_READY', 'CANCELLED', 'REVOKED'))
        OR (current_state = 'DISPATCH_READY' AND p_next_state IN ('SUBMITTING', 'CANCELLED', 'REVOKED'))
        OR (current_state = 'SUBMITTING' AND p_next_state IN ('ACCEPTED_BY_PROVIDER', 'RETRY_PENDING', 'FAILED'))
        OR (current_state = 'RETRY_PENDING' AND p_next_state IN ('SUBMITTING', 'FAILED', 'CANCELLED', 'REVOKED'))
        OR (current_state = 'ACCEPTED_BY_PROVIDER' AND p_next_state IN (
            'DELIVERED', 'UNDELIVERED', 'EXPIRED', 'REJECTED_BY_PROVIDER', 'DLR_TIMEOUT'
        ))
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'invalid message state transition';
    END IF;

    next_epoch := current_epoch;
    IF p_next_state = 'DISPATCH_READY' THEN
        IF pg_catalog.jsonb_typeof(p_metadata -> 'deployment_epoch') IS DISTINCT FROM 'number'
           OR (p_metadata ->> 'deployment_epoch') !~ '^[1-9][0-9]{0,18}$' THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'valid deployment epoch is required';
        END IF;
        BEGIN
            next_epoch := (p_metadata ->> 'deployment_epoch')::bigint;
        EXCEPTION
            WHEN numeric_value_out_of_range OR invalid_text_representation THEN
                RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'valid deployment epoch is required';
        END;
        IF next_epoch < 1 THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'valid deployment epoch is required';
        END IF;
        IF pg_catalog.jsonb_typeof(p_metadata -> 'route_id') IS DISTINCT FROM 'string'
           OR pg_catalog.jsonb_typeof(p_metadata -> 'provider_id') IS DISTINCT FROM 'string' THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'valid dispatch route is required';
        END IF;
        next_route_id := p_metadata ->> 'route_id';
        next_provider_id := p_metadata ->> 'provider_id';
        IF next_route_id !~ '^[A-Za-z0-9._:-]{1,128}$'
           OR next_provider_id !~ '^[A-Za-z0-9._:-]{1,128}$' THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'valid dispatch route is required';
        END IF;
        IF p_outbox_id IS NULL OR p_outbox_topic IS DISTINCT FROM (CASE
            WHEN current_class = 'otp' THEN 'messages.priority.otp.v1'
            ELSE 'messages.dispatch.v1'
        END) THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'dispatch transition requires atomic outbox event';
        END IF;
    ELSIF p_outbox_topic IN ('messages.dispatch.v1', 'messages.priority.otp.v1') THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'dispatch event requires dispatch-ready transition';
    END IF;

    terminal_time := CASE WHEN p_next_state IN (
        'INVALID', 'BLOCKED', 'NO_ROUTE', 'INSUFFICIENT_BALANCE', 'CANCELLED',
        'REVOKED', 'FAILED', 'DELIVERED', 'UNDELIVERED', 'EXPIRED',
        'REJECTED_BY_PROVIDER', 'DLR_TIMEOUT'
    ) THEN statement_timestamp() ELSE NULL END;

    PERFORM pg_catalog.set_config('app.messaging_transition', 'on', true);
    UPDATE messaging.messages
       SET state = p_next_state,
           state_version = current_version + 1,
           deployment_epoch = next_epoch,
           route_id = CASE WHEN p_next_state = 'DISPATCH_READY' THEN next_route_id ELSE route_id END,
           provider_id = CASE WHEN p_next_state = 'DISPATCH_READY' THEN next_provider_id ELSE provider_id END,
           terminal_at = terminal_time,
           updated_at = statement_timestamp()
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id AND id = p_message_id;
    PERFORM pg_catalog.set_config('app.messaging_transition', '', true);

    INSERT INTO messaging.message_status_history (
        deployment_id, tenant_id, message_id, from_state, to_state,
        state_version, reason_code, event_id, provider_occurred_at, metadata
    ) VALUES (
        context_deployment, p_tenant_id, p_message_id, current_state, p_next_state,
        current_version + 1, p_reason_code, p_event_id, p_provider_occurred_at, p_metadata
    );

    IF p_outbox_id IS NOT NULL THEN
        INSERT INTO messaging.outbox (
            deployment_id, tenant_id, id, aggregate_type, aggregate_id,
            topic, partition_key, payload, deployment_epoch
        ) VALUES (
            context_deployment, p_tenant_id, p_outbox_id, 'message', p_message_id,
            p_outbox_topic, p_tenant_id::text || ':' || p_message_id::text, p_outbox_payload,
            CASE WHEN p_outbox_topic IN ('messages.dispatch.v1', 'messages.priority.otp.v1')
                THEN next_epoch ELSE NULL END
        );
    ELSIF p_outbox_topic IS NOT NULL OR p_outbox_payload IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'incomplete transition outbox event';
    END IF;
    RETURN true;
END;
$$;

CREATE FUNCTION messaging.begin_submit_attempt(
    p_tenant_id uuid,
    p_attempt_id uuid,
    p_message_id uuid,
    p_attempt_number integer,
    p_route_id text,
    p_provider_id text,
    p_request_hash bytea,
    p_duplicate_policy text,
    p_event_id uuid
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
    old_state text;
    old_version bigint;
    old_epoch bigint;
    old_route_id text;
    old_provider_id text;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid routing context';
    END IF;
    SELECT state, state_version, deployment_epoch, route_id, provider_id
      INTO old_state, old_version, old_epoch, old_route_id, old_provider_id
      FROM messaging.messages
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id AND id = p_message_id
       AND state IN ('DISPATCH_READY', 'RETRY_PENDING')
     FOR UPDATE;
    IF NOT FOUND OR old_epoch IS NULL
       OR old_route_id IS DISTINCT FROM p_route_id
       OR old_provider_id IS DISTINCT FROM p_provider_id
       OR EXISTS (
        SELECT 1 FROM messaging.submit_attempts
         WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id
           AND message_id = p_message_id AND in_flight
    ) THEN
        RETURN false;
    END IF;

    INSERT INTO messaging.submit_attempts (
        deployment_id, tenant_id, id, message_id, attempt_number, deployment_epoch,
        route_id, provider_id, request_hash, state, in_flight,
        duplicate_policy, submitting_at
    ) VALUES (
        context_deployment, p_tenant_id, p_attempt_id, p_message_id, p_attempt_number, old_epoch,
        p_route_id, p_provider_id, p_request_hash, 'SUBMITTING', true,
        p_duplicate_policy, statement_timestamp()
    );

    PERFORM pg_catalog.set_config('app.messaging_transition', 'on', true);
    UPDATE messaging.messages
       SET state = 'SUBMITTING', state_version = old_version + 1,
           updated_at = statement_timestamp()
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id AND id = p_message_id;
    PERFORM pg_catalog.set_config('app.messaging_transition', '', true);
    INSERT INTO messaging.message_status_history (
        deployment_id, tenant_id, message_id, from_state, to_state,
        state_version, event_id, metadata
    ) VALUES (
        context_deployment, p_tenant_id, p_message_id, old_state, 'SUBMITTING',
        old_version + 1, p_event_id,
        pg_catalog.jsonb_build_object('attempt_id', p_attempt_id, 'attempt_number', p_attempt_number)
    );
    RETURN true;
END;
$$;

CREATE FUNCTION messaging.record_submit_outcome(
    p_tenant_id uuid,
    p_attempt_id uuid,
    p_outcome text,
    p_provider_message_id_raw text,
    p_provider_message_id_normalized text,
    p_canonical_error text,
    p_responded_at timestamptz,
    p_retry_at timestamptz,
    p_reconciliation_after timestamptz,
    p_reconciliation_id uuid,
    p_event_id uuid
)
RETURNS text
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
    target_attempt messaging.submit_attempts%ROWTYPE;
    next_attempt_state text;
    next_message_state text;
    current_message_version bigint;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid routing context';
    END IF;
    SELECT * INTO target_attempt
      FROM messaging.submit_attempts
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id AND id = p_attempt_id
       AND state = 'SUBMITTING' AND in_flight
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'not_applied';
    END IF;
    SELECT state_version INTO STRICT current_message_version
      FROM messaging.messages
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id
       AND id = target_attempt.message_id AND state = 'SUBMITTING'
     FOR UPDATE;

    CASE p_outcome
        WHEN 'accepted' THEN
            IF p_provider_message_id_raw IS NULL OR p_provider_message_id_normalized !~ '^[0-9]{1,128}$' THEN
                RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'accepted submit requires normalized provider message id';
            END IF;
            next_attempt_state := 'ACCEPTED';
            next_message_state := 'ACCEPTED_BY_PROVIDER';
        WHEN 'rejected' THEN
            next_attempt_state := 'REJECTED';
            next_message_state := 'FAILED';
        WHEN 'retryable_failure' THEN
            IF p_retry_at IS NULL THEN
                RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'retryable submit requires retry_at';
            END IF;
            next_attempt_state := 'RETRY_PENDING';
            next_message_state := 'RETRY_PENDING';
        WHEN 'unknown' THEN
            IF p_reconciliation_after IS NULL OR p_reconciliation_id IS NULL THEN
                RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'unknown submit requires reconciliation';
            END IF;
            next_attempt_state := 'AMBIGUOUS';
            next_message_state := NULL;
        ELSE
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'unknown submit outcome';
    END CASE;

    PERFORM pg_catalog.set_config('app.messaging_attempt_transition', 'on', true);
    UPDATE messaging.submit_attempts
       SET state = next_attempt_state,
           in_flight = false,
           provider_message_id_raw = p_provider_message_id_raw,
           provider_message_id_normalized = p_provider_message_id_normalized,
           canonical_error = p_canonical_error,
           retry_at = p_retry_at,
           reconciliation_after = p_reconciliation_after,
           responded_at = p_responded_at,
           updated_at = statement_timestamp()
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id AND id = p_attempt_id;
    PERFORM pg_catalog.set_config('app.messaging_attempt_transition', '', true);

    IF next_attempt_state = 'ACCEPTED' THEN
        INSERT INTO messaging.provider_message_ids (
            deployment_id, tenant_id, provider_id, normalized_id, raw_id,
            message_id, attempt_id
        ) VALUES (
            context_deployment, p_tenant_id, target_attempt.provider_id,
            p_provider_message_id_normalized, p_provider_message_id_raw,
            target_attempt.message_id, p_attempt_id
        );
    ELSIF next_attempt_state = 'AMBIGUOUS' THEN
        INSERT INTO messaging.reconciliation_cases (
            deployment_id, tenant_id, id, attempt_id, message_id, next_check_at
        ) VALUES (
            context_deployment, p_tenant_id, p_reconciliation_id, p_attempt_id,
            target_attempt.message_id, p_reconciliation_after
        );
    END IF;

    IF next_message_state IS NOT NULL THEN
        PERFORM pg_catalog.set_config('app.messaging_transition', 'on', true);
        UPDATE messaging.messages
           SET state = next_message_state,
               state_version = current_message_version + 1,
               terminal_at = CASE WHEN next_message_state = 'FAILED' THEN statement_timestamp() ELSE NULL END,
               updated_at = statement_timestamp()
         WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id
           AND id = target_attempt.message_id;
        PERFORM pg_catalog.set_config('app.messaging_transition', '', true);
        INSERT INTO messaging.message_status_history (
            deployment_id, tenant_id, message_id, from_state, to_state,
            state_version, reason_code, event_id, metadata
        ) VALUES (
            context_deployment, p_tenant_id, target_attempt.message_id,
            'SUBMITTING', next_message_state, current_message_version + 1,
            p_canonical_error, p_event_id,
            pg_catalog.jsonb_build_object('attempt_id', p_attempt_id, 'outcome', p_outcome)
        );
    END IF;
    RETURN next_attempt_state;
END;
$$;

CREATE FUNCTION messaging.begin_reconciliation(
    p_tenant_id uuid,
    p_attempt_id uuid,
    p_checked_at timestamptz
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
    affected bigint;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid reconciliation context';
    END IF;
    PERFORM pg_catalog.set_config('app.messaging_attempt_transition', 'on', true);
    UPDATE messaging.submit_attempts
       SET state = 'RECONCILING', updated_at = statement_timestamp()
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id
       AND id = p_attempt_id AND state = 'AMBIGUOUS'
       AND reconciliation_after <= p_checked_at;
    GET DIAGNOSTICS affected = ROW_COUNT;
    PERFORM pg_catalog.set_config('app.messaging_attempt_transition', '', true);
    IF affected = 1 THEN
        UPDATE messaging.reconciliation_cases
           SET state = 'checking', check_count = check_count + 1,
               next_check_at = p_checked_at
         WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id
           AND attempt_id = p_attempt_id AND state = 'open';
    END IF;
    RETURN affected = 1;
END;
$$;

CREATE FUNCTION messaging.record_delivery(
    p_tenant_id uuid,
    p_event_id uuid,
    p_provider_id text,
    p_provider_message_id_raw text,
    p_provider_message_id_normalized text,
    p_canonical_status text,
    p_provider_occurred_at timestamptz,
    p_received_at timestamptz,
    p_evidence_ref text,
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
    binding messaging.provider_message_ids%ROWTYPE;
    current_state text;
    current_version bigint;
    stale text;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_dlr', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid DLR context';
    END IF;
    SELECT * INTO binding
      FROM messaging.provider_message_ids
     WHERE provider_id = p_provider_id
       AND normalized_id = p_provider_message_id_normalized
       AND deployment_id = context_deployment AND tenant_id = p_tenant_id;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    SELECT state, state_version INTO STRICT current_state, current_version
      FROM messaging.messages
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id
       AND id = binding.message_id
     FOR UPDATE;
    IF current_state <> 'ACCEPTED_BY_PROVIDER' THEN
        stale := 'message_already_terminal';
    ELSIF EXISTS (
        SELECT 1 FROM messaging.message_status_history
         WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id
           AND message_id = binding.message_id
           AND provider_occurred_at IS NOT NULL
           AND provider_occurred_at > p_provider_occurred_at
    ) THEN
        stale := 'older_provider_event';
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
        stale IS NULL, stale
    ) ON CONFLICT (deployment_id, event_id) DO NOTHING;
    IF NOT FOUND OR stale IS NOT NULL THEN
        RETURN false;
    END IF;

    PERFORM pg_catalog.set_config('app.messaging_transition', 'on', true);
    UPDATE messaging.messages
       SET state = p_canonical_status,
           state_version = current_version + 1,
           terminal_at = statement_timestamp(),
           updated_at = statement_timestamp()
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id
       AND id = binding.message_id;
    PERFORM pg_catalog.set_config('app.messaging_transition', '', true);
    INSERT INTO messaging.message_status_history (
        deployment_id, tenant_id, message_id, from_state, to_state,
        state_version, event_id, provider_occurred_at, metadata
    ) VALUES (
        context_deployment, p_tenant_id, binding.message_id,
        current_state, p_canonical_status, current_version + 1,
        p_event_id, p_provider_occurred_at,
        pg_catalog.jsonb_build_object('attempt_id', binding.attempt_id, 'provider_id', p_provider_id)
    );
    INSERT INTO messaging.outbox (
        deployment_id, tenant_id, id, aggregate_type, aggregate_id,
        topic, partition_key, payload
    ) VALUES (
        context_deployment, p_tenant_id, p_outbox_id, 'delivery', binding.message_id,
        'deliveries.received.v1', p_tenant_id::text || ':' || binding.message_id::text,
        p_outbox_payload
    );
    RETURN true;
END;
$$;

RESET ROLE;

REVOKE REFERENCES ON TABLE platform.tenants FROM owner_messaging;
REVOKE USAGE ON SCHEMA platform FROM owner_messaging;

REVOKE ALL ON FUNCTION messaging.transition_message(uuid, uuid, text, text, text, uuid, timestamptz, jsonb, uuid, text, bytea),
    messaging.begin_submit_attempt(uuid, uuid, uuid, integer, text, text, bytea, text, uuid),
    messaging.record_submit_outcome(uuid, uuid, text, text, text, text, timestamptz, timestamptz, timestamptz, uuid, uuid),
    messaging.begin_reconciliation(uuid, uuid, timestamptz),
    messaging.record_delivery(uuid, uuid, text, text, text, text, timestamptz, timestamptz, text, uuid, bytea)
    FROM PUBLIC, anon, authenticated, service_role, svc_control_api;

GRANT EXECUTE ON FUNCTION messaging.transition_message(uuid, uuid, text, text, text, uuid, timestamptz, jsonb, uuid, text, bytea)
    TO svc_compliance, svc_billing, svc_routing, svc_dlr;
GRANT EXECUTE ON FUNCTION messaging.begin_submit_attempt(uuid, uuid, uuid, integer, text, text, bytea, text, uuid),
    messaging.record_submit_outcome(uuid, uuid, text, text, text, text, timestamptz, timestamptz, timestamptz, uuid, uuid),
    messaging.begin_reconciliation(uuid, uuid, timestamptz)
    TO svc_routing;
GRANT EXECUTE ON FUNCTION messaging.record_delivery(uuid, uuid, text, text, text, text, timestamptz, timestamptz, text, uuid, bytea)
    TO svc_dlr;

GRANT SELECT ON messaging.delivery_receipts TO svc_dlr, svc_archive;
GRANT SELECT ON messaging.reconciliation_cases TO svc_routing, svc_archive;
GRANT SELECT ON messaging.inbound_messages TO svc_dlr, svc_compliance, svc_archive;

REVOKE ALL ON messaging.delivery_receipts, messaging.reconciliation_cases,
    messaging.inbound_messages
    FROM PUBLIC, anon, authenticated, service_role, svc_control_api;

COMMIT;
