BEGIN;

SET LOCAL ROLE owner_messaging;

ALTER TABLE messaging.reconciliation_cases
    ADD COLUMN resolution_event_id uuid,
    ADD COLUMN resolution_provider_message_id_raw text,
    ADD COLUMN resolution_provider_message_id_normalized text,
    ADD COLUMN resolution_delivery_status text,
    ADD COLUMN resolution_provider_occurred_at timestamptz,
    ADD COLUMN resolution_retry_at timestamptz,
    ADD COLUMN resolution_outbox_id uuid;

ALTER TABLE messaging.reconciliation_cases
    ADD CONSTRAINT reconciliation_resolution_event_shape CHECK (
        (state IN ('open', 'checking') AND resolution_event_id IS NULL)
        OR (
            state IN ('resolved', 'manual_review')
            AND resolution_event_id IS NOT NULL
            AND evidence_ref IS NOT NULL
        )
    ),
    ADD CONSTRAINT reconciliation_resolution_provider_shape CHECK (
        (
            resolution IN ('accepted', 'delivery_observed')
            AND resolution_provider_message_id_raw IS NOT NULL
            AND octet_length(resolution_provider_message_id_raw) BETWEEN 1 AND 128
            AND resolution_provider_message_id_raw !~ '[[:space:][:cntrl:]]'
            AND resolution_provider_message_id_normalized ~ '^[0-9]{1,128}$'
        ) OR (
            resolution IS DISTINCT FROM 'accepted'
            AND resolution IS DISTINCT FROM 'delivery_observed'
            AND resolution_provider_message_id_raw IS NULL
            AND resolution_provider_message_id_normalized IS NULL
        )
    ),
    ADD CONSTRAINT reconciliation_resolution_delivery_shape CHECK (
        (
            resolution = 'delivery_observed'
            AND resolution_delivery_status IN ('DELIVERED', 'UNDELIVERED', 'EXPIRED', 'REJECTED_BY_PROVIDER')
            AND resolution_provider_occurred_at IS NOT NULL
            AND resolution_outbox_id IS NOT NULL
        ) OR (
            resolution IS DISTINCT FROM 'delivery_observed'
            AND resolution_delivery_status IS NULL
            AND resolution_provider_occurred_at IS NULL
            AND resolution_outbox_id IS NULL
        )
    ),
    ADD CONSTRAINT reconciliation_resolution_retry_shape CHECK (
        (resolution = 'not_found' AND resolution_retry_at IS NOT NULL)
        OR (resolution IS DISTINCT FROM 'not_found' AND resolution_retry_at IS NULL)
    ),
    ADD CONSTRAINT reconciliation_resolution_state_exact CHECK (
        (state = 'resolved' AND resolution IN ('accepted', 'not_found', 'delivery_observed'))
        OR (state = 'manual_review' AND resolution = 'manual')
        OR (state IN ('open', 'checking') AND resolution IS NULL)
    ),
    ADD CONSTRAINT reconciliation_resolution_outbox_fk
        FOREIGN KEY (tenant_id, resolution_outbox_id)
        REFERENCES messaging.outbox (tenant_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT;

CREATE UNIQUE INDEX reconciliation_resolution_event_uidx
    ON messaging.reconciliation_cases (deployment_id, resolution_event_id)
    WHERE resolution_event_id IS NOT NULL;

CREATE FUNCTION messaging.claim_reconciliation(
    p_tenant_id uuid,
    p_attempt_id uuid
)
RETURNS TABLE (
    claimed boolean,
    case_id uuid,
    message_id uuid,
    provider_id text,
    request_hash bytea,
    check_count integer
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
    target_case messaging.reconciliation_cases%ROWTYPE;
    target_attempt messaging.submit_attempts%ROWTYPE;
    target_message_id uuid;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid reconciliation context';
    END IF;

    SELECT candidate.* INTO target_case
      FROM messaging.reconciliation_cases AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.attempt_id = p_attempt_id
       AND candidate.state = 'open'
       AND candidate.next_check_at <= statement_timestamp()
       AND candidate.check_count < 100
     FOR UPDATE OF candidate;
    IF NOT FOUND THEN
        RETURN QUERY SELECT false, NULL::uuid, NULL::uuid, NULL::text, NULL::bytea, NULL::integer;
        RETURN;
    END IF;

    SELECT attempt.* INTO target_attempt
      FROM messaging.submit_attempts AS attempt
     WHERE attempt.deployment_id = context_deployment
       AND attempt.tenant_id = p_tenant_id
       AND attempt.id = p_attempt_id
       AND attempt.message_id = target_case.message_id
       AND attempt.state = 'AMBIGUOUS'
     FOR UPDATE OF attempt;
    IF NOT FOUND THEN
        RETURN QUERY SELECT false, NULL::uuid, NULL::uuid, NULL::text, NULL::bytea, NULL::integer;
        RETURN;
    END IF;

    SELECT message.id INTO target_message_id
      FROM messaging.messages AS message
     WHERE message.deployment_id = context_deployment
       AND message.tenant_id = p_tenant_id
       AND message.id = target_case.message_id
       AND message.state = 'SUBMITTING'
     FOR UPDATE OF message;
    IF NOT FOUND THEN
        RETURN QUERY SELECT false, NULL::uuid, NULL::uuid, NULL::text, NULL::bytea, NULL::integer;
        RETURN;
    END IF;

    PERFORM pg_catalog.set_config('app.messaging_attempt_transition', 'on', true);
    UPDATE messaging.submit_attempts AS attempt
       SET state = 'RECONCILING', updated_at = statement_timestamp()
     WHERE attempt.deployment_id = context_deployment
       AND attempt.tenant_id = p_tenant_id
       AND attempt.id = p_attempt_id;
    PERFORM pg_catalog.set_config('app.messaging_attempt_transition', '', true);

    UPDATE messaging.reconciliation_cases AS candidate
       SET state = 'checking',
           check_count = candidate.check_count + 1,
           next_check_at = statement_timestamp()
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.id = target_case.id;

    RETURN QUERY SELECT true, target_case.id, target_case.message_id,
        target_attempt.provider_id, target_attempt.request_hash, target_case.check_count + 1;
END;
$$;

CREATE FUNCTION messaging.defer_reconciliation(
    p_tenant_id uuid,
    p_attempt_id uuid,
    p_next_check_at timestamptz,
    p_error_code text,
    p_evidence_ref text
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
    target_case messaging.reconciliation_cases%ROWTYPE;
    target_attempt_id uuid;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid reconciliation context';
    END IF;
    IF p_next_check_at IS NULL OR p_error_code IS NULL
       OR p_next_check_at < statement_timestamp() + interval '1 second'
       OR p_next_check_at > statement_timestamp() + interval '15 minutes'
       OR p_error_code !~ '^[A-Z][A-Z0-9_]{2,127}$'
       OR (p_evidence_ref IS NOT NULL AND (
            octet_length(p_evidence_ref) NOT BETWEEN 9 AND 512
            OR p_evidence_ref !~ '^(evidence|vault|enc)://[A-Za-z0-9._:/-][A-Za-z0-9._:/-][A-Za-z0-9._:/-]+$'
       )) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid reconciliation deferral';
    END IF;

    SELECT * INTO target_case
      FROM messaging.reconciliation_cases
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id
       AND attempt_id = p_attempt_id AND state = 'checking'
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    SELECT id INTO target_attempt_id
      FROM messaging.submit_attempts
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id
       AND id = p_attempt_id AND message_id = target_case.message_id AND state = 'RECONCILING'
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    PERFORM pg_catalog.set_config('app.messaging_attempt_transition', 'on', true);
    UPDATE messaging.submit_attempts
       SET state = 'AMBIGUOUS', canonical_error = p_error_code,
           reconciliation_after = p_next_check_at, updated_at = statement_timestamp()
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id AND id = p_attempt_id;
    PERFORM pg_catalog.set_config('app.messaging_attempt_transition', '', true);

    UPDATE messaging.reconciliation_cases
       SET state = 'open', next_check_at = p_next_check_at,
           evidence_ref = COALESCE(p_evidence_ref, evidence_ref)
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id AND id = target_case.id;
    RETURN true;
END;
$$;

CREATE FUNCTION messaging.resolve_reconciliation(
    p_tenant_id uuid,
    p_attempt_id uuid,
    p_resolution text,
    p_provider_message_id_raw text,
    p_provider_message_id_normalized text,
    p_delivery_status text,
    p_provider_occurred_at timestamptz,
    p_evidence_ref text,
    p_retry_at timestamptz,
    p_event_id uuid,
    p_outbox_id uuid,
    p_outbox_payload bytea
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
    target_case messaging.reconciliation_cases%ROWTYPE;
    target_attempt messaging.submit_attempts%ROWTYPE;
    current_message_state text;
    current_message_version bigint;
    inserted bigint;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid reconciliation context';
    END IF;
    IF p_resolution IS NULL
       OR p_resolution NOT IN ('accepted', 'not_found', 'delivery_observed', 'manual')
       OR p_event_id IS NULL
       OR p_evidence_ref IS NULL
       OR octet_length(p_evidence_ref) NOT BETWEEN 9 AND 512
       OR p_evidence_ref !~ '^(evidence|vault|enc)://[A-Za-z0-9._:/-][A-Za-z0-9._:/-][A-Za-z0-9._:/-]+$'
       OR octet_length(COALESCE(p_outbox_payload, ''::bytea)) > 1048576 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid reconciliation resolution';
    END IF;
    IF p_resolution IN ('accepted', 'delivery_observed') THEN
        IF p_provider_message_id_raw IS NULL
           OR p_provider_message_id_normalized IS NULL
           OR octet_length(p_provider_message_id_raw) NOT BETWEEN 1 AND 128
           OR p_provider_message_id_raw ~ '[[:space:][:cntrl:]]'
           OR p_provider_message_id_normalized !~ '^[0-9]{1,128}$' THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'provider identity is required';
        END IF;
    ELSIF p_provider_message_id_raw IS NOT NULL OR p_provider_message_id_normalized IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'provider identity is not allowed';
    END IF;
    IF p_resolution = 'delivery_observed' THEN
        IF p_delivery_status NOT IN ('DELIVERED', 'UNDELIVERED', 'EXPIRED', 'REJECTED_BY_PROVIDER')
           OR p_provider_occurred_at IS NULL
           OR p_provider_occurred_at > statement_timestamp() + interval '5 minutes'
           OR p_outbox_id IS NULL OR p_outbox_payload IS NULL
           OR octet_length(p_outbox_payload) NOT BETWEEN 2 AND 1048576 THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'delivery evidence is incomplete';
        END IF;
    ELSIF p_delivery_status IS NOT NULL OR p_provider_occurred_at IS NOT NULL
       OR p_outbox_id IS NOT NULL OR p_outbox_payload IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'delivery evidence is not allowed';
    END IF;
    IF p_resolution = 'not_found' THEN
        IF p_retry_at IS NULL
           OR p_retry_at < statement_timestamp() + interval '1 second'
           OR p_retry_at > statement_timestamp() + interval '15 minutes' THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'safe retry time is required';
        END IF;
    ELSIF p_retry_at IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'retry time is not allowed';
    END IF;

    SELECT * INTO target_case
      FROM messaging.reconciliation_cases
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id
       AND attempt_id = p_attempt_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'not_applied';
    END IF;

    IF target_case.state IN ('resolved', 'manual_review') THEN
        IF target_case.resolution = p_resolution
           AND target_case.resolution_event_id = p_event_id
           AND target_case.evidence_ref = p_evidence_ref
           AND target_case.resolution_provider_message_id_raw IS NOT DISTINCT FROM p_provider_message_id_raw
           AND target_case.resolution_provider_message_id_normalized IS NOT DISTINCT FROM p_provider_message_id_normalized
           AND target_case.resolution_delivery_status IS NOT DISTINCT FROM p_delivery_status
           AND target_case.resolution_provider_occurred_at IS NOT DISTINCT FROM p_provider_occurred_at
           AND target_case.resolution_retry_at IS NOT DISTINCT FROM p_retry_at
           AND target_case.resolution_outbox_id IS NOT DISTINCT FROM p_outbox_id
           AND (
                p_outbox_id IS NULL OR EXISTS (
                    SELECT 1 FROM messaging.outbox
                     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id
                       AND id = p_outbox_id AND payload = p_outbox_payload
                )
           ) THEN
            RETURN 'replay';
        END IF;
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'conflicting reconciliation replay';
    END IF;
    IF target_case.state <> 'checking' THEN
        RETURN 'not_applied';
    END IF;

    SELECT * INTO target_attempt
      FROM messaging.submit_attempts
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id
       AND id = p_attempt_id AND message_id = target_case.message_id AND state = 'RECONCILING'
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'not_applied';
    END IF;
    IF p_resolution = 'delivery_observed'
       AND (
            target_attempt.submitting_at IS NULL
            OR p_provider_occurred_at < target_attempt.submitting_at - interval '5 minutes'
       ) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'delivery occurrence predates submit';
    END IF;
    SELECT state, state_version INTO current_message_state, current_message_version
      FROM messaging.messages
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id
       AND id = target_case.message_id
     FOR UPDATE;
    IF NOT FOUND OR current_message_state <> 'SUBMITTING' THEN
        RETURN 'not_applied';
    END IF;

    IF p_resolution IN ('accepted', 'delivery_observed') THEN
        INSERT INTO messaging.provider_message_ids (
            deployment_id, tenant_id, provider_id, normalized_id, raw_id, message_id, attempt_id
        ) VALUES (
            context_deployment, p_tenant_id, target_attempt.provider_id,
            p_provider_message_id_normalized, p_provider_message_id_raw,
            target_case.message_id, p_attempt_id
        ) ON CONFLICT (provider_id, normalized_id) DO NOTHING;
        GET DIAGNOSTICS inserted = ROW_COUNT;
        IF inserted = 0 AND NOT EXISTS (
            SELECT 1 FROM messaging.provider_message_ids
             WHERE provider_id = target_attempt.provider_id
               AND normalized_id = p_provider_message_id_normalized
               AND deployment_id = context_deployment AND tenant_id = p_tenant_id
               AND message_id = target_case.message_id AND attempt_id = p_attempt_id
               AND raw_id = p_provider_message_id_raw
        ) THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'provider message identity conflict';
        END IF;
    END IF;

    PERFORM pg_catalog.set_config('app.messaging_attempt_transition', 'on', true);
    UPDATE messaging.submit_attempts
       SET state = CASE
               WHEN p_resolution IN ('accepted', 'delivery_observed') THEN 'ACCEPTED'
               WHEN p_resolution = 'not_found' THEN 'RETRY_PENDING'
               ELSE 'RECONCILED'
           END,
           provider_message_id_raw = p_provider_message_id_raw,
           provider_message_id_normalized = p_provider_message_id_normalized,
           canonical_error = CASE
               WHEN p_resolution = 'not_found' THEN 'PROVIDER_CONFIRMED_NOT_FOUND'
               WHEN p_resolution = 'manual' THEN 'MANUAL_REVIEW_REQUIRED'
               ELSE NULL
           END,
           retry_at = p_retry_at,
           reconciled_at = statement_timestamp(),
           updated_at = statement_timestamp()
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id AND id = p_attempt_id;
    PERFORM pg_catalog.set_config('app.messaging_attempt_transition', '', true);

    IF p_resolution IN ('accepted', 'delivery_observed') THEN
        PERFORM pg_catalog.set_config('app.messaging_transition', 'on', true);
        UPDATE messaging.messages
           SET state = CASE WHEN p_resolution = 'accepted' THEN 'ACCEPTED_BY_PROVIDER' ELSE p_delivery_status END,
               state_version = current_message_version + CASE WHEN p_resolution = 'accepted' THEN 1 ELSE 2 END,
               terminal_at = CASE WHEN p_resolution = 'delivery_observed' THEN statement_timestamp() ELSE NULL END,
               updated_at = statement_timestamp()
         WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id AND id = target_case.message_id;
        PERFORM pg_catalog.set_config('app.messaging_transition', '', true);
        INSERT INTO messaging.message_status_history (
            deployment_id, tenant_id, message_id, from_state, to_state,
            state_version, event_id, provider_occurred_at, metadata
        ) VALUES (
            context_deployment, p_tenant_id, target_case.message_id, 'SUBMITTING',
            'ACCEPTED_BY_PROVIDER', current_message_version + 1,
            CASE WHEN p_resolution = 'accepted' THEN p_event_id ELSE NULL END,
            NULL, pg_catalog.jsonb_build_object('attempt_id', p_attempt_id, 'resolution', p_resolution)
        );
        IF p_resolution = 'delivery_observed' THEN
            INSERT INTO messaging.message_status_history (
                deployment_id, tenant_id, message_id, from_state, to_state,
                state_version, event_id, provider_occurred_at, metadata
            ) VALUES (
                context_deployment, p_tenant_id, target_case.message_id,
                'ACCEPTED_BY_PROVIDER', p_delivery_status, current_message_version + 2,
                p_event_id, p_provider_occurred_at,
                pg_catalog.jsonb_build_object('attempt_id', p_attempt_id, 'resolution', p_resolution)
            );
            INSERT INTO messaging.delivery_receipts (
                deployment_id, tenant_id, event_id, provider_id,
                provider_message_id_raw, provider_message_id_normalized,
                message_id, attempt_id, canonical_status, provider_occurred_at,
                received_at, evidence_ref, applied, stale_reason
            ) VALUES (
                context_deployment, p_tenant_id, p_event_id, target_attempt.provider_id,
                p_provider_message_id_raw, p_provider_message_id_normalized,
                target_case.message_id, p_attempt_id, p_delivery_status,
                p_provider_occurred_at, statement_timestamp(), p_evidence_ref, true, NULL
            );
            INSERT INTO messaging.outbox (
                deployment_id, tenant_id, id, aggregate_type, aggregate_id,
                topic, partition_key, payload
            ) VALUES (
                context_deployment, p_tenant_id, p_outbox_id, 'delivery', target_case.message_id,
                'deliveries.received.v1', p_tenant_id::text || ':' || target_case.message_id::text,
                p_outbox_payload
            );
        END IF;
    ELSIF p_resolution = 'not_found' THEN
        PERFORM pg_catalog.set_config('app.messaging_transition', 'on', true);
        UPDATE messaging.messages
           SET state = 'RETRY_PENDING', state_version = current_message_version + 1,
               updated_at = statement_timestamp()
         WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id AND id = target_case.message_id;
        PERFORM pg_catalog.set_config('app.messaging_transition', '', true);
        INSERT INTO messaging.message_status_history (
            deployment_id, tenant_id, message_id, from_state, to_state,
            state_version, reason_code, event_id, metadata
        ) VALUES (
            context_deployment, p_tenant_id, target_case.message_id,
            'SUBMITTING', 'RETRY_PENDING', current_message_version + 1,
            'PROVIDER_CONFIRMED_NOT_FOUND', p_event_id,
            pg_catalog.jsonb_build_object('attempt_id', p_attempt_id, 'resolution', p_resolution)
        );
    END IF;

    UPDATE messaging.reconciliation_cases
       SET state = CASE WHEN p_resolution = 'manual' THEN 'manual_review' ELSE 'resolved' END,
           resolution = p_resolution, evidence_ref = p_evidence_ref,
           resolution_event_id = p_event_id,
           resolution_provider_message_id_raw = p_provider_message_id_raw,
           resolution_provider_message_id_normalized = p_provider_message_id_normalized,
           resolution_delivery_status = p_delivery_status,
           resolution_provider_occurred_at = p_provider_occurred_at,
           resolution_retry_at = p_retry_at,
           resolution_outbox_id = p_outbox_id,
           resolved_at = statement_timestamp()
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id AND id = target_case.id;
    RETURN 'applied';
END;
$$;

RESET ROLE;

REVOKE ALL ON FUNCTION messaging.begin_reconciliation(uuid, uuid, timestamptz)
    FROM PUBLIC, anon, authenticated, service_role, svc_control_api,
         svc_ingest, svc_compliance, svc_billing, svc_routing, svc_dlr, svc_archive;
REVOKE ALL ON FUNCTION messaging.claim_reconciliation(uuid, uuid),
    messaging.defer_reconciliation(uuid, uuid, timestamptz, text, text),
    messaging.resolve_reconciliation(uuid, uuid, text, text, text, text, timestamptz, text, timestamptz, uuid, uuid, bytea)
    FROM PUBLIC, anon, authenticated, service_role, svc_control_api,
         svc_ingest, svc_compliance, svc_billing, svc_routing, svc_dlr, svc_archive;

GRANT EXECUTE ON FUNCTION messaging.claim_reconciliation(uuid, uuid),
    messaging.defer_reconciliation(uuid, uuid, timestamptz, text, text),
    messaging.resolve_reconciliation(uuid, uuid, text, text, text, text, timestamptz, text, timestamptz, uuid, uuid, bytea)
    TO svc_routing;

COMMIT;
