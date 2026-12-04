BEGIN;

-- The owner needs only the one-way digest primitive used to bind the complete
-- broker command. Schema USAGE alone does not grant any extension function.
GRANT USAGE ON SCHEMA extensions TO owner_messaging;
GRANT EXECUTE ON FUNCTION extensions.digest(bytea, text) TO owner_messaging;

SET LOCAL ROLE owner_messaging;

ALTER TABLE messaging.submit_attempts
    ADD COLUMN dispatch_event_id uuid,
    ADD COLUMN dispatch_claim_hash bytea;

ALTER TABLE messaging.submit_attempts
    ADD CONSTRAINT submit_attempt_dispatch_claim_shape CHECK (
        (dispatch_event_id IS NULL AND dispatch_claim_hash IS NULL)
        OR (
            dispatch_event_id IS NOT NULL
            AND octet_length(dispatch_claim_hash) = 32
        )
    );

CREATE UNIQUE INDEX submit_attempt_dispatch_event_uidx
    ON messaging.submit_attempts (deployment_id, dispatch_event_id)
    WHERE dispatch_event_id IS NOT NULL;

CREATE FUNCTION messaging.guard_dispatch_claim_identity()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $function$
BEGIN
    IF NEW.dispatch_event_id IS DISTINCT FROM OLD.dispatch_event_id
       OR NEW.dispatch_claim_hash IS DISTINCT FROM OLD.dispatch_claim_hash THEN
        IF OLD.dispatch_event_id IS NOT NULL
           OR OLD.dispatch_claim_hash IS NOT NULL
           OR pg_catalog.current_setting('app.messaging_dispatch_claim', true) IS DISTINCT FROM 'on' THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'dispatch event identity and claim hash are immutable';
        END IF;
    END IF;
    RETURN NEW;
END;
$function$;

CREATE TRIGGER submit_attempts_guard_dispatch_claim
BEFORE UPDATE ON messaging.submit_attempts
FOR EACH ROW EXECUTE FUNCTION messaging.guard_dispatch_claim_identity();

CREATE FUNCTION messaging.claim_dispatch_attempt_v2(
    p_tenant_id uuid,
    p_event_id uuid,
    p_attempt_id uuid,
    p_message_id uuid,
    p_attempt_number integer,
    p_route_id text,
    p_provider_id text,
    p_message_class text,
    p_duplicate_policy text,
    p_request_hash bytea,
    p_deployment_epoch bigint
)
RETURNS TABLE (
    decision text,
    message_class text,
    destination_token bytea,
    encrypted_destination_ref text,
    encrypted_body_ref text,
    encoding text,
    encoded_units integer,
    duplicate_policy text,
    route_id text,
    provider_id text,
    request_hash bytea,
    deployment_epoch bigint,
    dispatch_claim_hash bytea
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
    context_actor uuid := private.current_actor_id();
    context_request uuid := private.current_request_id();
    target_message messaging.messages%ROWTYPE;
    target_attempt messaging.submit_attempts%ROWTYPE;
    target_case messaging.reconciliation_cases%ROWTYPE;
    claim_hash bytea;
    prior_state text;
    prior_version bigint;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR context_actor IS NULL OR context_request IS NULL
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid routing context';
    END IF;
    IF p_tenant_id IS NULL OR p_event_id IS NULL OR p_attempt_id IS NULL OR p_message_id IS NULL
       OR p_attempt_number IS NULL OR p_attempt_number NOT BETWEEN 1 AND 16
       OR p_route_id IS NULL OR p_route_id !~ '^[A-Za-z0-9._:-]{1,128}$'
       OR p_provider_id IS NULL OR p_provider_id !~ '^[A-Za-z0-9._:-]{1,128}$'
       OR p_message_class IS NULL OR p_message_class NOT IN ('otp', 'transactional', 'commercial')
       OR p_duplicate_policy IS NULL OR p_duplicate_policy NOT IN ('prefer_no_duplicate', 'prefer_delivery')
       OR p_request_hash IS NULL OR octet_length(p_request_hash) <> 32
       OR p_deployment_epoch IS NULL OR p_deployment_epoch < 1 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid dispatch claim';
    END IF;

    claim_hash := extensions.digest(
        pg_catalog.convert_to(
            'v1' || E'\n' || context_deployment::text || E'\n' || p_tenant_id::text || E'\n'
            || p_event_id::text || E'\n' || p_message_id::text || E'\n' || p_attempt_id::text || E'\n'
            || p_attempt_number::text || E'\n' || p_route_id || E'\n' || p_provider_id || E'\n'
            || p_message_class || E'\n' || p_duplicate_policy || E'\n'
            || pg_catalog.encode(p_request_hash, 'hex') || E'\n' || p_deployment_epoch::text || E'\n',
            'UTF8'
        ),
        'sha256'
    );

    -- Message-first locking serializes every attempt number for one logical
    -- message. The event unique index handles a malicious cross-message reuse.
    SELECT candidate.* INTO target_message
      FROM messaging.messages AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.id = p_message_id
     FOR UPDATE OF candidate;
    IF NOT FOUND
       OR target_message.message_class IS DISTINCT FROM p_message_class
       OR target_message.duplicate_policy IS DISTINCT FROM p_duplicate_policy
       OR target_message.route_id IS DISTINCT FROM p_route_id
       OR target_message.provider_id IS DISTINCT FROM p_provider_id
       OR target_message.request_hash IS DISTINCT FROM p_request_hash
       OR target_message.deployment_epoch IS DISTINCT FROM p_deployment_epoch THEN
        RETURN QUERY SELECT 'conflict'::text, NULL::text, NULL::bytea, NULL::text, NULL::text,
            NULL::text, NULL::integer, NULL::text, NULL::text, NULL::text, NULL::bytea,
            NULL::bigint, NULL::bytea;
        RETURN;
    END IF;

    SELECT candidate.* INTO target_attempt
      FROM messaging.submit_attempts AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.dispatch_event_id = p_event_id
     FOR UPDATE OF candidate;
    IF FOUND AND target_attempt.id IS DISTINCT FROM p_attempt_id THEN
        RETURN QUERY SELECT 'conflict'::text, NULL::text, NULL::bytea, NULL::text, NULL::text,
            NULL::text, NULL::integer, NULL::text, NULL::text, NULL::text, NULL::bytea,
            NULL::bigint, NULL::bytea;
        RETURN;
    ELSIF NOT FOUND THEN
        SELECT candidate.* INTO target_attempt
          FROM messaging.submit_attempts AS candidate
         WHERE candidate.deployment_id = context_deployment
           AND candidate.tenant_id = p_tenant_id
           AND candidate.id = p_attempt_id
         FOR UPDATE OF candidate;
    END IF;

    IF FOUND THEN
        IF target_attempt.message_id IS DISTINCT FROM p_message_id
           OR target_attempt.attempt_number IS DISTINCT FROM p_attempt_number
           OR target_attempt.route_id IS DISTINCT FROM p_route_id
           OR target_attempt.provider_id IS DISTINCT FROM p_provider_id
           OR target_attempt.request_hash IS DISTINCT FROM p_request_hash
           OR target_attempt.duplicate_policy IS DISTINCT FROM p_duplicate_policy
           OR target_attempt.deployment_epoch IS DISTINCT FROM p_deployment_epoch
           OR target_attempt.dispatch_event_id IS DISTINCT FROM p_event_id
           OR target_attempt.dispatch_claim_hash IS DISTINCT FROM claim_hash THEN
            RETURN QUERY SELECT 'conflict'::text, NULL::text, NULL::bytea, NULL::text, NULL::text,
                NULL::text, NULL::integer, NULL::text, NULL::text, NULL::text, NULL::bytea,
                NULL::bigint, NULL::bytea;
            RETURN;
        END IF;

        IF target_attempt.state = 'SUBMITTING' AND target_attempt.in_flight THEN
            SELECT candidate.* INTO target_case
              FROM messaging.reconciliation_cases AS candidate
             WHERE candidate.deployment_id = context_deployment
               AND candidate.tenant_id = p_tenant_id
               AND (candidate.id = p_event_id OR candidate.attempt_id = p_attempt_id)
             FOR UPDATE OF candidate;
            IF FOUND AND (
                target_case.id IS DISTINCT FROM p_event_id
                OR target_case.attempt_id IS DISTINCT FROM p_attempt_id
                OR target_case.message_id IS DISTINCT FROM p_message_id
            ) THEN
                RETURN QUERY SELECT 'conflict'::text, NULL::text, NULL::bytea, NULL::text, NULL::text,
                    NULL::text, NULL::integer, NULL::text, NULL::text, NULL::text, NULL::bytea,
                    NULL::bigint, NULL::bytea;
                RETURN;
            END IF;

            PERFORM pg_catalog.set_config('app.messaging_attempt_transition', 'on', true);
            UPDATE messaging.submit_attempts AS candidate
               SET state = 'AMBIGUOUS', in_flight = false,
                   canonical_error = 'OUTCOME_UNKNOWN_REPLAY',
                   reconciliation_after = statement_timestamp() + interval '30 seconds',
                   responded_at = COALESCE(candidate.responded_at, statement_timestamp()),
                   updated_at = statement_timestamp()
             WHERE candidate.deployment_id = context_deployment
               AND candidate.tenant_id = p_tenant_id
               AND candidate.id = p_attempt_id;
            PERFORM pg_catalog.set_config('app.messaging_attempt_transition', '', true);

            IF target_case.id IS NULL THEN
                INSERT INTO messaging.reconciliation_cases (
                    deployment_id, tenant_id, id, attempt_id, message_id, next_check_at
                ) VALUES (
                    context_deployment, p_tenant_id, p_event_id, p_attempt_id, p_message_id,
                    statement_timestamp() + interval '30 seconds'
                );
            END IF;
            RETURN QUERY SELECT 'in_flight_unknown'::text, NULL::text, NULL::bytea, NULL::text,
                NULL::text, NULL::text, NULL::integer, NULL::text, NULL::text, NULL::text,
                NULL::bytea, NULL::bigint, claim_hash;
            RETURN;
        END IF;

        IF target_attempt.in_flight OR target_attempt.state = 'SUBMITTING' THEN
            RETURN QUERY SELECT 'conflict'::text, NULL::text, NULL::bytea, NULL::text, NULL::text,
                NULL::text, NULL::integer, NULL::text, NULL::text, NULL::text, NULL::bytea,
                NULL::bigint, NULL::bytea;
            RETURN;
        END IF;
        RETURN QUERY SELECT 'completed_replay'::text, NULL::text, NULL::bytea, NULL::text,
            NULL::text, NULL::text, NULL::integer, NULL::text, NULL::text, NULL::text,
            NULL::bytea, NULL::bigint, claim_hash;
        RETURN;
    END IF;

    IF target_message.state NOT IN ('DISPATCH_READY', 'RETRY_PENDING')
       OR EXISTS (
            SELECT 1 FROM messaging.submit_attempts AS candidate
             WHERE candidate.deployment_id = context_deployment
               AND candidate.tenant_id = p_tenant_id
               AND candidate.message_id = p_message_id
               AND candidate.in_flight
       ) THEN
        RETURN QUERY SELECT 'conflict'::text, NULL::text, NULL::bytea, NULL::text, NULL::text,
            NULL::text, NULL::integer, NULL::text, NULL::text, NULL::text, NULL::bytea,
            NULL::bigint, NULL::bytea;
        RETURN;
    END IF;

    prior_state := target_message.state;
    prior_version := target_message.state_version;
    BEGIN
        INSERT INTO messaging.submit_attempts (
            deployment_id, tenant_id, id, message_id, attempt_number, deployment_epoch,
            route_id, provider_id, request_hash, state, in_flight, duplicate_policy,
            submitting_at, dispatch_event_id, dispatch_claim_hash
        ) VALUES (
            context_deployment, p_tenant_id, p_attempt_id, p_message_id, p_attempt_number,
            p_deployment_epoch, p_route_id, p_provider_id, p_request_hash, 'SUBMITTING', true,
            p_duplicate_policy, statement_timestamp(), p_event_id, claim_hash
        );
    EXCEPTION WHEN unique_violation THEN
        RETURN QUERY SELECT 'conflict'::text, NULL::text, NULL::bytea, NULL::text, NULL::text,
            NULL::text, NULL::integer, NULL::text, NULL::text, NULL::text, NULL::bytea,
            NULL::bigint, NULL::bytea;
        RETURN;
    END;

    PERFORM pg_catalog.set_config('app.messaging_transition', 'on', true);
    UPDATE messaging.messages AS candidate
       SET state = 'SUBMITTING', state_version = prior_version + 1,
           updated_at = statement_timestamp()
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.id = p_message_id;
    PERFORM pg_catalog.set_config('app.messaging_transition', '', true);

    INSERT INTO messaging.message_status_history (
        deployment_id, tenant_id, message_id, from_state, to_state,
        state_version, event_id, metadata
    ) VALUES (
        context_deployment, p_tenant_id, p_message_id, prior_state, 'SUBMITTING',
        prior_version + 1, p_event_id,
        pg_catalog.jsonb_build_object(
            'attempt_id', p_attempt_id,
            'attempt_number', p_attempt_number,
            'dispatch_claim_hash', pg_catalog.encode(claim_hash, 'hex')
        )
    );

    RETURN QUERY SELECT 'claimed'::text, target_message.message_class,
        target_message.destination_token, target_message.encrypted_destination_ref,
        target_message.encrypted_body_ref, target_message.encoding, target_message.encoded_units,
        target_message.duplicate_policy, target_message.route_id, target_message.provider_id,
        target_message.request_hash, target_message.deployment_epoch, claim_hash;
END;
$function$;

RESET ROLE;

-- Retire the pre-event claim surface. It cannot bind deployment epoch,
-- message class, and broker event identity, so keeping EXECUTE would preserve
-- a replay bypass even after application code moves to v2.
REVOKE ALL ON FUNCTION messaging.begin_submit_attempt(
    uuid, uuid, uuid, integer, text, text, bytea, text, uuid
) FROM PUBLIC, anon, authenticated, service_role, svc_control_api,
       svc_ingest, svc_compliance, svc_billing, svc_routing, svc_dlr, svc_archive;

REVOKE ALL ON FUNCTION messaging.claim_dispatch_attempt_v2(
    uuid, uuid, uuid, uuid, integer, text, text, text, text, bytea, bigint
) FROM PUBLIC, anon, authenticated, service_role, svc_control_api,
       svc_ingest, svc_compliance, svc_billing, svc_routing, svc_dlr, svc_archive;
GRANT EXECUTE ON FUNCTION messaging.claim_dispatch_attempt_v2(
    uuid, uuid, uuid, uuid, integer, text, text, text, text, bytea, bigint
) TO svc_routing;

COMMENT ON FUNCTION messaging.claim_dispatch_attempt_v2(
    uuid, uuid, uuid, uuid, integer, text, text, text, text, bytea, bigint
) IS 'Claims one immutable message.dispatch.v1 attempt; exact replays never repeat provider I/O';

COMMIT;
