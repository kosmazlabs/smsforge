BEGIN;

-- Compliance decisions are owned by owner_compliance and FORCE RLS.  Expose
-- only the latest immutable decision for one message; pipeline callers never
-- receive table access or a caller-controlled tenant predicate.
GRANT USAGE ON SCHEMA private TO owner_compliance;
GRANT EXECUTE ON FUNCTION private.current_deployment_id(),
    private.current_tenant_id(), private.current_actor_id(), private.current_request_id()
    TO owner_compliance;

SET LOCAL ROLE owner_compliance;

CREATE POLICY dispatch_decisions_pipeline_owner_context
ON compliance.dispatch_decisions
FOR SELECT TO owner_compliance
USING (
    deployment_id = private.current_deployment_id()
    AND tenant_id = private.current_tenant_id()
);

CREATE FUNCTION compliance.pipeline_message_decision_v1(
    p_tenant_id uuid,
    p_message_id uuid
)
RETURNS TABLE (
    snapshot_id uuid,
    decision text,
    reason_code text,
    policy_version text,
    decided_at timestamptz
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
    context_actor uuid := private.current_actor_id();
    context_request uuid := private.current_request_id();
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR context_actor IS NULL OR context_request IS NULL
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_compliance', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid compliance pipeline context';
    END IF;
    RETURN QUERY
    SELECT candidate.id, candidate.decision, candidate.reason_code,
           candidate.policy_version, candidate.decided_at
      FROM compliance.dispatch_decisions AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.aggregate_type = 'message'
       AND candidate.aggregate_id = p_message_id
     ORDER BY candidate.decided_at DESC, candidate.id DESC
     LIMIT 1;
END;
$function$;

RESET ROLE;

REVOKE ALL ON FUNCTION compliance.pipeline_message_decision_v1(uuid, uuid)
    FROM PUBLIC, anon, authenticated, service_role, svc_control_api,
         svc_ingest, svc_compliance, svc_billing, svc_routing, svc_dlr, svc_archive;
GRANT EXECUTE ON FUNCTION compliance.pipeline_message_decision_v1(uuid, uuid)
    TO svc_compliance, owner_messaging;
GRANT USAGE ON SCHEMA compliance TO owner_messaging;

SET LOCAL ROLE owner_messaging;

CREATE TABLE messaging.pipeline_stage_receipts (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    consumer text NOT NULL,
    event_id uuid NOT NULL,
    stage text NOT NULL,
    message_id uuid NOT NULL,
    event_payload_hash bytea NOT NULL,
    stage_request_hash bytea NOT NULL,
    result_state text NOT NULL,
    outbox_id uuid,
    processed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (deployment_id, consumer, event_id),
    CONSTRAINT pipeline_receipt_inbox_fk
        FOREIGN KEY (deployment_id, consumer, event_id)
        REFERENCES messaging.consumer_inbox (deployment_id, consumer, event_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT pipeline_receipt_message_fk
        FOREIGN KEY (deployment_id, tenant_id, message_id)
        REFERENCES messaging.messages (deployment_id, tenant_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT pipeline_receipt_outbox_fk
        FOREIGN KEY (deployment_id, outbox_id)
        REFERENCES messaging.outbox (deployment_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT pipeline_receipt_stage CHECK (stage IN ('compliance', 'quote', 'routing')),
    CONSTRAINT pipeline_receipt_consumer CHECK (
        consumer = 'pipeline.' || stage || '.v1'
    ),
    CONSTRAINT pipeline_receipt_hashes CHECK (
        octet_length(event_payload_hash) = 32
        AND octet_length(stage_request_hash) = 32
    ),
    CONSTRAINT pipeline_receipt_state CHECK (result_state IN (
        'INVALID', 'BLOCKED', 'CLEARED', 'NO_ROUTE', 'QUOTED', 'DISPATCH_READY'
    )),
    CONSTRAINT pipeline_receipt_outbox_shape CHECK (
        (result_state IN ('CLEARED', 'QUOTED', 'DISPATCH_READY') AND outbox_id IS NOT NULL)
        OR (result_state IN ('INVALID', 'BLOCKED', 'NO_ROUTE') AND outbox_id IS NULL)
    )
);

CREATE INDEX pipeline_stage_receipts_message_idx
    ON messaging.pipeline_stage_receipts
    (tenant_id, message_id, processed_at DESC, event_id);

ALTER TABLE messaging.pipeline_stage_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.pipeline_stage_receipts FORCE ROW LEVEL SECURITY;

CREATE POLICY pipeline_receipts_owner_context
ON messaging.pipeline_stage_receipts
FOR ALL TO owner_messaging
USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));

CREATE FUNCTION messaging.reject_pipeline_receipt_mutation()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $function$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'pipeline stage receipts are append-only';
END;
$function$;

CREATE TRIGGER pipeline_stage_receipts_immutable
BEFORE UPDATE OR DELETE ON messaging.pipeline_stage_receipts
FOR EACH ROW EXECUTE FUNCTION messaging.reject_pipeline_receipt_mutation();

CREATE FUNCTION messaging.pipeline_stage_replayed_v1(
    p_tenant_id uuid,
    p_stage text,
    p_event_id uuid,
    p_event_payload_hash bytea
)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
    context_actor uuid := private.current_actor_id();
    context_request uuid := private.current_request_id();
    required_role text;
    stored messaging.pipeline_stage_receipts%ROWTYPE;
BEGIN
    required_role := CASE WHEN p_stage = 'compliance' THEN 'svc_compliance'
                          WHEN p_stage IN ('quote', 'routing') THEN 'svc_routing'
                          ELSE NULL END;
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR context_actor IS NULL OR context_request IS NULL OR required_role IS NULL
       OR NOT pg_catalog.pg_has_role(session_user, required_role, 'USAGE')
       OR p_event_id IS NULL OR octet_length(p_event_payload_hash) <> 32 THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid pipeline replay context';
    END IF;
    SELECT candidate.* INTO stored
      FROM messaging.pipeline_stage_receipts AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.consumer = 'pipeline.' || p_stage || '.v1'
       AND candidate.event_id = p_event_id;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    IF stored.tenant_id <> p_tenant_id
       OR stored.event_payload_hash <> p_event_payload_hash THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'pipeline event identity conflict';
    END IF;
    RETURN true;
END;
$function$;

CREATE FUNCTION messaging.apply_pipeline_stage_v1(
    p_tenant_id uuid,
    p_stage text,
    p_event_id uuid,
    p_event_type text,
    p_schema_version integer,
    p_message_id uuid,
    p_event_payload_hash bytea,
    p_result jsonb,
    p_outbox_id uuid,
    p_outbox_topic text,
    p_outbox_payload bytea
)
RETURNS text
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
    required_role text;
    required_event_type text;
    consumer_name text;
    claim_hash bytea;
    inserted boolean;
    stored messaging.pipeline_stage_receipts%ROWTYPE;
    target messaging.messages%ROWTYPE;
    output_event jsonb;
    outcome text;
    reason_code text;
    snapshot_id uuid;
    policy_version text;
    latest_snapshot_id uuid;
    latest_decision text;
    latest_reason text;
    latest_policy text;
    quote_id uuid;
    provider_value text;
    quote_expires_at timestamptz;
    attempt_id uuid;
    attempt_number integer;
    deployment_epoch bigint;
    transitioned boolean;
BEGIN
    required_role := CASE WHEN p_stage = 'compliance' THEN 'svc_compliance'
                          WHEN p_stage IN ('quote', 'routing') THEN 'svc_routing'
                          ELSE NULL END;
    required_event_type := CASE WHEN p_stage = 'compliance' THEN 'message.accepted'
                                WHEN p_stage = 'quote' THEN 'message.cleared'
                                WHEN p_stage = 'routing' THEN 'message.funded'
                                ELSE NULL END;
    consumer_name := 'pipeline.' || COALESCE(p_stage, '') || '.v1';
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR context_actor IS NULL OR context_request IS NULL
       OR required_role IS NULL OR p_event_type IS DISTINCT FROM required_event_type
       OR NOT pg_catalog.pg_has_role(session_user, required_role, 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid pipeline stage context';
    END IF;
    IF p_schema_version <> 1 OR p_event_id IS NULL OR p_message_id IS NULL
       OR octet_length(p_event_payload_hash) <> 32
       OR p_result IS NULL OR pg_catalog.jsonb_typeof(p_result) <> 'object'
       OR pg_catalog.pg_column_size(p_result) > 16384
       OR (p_outbox_payload IS NOT NULL AND octet_length(p_outbox_payload) NOT BETWEEN 2 AND 1048576)
       OR ((p_outbox_id IS NULL) <> (p_outbox_topic IS NULL))
       OR ((p_outbox_id IS NULL) <> (p_outbox_payload IS NULL)) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid pipeline stage request';
    END IF;
    BEGIN
        output_event := CASE WHEN p_outbox_payload IS NULL THEN NULL
            ELSE pg_catalog.convert_from(p_outbox_payload, 'UTF8')::jsonb END;
    EXCEPTION WHEN OTHERS THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid pipeline outbox envelope';
    END;
    IF output_event IS NOT NULL AND (
        pg_catalog.jsonb_typeof(output_event) <> 'object'
        OR output_event ->> 'event_id' IS DISTINCT FROM p_outbox_id::text
        OR output_event ->> 'deployment_id' IS DISTINCT FROM context_deployment::text
        OR output_event ->> 'tenant_id' IS DISTINCT FROM p_tenant_id::text
        OR output_event ->> 'aggregate_id' IS DISTINCT FROM p_message_id::text
        OR output_event ->> 'schema_version' IS DISTINCT FROM '1'
        OR output_event -> 'payload' ->> 'message_id' IS DISTINCT FROM p_message_id::text
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'pipeline outbox identity mismatch';
    END IF;

    claim_hash := extensions.digest(
        pg_catalog.convert_to(
            'v1' || E'\n' || context_deployment::text || E'\n' || p_tenant_id::text || E'\n'
            || p_stage || E'\n' || p_event_id::text || E'\n' || p_event_type || E'\n'
            || p_schema_version::text || E'\n' || p_message_id::text || E'\n'
            || pg_catalog.encode(p_event_payload_hash, 'hex') || E'\n' || p_result::text || E'\n'
            || COALESCE(p_outbox_id::text, '') || E'\n' || COALESCE(p_outbox_topic, '') || E'\n'
            || COALESCE(pg_catalog.encode(extensions.digest(p_outbox_payload, 'sha256'), 'hex'), '') || E'\n',
            'UTF8'
        ), 'sha256'
    );

    inserted := messaging.claim_inbox(
        p_tenant_id, consumer_name, p_event_id, p_event_type,
        p_schema_version, p_message_id, p_event_payload_hash
    );
    IF NOT inserted THEN
        SELECT candidate.* INTO STRICT stored
          FROM messaging.pipeline_stage_receipts AS candidate
         WHERE candidate.deployment_id = context_deployment
           AND candidate.consumer = consumer_name
           AND candidate.event_id = p_event_id;
        IF stored.tenant_id <> p_tenant_id OR stored.message_id <> p_message_id
           OR stored.event_payload_hash <> p_event_payload_hash
           OR stored.stage_request_hash <> claim_hash THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'pipeline stage replay conflict';
        END IF;
        RETURN 'replay';
    END IF;

    SELECT candidate.* INTO target
      FROM messaging.messages AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.id = p_message_id
     FOR UPDATE OF candidate;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'pipeline message unavailable';
    END IF;

    outcome := p_result ->> 'outcome';
    reason_code := p_result ->> 'reason_code';
    IF reason_code IS NULL OR reason_code !~ '^[A-Za-z][A-Za-z0-9_.-]{1,127}$' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid pipeline reason';
    END IF;

    IF p_stage = 'compliance' THEN
        IF p_result - ARRAY['outcome', 'reason_code', 'snapshot_id', 'policy_version'] <> '{}'::jsonb
           OR outcome NOT IN ('invalid', 'blocked', 'cleared') THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid compliance result';
        END IF;
        BEGIN snapshot_id := NULLIF(p_result ->> 'snapshot_id', '')::uuid;
        EXCEPTION WHEN invalid_text_representation THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid compliance snapshot';
        END;
        policy_version := NULLIF(p_result ->> 'policy_version', '');
        SELECT candidate.snapshot_id, candidate.decision, candidate.reason_code, candidate.policy_version
          INTO latest_snapshot_id, latest_decision, latest_reason, latest_policy
          FROM compliance.pipeline_message_decision_v1(p_tenant_id, p_message_id) AS candidate;
        IF outcome = 'cleared' THEN
            IF latest_decision IS DISTINCT FROM 'allow' OR snapshot_id IS DISTINCT FROM latest_snapshot_id
               OR policy_version IS DISTINCT FROM latest_policy
               OR p_outbox_topic IS DISTINCT FROM 'messages.cleared.v1'
               OR output_event ->> 'event_type' IS DISTINCT FROM 'message.cleared'
               OR output_event -> 'payload' ->> 'compliance_snapshot_id' IS DISTINCT FROM snapshot_id::text
               OR output_event -> 'payload' ->> 'policy_version' IS DISTINCT FROM policy_version THEN
                RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'compliance allow evidence mismatch';
            END IF;
            transitioned := messaging.transition_message(
                p_tenant_id, p_message_id, 'ACCEPTED', 'VALIDATED', 'schema_validated',
                p_event_id, NULL, '{}'::jsonb, NULL, NULL, NULL
            );
            IF NOT transitioned THEN
                RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'compliance message state conflict';
            END IF;
            transitioned := messaging.transition_message(
                p_tenant_id, p_message_id, 'VALIDATED', 'CLEARED', reason_code,
                p_event_id, NULL,
                pg_catalog.jsonb_build_object('snapshot_id', snapshot_id, 'policy_version', policy_version),
                p_outbox_id, p_outbox_topic, p_outbox_payload
            );
        ELSIF outcome = 'blocked' THEN
            IF p_outbox_id IS NOT NULL OR (
                latest_decision IS NULL AND (snapshot_id IS NOT NULL OR policy_version IS NOT NULL
                    OR reason_code <> 'compliance_evidence_missing')
            ) OR (
                latest_decision IS NOT NULL AND (latest_decision = 'allow'
                    OR snapshot_id IS DISTINCT FROM latest_snapshot_id
                    OR policy_version IS DISTINCT FROM latest_policy
                    OR reason_code IS DISTINCT FROM latest_reason)
            ) THEN
                RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'compliance block evidence mismatch';
            END IF;
            transitioned := messaging.transition_message(
                p_tenant_id, p_message_id, 'ACCEPTED', 'VALIDATED', 'schema_validated',
                p_event_id, NULL, '{}'::jsonb, NULL, NULL, NULL
            );
            IF NOT transitioned THEN
                RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'compliance message state conflict';
            END IF;
            transitioned := messaging.transition_message(
                p_tenant_id, p_message_id, 'VALIDATED', 'BLOCKED', reason_code,
                p_event_id, NULL,
                pg_catalog.jsonb_build_object('snapshot_id', snapshot_id, 'policy_version', policy_version),
                NULL, NULL, NULL
            );
        ELSE
            IF p_outbox_id IS NOT NULL OR snapshot_id IS NOT NULL OR policy_version IS NOT NULL THEN
                RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid structural rejection result';
            END IF;
            transitioned := messaging.transition_message(
                p_tenant_id, p_message_id, 'ACCEPTED', 'INVALID', reason_code,
                p_event_id, NULL, '{}'::jsonb, NULL, NULL, NULL
            );
        END IF;

    ELSIF p_stage = 'quote' THEN
        IF p_result - ARRAY['outcome', 'reason_code', 'quote_id', 'provider_id', 'expires_at'] <> '{}'::jsonb
           OR outcome NOT IN ('quoted', 'no_route') THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid quote result';
        END IF;
        BEGIN
            quote_id := NULLIF(p_result ->> 'quote_id', '')::uuid;
            quote_expires_at := NULLIF(p_result ->> 'expires_at', '')::timestamptz;
        EXCEPTION WHEN invalid_text_representation OR datetime_field_overflow THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid quote snapshot';
        END;
        provider_value := NULLIF(p_result ->> 'provider_id', '');
        IF outcome = 'quoted' THEN
            IF target.state <> 'CLEARED' OR target.route_id IS NULL
               OR target.route_id !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
               OR provider_value IS NULL
               OR provider_value !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
               OR quote_id IS NULL OR quote_expires_at <= statement_timestamp()
               OR target.encoding IS NULL OR target.segments IS NULL
               OR target.quote_snapshot_hash IS NULL OR target.quoted_amount_minor IS NULL
               OR target.quoted_currency IS NULL
               OR p_outbox_topic IS DISTINCT FROM 'messages.quoted.v1'
               OR output_event ->> 'event_type' IS DISTINCT FROM 'message.quoted'
               OR output_event -> 'payload' ->> 'quote_id' IS DISTINCT FROM quote_id::text
               OR output_event -> 'payload' ->> 'route_id' IS DISTINCT FROM target.route_id
               OR output_event -> 'payload' ->> 'provider_id' IS DISTINCT FROM provider_value
               OR output_event -> 'payload' ->> 'encoding' IS DISTINCT FROM target.encoding
               OR output_event -> 'payload' ->> 'segments' IS DISTINCT FROM target.segments::text
               OR output_event -> 'payload' ->> 'amount' IS DISTINCT FROM target.quoted_amount_minor::text
               OR output_event -> 'payload' ->> 'currency' IS DISTINCT FROM target.quoted_currency
               OR (output_event -> 'payload' ->> 'expires_at')::timestamptz IS DISTINCT FROM quote_expires_at THEN
                RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'quote snapshot mismatch';
            END IF;
            UPDATE messaging.messages AS candidate
               SET provider_id = provider_value, updated_at = statement_timestamp()
             WHERE candidate.deployment_id = context_deployment
               AND candidate.tenant_id = p_tenant_id AND candidate.id = p_message_id;
            transitioned := messaging.transition_message(
                p_tenant_id, p_message_id, 'CLEARED', 'QUOTED', reason_code,
                p_event_id, NULL,
                pg_catalog.jsonb_build_object('quote_id', quote_id, 'expires_at', quote_expires_at),
                p_outbox_id, p_outbox_topic, p_outbox_payload
            );
        ELSE
            IF p_outbox_id IS NOT NULL OR quote_id IS NOT NULL OR provider_value IS NOT NULL
               OR quote_expires_at IS NOT NULL THEN
                RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid no-route result';
            END IF;
            transitioned := messaging.transition_message(
                p_tenant_id, p_message_id, 'CLEARED', 'NO_ROUTE', reason_code,
                p_event_id, NULL, '{}'::jsonb, NULL, NULL, NULL
            );
        END IF;

    ELSE
        IF p_result - ARRAY['outcome', 'reason_code', 'attempt_id', 'attempt_number',
                            'route_id', 'provider_id', 'deployment_epoch'] <> '{}'::jsonb
           OR outcome <> 'dispatch_ready' THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid routing result';
        END IF;
        BEGIN
            attempt_id := NULLIF(p_result ->> 'attempt_id', '')::uuid;
            attempt_number := (p_result ->> 'attempt_number')::integer;
            deployment_epoch := (p_result ->> 'deployment_epoch')::bigint;
        EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid routing claim';
        END;
        provider_value := p_result ->> 'provider_id';
        IF target.state <> 'FUNDED' OR attempt_id IS NULL OR attempt_number <> 1
           OR deployment_epoch < 1 OR p_result ->> 'route_id' IS DISTINCT FROM target.route_id
           OR provider_value IS DISTINCT FROM target.provider_id
	       OR p_outbox_topic IS DISTINCT FROM (CASE WHEN target.message_class = 'otp'
	            THEN 'messages.priority.otp.v1' ELSE 'messages.dispatch.v1' END)
           OR output_event ->> 'event_type' IS DISTINCT FROM 'message.dispatch'
           OR output_event -> 'payload' ->> 'attempt_id' IS DISTINCT FROM attempt_id::text
           OR output_event -> 'payload' ->> 'attempt_number' IS DISTINCT FROM attempt_number::text
           OR output_event -> 'payload' ->> 'route_id' IS DISTINCT FROM target.route_id
           OR output_event -> 'payload' ->> 'provider_id' IS DISTINCT FROM target.provider_id
           OR output_event -> 'payload' ->> 'message_class' IS DISTINCT FROM target.message_class
           OR output_event -> 'payload' ->> 'duplicate_policy' IS DISTINCT FROM target.duplicate_policy
           OR output_event -> 'payload' ->> 'request_hash' IS DISTINCT FROM pg_catalog.encode(target.request_hash, 'hex')
           OR output_event -> 'payload' ->> 'deployment_epoch' IS DISTINCT FROM deployment_epoch::text THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'routing dispatch claim mismatch';
        END IF;
        transitioned := messaging.transition_message(
            p_tenant_id, p_message_id, 'FUNDED', 'DISPATCH_READY', reason_code,
            p_event_id, NULL,
            pg_catalog.jsonb_build_object(
                'attempt_id', attempt_id, 'attempt_number', attempt_number,
                'route_id', target.route_id, 'provider_id', target.provider_id,
                'deployment_epoch', deployment_epoch
            ), p_outbox_id, p_outbox_topic, p_outbox_payload
        );
    END IF;

    IF NOT transitioned THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'pipeline message state conflict';
    END IF;

    INSERT INTO messaging.pipeline_stage_receipts (
        deployment_id, tenant_id, consumer, event_id, stage, message_id,
        event_payload_hash, stage_request_hash, result_state, outbox_id
    ) VALUES (
        context_deployment, p_tenant_id, consumer_name, p_event_id, p_stage, p_message_id,
        p_event_payload_hash, claim_hash,
        CASE outcome WHEN 'invalid' THEN 'INVALID' WHEN 'blocked' THEN 'BLOCKED'
             WHEN 'cleared' THEN 'CLEARED' WHEN 'no_route' THEN 'NO_ROUTE'
             WHEN 'quoted' THEN 'QUOTED' ELSE 'DISPATCH_READY' END,
        p_outbox_id
    );
    RETURN 'applied';
END;
$function$;

-- Stage names are fixed in owner-only wrappers.  Runtime roles never receive
-- EXECUTE on the generic implementation, so a broadly privileged login or a
-- changed stage parameter cannot cross the compliance/routing boundary.
CREATE FUNCTION messaging.pipeline_compliance_replayed_v1(
    p_tenant_id uuid, p_event_id uuid, p_event_payload_hash bytea
)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
    SELECT messaging.pipeline_stage_replayed_v1(
        p_tenant_id, 'compliance', p_event_id, p_event_payload_hash
    )
$function$;

CREATE FUNCTION messaging.pipeline_quote_replayed_v1(
    p_tenant_id uuid, p_event_id uuid, p_event_payload_hash bytea
)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
    SELECT messaging.pipeline_stage_replayed_v1(
        p_tenant_id, 'quote', p_event_id, p_event_payload_hash
    )
$function$;

CREATE FUNCTION messaging.pipeline_routing_replayed_v1(
    p_tenant_id uuid, p_event_id uuid, p_event_payload_hash bytea
)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
    SELECT messaging.pipeline_stage_replayed_v1(
        p_tenant_id, 'routing', p_event_id, p_event_payload_hash
    )
$function$;

CREATE FUNCTION messaging.apply_pipeline_compliance_v1(
    p_tenant_id uuid, p_event_id uuid, p_event_type text, p_schema_version integer,
    p_message_id uuid, p_event_payload_hash bytea, p_result jsonb,
    p_outbox_id uuid, p_outbox_topic text, p_outbox_payload bytea
)
RETURNS text
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
    SELECT messaging.apply_pipeline_stage_v1(
        p_tenant_id, 'compliance', p_event_id, p_event_type, p_schema_version,
        p_message_id, p_event_payload_hash, p_result,
        p_outbox_id, p_outbox_topic, p_outbox_payload
    )
$function$;

CREATE FUNCTION messaging.apply_pipeline_quote_v1(
    p_tenant_id uuid, p_event_id uuid, p_event_type text, p_schema_version integer,
    p_message_id uuid, p_event_payload_hash bytea, p_result jsonb,
    p_outbox_id uuid, p_outbox_topic text, p_outbox_payload bytea
)
RETURNS text
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
    SELECT messaging.apply_pipeline_stage_v1(
        p_tenant_id, 'quote', p_event_id, p_event_type, p_schema_version,
        p_message_id, p_event_payload_hash, p_result,
        p_outbox_id, p_outbox_topic, p_outbox_payload
    )
$function$;

CREATE FUNCTION messaging.apply_pipeline_routing_v1(
    p_tenant_id uuid, p_event_id uuid, p_event_type text, p_schema_version integer,
    p_message_id uuid, p_event_payload_hash bytea, p_result jsonb,
    p_outbox_id uuid, p_outbox_topic text, p_outbox_payload bytea
)
RETURNS text
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
    SELECT messaging.apply_pipeline_stage_v1(
        p_tenant_id, 'routing', p_event_id, p_event_type, p_schema_version,
        p_message_id, p_event_payload_hash, p_result,
        p_outbox_id, p_outbox_topic, p_outbox_payload
    )
$function$;

RESET ROLE;

REVOKE ALL ON TABLE messaging.pipeline_stage_receipts
    FROM PUBLIC, anon, authenticated, service_role, svc_control_api,
         svc_ingest, svc_compliance, svc_billing, svc_routing, svc_dlr, svc_archive;
REVOKE ALL ON FUNCTION messaging.reject_pipeline_receipt_mutation(),
    messaging.pipeline_stage_replayed_v1(uuid, text, uuid, bytea),
    messaging.apply_pipeline_stage_v1(
        uuid, text, uuid, text, integer, uuid, bytea, jsonb, uuid, text, bytea
    ),
    messaging.pipeline_compliance_replayed_v1(uuid, uuid, bytea),
    messaging.pipeline_quote_replayed_v1(uuid, uuid, bytea),
    messaging.pipeline_routing_replayed_v1(uuid, uuid, bytea),
    messaging.apply_pipeline_compliance_v1(
        uuid, uuid, text, integer, uuid, bytea, jsonb, uuid, text, bytea
    ),
    messaging.apply_pipeline_quote_v1(
        uuid, uuid, text, integer, uuid, bytea, jsonb, uuid, text, bytea
    ),
    messaging.apply_pipeline_routing_v1(
        uuid, uuid, text, integer, uuid, bytea, jsonb, uuid, text, bytea
    )
    FROM PUBLIC, anon, authenticated, service_role, svc_control_api,
         svc_ingest, svc_compliance, svc_billing, svc_routing, svc_dlr, svc_archive;

GRANT EXECUTE ON FUNCTION messaging.reject_pipeline_receipt_mutation()
    TO owner_messaging;
GRANT EXECUTE ON FUNCTION messaging.pipeline_stage_replayed_v1(uuid, text, uuid, bytea),
    messaging.apply_pipeline_stage_v1(
        uuid, text, uuid, text, integer, uuid, bytea, jsonb, uuid, text, bytea
    ) TO owner_messaging;
GRANT EXECUTE ON FUNCTION messaging.pipeline_compliance_replayed_v1(uuid, uuid, bytea),
    messaging.apply_pipeline_compliance_v1(
        uuid, uuid, text, integer, uuid, bytea, jsonb, uuid, text, bytea
    ) TO svc_compliance;
GRANT EXECUTE ON FUNCTION messaging.pipeline_quote_replayed_v1(uuid, uuid, bytea),
    messaging.pipeline_routing_replayed_v1(uuid, uuid, bytea),
    messaging.apply_pipeline_quote_v1(
        uuid, uuid, text, integer, uuid, bytea, jsonb, uuid, text, bytea
    ),
    messaging.apply_pipeline_routing_v1(
        uuid, uuid, text, integer, uuid, bytea, jsonb, uuid, text, bytea
    ) TO svc_routing;

COMMENT ON TABLE messaging.pipeline_stage_receipts IS
    'Immutable exact-result binding for compliance, quote, and routing broker events';
COMMENT ON FUNCTION messaging.apply_pipeline_stage_v1(
    uuid, text, uuid, text, integer, uuid, bytea, jsonb, uuid, text, bytea
) IS 'Atomically claims one pipeline event, applies its closed state transition, and persists its outbox result';

COMMIT;
