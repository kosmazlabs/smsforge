BEGIN;

-- Phase 5 closes the QUOTED -> FUNDED gap with one durable billing stage.
-- The pre-existing receipt table remains the immutable replay authority; its
-- closed enums are widened only for this plan-defined stage.
SET LOCAL ROLE owner_messaging;

ALTER TABLE messaging.pipeline_stage_receipts
    DROP CONSTRAINT pipeline_receipt_stage,
    DROP CONSTRAINT pipeline_receipt_state,
    DROP CONSTRAINT pipeline_receipt_outbox_shape,
    ADD CONSTRAINT pipeline_receipt_stage CHECK (
        stage IN ('compliance', 'quote', 'billing', 'routing')
    ),
    ADD CONSTRAINT pipeline_receipt_state CHECK (result_state IN (
        'INVALID', 'BLOCKED', 'CLEARED', 'NO_ROUTE', 'QUOTED',
        'FUNDED', 'INSUFFICIENT_BALANCE', 'DISPATCH_READY'
    )),
    ADD CONSTRAINT pipeline_receipt_outbox_shape CHECK (
        (result_state IN ('CLEARED', 'QUOTED', 'FUNDED', 'DISPATCH_READY')
            AND outbox_id IS NOT NULL)
        OR
        (result_state IN ('INVALID', 'BLOCKED', 'NO_ROUTE', 'INSUFFICIENT_BALANCE')
            AND outbox_id IS NULL)
    );

RESET ROLE;

-- app_authz_definer already owns the bounded wallet RPCs. This helper derives
-- the wallet from transaction-local tenant context and deliberately exposes no
-- caller-selected wallet identifier. A missing wallet is the same fail-closed
-- terminal outcome as insufficient available funds.
GRANT CREATE ON SCHEMA billing TO app_authz_definer;

SET LOCAL ROLE app_authz_definer;

CREATE FUNCTION billing.reserve_pipeline_message_v1(
    p_tenant_id uuid,
    p_hold_id uuid,
    p_quote_id uuid,
    p_amount_minor bigint,
    p_currency text,
    p_price_snapshot_hash bytea,
    p_expires_at timestamptz,
    p_actor_id uuid
)
RETURNS TABLE (reserved boolean, result_wallet_id uuid)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
    selected_wallet uuid;
    reservation_hold uuid;
    reservation_status text;
BEGIN
    IF private.current_deployment_id() IS NULL
       OR private.current_tenant_id() IS NULL
       OR private.current_tenant_id() <> p_tenant_id
       OR private.current_actor_id() IS NULL
       OR private.current_actor_id() <> p_actor_id
       OR private.current_request_id() IS NULL
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_billing', 'USAGE')
       OR p_hold_id IS NULL OR p_quote_id IS NULL
       OR p_amount_minor <= 0
       OR p_currency !~ '^[A-Z]{3}$'
       OR pg_catalog.octet_length(p_price_snapshot_hash) <> 32
       OR p_expires_at <= pg_catalog.statement_timestamp() THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid billing pipeline context';
    END IF;

    SELECT wallet.id
      INTO selected_wallet
      FROM billing.wallet_balances AS wallet
     WHERE wallet.deployment_id = private.current_deployment_id()
       AND wallet.tenant_id = p_tenant_id
       AND wallet.currency = p_currency;

    IF NOT FOUND THEN
        reserved := false;
        result_wallet_id := NULL;
        RETURN NEXT;
        RETURN;
    END IF;

    BEGIN
        SELECT reservation.result_hold_id, reservation.status
          INTO reservation_hold, reservation_status
          FROM billing.wallet_reserve(
              p_tenant_id,
              p_hold_id,
              selected_wallet,
              'message:' || p_quote_id::text,
              'quote:' || p_quote_id::text,
              p_amount_minor,
              p_currency,
              p_price_snapshot_hash,
              p_expires_at,
              p_actor_id,
              'message_quote_funding',
              pg_catalog.statement_timestamp()
          ) AS reservation;
        IF reservation_hold IS DISTINCT FROM p_hold_id
           OR reservation_status IS DISTINCT FROM 'active' THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'wallet reservation result mismatch';
        END IF;
        reserved := true;
    EXCEPTION WHEN SQLSTATE 'P0001' THEN
        reserved := false;
    END;

    result_wallet_id := selected_wallet;
    RETURN NEXT;
END;
$function$;

RESET ROLE;
REVOKE CREATE ON SCHEMA billing FROM app_authz_definer;

REVOKE ALL ON FUNCTION billing.reserve_pipeline_message_v1(
    uuid, uuid, uuid, bigint, text, bytea, timestamptz, uuid
) FROM PUBLIC, anon, authenticated, service_role, svc_control_api,
    svc_ingest, svc_compliance, svc_billing, svc_routing, svc_dlr,
    svc_archive, svc_audit_writer;
GRANT USAGE ON SCHEMA billing TO owner_messaging;
GRANT EXECUTE ON FUNCTION billing.reserve_pipeline_message_v1(
    uuid, uuid, uuid, bigint, text, bytea, timestamptz, uuid
) TO owner_messaging;

SET LOCAL ROLE owner_messaging;

CREATE FUNCTION messaging.pipeline_billing_replayed_v1(
    p_tenant_id uuid,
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
    stored messaging.pipeline_stage_receipts%ROWTYPE;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL
       OR context_tenant <> p_tenant_id
       OR context_actor IS NULL OR context_request IS NULL
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_billing', 'USAGE')
       OR p_event_id IS NULL
       OR pg_catalog.octet_length(p_event_payload_hash) <> 32 THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid billing replay context';
    END IF;

    SELECT receipt.* INTO stored
      FROM messaging.pipeline_stage_receipts AS receipt
     WHERE receipt.deployment_id = context_deployment
       AND receipt.consumer = 'pipeline.billing.v1'
       AND receipt.event_id = p_event_id;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    IF stored.tenant_id <> p_tenant_id
       OR stored.event_payload_hash <> p_event_payload_hash THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'billing event identity conflict';
    END IF;
    RETURN true;
END;
$function$;

CREATE FUNCTION messaging.apply_pipeline_billing_v1(
    p_tenant_id uuid,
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
    consumer_name constant text := 'pipeline.billing.v1';
    claim_hash bytea;
    inserted boolean;
    stored messaging.pipeline_stage_receipts%ROWTYPE;
    target messaging.messages%ROWTYPE;
    quote_history jsonb;
    output_event jsonb;
    output_payload jsonb;
    quote_id uuid;
    hold_id uuid;
    source_route text;
    source_provider text;
    source_encoding text;
    source_segments integer;
    source_amount bigint;
    source_currency text;
    source_expires_at timestamptz;
    funded_at timestamptz;
    was_reserved boolean;
    selected_wallet uuid;
    transitioned boolean;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL
       OR context_tenant <> p_tenant_id
       OR context_actor IS NULL OR context_request IS NULL
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_billing', 'USAGE')
       OR p_event_type IS DISTINCT FROM 'message.quoted' THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid billing pipeline context';
    END IF;
    IF p_schema_version <> 1 OR p_event_id IS NULL OR p_message_id IS NULL
       OR pg_catalog.octet_length(p_event_payload_hash) <> 32
       OR p_result IS NULL OR pg_catalog.jsonb_typeof(p_result) <> 'object'
       OR pg_catalog.pg_column_size(p_result) > 16384
       OR p_outbox_id IS NULL
       OR p_outbox_topic IS DISTINCT FROM 'messages.funded.v1'
       OR p_outbox_payload IS NULL
       OR pg_catalog.octet_length(p_outbox_payload) NOT BETWEEN 2 AND 1048576
       OR p_result - ARRAY[
            'reason_code', 'quote_id', 'route_id', 'provider_id', 'encoding',
            'segments', 'amount', 'currency', 'expires_at', 'hold_id', 'funded_at'
       ] <> '{}'::jsonb
       OR p_result ->> 'reason_code' IS DISTINCT FROM 'message_quote_funding' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid billing stage request';
    END IF;

    BEGIN
        quote_id := NULLIF(p_result ->> 'quote_id', '')::uuid;
        hold_id := NULLIF(p_result ->> 'hold_id', '')::uuid;
        source_segments := (p_result ->> 'segments')::integer;
        source_amount := (p_result ->> 'amount')::bigint;
        source_expires_at := (p_result ->> 'expires_at')::timestamptz;
        funded_at := (p_result ->> 'funded_at')::timestamptz;
        output_event := pg_catalog.convert_from(p_outbox_payload, 'UTF8')::jsonb;
    EXCEPTION
        WHEN invalid_text_representation OR numeric_value_out_of_range
          OR datetime_field_overflow OR character_not_in_repertoire THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid billing snapshot encoding';
        WHEN OTHERS THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid funded outbox envelope';
    END;
    source_route := p_result ->> 'route_id';
    source_provider := p_result ->> 'provider_id';
    source_encoding := p_result ->> 'encoding';
    source_currency := p_result ->> 'currency';
    output_payload := output_event -> 'payload';

    IF quote_id IS NULL OR hold_id IS NULL OR source_amount <= 0
       OR p_result ->> 'amount' !~ '^[1-9][0-9]{0,18}$'
       OR source_currency !~ '^[A-Z]{3}$'
       OR source_segments NOT BETWEEN 1 AND 255
       OR source_encoding NOT IN ('gsm7', 'gsm7_tr_nli', 'ucs2')
       OR source_route !~ '^[A-Za-z0-9._:-]{1,128}$'
       OR source_provider !~ '^[A-Za-z0-9._:-]{1,128}$'
       OR source_expires_at <= pg_catalog.statement_timestamp()
       OR funded_at < pg_catalog.statement_timestamp() - interval '5 minutes'
       OR funded_at > pg_catalog.statement_timestamp() + interval '1 minute'
       OR funded_at >= source_expires_at
       OR pg_catalog.jsonb_typeof(output_event) <> 'object'
       OR output_event ->> 'event_id' IS DISTINCT FROM p_outbox_id::text
       OR output_event ->> 'event_type' IS DISTINCT FROM 'message.funded'
       OR output_event ->> 'schema_version' IS DISTINCT FROM '1'
       OR output_event ->> 'deployment_id' IS DISTINCT FROM context_deployment::text
       OR output_event ->> 'tenant_id' IS DISTINCT FROM p_tenant_id::text
       OR output_event ->> 'aggregate_id' IS DISTINCT FROM p_message_id::text
       OR output_event ->> 'correlation_id' IS DISTINCT FROM context_request::text
       OR output_event ->> 'causation_id' IS DISTINCT FROM p_event_id::text
       OR (output_event ->> 'occurred_at')::timestamptz IS DISTINCT FROM funded_at
       OR pg_catalog.jsonb_typeof(output_payload) <> 'object'
       OR output_payload - ARRAY['message_id', 'hold_id', 'amount', 'currency', 'funded_at']
            <> '{}'::jsonb
       OR output_payload ->> 'message_id' IS DISTINCT FROM p_message_id::text
       OR output_payload ->> 'hold_id' IS DISTINCT FROM hold_id::text
       OR output_payload ->> 'amount' IS DISTINCT FROM source_amount::text
       OR output_payload ->> 'currency' IS DISTINCT FROM source_currency
       OR (output_payload ->> 'funded_at')::timestamptz IS DISTINCT FROM funded_at THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'funded event snapshot mismatch';
    END IF;

    claim_hash := extensions.digest(
        pg_catalog.convert_to(
            'billing-v1' || E'\n' || context_deployment::text || E'\n'
            || p_tenant_id::text || E'\n' || p_event_id::text || E'\n'
            || p_message_id::text || E'\n'
            || pg_catalog.encode(p_event_payload_hash, 'hex') || E'\n'
            || p_result::text || E'\n' || p_outbox_id::text || E'\n'
            || pg_catalog.encode(extensions.digest(p_outbox_payload, 'sha256'), 'hex') || E'\n',
            'UTF8'
        ),
        'sha256'
    );

    inserted := messaging.claim_inbox(
        p_tenant_id, consumer_name, p_event_id, p_event_type,
        p_schema_version, p_message_id, p_event_payload_hash
    );
    IF NOT inserted THEN
        SELECT receipt.* INTO STRICT stored
          FROM messaging.pipeline_stage_receipts AS receipt
         WHERE receipt.deployment_id = context_deployment
           AND receipt.consumer = consumer_name
           AND receipt.event_id = p_event_id;
        IF stored.tenant_id <> p_tenant_id
           OR stored.message_id <> p_message_id
           OR stored.event_payload_hash <> p_event_payload_hash
           OR stored.stage_request_hash <> claim_hash THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'billing stage replay conflict';
        END IF;
        RETURN 'replay';
    END IF;

    SELECT message.* INTO target
      FROM messaging.messages AS message
     WHERE message.deployment_id = context_deployment
       AND message.tenant_id = p_tenant_id
       AND message.id = p_message_id
     FOR UPDATE OF message;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'billing message unavailable';
    END IF;
    SELECT history.metadata INTO quote_history
      FROM messaging.message_status_history AS history
     WHERE history.deployment_id = context_deployment
       AND history.tenant_id = p_tenant_id
       AND history.message_id = p_message_id
       AND history.to_state = 'QUOTED'
     ORDER BY history.state_version DESC
     LIMIT 1;

    IF target.state <> 'QUOTED'
       OR target.route_id IS DISTINCT FROM source_route
       OR target.provider_id IS DISTINCT FROM source_provider
       OR target.encoding IS DISTINCT FROM source_encoding
       OR target.segments IS DISTINCT FROM source_segments
       OR target.quoted_amount_minor IS DISTINCT FROM source_amount
       OR target.quoted_currency IS DISTINCT FROM source_currency
       OR pg_catalog.octet_length(target.quote_snapshot_hash) <> 32
       OR quote_history IS NULL
       OR quote_history ->> 'quote_id' IS DISTINCT FROM quote_id::text
       OR (quote_history ->> 'expires_at')::timestamptz IS DISTINCT FROM source_expires_at THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'quoted message snapshot mismatch';
    END IF;

    SELECT reservation.reserved, reservation.result_wallet_id
      INTO was_reserved, selected_wallet
      FROM billing.reserve_pipeline_message_v1(
          p_tenant_id, hold_id, quote_id, source_amount, source_currency,
          target.quote_snapshot_hash, source_expires_at, context_actor
      ) AS reservation;

    IF was_reserved THEN
        transitioned := messaging.transition_message(
            p_tenant_id, p_message_id, 'QUOTED', 'FUNDED', 'message_quote_funded',
            p_event_id, NULL,
            pg_catalog.jsonb_build_object(
                'hold_id', hold_id, 'wallet_id', selected_wallet,
                'quote_id', quote_id, 'amount_minor', source_amount,
                'currency', source_currency,
                'price_snapshot_hash', pg_catalog.encode(target.quote_snapshot_hash, 'hex')
            ),
            p_outbox_id, p_outbox_topic, p_outbox_payload
        );
    ELSE
        transitioned := messaging.transition_message(
            p_tenant_id, p_message_id, 'QUOTED', 'INSUFFICIENT_BALANCE',
            'insufficient_available_balance', p_event_id, NULL,
            pg_catalog.jsonb_build_object(
                'quote_id', quote_id, 'amount_minor', source_amount,
                'currency', source_currency
            ),
            NULL, NULL, NULL
        );
    END IF;
    IF NOT transitioned THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'billing message state conflict';
    END IF;

    INSERT INTO messaging.pipeline_stage_receipts (
        deployment_id, tenant_id, consumer, event_id, stage, message_id,
        event_payload_hash, stage_request_hash, result_state, outbox_id
    ) VALUES (
        context_deployment, p_tenant_id, consumer_name, p_event_id, 'billing', p_message_id,
        p_event_payload_hash, claim_hash,
        CASE WHEN was_reserved THEN 'FUNDED' ELSE 'INSUFFICIENT_BALANCE' END,
        CASE WHEN was_reserved THEN p_outbox_id ELSE NULL END
    );
    RETURN 'applied';
END;
$function$;

RESET ROLE;

REVOKE ALL ON FUNCTION messaging.pipeline_billing_replayed_v1(uuid, uuid, bytea),
    messaging.apply_pipeline_billing_v1(
        uuid, uuid, text, integer, uuid, bytea, jsonb, uuid, text, bytea
    ) FROM PUBLIC, anon, authenticated, service_role, svc_control_api,
        svc_ingest, svc_compliance, svc_billing, svc_routing, svc_dlr,
        svc_archive, svc_audit_writer;
GRANT EXECUTE ON FUNCTION messaging.pipeline_billing_replayed_v1(uuid, uuid, bytea),
    messaging.apply_pipeline_billing_v1(
        uuid, uuid, text, integer, uuid, bytea, jsonb, uuid, text, bytea
    ) TO svc_billing;

COMMENT ON FUNCTION messaging.apply_pipeline_billing_v1(
    uuid, uuid, text, integer, uuid, bytea, jsonb, uuid, text, bytea
) IS 'Atomically binds a quoted event to its immutable snapshot, reserves a tenant wallet hold, transitions funding state, and writes the funded outbox event';

COMMIT;
