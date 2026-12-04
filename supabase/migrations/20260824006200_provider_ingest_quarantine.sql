BEGIN;

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

DO $provider_ingest_quarantine_preflight$
DECLARE
    blob_table pg_catalog.regclass := pg_catalog.to_regclass(
        'messaging.provider_ingest_blobs'
    );
    outbox_table pg_catalog.regclass := pg_catalog.to_regclass('messaging.outbox');
    store_blob_function pg_catalog.regprocedure := pg_catalog.to_regprocedure(
        'messaging.store_provider_ingest_blob_v2(uuid,uuid,text,text,text,bytea,bytea,bytea)'
    );
    actual_aggregate_values text[];
    actual_topic_values text[];
BEGIN
    SELECT pg_catalog.array_agg(capture[1] ORDER BY capture[1])
      INTO actual_aggregate_values
      FROM pg_catalog.pg_constraint AS constraint_row
      CROSS JOIN LATERAL pg_catalog.regexp_matches(
        pg_catalog.pg_get_constraintdef(constraint_row.oid),
        '''([^'']+)''::text', 'g'
      ) AS capture
     WHERE constraint_row.conrelid = outbox_table
       AND constraint_row.conname = 'outbox_aggregate'
       AND constraint_row.contype = 'c'
       AND constraint_row.convalidated
       AND pg_catalog.pg_get_constraintdef(constraint_row.oid)
            LIKE 'CHECK ((aggregate_type = ANY (ARRAY[%])))';

    SELECT pg_catalog.array_agg(capture[1] ORDER BY capture[1])
      INTO actual_topic_values
      FROM pg_catalog.pg_constraint AS constraint_row
      CROSS JOIN LATERAL pg_catalog.regexp_matches(
        pg_catalog.pg_get_constraintdef(constraint_row.oid),
        '''([^'']+)''::text', 'g'
      ) AS capture
     WHERE constraint_row.conrelid = outbox_table
       AND constraint_row.conname = 'outbox_topic'
       AND constraint_row.contype = 'c'
       AND constraint_row.convalidated
       AND pg_catalog.pg_get_constraintdef(constraint_row.oid)
            LIKE 'CHECK ((topic = ANY (ARRAY[%])))';


    IF blob_table IS NULL OR outbox_table IS NULL OR store_blob_function IS NULL
       OR pg_catalog.to_regclass('messaging.provider_ingest_quarantines') IS NOT NULL
       OR pg_catalog.to_regprocedure(
            'messaging.store_provider_ingest_quarantine_v1(uuid,uuid,text,text,text,uuid,text,timestamptz,bytea,uuid)'
       ) IS NOT NULL
       OR NOT EXISTS (
            SELECT 1
              FROM pg_catalog.pg_constraint AS constraint_row
             WHERE constraint_row.conrelid = blob_table
               AND constraint_row.conname = 'provider_ingest_blob_event_uidx'
               AND constraint_row.contype = 'u'
       )
       OR NOT EXISTS (
            SELECT 1
              FROM pg_catalog.pg_constraint AS constraint_row
             WHERE constraint_row.conrelid = outbox_table
               AND constraint_row.conname = 'outbox_aggregate'
               AND constraint_row.contype = 'c'
       )
       OR NOT EXISTS (
            SELECT 1
              FROM pg_catalog.pg_constraint AS constraint_row
             WHERE constraint_row.conrelid = outbox_table
               AND constraint_row.conname = 'outbox_topic'
               AND constraint_row.contype = 'c'
       )
       OR actual_aggregate_values IS DISTINCT FROM ARRAY[
            'attempt', 'campaign', 'delivery', 'evidence', 'export',
            'inbound', 'message', 'webhook'
       ]::text[]
       OR actual_topic_values IS DISTINCT FROM ARRAY[
            'audit.events.v1', 'audit.evidence.archived.v1',
            'campaigns.run.requested.v1', 'consents.changed.v1',
            'deliveries.received.v1', 'exports.completed.v1',
            'inbound.received.v1', 'messages.accepted.v1',
            'messages.cleared.v1', 'messages.dispatch.v1',
            'messages.funded.v1', 'messages.priority.otp.v1',
            'messages.quoted.v1', 'webhooks.pending.v1'
       ]::text[]
       OR pg_catalog.to_regprocedure('messaging.reject_append_only_mutation()') IS NULL
       OR pg_catalog.to_regprocedure('messaging.guard_outbox_update()') IS NULL THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'provider ingest quarantine preflight failed';
    END IF;
END;
$provider_ingest_quarantine_preflight$;

GRANT USAGE ON SCHEMA platform TO owner_messaging;
GRANT REFERENCES ON TABLE platform.tenants TO owner_messaging;

SET LOCAL ROLE owner_messaging;

ALTER TABLE messaging.provider_ingest_blobs
    ADD CONSTRAINT provider_ingest_blob_deployment_tenant_id_uidx
        UNIQUE (deployment_id, tenant_id, id);

ALTER TABLE messaging.outbox
    ADD CONSTRAINT outbox_deployment_tenant_id_uidx
        UNIQUE (deployment_id, tenant_id, id),
    DROP CONSTRAINT outbox_aggregate,
    DROP CONSTRAINT outbox_topic,
    ADD CONSTRAINT outbox_aggregate CHECK (
        aggregate_type IN (
            'message', 'attempt', 'delivery', 'inbound', 'webhook',
            'export', 'evidence', 'campaign', 'provider_ingest'
        )
    ),
    ADD CONSTRAINT outbox_topic CHECK (topic IN (
        'messages.accepted.v1', 'messages.cleared.v1', 'messages.quoted.v1',
        'messages.funded.v1', 'messages.dispatch.v1', 'messages.priority.otp.v1',
        'deliveries.received.v1', 'inbound.received.v1', 'consents.changed.v1',
        'audit.events.v1', 'webhooks.pending.v1',
        'exports.completed.v1', 'audit.evidence.archived.v1',
        'campaigns.run.requested.v1', 'provider.ingest.quarantined.v1'
    )),
    ADD CONSTRAINT outbox_provider_ingest_shape CHECK (
        (aggregate_type = 'provider_ingest' AND topic = 'provider.ingest.quarantined.v1')
        OR
        (aggregate_type <> 'provider_ingest' AND topic <> 'provider.ingest.quarantined.v1')
    );

CREATE TABLE messaging.provider_ingest_quarantines (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    provider_id text NOT NULL,
    callback_kind text NOT NULL,
    provider_event_key text NOT NULL,
    blob_id uuid NOT NULL,
    reason_code text NOT NULL,
    original_observed_at timestamptz NOT NULL,
    request_hash bytea NOT NULL,
    outbox_id uuid NOT NULL,
    outbox_payload_hash bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (deployment_id, id),
    CONSTRAINT provider_ingest_quarantine_tenant_fk
        FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT provider_ingest_quarantine_blob_fk
        FOREIGN KEY (deployment_id, tenant_id, blob_id)
        REFERENCES messaging.provider_ingest_blobs (deployment_id, tenant_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT provider_ingest_quarantine_outbox_fk
        FOREIGN KEY (deployment_id, tenant_id, outbox_id)
        REFERENCES messaging.outbox (deployment_id, tenant_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT provider_ingest_quarantine_event_uidx UNIQUE (
        deployment_id, tenant_id, provider_id, callback_kind, provider_event_key
    ),
    CONSTRAINT provider_ingest_quarantine_blob_uidx UNIQUE (
        deployment_id, tenant_id, blob_id
    ),
    CONSTRAINT provider_ingest_quarantine_outbox_uidx UNIQUE (
        deployment_id, tenant_id, outbox_id
    ),
    CONSTRAINT provider_ingest_quarantine_provider CHECK (
        provider_id ~ '^[A-Za-z0-9._:-]{1,128}$'
    ),
    CONSTRAINT provider_ingest_quarantine_kind CHECK (
        callback_kind IN ('delivery', 'inbound')
    ),
    CONSTRAINT provider_ingest_quarantine_event_key CHECK (
        pg_catalog.octet_length(provider_event_key) BETWEEN 1 AND 200
        AND provider_event_key !~ '[[:space:][:cntrl:]]'
    ),
    CONSTRAINT provider_ingest_quarantine_reason CHECK (
        reason_code IN (
            'UNKNOWN_DLR_STATUS',
            'UNSUPPORTED_MO_DATA_CODING',
            'INVALID_PROVIDER_SEMANTICS'
        )
    ),
    CONSTRAINT provider_ingest_quarantine_reason_kind CHECK (
        reason_code = 'INVALID_PROVIDER_SEMANTICS'
        OR (callback_kind = 'delivery' AND reason_code = 'UNKNOWN_DLR_STATUS')
        OR (callback_kind = 'inbound' AND reason_code = 'UNSUPPORTED_MO_DATA_CODING')
    ),
    CONSTRAINT provider_ingest_quarantine_request_hash CHECK (
        pg_catalog.octet_length(request_hash) = 32
        AND request_hash <> pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex')
    ),
    CONSTRAINT provider_ingest_quarantine_payload_hash CHECK (
        pg_catalog.octet_length(outbox_payload_hash) = 32
        AND outbox_payload_hash <> pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex')
    ),
    CONSTRAINT provider_ingest_quarantine_time CHECK (
        pg_catalog.isfinite(original_observed_at)
        AND pg_catalog.isfinite(created_at)
        AND original_observed_at <= created_at
    ),
    CONSTRAINT provider_ingest_quarantine_distinct_ids CHECK (
        id <> blob_id AND id <> outbox_id AND blob_id <> outbox_id
    )
);

CREATE INDEX provider_ingest_quarantine_tenant_time_idx
    ON messaging.provider_ingest_quarantines (
        deployment_id, tenant_id, created_at DESC, id
    );
CREATE INDEX provider_ingest_quarantine_reason_time_idx
    ON messaging.provider_ingest_quarantines (
        deployment_id, reason_code, created_at, id
    );

ALTER TABLE messaging.provider_ingest_quarantines ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.provider_ingest_quarantines FORCE ROW LEVEL SECURITY;

CREATE POLICY provider_ingest_quarantine_owner_context
ON messaging.provider_ingest_quarantines
FOR ALL TO owner_messaging
USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));

CREATE TRIGGER provider_ingest_quarantine_reject_mutation
BEFORE UPDATE OR DELETE ON messaging.provider_ingest_quarantines
FOR EACH ROW EXECUTE FUNCTION messaging.reject_append_only_mutation();

CREATE FUNCTION messaging.store_provider_ingest_quarantine_v1(
    p_tenant_id uuid,
    p_id uuid,
    p_provider_id text,
    p_callback_kind text,
    p_provider_event_key text,
    p_blob_id uuid,
    p_reason_code text,
    p_observed_at timestamptz,
    p_request_hash bytea,
    p_outbox_id uuid
) RETURNS TABLE (
    decision text,
    resource_id uuid,
    observed_at timestamptz,
    quarantined_at timestamptz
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
    referenced_blob messaging.provider_ingest_blobs%ROWTYPE;
    existing messaging.provider_ingest_quarantines%ROWTYPE;
    existing_outbox messaging.outbox%ROWTYPE;
    durable_created_at timestamptz;
    expected_payload bytea;
    expected_payload_hash bytea;
    expected_partition_key text;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL
       OR p_tenant_id IS NULL OR context_tenant IS DISTINCT FROM p_tenant_id
       OR context_actor IS NULL OR context_request IS NULL
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE') THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'invalid provider ingest quarantine context';
    END IF;
    IF p_id IS NULL OR p_blob_id IS NULL OR p_outbox_id IS NULL
       OR p_id = p_blob_id OR p_id = p_outbox_id OR p_blob_id = p_outbox_id
       OR p_provider_id IS NULL
       OR p_provider_id !~ '^[A-Za-z0-9._:-]{1,128}$'
       OR p_callback_kind IS NULL
       OR p_callback_kind NOT IN ('delivery', 'inbound')
       OR p_provider_event_key IS NULL
       OR pg_catalog.octet_length(p_provider_event_key) NOT BETWEEN 1 AND 200
       OR p_provider_event_key ~ '[[:space:][:cntrl:]]'
       OR p_reason_code IS NULL
       OR p_reason_code NOT IN (
            'UNKNOWN_DLR_STATUS',
            'UNSUPPORTED_MO_DATA_CODING',
            'INVALID_PROVIDER_SEMANTICS'
       )
       OR (
            p_reason_code <> 'INVALID_PROVIDER_SEMANTICS'
            AND NOT (
                (p_callback_kind = 'delivery' AND p_reason_code = 'UNKNOWN_DLR_STATUS')
                OR
                (p_callback_kind = 'inbound' AND p_reason_code = 'UNSUPPORTED_MO_DATA_CODING')
            )
       )
       OR p_observed_at IS NULL OR NOT pg_catalog.isfinite(p_observed_at)
       OR p_request_hash IS NULL OR pg_catalog.octet_length(p_request_hash) <> 32
       OR p_request_hash = pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex') THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'invalid provider ingest quarantine';
    END IF;

    -- Serialize the complete logical identity. Hash collisions only add
    -- serialization; every authority decision below still uses exact values.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            context_deployment::text || ':' || p_tenant_id::text || ':' ||
            pg_catalog.octet_length(p_provider_id)::text || ':' || p_provider_id || ':' ||
            pg_catalog.octet_length(p_callback_kind)::text || ':' || p_callback_kind || ':' ||
            pg_catalog.octet_length(p_provider_event_key)::text || ':' || p_provider_event_key,
            491889588020618061::bigint
        )
    );

    SELECT candidate.*
      INTO referenced_blob
      FROM messaging.provider_ingest_blobs AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.id = p_blob_id
       AND candidate.provider_id = p_provider_id
       AND candidate.provider_event_key = p_provider_event_key;
    IF NOT FOUND OR referenced_blob.created_at IS DISTINCT FROM p_observed_at THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'provider ingest quarantine blob identity mismatch';
    END IF;

    expected_partition_key := p_tenant_id::text || ':' || p_id::text;

    SELECT candidate.*
      INTO existing
      FROM messaging.provider_ingest_quarantines AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.provider_id = p_provider_id
       AND candidate.callback_kind = p_callback_kind
       AND candidate.provider_event_key = p_provider_event_key;
    IF FOUND THEN
        expected_payload := pg_catalog.convert_to(
            pg_catalog.jsonb_build_object(
                'event_id', existing.outbox_id,
                'event_type', 'provider.ingest_quarantined',
                'schema_version', 1,
                'deployment_id', existing.deployment_id,
                'tenant_id', existing.tenant_id,
                'aggregate_id', existing.id,
                'correlation_id', existing.id,
                'causation_id', existing.blob_id,
                'occurred_at', existing.created_at,
                'traceparent', NULL,
                'payload', pg_catalog.jsonb_build_object(
                    'quarantine_id', existing.id,
                    'blob_id', existing.blob_id,
                    'provider_id', existing.provider_id,
                    'callback_kind', existing.callback_kind,
                    'reason_code', existing.reason_code,
                    'observed_at', existing.original_observed_at,
                    'quarantined_at', existing.created_at
                )
            )::text,
            'UTF8'
        );
        expected_payload_hash := extensions.digest(expected_payload, 'sha256');

        SELECT candidate.*
          INTO existing_outbox
          FROM messaging.outbox AS candidate
         WHERE candidate.deployment_id = existing.deployment_id
           AND candidate.tenant_id = existing.tenant_id
           AND candidate.id = existing.outbox_id;

        IF existing.id IS DISTINCT FROM p_id
           OR existing.blob_id IS DISTINCT FROM p_blob_id
           OR existing.reason_code IS DISTINCT FROM p_reason_code
           OR existing.original_observed_at IS DISTINCT FROM p_observed_at
           OR existing.request_hash IS DISTINCT FROM p_request_hash
           OR existing.outbox_id IS DISTINCT FROM p_outbox_id
           OR existing.outbox_payload_hash IS DISTINCT FROM expected_payload_hash
           OR NOT FOUND
           OR existing_outbox.aggregate_type IS DISTINCT FROM 'provider_ingest'
           OR existing_outbox.aggregate_id IS DISTINCT FROM existing.id
           OR existing_outbox.topic IS DISTINCT FROM 'provider.ingest.quarantined.v1'
           OR existing_outbox.partition_key IS DISTINCT FROM expected_partition_key
           OR existing_outbox.payload IS DISTINCT FROM expected_payload
           OR extensions.digest(existing_outbox.payload, 'sha256') IS DISTINCT FROM expected_payload_hash
           OR existing_outbox.deployment_epoch IS NOT NULL
           OR existing_outbox.created_at IS DISTINCT FROM existing.created_at THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'provider ingest quarantine replay conflict';
        END IF;

        RETURN QUERY SELECT
            'replay'::text,
            existing.id,
            existing.original_observed_at,
            existing.created_at;
        RETURN;
    END IF;

    durable_created_at := statement_timestamp();
    expected_payload := pg_catalog.convert_to(
        pg_catalog.jsonb_build_object(
            'event_id', p_outbox_id,
            'event_type', 'provider.ingest_quarantined',
            'schema_version', 1,
            'deployment_id', context_deployment,
            'tenant_id', p_tenant_id,
            'aggregate_id', p_id,
            'correlation_id', p_id,
            'causation_id', p_blob_id,
            'occurred_at', durable_created_at,
            'traceparent', NULL,
            'payload', pg_catalog.jsonb_build_object(
                'quarantine_id', p_id,
                'blob_id', p_blob_id,
                'provider_id', p_provider_id,
                'callback_kind', p_callback_kind,
                'reason_code', p_reason_code,
                'observed_at', p_observed_at,
                'quarantined_at', durable_created_at
            )
        )::text,
        'UTF8'
    );
    expected_payload_hash := extensions.digest(expected_payload, 'sha256');

    INSERT INTO messaging.outbox (
        deployment_id, tenant_id, id, aggregate_type, aggregate_id,
        topic, partition_key, payload, deployment_epoch, created_at, available_at
    ) VALUES (
        context_deployment, p_tenant_id, p_outbox_id, 'provider_ingest', p_id,
        'provider.ingest.quarantined.v1', expected_partition_key, expected_payload,
        NULL, durable_created_at, durable_created_at
    );

    INSERT INTO messaging.provider_ingest_quarantines (
        deployment_id, tenant_id, id, provider_id, callback_kind,
        provider_event_key, blob_id, reason_code, original_observed_at,
        request_hash, outbox_id, outbox_payload_hash, created_at
    ) VALUES (
        context_deployment, p_tenant_id, p_id, p_provider_id, p_callback_kind,
        p_provider_event_key, p_blob_id, p_reason_code, p_observed_at,
        p_request_hash, p_outbox_id, expected_payload_hash, durable_created_at
    );

    RETURN QUERY SELECT
        'stored'::text,
        p_id,
        p_observed_at,
        durable_created_at;
END;
$function$;

RESET ROLE;

REVOKE ALL ON TABLE messaging.provider_ingest_quarantines
FROM PUBLIC, anon, authenticated, service_role, svc_control_api, svc_ingest,
     svc_compliance, svc_billing, svc_routing, svc_scheduler, svc_dlr,
     svc_archive, svc_audit_writer;

REVOKE ALL ON FUNCTION
    messaging.store_provider_ingest_quarantine_v1(
        uuid, uuid, text, text, text, uuid, text, timestamptz, bytea, uuid
    )
FROM PUBLIC, anon, authenticated, service_role, svc_control_api, svc_ingest,
     svc_compliance, svc_billing, svc_routing, svc_scheduler, svc_dlr,
     svc_archive, svc_audit_writer;

GRANT EXECUTE ON FUNCTION
    messaging.store_provider_ingest_quarantine_v1(
        uuid, uuid, text, text, text, uuid, text, timestamptz, bytea, uuid
    )
TO svc_routing;

COMMENT ON TABLE messaging.provider_ingest_quarantines IS
'Append-only tenant-scoped provider semantic quarantine bound to exact encrypted ingest evidence and one PII-free durable outbox event';

COMMENT ON COLUMN messaging.provider_ingest_quarantines.provider_event_key IS
'Secret-safe durable dedupe identity; deliberately omitted from the notification payload';

COMMENT ON COLUMN messaging.provider_ingest_quarantines.outbox_payload_hash IS
'SHA-256 of the canonical PII-free provider.ingest.quarantined.v1 envelope';

COMMENT ON FUNCTION messaging.store_provider_ingest_quarantine_v1(
    uuid, uuid, text, text, text, uuid, text, timestamptz, bytea, uuid
) IS
'Atomically stores an exact provider ingest quarantine and internally generated secret/PII-free outbox notification';

DO $provider_ingest_quarantine_postcondition$
DECLARE
    quarantine_table pg_catalog.regclass := pg_catalog.to_regclass(
        'messaging.provider_ingest_quarantines'
    );
    blob_table pg_catalog.regclass := pg_catalog.to_regclass(
        'messaging.provider_ingest_blobs'
    );
    outbox_table pg_catalog.regclass := pg_catalog.to_regclass('messaging.outbox');
    quarantine_function pg_catalog.regprocedure := pg_catalog.to_regprocedure(
        'messaging.store_provider_ingest_quarantine_v1(uuid,uuid,text,text,text,uuid,text,timestamptz,bytea,uuid)'
    );
    table_contract_matches boolean;
    function_contract_matches boolean;
    actual_aggregate_values text[];
    actual_topic_values text[];
BEGIN
    SELECT pg_catalog.array_agg(capture[1] ORDER BY capture[1])
      INTO actual_aggregate_values
      FROM pg_catalog.pg_constraint AS constraint_row
      CROSS JOIN LATERAL pg_catalog.regexp_matches(
        pg_catalog.pg_get_constraintdef(constraint_row.oid),
        '''([^'']+)''::text', 'g'
      ) AS capture
     WHERE constraint_row.conrelid = outbox_table
       AND constraint_row.conname = 'outbox_aggregate'
       AND constraint_row.contype = 'c'
       AND constraint_row.convalidated
       AND pg_catalog.pg_get_constraintdef(constraint_row.oid)
            LIKE 'CHECK ((aggregate_type = ANY (ARRAY[%])))';

    SELECT pg_catalog.array_agg(capture[1] ORDER BY capture[1])
      INTO actual_topic_values
      FROM pg_catalog.pg_constraint AS constraint_row
      CROSS JOIN LATERAL pg_catalog.regexp_matches(
        pg_catalog.pg_get_constraintdef(constraint_row.oid),
        '''([^'']+)''::text', 'g'
      ) AS capture
     WHERE constraint_row.conrelid = outbox_table
       AND constraint_row.conname = 'outbox_topic'
       AND constraint_row.contype = 'c'
       AND constraint_row.convalidated
       AND pg_catalog.pg_get_constraintdef(constraint_row.oid)
            LIKE 'CHECK ((topic = ANY (ARRAY[%])))';


    IF quarantine_table IS NULL OR quarantine_function IS NULL THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'provider ingest quarantine postcondition failed';
    END IF;

    SELECT relation.relrowsecurity
       AND relation.relforcerowsecurity
       AND owner_role.rolname = 'owner_messaging'
       AND EXISTS (
            SELECT 1
              FROM pg_catalog.pg_constraint AS constraint_row
             WHERE constraint_row.conrelid = quarantine_table
               AND constraint_row.conname = 'provider_ingest_quarantine_event_uidx'
               AND constraint_row.contype = 'u'
       )
       AND EXISTS (
            SELECT 1
              FROM pg_catalog.pg_constraint AS constraint_row
             WHERE constraint_row.conrelid = quarantine_table
               AND constraint_row.conname = 'provider_ingest_quarantine_blob_fk'
               AND constraint_row.contype = 'f'
       )
       AND EXISTS (
            SELECT 1
              FROM pg_catalog.pg_constraint AS constraint_row
             WHERE constraint_row.conrelid = quarantine_table
               AND constraint_row.conname = 'provider_ingest_quarantine_outbox_fk'
               AND constraint_row.contype = 'f'
       )
       AND EXISTS (
            SELECT 1
              FROM pg_catalog.pg_trigger AS trigger_row
             WHERE trigger_row.tgrelid = quarantine_table
               AND trigger_row.tgname = 'provider_ingest_quarantine_reject_mutation'
               AND NOT trigger_row.tgisinternal
       )
       AND EXISTS (
            SELECT 1
              FROM pg_catalog.pg_policies AS policy
             WHERE policy.schemaname = 'messaging'
               AND policy.tablename = 'provider_ingest_quarantines'
               AND policy.policyname = 'provider_ingest_quarantine_owner_context'
               AND policy.roles = ARRAY['owner_messaging']::name[]
       )
       AND NOT pg_catalog.has_table_privilege(
            'svc_routing', quarantine_table, 'SELECT,INSERT,UPDATE,DELETE'
       )
       AND NOT pg_catalog.has_table_privilege(
            'service_role', quarantine_table, 'SELECT,INSERT,UPDATE,DELETE'
       )
      INTO table_contract_matches
      FROM pg_catalog.pg_class AS relation
      JOIN pg_catalog.pg_roles AS owner_role ON owner_role.oid = relation.relowner
     WHERE relation.oid = quarantine_table;

    SELECT procedure.prokind = 'f'
       AND procedure.proretset
       AND procedure.prorettype = 'pg_catalog.record'::pg_catalog.regtype
       AND procedure.provolatile = 'v'
       AND procedure.prosecdef
       AND owner_role.rolname = 'owner_messaging'
       AND pg_catalog.pg_get_function_result(procedure.oid) =
            'TABLE(decision text, resource_id uuid, observed_at timestamp with time zone, quarantined_at timestamp with time zone)'
       AND EXISTS (
            SELECT 1
              FROM pg_catalog.unnest(procedure.proconfig) AS setting
             WHERE setting LIKE 'search_path=%'
               AND setting NOT LIKE '%public%'
               AND setting NOT LIKE '%$user%'
       )
       AND pg_catalog.strpos(procedure.prosrc, 'pg_advisory_xact_lock') > 0
       AND pg_catalog.strpos(procedure.prosrc, 'referenced_blob.created_at') > 0
       AND pg_catalog.strpos(procedure.prosrc, 'existing_outbox.payload') > 0
       AND pg_catalog.strpos(procedure.prosrc, 'extensions.digest') > 0
       AND pg_catalog.strpos(procedure.prosrc, 'provider_event_key') > 0
       AND pg_catalog.has_function_privilege(
            'svc_routing', quarantine_function, 'EXECUTE'
       )
       AND NOT pg_catalog.has_function_privilege(
            'anon', quarantine_function, 'EXECUTE'
       )
       AND NOT pg_catalog.has_function_privilege(
            'authenticated', quarantine_function, 'EXECUTE'
       )
       AND NOT pg_catalog.has_function_privilege(
            'service_role', quarantine_function, 'EXECUTE'
       )
       AND NOT pg_catalog.has_function_privilege(
            'svc_ingest', quarantine_function, 'EXECUTE'
       )
       AND NOT pg_catalog.has_function_privilege(
            'svc_dlr', quarantine_function, 'EXECUTE'
       )
      INTO function_contract_matches
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_roles AS owner_role ON owner_role.oid = procedure.proowner
     WHERE procedure.oid = quarantine_function;

    IF table_contract_matches IS DISTINCT FROM true
       OR function_contract_matches IS DISTINCT FROM true
       OR actual_aggregate_values IS DISTINCT FROM ARRAY[
            'attempt', 'campaign', 'delivery', 'evidence', 'export',
            'inbound', 'message', 'provider_ingest', 'webhook'
       ]::text[]
       OR actual_topic_values IS DISTINCT FROM ARRAY[
            'audit.events.v1', 'audit.evidence.archived.v1',
            'campaigns.run.requested.v1', 'consents.changed.v1',
            'deliveries.received.v1', 'exports.completed.v1',
            'inbound.received.v1', 'messages.accepted.v1',
            'messages.cleared.v1', 'messages.dispatch.v1',
            'messages.funded.v1', 'messages.priority.otp.v1',
            'messages.quoted.v1', 'provider.ingest.quarantined.v1',
            'webhooks.pending.v1'
       ]::text[]
       OR NOT EXISTS (
            SELECT 1
              FROM pg_catalog.pg_constraint AS constraint_row
             WHERE constraint_row.conrelid = blob_table
               AND constraint_row.conname = 'provider_ingest_blob_deployment_tenant_id_uidx'
               AND constraint_row.contype = 'u'
       )
       OR NOT EXISTS (
            SELECT 1
              FROM pg_catalog.pg_constraint AS constraint_row
             WHERE constraint_row.conrelid = outbox_table
               AND constraint_row.conname = 'outbox_deployment_tenant_id_uidx'
               AND constraint_row.contype = 'u'
       )
       OR NOT EXISTS (
            SELECT 1
              FROM pg_catalog.pg_constraint AS constraint_row
             WHERE constraint_row.conrelid = outbox_table
               AND constraint_row.conname = 'outbox_provider_ingest_shape'
               AND constraint_row.contype = 'c'
               AND pg_catalog.pg_get_constraintdef(constraint_row.oid)
                    LIKE '%provider.ingest.quarantined.v1%'
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'provider ingest quarantine postcondition failed';
    END IF;
END;
$provider_ingest_quarantine_postcondition$;

REVOKE REFERENCES ON TABLE platform.tenants FROM owner_messaging;
REVOKE USAGE ON SCHEMA platform FROM owner_messaging;

COMMIT;
