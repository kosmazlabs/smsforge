BEGIN;

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '120s';

DO $media_action_durability_preflight$
DECLARE
    outbox_table pg_catalog.regclass := pg_catalog.to_regclass('messaging.outbox');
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

    IF outbox_table IS NULL
       OR pg_catalog.to_regnamespace('media') IS NOT NULL
       OR EXISTS (
            SELECT 1 FROM pg_catalog.pg_roles
             WHERE rolname IN ('owner_media', 'svc_media_gateway')
       )
       OR pg_catalog.to_regprocedure(
            'media.accept_dmd_trigger_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,jsonb,jsonb,bytea,bytea,text,bytea,timestamptz,uuid)'
          ) IS NOT NULL
       OR pg_catalog.to_regprocedure(
            'media.claim_session_action_v1(uuid,text,bigint,uuid,uuid,bytea,uuid,uuid,timestamptz)'
          ) IS NOT NULL
       OR pg_catalog.to_regprocedure(
            'media.complete_session_action_v1(uuid,uuid,uuid,uuid,bytea,bytea,jsonb,timestamptz,uuid,uuid)'
          ) IS NOT NULL
       OR pg_catalog.to_regprocedure('messaging.context_matches(uuid,uuid)') IS NULL
       OR pg_catalog.to_regprocedure('messaging.guard_outbox_update()') IS NULL
       OR pg_catalog.to_regprocedure('private.current_deployment_id()') IS NULL
       OR pg_catalog.to_regprocedure('private.current_tenant_id()') IS NULL
       OR pg_catalog.to_regprocedure('private.current_actor_id()') IS NULL
       OR pg_catalog.to_regprocedure('private.current_request_id()') IS NULL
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
               AND constraint_row.conname = 'outbox_dispatch_epoch_shape'
               AND constraint_row.contype = 'c'
       )
       OR NOT EXISTS (
            SELECT 1
              FROM pg_catalog.pg_constraint AS constraint_row
             WHERE constraint_row.conrelid = outbox_table
               AND constraint_row.conname = 'outbox_provider_ingest_shape'
               AND constraint_row.contype = 'c'
       )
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
       ]::text[] THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'media action durability preflight failed';
    END IF;
END;
$media_action_durability_preflight$;

CREATE ROLE owner_media
NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE svc_media_gateway
NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT owner_media TO app_migrator;

CREATE SCHEMA media AUTHORIZATION owner_media;
REVOKE ALL ON SCHEMA media FROM PUBLIC, anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_media REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_media REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_media REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

GRANT USAGE ON SCHEMA private TO owner_media, svc_media_gateway;
GRANT EXECUTE ON FUNCTION
    private.current_deployment_id(),
    private.current_tenant_id(),
    private.current_actor_id(),
    private.current_request_id()
TO owner_media, svc_media_gateway;

GRANT USAGE ON SCHEMA extensions TO owner_media;
GRANT EXECUTE ON FUNCTION extensions.digest(bytea, text) TO owner_media;
GRANT USAGE ON SCHEMA platform TO owner_media;
GRANT REFERENCES ON TABLE platform.tenants TO owner_media;

SET LOCAL ROLE owner_messaging;

ALTER TABLE messaging.outbox
    DROP CONSTRAINT outbox_aggregate,
    DROP CONSTRAINT outbox_topic,
    DROP CONSTRAINT outbox_dispatch_epoch_shape,
    ADD CONSTRAINT outbox_aggregate CHECK (
        aggregate_type IN (
            'message', 'attempt', 'delivery', 'inbound', 'webhook',
            'export', 'evidence', 'campaign', 'provider_ingest', 'media_action'
        )
    ),
    ADD CONSTRAINT outbox_topic CHECK (topic IN (
        'messages.accepted.v1', 'messages.cleared.v1', 'messages.quoted.v1',
        'messages.funded.v1', 'messages.dispatch.v1', 'messages.priority.otp.v1',
        'deliveries.received.v1', 'inbound.received.v1', 'consents.changed.v1',
        'audit.events.v1', 'webhooks.pending.v1',
        'exports.completed.v1', 'audit.evidence.archived.v1',
        'campaigns.run.requested.v1', 'provider.ingest.quarantined.v1',
        'media.action_requested.v1', 'media.action_completed.v1'
    )),
    ADD CONSTRAINT outbox_dispatch_epoch_shape CHECK (
        (
            topic IN (
                'messages.dispatch.v1', 'messages.priority.otp.v1',
                'campaigns.run.requested.v1',
                'media.action_requested.v1', 'media.action_completed.v1'
            )
            AND deployment_epoch IS NOT NULL
            AND deployment_epoch >= 1
        )
        OR (
            topic NOT IN (
                'messages.dispatch.v1', 'messages.priority.otp.v1',
                'campaigns.run.requested.v1',
                'media.action_requested.v1', 'media.action_completed.v1'
            )
            AND deployment_epoch IS NULL
        )
    ),
    ADD CONSTRAINT outbox_media_action_shape CHECK (
        (
            aggregate_type = 'media_action'
            AND topic IN ('media.action_requested.v1', 'media.action_completed.v1')
            AND deployment_epoch IS NOT NULL
            AND deployment_epoch >= 1
        )
        OR (
            aggregate_type <> 'media_action'
            AND topic NOT IN ('media.action_requested.v1', 'media.action_completed.v1')
        )
    );

CREATE POLICY outbox_media_owner_context
ON messaging.outbox
FOR ALL TO owner_media
USING (
    messaging.context_matches(deployment_id, tenant_id)
    AND aggregate_type = 'media_action'
)
WITH CHECK (
    messaging.context_matches(deployment_id, tenant_id)
    AND aggregate_type = 'media_action'
);

GRANT USAGE ON SCHEMA messaging TO owner_media;
GRANT EXECUTE ON FUNCTION messaging.context_matches(uuid, uuid) TO owner_media;
GRANT SELECT, INSERT, REFERENCES ON TABLE messaging.outbox TO owner_media;

RESET ROLE;
SET LOCAL ROLE owner_media;

CREATE FUNCTION media.context_matches(row_deployment uuid, row_tenant uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT row_deployment = private.current_deployment_id()
       AND row_tenant = private.current_tenant_id()
$function$;

CREATE FUNCTION media.jsonb_key_count(document jsonb)
RETURNS integer
LANGUAGE sql
IMMUTABLE
STRICT
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT pg_catalog.count(*)
      FROM pg_catalog.jsonb_object_keys(document)
$function$;

CREATE FUNCTION media.valid_sha256(value bytea)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
STRICT
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT pg_catalog.octet_length(value) = 32
       AND value <> pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex')
$function$;

CREATE FUNCTION media.valid_opaque_token(value text)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
STRICT
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT pg_catalog.octet_length(value) BETWEEN 3 AND 160
       AND value ~ '^[A-Za-z0-9][A-Za-z0-9_-]{2,159}$'
$function$;

CREATE FUNCTION media.valid_slug_token(value text)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
STRICT
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT pg_catalog.octet_length(value) BETWEEN 3 AND 64
       AND value ~ '^[a-z][a-z0-9]*(-[a-z0-9]+){1,7}$'
$function$;

CREATE FUNCTION media.valid_uuid_token(value text)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
STRICT
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT value ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
$function$;

CREATE FUNCTION media.valid_timestamp_token(value text)
RETURNS boolean
LANGUAGE plpgsql
STABLE
STRICT
SECURITY INVOKER
SET search_path = ''
AS $function$
DECLARE
    parsed timestamptz;
BEGIN
    IF value !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$' THEN
        RETURN false;
    END IF;
    BEGIN
        parsed := value::timestamptz;
    EXCEPTION WHEN OTHERS THEN
        RETURN false;
    END;
    RETURN pg_catalog.isfinite(parsed);
END;
$function$;

CREATE FUNCTION media.valid_trigger_document_v1(document jsonb)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT pg_catalog.jsonb_typeof(document) = 'object'
       AND media.jsonb_key_count(document) = 19
       AND document ?& ARRAY[
            'trigger_id', 'idempotency_key', 'correlation_id', 'decision_id',
            'customer_profile_id', 'trigger_contract_id', 'result_contract_id',
            'media_kind', 'delivery_mode', 'recipient_ref', 'asset_ref',
            'consent_policy_snapshot_id', 'codec_policy_snapshot_id',
            'route_policy_snapshot_id', 'authentication_evidence_id',
            'evidence_id', 'occurred_at', 'profile_snapshot_id',
            'live_acceptance_id'
       ]
       AND NOT EXISTS (
            SELECT 1
              FROM pg_catalog.jsonb_each(document) AS item(key, value)
             WHERE pg_catalog.jsonb_typeof(item.value) <> 'string'
       )
       AND document ->> 'trigger_id' ~ '^tok_[A-Za-z0-9_-]{16,124}$'
       AND pg_catalog.octet_length(document ->> 'trigger_id') BETWEEN 20 AND 128
       AND document ->> 'idempotency_key' ~ '^idem_[A-Za-z0-9_-]{15,123}$'
       AND pg_catalog.octet_length(document ->> 'idempotency_key') BETWEEN 20 AND 128
       AND media.valid_opaque_token(document ->> 'correlation_id')
       AND media.valid_slug_token(document ->> 'decision_id')
       AND media.valid_slug_token(document ->> 'customer_profile_id')
       AND media.valid_slug_token(document ->> 'trigger_contract_id')
       AND media.valid_slug_token(document ->> 'result_contract_id')
       AND document ->> 'media_kind' IN ('audio', 'video', 'audio_video')
       AND document ->> 'delivery_mode' = 'live_session'
       AND media.valid_uuid_token(document ->> 'recipient_ref')
       AND document ->> 'asset_ref' = ''
       AND media.valid_uuid_token(document ->> 'consent_policy_snapshot_id')
       AND media.valid_uuid_token(document ->> 'codec_policy_snapshot_id')
       AND media.valid_uuid_token(document ->> 'route_policy_snapshot_id')
       AND media.valid_uuid_token(document ->> 'authentication_evidence_id')
       AND media.valid_uuid_token(document ->> 'evidence_id')
       AND media.valid_timestamp_token(document ->> 'occurred_at')
       AND media.valid_uuid_token(document ->> 'profile_snapshot_id')
       AND media.valid_slug_token(document ->> 'live_acceptance_id')
$function$;

CREATE FUNCTION media.valid_action_document_v1(document jsonb)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT pg_catalog.jsonb_typeof(document) = 'object'
       AND media.jsonb_key_count(document) = 8
       AND document ?& ARRAY[
            'action_kind', 'delivery_mode', 'media_kind', 'result_contract_id',
            'effect_binding', 'authentication_evidence_id', 'evidence_id', 'request'
       ]
       AND pg_catalog.jsonb_typeof(document -> 'action_kind') = 'string'
       AND pg_catalog.jsonb_typeof(document -> 'delivery_mode') = 'string'
       AND pg_catalog.jsonb_typeof(document -> 'media_kind') = 'string'
       AND pg_catalog.jsonb_typeof(document -> 'result_contract_id') = 'string'
       AND pg_catalog.jsonb_typeof(document -> 'authentication_evidence_id') = 'string'
       AND pg_catalog.jsonb_typeof(document -> 'evidence_id') = 'string'
       AND document ->> 'action_kind' = 'create_session'
       AND document ->> 'delivery_mode' = 'live_session'
       AND document ->> 'media_kind' IN ('audio', 'video', 'audio_video')
       AND media.valid_slug_token(document ->> 'result_contract_id')
       AND media.valid_uuid_token(document ->> 'authentication_evidence_id')
       AND media.valid_uuid_token(document ->> 'evidence_id')
       AND pg_catalog.jsonb_typeof(document -> 'effect_binding') = 'object'
       AND media.jsonb_key_count(document -> 'effect_binding') = 6
       AND (document -> 'effect_binding') ?& ARRAY[
            'decision_id', 'profile_snapshot_id', 'customer_profile_id',
            'trigger_contract_id', 'result_contract_id', 'live_acceptance_id'
       ]
       AND NOT EXISTS (
            SELECT 1
              FROM pg_catalog.jsonb_each(document -> 'effect_binding') AS item(key, value)
             WHERE pg_catalog.jsonb_typeof(item.value) <> 'string'
       )
       AND media.valid_slug_token(document #>> '{effect_binding,decision_id}')
       AND media.valid_uuid_token(document #>> '{effect_binding,profile_snapshot_id}')
       AND media.valid_slug_token(document #>> '{effect_binding,customer_profile_id}')
       AND media.valid_slug_token(document #>> '{effect_binding,trigger_contract_id}')
       AND media.valid_slug_token(document #>> '{effect_binding,result_contract_id}')
       AND media.valid_slug_token(document #>> '{effect_binding,live_acceptance_id}')
       AND pg_catalog.jsonb_typeof(document -> 'request') = 'object'
       AND media.jsonb_key_count(document -> 'request') = 15
       AND (document -> 'request') ?& ARRAY[
            'provider_id', 'profile_id', 'codec_policy_snapshot_id',
            'consent_policy_snapshot_id', 'route_policy_snapshot_id',
            'max_duration_seconds', 'answer_timeout_seconds', 'media_kind',
            'signaling', 'transport', 'security', 'audio_codec', 'video_codec',
            'origin_endpoint_token', 'destination_endpoint_token'
       ]
       AND NOT EXISTS (
            SELECT 1
              FROM pg_catalog.jsonb_each(document -> 'request') AS item(key, value)
             WHERE item.key NOT IN ('max_duration_seconds', 'answer_timeout_seconds')
               AND pg_catalog.jsonb_typeof(item.value) <> 'string'
       )
       AND pg_catalog.jsonb_typeof(document #> '{request,max_duration_seconds}') = 'number'
       AND pg_catalog.jsonb_typeof(document #> '{request,answer_timeout_seconds}') = 'number'
       AND document #>> '{request,max_duration_seconds}' ~ '^[1-9][0-9]{0,5}$'
       AND document #>> '{request,answer_timeout_seconds}' ~ '^[1-9][0-9]{0,2}$'
       AND (document #>> '{request,max_duration_seconds}')::integer BETWEEN 1 AND 604800
       AND (document #>> '{request,answer_timeout_seconds}')::integer BETWEEN 1 AND 600
       AND (document #>> '{request,answer_timeout_seconds}')::integer
            <= (document #>> '{request,max_duration_seconds}')::integer
       AND media.valid_opaque_token(document #>> '{request,provider_id}')
       AND media.valid_opaque_token(document #>> '{request,profile_id}')
       AND media.valid_uuid_token(document #>> '{request,codec_policy_snapshot_id}')
       AND media.valid_uuid_token(document #>> '{request,consent_policy_snapshot_id}')
       AND media.valid_uuid_token(document #>> '{request,route_policy_snapshot_id}')
       AND document #>> '{request,media_kind}' = document ->> 'media_kind'
       AND document #>> '{request,signaling}' IN ('sip_1pcc', 'sip_3pcc', 'webrtc')
       AND document #>> '{request,transport}' = 'rtp_rtcp'
       AND document #>> '{request,security}' IN ('srtp_sdes', 'dtls_srtp')
       AND (
            document #>> '{request,signaling}' <> 'webrtc'
            OR document #>> '{request,security}' = 'dtls_srtp'
       )
       AND (
            (document ->> 'media_kind' = 'audio'
             AND document #>> '{request,audio_codec}' IN ('pcmu', 'pcma', 'opus', 'g722')
             AND document #>> '{request,video_codec}' = '')
            OR
            (document ->> 'media_kind' = 'video'
             AND document #>> '{request,audio_codec}' = ''
             AND document #>> '{request,video_codec}' IN ('h264', 'vp8', 'vp9', 'av1'))
            OR
            (document ->> 'media_kind' = 'audio_video'
             AND document #>> '{request,audio_codec}' IN ('pcmu', 'pcma', 'opus', 'g722')
             AND document #>> '{request,video_codec}' IN ('h264', 'vp8', 'vp9', 'av1'))
       )
       AND document #>> '{request,origin_endpoint_token}'
            ~ '^[A-Za-z][A-Za-z0-9_-]{2,127}$'
       AND document #>> '{request,destination_endpoint_token}'
            ~ '^[A-Za-z][A-Za-z0-9_-]{2,127}$'
       AND document #>> '{request,origin_endpoint_token}' !~ '[0-9]{7}'
       AND document #>> '{request,destination_endpoint_token}' !~ '[0-9]{7}'
       AND document #>> '{request,origin_endpoint_token}'
            !~ '^[0-9A-Fa-f]{64}$'
       AND document #>> '{request,destination_endpoint_token}'
            !~ '^[0-9A-Fa-f]{64}$'
       AND document #>> '{request,origin_endpoint_token}'
            <> document #>> '{request,destination_endpoint_token}'
$function$;

CREATE FUNCTION media.valid_result_document_v1(document jsonb)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT pg_catalog.jsonb_typeof(document) = 'object'
       AND media.jsonb_key_count(document) = 4
       AND document ?& ARRAY[
            'outcome', 'session_state', 'canonical_error',
            'reconciliation_required'
       ]
       AND pg_catalog.jsonb_typeof(document -> 'outcome') = 'string'
       AND pg_catalog.jsonb_typeof(document -> 'session_state') = 'string'
       AND pg_catalog.jsonb_typeof(document -> 'reconciliation_required') = 'boolean'
       AND (
            (
                document ->> 'outcome' = 'accepted'
                AND document ->> 'session_state' IN ('pending', 'establishing', 'active')
                AND document -> 'canonical_error' = 'null'::jsonb
                AND (document ->> 'reconciliation_required')::boolean = false
            )
            OR
            (
                document ->> 'outcome' = 'rejected'
                AND document ->> 'session_state' = 'rejected'
                AND pg_catalog.jsonb_typeof(document -> 'canonical_error') = 'string'
                AND document ->> 'canonical_error' IN (
                    'invalid_request', 'idempotency_conflict',
                    'integration_timeout', 'rate_limited',
                    'integration_temporarily_unavailable',
                    'integration_permanently_rejected',
                    'malformed_integration_response',
                    'integration_outcome_unknown',
                    'deployment_epoch_rejected', 'replay_detected',
                    'media_session_not_found', 'media_codec_mismatch',
                    'insecure_media_transport', 'unsafe_media_endpoint',
                    'media_session_outcome_unknown', 'media_pii_forbidden',
                    'media_state_conflict', 'dmd_profile_rejected',
                    'dmd_profile_authorization_unavailable'
                )
                AND (document ->> 'reconciliation_required')::boolean = false
            )
            OR
            (
                document ->> 'outcome' = 'retryable_failure'
                AND document ->> 'session_state' = 'failed'
                AND pg_catalog.jsonb_typeof(document -> 'canonical_error') = 'string'
                AND document ->> 'canonical_error' IN (
                    'invalid_request', 'idempotency_conflict',
                    'integration_timeout', 'rate_limited',
                    'integration_temporarily_unavailable',
                    'integration_permanently_rejected',
                    'malformed_integration_response',
                    'integration_outcome_unknown',
                    'deployment_epoch_rejected', 'replay_detected',
                    'media_session_not_found', 'media_codec_mismatch',
                    'insecure_media_transport', 'unsafe_media_endpoint',
                    'media_session_outcome_unknown', 'media_pii_forbidden',
                    'media_state_conflict', 'dmd_profile_rejected',
                    'dmd_profile_authorization_unavailable'
                )
                AND (document ->> 'reconciliation_required')::boolean = false
            )
            OR
            (
                document ->> 'outcome' = 'unknown'
                AND document ->> 'session_state' = 'unknown'
                AND pg_catalog.jsonb_typeof(document -> 'canonical_error') = 'string'
                AND document ->> 'canonical_error' IN (
                    'invalid_request', 'idempotency_conflict',
                    'integration_timeout', 'rate_limited',
                    'integration_temporarily_unavailable',
                    'integration_permanently_rejected',
                    'malformed_integration_response',
                    'integration_outcome_unknown',
                    'deployment_epoch_rejected', 'replay_detected',
                    'media_session_not_found', 'media_codec_mismatch',
                    'insecure_media_transport', 'unsafe_media_endpoint',
                    'media_session_outcome_unknown', 'media_pii_forbidden',
                    'media_state_conflict', 'dmd_profile_rejected',
                    'dmd_profile_authorization_unavailable'
                )
                AND (document ->> 'reconciliation_required')::boolean = true
            )
            OR
            (
                document ->> 'outcome' = 'quarantined'
                AND document ->> 'session_state' = 'unknown'
                AND document ->> 'canonical_error' = 'idempotency_conflict'
                AND (document ->> 'reconciliation_required')::boolean = true
            )
       )
$function$;

CREATE FUNCTION media.reject_append_only_mutation()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $function$
BEGIN
    RAISE EXCEPTION USING
        ERRCODE = '55000',
        MESSAGE = 'media identity, receipt and quarantine evidence is append-only';
END;
$function$;

CREATE TABLE media.identity_registry (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    identity_id uuid NOT NULL,
    identity_kind text NOT NULL,
    action_id uuid NOT NULL,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (deployment_id, identity_id),
    CONSTRAINT media_identity_tenant_fk
        FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT media_identity_tenant_id_uidx
        UNIQUE (deployment_id, tenant_id, identity_id),
    CONSTRAINT media_identity_kind CHECK (
        identity_kind IN (
            'trigger_receipt', 'delivery_intent', 'session_action',
            'media_session', 'media_attempt', 'action_event', 'result_event',
            'semantic_quarantine', 'reconciliation_item'
        )
    ),
    CONSTRAINT media_identity_created CHECK (pg_catalog.isfinite(created_at))
);

CREATE TABLE media.dmd_trigger_receipts (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    trigger_id text NOT NULL,
    idempotency_key text NOT NULL,
    trigger_document jsonb NOT NULL,
    semantic_hash bytea NOT NULL,
    request_hash bytea NOT NULL,
    parent_intent_id uuid NOT NULL,
    action_id uuid NOT NULL,
    action_event_id uuid NOT NULL,
    accepted_at timestamptz NOT NULL,
    PRIMARY KEY (deployment_id, id),
    CONSTRAINT dmd_receipt_tenant_fk
        FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT dmd_receipt_deployment_tenant_id_uidx
        UNIQUE (deployment_id, tenant_id, id),
    CONSTRAINT dmd_receipt_trigger_uidx
        UNIQUE (deployment_id, tenant_id, trigger_id),
    CONSTRAINT dmd_receipt_idempotency_uidx
        UNIQUE (deployment_id, tenant_id, idempotency_key),
    CONSTRAINT dmd_receipt_action_uidx
        UNIQUE (deployment_id, tenant_id, action_id),
    CONSTRAINT dmd_receipt_action_event_uidx
        UNIQUE (deployment_id, tenant_id, action_event_id),
    CONSTRAINT dmd_receipt_trigger_shape CHECK (
        trigger_id ~ '^tok_[A-Za-z0-9_-]{16,124}$'
        AND pg_catalog.octet_length(trigger_id) BETWEEN 20 AND 128
        AND idempotency_key ~ '^idem_[A-Za-z0-9_-]{15,123}$'
        AND pg_catalog.octet_length(idempotency_key) BETWEEN 20 AND 128
        AND media.valid_trigger_document_v1(trigger_document)
        AND trigger_document ->> 'trigger_id' = trigger_id
        AND trigger_document ->> 'idempotency_key' = idempotency_key
    ),
    CONSTRAINT dmd_receipt_hashes CHECK (
        media.valid_sha256(semantic_hash)
        AND media.valid_sha256(request_hash)
    ),
    CONSTRAINT dmd_receipt_time CHECK (pg_catalog.isfinite(accepted_at)),
    CONSTRAINT dmd_receipt_distinct_ids CHECK (
        id <> parent_intent_id AND id <> action_id AND id <> action_event_id
        AND parent_intent_id <> action_id
        AND parent_intent_id <> action_event_id
        AND action_id <> action_event_id
    )
);

CREATE TABLE media.delivery_intents (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    receipt_id uuid NOT NULL,
    action_id uuid NOT NULL,
    trigger_id text NOT NULL,
    correlation_id text NOT NULL,
    profile_snapshot_id uuid NOT NULL,
    media_kind text NOT NULL,
    delivery_mode text NOT NULL,
    state text NOT NULL DEFAULT 'pending',
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    completed_at timestamptz,
    PRIMARY KEY (deployment_id, id),
    CONSTRAINT media_intent_tenant_fk
        FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT media_intent_receipt_fk
        FOREIGN KEY (deployment_id, tenant_id, receipt_id)
        REFERENCES media.dmd_trigger_receipts (deployment_id, tenant_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT media_intent_deployment_tenant_id_uidx
        UNIQUE (deployment_id, tenant_id, id),
    CONSTRAINT media_intent_action_uidx
        UNIQUE (deployment_id, tenant_id, action_id),
    CONSTRAINT media_intent_kind CHECK (
        media_kind IN ('audio', 'video', 'audio_video')
        AND delivery_mode = 'live_session'
    ),
    CONSTRAINT media_intent_trigger CHECK (
        trigger_id ~ '^tok_[A-Za-z0-9_-]{16,124}$'
        AND pg_catalog.octet_length(trigger_id) BETWEEN 20 AND 128
    ),
    CONSTRAINT media_intent_correlation CHECK (
        media.valid_opaque_token(correlation_id)
    ),
    CONSTRAINT media_intent_state CHECK (
        state IN ('pending', 'executing', 'reconciliation', 'completed')
    ),
    CONSTRAINT media_intent_time CHECK (
        pg_catalog.isfinite(created_at)
        AND pg_catalog.isfinite(updated_at)
        AND updated_at >= created_at
        AND (
            (completed_at IS NULL AND state <> 'completed')
            OR
            (completed_at IS NOT NULL AND state = 'completed'
             AND pg_catalog.isfinite(completed_at) AND completed_at >= created_at)
        )
    )
);

CREATE TABLE media.session_actions (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    receipt_id uuid NOT NULL,
    parent_intent_id uuid NOT NULL,
    trigger_id text NOT NULL,
    session_id uuid NOT NULL,
    attempt_id uuid NOT NULL,
    action_event_id uuid NOT NULL,
    result_event_id uuid NOT NULL,
    site_id text NOT NULL,
    deployment_epoch bigint NOT NULL,
    action_kind text NOT NULL,
    delivery_mode text NOT NULL,
    media_kind text NOT NULL,
    result_contract_id text NOT NULL,
    effect_binding jsonb NOT NULL,
    action_document jsonb NOT NULL,
    action_event_document jsonb NOT NULL,
    trigger_semantic_hash bytea NOT NULL,
    trigger_request_hash bytea NOT NULL,
    trigger_idempotency_key text NOT NULL,
    action_request_hash text NOT NULL,
    claim_hash bytea NOT NULL,
    action_outbox_id uuid NOT NULL,
    action_outbox_payload_hash bytea NOT NULL,
    state text NOT NULL DEFAULT 'pending',
    claimed_at timestamptz,
    completed_at timestamptz,
    result_hash bytea,
    result_document jsonb,
    result_outbox_id uuid,
    result_outbox_payload_hash bytea,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (deployment_id, id),
    CONSTRAINT media_action_tenant_fk
        FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT media_action_receipt_fk
        FOREIGN KEY (deployment_id, tenant_id, receipt_id)
        REFERENCES media.dmd_trigger_receipts (deployment_id, tenant_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT media_action_intent_fk
        FOREIGN KEY (deployment_id, tenant_id, parent_intent_id)
        REFERENCES media.delivery_intents (deployment_id, tenant_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT media_action_outbox_fk
        FOREIGN KEY (deployment_id, tenant_id, action_outbox_id)
        REFERENCES messaging.outbox (deployment_id, tenant_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT media_action_result_outbox_fk
        FOREIGN KEY (deployment_id, tenant_id, result_outbox_id)
        REFERENCES messaging.outbox (deployment_id, tenant_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT media_action_deployment_tenant_id_uidx
        UNIQUE (deployment_id, tenant_id, id),
    CONSTRAINT media_action_session_uidx
        UNIQUE (deployment_id, tenant_id, session_id),
    CONSTRAINT media_action_attempt_uidx
        UNIQUE (deployment_id, tenant_id, attempt_id),
    CONSTRAINT media_action_event_uidx
        UNIQUE (deployment_id, tenant_id, action_event_id),
    CONSTRAINT media_action_result_event_uidx
        UNIQUE (deployment_id, tenant_id, result_event_id),
    CONSTRAINT media_action_action_outbox_uidx
        UNIQUE (deployment_id, tenant_id, action_outbox_id),
    CONSTRAINT media_action_result_outbox_uidx
        UNIQUE (deployment_id, tenant_id, result_outbox_id),
    CONSTRAINT media_action_site CHECK (
        site_id ~ '^[a-z][a-z0-9-]{2,62}$'
        AND deployment_epoch >= 1
    ),
    CONSTRAINT media_action_kind CHECK (
        action_kind = 'create_session'
        AND delivery_mode = 'live_session'
        AND media_kind IN ('audio', 'video', 'audio_video')
    ),
    CONSTRAINT media_action_contract CHECK (
        media.valid_slug_token(result_contract_id)
        AND media.valid_action_document_v1(action_document)
        AND action_document ->> 'action_kind' = action_kind
        AND action_document ->> 'delivery_mode' = delivery_mode
        AND action_document ->> 'media_kind' = media_kind
        AND action_document ->> 'result_contract_id' = result_contract_id
        AND effect_binding = action_document -> 'effect_binding'
    ),
    CONSTRAINT media_action_event_document CHECK (
        pg_catalog.jsonb_typeof(action_event_document) = 'object'
        AND media.jsonb_key_count(action_event_document) = 25
        AND action_event_document ?& ARRAY[
            'deployment_id', 'tenant_id', 'site_id', 'deployment_epoch',
            'event_id', 'trigger_id', 'receipt_id', 'parent_intent_id',
            'action_id', 'session_id', 'attempt_id', 'result_event_id',
            'result_contract_id', 'action_kind', 'delivery_mode',
            'effect_binding', 'authentication_evidence_id', 'evidence_id',
            'media_kind', 'trigger_semantic_hash', 'trigger_request_hash',
            'trigger_idempotency_key', 'request_hash', 'claim_hash',
            'schema_version'
        ]
        AND action_event_document ->> 'deployment_id' = deployment_id::text
        AND action_event_document ->> 'tenant_id' = tenant_id::text
        AND action_event_document ->> 'site_id' = site_id
        AND action_event_document ->> 'deployment_epoch' = deployment_epoch::text
        AND action_event_document ->> 'event_id' = action_event_id::text
        AND action_event_document ->> 'trigger_id' = trigger_id
        AND action_event_document ->> 'receipt_id' = receipt_id::text
        AND action_event_document ->> 'parent_intent_id' = parent_intent_id::text
        AND action_event_document ->> 'action_id' = id::text
        AND action_event_document ->> 'session_id' = session_id::text
        AND action_event_document ->> 'attempt_id' = attempt_id::text
        AND action_event_document ->> 'result_event_id' = result_event_id::text
        AND action_event_document ->> 'result_contract_id' = result_contract_id
        AND action_event_document ->> 'action_kind' = action_kind
        AND action_event_document ->> 'delivery_mode' = delivery_mode
        AND action_event_document -> 'effect_binding' = effect_binding
        AND pg_catalog.jsonb_typeof(action_event_document -> 'deployment_epoch') = 'number'
        AND pg_catalog.jsonb_typeof(action_event_document -> 'schema_version') = 'number'
        AND action_event_document ->> 'authentication_evidence_id'
            = action_document ->> 'authentication_evidence_id'
        AND action_event_document ->> 'evidence_id'
            = action_document ->> 'evidence_id'
        AND action_event_document ->> 'media_kind' = media_kind
        AND action_event_document ->> 'trigger_semantic_hash'
            = pg_catalog.encode(trigger_semantic_hash, 'hex')
        AND action_event_document ->> 'trigger_request_hash'
            = pg_catalog.encode(trigger_request_hash, 'hex')
        AND action_event_document ->> 'trigger_idempotency_key'
            = trigger_idempotency_key
        AND action_event_document ->> 'request_hash' = action_request_hash
        AND action_event_document ->> 'claim_hash'
            = pg_catalog.encode(claim_hash, 'hex')
        AND action_event_document ->> 'schema_version' = '1'
    ),
    CONSTRAINT media_action_hashes CHECK (
        media.valid_sha256(trigger_semantic_hash)
        AND media.valid_sha256(trigger_request_hash)
        AND action_request_hash ~ '^[0-9a-f]{64}$'
        AND action_request_hash <> pg_catalog.repeat('0', 64)
        AND media.valid_sha256(claim_hash)
        AND media.valid_sha256(action_outbox_payload_hash)
        AND (result_hash IS NULL OR media.valid_sha256(result_hash))
        AND (
            result_outbox_payload_hash IS NULL
            OR media.valid_sha256(result_outbox_payload_hash)
        )
    ),
    CONSTRAINT media_action_outbox_identity CHECK (
        action_outbox_id = action_event_id
        AND (result_outbox_id IS NULL OR result_outbox_id = result_event_id)
    ),
    CONSTRAINT media_action_state CHECK (
        state IN ('pending', 'executing', 'reconciliation', 'completed')
        AND (
            (
                state = 'pending'
                AND claimed_at IS NULL AND completed_at IS NULL
                AND result_hash IS NULL AND result_document IS NULL
                AND result_outbox_id IS NULL
                AND result_outbox_payload_hash IS NULL
            )
            OR
            (
                state IN ('executing', 'reconciliation')
                AND claimed_at IS NOT NULL AND completed_at IS NULL
                AND result_hash IS NULL AND result_document IS NULL
                AND result_outbox_id IS NULL
                AND result_outbox_payload_hash IS NULL
            )
            OR
            (
                state = 'completed'
                AND claimed_at IS NOT NULL AND completed_at IS NOT NULL
                AND result_hash IS NOT NULL
                AND media.valid_result_document_v1(result_document)
                AND result_outbox_id IS NOT NULL
                AND result_outbox_payload_hash IS NOT NULL
            )
        )
    ),
    CONSTRAINT media_action_time CHECK (
        pg_catalog.isfinite(created_at)
        AND pg_catalog.isfinite(updated_at)
        AND updated_at >= created_at
        AND (claimed_at IS NULL OR (
            pg_catalog.isfinite(claimed_at) AND claimed_at >= created_at
        ))
        AND (completed_at IS NULL OR (
            pg_catalog.isfinite(completed_at)
            AND completed_at >= COALESCE(claimed_at, created_at)
        ))
    ),
    CONSTRAINT media_action_distinct_ids CHECK (
        id <> receipt_id AND id <> parent_intent_id AND id <> session_id
        AND id <> attempt_id AND id <> action_event_id AND id <> result_event_id
        AND receipt_id <> parent_intent_id AND receipt_id <> session_id
        AND receipt_id <> attempt_id AND receipt_id <> action_event_id
        AND receipt_id <> result_event_id AND parent_intent_id <> session_id
        AND parent_intent_id <> attempt_id AND parent_intent_id <> action_event_id
        AND parent_intent_id <> result_event_id AND session_id <> attempt_id
        AND session_id <> action_event_id AND session_id <> result_event_id
        AND attempt_id <> action_event_id AND attempt_id <> result_event_id
        AND action_event_id <> result_event_id
    )
);

CREATE TABLE media.semantic_quarantines (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    phase text NOT NULL,
    action_id uuid,
    selector_fingerprint bytea NOT NULL,
    conflict_fingerprint bytea NOT NULL,
    stored_semantic_hash bytea,
    observed_semantic_hash bytea,
    stored_request_hash bytea,
    observed_request_hash bytea,
    stored_claim_hash bytea,
    observed_claim_hash bytea,
    stored_result_hash bytea,
    observed_result_hash bytea,
    canonical_result_document jsonb,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (deployment_id, id),
    CONSTRAINT media_quarantine_tenant_fk
        FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT media_quarantine_action_fk
        FOREIGN KEY (deployment_id, tenant_id, action_id)
        REFERENCES media.session_actions (deployment_id, tenant_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT media_quarantine_deployment_tenant_id_uidx
        UNIQUE (deployment_id, tenant_id, id),
    CONSTRAINT media_quarantine_conflict_uidx
        UNIQUE (deployment_id, tenant_id, conflict_fingerprint),
    CONSTRAINT media_quarantine_fingerprints CHECK (
        media.valid_sha256(selector_fingerprint)
        AND media.valid_sha256(conflict_fingerprint)
    ),
    CONSTRAINT media_quarantine_shape CHECK (
        (
            phase = 'trigger_accept'
            AND stored_semantic_hash IS NOT NULL
            AND observed_semantic_hash IS NOT NULL
            AND stored_request_hash IS NOT NULL
            AND observed_request_hash IS NOT NULL
            AND stored_claim_hash IS NULL AND observed_claim_hash IS NULL
            AND stored_result_hash IS NULL AND observed_result_hash IS NULL
            AND canonical_result_document IS NULL
        )
        OR
        (
            phase = 'action_claim'
            AND stored_semantic_hash IS NULL
            AND observed_semantic_hash IS NULL
            AND stored_request_hash IS NULL
            AND observed_request_hash IS NULL
            AND stored_claim_hash IS NOT NULL
            AND observed_claim_hash IS NOT NULL
            AND stored_result_hash IS NULL AND observed_result_hash IS NULL
            AND canonical_result_document IS NULL
        )
        OR
        (
            phase = 'action_complete'
            AND stored_semantic_hash IS NULL
            AND observed_semantic_hash IS NULL
            AND stored_request_hash IS NULL
            AND observed_request_hash IS NULL
            AND stored_claim_hash IS NOT NULL
            AND observed_claim_hash IS NOT NULL
            AND (stored_result_hash IS NULL OR media.valid_sha256(stored_result_hash))
            AND observed_result_hash IS NOT NULL
            AND media.valid_result_document_v1(canonical_result_document)
        )
    ),
    CONSTRAINT media_quarantine_hashes CHECK (
        (stored_semantic_hash IS NULL OR media.valid_sha256(stored_semantic_hash))
        AND (observed_semantic_hash IS NULL OR media.valid_sha256(observed_semantic_hash))
        AND (stored_request_hash IS NULL OR media.valid_sha256(stored_request_hash))
        AND (observed_request_hash IS NULL OR media.valid_sha256(observed_request_hash))
        AND (stored_claim_hash IS NULL OR media.valid_sha256(stored_claim_hash))
        AND (observed_claim_hash IS NULL OR media.valid_sha256(observed_claim_hash))
        AND (stored_result_hash IS NULL OR media.valid_sha256(stored_result_hash))
        AND (observed_result_hash IS NULL OR media.valid_sha256(observed_result_hash))
    ),
    CONSTRAINT media_quarantine_time CHECK (pg_catalog.isfinite(created_at))
);

CREATE TABLE media.reconciliation_items (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    action_id uuid NOT NULL,
    reason_code text NOT NULL,
    observed_event_id uuid NOT NULL,
    state text NOT NULL DEFAULT 'open',
    created_at timestamptz NOT NULL,
    resolved_at timestamptz,
    PRIMARY KEY (deployment_id, id),
    CONSTRAINT media_reconciliation_tenant_fk
        FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT media_reconciliation_action_fk
        FOREIGN KEY (deployment_id, tenant_id, action_id)
        REFERENCES media.session_actions (deployment_id, tenant_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT media_reconciliation_deployment_tenant_id_uidx
        UNIQUE (deployment_id, tenant_id, id),
    CONSTRAINT media_reconciliation_action_reason_uidx
        UNIQUE (deployment_id, tenant_id, action_id, reason_code),
    CONSTRAINT media_reconciliation_reason CHECK (
        reason_code IN (
            'in_flight_replay', 'result_unknown', 'result_quarantined'
        )
    ),
    CONSTRAINT media_reconciliation_state CHECK (
        (state = 'open' AND resolved_at IS NULL)
        OR
        (state = 'resolved' AND resolved_at IS NOT NULL
         AND pg_catalog.isfinite(resolved_at) AND resolved_at >= created_at)
    ),
    CONSTRAINT media_reconciliation_time CHECK (pg_catalog.isfinite(created_at))
);

CREATE INDEX media_identity_tenant_kind_idx
    ON media.identity_registry (deployment_id, tenant_id, identity_kind, created_at, identity_id);
CREATE INDEX dmd_receipt_tenant_time_idx
    ON media.dmd_trigger_receipts (deployment_id, tenant_id, accepted_at DESC, id);
CREATE INDEX media_intent_state_time_idx
    ON media.delivery_intents (deployment_id, state, updated_at, tenant_id, id);
CREATE INDEX media_action_state_time_idx
    ON media.session_actions (deployment_id, state, updated_at, tenant_id, id);
CREATE INDEX media_quarantine_phase_time_idx
    ON media.semantic_quarantines (deployment_id, phase, created_at, tenant_id, id);
CREATE INDEX media_reconciliation_open_idx
    ON media.reconciliation_items (deployment_id, created_at, tenant_id, id)
    WHERE state = 'open';

ALTER TABLE media.identity_registry ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.identity_registry FORCE ROW LEVEL SECURITY;
ALTER TABLE media.dmd_trigger_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.dmd_trigger_receipts FORCE ROW LEVEL SECURITY;
ALTER TABLE media.delivery_intents ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.delivery_intents FORCE ROW LEVEL SECURITY;
ALTER TABLE media.session_actions ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.session_actions FORCE ROW LEVEL SECURITY;
ALTER TABLE media.semantic_quarantines ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.semantic_quarantines FORCE ROW LEVEL SECURITY;
ALTER TABLE media.reconciliation_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.reconciliation_items FORCE ROW LEVEL SECURITY;

CREATE POLICY media_identity_owner_context ON media.identity_registry
FOR ALL TO owner_media
USING (media.context_matches(deployment_id, tenant_id))
WITH CHECK (media.context_matches(deployment_id, tenant_id));
CREATE POLICY dmd_receipt_owner_context ON media.dmd_trigger_receipts
FOR ALL TO owner_media
USING (media.context_matches(deployment_id, tenant_id))
WITH CHECK (media.context_matches(deployment_id, tenant_id));
CREATE POLICY media_intent_owner_context ON media.delivery_intents
FOR ALL TO owner_media
USING (media.context_matches(deployment_id, tenant_id))
WITH CHECK (media.context_matches(deployment_id, tenant_id));
CREATE POLICY media_action_owner_context ON media.session_actions
FOR ALL TO owner_media
USING (media.context_matches(deployment_id, tenant_id))
WITH CHECK (media.context_matches(deployment_id, tenant_id));
CREATE POLICY media_quarantine_owner_context ON media.semantic_quarantines
FOR ALL TO owner_media
USING (media.context_matches(deployment_id, tenant_id))
WITH CHECK (media.context_matches(deployment_id, tenant_id));
CREATE POLICY media_reconciliation_owner_context ON media.reconciliation_items
FOR ALL TO owner_media
USING (media.context_matches(deployment_id, tenant_id))
WITH CHECK (media.context_matches(deployment_id, tenant_id));

CREATE TRIGGER media_identity_reject_mutation
BEFORE UPDATE OR DELETE ON media.identity_registry
FOR EACH ROW EXECUTE FUNCTION media.reject_append_only_mutation();
CREATE TRIGGER dmd_receipt_reject_mutation
BEFORE UPDATE OR DELETE ON media.dmd_trigger_receipts
FOR EACH ROW EXECUTE FUNCTION media.reject_append_only_mutation();
CREATE TRIGGER media_quarantine_reject_mutation
BEFORE UPDATE OR DELETE ON media.semantic_quarantines
FOR EACH ROW EXECUTE FUNCTION media.reject_append_only_mutation();
CREATE FUNCTION media.guard_delivery_intent_update()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $function$
BEGIN
    IF (pg_catalog.to_jsonb(NEW) - ARRAY['state', 'updated_at', 'completed_at'])
       IS DISTINCT FROM
       (pg_catalog.to_jsonb(OLD) - ARRAY['state', 'updated_at', 'completed_at']) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'media delivery intent identity is immutable';
    END IF;
    IF NEW IS DISTINCT FROM OLD
       AND pg_catalog.current_setting('app.media_transition', true) IS DISTINCT FROM 'on' THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'media delivery intent must use bounded media functions';
    END IF;
    IF NEW.updated_at < OLD.updated_at
       OR (OLD.completed_at IS NOT NULL
           AND NEW.completed_at IS DISTINCT FROM OLD.completed_at)
       OR (OLD.state = 'completed' AND NEW IS DISTINCT FROM OLD) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'media delivery intent time or terminal state regressed';
    END IF;
    IF NEW.state IS DISTINCT FROM OLD.state
       AND NOT (
            (OLD.state = 'pending' AND NEW.state IN ('executing', 'reconciliation', 'completed'))
            OR (OLD.state = 'executing' AND NEW.state IN ('reconciliation', 'completed'))
            OR (OLD.state = 'reconciliation' AND NEW.state = 'completed')
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'invalid media delivery intent transition';
    END IF;
    RETURN NEW;
END;
$function$;

CREATE FUNCTION media.guard_session_action_update()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $function$
BEGIN
    IF (
        pg_catalog.to_jsonb(NEW) - ARRAY[
            'state', 'claimed_at', 'completed_at', 'result_hash',
            'result_document', 'result_outbox_id',
            'result_outbox_payload_hash', 'updated_at'
        ]
    ) IS DISTINCT FROM (
        pg_catalog.to_jsonb(OLD) - ARRAY[
            'state', 'claimed_at', 'completed_at', 'result_hash',
            'result_document', 'result_outbox_id',
            'result_outbox_payload_hash', 'updated_at'
        ]
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'media session action identity and work are immutable';
    END IF;
    IF NEW IS DISTINCT FROM OLD
       AND pg_catalog.current_setting('app.media_transition', true) IS DISTINCT FROM 'on' THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'media session action must use bounded media functions';
    END IF;
    IF NEW.updated_at < OLD.updated_at
       OR (OLD.claimed_at IS NOT NULL
           AND NEW.claimed_at IS DISTINCT FROM OLD.claimed_at)
       OR (OLD.completed_at IS NOT NULL
           AND NEW.completed_at IS DISTINCT FROM OLD.completed_at)
       OR (OLD.state = 'completed' AND NEW IS DISTINCT FROM OLD) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'media session action time or terminal state regressed';
    END IF;
    IF NEW.state IS DISTINCT FROM OLD.state
       AND NOT (
            (OLD.state = 'pending' AND NEW.state = 'executing')
            OR (OLD.state = 'executing' AND NEW.state IN ('reconciliation', 'completed'))
            OR (OLD.state = 'reconciliation' AND NEW.state = 'completed')
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'invalid media session action transition';
    END IF;
    RETURN NEW;
END;
$function$;

CREATE FUNCTION media.guard_reconciliation_update()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $function$
BEGIN
    IF (
        pg_catalog.to_jsonb(NEW) - ARRAY['state', 'resolved_at']
    ) IS DISTINCT FROM (
        pg_catalog.to_jsonb(OLD) - ARRAY['state', 'resolved_at']
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'media reconciliation identity is immutable';
    END IF;
    IF NEW IS DISTINCT FROM OLD
       AND pg_catalog.current_setting('app.media_transition', true) IS DISTINCT FROM 'on' THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'media reconciliation must use bounded media functions';
    END IF;
    IF NEW.state IS DISTINCT FROM OLD.state
       AND NOT (OLD.state = 'open' AND NEW.state = 'resolved') THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'invalid media reconciliation transition';
    END IF;
    RETURN NEW;
END;
$function$;

CREATE TRIGGER media_intent_guard_update
BEFORE UPDATE ON media.delivery_intents
FOR EACH ROW EXECUTE FUNCTION media.guard_delivery_intent_update();
CREATE TRIGGER media_action_guard_update
BEFORE UPDATE ON media.session_actions
FOR EACH ROW EXECUTE FUNCTION media.guard_session_action_update();
CREATE TRIGGER media_reconciliation_guard_update
BEFORE UPDATE ON media.reconciliation_items
FOR EACH ROW EXECUTE FUNCTION media.guard_reconciliation_update();
CREATE TRIGGER media_reconciliation_reject_delete
BEFORE DELETE ON media.reconciliation_items
FOR EACH ROW EXECUTE FUNCTION media.reject_append_only_mutation();

CREATE FUNCTION media.action_requested_envelope_v1(
    event_document jsonb,
    occurred_at timestamptz
) RETURNS bytea
LANGUAGE sql
STABLE
STRICT
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT pg_catalog.convert_to(
        pg_catalog.jsonb_build_object(
            'event_id', event_document ->> 'event_id',
            'event_type', 'media.action_requested',
            'schema_version', 1,
            'deployment_id', event_document ->> 'deployment_id',
            'tenant_id', event_document ->> 'tenant_id',
            'aggregate_id', event_document ->> 'action_id',
            'correlation_id', event_document ->> 'parent_intent_id',
            'causation_id', NULL,
            'occurred_at', occurred_at,
            'traceparent', NULL,
            'payload', pg_catalog.jsonb_build_object(
                'trigger_identity_token', event_document ->> 'trigger_id',
                'trigger_receipt_id', event_document ->> 'receipt_id',
                'delivery_intent_id', event_document ->> 'parent_intent_id',
                'action_id', event_document ->> 'action_id',
                'session_id', event_document ->> 'session_id',
                'attempt_id', event_document ->> 'attempt_id',
                'result_event_id', event_document ->> 'result_event_id',
                'result_contract_id', event_document ->> 'result_contract_id',
                'action_kind', event_document ->> 'action_kind',
                'delivery_mode', event_document ->> 'delivery_mode',
                'decision_id', event_document #>> '{effect_binding,decision_id}',
                'profile_snapshot_id', event_document #>> '{effect_binding,profile_snapshot_id}',
                'customer_profile_id', event_document #>> '{effect_binding,customer_profile_id}',
                'trigger_contract_id', event_document #>> '{effect_binding,trigger_contract_id}',
                'live_acceptance_id', event_document #>> '{effect_binding,live_acceptance_id}',
                'authentication_evidence_id', event_document ->> 'authentication_evidence_id',
                'evidence_id', event_document ->> 'evidence_id',
                'media_kind', event_document ->> 'media_kind',
                'trigger_semantic_sha256', event_document ->> 'trigger_semantic_hash',
                'trigger_request_sha256', event_document ->> 'trigger_request_hash',
                'trigger_idempotency_key', event_document ->> 'trigger_idempotency_key',
                'request_sha256', event_document ->> 'request_hash',
                'claim_sha256', event_document ->> 'claim_hash',
                'site_id', event_document ->> 'site_id',
                'deployment_epoch', (event_document ->> 'deployment_epoch')::bigint
            )
        )::text,
        'UTF8'
    )
$function$;

CREATE FUNCTION media.action_completed_envelope_v1(
    event_document jsonb,
    result_hash bytea,
    result_document jsonb,
    completed_at timestamptz
) RETURNS bytea
LANGUAGE sql
STABLE
STRICT
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT pg_catalog.convert_to(
        pg_catalog.jsonb_build_object(
            'event_id', event_document ->> 'result_event_id',
            'event_type', 'media.action_completed',
            'schema_version', 1,
            'deployment_id', event_document ->> 'deployment_id',
            'tenant_id', event_document ->> 'tenant_id',
            'aggregate_id', event_document ->> 'action_id',
            'correlation_id', event_document ->> 'parent_intent_id',
            'causation_id', event_document ->> 'event_id',
            'occurred_at', completed_at,
            'traceparent', NULL,
            'payload', pg_catalog.jsonb_build_object(
                'delivery_intent_id', event_document ->> 'parent_intent_id',
                'action_id', event_document ->> 'action_id',
                'session_id', event_document ->> 'session_id',
                'attempt_id', event_document ->> 'attempt_id',
                'result_contract_id', event_document ->> 'result_contract_id',
                'action_kind', event_document ->> 'action_kind',
                'delivery_mode', event_document ->> 'delivery_mode',
                'decision_id', event_document #>> '{effect_binding,decision_id}',
                'profile_snapshot_id', event_document #>> '{effect_binding,profile_snapshot_id}',
                'customer_profile_id', event_document #>> '{effect_binding,customer_profile_id}',
                'trigger_contract_id', event_document #>> '{effect_binding,trigger_contract_id}',
                'live_acceptance_id', event_document #>> '{effect_binding,live_acceptance_id}',
                'media_kind', event_document ->> 'media_kind',
                'claim_sha256', event_document ->> 'claim_hash',
                'result_sha256', pg_catalog.encode(result_hash, 'hex'),
                'outcome', result_document ->> 'outcome',
                'session_state', result_document ->> 'session_state',
                'canonical_error', result_document -> 'canonical_error',
                'reconciliation_required',
                    (result_document ->> 'reconciliation_required')::boolean,
                'origin_site_id', event_document ->> 'site_id',
                'origin_epoch', (event_document ->> 'deployment_epoch')::bigint,
                'completed_at', completed_at
            )
        )::text,
        'UTF8'
    )
$function$;
CREATE FUNCTION media.accept_dmd_trigger_v1(
    p_tenant_id uuid,
    p_site_id text,
    p_deployment_epoch bigint,
    p_receipt_id uuid,
    p_parent_intent_id uuid,
    p_action_id uuid,
    p_session_id uuid,
    p_attempt_id uuid,
    p_action_event_id uuid,
    p_result_event_id uuid,
    p_trigger_document jsonb,
    p_action_document jsonb,
    p_semantic_hash bytea,
    p_trigger_request_hash bytea,
    p_action_request_hash text,
    p_claim_hash bytea,
    p_accepted_at timestamptz,
    p_quarantine_id uuid
) RETURNS TABLE (
    decision text,
    receipt_id uuid,
    parent_intent_id uuid,
    action_id uuid,
    action_event_id uuid,
    action_event_document jsonb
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
    by_trigger media.dmd_trigger_receipts%ROWTYPE;
    by_idempotency media.dmd_trigger_receipts%ROWTYPE;
    trigger_found boolean;
    idempotency_found boolean;
    stored_receipt media.dmd_trigger_receipts%ROWTYPE;
    stored_action media.session_actions%ROWTYPE;
    stored_outbox messaging.outbox%ROWTYPE;
    expected_payload bytea;
    expected_payload_hash bytea;
    event_document jsonb;
    computed_selector_fingerprint bytea;
    computed_conflict_fingerprint bytea;
    existing_quarantine_id uuid;
    trigger_occurred_at timestamptz;
    trigger_selector_lock bigint;
    idempotency_selector_lock bigint;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL
       OR p_tenant_id IS NULL OR context_tenant IS DISTINCT FROM p_tenant_id
       OR context_actor IS NULL OR context_request IS NULL
       OR NOT pg_catalog.pg_has_role(
            session_user, 'svc_media_gateway', 'USAGE'
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'invalid media trigger context';
    END IF;

    IF p_site_id IS NULL OR p_site_id !~ '^[a-z][a-z0-9-]{2,62}$'
       OR p_deployment_epoch IS NULL OR p_deployment_epoch < 1
       OR p_receipt_id IS NULL OR p_parent_intent_id IS NULL
       OR p_action_id IS NULL OR p_session_id IS NULL OR p_attempt_id IS NULL
       OR p_action_event_id IS NULL OR p_result_event_id IS NULL
       OR p_quarantine_id IS NULL
       OR (
            SELECT pg_catalog.count(DISTINCT value)
              FROM pg_catalog.unnest(ARRAY[
                    p_receipt_id, p_parent_intent_id, p_action_id,
                    p_session_id, p_attempt_id, p_action_event_id,
                    p_result_event_id, p_quarantine_id
              ]) AS value
          ) <> 8
       OR NOT media.valid_trigger_document_v1(p_trigger_document)
       OR NOT media.valid_action_document_v1(p_action_document)
       OR NOT media.valid_sha256(p_semantic_hash)
       OR NOT media.valid_sha256(p_trigger_request_hash)
       OR p_action_request_hash IS NULL
       OR p_action_request_hash !~ '^[0-9a-f]{64}$'
       OR p_action_request_hash = pg_catalog.repeat('0', 64)
       OR NOT media.valid_sha256(p_claim_hash)
       OR p_accepted_at IS NULL OR NOT pg_catalog.isfinite(p_accepted_at)
       OR p_accepted_at < statement_timestamp() - interval '5 minutes'
       OR p_accepted_at > statement_timestamp() + interval '30 seconds'
       OR p_trigger_document ->> 'media_kind'
            IS DISTINCT FROM p_action_document ->> 'media_kind'
       OR p_trigger_document ->> 'delivery_mode'
            IS DISTINCT FROM p_action_document ->> 'delivery_mode'
       OR p_trigger_document ->> 'result_contract_id'
            IS DISTINCT FROM p_action_document ->> 'result_contract_id'
       OR p_trigger_document ->> 'decision_id'
            IS DISTINCT FROM p_action_document #>> '{effect_binding,decision_id}'
       OR p_trigger_document ->> 'profile_snapshot_id'
            IS DISTINCT FROM p_action_document #>> '{effect_binding,profile_snapshot_id}'
       OR p_trigger_document ->> 'customer_profile_id'
            IS DISTINCT FROM p_action_document #>> '{effect_binding,customer_profile_id}'
       OR p_trigger_document ->> 'trigger_contract_id'
            IS DISTINCT FROM p_action_document #>> '{effect_binding,trigger_contract_id}'
       OR p_trigger_document ->> 'result_contract_id'
            IS DISTINCT FROM p_action_document #>> '{effect_binding,result_contract_id}'
       OR p_trigger_document ->> 'live_acceptance_id'
            IS DISTINCT FROM p_action_document #>> '{effect_binding,live_acceptance_id}'
       OR p_trigger_document ->> 'authentication_evidence_id'
            IS DISTINCT FROM p_action_document ->> 'authentication_evidence_id'
       OR p_trigger_document ->> 'evidence_id'
            IS DISTINCT FROM p_action_document ->> 'evidence_id'
       OR p_trigger_document ->> 'codec_policy_snapshot_id'
            IS DISTINCT FROM p_action_document #>> '{request,codec_policy_snapshot_id}'
       OR p_trigger_document ->> 'consent_policy_snapshot_id'
            IS DISTINCT FROM p_action_document #>> '{request,consent_policy_snapshot_id}'
       OR p_trigger_document ->> 'route_policy_snapshot_id'
            IS DISTINCT FROM p_action_document #>> '{request,route_policy_snapshot_id}' THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'invalid media trigger acceptance';
    END IF;

    trigger_occurred_at := (p_trigger_document ->> 'occurred_at')::timestamptz;
    IF trigger_occurred_at < p_accepted_at - interval '7 days'
       OR trigger_occurred_at > p_accepted_at + interval '5 minutes' THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'invalid media trigger occurrence time';
    END IF;

    trigger_selector_lock := pg_catalog.hashtextextended(
        'v1:trigger:' || context_deployment::text || ':' || p_tenant_id::text ||
        ':' || pg_catalog.octet_length(p_trigger_document ->> 'trigger_id')::text ||
        ':' || (p_trigger_document ->> 'trigger_id'),
        491889588020630001::bigint
    );
    idempotency_selector_lock := pg_catalog.hashtextextended(
        'v1:idempotency:' || context_deployment::text || ':' || p_tenant_id::text ||
        ':' || pg_catalog.octet_length(p_trigger_document ->> 'idempotency_key')::text ||
        ':' || (p_trigger_document ->> 'idempotency_key'),
        491889588020630001::bigint
    );
    PERFORM pg_catalog.pg_advisory_xact_lock(
        CASE
            WHEN trigger_selector_lock <= idempotency_selector_lock
            THEN trigger_selector_lock
            ELSE idempotency_selector_lock
        END
    );
    PERFORM pg_catalog.pg_advisory_xact_lock(
        CASE
            WHEN trigger_selector_lock >= idempotency_selector_lock
            THEN trigger_selector_lock
            ELSE idempotency_selector_lock
        END
    );

    SELECT candidate.*
      INTO by_trigger
      FROM media.dmd_trigger_receipts AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.trigger_id = p_trigger_document ->> 'trigger_id';
    trigger_found := FOUND;

    SELECT candidate.*
      INTO by_idempotency
      FROM media.dmd_trigger_receipts AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.idempotency_key = p_trigger_document ->> 'idempotency_key';
    idempotency_found := FOUND;

    IF trigger_found OR idempotency_found THEN
        IF trigger_found AND idempotency_found
           AND by_trigger.id = by_idempotency.id
           AND by_trigger.semantic_hash = p_semantic_hash
           AND by_trigger.request_hash = p_trigger_request_hash THEN
            stored_receipt := by_trigger;

            SELECT candidate.*
              INTO stored_action
              FROM media.session_actions AS candidate
             WHERE candidate.deployment_id = stored_receipt.deployment_id
               AND candidate.tenant_id = stored_receipt.tenant_id
               AND candidate.id = stored_receipt.action_id;

            expected_payload := media.action_requested_envelope_v1(
                stored_action.action_event_document,
                stored_action.created_at
            );
            expected_payload_hash := extensions.digest(expected_payload, 'sha256');

            SELECT candidate.*
              INTO stored_outbox
              FROM messaging.outbox AS candidate
             WHERE candidate.deployment_id = stored_receipt.deployment_id
               AND candidate.tenant_id = stored_receipt.tenant_id
               AND candidate.id = stored_receipt.action_event_id;

            IF NOT FOUND
               OR stored_action.id IS NULL
               OR stored_action.receipt_id IS DISTINCT FROM stored_receipt.id
               OR stored_action.parent_intent_id
                    IS DISTINCT FROM stored_receipt.parent_intent_id
               OR stored_action.action_event_id
                    IS DISTINCT FROM stored_receipt.action_event_id
               OR stored_action.trigger_semantic_hash
                    IS DISTINCT FROM stored_receipt.semantic_hash
               OR stored_action.trigger_request_hash
                    IS DISTINCT FROM stored_receipt.request_hash
               OR stored_action.action_outbox_payload_hash
                    IS DISTINCT FROM expected_payload_hash
               OR stored_outbox.aggregate_type IS DISTINCT FROM 'media_action'
               OR stored_outbox.aggregate_id IS DISTINCT FROM stored_action.id
               OR stored_outbox.topic IS DISTINCT FROM 'media.action_requested.v1'
               OR stored_outbox.partition_key IS DISTINCT FROM (
                    stored_receipt.tenant_id::text || ':' || stored_action.id::text
               )
               OR stored_outbox.payload IS DISTINCT FROM expected_payload
               OR extensions.digest(stored_outbox.payload, 'sha256')
                    IS DISTINCT FROM expected_payload_hash
               OR stored_outbox.deployment_epoch
                    IS DISTINCT FROM stored_action.deployment_epoch
               OR stored_outbox.created_at IS DISTINCT FROM stored_action.created_at THEN
                RAISE EXCEPTION USING
                    ERRCODE = '23514',
                    MESSAGE = 'media trigger replay integrity conflict';
            END IF;

            RETURN QUERY SELECT
                'same_hash_replay'::text,
                stored_receipt.id,
                stored_receipt.parent_intent_id,
                stored_receipt.action_id,
                stored_receipt.action_event_id,
                stored_action.action_event_document;
            RETURN;
        END IF;

        stored_receipt := CASE
            WHEN trigger_found THEN by_trigger
            ELSE by_idempotency
        END;
        computed_selector_fingerprint := extensions.digest(
            pg_catalog.convert_to(
                'v1:trigger_accept:' || context_deployment::text || ':' ||
                p_tenant_id::text || ':' ||
                (p_trigger_document ->> 'trigger_id') || ':' ||
                (p_trigger_document ->> 'idempotency_key'),
                'UTF8'
            ),
            'sha256'
        );
        computed_conflict_fingerprint := extensions.digest(
            pg_catalog.convert_to(
                'v1:trigger_accept:' ||
                pg_catalog.encode(computed_selector_fingerprint, 'hex') || ':' ||
                pg_catalog.encode(stored_receipt.semantic_hash, 'hex') || ':' ||
                pg_catalog.encode(p_semantic_hash, 'hex') || ':' ||
                pg_catalog.encode(stored_receipt.request_hash, 'hex') || ':' ||
                pg_catalog.encode(p_trigger_request_hash, 'hex'),
                'UTF8'
            ),
            'sha256'
        );

        SELECT candidate.id
          INTO existing_quarantine_id
          FROM media.semantic_quarantines AS candidate
         WHERE candidate.deployment_id = context_deployment
           AND candidate.tenant_id = p_tenant_id
           AND candidate.conflict_fingerprint = computed_conflict_fingerprint;

        IF NOT FOUND THEN
            INSERT INTO media.identity_registry (
                deployment_id, tenant_id, identity_id, identity_kind,
                action_id, created_at
            ) VALUES (
                context_deployment, p_tenant_id, p_quarantine_id,
                'semantic_quarantine', stored_receipt.action_id, p_accepted_at
            );
            INSERT INTO media.semantic_quarantines (
                deployment_id, tenant_id, id, phase, action_id,
                selector_fingerprint, conflict_fingerprint,
                stored_semantic_hash, observed_semantic_hash,
                stored_request_hash, observed_request_hash, created_at
            ) VALUES (
                context_deployment, p_tenant_id, p_quarantine_id,
                'trigger_accept', stored_receipt.action_id,
                computed_selector_fingerprint, computed_conflict_fingerprint,
                stored_receipt.semantic_hash, p_semantic_hash,
                stored_receipt.request_hash, p_trigger_request_hash,
                p_accepted_at
            );
        END IF;

        RETURN QUERY SELECT
            'different_hash_quarantined'::text,
            NULL::uuid, NULL::uuid, NULL::uuid, NULL::uuid, NULL::jsonb;
        RETURN;
    END IF;

    event_document := pg_catalog.jsonb_build_object(
        'deployment_id', context_deployment,
        'tenant_id', p_tenant_id,
        'site_id', p_site_id,
        'deployment_epoch', p_deployment_epoch,
        'event_id', p_action_event_id,
        'trigger_id', p_trigger_document ->> 'trigger_id',
        'receipt_id', p_receipt_id,
        'parent_intent_id', p_parent_intent_id,
        'action_id', p_action_id,
        'session_id', p_session_id,
        'attempt_id', p_attempt_id,
        'result_event_id', p_result_event_id,
        'result_contract_id', p_action_document ->> 'result_contract_id',
        'action_kind', p_action_document ->> 'action_kind',
        'delivery_mode', p_action_document ->> 'delivery_mode',
        'effect_binding', p_action_document -> 'effect_binding',
        'authentication_evidence_id',
            p_action_document ->> 'authentication_evidence_id',
        'evidence_id', p_action_document ->> 'evidence_id',
        'media_kind', p_action_document ->> 'media_kind',
        'trigger_semantic_hash', pg_catalog.encode(p_semantic_hash, 'hex'),
        'trigger_request_hash', pg_catalog.encode(p_trigger_request_hash, 'hex'),
        'trigger_idempotency_key', p_trigger_document ->> 'idempotency_key',
        'request_hash', p_action_request_hash,
        'claim_hash', pg_catalog.encode(p_claim_hash, 'hex'),
        'schema_version', 1
    );
    expected_payload := media.action_requested_envelope_v1(
        event_document, p_accepted_at
    );
    expected_payload_hash := extensions.digest(expected_payload, 'sha256');

    INSERT INTO media.identity_registry (
        deployment_id, tenant_id, identity_id, identity_kind, action_id, created_at
    )
    SELECT context_deployment, p_tenant_id, identity_row.identity_id,
           identity_row.identity_kind, p_action_id, p_accepted_at
      FROM (
        VALUES
            (p_receipt_id, 'trigger_receipt'::text),
            (p_parent_intent_id, 'delivery_intent'::text),
            (p_action_id, 'session_action'::text),
            (p_session_id, 'media_session'::text),
            (p_attempt_id, 'media_attempt'::text),
            (p_action_event_id, 'action_event'::text),
            (p_result_event_id, 'result_event'::text)
      ) AS identity_row(identity_id, identity_kind);

    INSERT INTO media.dmd_trigger_receipts (
        deployment_id, tenant_id, id, trigger_id, idempotency_key,
        trigger_document, semantic_hash, request_hash, parent_intent_id,
        action_id, action_event_id, accepted_at
    ) VALUES (
        context_deployment, p_tenant_id, p_receipt_id,
        p_trigger_document ->> 'trigger_id',
        p_trigger_document ->> 'idempotency_key',
        p_trigger_document, p_semantic_hash, p_trigger_request_hash,
        p_parent_intent_id, p_action_id, p_action_event_id, p_accepted_at
    );

    INSERT INTO media.delivery_intents (
        deployment_id, tenant_id, id, receipt_id, action_id, trigger_id,
        correlation_id, profile_snapshot_id, media_kind, delivery_mode,
        state, created_at, updated_at
    ) VALUES (
        context_deployment, p_tenant_id, p_parent_intent_id, p_receipt_id,
        p_action_id, p_trigger_document ->> 'trigger_id',
        p_trigger_document ->> 'correlation_id',
        (p_trigger_document ->> 'profile_snapshot_id')::uuid,
        p_trigger_document ->> 'media_kind',
        p_trigger_document ->> 'delivery_mode',
        'pending', p_accepted_at, p_accepted_at
    );

    INSERT INTO messaging.outbox (
        deployment_id, tenant_id, id, aggregate_type, aggregate_id,
        topic, partition_key, payload, deployment_epoch,
        created_at, available_at
    ) VALUES (
        context_deployment, p_tenant_id, p_action_event_id, 'media_action',
        p_action_id, 'media.action_requested.v1',
        p_tenant_id::text || ':' || p_action_id::text,
        expected_payload, p_deployment_epoch, p_accepted_at, p_accepted_at
    );

    INSERT INTO media.session_actions (
        deployment_id, tenant_id, id, receipt_id, parent_intent_id,
        trigger_id, session_id, attempt_id, action_event_id, result_event_id,
        site_id, deployment_epoch, action_kind, delivery_mode, media_kind,
        result_contract_id, effect_binding, action_document,
        action_event_document, trigger_semantic_hash, trigger_request_hash,
        trigger_idempotency_key, action_request_hash, claim_hash,
        action_outbox_id, action_outbox_payload_hash, state,
        created_at, updated_at
    ) VALUES (
        context_deployment, p_tenant_id, p_action_id, p_receipt_id,
        p_parent_intent_id, p_trigger_document ->> 'trigger_id',
        p_session_id, p_attempt_id, p_action_event_id, p_result_event_id,
        p_site_id, p_deployment_epoch,
        p_action_document ->> 'action_kind',
        p_action_document ->> 'delivery_mode',
        p_action_document ->> 'media_kind',
        p_action_document ->> 'result_contract_id',
        p_action_document -> 'effect_binding', p_action_document,
        event_document, p_semantic_hash, p_trigger_request_hash,
        p_trigger_document ->> 'idempotency_key',
        p_action_request_hash, p_claim_hash, p_action_event_id,
        expected_payload_hash, 'pending', p_accepted_at, p_accepted_at
    );

    RETURN QUERY SELECT
        'new'::text, p_receipt_id, p_parent_intent_id, p_action_id,
        p_action_event_id, event_document;
END;
$function$;
CREATE FUNCTION media.claim_session_action_v1(
    p_tenant_id uuid,
    p_site_id text,
    p_deployment_epoch bigint,
    p_action_id uuid,
    p_action_event_id uuid,
    p_claim_hash bytea,
    p_quarantine_id uuid,
    p_reconciliation_id uuid,
    p_claimed_at timestamptz
) RETURNS TABLE (
    decision text,
    claim_hash bytea,
    work_document jsonb,
    result_document jsonb,
    completed_at timestamptz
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
    target media.session_actions%ROWTYPE;
    target_outbox messaging.outbox%ROWTYPE;
    work jsonb;
    expected_payload bytea;
    expected_payload_hash bytea;
    computed_selector_fingerprint bytea;
    computed_conflict_fingerprint bytea;
    existing_quarantine_id uuid;
    existing_reconciliation_id uuid;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL
       OR p_tenant_id IS NULL OR context_tenant IS DISTINCT FROM p_tenant_id
       OR context_actor IS NULL OR context_request IS NULL
       OR NOT pg_catalog.pg_has_role(
            session_user, 'svc_media_gateway', 'USAGE'
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'invalid media action claim context';
    END IF;

    IF p_site_id IS NULL OR p_site_id !~ '^[a-z][a-z0-9-]{2,62}$'
       OR p_deployment_epoch IS NULL OR p_deployment_epoch < 1
       OR p_action_id IS NULL OR p_action_event_id IS NULL
       OR p_quarantine_id IS NULL OR p_reconciliation_id IS NULL
       OR p_action_id = p_action_event_id
       OR p_quarantine_id IN (
            p_action_id, p_action_event_id, p_reconciliation_id
       )
       OR p_reconciliation_id IN (p_action_id, p_action_event_id)
       OR NOT media.valid_sha256(p_claim_hash)
       OR p_claimed_at IS NULL OR NOT pg_catalog.isfinite(p_claimed_at)
       OR p_claimed_at < statement_timestamp() - interval '5 minutes'
       OR p_claimed_at > statement_timestamp() + interval '30 seconds' THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'invalid media action claim';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            context_deployment::text || ':' || p_tenant_id::text || ':' ||
            p_action_id::text,
            491889588020630002::bigint
        )
    );

    SELECT candidate.*
      INTO target
      FROM media.session_actions AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.id = p_action_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING
            ERRCODE = 'P0002',
            MESSAGE = 'media session action not found';
    END IF;

    work := pg_catalog.jsonb_build_object(
        'action_event', target.action_event_document,
        'action', target.action_document
    );

    IF target.site_id IS DISTINCT FROM p_site_id
       OR target.deployment_epoch IS DISTINCT FROM p_deployment_epoch
       OR target.action_event_id IS DISTINCT FROM p_action_event_id
       OR target.claim_hash IS DISTINCT FROM p_claim_hash THEN
        computed_selector_fingerprint := extensions.digest(
            pg_catalog.convert_to(
                'v1:action_claim:' || context_deployment::text || ':' ||
                p_tenant_id::text || ':' || p_action_id::text,
                'UTF8'
            ),
            'sha256'
        );
        computed_conflict_fingerprint := extensions.digest(
            pg_catalog.convert_to(
                'v1:action_claim:' ||
                pg_catalog.encode(computed_selector_fingerprint, 'hex') || ':' ||
                target.site_id || ':' || target.deployment_epoch::text || ':' ||
                target.action_event_id::text || ':' ||
                pg_catalog.encode(target.claim_hash, 'hex') || ':' ||
                p_site_id || ':' || p_deployment_epoch::text || ':' ||
                p_action_event_id::text || ':' ||
                pg_catalog.encode(p_claim_hash, 'hex'),
                'UTF8'
            ),
            'sha256'
        );

        SELECT candidate.id
          INTO existing_quarantine_id
          FROM media.semantic_quarantines AS candidate
         WHERE candidate.deployment_id = context_deployment
           AND candidate.tenant_id = p_tenant_id
           AND candidate.conflict_fingerprint = computed_conflict_fingerprint;

        IF NOT FOUND THEN
            INSERT INTO media.identity_registry (
                deployment_id, tenant_id, identity_id, identity_kind,
                action_id, created_at
            ) VALUES (
                context_deployment, p_tenant_id, p_quarantine_id,
                'semantic_quarantine', target.id, p_claimed_at
            );
            INSERT INTO media.semantic_quarantines (
                deployment_id, tenant_id, id, phase, action_id,
                selector_fingerprint, conflict_fingerprint,
                stored_claim_hash, observed_claim_hash, created_at
            ) VALUES (
                context_deployment, p_tenant_id, p_quarantine_id,
                'action_claim', target.id, computed_selector_fingerprint,
                computed_conflict_fingerprint, target.claim_hash, p_claim_hash,
                p_claimed_at
            );
        END IF;

        RETURN QUERY SELECT
            'different_hash_quarantined'::text,
            p_claim_hash, NULL::jsonb, NULL::jsonb, NULL::timestamptz;
        RETURN;
    END IF;

    IF target.state = 'completed' THEN
        expected_payload := media.action_completed_envelope_v1(
            target.action_event_document,
            target.result_hash,
            target.result_document,
            target.completed_at
        );
        expected_payload_hash := extensions.digest(expected_payload, 'sha256');

        SELECT candidate.*
          INTO target_outbox
          FROM messaging.outbox AS candidate
         WHERE candidate.deployment_id = target.deployment_id
           AND candidate.tenant_id = target.tenant_id
           AND candidate.id = target.result_outbox_id;

        IF NOT FOUND
           OR target.result_outbox_id IS DISTINCT FROM target.result_event_id
           OR target.result_outbox_payload_hash
                IS DISTINCT FROM expected_payload_hash
           OR target_outbox.aggregate_type IS DISTINCT FROM 'media_action'
           OR target_outbox.aggregate_id IS DISTINCT FROM target.id
           OR target_outbox.topic IS DISTINCT FROM 'media.action_completed.v1'
           OR target_outbox.partition_key IS DISTINCT FROM (
                target.tenant_id::text || ':' || target.id::text
           )
           OR target_outbox.payload IS DISTINCT FROM expected_payload
           OR extensions.digest(target_outbox.payload, 'sha256')
                IS DISTINCT FROM expected_payload_hash
           OR target_outbox.deployment_epoch
                IS DISTINCT FROM target.deployment_epoch
           OR target_outbox.created_at IS DISTINCT FROM target.completed_at THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'media completed replay integrity conflict';
        END IF;

        RETURN QUERY SELECT
            'completed_replay'::text, target.claim_hash, work,
            target.result_document, target.completed_at;
        RETURN;
    END IF;

    IF target.state IN ('executing', 'reconciliation') THEN
        SELECT candidate.id
          INTO existing_reconciliation_id
          FROM media.reconciliation_items AS candidate
         WHERE candidate.deployment_id = target.deployment_id
           AND candidate.tenant_id = target.tenant_id
           AND candidate.action_id = target.id
           AND candidate.reason_code = 'in_flight_replay';

        IF NOT FOUND THEN
            INSERT INTO media.identity_registry (
                deployment_id, tenant_id, identity_id, identity_kind,
                action_id, created_at
            ) VALUES (
                context_deployment, p_tenant_id, p_reconciliation_id,
                'reconciliation_item', target.id, p_claimed_at
            );
            INSERT INTO media.reconciliation_items (
                deployment_id, tenant_id, id, action_id, reason_code,
                observed_event_id, state, created_at
            ) VALUES (
                context_deployment, p_tenant_id, p_reconciliation_id,
                target.id, 'in_flight_replay', p_action_event_id,
                'open', p_claimed_at
            );
        END IF;

        IF target.state = 'executing' THEN
            PERFORM pg_catalog.set_config('app.media_transition', 'on', true);
            UPDATE media.session_actions
               SET state = 'reconciliation',
                   updated_at = p_claimed_at
             WHERE deployment_id = target.deployment_id
               AND tenant_id = target.tenant_id
               AND id = target.id
               AND state = 'executing';
            UPDATE media.delivery_intents
               SET state = 'reconciliation',
                   updated_at = p_claimed_at
             WHERE deployment_id = target.deployment_id
               AND tenant_id = target.tenant_id
               AND id = target.parent_intent_id
               AND state = 'executing';
            PERFORM pg_catalog.set_config('app.media_transition', 'off', true);
        END IF;

        RETURN QUERY SELECT
            'in_flight_unknown'::text, target.claim_hash, work,
            NULL::jsonb, NULL::timestamptz;
        RETURN;
    END IF;

    IF target.state <> 'pending' OR p_claimed_at < target.created_at THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'media action is not claimable';
    END IF;

    PERFORM pg_catalog.set_config('app.media_transition', 'on', true);
    UPDATE media.session_actions
       SET state = 'executing',
           claimed_at = p_claimed_at,
           updated_at = p_claimed_at
     WHERE deployment_id = target.deployment_id
       AND tenant_id = target.tenant_id
       AND id = target.id
       AND state = 'pending';
    IF NOT FOUND THEN
        RAISE EXCEPTION USING
            ERRCODE = '40001',
            MESSAGE = 'media action claim race';
    END IF;
    UPDATE media.delivery_intents
       SET state = 'executing',
           updated_at = p_claimed_at
     WHERE deployment_id = target.deployment_id
       AND tenant_id = target.tenant_id
       AND id = target.parent_intent_id
       AND state = 'pending';
    IF NOT FOUND THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'media intent claim projection conflict';
    END IF;
    PERFORM pg_catalog.set_config('app.media_transition', 'off', true);

    RETURN QUERY SELECT
        'claimed'::text, target.claim_hash, work,
        NULL::jsonb, NULL::timestamptz;
END;
$function$;
CREATE FUNCTION media.complete_session_action_v1(
    p_tenant_id uuid,
    p_action_id uuid,
    p_action_event_id uuid,
    p_result_event_id uuid,
    p_claim_hash bytea,
    p_result_hash bytea,
    p_result_document jsonb,
    p_completed_at timestamptz,
    p_quarantine_id uuid,
    p_reconciliation_id uuid
) RETURNS TABLE (
    decision text,
    result_document jsonb,
    completed_at timestamptz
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
    target media.session_actions%ROWTYPE;
    target_outbox messaging.outbox%ROWTYPE;
    expected_payload bytea;
    expected_payload_hash bytea;
    computed_selector_fingerprint bytea;
    computed_conflict_fingerprint bytea;
    canonical_quarantine_result jsonb := pg_catalog.jsonb_build_object(
        'outcome', 'quarantined',
        'session_state', 'unknown',
        'canonical_error', 'idempotency_conflict',
        'reconciliation_required', true
    );
    existing_quarantine media.semantic_quarantines%ROWTYPE;
    existing_reconciliation_id uuid;
    reconciliation_reason text;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL
       OR p_tenant_id IS NULL OR context_tenant IS DISTINCT FROM p_tenant_id
       OR context_actor IS NULL OR context_request IS NULL
       OR NOT pg_catalog.pg_has_role(
            session_user, 'svc_media_gateway', 'USAGE'
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'invalid media action completion context';
    END IF;

    IF p_action_id IS NULL OR p_action_event_id IS NULL
       OR p_result_event_id IS NULL OR p_quarantine_id IS NULL
       OR p_reconciliation_id IS NULL
       OR (
            SELECT pg_catalog.count(DISTINCT value)
              FROM pg_catalog.unnest(ARRAY[
                    p_action_id, p_action_event_id, p_result_event_id,
                    p_quarantine_id, p_reconciliation_id
              ]) AS value
          ) <> 5
       OR NOT media.valid_sha256(p_claim_hash)
       OR NOT media.valid_sha256(p_result_hash)
       OR NOT media.valid_result_document_v1(p_result_document)
       OR p_completed_at IS NULL OR NOT pg_catalog.isfinite(p_completed_at)
       OR p_completed_at < statement_timestamp() - interval '5 minutes'
       OR p_completed_at > statement_timestamp() + interval '30 seconds' THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'invalid media action completion';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            context_deployment::text || ':' || p_tenant_id::text || ':' ||
            p_action_id::text,
            491889588020630003::bigint
        )
    );

    SELECT candidate.*
      INTO target
      FROM media.session_actions AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.id = p_action_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING
            ERRCODE = 'P0002',
            MESSAGE = 'media session action not found';
    END IF;

    IF p_completed_at < COALESCE(target.claimed_at, target.created_at) THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'invalid media action completion time';
    END IF;

    IF target.state = 'completed'
       AND target.action_event_id = p_action_event_id
       AND target.result_event_id = p_result_event_id
       AND target.claim_hash = p_claim_hash
       AND target.result_hash = p_result_hash
       AND target.result_document = p_result_document
       AND target.completed_at = p_completed_at THEN
        expected_payload := media.action_completed_envelope_v1(
            target.action_event_document,
            target.result_hash,
            target.result_document,
            target.completed_at
        );
        expected_payload_hash := extensions.digest(expected_payload, 'sha256');

        SELECT candidate.*
          INTO target_outbox
          FROM messaging.outbox AS candidate
         WHERE candidate.deployment_id = target.deployment_id
           AND candidate.tenant_id = target.tenant_id
           AND candidate.id = target.result_outbox_id;

        IF NOT FOUND
           OR target.result_outbox_id IS DISTINCT FROM target.result_event_id
           OR target.result_outbox_payload_hash
                IS DISTINCT FROM expected_payload_hash
           OR target_outbox.aggregate_type IS DISTINCT FROM 'media_action'
           OR target_outbox.aggregate_id IS DISTINCT FROM target.id
           OR target_outbox.topic IS DISTINCT FROM 'media.action_completed.v1'
           OR target_outbox.partition_key IS DISTINCT FROM (
                target.tenant_id::text || ':' || target.id::text
           )
           OR target_outbox.payload IS DISTINCT FROM expected_payload
           OR extensions.digest(target_outbox.payload, 'sha256')
                IS DISTINCT FROM expected_payload_hash
           OR target_outbox.deployment_epoch
                IS DISTINCT FROM target.deployment_epoch
           OR target_outbox.created_at IS DISTINCT FROM target.completed_at THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'media completion replay integrity conflict';
        END IF;

        RETURN QUERY SELECT
            'replay'::text, target.result_document, target.completed_at;
        RETURN;
    END IF;

    IF target.action_event_id IS DISTINCT FROM p_action_event_id
       OR target.result_event_id IS DISTINCT FROM p_result_event_id
       OR target.claim_hash IS DISTINCT FROM p_claim_hash
       OR target.state = 'completed' THEN
        computed_selector_fingerprint := extensions.digest(
            pg_catalog.convert_to(
                'v1:action_complete:' || context_deployment::text || ':' ||
                p_tenant_id::text || ':' || p_action_id::text,
                'UTF8'
            ),
            'sha256'
        );
        computed_conflict_fingerprint := extensions.digest(
            pg_catalog.convert_to(
                'v1:action_complete:' ||
                pg_catalog.encode(computed_selector_fingerprint, 'hex') || ':' ||
                target.action_event_id::text || ':' ||
                target.result_event_id::text || ':' ||
                pg_catalog.encode(target.claim_hash, 'hex') || ':' ||
                COALESCE(pg_catalog.encode(target.result_hash, 'hex'), '-') || ':' ||
                p_action_event_id::text || ':' || p_result_event_id::text || ':' ||
                pg_catalog.encode(p_claim_hash, 'hex') || ':' ||
                pg_catalog.encode(p_result_hash, 'hex') || ':' ||
                p_completed_at::text,
                'UTF8'
            ),
            'sha256'
        );

        SELECT candidate.*
          INTO existing_quarantine
          FROM media.semantic_quarantines AS candidate
         WHERE candidate.deployment_id = context_deployment
           AND candidate.tenant_id = p_tenant_id
           AND candidate.conflict_fingerprint = computed_conflict_fingerprint;

        IF NOT FOUND THEN
            INSERT INTO media.identity_registry (
                deployment_id, tenant_id, identity_id, identity_kind,
                action_id, created_at
            ) VALUES (
                context_deployment, p_tenant_id, p_quarantine_id,
                'semantic_quarantine', target.id, p_completed_at
            );
            INSERT INTO media.semantic_quarantines (
                deployment_id, tenant_id, id, phase, action_id,
                selector_fingerprint, conflict_fingerprint,
                stored_claim_hash, observed_claim_hash,
                stored_result_hash, observed_result_hash,
                canonical_result_document, created_at
            ) VALUES (
                context_deployment, p_tenant_id, p_quarantine_id,
                'action_complete', target.id, computed_selector_fingerprint,
                computed_conflict_fingerprint, target.claim_hash, p_claim_hash,
                target.result_hash, p_result_hash,
                canonical_quarantine_result, p_completed_at
            );
            existing_quarantine.canonical_result_document :=
                canonical_quarantine_result;
        END IF;

        SELECT candidate.id
          INTO existing_reconciliation_id
          FROM media.reconciliation_items AS candidate
         WHERE candidate.deployment_id = target.deployment_id
           AND candidate.tenant_id = target.tenant_id
           AND candidate.action_id = target.id
           AND candidate.reason_code = 'result_quarantined';
        IF NOT FOUND THEN
            INSERT INTO media.identity_registry (
                deployment_id, tenant_id, identity_id, identity_kind,
                action_id, created_at
            ) VALUES (
                context_deployment, p_tenant_id, p_reconciliation_id,
                'reconciliation_item', target.id, p_completed_at
            );
            INSERT INTO media.reconciliation_items (
                deployment_id, tenant_id, id, action_id, reason_code,
                observed_event_id, state, created_at
            ) VALUES (
                context_deployment, p_tenant_id, p_reconciliation_id,
                target.id, 'result_quarantined', p_result_event_id,
                'open', p_completed_at
            );
        END IF;

        RETURN QUERY SELECT
            'different_hash_quarantined'::text,
            existing_quarantine.canonical_result_document,
            p_completed_at;
        RETURN;
    END IF;

    IF target.state NOT IN ('executing', 'reconciliation')
       OR target.claimed_at IS NULL THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'media action completion requires a durable claim';
    END IF;

    expected_payload := media.action_completed_envelope_v1(
        target.action_event_document,
        p_result_hash,
        p_result_document,
        p_completed_at
    );
    expected_payload_hash := extensions.digest(expected_payload, 'sha256');

    INSERT INTO messaging.outbox (
        deployment_id, tenant_id, id, aggregate_type, aggregate_id,
        topic, partition_key, payload, deployment_epoch,
        created_at, available_at
    ) VALUES (
        target.deployment_id, target.tenant_id, target.result_event_id,
        'media_action', target.id, 'media.action_completed.v1',
        target.tenant_id::text || ':' || target.id::text,
        expected_payload, target.deployment_epoch,
        p_completed_at, p_completed_at
    );

    PERFORM pg_catalog.set_config('app.media_transition', 'on', true);
    UPDATE media.session_actions
       SET state = 'completed',
           completed_at = p_completed_at,
           result_hash = p_result_hash,
           result_document = p_result_document,
           result_outbox_id = target.result_event_id,
           result_outbox_payload_hash = expected_payload_hash,
           updated_at = p_completed_at
     WHERE deployment_id = target.deployment_id
       AND tenant_id = target.tenant_id
       AND id = target.id
       AND state IN ('executing', 'reconciliation');
    IF NOT FOUND THEN
        RAISE EXCEPTION USING
            ERRCODE = '40001',
            MESSAGE = 'media action completion race';
    END IF;

    IF (p_result_document ->> 'reconciliation_required')::boolean THEN
        UPDATE media.delivery_intents
           SET state = 'reconciliation',
               updated_at = p_completed_at
         WHERE deployment_id = target.deployment_id
           AND tenant_id = target.tenant_id
           AND id = target.parent_intent_id
           AND state IN ('executing', 'reconciliation');

        reconciliation_reason := CASE p_result_document ->> 'outcome'
            WHEN 'quarantined' THEN 'result_quarantined'
            ELSE 'result_unknown'
        END;
        SELECT candidate.id
          INTO existing_reconciliation_id
          FROM media.reconciliation_items AS candidate
         WHERE candidate.deployment_id = target.deployment_id
           AND candidate.tenant_id = target.tenant_id
           AND candidate.action_id = target.id
           AND candidate.reason_code = reconciliation_reason;
        IF NOT FOUND THEN
            INSERT INTO media.identity_registry (
                deployment_id, tenant_id, identity_id, identity_kind,
                action_id, created_at
            ) VALUES (
                context_deployment, p_tenant_id, p_reconciliation_id,
                'reconciliation_item', target.id, p_completed_at
            );
            INSERT INTO media.reconciliation_items (
                deployment_id, tenant_id, id, action_id, reason_code,
                observed_event_id, state, created_at
            ) VALUES (
                context_deployment, p_tenant_id, p_reconciliation_id,
                target.id, reconciliation_reason, p_result_event_id,
                'open', p_completed_at
            );
        END IF;
    ELSE
        UPDATE media.delivery_intents
           SET state = 'completed',
               completed_at = p_completed_at,
               updated_at = p_completed_at
         WHERE deployment_id = target.deployment_id
           AND tenant_id = target.tenant_id
           AND id = target.parent_intent_id
           AND state IN ('executing', 'reconciliation');
        IF NOT FOUND THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'media intent completion projection conflict';
        END IF;

        UPDATE media.reconciliation_items
           SET state = 'resolved',
               resolved_at = p_completed_at
         WHERE deployment_id = target.deployment_id
           AND tenant_id = target.tenant_id
           AND action_id = target.id
           AND state = 'open';
    END IF;
    PERFORM pg_catalog.set_config('app.media_transition', 'off', true);

    RETURN QUERY SELECT
        'applied'::text, p_result_document, p_completed_at;
END;
$function$;
CREATE TRIGGER media_intent_reject_delete
BEFORE DELETE ON media.delivery_intents
FOR EACH ROW EXECUTE FUNCTION media.reject_append_only_mutation();
CREATE TRIGGER media_action_reject_delete
BEFORE DELETE ON media.session_actions
FOR EACH ROW EXECUTE FUNCTION media.reject_append_only_mutation();

RESET ROLE;

REVOKE ALL ON ALL TABLES IN SCHEMA media
FROM PUBLIC, anon, authenticated, service_role,
     svc_control_api, svc_ingest, svc_compliance, svc_billing,
     svc_routing, svc_scheduler, svc_dlr, svc_archive,
     svc_audit_writer, svc_media_gateway;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA media
FROM PUBLIC, anon, authenticated, service_role,
     svc_control_api, svc_ingest, svc_compliance, svc_billing,
     svc_routing, svc_scheduler, svc_dlr, svc_archive,
     svc_audit_writer, svc_media_gateway;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA media
FROM PUBLIC, anon, authenticated, service_role,
     svc_control_api, svc_ingest, svc_compliance, svc_billing,
     svc_routing, svc_scheduler, svc_dlr, svc_archive,
     svc_audit_writer, svc_media_gateway;
REVOKE ALL ON SCHEMA media
FROM PUBLIC, anon, authenticated, service_role,
     svc_control_api, svc_ingest, svc_compliance, svc_billing,
     svc_routing, svc_scheduler, svc_dlr, svc_archive,
     svc_audit_writer, svc_media_gateway;

GRANT USAGE ON SCHEMA media TO svc_media_gateway;
GRANT EXECUTE ON FUNCTION media.accept_dmd_trigger_v1(
    uuid, text, bigint, uuid, uuid, uuid, uuid, uuid, uuid, uuid,
    jsonb, jsonb, bytea, bytea, text, bytea, timestamptz, uuid
) TO svc_media_gateway;
GRANT EXECUTE ON FUNCTION media.claim_session_action_v1(
    uuid, text, bigint, uuid, uuid, bytea, uuid, uuid, timestamptz
) TO svc_media_gateway;
GRANT EXECUTE ON FUNCTION media.complete_session_action_v1(
    uuid, uuid, uuid, uuid, bytea, bytea, jsonb, timestamptz, uuid, uuid
) TO svc_media_gateway;

GRANT USAGE ON SCHEMA platform TO svc_media_gateway;
GRANT EXECUTE ON FUNCTION platform.runtime_integrity() TO svc_media_gateway;

REVOKE REFERENCES ON TABLE messaging.outbox FROM owner_media;

COMMENT ON ROLE owner_media IS
'NOLOGIN FORCE-RLS owner for durable token-only media actions; never a runtime connection role';
COMMENT ON ROLE svc_media_gateway IS
'NOLOGIN least-privilege runtime role for bounded DMD media action RPCs';

COMMENT ON TABLE media.identity_registry IS
'Append-only deployment-wide UUID identity registry for one-to-one durable media flow identities';
COMMENT ON TABLE media.dmd_trigger_receipts IS
'Immutable DMD trigger and server-owned idempotency selectors bound to exact semantic/request hashes';
COMMENT ON TABLE media.delivery_intents IS
'Guarded parent projection for a token-only media delivery intent; not a CDR or billing record';
COMMENT ON TABLE media.session_actions IS
'Durable claim-before-effect media action with immutable token-only work, canonical ActionEvent, result and two outbox bindings';
COMMENT ON TABLE media.semantic_quarantines IS
'Append-only exact selector/hash conflict evidence; original media aggregates and their outbox events remain untouched';
COMMENT ON TABLE media.reconciliation_items IS
'Durable manual/automated reconciliation work for executing replay and unknown/quarantined action results';

COMMENT ON FUNCTION media.accept_dmd_trigger_v1(
    uuid, text, bigint, uuid, uuid, uuid, uuid, uuid, uuid, uuid,
    jsonb, jsonb, bytea, bytea, text, bytea, timestamptz, uuid
) IS
'Atomically accepts one normalized token-only DMD trigger, durable intent/action and media.action_requested outbox, or returns exact replay/conflict quarantine';
COMMENT ON FUNCTION media.claim_session_action_v1(
    uuid, text, bigint, uuid, uuid, bytea, uuid, uuid, timestamptz
) IS
'Commits executing state before provider effect; completed replay is exact and executing replay becomes durable reconciliation-required unknown';
COMMENT ON FUNCTION media.complete_session_action_v1(
    uuid, uuid, uuid, uuid, bytea, bytea, jsonb, timestamptz, uuid, uuid
) IS
'Requires a prior durable claim and atomically stores one canonical non-CDR action result, projection and media.action_completed outbox';

DO $media_action_durability_postcondition$
DECLARE
    outbox_table pg_catalog.regclass := pg_catalog.to_regclass('messaging.outbox');
    accept_function pg_catalog.regprocedure := pg_catalog.to_regprocedure(
        'media.accept_dmd_trigger_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,jsonb,jsonb,bytea,bytea,text,bytea,timestamptz,uuid)'
    );
    claim_function pg_catalog.regprocedure := pg_catalog.to_regprocedure(
        'media.claim_session_action_v1(uuid,text,bigint,uuid,uuid,bytea,uuid,uuid,timestamptz)'
    );
    complete_function pg_catalog.regprocedure := pg_catalog.to_regprocedure(
        'media.complete_session_action_v1(uuid,uuid,uuid,uuid,bytea,bytea,jsonb,timestamptz,uuid,uuid)'
    );
    actual_aggregate_values text[];
    actual_topic_values text[];
    media_table_count integer;
    protected_table_count integer;
    owner_policy_count integer;
    required_trigger_count integer;
    function_contract_count integer;
    owner_role_secure boolean;
    runtime_role_secure boolean;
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

    SELECT pg_catalog.count(*)
      INTO media_table_count
      FROM pg_catalog.pg_class AS relation
      JOIN pg_catalog.pg_namespace AS namespace
        ON namespace.oid = relation.relnamespace
     WHERE namespace.nspname = 'media'
       AND relation.relkind IN ('r', 'p');

    SELECT pg_catalog.count(*)
      INTO protected_table_count
      FROM pg_catalog.pg_class AS relation
      JOIN pg_catalog.pg_namespace AS namespace
        ON namespace.oid = relation.relnamespace
      JOIN pg_catalog.pg_roles AS owner_role
        ON owner_role.oid = relation.relowner
     WHERE namespace.nspname = 'media'
       AND relation.relkind IN ('r', 'p')
       AND relation.relrowsecurity
       AND relation.relforcerowsecurity
       AND owner_role.rolname = 'owner_media';

    SELECT pg_catalog.count(*)
      INTO owner_policy_count
      FROM pg_catalog.pg_policies AS policy
     WHERE policy.schemaname = 'media'
       AND policy.roles = ARRAY['owner_media']::name[]
       AND policy.policyname IN (
            'media_identity_owner_context', 'dmd_receipt_owner_context',
            'media_intent_owner_context', 'media_action_owner_context',
            'media_quarantine_owner_context',
            'media_reconciliation_owner_context'
       );

    SELECT pg_catalog.count(*)
      INTO required_trigger_count
      FROM pg_catalog.pg_trigger AS trigger_row
      JOIN pg_catalog.pg_class AS relation ON relation.oid = trigger_row.tgrelid
      JOIN pg_catalog.pg_namespace AS namespace
        ON namespace.oid = relation.relnamespace
     WHERE namespace.nspname = 'media'
       AND NOT trigger_row.tgisinternal
       AND trigger_row.tgname IN (
            'media_identity_reject_mutation',
            'dmd_receipt_reject_mutation',
            'media_quarantine_reject_mutation',
            'media_intent_guard_update', 'media_intent_reject_delete',
            'media_action_guard_update', 'media_action_reject_delete',
            'media_reconciliation_guard_update',
            'media_reconciliation_reject_delete'
       );

    SELECT pg_catalog.count(*)
      INTO function_contract_count
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_roles AS owner_role ON owner_role.oid = procedure.proowner
     WHERE procedure.oid IN (
            accept_function::oid, claim_function::oid, complete_function::oid
       )
       AND procedure.prokind = 'f'
       AND procedure.proretset
       AND procedure.prorettype = 'pg_catalog.record'::pg_catalog.regtype
       AND procedure.provolatile = 'v'
       AND procedure.prosecdef
       AND owner_role.rolname = 'owner_media'
       AND EXISTS (
            SELECT 1
              FROM pg_catalog.unnest(procedure.proconfig) AS setting
             WHERE setting LIKE 'search_path=%'
               AND setting NOT LIKE '%public%'
               AND setting NOT LIKE '%$user%'
       );

    SELECT NOT role_row.rolsuper
       AND NOT role_row.rolinherit
       AND NOT role_row.rolcreaterole
       AND NOT role_row.rolcreatedb
       AND NOT role_row.rolcanlogin
       AND NOT role_row.rolreplication
       AND NOT role_row.rolbypassrls
      INTO owner_role_secure
      FROM pg_catalog.pg_roles AS role_row
     WHERE role_row.rolname = 'owner_media';

    SELECT NOT role_row.rolsuper
       AND NOT role_row.rolinherit
       AND NOT role_row.rolcreaterole
       AND NOT role_row.rolcreatedb
       AND NOT role_row.rolcanlogin
       AND NOT role_row.rolreplication
       AND NOT role_row.rolbypassrls
      INTO runtime_role_secure
      FROM pg_catalog.pg_roles AS role_row
     WHERE role_row.rolname = 'svc_media_gateway';

    IF outbox_table IS NULL
       OR accept_function IS NULL OR claim_function IS NULL
       OR complete_function IS NULL
       OR media_table_count <> 6 OR protected_table_count <> 6
       OR owner_policy_count <> 6 OR required_trigger_count <> 9
       OR function_contract_count <> 3
       OR owner_role_secure IS DISTINCT FROM true
       OR runtime_role_secure IS DISTINCT FROM true
       OR actual_aggregate_values IS DISTINCT FROM ARRAY[
            'attempt', 'campaign', 'delivery', 'evidence', 'export',
            'inbound', 'media_action', 'message', 'provider_ingest', 'webhook'
       ]::text[]
       OR actual_topic_values IS DISTINCT FROM ARRAY[
            'audit.events.v1', 'audit.evidence.archived.v1',
            'campaigns.run.requested.v1', 'consents.changed.v1',
            'deliveries.received.v1', 'exports.completed.v1',
            'inbound.received.v1', 'media.action_completed.v1',
            'media.action_requested.v1', 'messages.accepted.v1',
            'messages.cleared.v1', 'messages.dispatch.v1',
            'messages.funded.v1', 'messages.priority.otp.v1',
            'messages.quoted.v1', 'provider.ingest.quarantined.v1',
            'webhooks.pending.v1'
       ]::text[]
       OR NOT EXISTS (
            SELECT 1
              FROM pg_catalog.pg_constraint AS constraint_row
             WHERE constraint_row.conrelid = outbox_table
               AND constraint_row.conname = 'outbox_dispatch_epoch_shape'
               AND constraint_row.contype = 'c'
               AND pg_catalog.pg_get_constraintdef(constraint_row.oid)
                    LIKE '%campaigns.run.requested.v1%'
               AND pg_catalog.pg_get_constraintdef(constraint_row.oid)
                    LIKE '%media.action_requested.v1%'
               AND pg_catalog.pg_get_constraintdef(constraint_row.oid)
                    LIKE '%media.action_completed.v1%'
               AND pg_catalog.pg_get_constraintdef(constraint_row.oid)
                    LIKE '%deployment_epoch IS NOT NULL%'
       )
       OR NOT EXISTS (
            SELECT 1
              FROM pg_catalog.pg_constraint AS constraint_row
             WHERE constraint_row.conrelid = outbox_table
               AND constraint_row.conname = 'outbox_media_action_shape'
               AND constraint_row.contype = 'c'
               AND pg_catalog.pg_get_constraintdef(constraint_row.oid)
                    LIKE '%deployment_epoch IS NOT NULL%'
       )
       OR NOT EXISTS (
            SELECT 1
              FROM pg_catalog.pg_policies AS policy
             WHERE policy.schemaname = 'messaging'
               AND policy.tablename = 'outbox'
               AND policy.policyname = 'outbox_media_owner_context'
               AND policy.roles = ARRAY['owner_media']::name[]
       )
       OR NOT pg_catalog.has_function_privilege(
            'svc_media_gateway', accept_function, 'EXECUTE'
       )
       OR NOT pg_catalog.has_function_privilege(
            'svc_media_gateway', claim_function, 'EXECUTE'
       )
       OR NOT pg_catalog.has_function_privilege(
            'svc_media_gateway', complete_function, 'EXECUTE'
       )
       OR NOT pg_catalog.has_function_privilege(
            'svc_media_gateway',
            'platform.runtime_integrity()'::pg_catalog.regprocedure,
            'EXECUTE'
       )
       OR pg_catalog.has_table_privilege(
            'owner_media',
            'messaging.outbox'::pg_catalog.regclass,
            'REFERENCES'
       )
       OR pg_catalog.has_table_privilege(
            'svc_media_gateway',
            'media.session_actions'::pg_catalog.regclass,
            'SELECT,INSERT,UPDATE,DELETE'
       )
       OR pg_catalog.has_table_privilege(
            'service_role',
            'media.session_actions'::pg_catalog.regclass,
            'SELECT,INSERT,UPDATE,DELETE'
       )
       OR pg_catalog.has_function_privilege(
            'service_role', accept_function, 'EXECUTE'
       )
       OR pg_catalog.has_function_privilege(
            'authenticated', claim_function, 'EXECUTE'
       )
       OR pg_catalog.has_function_privilege(
            'anon', complete_function, 'EXECUTE'
       )
       OR pg_catalog.strpos(
            pg_catalog.pg_get_functiondef(accept_function::oid),
            'trigger_selector_lock'
       ) = 0
       OR pg_catalog.strpos(
            pg_catalog.pg_get_functiondef(accept_function::oid),
            'idempotency_selector_lock'
       ) = 0
       OR pg_catalog.strpos(
            pg_catalog.pg_get_functiondef(claim_function::oid),
            'in_flight_replay'
       ) = 0
       OR pg_catalog.strpos(
            pg_catalog.pg_get_functiondef(complete_function::oid),
            'media.action_completed.v1'
       ) = 0 THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'media action durability postcondition failed';
    END IF;
END;
$media_action_durability_postcondition$;

REVOKE REFERENCES ON TABLE platform.tenants FROM owner_media;
REVOKE USAGE ON SCHEMA platform FROM owner_media;

COMMIT;
