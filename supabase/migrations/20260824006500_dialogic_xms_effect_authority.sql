BEGIN;

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '120s';

DO $dialogic_xms_preflight$
DECLARE
    action_table pg_catalog.regclass := pg_catalog.to_regclass('media.session_actions');
BEGIN
    IF action_table IS NULL
       OR pg_catalog.to_regrole('owner_media') IS NULL
       OR pg_catalog.to_regrole('svc_media_gateway') IS NULL
       OR pg_catalog.to_regclass('media.xms_effect_operations') IS NOT NULL
       OR pg_catalog.to_regclass('media.xms_session_bindings') IS NOT NULL
       OR pg_catalog.to_regclass('media.xms_provider_events') IS NOT NULL
       OR pg_catalog.to_regprocedure('private.current_deployment_id()') IS NULL
       OR pg_catalog.to_regprocedure('private.current_tenant_id()') IS NULL
       OR pg_catalog.to_regprocedure('private.current_actor_id()') IS NULL
       OR pg_catalog.to_regprocedure('private.current_request_id()') IS NULL
       OR pg_catalog.to_regprocedure('media.context_matches(uuid,uuid)') IS NULL
       OR pg_catalog.to_regprocedure('media.valid_uuid_token(text)') IS NULL
       OR pg_catalog.to_regprocedure('media.valid_action_document_v1(jsonb)') IS NULL
       OR EXISTS (
            SELECT 1
              FROM pg_catalog.pg_constraint AS constraint_row
             WHERE constraint_row.conrelid = action_table
               AND constraint_row.conname = 'media_action_endpoint_token_v2'
       )
       OR pg_catalog.to_regprocedure('media.store_media_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)') IS NOT NULL
       OR pg_catalog.to_regprocedure('messaging.store_media_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)') IS NULL
       OR pg_catalog.to_regprocedure('media.authorize_xms_endpoint_token_v1(uuid,text,bigint,text,text,text,text)') IS NOT NULL
       OR pg_catalog.to_regprocedure('media.claim_xms_effect_v1(uuid,text,bigint,text,text,text,uuid,text,text,jsonb,jsonb,timestamptz)') IS NOT NULL
       OR NOT EXISTS (
            SELECT 1
              FROM pg_catalog.pg_class AS relation
              JOIN pg_catalog.pg_roles AS owner_role ON owner_role.oid = relation.relowner
             WHERE relation.oid = action_table
               AND relation.relkind IN ('r', 'p')
               AND relation.relrowsecurity
               AND relation.relforcerowsecurity
               AND owner_role.rolname = 'owner_media'
       )
       OR NOT EXISTS (
            SELECT 1
              FROM pg_catalog.pg_constraint AS constraint_row
             WHERE constraint_row.conrelid = action_table
               AND constraint_row.conname = 'media_action_session_uidx'
               AND constraint_row.contype = 'u'
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'dialogic xms effect authority preflight failed';
    END IF;
END;
$dialogic_xms_preflight$;

SET LOCAL ROLE owner_media;

CREATE FUNCTION media.xms_json_keys_exact(document jsonb, expected text[])
RETURNS boolean
LANGUAGE sql
IMMUTABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT pg_catalog.jsonb_typeof(document) = 'object'
       AND media.jsonb_key_count(document) = pg_catalog.cardinality(expected)
       AND document ?& expected
$function$;

CREATE FUNCTION media.xms_document_keys_safe(document jsonb)
RETURNS boolean
LANGUAGE plpgsql
IMMUTABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
DECLARE
    item record;
    element jsonb;
    normalized text;
BEGIN
    IF document IS NULL THEN
        RETURN false;
    END IF;
    IF pg_catalog.jsonb_typeof(document) = 'object' THEN
        FOR item IN SELECT key, value FROM pg_catalog.jsonb_each(document) LOOP
            normalized := pg_catalog.lower(item.key);
            IF normalized = 'cdr' AND item.value = 'null'::jsonb THEN
                CONTINUE;
            END IF;
            IF normalized IN (
                'sdp', 'sip', 'sip_uri', 'source_uri', 'destination_uri',
                'ip', 'ip_address', 'authorization', 'credential', 'credentials',
                'secret', 'private_key', 'raw_payload', 'media_payload',
                'rtp_packet', 'rtcp_packet', 'cdr'
            ) OR normalized LIKE '%private_key%'
              OR normalized LIKE '%authorization%'
              OR normalized LIKE '%credential%'
              OR normalized LIKE '%raw_payload%' THEN
                RETURN false;
            END IF;
            IF pg_catalog.jsonb_typeof(item.value) IN ('object', 'array')
               AND NOT media.xms_document_keys_safe(item.value) THEN
                RETURN false;
            END IF;
        END LOOP;
    ELSIF pg_catalog.jsonb_typeof(document) = 'array' THEN
        FOR element IN SELECT value FROM pg_catalog.jsonb_array_elements(document) LOOP
            IF pg_catalog.jsonb_typeof(element) IN ('object', 'array')
               AND NOT media.xms_document_keys_safe(element) THEN
                RETURN false;
            END IF;
        END LOOP;
    END IF;
    RETURN true;
END;
$function$;

CREATE FUNCTION media.xms_valid_sha256_text(value text)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
STRICT
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT value ~ '^[0-9a-f]{64}$'
       AND value <> pg_catalog.repeat('0', 64)
$function$;

CREATE FUNCTION media.xms_valid_opaque_text(value text)
RETURNS boolean
LANGUAGE plpgsql
IMMUTABLE
STRICT
SECURITY INVOKER
SET search_path = ''
AS $function$
DECLARE
    segment text;
    normalized text := pg_catalog.lower(value);
BEGIN
    IF pg_catalog.octet_length(value) NOT BETWEEN 1 AND 200
       OR value !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,199}$'
       OR value ~ '[@+:/\\]'
       OR normalized LIKE '%\%40%'
       OR normalized LIKE 'tel%'
       OR normalized LIKE 'sip%'
       OR normalized LIKE 'http%' THEN
        RETURN false;
    END IF;
    FOREACH segment IN ARRAY pg_catalog.regexp_split_to_array(value, '[_-]') LOOP
        IF pg_catalog.length(segment) BETWEEN 7 AND 15
           AND segment ~ '^[0-9]+$' THEN
            RETURN false;
        END IF;
    END LOOP;
    RETURN true;
END;
$function$;

CREATE FUNCTION media.xms_valid_endpoint_token(value text)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
STRICT
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT media.xms_valid_opaque_text(value)
       AND value !~ '(^|[^0-9])[0-9]{7,15}([^0-9]|$)'
       AND pg_catalog.lower(value) !~ '^[0-9a-f]{64}$'
$function$;

-- Migration 063 predates the public IsSafeEndpointToken contract and
-- unnecessarily narrowed endpoint tokens to 3..128 bytes and a leading
-- letter. Preserve the v1 document shape while replacing only that obsolete
-- field predicate. CREATE OR REPLACE retains the function OID used by the
-- media_action_contract CHECK and by accept_dmd_trigger_v1.
CREATE OR REPLACE FUNCTION media.valid_action_document_v1(document jsonb)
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
       AND media.xms_valid_endpoint_token(
            document #>> '{request,origin_endpoint_token}'
       )
       AND media.xms_valid_endpoint_token(
            document #>> '{request,destination_endpoint_token}'
       )
       AND document #>> '{request,origin_endpoint_token}'
            <> document #>> '{request,destination_endpoint_token}'
$function$;

ALTER TABLE media.session_actions
    ADD CONSTRAINT media_action_endpoint_token_v2 CHECK (
        media.xms_valid_endpoint_token(
            action_document #>> '{request,origin_endpoint_token}'
        ) IS TRUE
        AND media.xms_valid_endpoint_token(
            action_document #>> '{request,destination_endpoint_token}'
        ) IS TRUE
        AND action_document #>> '{request,origin_endpoint_token}'
            <> action_document #>> '{request,destination_endpoint_token}'
    ) NOT VALID;
ALTER TABLE media.session_actions
    VALIDATE CONSTRAINT media_action_endpoint_token_v2;

CREATE FUNCTION media.xms_valid_runtime_identity(
    site_id text, deployment_epoch bigint, provider_id text, profile_id text
)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT COALESCE(
        media.xms_valid_opaque_text(site_id)
        AND deployment_epoch BETWEEN 1 AND 9223372036854775807
        AND media.xms_valid_opaque_text(provider_id)
        AND profile_id = 'dialogic_xms_2_public_call_resource',
        false
    )
$function$;

CREATE FUNCTION media.xms_valid_write_time(value timestamptz)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT COALESCE(
        pg_catalog.isfinite(value)
        AND value >= pg_catalog.statement_timestamp() - interval '5 minutes'
        AND value <= pg_catalog.statement_timestamp() + interval '30 seconds',
        false
    )
$function$;

CREATE FUNCTION media.xms_nanos_in_write_window(value bigint)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT COALESCE(
        value::numeric >= EXTRACT(
            epoch FROM pg_catalog.statement_timestamp() - interval '5 minutes'
        ) * 1000000000::numeric
        AND value::numeric <= EXTRACT(
            epoch FROM pg_catalog.statement_timestamp() + interval '30 seconds'
        ) * 1000000000::numeric,
        false
    )
$function$;

CREATE FUNCTION media.xms_nanos_not_future(value bigint)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT COALESCE(
        value::numeric <= EXTRACT(
            epoch FROM pg_catalog.statement_timestamp() + interval '30 seconds'
        ) * 1000000000::numeric,
        false
    )
$function$;

CREATE FUNCTION media.xms_json_uint_between(value jsonb, minimum bigint, maximum bigint)
RETURNS boolean
LANGUAGE plpgsql
IMMUTABLE
STRICT
SECURITY INVOKER
SET search_path = ''
AS $function$
DECLARE
    parsed numeric;
BEGIN
    IF minimum < 0 OR maximum < minimum
       OR pg_catalog.jsonb_typeof(value) <> 'number'
       OR value::text !~ '^(0|[1-9][0-9]{0,18})$' THEN
        RETURN false;
    END IF;
    BEGIN
        parsed := value::text::numeric;
    EXCEPTION WHEN OTHERS THEN
        RETURN false;
    END;
    RETURN parsed BETWEEN minimum AND maximum;
END;
$function$;

CREATE FUNCTION media.xms_json_uint_lte(left_value jsonb, right_value jsonb)
RETURNS boolean
LANGUAGE plpgsql
IMMUTABLE
STRICT
SECURITY INVOKER
SET search_path = ''
AS $function$
DECLARE
    left_number numeric;
    right_number numeric;
BEGIN
    IF pg_catalog.jsonb_typeof(left_value) <> 'number'
       OR pg_catalog.jsonb_typeof(right_value) <> 'number'
       OR left_value::text !~ '^(0|[1-9][0-9]{0,18})$'
       OR right_value::text !~ '^(0|[1-9][0-9]{0,18})$' THEN
        RETURN false;
    END IF;
    BEGIN
        left_number := left_value::text::numeric;
        right_number := right_value::text::numeric;
    EXCEPTION WHEN OTHERS THEN
        RETURN false;
    END;
    RETURN left_number <= right_number;
END;
$function$;

CREATE FUNCTION media.xms_timestamp_nanos(value text)
RETURNS bigint
LANGUAGE plpgsql
STABLE
STRICT
SECURITY INVOKER
SET search_path = ''
AS $function$
DECLARE
    whole_seconds numeric;
    fraction text;
    exact_nanos numeric;
BEGIN
    IF value !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]([.][0-9]{1,9})?Z$' THEN
        RETURN NULL;
    END IF;
    BEGIN
        whole_seconds := EXTRACT(
            epoch FROM (pg_catalog.substring(value, 1, 19) || 'Z')::timestamptz
        );
        fraction := pg_catalog.substring(value, '[.]([0-9]{1,9})Z$');
        exact_nanos := whole_seconds * 1000000000::numeric
            + COALESCE(pg_catalog.rpad(fraction, 9, '0')::numeric, 0);
        IF exact_nanos < -9223372036854775808::numeric
           OR exact_nanos > 9223372036854775807::numeric THEN
            RETURN NULL;
        END IF;
        RETURN exact_nanos::bigint;
    EXCEPTION WHEN OTHERS THEN
        RETURN NULL;
    END;
END;
$function$;

CREATE FUNCTION media.xms_valid_session_identity(document jsonb)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
DECLARE
    media_kind text := document ->> 'media_kind';
    signaling text := document ->> 'signaling';
    audio_codec text := document ->> 'audio_codec';
    video_codec text := document ->> 'video_codec';
BEGIN
    IF document IS NULL
       OR media.valid_uuid_token(document ->> 'tenant_id') IS NOT TRUE
       OR media.valid_uuid_token(document ->> 'deployment_id') IS NOT TRUE
       OR media.valid_uuid_token(document ->> 'attempt_id') IS NOT TRUE
       OR media.valid_uuid_token(document ->> 'session_id') IS NOT TRUE
       OR media.xms_valid_opaque_text(document ->> 'site_id') IS NOT TRUE
       OR media.xms_valid_opaque_text(document ->> 'provider_id') IS NOT TRUE
       OR document ->> 'profile_id' IS DISTINCT FROM
            'dialogic_xms_2_public_call_resource'
       OR media.xms_json_uint_between(
            document -> 'deployment_epoch', 1, 9223372036854775807
          ) IS NOT TRUE
       OR media.xms_json_uint_between(
            document -> 'max_duration_seconds', 1, 604800
          ) IS NOT TRUE
       OR pg_catalog.jsonb_typeof(document -> 'signaling')
            IS DISTINCT FROM 'string'
       OR signaling NOT IN ('sip_1pcc', 'sip_3pcc')
       OR document ->> 'transport' IS DISTINCT FROM 'rtp_rtcp'
       OR pg_catalog.jsonb_typeof(document -> 'security')
            IS DISTINCT FROM 'string'
       OR document ->> 'security' NOT IN ('srtp_sdes', 'dtls_srtp') THEN
        RETURN false;
    END IF;
    CASE media_kind
    WHEN 'audio' THEN
        RETURN audio_codec IN ('pcmu', 'pcma', 'opus', 'g722')
           AND video_codec = '';
    WHEN 'video' THEN
        RETURN signaling = 'sip_3pcc' AND audio_codec = ''
           AND video_codec IN ('h264', 'vp8', 'vp9', 'av1');
    WHEN 'audio_video' THEN
        RETURN audio_codec IN ('pcmu', 'pcma', 'opus', 'g722')
           AND video_codec IN ('h264', 'vp8', 'vp9', 'av1');
    ELSE
        RETURN false;
    END CASE;
END;
$function$;

CREATE FUNCTION media.xms_valid_session_payload(document jsonb)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
DECLARE
    created_nanos bigint;
    updated_nanos bigint;
    ended_nanos bigint;
    state text;
    observed_duration bigint;
    maximum_duration bigint;
BEGIN
    IF media.xms_json_keys_exact(document, ARRAY[
            'tenant_id', 'deployment_id', 'deployment_epoch', 'site_id',
            'provider_id', 'profile_id', 'attempt_id', 'max_duration_seconds',
            'session_id', 'state', 'media_kind', 'signaling', 'transport',
            'security', 'audio_codec', 'video_codec', 'node_token',
            'failover_count', 'created_at', 'updated_at', 'ended_at',
            'observed_duration_seconds', 'termination_code',
            'reconciliation_required'
       ]::text[]) IS NOT TRUE
       OR media.xms_document_keys_safe(document) IS NOT TRUE
       OR media.xms_valid_session_identity(document) IS NOT TRUE
       OR media.xms_valid_opaque_text(document ->> 'node_token') IS NOT TRUE
       OR media.xms_json_uint_between(
            document -> 'failover_count', 0, 9223372036854775807
          ) IS NOT TRUE
       OR media.xms_json_uint_between(
            document -> 'observed_duration_seconds', 0, 604800
          ) IS NOT TRUE
       OR pg_catalog.jsonb_typeof(document -> 'reconciliation_required') <> 'boolean'
       OR pg_catalog.jsonb_typeof(document -> 'created_at') <> 'string'
       OR pg_catalog.jsonb_typeof(document -> 'updated_at') <> 'string'
       OR pg_catalog.jsonb_typeof(document -> 'ended_at') <> 'string' THEN
        RETURN false;
    END IF;
    created_nanos := media.xms_timestamp_nanos(document ->> 'created_at');
    updated_nanos := media.xms_timestamp_nanos(document ->> 'updated_at');
    IF created_nanos IS NULL OR updated_nanos IS NULL OR updated_nanos < created_nanos THEN
        RETURN false;
    END IF;
    state := document ->> 'state';
    observed_duration := (document -> 'observed_duration_seconds')::text::bigint;
    maximum_duration := (document -> 'max_duration_seconds')::text::bigint;
    IF observed_duration > maximum_duration THEN
        RETURN false;
    END IF;
    IF state = 'ended' THEN
        ended_nanos := media.xms_timestamp_nanos(document ->> 'ended_at');
        RETURN ended_nanos IS NOT NULL AND ended_nanos >= created_nanos
           AND document ->> 'termination_code' IN (
                'normal', 'remote_hangup', 'media_failure', 'node_failure'
           )
           AND (document -> 'reconciliation_required') = 'false'::jsonb;
    END IF;
    IF document ->> 'ended_at' IS DISTINCT FROM '0001-01-01T00:00:00Z'
       OR observed_duration <> 0 OR document ->> 'termination_code' <> '' THEN
        RETURN false;
    END IF;
    IF state = 'unknown' THEN
        RETURN (document -> 'reconciliation_required') = 'true'::jsonb;
    END IF;
    RETURN state IN ('establishing', 'active', 'ending', 'rejected', 'failed')
       AND (document -> 'reconciliation_required') = 'false'::jsonb;
END;
$function$;

CREATE FUNCTION media.xms_valid_request_only_unknown_session(document jsonb)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT COALESCE(media.xms_json_keys_exact(document, ARRAY[
            'tenant_id', 'deployment_id', 'deployment_epoch', 'site_id',
            'provider_id', 'profile_id', 'attempt_id', 'max_duration_seconds',
            'session_id', 'state', 'media_kind', 'signaling', 'transport',
            'security', 'audio_codec', 'video_codec', 'node_token',
            'failover_count', 'created_at', 'updated_at', 'ended_at',
            'observed_duration_seconds', 'termination_code',
            'reconciliation_required'
       ]::text[]) IS TRUE
       AND media.xms_document_keys_safe(document) IS TRUE
       AND media.xms_valid_session_identity(document) IS TRUE
       AND document ->> 'state' = 'unknown'
       AND document ->> 'node_token' = ''
       AND media.xms_json_uint_between(document -> 'failover_count', 0, 0) IS TRUE
       AND document ->> 'created_at' = '0001-01-01T00:00:00Z'
       AND document ->> 'updated_at' = '0001-01-01T00:00:00Z'
       AND document ->> 'ended_at' = '0001-01-01T00:00:00Z'
       AND media.xms_json_uint_between(
            document -> 'observed_duration_seconds', 0, 0
       ) IS TRUE
       AND document ->> 'termination_code' = ''
       AND document -> 'reconciliation_required' = 'true'::jsonb, false)
$function$;

CREATE FUNCTION media.xms_valid_zero_session(document jsonb)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT document = pg_catalog.jsonb_build_object(
        'tenant_id', '', 'deployment_id', '', 'deployment_epoch', 0,
        'site_id', '', 'provider_id', '', 'profile_id', '', 'attempt_id', '',
        'max_duration_seconds', 0, 'session_id', '', 'state', '',
        'media_kind', '', 'signaling', '', 'transport', '', 'security', '',
        'audio_codec', '', 'video_codec', '', 'node_token', '',
        'failover_count', 0, 'created_at', '0001-01-01T00:00:00Z',
        'updated_at', '0001-01-01T00:00:00Z',
        'ended_at', '0001-01-01T00:00:00Z',
        'observed_duration_seconds', 0, 'termination_code', '',
        'reconciliation_required', false
    )
$function$;

CREATE FUNCTION media.xms_valid_binding_payload(document jsonb)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT COALESCE(media.xms_json_keys_exact(document, ARRAY[
            'profile_id', 'profile_evidence_sha256',
            'video_only_3pcc_profile_id', 'video_only_3pcc_evidence_sha256',
            'production_create_safety_profile_id',
            'production_create_safety_evidence_sha256', 'control_route_sha256',
            'app_id', 'request_hash', 'vendor_call_id', 'version',
            'last_confirmed_state', 'session'
       ]::text[])
       AND media.xms_document_keys_safe(document)
       AND document ->> 'profile_id' = 'dialogic_xms_2_public_call_resource'
       AND media.xms_valid_sha256_text(document ->> 'profile_evidence_sha256')
       AND (
            (document ->> 'video_only_3pcc_profile_id' = ''
             AND document ->> 'video_only_3pcc_evidence_sha256' = '')
            OR
            (media.xms_valid_opaque_text(document ->> 'video_only_3pcc_profile_id')
             AND media.xms_valid_sha256_text(document ->> 'video_only_3pcc_evidence_sha256'))
       )
       AND media.xms_valid_opaque_text(document ->> 'production_create_safety_profile_id')
       AND media.xms_valid_sha256_text(document ->> 'production_create_safety_evidence_sha256')
       AND media.xms_valid_sha256_text(document ->> 'control_route_sha256')
       AND media.xms_valid_opaque_text(document ->> 'app_id')
       AND media.xms_valid_sha256_text(document ->> 'request_hash')
       AND (document ->> 'vendor_call_id') ~ '^[A-Za-z0-9-]{1,128}$'
       AND media.xms_json_uint_between(
            document -> 'version', 1, 9223372036854775807
       ) IS TRUE
       AND document ->> 'last_confirmed_state' IN ('establishing', 'active')
       AND media.xms_valid_session_payload(document -> 'session')
       AND (
            ((document #>> '{session,media_kind}') = 'video'
             AND document ->> 'video_only_3pcc_profile_id' <> ''
             AND document ->> 'video_only_3pcc_evidence_sha256' <> '')
            OR
            ((document #>> '{session,media_kind}') <> 'video'
             AND document ->> 'video_only_3pcc_profile_id' = ''
             AND document ->> 'video_only_3pcc_evidence_sha256' = '')
       )
       AND CASE document #>> '{session,state}'
            WHEN 'establishing' THEN document ->> 'last_confirmed_state' = 'establishing'
            WHEN 'active' THEN document ->> 'last_confirmed_state' = 'active'
            ELSE true
       END, false)
$function$;

CREATE FUNCTION media.xms_valid_end_session_identity(document jsonb)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
DECLARE
    media_kind text := document ->> 'media_kind';
    signaling text := document ->> 'signaling';
    audio_codec text := document ->> 'audio_codec';
    video_codec text := document ->> 'video_codec';
BEGIN
    IF media.xms_json_keys_exact(document, ARRAY[
            'tenant_id', 'deployment_id', 'provider_id', 'profile_id',
            'attempt_id', 'max_duration_seconds', 'session_id', 'media_kind',
            'signaling', 'transport', 'security', 'audio_codec', 'video_codec',
            'created_at'
       ]::text[]) IS NOT TRUE
       OR media.xms_document_keys_safe(document) IS NOT TRUE
       OR media.valid_uuid_token(document ->> 'tenant_id') IS NOT TRUE
       OR media.valid_uuid_token(document ->> 'deployment_id') IS NOT TRUE
       OR media.valid_uuid_token(document ->> 'attempt_id') IS NOT TRUE
       OR media.valid_uuid_token(document ->> 'session_id') IS NOT TRUE
       OR media.xms_valid_opaque_text(document ->> 'provider_id') IS NOT TRUE
       OR document ->> 'profile_id' IS DISTINCT FROM
            'dialogic_xms_2_public_call_resource'
       OR media.xms_json_uint_between(
            document -> 'max_duration_seconds', 1, 604800
       ) IS NOT TRUE
       OR pg_catalog.jsonb_typeof(document -> 'signaling')
            IS DISTINCT FROM 'string'
       OR signaling NOT IN ('sip_1pcc', 'sip_3pcc')
       OR document ->> 'transport' IS DISTINCT FROM 'rtp_rtcp'
       OR pg_catalog.jsonb_typeof(document -> 'security')
            IS DISTINCT FROM 'string'
       OR document ->> 'security' NOT IN ('srtp_sdes', 'dtls_srtp')
       OR media.xms_timestamp_nanos(document ->> 'created_at') IS NULL THEN
        RETURN false;
    END IF;
    CASE media_kind
    WHEN 'audio' THEN
        RETURN audio_codec IN ('pcmu', 'pcma', 'opus', 'g722')
           AND video_codec = '';
    WHEN 'video' THEN
        RETURN signaling = 'sip_3pcc' AND audio_codec = ''
           AND video_codec IN ('h264', 'vp8', 'vp9', 'av1');
    WHEN 'audio_video' THEN
        RETURN audio_codec IN ('pcmu', 'pcma', 'opus', 'g722')
           AND video_codec IN ('h264', 'vp8', 'vp9', 'av1');
    ELSE
        RETURN false;
    END CASE;
END;
$function$;

CREATE FUNCTION media.xms_valid_end_target(document jsonb)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT COALESCE(media.xms_json_keys_exact(document, ARRAY[
            'profile_id', 'profile_evidence_sha256',
            'video_only_3pcc_profile_id', 'video_only_3pcc_evidence_sha256',
            'production_create_safety_profile_id',
            'production_create_safety_evidence_sha256', 'control_route_sha256',
            'app_id', 'request_hash', 'vendor_call_id', 'session'
       ]::text[])
       AND media.xms_document_keys_safe(document)
       AND document ->> 'profile_id' = 'dialogic_xms_2_public_call_resource'
       AND media.xms_valid_sha256_text(document ->> 'profile_evidence_sha256')
       AND (
            (document ->> 'video_only_3pcc_profile_id' = ''
             AND document ->> 'video_only_3pcc_evidence_sha256' = '')
            OR
            (media.xms_valid_opaque_text(document ->> 'video_only_3pcc_profile_id')
             AND media.xms_valid_sha256_text(
                document ->> 'video_only_3pcc_evidence_sha256'
             ))
       )
       AND media.xms_valid_opaque_text(
            document ->> 'production_create_safety_profile_id'
       )
       AND media.xms_valid_sha256_text(document ->> 'production_create_safety_evidence_sha256')
       AND media.xms_valid_sha256_text(document ->> 'control_route_sha256')
       AND media.xms_valid_opaque_text(document ->> 'app_id')
       AND media.xms_valid_sha256_text(document ->> 'request_hash')
       AND (document ->> 'vendor_call_id') ~ '^[A-Za-z0-9-]{1,128}$'
       AND media.xms_valid_end_session_identity(document -> 'session')
       AND (
            ((document #>> '{session,media_kind}') = 'video'
             AND document ->> 'video_only_3pcc_profile_id' <> ''
             AND document ->> 'video_only_3pcc_evidence_sha256' <> '')
            OR
            ((document #>> '{session,media_kind}') <> 'video'
             AND document ->> 'video_only_3pcc_profile_id' = ''
             AND document ->> 'video_only_3pcc_evidence_sha256' = '')
       ), false)
$function$;

CREATE FUNCTION media.xms_binding_matches_end_target(binding_document jsonb, target jsonb)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT binding_document ->> 'schema_version' = '1'
       AND media.xms_valid_binding_payload(binding_document - 'schema_version')
       AND media.xms_valid_end_target(target)
       AND binding_document ->> 'profile_id' = target ->> 'profile_id'
       AND binding_document ->> 'profile_evidence_sha256' = target ->> 'profile_evidence_sha256'
       AND binding_document ->> 'video_only_3pcc_profile_id' = target ->> 'video_only_3pcc_profile_id'
       AND binding_document ->> 'video_only_3pcc_evidence_sha256' = target ->> 'video_only_3pcc_evidence_sha256'
       AND binding_document ->> 'production_create_safety_profile_id'
            = target ->> 'production_create_safety_profile_id'
       AND binding_document ->> 'production_create_safety_evidence_sha256'
            = target ->> 'production_create_safety_evidence_sha256'
       AND binding_document ->> 'control_route_sha256' = target ->> 'control_route_sha256'
       AND binding_document ->> 'app_id' = target ->> 'app_id'
       AND binding_document ->> 'request_hash' = target ->> 'request_hash'
       AND binding_document ->> 'vendor_call_id' = target ->> 'vendor_call_id'
       AND (binding_document -> 'session') - ARRAY[
            'deployment_epoch', 'site_id', 'state', 'node_token',
            'failover_count', 'updated_at', 'ended_at',
            'observed_duration_seconds', 'termination_code',
            'reconciliation_required'
       ] = target -> 'session'
$function$;

CREATE FUNCTION media.xms_valid_adapter_error(document jsonb)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
DECLARE
    code text;
    kind text;
    expected_kind text;
    retryable boolean;
    ambiguous boolean;
    committed boolean;
    retry_after bigint;
BEGIN
    IF media.xms_json_keys_exact(document, ARRAY[
            'code', 'kind', 'retryable', 'ambiguous', 'committed',
            'retry_after_nanoseconds'
       ]::text[]) IS NOT TRUE
       OR media.xms_document_keys_safe(document) IS NOT TRUE
       OR pg_catalog.jsonb_typeof(document -> 'code') <> 'string'
       OR pg_catalog.jsonb_typeof(document -> 'kind') <> 'string'
       OR pg_catalog.jsonb_typeof(document -> 'retryable') <> 'boolean'
       OR pg_catalog.jsonb_typeof(document -> 'ambiguous') <> 'boolean'
       OR pg_catalog.jsonb_typeof(document -> 'committed') <> 'boolean'
       OR media.xms_json_uint_between(
            document -> 'retry_after_nanoseconds', 0, 86400000000000
       ) IS NOT TRUE THEN
        RETURN false;
    END IF;
    code := document ->> 'code';
    kind := document ->> 'kind';
    retryable := (document ->> 'retryable')::boolean;
    ambiguous := (document ->> 'ambiguous')::boolean;
    committed := (document ->> 'committed')::boolean;
    retry_after := (document -> 'retry_after_nanoseconds')::text::bigint;
    expected_kind := CASE code
        WHEN 'invalid_request' THEN 'validation'
        WHEN 'idempotency_conflict' THEN 'conflict'
        WHEN 'media_state_conflict' THEN 'conflict'
        WHEN 'integration_timeout' THEN 'timeout'
        WHEN 'rate_limited' THEN 'rate_limit'
        WHEN 'integration_temporarily_unavailable' THEN 'transient'
        WHEN 'integration_permanently_rejected' THEN 'permanent'
        WHEN 'media_session_not_found' THEN 'permanent'
        WHEN 'media_codec_mismatch' THEN 'permanent'
        WHEN 'malformed_integration_response' THEN 'malformed_response'
        WHEN 'deployment_epoch_rejected' THEN 'security'
        WHEN 'unsafe_media_endpoint' THEN 'security'
        WHEN 'insecure_media_transport' THEN 'security'
        WHEN 'media_pii_forbidden' THEN 'security'
        WHEN 'media_session_outcome_unknown' THEN 'ambiguous'
        ELSE NULL
    END;
    IF expected_kind IS NULL OR kind IS DISTINCT FROM expected_kind
       OR ambiguous IS DISTINCT FROM (kind = 'ambiguous') THEN
        RETURN false;
    END IF;
    IF ambiguous THEN
        RETURN committed AND NOT retryable AND retry_after = 0;
    END IF;
    IF committed THEN
        RETURN false;
    END IF;
    IF kind IN ('timeout', 'rate_limit', 'transient') THEN
        RETURN retryable AND retry_after > 0;
    END IF;
    RETURN NOT retryable AND retry_after = 0;
END;
$function$;

CREATE FUNCTION media.xms_valid_create_completion(document jsonb)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
DECLARE
    result_document jsonb;
    session_document jsonb;
    binding_document jsonb;
    error_document jsonb;
    outcome text;
    retry_after bigint;
BEGIN
    IF media.xms_json_keys_exact(document, ARRAY[
            'schema_version', 'result', 'binding', 'adapter_error'
       ]::text[]) IS NOT TRUE
       OR media.xms_document_keys_safe(document) IS NOT TRUE
       OR pg_catalog.jsonb_typeof(document -> 'result') <> 'object'
       OR media.xms_json_keys_exact(document -> 'result', ARRAY[
            'outcome', 'session', 'canonical_error', 'retry_after_nanoseconds'
       ]::text[]) IS NOT TRUE
       OR pg_catalog.jsonb_typeof(document #> '{result,outcome}') <> 'string'
       OR pg_catalog.jsonb_typeof(document #> '{result,canonical_error}') <> 'string'
       OR media.xms_json_uint_between(
            document #> '{result,retry_after_nanoseconds}', 0, 86400000000000
       ) IS NOT TRUE THEN
        RETURN false;
    END IF;
    result_document := document -> 'result';
    session_document := result_document -> 'session';
    binding_document := document -> 'binding';
    error_document := document -> 'adapter_error';
    outcome := result_document ->> 'outcome';
    retry_after := (result_document -> 'retry_after_nanoseconds')::text::bigint;
    IF binding_document <> 'null'::jsonb
       AND media.xms_valid_binding_payload(binding_document) IS NOT TRUE THEN
        RETURN false;
    END IF;
    IF error_document <> 'null'::jsonb
       AND media.xms_valid_adapter_error(error_document) IS NOT TRUE THEN
        RETURN false;
    END IF;
    CASE outcome
    WHEN 'accepted' THEN
        RETURN error_document = 'null'::jsonb
           AND binding_document <> 'null'::jsonb
           AND media.xms_valid_session_payload(session_document) IS TRUE
           AND session_document ->> 'state' IN ('establishing', 'active')
           AND result_document ->> 'canonical_error' = ''
           AND retry_after = 0
           AND binding_document -> 'session' = session_document
           AND media.xms_json_uint_between(
                binding_document -> 'version', 1, 1
           ) IS TRUE;
    WHEN 'rejected' THEN
        RETURN binding_document = 'null'::jsonb
           AND media.xms_valid_zero_session(session_document) IS TRUE
           AND error_document <> 'null'::jsonb
           AND error_document ->> 'retryable' = 'false'
           AND error_document ->> 'ambiguous' = 'false'
           AND result_document ->> 'canonical_error' = error_document ->> 'code'
           AND retry_after =
                (error_document -> 'retry_after_nanoseconds')::text::bigint;
    WHEN 'retryable_failure' THEN
        RETURN binding_document = 'null'::jsonb
           AND media.xms_valid_zero_session(session_document) IS TRUE
           AND error_document <> 'null'::jsonb
           AND error_document ->> 'retryable' = 'true'
           AND error_document ->> 'ambiguous' = 'false'
           AND result_document ->> 'canonical_error' = error_document ->> 'code'
           AND retry_after =
                (error_document -> 'retry_after_nanoseconds')::text::bigint;
    WHEN 'unknown' THEN
        RETURN error_document <> 'null'::jsonb
           AND error_document ->> 'ambiguous' = 'true'
           AND result_document ->> 'canonical_error' = error_document ->> 'code'
           AND retry_after =
                (error_document -> 'retry_after_nanoseconds')::text::bigint
           AND (
                media.xms_valid_request_only_unknown_session(session_document) IS TRUE
                OR (
                    media.xms_valid_session_payload(session_document) IS TRUE
                    AND session_document ->> 'state' = 'unknown'
                )
           )
           AND (
                binding_document = 'null'::jsonb
                OR (
                    binding_document -> 'session' = session_document
                    AND media.xms_json_uint_between(
                        binding_document -> 'version', 1, 1
                    ) IS TRUE
                )
           );
    ELSE
        RETURN false;
    END CASE;
END;
$function$;

CREATE FUNCTION media.xms_valid_end_completion(document jsonb)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
DECLARE
    session_document jsonb;
    binding_document jsonb;
    error_document jsonb;
BEGIN
    IF media.xms_json_keys_exact(document, ARRAY[
            'schema_version', 'result', 'binding', 'adapter_error'
       ]::text[]) IS NOT TRUE
       OR media.xms_document_keys_safe(document) IS NOT TRUE
       OR media.xms_json_keys_exact(
            document -> 'result', ARRAY['session']::text[]
       ) IS NOT TRUE THEN
        RETURN false;
    END IF;
    session_document := document #> '{result,session}';
    binding_document := document -> 'binding';
    error_document := document -> 'adapter_error';
    IF binding_document <> 'null'::jsonb
       AND media.xms_valid_binding_payload(binding_document) IS NOT TRUE THEN
        RETURN false;
    END IF;
    IF error_document = 'null'::jsonb THEN
        RETURN binding_document <> 'null'::jsonb
           AND media.xms_valid_session_payload(session_document) IS TRUE
           AND session_document ->> 'state' IN ('ending', 'ended')
           AND binding_document -> 'session' = session_document;
    END IF;
    IF media.xms_valid_adapter_error(error_document) IS NOT TRUE
       OR binding_document <> 'null'::jsonb THEN
        RETURN false;
    END IF;
    IF error_document ->> 'ambiguous' = 'true' THEN
        RETURN media.xms_valid_session_payload(session_document) IS TRUE
           AND session_document ->> 'state' = 'unknown';
    END IF;
    RETURN media.xms_valid_zero_session(session_document) IS TRUE;
END;
$function$;

CREATE FUNCTION media.xms_valid_event_document(document jsonb)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
DECLARE
    event_type text;
    duration_seconds bigint;
    packet_loss bigint;
    jitter bigint;
    round_trip bigint;
BEGIN
    IF media.xms_json_keys_exact(document, ARRAY[
            'schema_version', 'tenant_id', 'aggregate_id', 'idempotency_key',
            'request_hash', 'deployment_id', 'deployment_epoch', 'site_id',
            'provider_id', 'profile_id', 'event_id', 'session_id', 'type',
            'occurred_at', 'duration_seconds', 'termination_code', 'node_token',
            'packet_loss_basis_points', 'jitter_milliseconds',
            'round_trip_milliseconds'
       ]::text[]) IS NOT TRUE
       OR media.xms_document_keys_safe(document) IS NOT TRUE
       OR media.valid_uuid_token(document ->> 'tenant_id') IS NOT TRUE
       OR media.valid_uuid_token(document ->> 'aggregate_id') IS NOT TRUE
       OR media.valid_uuid_token(document ->> 'deployment_id') IS NOT TRUE
       OR media.valid_uuid_token(document ->> 'session_id') IS NOT TRUE
       OR document ->> 'aggregate_id' IS DISTINCT FROM document ->> 'session_id'
       OR media.xms_valid_opaque_text(document ->> 'event_id') IS NOT TRUE
       OR document ->> 'idempotency_key' IS DISTINCT FROM document ->> 'event_id'
       OR media.xms_valid_sha256_text(document ->> 'request_hash') IS NOT TRUE
       OR media.xms_valid_opaque_text(document ->> 'site_id') IS NOT TRUE
       OR media.xms_valid_opaque_text(document ->> 'provider_id') IS NOT TRUE
       OR document ->> 'profile_id' IS DISTINCT FROM
            'dialogic_xms_2_public_call_resource'
       OR media.xms_json_uint_between(
            document -> 'deployment_epoch', 1, 9223372036854775807
       ) IS NOT TRUE
       OR media.xms_json_uint_between(
            document -> 'duration_seconds', 0, 604800
       ) IS NOT TRUE
       OR media.xms_json_uint_between(
            document -> 'packet_loss_basis_points', 0, 10000
       ) IS NOT TRUE
       OR media.xms_json_uint_between(
            document -> 'jitter_milliseconds', 0, 60000
       ) IS NOT TRUE
       OR media.xms_json_uint_between(
            document -> 'round_trip_milliseconds', 0, 60000
       ) IS NOT TRUE
       OR media.xms_timestamp_nanos(document ->> 'occurred_at') IS NULL THEN
        RETURN false;
    END IF;
    event_type := document ->> 'type';
    duration_seconds := (document -> 'duration_seconds')::text::bigint;
    packet_loss := (document -> 'packet_loss_basis_points')::text::bigint;
    jitter := (document -> 'jitter_milliseconds')::text::bigint;
    round_trip := (document -> 'round_trip_milliseconds')::text::bigint;
    CASE event_type
    WHEN 'session_established' THEN
        RETURN duration_seconds = 0 AND document ->> 'termination_code' = ''
           AND document ->> 'node_token' = ''
           AND packet_loss = 0 AND jitter = 0 AND round_trip = 0;
    WHEN 'media_quality' THEN
        RETURN duration_seconds = 0 AND document ->> 'termination_code' = ''
           AND document ->> 'node_token' = '';
    WHEN 'session_ended' THEN
        RETURN document ->> 'termination_code' IN (
            'normal', 'remote_hangup', 'media_failure', 'node_failure'
        ) AND document ->> 'node_token' = ''
          AND packet_loss = 0 AND jitter = 0 AND round_trip = 0;
    WHEN 'node_failover' THEN
        RETURN media.xms_valid_opaque_text(document ->> 'node_token') IS TRUE
           AND duration_seconds = 0 AND document ->> 'termination_code' = ''
           AND packet_loss = 0 AND jitter = 0 AND round_trip = 0;
    ELSE
        RETURN false;
    END CASE;
END;
$function$;

CREATE FUNCTION media.xms_valid_event_result(document jsonb)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
DECLARE
    session_document jsonb := document -> 'session';
    quality_document jsonb := document -> 'quality';
    event_type text;
BEGIN
    IF media.xms_json_keys_exact(document, ARRAY[
            'schema_version', 'event_id', 'duplicate', 'session', 'cdr', 'quality'
       ]::text[]) IS NOT TRUE
       OR media.xms_document_keys_safe(document) IS NOT TRUE
       OR media.xms_valid_opaque_text(document ->> 'event_id') IS NOT TRUE
       OR document -> 'duplicate' IS DISTINCT FROM 'false'::jsonb
       OR document -> 'cdr' <> 'null'::jsonb
       OR (session_document = 'null'::jsonb) =
          (quality_document = 'null'::jsonb) THEN
        RETURN false;
    END IF;
    IF session_document <> 'null'::jsonb THEN
        IF media.xms_json_keys_exact(session_document, ARRAY[
                'tenant_id', 'session_id', 'event_id', 'type', 'state',
                'occurred_at', 'node_token'
           ]::text[]) IS NOT TRUE
           OR media.valid_uuid_token(session_document ->> 'tenant_id') IS NOT TRUE
           OR media.valid_uuid_token(session_document ->> 'session_id') IS NOT TRUE
           OR session_document ->> 'event_id' IS DISTINCT FROM document ->> 'event_id'
           OR media.xms_timestamp_nanos(session_document ->> 'occurred_at') IS NULL
           OR media.xms_valid_opaque_text(session_document ->> 'node_token') IS NOT TRUE THEN
            RETURN false;
        END IF;
        event_type := session_document ->> 'type';
        RETURN (event_type = 'session_established'
                AND session_document ->> 'state' = 'active')
            OR (event_type = 'session_ended'
                AND session_document ->> 'state' = 'ended')
            OR (event_type = 'node_failover'
                AND session_document ->> 'state' = 'active');
    END IF;
    RETURN media.xms_json_keys_exact(quality_document, ARRAY[
            'tenant_id', 'session_id', 'event_id', 'occurred_at',
            'packet_loss_basis_points', 'jitter_milliseconds',
            'round_trip_milliseconds'
       ]::text[]) IS TRUE
       AND media.valid_uuid_token(quality_document ->> 'tenant_id') IS TRUE
       AND media.valid_uuid_token(quality_document ->> 'session_id') IS TRUE
       AND quality_document ->> 'event_id' IS NOT DISTINCT FROM document ->> 'event_id'
       AND media.xms_timestamp_nanos(quality_document ->> 'occurred_at') IS NOT NULL
       AND media.xms_json_uint_between(
            quality_document -> 'packet_loss_basis_points', 0, 10000
       ) IS TRUE
       AND media.xms_json_uint_between(
            quality_document -> 'jitter_milliseconds', 0, 60000
       ) IS TRUE
       AND media.xms_json_uint_between(
            quality_document -> 'round_trip_milliseconds', 0, 60000
       ) IS TRUE;
END;
$function$;

CREATE FUNCTION media.xms_event_result_matches(
    result_document jsonb, event_document jsonb, binding_document jsonb
)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT COALESCE(
        media.xms_valid_event_result(result_document)
        AND media.xms_valid_event_document(event_document)
        AND binding_document ->> 'schema_version' = '1'
        AND media.xms_valid_binding_payload(binding_document - 'schema_version')
        AND result_document ->> 'event_id' = event_document ->> 'event_id'
        AND (
            (
                result_document -> 'session' <> 'null'::jsonb
                AND result_document #>> '{session,tenant_id}'
                    = event_document ->> 'tenant_id'
                AND result_document #>> '{session,session_id}'
                    = event_document ->> 'session_id'
                AND result_document #>> '{session,event_id}'
                    = event_document ->> 'event_id'
                AND result_document #>> '{session,type}'
                    = event_document ->> 'type'
                AND result_document #>> '{session,occurred_at}'
                    = event_document ->> 'occurred_at'
                AND (
                    (event_document ->> 'type' = 'node_failover'
                     AND result_document #>> '{session,node_token}'
                        = event_document ->> 'node_token')
                    OR
                    (event_document ->> 'type' IN (
                        'session_established', 'session_ended'
                     ) AND result_document #>> '{session,node_token}'
                        = binding_document #>> '{session,node_token}')
                )
            )
            OR
            (
                result_document -> 'quality' <> 'null'::jsonb
                AND event_document ->> 'type' = 'media_quality'
                AND result_document #>> '{quality,tenant_id}'
                    = event_document ->> 'tenant_id'
                AND result_document #>> '{quality,session_id}'
                    = event_document ->> 'session_id'
                AND result_document #>> '{quality,event_id}'
                    = event_document ->> 'event_id'
                AND result_document #>> '{quality,occurred_at}'
                    = event_document ->> 'occurred_at'
                AND result_document #>> '{quality,packet_loss_basis_points}'
                    = event_document ->> 'packet_loss_basis_points'
                AND result_document #>> '{quality,jitter_milliseconds}'
                    = event_document ->> 'jitter_milliseconds'
                AND result_document #>> '{quality,round_trip_milliseconds}'
                    = event_document ->> 'round_trip_milliseconds'
            )
        ), false
    )
$function$;

CREATE FUNCTION media.xms_valid_document_v1(document jsonb, kind text)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
DECLARE
    valid boolean := false;
BEGIN
    IF document IS NULL OR NOT media.xms_document_keys_safe(document)
       OR media.xms_json_uint_between(
            document -> 'schema_version', 1, 1
       ) IS NOT TRUE THEN
        RETURN false;
    END IF;
    CASE kind
    WHEN 'create_request' THEN
        valid := media.xms_json_keys_exact(document, ARRAY[
            'schema_version', 'tenant_id', 'aggregate_id', 'idempotency_key',
            'request_hash', 'deployment_id', 'deployment_epoch', 'site_id',
            'provider_id', 'profile_id', 'session_id', 'attempt_id',
            'codec_policy_snapshot_id', 'consent_policy_snapshot_id',
            'route_policy_snapshot_id', 'max_duration_seconds',
            'answer_timeout_seconds', 'media_kind', 'signaling', 'transport',
            'security', 'audio_codec', 'video_codec',
            'origin_endpoint_token_sha256', 'destination_endpoint_token_sha256'
        ]::text[])
        AND media.valid_uuid_token(document ->> 'tenant_id')
        AND media.valid_uuid_token(document ->> 'aggregate_id')
        AND media.valid_uuid_token(document ->> 'deployment_id')
        AND media.valid_uuid_token(document ->> 'session_id')
        AND media.valid_uuid_token(document ->> 'attempt_id')
        AND media.valid_uuid_token(document ->> 'idempotency_key')
        AND media.valid_uuid_token(document ->> 'codec_policy_snapshot_id')
        AND media.valid_uuid_token(document ->> 'consent_policy_snapshot_id')
        AND media.valid_uuid_token(document ->> 'route_policy_snapshot_id')
        AND media.xms_valid_opaque_text(document ->> 'site_id')
        AND media.xms_valid_opaque_text(document ->> 'provider_id')
        AND document ->> 'profile_id' = 'dialogic_xms_2_public_call_resource'
        AND media.xms_json_uint_between(
            document -> 'deployment_epoch', 1, 9223372036854775807
        ) IS TRUE
        AND media.xms_json_uint_between(
            document -> 'max_duration_seconds', 1, 604800
        ) IS TRUE
        AND media.xms_json_uint_between(
            document -> 'answer_timeout_seconds', 1, 600
        ) IS TRUE
        AND media.xms_json_uint_lte(
            document -> 'answer_timeout_seconds',
            document -> 'max_duration_seconds'
        ) IS TRUE
        AND media.xms_valid_sha256_text(document ->> 'request_hash')
        AND media.xms_valid_sha256_text(document ->> 'origin_endpoint_token_sha256')
        AND media.xms_valid_sha256_text(document ->> 'destination_endpoint_token_sha256')
        AND document ->> 'origin_endpoint_token_sha256'
            <> document ->> 'destination_endpoint_token_sha256'
        AND document ->> 'aggregate_id' = document ->> 'session_id'
        AND document ->> 'signaling' IN ('sip_1pcc', 'sip_3pcc')
        AND document ->> 'transport' = 'rtp_rtcp'
        AND document ->> 'security' IN ('srtp_sdes', 'dtls_srtp')
        AND CASE document ->> 'media_kind'
            WHEN 'audio' THEN
                document ->> 'audio_codec' IN ('pcmu', 'pcma', 'opus', 'g722')
                AND document ->> 'video_codec' = ''
            WHEN 'video' THEN
                document ->> 'signaling' = 'sip_3pcc'
                AND document ->> 'audio_codec' = ''
                AND document ->> 'video_codec' IN ('h264', 'vp8', 'vp9', 'av1')
            WHEN 'audio_video' THEN
                document ->> 'audio_codec' IN ('pcmu', 'pcma', 'opus', 'g722')
                AND document ->> 'video_codec' IN ('h264', 'vp8', 'vp9', 'av1')
            ELSE false
        END;
    WHEN 'end_request' THEN
        valid := media.xms_json_keys_exact(document, ARRAY[
            'schema_version', 'tenant_id', 'aggregate_id', 'idempotency_key',
            'request_hash', 'deployment_id', 'deployment_epoch', 'site_id',
            'provider_id', 'profile_id', 'session_id', 'termination_reason',
            'binding'
        ]::text[])
        AND media.valid_uuid_token(document ->> 'tenant_id')
        AND media.valid_uuid_token(document ->> 'aggregate_id')
        AND media.valid_uuid_token(document ->> 'deployment_id')
        AND media.valid_uuid_token(document ->> 'session_id')
        AND media.xms_valid_opaque_text(document ->> 'idempotency_key')
        AND media.xms_valid_opaque_text(document ->> 'site_id')
        AND media.xms_valid_opaque_text(document ->> 'provider_id')
        AND document ->> 'profile_id' = 'dialogic_xms_2_public_call_resource'
        AND media.xms_json_uint_between(
            document -> 'deployment_epoch', 1, 9223372036854775807
        ) IS TRUE
        AND media.xms_valid_sha256_text(document ->> 'request_hash')
        AND document ->> 'aggregate_id' = document ->> 'session_id'
        AND document #>> '{binding,session,tenant_id}' = document ->> 'tenant_id'
        AND document #>> '{binding,session,deployment_id}'
            = document ->> 'deployment_id'
        AND document #>> '{binding,session,provider_id}' = document ->> 'provider_id'
        AND document #>> '{binding,session,profile_id}' = document ->> 'profile_id'
        AND document #>> '{binding,session,session_id}' = document ->> 'session_id'
        AND document ->> 'termination_reason' IN (
            'normal', 'remote_hangup', 'media_failure', 'node_failure'
        )
        AND media.xms_valid_end_target(document -> 'binding');
    WHEN 'binding' THEN
        valid := media.xms_json_keys_exact(document, ARRAY[
            'schema_version', 'profile_id', 'profile_evidence_sha256',
            'video_only_3pcc_profile_id', 'video_only_3pcc_evidence_sha256',
            'production_create_safety_profile_id',
            'production_create_safety_evidence_sha256', 'control_route_sha256',
            'app_id', 'request_hash', 'vendor_call_id', 'version',
            'last_confirmed_state', 'session'
        ]::text[]) AND media.xms_valid_binding_payload(document - 'schema_version');
    WHEN 'create_completion' THEN
        valid := media.xms_valid_create_completion(document);
    WHEN 'end_completion' THEN
        valid := media.xms_valid_end_completion(document);
    WHEN 'event' THEN
        valid := media.xms_valid_event_document(document);
    WHEN 'event_result' THEN
        valid := media.xms_valid_event_result(document);
    ELSE
        RETURN false;
    END CASE;
    RETURN COALESCE(valid, false);
END;
$function$;

CREATE FUNCTION media.xms_completion_matches_request(
    completion_document jsonb, request_document jsonb, operation text
)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
DECLARE
    session_document jsonb := completion_document #> '{result,session}';
    binding_document jsonb := completion_document -> 'binding';
BEGIN
    IF operation IS NULL OR operation NOT IN ('create', 'end')
       OR media.xms_valid_document_v1(
            request_document, operation || '_request'
       ) IS NOT TRUE
       OR media.xms_valid_document_v1(
            completion_document, operation || '_completion'
       ) IS NOT TRUE THEN
        RETURN false;
    END IF;
    IF media.xms_valid_zero_session(session_document) IS NOT TRUE THEN
        IF session_document ->> 'tenant_id'
                IS DISTINCT FROM request_document ->> 'tenant_id'
           OR session_document ->> 'deployment_id'
                IS DISTINCT FROM request_document ->> 'deployment_id'
           OR session_document ->> 'provider_id'
                IS DISTINCT FROM request_document ->> 'provider_id'
           OR session_document ->> 'profile_id'
                IS DISTINCT FROM request_document ->> 'profile_id'
           OR session_document ->> 'session_id'
                IS DISTINCT FROM request_document ->> 'session_id' THEN
            RETURN false;
        END IF;
    END IF;
    IF operation = 'end' THEN
        IF media.xms_valid_zero_session(session_document) IS NOT TRUE
           AND (
                session_document ->> 'attempt_id' IS DISTINCT FROM
                    request_document #>> '{binding,session,attempt_id}'
                OR session_document ->> 'max_duration_seconds' IS DISTINCT FROM
                    request_document #>> '{binding,session,max_duration_seconds}'
                OR session_document ->> 'media_kind' IS DISTINCT FROM
                    request_document #>> '{binding,session,media_kind}'
                OR session_document ->> 'signaling' IS DISTINCT FROM
                    request_document #>> '{binding,session,signaling}'
                OR session_document ->> 'transport' IS DISTINCT FROM
                    request_document #>> '{binding,session,transport}'
                OR session_document ->> 'security' IS DISTINCT FROM
                    request_document #>> '{binding,session,security}'
                OR session_document ->> 'audio_codec' IS DISTINCT FROM
                    request_document #>> '{binding,session,audio_codec}'
                OR session_document ->> 'video_codec' IS DISTINCT FROM
                    request_document #>> '{binding,session,video_codec}'
                OR session_document ->> 'created_at' IS DISTINCT FROM
                    request_document #>> '{binding,session,created_at}'
           ) THEN
            RETURN false;
        END IF;
        IF media.xms_valid_zero_session(session_document) IS NOT TRUE
           AND completion_document -> 'adapter_error' <> 'null'::jsonb
           AND (
                session_document ->> 'deployment_epoch'
                    IS DISTINCT FROM request_document ->> 'deployment_epoch'
                OR session_document ->> 'site_id'
                    IS DISTINCT FROM request_document ->> 'site_id'
           ) THEN
            RETURN false;
        END IF;
        RETURN binding_document = 'null'::jsonb
           OR media.xms_binding_matches_end_target(
                binding_document || pg_catalog.jsonb_build_object(
                    'schema_version', 1
                ),
                request_document -> 'binding'
           );
    END IF;
    IF media.xms_valid_zero_session(session_document) IS NOT TRUE
       AND (
            session_document ->> 'deployment_epoch'
                IS DISTINCT FROM request_document ->> 'deployment_epoch'
            OR session_document ->> 'site_id'
                IS DISTINCT FROM request_document ->> 'site_id'
            OR session_document ->> 'attempt_id'
                IS DISTINCT FROM request_document ->> 'attempt_id'
            OR session_document ->> 'max_duration_seconds'
                IS DISTINCT FROM request_document ->> 'max_duration_seconds'
            OR session_document ->> 'media_kind'
                IS DISTINCT FROM request_document ->> 'media_kind'
            OR session_document ->> 'signaling'
                IS DISTINCT FROM request_document ->> 'signaling'
            OR session_document ->> 'transport'
                IS DISTINCT FROM request_document ->> 'transport'
            OR session_document ->> 'security'
                IS DISTINCT FROM request_document ->> 'security'
            OR session_document ->> 'audio_codec'
                IS DISTINCT FROM request_document ->> 'audio_codec'
            OR session_document ->> 'video_codec'
                IS DISTINCT FROM request_document ->> 'video_codec'
       ) THEN
        RETURN false;
    END IF;
    RETURN binding_document = 'null'::jsonb
       OR binding_document ->> 'request_hash'
            IS NOT DISTINCT FROM request_document ->> 'request_hash';
END;
$function$;

CREATE FUNCTION media.xms_initial_binding_matches_create(
    binding_document jsonb, request_document jsonb
)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT COALESCE(
        media.xms_valid_document_v1(binding_document, 'binding')
        AND media.xms_valid_document_v1(request_document, 'create_request')
        AND media.xms_json_uint_between(
            binding_document -> 'version', 1, 1
        ) IS TRUE
        AND binding_document ->> 'request_hash' = request_document ->> 'request_hash'
        AND binding_document #>> '{session,tenant_id}' = request_document ->> 'tenant_id'
        AND binding_document #>> '{session,deployment_id}' = request_document ->> 'deployment_id'
        AND binding_document #>> '{session,deployment_epoch}' = request_document ->> 'deployment_epoch'
        AND binding_document #>> '{session,site_id}' = request_document ->> 'site_id'
        AND binding_document #>> '{session,provider_id}' = request_document ->> 'provider_id'
        AND binding_document #>> '{session,profile_id}' = request_document ->> 'profile_id'
        AND binding_document #>> '{session,attempt_id}' = request_document ->> 'attempt_id'
        AND binding_document #>> '{session,max_duration_seconds}'
            = request_document ->> 'max_duration_seconds'
        AND binding_document #>> '{session,session_id}' = request_document ->> 'session_id'
        AND binding_document #>> '{session,media_kind}' = request_document ->> 'media_kind'
        AND binding_document #>> '{session,signaling}' = request_document ->> 'signaling'
        AND binding_document #>> '{session,transport}' = request_document ->> 'transport'
        AND binding_document #>> '{session,security}' = request_document ->> 'security'
        AND binding_document #>> '{session,audio_codec}' = request_document ->> 'audio_codec'
        AND binding_document #>> '{session,video_codec}' = request_document ->> 'video_codec'
        AND (
            (
                binding_document #>> '{session,state}' IN ('establishing', 'active')
                AND binding_document ->> 'last_confirmed_state'
                    = binding_document #>> '{session,state}'
                AND binding_document #>> '{session,reconciliation_required}' = 'false'
            )
            OR
            (
                binding_document #>> '{session,state}' = 'unknown'
                AND binding_document #>> '{session,reconciliation_required}' = 'true'
            )
        )
        AND binding_document #>> '{session,failover_count}' = '0'
        AND binding_document #>> '{session,ended_at}' = '0001-01-01T00:00:00Z'
        AND binding_document #>> '{session,observed_duration_seconds}' = '0'
        AND binding_document #>> '{session,termination_code}' = '',
        false
    )
$function$;

CREATE FUNCTION media.xms_ambiguous_end_completion_matches_effect(
    completion_document jsonb,
    effect_binding_document jsonb,
    request_document jsonb
)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT COALESCE(
        media.xms_valid_document_v1(
            completion_document, 'end_completion'
        )
        AND media.xms_valid_document_v1(
            effect_binding_document, 'binding'
        )
        AND media.xms_valid_document_v1(
            request_document, 'end_request'
        )
        AND completion_document -> 'binding' = 'null'::jsonb
        AND completion_document #>> '{adapter_error,ambiguous}' = 'true'
        AND completion_document #> '{result,session}' =
            (effect_binding_document -> 'session') ||
            pg_catalog.jsonb_build_object(
                'deployment_epoch', request_document -> 'deployment_epoch',
                'site_id', request_document -> 'site_id',
                'state', 'unknown',
                'ended_at', '0001-01-01T00:00:00Z',
                'observed_duration_seconds', 0,
                'termination_code', '',
                'reconciliation_required', true
            ),
        false
    )
$function$;

CREATE FUNCTION media.xms_binding_transition_valid(
    old_document jsonb, new_document jsonb, allow_authenticated_end boolean
)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT media.xms_valid_document_v1(old_document, 'binding')
       AND media.xms_valid_document_v1(new_document, 'binding')
       AND old_document - ARRAY['version', 'last_confirmed_state', 'session']
            = new_document - ARRAY['version', 'last_confirmed_state', 'session']
       AND (old_document ->> 'version')::bigint + 1
            = (new_document ->> 'version')::bigint
       AND (
            new_document ->> 'last_confirmed_state'
                = old_document ->> 'last_confirmed_state'
            OR (old_document ->> 'last_confirmed_state' = 'establishing'
                AND new_document ->> 'last_confirmed_state' = 'active')
       )
       AND (old_document -> 'session') - ARRAY[
            'deployment_epoch', 'site_id', 'state', 'node_token',
            'failover_count', 'updated_at', 'ended_at',
            'observed_duration_seconds', 'termination_code',
            'reconciliation_required'
       ] = (new_document -> 'session') - ARRAY[
            'deployment_epoch', 'site_id', 'state', 'node_token',
            'failover_count', 'updated_at', 'ended_at',
            'observed_duration_seconds', 'termination_code',
            'reconciliation_required'
       ]
       AND (
            (new_document #>> '{session,deployment_epoch}')::bigint
                > (old_document #>> '{session,deployment_epoch}')::bigint
            OR (
                new_document #>> '{session,deployment_epoch}'
                    = old_document #>> '{session,deployment_epoch}'
                AND new_document #>> '{session,site_id}'
                    = old_document #>> '{session,site_id}'
            )
       )
       AND (CASE old_document #>> '{session,state}'
            WHEN 'establishing' THEN new_document #>> '{session,state}' IN (
                'establishing', 'active', 'unknown', 'ending'
            )
            WHEN 'active' THEN new_document #>> '{session,state}' IN (
                'active', 'unknown', 'ending'
            )
            WHEN 'unknown' THEN new_document #>> '{session,state}' IN (
                'unknown', 'establishing', 'active', 'ending'
            ) AND NOT (
                old_document ->> 'last_confirmed_state' = 'active'
                AND new_document #>> '{session,state}' = 'establishing'
            )
            WHEN 'ending' THEN new_document #>> '{session,state}' = 'ending'
            WHEN 'ended' THEN new_document #>> '{session,state}' = 'ended'
            WHEN 'rejected' THEN new_document #>> '{session,state}' = 'rejected'
            WHEN 'failed' THEN new_document #>> '{session,state}' = 'failed'
            ELSE false
       END OR (
            allow_authenticated_end
            AND old_document #>> '{session,state}' IN (
                'establishing', 'active', 'unknown', 'ending'
            )
            AND new_document #>> '{session,state}' = 'ended'
       ))
$function$;

CREATE FUNCTION media.xms_same_binding_identity(left_document jsonb, right_document jsonb)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT media.xms_valid_document_v1(left_document, 'binding')
       AND media.xms_valid_document_v1(right_document, 'binding')
       AND left_document - ARRAY['version', 'last_confirmed_state', 'session']
            = right_document - ARRAY['version', 'last_confirmed_state', 'session']
       AND (left_document -> 'session') - ARRAY[
            'deployment_epoch', 'site_id', 'state', 'node_token',
            'failover_count', 'updated_at', 'ended_at',
            'observed_duration_seconds', 'termination_code',
            'reconciliation_required'
       ] = (right_document -> 'session') - ARRAY[
            'deployment_epoch', 'site_id', 'state', 'node_token',
            'failover_count', 'updated_at', 'ended_at',
            'observed_duration_seconds', 'termination_code',
            'reconciliation_required'
       ]
$function$;

CREATE TABLE media.xms_effect_operations (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    site_id text NOT NULL,
    deployment_epoch bigint NOT NULL,
    provider_id text NOT NULL,
    profile_id text NOT NULL,
    operation text NOT NULL,
    session_id uuid NOT NULL,
    idempotency_key text NOT NULL,
    request_hash text NOT NULL,
    request_document jsonb NOT NULL,
    effect_binding_document jsonb,
    completion_document jsonb,
    claimed_at timestamptz NOT NULL,
    completed_at timestamptz,
    PRIMARY KEY (deployment_id, tenant_id, operation, session_id),
    UNIQUE (deployment_id, tenant_id, provider_id, profile_id, operation, idempotency_key),
    FOREIGN KEY (deployment_id, tenant_id, session_id)
        REFERENCES media.session_actions (deployment_id, tenant_id, session_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CHECK (deployment_epoch BETWEEN 1 AND 9223372036854775807),
    CHECK (operation IN ('create', 'end')),
    CHECK (
        (operation = 'create' AND effect_binding_document IS NULL)
        OR (operation = 'end' AND media.xms_valid_document_v1(
            effect_binding_document, 'binding'
        ))
    ),
    CHECK (media.xms_valid_sha256_text(request_hash)),
    CHECK (media.xms_valid_document_v1(request_document, operation || '_request')),
    CHECK (
        (completion_document IS NULL AND completed_at IS NULL)
        OR (completion_document IS NOT NULL AND completed_at IS NOT NULL
            AND media.xms_valid_document_v1(
                completion_document, operation || '_completion'
            ))
    ),
    CHECK (pg_catalog.isfinite(claimed_at)),
    CHECK (completed_at IS NULL OR (
        pg_catalog.isfinite(completed_at) AND completed_at >= claimed_at
    ))
);

CREATE TABLE media.xms_session_bindings (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    session_id uuid NOT NULL,
    provider_id text NOT NULL,
    profile_id text NOT NULL,
    reservation_site_id text NOT NULL,
    reservation_epoch bigint NOT NULL,
    idempotency_key text NOT NULL,
    request_hash text NOT NULL,
    reservation_document jsonb NOT NULL,
    created_binding_document jsonb,
    binding_document jsonb,
    version bigint NOT NULL DEFAULT 0,
    created_at_nanos bigint,
    lifecycle_watermark_nanos bigint,
    quality_watermark_nanos bigint,
    reserved_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (deployment_id, tenant_id, session_id),
    FOREIGN KEY (deployment_id, tenant_id, session_id)
        REFERENCES media.session_actions (deployment_id, tenant_id, session_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CHECK (reservation_epoch BETWEEN 1 AND 9223372036854775807),
    CHECK (media.xms_valid_sha256_text(request_hash)),
    CHECK (media.xms_valid_document_v1(reservation_document, 'create_request')),
    CHECK (
        (version = 0 AND created_binding_document IS NULL
         AND binding_document IS NULL AND created_at_nanos IS NULL
         AND lifecycle_watermark_nanos IS NULL
         AND quality_watermark_nanos IS NULL)
        OR
        (version >= 1 AND created_binding_document IS NOT NULL
         AND binding_document IS NOT NULL AND created_at_nanos IS NOT NULL
         AND lifecycle_watermark_nanos IS NOT NULL
         AND media.xms_valid_document_v1(created_binding_document, 'binding')
         AND media.xms_valid_document_v1(binding_document, 'binding')
         AND (binding_document ->> 'version')::bigint = version
         AND (created_binding_document ->> 'version')::bigint = 1
         AND created_at_nanos = media.xms_timestamp_nanos(
                binding_document #>> '{session,created_at}'
         )
         AND created_at_nanos = media.xms_timestamp_nanos(
                created_binding_document #>> '{session,created_at}'
         )
         AND lifecycle_watermark_nanos = media.xms_timestamp_nanos(
                binding_document #>> '{session,updated_at}'
         ))
    ),
    CHECK (quality_watermark_nanos IS NULL OR (
        lifecycle_watermark_nanos IS NOT NULL
        AND quality_watermark_nanos >= created_at_nanos
    )),
    CHECK (pg_catalog.isfinite(reserved_at) AND pg_catalog.isfinite(updated_at)
           AND updated_at >= reserved_at)
);

CREATE TABLE media.xms_provider_events (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    provider_id text NOT NULL,
    profile_id text NOT NULL,
    event_id text NOT NULL,
    session_id uuid NOT NULL,
    request_hash text NOT NULL,
    event_type text NOT NULL,
    occurred_at_nanos bigint NOT NULL,
    event_document jsonb NOT NULL,
    result_document jsonb NOT NULL,
    applied_version bigint NOT NULL,
    applied_at timestamptz NOT NULL,
    PRIMARY KEY (deployment_id, tenant_id, provider_id, profile_id, event_id),
    FOREIGN KEY (deployment_id, tenant_id, session_id)
        REFERENCES media.xms_session_bindings (deployment_id, tenant_id, session_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CHECK (media.xms_valid_sha256_text(request_hash)),
    CHECK (event_type IN (
        'session_established', 'media_quality', 'session_ended', 'node_failover'
    )),
    CHECK (media.xms_valid_document_v1(event_document, 'event')),
    CHECK (media.xms_valid_document_v1(result_document, 'event_result')),
    CHECK (applied_version >= 2 AND pg_catalog.isfinite(applied_at))
);

CREATE INDEX xms_effect_operation_lookup_idx
    ON media.xms_effect_operations (
        deployment_id, tenant_id, session_id, operation, request_hash
    );
CREATE INDEX xms_binding_provider_lookup_idx
    ON media.xms_session_bindings (
        deployment_id, tenant_id, provider_id, profile_id, session_id
    );
CREATE INDEX xms_event_session_time_idx
    ON media.xms_provider_events (
        deployment_id, tenant_id, session_id, occurred_at_nanos, event_id
    );

ALTER TABLE media.xms_effect_operations ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.xms_effect_operations FORCE ROW LEVEL SECURITY;
ALTER TABLE media.xms_session_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.xms_session_bindings FORCE ROW LEVEL SECURITY;
ALTER TABLE media.xms_provider_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.xms_provider_events FORCE ROW LEVEL SECURITY;

CREATE POLICY xms_effect_owner_context ON media.xms_effect_operations
FOR ALL TO owner_media
USING (media.context_matches(deployment_id, tenant_id))
WITH CHECK (media.context_matches(deployment_id, tenant_id));
CREATE POLICY xms_binding_owner_context ON media.xms_session_bindings
FOR ALL TO owner_media
USING (media.context_matches(deployment_id, tenant_id))
WITH CHECK (media.context_matches(deployment_id, tenant_id));
CREATE POLICY xms_event_owner_context ON media.xms_provider_events
FOR ALL TO owner_media
USING (media.context_matches(deployment_id, tenant_id))
WITH CHECK (media.context_matches(deployment_id, tenant_id));

CREATE FUNCTION media.xms_reject_delete()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $function$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'xms durable authority is permanent';
END;
$function$;

CREATE FUNCTION media.xms_guard_effect_update()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $function$
BEGIN
    IF pg_catalog.current_setting('app.media_xms_transition', true) IS DISTINCT FROM 'on'
       OR (pg_catalog.to_jsonb(NEW) - ARRAY[
            'effect_binding_document', 'completion_document', 'completed_at'
          ])
          IS DISTINCT FROM
          (pg_catalog.to_jsonb(OLD) - ARRAY[
            'effect_binding_document', 'completion_document', 'completed_at'
          ])
       OR OLD.completion_document IS NOT NULL
       OR (
            NEW.effect_binding_document IS DISTINCT FROM OLD.effect_binding_document
            AND (
                pg_catalog.current_setting(
                    'app.media_xms_effect_binding_advance', true
                ) IS DISTINCT FROM 'on'
                OR NEW.completion_document IS DISTINCT FROM OLD.completion_document
                OR NEW.completed_at IS DISTINCT FROM OLD.completed_at
            )
       ) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'invalid xms effect mutation';
    END IF;
    RETURN NEW;
END;
$function$;

CREATE FUNCTION media.xms_guard_binding_update()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $function$
BEGIN
    IF pg_catalog.current_setting('app.media_xms_transition', true) IS DISTINCT FROM 'on'
       OR (pg_catalog.to_jsonb(NEW) - ARRAY[
            'created_binding_document', 'binding_document', 'version',
            'created_at_nanos', 'lifecycle_watermark_nanos',
            'quality_watermark_nanos', 'updated_at'
          ]) IS DISTINCT FROM
          (pg_catalog.to_jsonb(OLD) - ARRAY[
            'created_binding_document', 'binding_document', 'version',
            'created_at_nanos', 'lifecycle_watermark_nanos',
            'quality_watermark_nanos', 'updated_at'
          ])
       OR NEW.version < OLD.version
       OR (OLD.version >= 1 AND NEW.created_at_nanos IS DISTINCT FROM OLD.created_at_nanos)
       OR NEW.updated_at < OLD.updated_at THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'invalid xms binding mutation';
    END IF;
    RETURN NEW;
END;
$function$;

CREATE TRIGGER xms_effect_guard_update
BEFORE UPDATE ON media.xms_effect_operations
FOR EACH ROW EXECUTE FUNCTION media.xms_guard_effect_update();
CREATE TRIGGER xms_effect_reject_delete
BEFORE DELETE ON media.xms_effect_operations
FOR EACH ROW EXECUTE FUNCTION media.xms_reject_delete();
CREATE TRIGGER xms_binding_guard_update
BEFORE UPDATE ON media.xms_session_bindings
FOR EACH ROW EXECUTE FUNCTION media.xms_guard_binding_update();
CREATE TRIGGER xms_binding_reject_delete
BEFORE DELETE ON media.xms_session_bindings
FOR EACH ROW EXECUTE FUNCTION media.xms_reject_delete();
CREATE TRIGGER xms_event_reject_mutation
BEFORE UPDATE OR DELETE ON media.xms_provider_events
FOR EACH ROW EXECUTE FUNCTION media.xms_reject_delete();

CREATE FUNCTION media.authorize_xms_endpoint_token_v1(
    p_tenant_id uuid, p_site_id text, p_deployment_epoch bigint,
    p_provider_id text, p_profile_id text, p_purpose text, p_token text
) RETURNS boolean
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
    token_hash text;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL
       OR context_actor IS NULL OR context_request IS NULL
       OR p_tenant_id IS NULL OR context_tenant IS DISTINCT FROM p_tenant_id
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_media_gateway', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid xms endpoint context';
    END IF;
    IF p_site_id IS NULL OR p_deployment_epoch IS NULL OR p_deployment_epoch < 1
       OR p_provider_id IS NULL OR p_profile_id IS NULL
       OR media.xms_valid_runtime_identity(
            p_site_id, p_deployment_epoch, p_provider_id, p_profile_id
       ) IS NOT TRUE
       OR p_purpose IS NULL OR p_purpose NOT IN ('origin', 'destination')
       OR media.xms_valid_endpoint_token(p_token) IS NOT TRUE THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid xms endpoint input';
    END IF;
    token_hash := pg_catalog.encode(
        extensions.digest(pg_catalog.convert_to(p_token, 'UTF8'), 'sha256'), 'hex'
    );
    RETURN EXISTS (
        SELECT 1
          FROM media.session_actions AS action
         WHERE action.deployment_id = context_deployment
           AND action.tenant_id = p_tenant_id
           AND action.site_id = p_site_id
           AND action.deployment_epoch = p_deployment_epoch
           AND action.state = 'executing'
           AND action.action_request_hash = action.action_event_document ->> 'request_hash'
           AND action.effect_binding = action.action_document -> 'effect_binding'
           AND action.action_document #>> '{request,provider_id}' = p_provider_id
           AND action.action_document #>> '{request,profile_id}' = p_profile_id
           AND token_hash = CASE p_purpose
                WHEN 'origin' THEN pg_catalog.encode(extensions.digest(
                    pg_catalog.convert_to(
                        action.action_document #>> '{request,origin_endpoint_token}', 'UTF8'
                    ), 'sha256'), 'hex')
                ELSE pg_catalog.encode(extensions.digest(
                    pg_catalog.convert_to(
                        action.action_document #>> '{request,destination_endpoint_token}', 'UTF8'
                    ), 'sha256'), 'hex')
           END
    );
END;
$function$;

CREATE FUNCTION media.authorize_xms_control_read_v1(
    p_tenant_id uuid, p_site_id text, p_deployment_epoch bigint,
    p_provider_id text, p_profile_id text, p_operation text, p_session_id text
) RETURNS boolean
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
    parsed_session uuid;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL
       OR context_actor IS NULL OR context_request IS NULL
       OR p_tenant_id IS NULL OR context_tenant IS DISTINCT FROM p_tenant_id
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_media_gateway', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid xms control context';
    END IF;
    IF p_site_id IS NULL OR p_deployment_epoch IS NULL OR p_deployment_epoch < 1
       OR p_provider_id IS NULL OR p_profile_id IS NULL
       OR media.xms_valid_runtime_identity(
            p_site_id, p_deployment_epoch, p_provider_id, p_profile_id
       ) IS NOT TRUE
       OR p_operation IS NULL OR p_operation NOT IN (
            'health', 'health_attest', 'health_attest_commit', 'create_replay',
            'create', 'query', 'query_commit', 'end'
       ) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid xms control input';
    END IF;
    IF p_operation IN ('health', 'health_attest', 'health_attest_commit') THEN
        RETURN p_session_id IS NULL;
    END IF;
    IF p_session_id IS NULL OR NOT media.valid_uuid_token(p_session_id) THEN
        RETURN false;
    END IF;
    parsed_session := p_session_id::uuid;
    IF p_operation = 'create_replay' THEN
        RETURN EXISTS (
            SELECT 1 FROM media.xms_effect_operations AS effect
             WHERE effect.deployment_id = context_deployment
               AND effect.tenant_id = p_tenant_id
               AND effect.provider_id = p_provider_id
               AND effect.profile_id = p_profile_id
               AND effect.operation = 'create'
               AND effect.session_id = parsed_session
        );
    END IF;
    IF p_operation = 'create' THEN
        RETURN EXISTS (
            SELECT 1
              FROM media.xms_effect_operations AS effect
              JOIN media.xms_session_bindings AS binding
                ON binding.deployment_id = effect.deployment_id
               AND binding.tenant_id = effect.tenant_id
               AND binding.session_id = effect.session_id
             WHERE effect.deployment_id = context_deployment
               AND effect.tenant_id = p_tenant_id
               AND effect.site_id = p_site_id
               AND effect.deployment_epoch = p_deployment_epoch
               AND effect.provider_id = p_provider_id
               AND effect.profile_id = p_profile_id
               AND effect.operation = 'create'
               AND effect.session_id = parsed_session
               AND effect.completion_document IS NULL
               AND binding.reservation_document = effect.request_document
        );
    END IF;
    IF p_operation = 'end' THEN
        RETURN EXISTS (
            SELECT 1
              FROM media.xms_effect_operations AS effect
              JOIN media.xms_session_bindings AS binding
                ON binding.deployment_id = effect.deployment_id
               AND binding.tenant_id = effect.tenant_id
               AND binding.session_id = effect.session_id
             WHERE effect.deployment_id = context_deployment
               AND effect.tenant_id = p_tenant_id
               AND effect.site_id = p_site_id
               AND effect.deployment_epoch = p_deployment_epoch
               AND effect.provider_id = p_provider_id
               AND effect.profile_id = p_profile_id
               AND effect.operation = 'end'
               AND effect.session_id = parsed_session
               AND effect.completion_document IS NULL
               AND binding.provider_id = p_provider_id
               AND binding.profile_id = p_profile_id
               AND binding.binding_document = effect.effect_binding_document
               AND media.xms_binding_matches_end_target(
                    binding.binding_document,
                    effect.request_document -> 'binding'
               )
        );
    END IF;
    RETURN EXISTS (
        SELECT 1 FROM media.xms_session_bindings AS binding
         WHERE binding.deployment_id = context_deployment
           AND binding.tenant_id = p_tenant_id
           AND binding.provider_id = p_provider_id
           AND binding.profile_id = p_profile_id
           AND binding.session_id = parsed_session
           AND binding.version >= 1
           AND (binding.binding_document #>> '{session,deployment_epoch}')::bigint
                <= p_deployment_epoch
           AND (
                (binding.binding_document #>> '{session,deployment_epoch}')::bigint
                    < p_deployment_epoch
                OR binding.binding_document #>> '{session,site_id}' = p_site_id
           )
    );
END;
$function$;

CREATE FUNCTION media.lookup_xms_effect_v1(
    p_tenant_id uuid, p_site_id text, p_deployment_epoch bigint,
    p_provider_id text, p_profile_id text, p_operation text,
    p_session_id uuid, p_idempotency_key text, p_request_hash text
) RETURNS TABLE(decision text, completion_document jsonb)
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
    stored media.xms_effect_operations%ROWTYPE;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL
       OR context_actor IS NULL OR context_request IS NULL
       OR p_tenant_id IS NULL OR context_tenant IS DISTINCT FROM p_tenant_id
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_media_gateway', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid xms effect lookup context';
    END IF;
    IF p_operation IS NULL OR p_operation NOT IN ('create', 'end') OR p_session_id IS NULL
       OR p_site_id IS NULL OR p_deployment_epoch IS NULL OR p_deployment_epoch < 1
       OR p_provider_id IS NULL OR p_profile_id IS NULL OR p_idempotency_key IS NULL
       OR media.xms_valid_runtime_identity(
            p_site_id, p_deployment_epoch, p_provider_id, p_profile_id
       ) IS NOT TRUE
       OR ((p_operation = 'create' AND NOT media.valid_uuid_token(p_idempotency_key))
           OR (p_operation = 'end' AND NOT media.xms_valid_opaque_text(p_idempotency_key)))
       OR p_request_hash IS NULL OR NOT media.xms_valid_sha256_text(p_request_hash) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid xms effect lookup input';
    END IF;
    SELECT candidate.* INTO stored
      FROM media.xms_effect_operations AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.operation = p_operation
       AND candidate.session_id = p_session_id;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'missing'::text, NULL::jsonb;
        RETURN;
    END IF;
    IF stored.site_id IS DISTINCT FROM p_site_id
       OR stored.deployment_epoch IS DISTINCT FROM p_deployment_epoch
       OR stored.provider_id IS DISTINCT FROM p_provider_id
       OR stored.profile_id IS DISTINCT FROM p_profile_id
       OR stored.idempotency_key IS DISTINCT FROM p_idempotency_key
       OR stored.request_hash IS DISTINCT FROM p_request_hash THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'xms effect lookup conflict';
    END IF;
    RETURN QUERY SELECT CASE WHEN stored.completion_document IS NULL
        THEN 'in_flight' ELSE 'completed' END, stored.completion_document;
END;
$function$;

CREATE FUNCTION media.claim_xms_effect_v1(
    p_tenant_id uuid, p_site_id text, p_deployment_epoch bigint,
    p_provider_id text, p_profile_id text, p_operation text,
    p_session_id uuid, p_idempotency_key text, p_request_hash text,
    p_request_document jsonb, p_expected_binding_document jsonb,
    p_claimed_at timestamptz
) RETURNS TABLE(
    decision text,
    completion_document jsonb,
    effect_binding_document jsonb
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
    stored media.xms_effect_operations%ROWTYPE;
    current_binding media.xms_session_bindings%ROWTYPE;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL
       OR context_actor IS NULL OR context_request IS NULL
       OR p_tenant_id IS NULL OR context_tenant IS DISTINCT FROM p_tenant_id
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_media_gateway', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid xms effect claim context';
    END IF;
    IF p_operation IS NULL OR p_operation NOT IN ('create', 'end') OR p_session_id IS NULL
       OR p_site_id IS NULL OR p_deployment_epoch IS NULL OR p_deployment_epoch < 1
       OR p_provider_id IS NULL OR p_profile_id IS NULL OR p_idempotency_key IS NULL
       OR media.xms_valid_runtime_identity(
            p_site_id, p_deployment_epoch, p_provider_id, p_profile_id
       ) IS NOT TRUE
       OR ((p_operation = 'create' AND NOT media.valid_uuid_token(p_idempotency_key))
           OR (p_operation = 'end' AND NOT media.xms_valid_opaque_text(p_idempotency_key)))
       OR p_request_hash IS NULL OR NOT media.xms_valid_sha256_text(p_request_hash)
       OR NOT media.xms_valid_document_v1(p_request_document, p_operation || '_request')
       OR p_request_document ->> 'tenant_id' <> p_tenant_id::text
       OR p_request_document ->> 'deployment_id' <> context_deployment::text
       OR p_request_document ->> 'site_id' <> p_site_id
       OR (p_request_document ->> 'deployment_epoch')::bigint <> p_deployment_epoch
       OR p_request_document ->> 'provider_id' <> p_provider_id
       OR p_request_document ->> 'profile_id' <> p_profile_id
       OR p_request_document ->> 'session_id' <> p_session_id::text
       OR p_request_document ->> 'idempotency_key' <> p_idempotency_key
       OR p_request_document ->> 'request_hash' <> p_request_hash
       OR (p_operation = 'create' AND p_expected_binding_document IS NOT NULL)
       OR (p_operation = 'end' AND (
            media.xms_valid_document_v1(
                p_expected_binding_document, 'binding'
            ) IS NOT TRUE
            OR media.xms_binding_matches_end_target(
                p_expected_binding_document,
                p_request_document -> 'binding'
            ) IS NOT TRUE
       ))
       OR media.xms_valid_write_time(p_claimed_at) IS NOT TRUE THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid xms effect claim input';
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        context_deployment::text || ':xms-effect:' || p_operation || ':' || p_session_id::text,
        491889588020650001::bigint
    ));
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        context_deployment::text || ':' || p_tenant_id::text || ':xms-effect:'
            || p_operation || ':' || p_session_id::text,
        491889588020650002::bigint
    ));
    SELECT candidate.* INTO stored
      FROM media.xms_effect_operations AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.operation = p_operation
       AND candidate.session_id = p_session_id
     FOR UPDATE;
    IF FOUND THEN
        IF stored.site_id IS DISTINCT FROM p_site_id
           OR stored.deployment_epoch IS DISTINCT FROM p_deployment_epoch
           OR stored.provider_id IS DISTINCT FROM p_provider_id
           OR stored.profile_id IS DISTINCT FROM p_profile_id
           OR stored.idempotency_key IS DISTINCT FROM p_idempotency_key
           OR stored.request_hash IS DISTINCT FROM p_request_hash
           OR (p_operation = 'create' AND stored.request_document IS DISTINCT FROM p_request_document)
           OR (p_operation = 'end' AND stored.request_document IS DISTINCT FROM p_request_document) THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'xms effect claim conflict';
        END IF;
        RETURN QUERY SELECT CASE WHEN stored.completion_document IS NULL
            THEN 'in_flight' ELSE 'completed' END, stored.completion_document,
            stored.effect_binding_document;
        RETURN;
    END IF;
    IF p_operation = 'create' THEN
        IF NOT EXISTS (
            SELECT 1 FROM media.session_actions AS action
             WHERE action.deployment_id = context_deployment
               AND action.tenant_id = p_tenant_id
               AND action.session_id = p_session_id
               AND action.id = p_idempotency_key::uuid
               AND action.attempt_id = (p_request_document ->> 'attempt_id')::uuid
               AND action.site_id = p_site_id
               AND action.deployment_epoch = p_deployment_epoch
               AND action.state = 'executing'
               AND action.action_request_hash = p_request_hash
               AND action.action_document #>> '{request,provider_id}' = p_provider_id
               AND action.action_document #>> '{request,profile_id}' = p_profile_id
               AND action.action_document #>> '{request,codec_policy_snapshot_id}'
                    = p_request_document ->> 'codec_policy_snapshot_id'
               AND action.action_document #>> '{request,consent_policy_snapshot_id}'
                    = p_request_document ->> 'consent_policy_snapshot_id'
               AND action.action_document #>> '{request,route_policy_snapshot_id}'
                    = p_request_document ->> 'route_policy_snapshot_id'
               AND action.action_document #>> '{request,max_duration_seconds}'
                    = p_request_document ->> 'max_duration_seconds'
               AND action.action_document #>> '{request,answer_timeout_seconds}'
                    = p_request_document ->> 'answer_timeout_seconds'
               AND action.action_document #>> '{request,media_kind}'
                    = p_request_document ->> 'media_kind'
               AND action.action_document #>> '{request,signaling}'
                    = p_request_document ->> 'signaling'
               AND action.action_document #>> '{request,transport}'
                    = p_request_document ->> 'transport'
               AND action.action_document #>> '{request,security}'
                    = p_request_document ->> 'security'
               AND action.action_document #>> '{request,audio_codec}'
                    = p_request_document ->> 'audio_codec'
               AND action.action_document #>> '{request,video_codec}'
                    = p_request_document ->> 'video_codec'
               AND pg_catalog.encode(extensions.digest(pg_catalog.convert_to(
                    action.action_document #>> '{request,origin_endpoint_token}', 'UTF8'
               ), 'sha256'), 'hex') = p_request_document ->> 'origin_endpoint_token_sha256'
               AND pg_catalog.encode(extensions.digest(pg_catalog.convert_to(
                    action.action_document #>> '{request,destination_endpoint_token}', 'UTF8'
               ), 'sha256'), 'hex') = p_request_document ->> 'destination_endpoint_token_sha256'
        ) THEN
            RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'xms create intent not executing';
        END IF;
    ELSE
        SELECT candidate.* INTO current_binding
          FROM media.xms_session_bindings AS candidate
         WHERE candidate.deployment_id = context_deployment
           AND candidate.tenant_id = p_tenant_id
           AND candidate.session_id = p_session_id
         FOR UPDATE;
        IF NOT FOUND OR current_binding.version < 1
           OR current_binding.provider_id IS DISTINCT FROM p_provider_id
           OR current_binding.profile_id IS DISTINCT FROM p_profile_id
           OR NOT media.xms_binding_matches_end_target(
                current_binding.binding_document,
                p_request_document -> 'binding'
           )
           OR current_binding.binding_document
                IS DISTINCT FROM p_expected_binding_document
           OR (current_binding.binding_document #>> '{session,deployment_epoch}')::bigint
                > p_deployment_epoch
           OR (
                (current_binding.binding_document #>> '{session,deployment_epoch}')::bigint
                    = p_deployment_epoch
                AND current_binding.binding_document #>> '{session,site_id}'
                    IS DISTINCT FROM p_site_id
           ) THEN
            RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'xms end binding not current';
        END IF;
    END IF;
    INSERT INTO media.xms_effect_operations (
        deployment_id, tenant_id, site_id, deployment_epoch, provider_id,
        profile_id, operation, session_id, idempotency_key, request_hash,
        request_document, effect_binding_document, completion_document,
        claimed_at, completed_at
    ) VALUES (
        context_deployment, p_tenant_id, p_site_id, p_deployment_epoch,
        p_provider_id, p_profile_id, p_operation, p_session_id,
        p_idempotency_key, p_request_hash, p_request_document,
        CASE WHEN p_operation = 'end'
            THEN p_expected_binding_document ELSE NULL END,
        NULL,
        p_claimed_at, NULL
    );
    RETURN QUERY SELECT 'execute'::text, NULL::jsonb,
        CASE WHEN p_operation = 'end'
            THEN p_expected_binding_document ELSE NULL::jsonb END;
END;
$function$;

CREATE FUNCTION media.complete_xms_effect_v1(
    p_tenant_id uuid, p_site_id text, p_deployment_epoch bigint,
    p_provider_id text, p_profile_id text, p_operation text,
    p_session_id uuid, p_idempotency_key text, p_request_hash text,
    p_completion_document jsonb, p_completed_at timestamptz
) RETURNS boolean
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
    stored media.xms_effect_operations%ROWTYPE;
    stored_binding media.xms_session_bindings%ROWTYPE;
    binding_found boolean := false;
    completion_binding jsonb;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL
       OR context_actor IS NULL OR context_request IS NULL
       OR p_tenant_id IS NULL OR context_tenant IS DISTINCT FROM p_tenant_id
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_media_gateway', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid xms effect completion context';
    END IF;
    IF p_operation IS NULL OR p_operation NOT IN ('create', 'end') OR p_session_id IS NULL
       OR p_site_id IS NULL OR p_deployment_epoch IS NULL OR p_deployment_epoch < 1
       OR p_provider_id IS NULL OR p_profile_id IS NULL OR p_idempotency_key IS NULL
       OR media.xms_valid_runtime_identity(
            p_site_id, p_deployment_epoch, p_provider_id, p_profile_id
       ) IS NOT TRUE
       OR ((p_operation = 'create' AND NOT media.valid_uuid_token(p_idempotency_key))
           OR (p_operation = 'end' AND NOT media.xms_valid_opaque_text(p_idempotency_key)))
       OR p_request_hash IS NULL OR NOT media.xms_valid_sha256_text(p_request_hash)
       OR NOT media.xms_valid_document_v1(
            p_completion_document, p_operation || '_completion'
       ) OR media.xms_valid_write_time(p_completed_at) IS NOT TRUE THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid xms effect completion input';
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        context_deployment::text || ':xms-effect:' || p_operation || ':' || p_session_id::text,
        491889588020650001::bigint
    ));
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        context_deployment::text || ':' || p_tenant_id::text || ':xms-effect:'
            || p_operation || ':' || p_session_id::text,
        491889588020650002::bigint
    ));
    SELECT candidate.* INTO stored
      FROM media.xms_effect_operations AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.operation = p_operation
       AND candidate.session_id = p_session_id
     FOR UPDATE;
    IF NOT FOUND OR stored.site_id IS DISTINCT FROM p_site_id
       OR stored.deployment_epoch IS DISTINCT FROM p_deployment_epoch
       OR stored.provider_id IS DISTINCT FROM p_provider_id
       OR stored.profile_id IS DISTINCT FROM p_profile_id
       OR stored.idempotency_key IS DISTINCT FROM p_idempotency_key
       OR stored.request_hash IS DISTINCT FROM p_request_hash
       OR p_completed_at < stored.claimed_at THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'xms effect completion conflict';
    END IF;
    IF media.xms_completion_matches_request(
        p_completion_document, stored.request_document, p_operation
    ) IS NOT TRUE THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'xms effect completion does not match durable request';
    END IF;
    IF p_operation = 'end'
       AND p_completion_document #>> '{adapter_error,ambiguous}' = 'true'
       AND media.xms_ambiguous_end_completion_matches_effect(
            p_completion_document,
            stored.effect_binding_document,
            stored.request_document
       ) IS NOT TRUE THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'xms ambiguous end completion projection conflict';
    END IF;
    IF stored.completion_document IS NOT NULL THEN
        IF stored.completion_document IS DISTINCT FROM p_completion_document THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'xms effect completion drift';
        END IF;
        RETURN true;
    END IF;
    -- Completion always closes over the same effect->binding graph lock order.
    -- In particular a null End failure must not race or follow the atomic
    -- termination projection and contradict an Ending durable binding.
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
            context_deployment::text || ':xms-binding:' || p_session_id::text,
            491889588020650003::bigint
        ));
        PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
            context_deployment::text || ':' || p_tenant_id::text || ':xms-binding:'
                || p_session_id::text,
            491889588020650004::bigint
        ));
        SELECT candidate.* INTO stored_binding
          FROM media.xms_session_bindings AS candidate
         WHERE candidate.deployment_id = context_deployment
           AND candidate.tenant_id = p_tenant_id
           AND candidate.session_id = p_session_id
         FOR UPDATE;
        binding_found := FOUND;
        IF p_operation = 'create' THEN
            IF binding_found AND (
                stored_binding.provider_id IS DISTINCT FROM p_provider_id
                OR stored_binding.profile_id IS DISTINCT FROM p_profile_id
                OR stored_binding.reservation_site_id IS DISTINCT FROM p_site_id
                OR stored_binding.reservation_epoch IS DISTINCT FROM p_deployment_epoch
                OR stored_binding.idempotency_key IS DISTINCT FROM p_idempotency_key
                OR stored_binding.request_hash IS DISTINCT FROM p_request_hash
                OR stored_binding.reservation_document IS DISTINCT FROM stored.request_document
            ) THEN
                RAISE EXCEPTION USING
                    ERRCODE = '23514', MESSAGE = 'xms create completion reservation conflict';
            END IF;
            IF p_completion_document -> 'binding' = 'null'::jsonb THEN
                IF binding_found AND stored_binding.version >= 1 THEN
                    RAISE EXCEPTION USING
                        ERRCODE = '23514',
                        MESSAGE = 'xms create failure conflicts with created binding';
                END IF;
            ELSE
                IF NOT binding_found THEN
                    RAISE EXCEPTION USING
                        ERRCODE = '23514', MESSAGE = 'xms completion binding missing';
                END IF;
                completion_binding := (p_completion_document -> 'binding')
                    || pg_catalog.jsonb_build_object('schema_version', 1);
                IF media.xms_initial_binding_matches_create(
                        completion_binding, stored.request_document
                   ) IS NOT TRUE
                   OR media.xms_timestamp_nanos(
                        completion_binding #>> '{session,created_at}'
                   ) IS DISTINCT FROM media.xms_timestamp_nanos(
                        completion_binding #>> '{session,updated_at}'
                   ) THEN
                    RAISE EXCEPTION USING
                        ERRCODE = '23514', MESSAGE = 'xms create completion binding conflict';
                END IF;
            END IF;
            IF p_completion_document #>> '{result,outcome}' = 'accepted' THEN
                IF stored_binding.version < 1
                   OR stored_binding.created_binding_document
                        IS DISTINCT FROM completion_binding THEN
                    RAISE EXCEPTION USING
                        ERRCODE = '23514',
                        MESSAGE = 'xms accepted completion has no created binding';
                END IF;
            ELSIF p_completion_document #>> '{result,outcome}' = 'unknown' THEN
                IF p_completion_document -> 'binding' <> 'null'::jsonb THEN
                    IF stored_binding.version >= 1
                       AND stored_binding.created_binding_document
                            IS DISTINCT FROM completion_binding THEN
                        RAISE EXCEPTION USING
                            ERRCODE = '23514',
                            MESSAGE = 'xms unknown completion binding drift';
                    END IF;
                    IF stored_binding.version = 0
                       AND media.xms_nanos_in_write_window(media.xms_timestamp_nanos(
                            completion_binding #>> '{session,created_at}'
                       )) IS NOT TRUE THEN
                        RAISE EXCEPTION USING
                            ERRCODE = '23514',
                            MESSAGE = 'stale xms unknown completion cannot authorize repair';
                    END IF;
                END IF;
            ELSIF p_completion_document #>> '{result,outcome}' NOT IN (
                'rejected', 'retryable_failure'
            ) THEN
                RAISE EXCEPTION USING
                    ERRCODE = '23514', MESSAGE = 'xms create binding outcome conflict';
            END IF;
        ELSE
            IF NOT binding_found
               OR stored_binding.provider_id IS DISTINCT FROM p_provider_id
               OR stored_binding.profile_id IS DISTINCT FROM p_profile_id
               OR media.xms_valid_document_v1(
                    stored.effect_binding_document, 'binding'
                  ) IS NOT TRUE
               OR media.xms_binding_matches_end_target(
                    stored.effect_binding_document,
                    stored.request_document -> 'binding'
                  ) IS NOT TRUE
               OR stored_binding.version <
                    (stored.effect_binding_document ->> 'version')::bigint THEN
                RAISE EXCEPTION USING
                    ERRCODE = '23514', MESSAGE = 'xms completion binding missing';
            END IF;
            IF media.xms_binding_matches_end_target(
                    stored_binding.binding_document,
                    stored.request_document -> 'binding'
               ) IS NOT TRUE THEN
                RAISE EXCEPTION USING
                    ERRCODE = '23514', MESSAGE = 'xms end completion binding conflict';
            END IF;
            IF p_completion_document -> 'binding' = 'null'::jsonb THEN
                IF stored.effect_binding_document #>> '{session,state}'
                        IN ('ending', 'ended') THEN
                    RAISE EXCEPTION USING
                        ERRCODE = '23514',
                        MESSAGE = 'xms end failure conflicts with termination projection';
                END IF;
            ELSE
                completion_binding := (p_completion_document -> 'binding')
                    || pg_catalog.jsonb_build_object('schema_version', 1);
                IF completion_binding IS DISTINCT FROM stored.effect_binding_document
                   OR stored_binding.version < (completion_binding ->> 'version')::bigint
                   OR stored_binding.binding_document #>> '{session,state}'
                        NOT IN ('ending', 'ended') THEN
                    RAISE EXCEPTION USING
                        ERRCODE = '23514', MESSAGE = 'xms end completion binding conflict';
                END IF;
            END IF;
        END IF;
    PERFORM pg_catalog.set_config('app.media_xms_transition', 'on', true);
    UPDATE media.xms_effect_operations
       SET completion_document = p_completion_document,
           completed_at = p_completed_at
     WHERE deployment_id = context_deployment
       AND tenant_id = p_tenant_id
       AND operation = p_operation
       AND session_id = p_session_id;
    RETURN true;
END;
$function$;

CREATE FUNCTION media.reserve_xms_create_v1(
    p_tenant_id uuid, p_site_id text, p_deployment_epoch bigint,
    p_provider_id text, p_profile_id text, p_session_id uuid,
    p_idempotency_key text, p_request_hash text, p_request_document jsonb,
    p_reserved_at timestamptz
) RETURNS boolean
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
    stored_effect media.xms_effect_operations%ROWTYPE;
    effect_found boolean := false;
    stored media.xms_session_bindings%ROWTYPE;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL
       OR context_actor IS NULL OR context_request IS NULL
       OR p_tenant_id IS NULL OR context_tenant IS DISTINCT FROM p_tenant_id
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_media_gateway', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid xms reservation context';
    END IF;
    IF p_session_id IS NULL OR p_site_id IS NULL
       OR p_deployment_epoch IS NULL OR p_deployment_epoch < 1
       OR p_provider_id IS NULL OR p_profile_id IS NULL
       OR media.xms_valid_runtime_identity(
            p_site_id, p_deployment_epoch, p_provider_id, p_profile_id
       ) IS NOT TRUE
       OR NOT media.valid_uuid_token(p_idempotency_key)
       OR p_request_hash IS NULL OR NOT media.xms_valid_sha256_text(p_request_hash)
       OR NOT media.xms_valid_document_v1(p_request_document, 'create_request')
       OR p_request_document ->> 'tenant_id' <> p_tenant_id::text
       OR p_request_document ->> 'deployment_id' <> context_deployment::text
       OR p_request_document ->> 'site_id' <> p_site_id
       OR (p_request_document ->> 'deployment_epoch')::bigint <> p_deployment_epoch
       OR p_request_document ->> 'provider_id' <> p_provider_id
       OR p_request_document ->> 'profile_id' <> p_profile_id
       OR p_request_document ->> 'session_id' <> p_session_id::text
       OR p_request_document ->> 'aggregate_id' <> p_session_id::text
       OR p_request_document ->> 'idempotency_key' <> p_idempotency_key
       OR p_request_document ->> 'request_hash' <> p_request_hash THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid xms reservation input';
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        context_deployment::text || ':xms-effect:create:' || p_session_id::text,
        491889588020650001::bigint
    ));
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        context_deployment::text || ':' || p_tenant_id::text
            || ':xms-effect:create:' || p_session_id::text,
        491889588020650002::bigint
    ));
    SELECT candidate.* INTO stored_effect
      FROM media.xms_effect_operations AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.operation = 'create'
       AND candidate.session_id = p_session_id
     FOR UPDATE;
    effect_found := FOUND;
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        context_deployment::text || ':xms-binding:' || p_session_id::text,
        491889588020650003::bigint
    ));
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        context_deployment::text || ':' || p_tenant_id::text || ':xms-binding:'
            || p_session_id::text,
        491889588020650004::bigint
    ));
    SELECT candidate.* INTO stored
      FROM media.xms_session_bindings AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.session_id = p_session_id
     FOR UPDATE;
    IF FOUND THEN
        IF stored.provider_id IS DISTINCT FROM p_provider_id
           OR stored.profile_id IS DISTINCT FROM p_profile_id
           OR stored.reservation_site_id IS DISTINCT FROM p_site_id
           OR stored.reservation_epoch IS DISTINCT FROM p_deployment_epoch
           OR stored.idempotency_key IS DISTINCT FROM p_idempotency_key
           OR stored.request_hash IS DISTINCT FROM p_request_hash
           OR stored.reservation_document IS DISTINCT FROM p_request_document THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'xms reservation conflict';
        END IF;
        RETURN true;
    END IF;
    IF media.xms_valid_write_time(p_reserved_at) IS NOT TRUE THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid xms reservation input';
    END IF;
    IF NOT effect_found
       OR stored_effect.site_id IS DISTINCT FROM p_site_id
       OR stored_effect.deployment_epoch IS DISTINCT FROM p_deployment_epoch
       OR stored_effect.provider_id IS DISTINCT FROM p_provider_id
       OR stored_effect.profile_id IS DISTINCT FROM p_profile_id
       OR stored_effect.idempotency_key IS DISTINCT FROM p_idempotency_key
       OR stored_effect.request_hash IS DISTINCT FROM p_request_hash
       OR stored_effect.request_document IS DISTINCT FROM p_request_document
       OR stored_effect.completion_document IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'xms reservation has no live claim';
    END IF;
    INSERT INTO media.xms_session_bindings (
        deployment_id, tenant_id, session_id, provider_id, profile_id,
        reservation_site_id, reservation_epoch, idempotency_key, request_hash,
        reservation_document, created_binding_document, binding_document,
        version, created_at_nanos, lifecycle_watermark_nanos,
        quality_watermark_nanos, reserved_at, updated_at
    ) VALUES (
        context_deployment, p_tenant_id, p_session_id, p_provider_id, p_profile_id,
        p_site_id, p_deployment_epoch, p_idempotency_key, p_request_hash,
        p_request_document, NULL, NULL, 0, NULL, NULL, NULL,
        p_reserved_at, p_reserved_at
    );
    RETURN true;
END;
$function$;

CREATE FUNCTION media.save_xms_created_v1(
    p_tenant_id uuid, p_site_id text, p_deployment_epoch bigint,
    p_provider_id text, p_profile_id text, p_session_id uuid,
    p_request_hash text, p_binding_document jsonb,
    p_created_at_nanos bigint, p_updated_at_nanos bigint,
    p_saved_at timestamptz
) RETURNS boolean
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
    stored_effect media.xms_effect_operations%ROWTYPE;
    effect_found boolean := false;
    stored media.xms_session_bindings%ROWTYPE;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL
       OR context_actor IS NULL OR context_request IS NULL
       OR p_tenant_id IS NULL OR context_tenant IS DISTINCT FROM p_tenant_id
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_media_gateway', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid xms save-created context';
    END IF;
    IF p_session_id IS NULL OR p_site_id IS NULL
       OR p_deployment_epoch IS NULL OR p_deployment_epoch < 1
       OR p_provider_id IS NULL OR p_profile_id IS NULL
       OR media.xms_valid_runtime_identity(
            p_site_id, p_deployment_epoch, p_provider_id, p_profile_id
       ) IS NOT TRUE
       OR p_request_hash IS NULL OR NOT media.xms_valid_sha256_text(p_request_hash)
       OR NOT media.xms_valid_document_v1(p_binding_document, 'binding')
       OR p_binding_document ->> 'request_hash' <> p_request_hash
       OR p_binding_document ->> 'profile_id' <> p_profile_id
       OR p_binding_document #>> '{session,tenant_id}' <> p_tenant_id::text
       OR p_binding_document #>> '{session,deployment_id}' <> context_deployment::text
       OR p_binding_document #>> '{session,site_id}' <> p_site_id
       OR (p_binding_document #>> '{session,deployment_epoch}')::bigint <> p_deployment_epoch
       OR p_binding_document #>> '{session,provider_id}' <> p_provider_id
       OR p_binding_document #>> '{session,profile_id}' <> p_profile_id
       OR p_binding_document #>> '{session,session_id}' <> p_session_id::text
       OR (p_binding_document ->> 'version')::bigint <> 1
       OR p_created_at_nanos IS NULL OR p_updated_at_nanos IS NULL
       OR p_updated_at_nanos < p_created_at_nanos
       OR p_updated_at_nanos IS DISTINCT FROM p_created_at_nanos
       OR p_created_at_nanos IS DISTINCT FROM media.xms_timestamp_nanos(
            p_binding_document #>> '{session,created_at}'
       )
       OR p_updated_at_nanos IS DISTINCT FROM media.xms_timestamp_nanos(
            p_binding_document #>> '{session,updated_at}'
       )
       OR media.xms_valid_write_time(p_saved_at) IS NOT TRUE THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid xms save-created input';
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        context_deployment::text || ':xms-effect:create:' || p_session_id::text,
        491889588020650001::bigint
    ));
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        context_deployment::text || ':' || p_tenant_id::text
            || ':xms-effect:create:' || p_session_id::text,
        491889588020650002::bigint
    ));
    SELECT candidate.* INTO stored_effect
      FROM media.xms_effect_operations AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.operation = 'create'
       AND candidate.session_id = p_session_id
     FOR UPDATE;
    effect_found := FOUND;
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        context_deployment::text || ':xms-binding:' || p_session_id::text,
        491889588020650003::bigint
    ));
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        context_deployment::text || ':' || p_tenant_id::text || ':xms-binding:'
            || p_session_id::text,
        491889588020650004::bigint
    ));
    SELECT candidate.* INTO stored
      FROM media.xms_session_bindings AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.session_id = p_session_id
     FOR UPDATE;
    IF NOT FOUND OR stored.provider_id IS DISTINCT FROM p_provider_id
       OR stored.profile_id IS DISTINCT FROM p_profile_id
       OR stored.reservation_site_id IS DISTINCT FROM p_site_id
       OR stored.reservation_epoch IS DISTINCT FROM p_deployment_epoch
       OR stored.request_hash IS DISTINCT FROM p_request_hash
       OR p_saved_at < stored.reserved_at THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'xms save-created reservation conflict';
    END IF;
    IF media.xms_initial_binding_matches_create(
        p_binding_document, stored.reservation_document
    ) IS NOT TRUE THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'xms initial binding does not match durable create request';
    END IF;
    IF stored.version >= 1 THEN
        IF stored.created_binding_document IS DISTINCT FROM p_binding_document
           OR stored.created_at_nanos IS DISTINCT FROM p_created_at_nanos THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'xms save-created replay conflict';
        END IF;
        RETURN true;
    END IF;
    IF NOT effect_found
       OR stored_effect.site_id IS DISTINCT FROM p_site_id
       OR stored_effect.deployment_epoch IS DISTINCT FROM p_deployment_epoch
       OR stored_effect.provider_id IS DISTINCT FROM p_provider_id
       OR stored_effect.profile_id IS DISTINCT FROM p_profile_id
       OR stored_effect.idempotency_key IS DISTINCT FROM stored.idempotency_key
       OR stored_effect.request_hash IS DISTINCT FROM stored.request_hash
       OR stored_effect.request_document IS DISTINCT FROM stored.reservation_document THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'xms save-created has no durable create authority';
    END IF;
    IF stored_effect.completion_document IS NULL THEN
        IF media.xms_nanos_in_write_window(p_created_at_nanos) IS NOT TRUE
           OR media.xms_nanos_in_write_window(p_updated_at_nanos) IS NOT TRUE THEN
            RAISE EXCEPTION USING
                ERRCODE = '22023',
                MESSAGE = 'stale xms save-created has no exact completed effect';
        END IF;
    ELSIF stored_effect.completion_document #>> '{result,outcome}'
            IS DISTINCT FROM 'unknown'
       OR media.xms_completion_matches_request(
            stored_effect.completion_document,
            stored_effect.request_document,
            'create'
       ) IS NOT TRUE
       OR stored_effect.completion_document -> 'binding'
            IS DISTINCT FROM p_binding_document - 'schema_version' THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'xms save-created effect conflict';
    END IF;
    PERFORM pg_catalog.set_config('app.media_xms_transition', 'on', true);
    UPDATE media.xms_session_bindings
       SET created_binding_document = p_binding_document,
           binding_document = p_binding_document,
           version = 1,
           created_at_nanos = p_created_at_nanos,
           lifecycle_watermark_nanos = p_updated_at_nanos,
           updated_at = p_saved_at
     WHERE deployment_id = context_deployment
       AND tenant_id = p_tenant_id AND session_id = p_session_id;
    RETURN true;
END;
$function$;

CREATE FUNCTION media.lookup_xms_binding_v1(
    p_tenant_id uuid, p_site_id text, p_deployment_epoch bigint,
    p_provider_id text, p_profile_id text, p_session_id uuid
) RETURNS TABLE(binding_document jsonb, quality_watermark bigint)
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
    stored media.xms_session_bindings%ROWTYPE;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL
       OR context_actor IS NULL OR context_request IS NULL
       OR p_tenant_id IS NULL OR context_tenant IS DISTINCT FROM p_tenant_id
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_media_gateway', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid xms binding lookup context';
    END IF;
    IF p_site_id IS NULL OR p_deployment_epoch IS NULL OR p_deployment_epoch < 1
       OR p_provider_id IS NULL OR p_profile_id IS NULL OR p_session_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid xms binding lookup input';
    END IF;
    IF media.xms_valid_runtime_identity(
        p_site_id, p_deployment_epoch, p_provider_id, p_profile_id
    ) IS NOT TRUE THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid xms binding lookup input';
    END IF;
    SELECT candidate.* INTO stored
      FROM media.xms_session_bindings AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.session_id = p_session_id;
    IF NOT FOUND OR stored.version = 0 THEN
        RETURN;
    END IF;
    IF stored.provider_id IS DISTINCT FROM p_provider_id
       OR stored.profile_id IS DISTINCT FROM p_profile_id
       OR (stored.binding_document #>> '{session,deployment_epoch}')::bigint
            > p_deployment_epoch
       OR (
            (stored.binding_document #>> '{session,deployment_epoch}')::bigint
                = p_deployment_epoch
            AND stored.binding_document #>> '{session,site_id}' <> p_site_id
       ) OR stored.quality_watermark_nanos IS NOT NULL
            AND stored.quality_watermark_nanos < stored.created_at_nanos THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'xms binding lookup conflict';
    END IF;
    RETURN QUERY SELECT stored.binding_document, stored.quality_watermark_nanos;
END;
$function$;

CREATE FUNCTION media.authorize_xms_event_v1(
    p_tenant_id uuid, p_site_id text, p_deployment_epoch bigint,
    p_provider_id text, p_profile_id text, p_session_id uuid,
    p_request_hash text, p_binding_document jsonb
) RETURNS boolean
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
    IF context_deployment IS NULL OR context_tenant IS NULL
       OR context_actor IS NULL OR context_request IS NULL
       OR p_tenant_id IS NULL OR context_tenant IS DISTINCT FROM p_tenant_id
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_media_gateway', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid xms event authorization context';
    END IF;
    IF p_site_id IS NULL OR p_deployment_epoch IS NULL OR p_deployment_epoch < 1
       OR p_provider_id IS NULL OR p_profile_id IS NULL OR p_session_id IS NULL
       OR media.xms_valid_runtime_identity(
            p_site_id, p_deployment_epoch, p_provider_id, p_profile_id
       ) IS NOT TRUE
       OR p_request_hash IS NULL OR NOT media.xms_valid_sha256_text(p_request_hash)
       OR NOT media.xms_valid_document_v1(p_binding_document, 'binding') THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid xms event authorization input';
    END IF;
    RETURN EXISTS (
        SELECT 1 FROM media.xms_session_bindings AS binding
         WHERE binding.deployment_id = context_deployment
           AND binding.tenant_id = p_tenant_id
           AND binding.provider_id = p_provider_id
           AND binding.profile_id = p_profile_id
           AND binding.session_id = p_session_id
           AND binding.binding_document = p_binding_document
           AND (binding.binding_document #>> '{session,deployment_epoch}')::bigint
                <= p_deployment_epoch
           AND (
                (binding.binding_document #>> '{session,deployment_epoch}')::bigint
                    < p_deployment_epoch
                OR binding.binding_document #>> '{session,site_id}' = p_site_id
           )
    );
END;
$function$;

CREATE FUNCTION media.advance_xms_binding_v1(
    p_tenant_id uuid, p_site_id text, p_deployment_epoch bigint,
    p_provider_id text, p_profile_id text, p_session_id uuid,
    p_expected_version bigint, p_mode text, p_end_request_hash text,
    p_binding_document jsonb, p_lifecycle_watermark_nanos bigint,
    p_quality_watermark_nanos bigint, p_updated_at timestamptz
) RETURNS boolean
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
    stored media.xms_session_bindings%ROWTYPE;
    expected_binding jsonb;
    updated_effects integer;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL
       OR context_actor IS NULL OR context_request IS NULL
       OR p_tenant_id IS NULL OR context_tenant IS DISTINCT FROM p_tenant_id
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_media_gateway', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid xms binding advance context';
    END IF;
    IF p_mode IS NULL OR p_mode NOT IN ('snapshot', 'termination')
       OR p_expected_version IS NULL
       OR p_site_id IS NULL OR p_deployment_epoch IS NULL OR p_deployment_epoch < 1
       OR p_provider_id IS NULL OR p_profile_id IS NULL OR p_session_id IS NULL
       OR media.xms_valid_runtime_identity(
            p_site_id, p_deployment_epoch, p_provider_id, p_profile_id
       ) IS NOT TRUE
       OR p_expected_version < 1 OR p_expected_version >= 9223372036854775807
       OR NOT media.xms_valid_document_v1(p_binding_document, 'binding')
       OR (p_binding_document ->> 'version')::bigint <> p_expected_version + 1
       OR p_binding_document #>> '{session,tenant_id}' <> p_tenant_id::text
       OR p_binding_document #>> '{session,deployment_id}' <> context_deployment::text
       OR p_binding_document #>> '{session,site_id}' <> p_site_id
       OR (p_binding_document #>> '{session,deployment_epoch}')::bigint <> p_deployment_epoch
       OR p_binding_document #>> '{session,provider_id}' <> p_provider_id
       OR p_binding_document #>> '{session,profile_id}' <> p_profile_id
       OR p_binding_document #>> '{session,session_id}' <> p_session_id::text
       OR p_lifecycle_watermark_nanos IS NULL
       OR p_lifecycle_watermark_nanos IS DISTINCT FROM media.xms_timestamp_nanos(
            p_binding_document #>> '{session,updated_at}'
       )
       OR (
            p_mode = 'termination'
            AND media.xms_nanos_in_write_window(p_lifecycle_watermark_nanos) IS NOT TRUE
       )
       OR p_quality_watermark_nanos IS NOT NULL
       OR media.xms_valid_write_time(p_updated_at) IS NOT TRUE
       OR (p_mode = 'snapshot' AND p_end_request_hash IS NOT NULL)
       OR (p_mode = 'termination' AND NOT media.xms_valid_sha256_text(p_end_request_hash)) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid xms binding advance input';
    END IF;
    IF p_mode = 'termination' THEN
        PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
            context_deployment::text || ':xms-effect:end:' || p_session_id::text,
            491889588020650001::bigint
        ));
        PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
            context_deployment::text || ':' || p_tenant_id::text
                || ':xms-effect:end:' || p_session_id::text,
            491889588020650002::bigint
        ));
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        context_deployment::text || ':xms-binding:' || p_session_id::text,
        491889588020650003::bigint
    ));
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        context_deployment::text || ':' || p_tenant_id::text || ':xms-binding:'
            || p_session_id::text,
        491889588020650004::bigint
    ));
    SELECT candidate.* INTO stored
      FROM media.xms_session_bindings AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.session_id = p_session_id
     FOR UPDATE;
    IF NOT FOUND OR stored.version IS DISTINCT FROM p_expected_version
       OR stored.provider_id IS DISTINCT FROM p_provider_id
       OR stored.profile_id IS DISTINCT FROM p_profile_id
       OR NOT media.xms_binding_transition_valid(
            stored.binding_document, p_binding_document, false
       ) OR p_updated_at < stored.updated_at
       OR p_lifecycle_watermark_nanos < stored.lifecycle_watermark_nanos
       THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'xms binding advance conflict';
    END IF;
    IF p_mode = 'snapshot'
       AND p_lifecycle_watermark_nanos IS DISTINCT FROM stored.lifecycle_watermark_nanos THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514', MESSAGE = 'xms snapshot lifecycle watermark conflict';
    END IF;
    IF p_mode = 'snapshot' AND NOT (
        (
            stored.binding_document #>> '{session,state}' IN (
                'establishing', 'unknown', 'active'
            )
            AND p_binding_document #>> '{session,state}' = 'active'
            AND p_binding_document ->> 'last_confirmed_state' = 'active'
            AND p_binding_document #>> '{session,reconciliation_required}' = 'false'
        )
        OR
        (
            stored.binding_document #>> '{session,state}' IN (
                'establishing', 'unknown'
            )
            AND stored.binding_document ->> 'last_confirmed_state' = 'establishing'
            AND p_binding_document #>> '{session,state}' = 'establishing'
            AND p_binding_document ->> 'last_confirmed_state' = 'establishing'
            AND p_binding_document #>> '{session,reconciliation_required}' = 'false'
        )
        OR
        (
            stored.binding_document #>> '{session,state}' IN (
                'establishing', 'active', 'unknown'
            )
            AND p_binding_document #>> '{session,state}' = 'unknown'
            AND p_binding_document ->> 'last_confirmed_state'
                = stored.binding_document ->> 'last_confirmed_state'
            AND p_binding_document #>> '{session,reconciliation_required}' = 'true'
        )
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514', MESSAGE = 'xms snapshot state conflict';
    END IF;
    IF p_mode = 'termination' AND (
        stored.binding_document #>> '{session,state}' NOT IN ('active', 'establishing')
        OR p_binding_document #>> '{session,state}' <> 'ending'
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514', MESSAGE = 'xms termination state conflict';
    END IF;
    expected_binding := pg_catalog.jsonb_set(
        stored.binding_document,
        '{version}', pg_catalog.to_jsonb(p_expected_version + 1)
    );
    expected_binding := pg_catalog.jsonb_set(
        pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                expected_binding,
                '{session,deployment_epoch}',
                p_binding_document #> '{session,deployment_epoch}'
            ),
            '{session,site_id}', p_binding_document #> '{session,site_id}'
        ),
        '{session,node_token}', p_binding_document #> '{session,node_token}'
    );
    IF p_mode = 'snapshot' THEN
        expected_binding := pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.jsonb_set(
                    expected_binding,
                    '{last_confirmed_state}',
                    p_binding_document -> 'last_confirmed_state'
                ),
                '{session,state}', p_binding_document #> '{session,state}'
            ),
            '{session,reconciliation_required}',
            p_binding_document #> '{session,reconciliation_required}'
        );
    ELSE
        expected_binding := pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                expected_binding,
                '{session,state}', '"ending"'::jsonb
            ),
            '{session,updated_at}', p_binding_document #> '{session,updated_at}'
        );
    END IF;
    IF expected_binding IS DISTINCT FROM p_binding_document THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'xms binding mode projection conflict';
    END IF;
    IF p_mode = 'snapshot'
       AND stored.binding_document - 'version' = p_binding_document - 'version' THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514', MESSAGE = 'xms snapshot must change observed state or owner';
    END IF;
    IF p_mode = 'termination' AND NOT EXISTS (
        SELECT 1 FROM media.xms_effect_operations AS effect
         WHERE effect.deployment_id = context_deployment
           AND effect.tenant_id = p_tenant_id
           AND effect.operation = 'end'
           AND effect.session_id = p_session_id
           AND effect.site_id = p_site_id
           AND effect.deployment_epoch = p_deployment_epoch
           AND effect.provider_id = p_provider_id
           AND effect.profile_id = p_profile_id
           AND effect.request_hash = p_end_request_hash
           AND media.xms_binding_matches_end_target(
                stored.binding_document, effect.request_document -> 'binding'
           )
           AND effect.effect_binding_document = stored.binding_document
           AND effect.completion_document IS NULL
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'xms termination has no durable claim';
    END IF;
    PERFORM pg_catalog.set_config('app.media_xms_transition', 'on', true);
    IF p_mode = 'termination' THEN
        PERFORM pg_catalog.set_config(
            'app.media_xms_effect_binding_advance', 'on', true
        );
        UPDATE media.xms_effect_operations AS effect
           SET effect_binding_document = p_binding_document
         WHERE effect.deployment_id = context_deployment
           AND effect.tenant_id = p_tenant_id
           AND effect.operation = 'end'
           AND effect.session_id = p_session_id
           AND effect.site_id = p_site_id
           AND effect.deployment_epoch = p_deployment_epoch
           AND effect.provider_id = p_provider_id
           AND effect.profile_id = p_profile_id
           AND effect.request_hash = p_end_request_hash
           AND effect.effect_binding_document = stored.binding_document
           AND effect.completion_document IS NULL;
        GET DIAGNOSTICS updated_effects = ROW_COUNT;
        IF updated_effects IS DISTINCT FROM 1 THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514', MESSAGE = 'xms termination effect CAS conflict';
        END IF;
        PERFORM pg_catalog.set_config(
            'app.media_xms_effect_binding_advance', '', true
        );
    END IF;
    UPDATE media.xms_session_bindings
       SET binding_document = p_binding_document,
           version = p_expected_version + 1,
           lifecycle_watermark_nanos = p_lifecycle_watermark_nanos,
           quality_watermark_nanos = COALESCE(
                p_quality_watermark_nanos, quality_watermark_nanos
           ),
           updated_at = p_updated_at
     WHERE deployment_id = context_deployment
       AND tenant_id = p_tenant_id AND session_id = p_session_id;
    RETURN true;
END;
$function$;

CREATE FUNCTION media.lookup_xms_event_v1(
    p_tenant_id uuid, p_provider_id text, p_profile_id text,
    p_event_id text, p_request_hash text
) RETURNS TABLE(decision text, result_document jsonb)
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
    stored media.xms_provider_events%ROWTYPE;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL
       OR context_actor IS NULL OR context_request IS NULL
       OR p_tenant_id IS NULL OR context_tenant IS DISTINCT FROM p_tenant_id
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_media_gateway', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid xms event lookup context';
    END IF;
    IF p_provider_id IS NULL OR p_profile_id IS NULL OR p_event_id IS NULL
       OR media.xms_valid_opaque_text(p_provider_id) IS NOT TRUE
       OR p_profile_id IS DISTINCT FROM 'dialogic_xms_2_public_call_resource'
       OR NOT media.xms_valid_opaque_text(p_event_id) OR p_request_hash IS NULL
       OR NOT media.xms_valid_sha256_text(p_request_hash) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid xms event lookup input';
    END IF;
    SELECT candidate.* INTO stored
      FROM media.xms_provider_events AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.provider_id = p_provider_id
       AND candidate.profile_id = p_profile_id
       AND candidate.event_id = p_event_id;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'missing'::text, NULL::jsonb;
        RETURN;
    END IF;
    IF stored.request_hash IS DISTINCT FROM p_request_hash THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'xms event lookup conflict';
    END IF;
    RETURN QUERY SELECT 'replay'::text, stored.result_document;
END;
$function$;

CREATE FUNCTION media.apply_xms_event_v1(
    p_tenant_id uuid, p_site_id text, p_deployment_epoch bigint,
    p_provider_id text, p_profile_id text, p_session_id uuid,
    p_event_id text, p_request_hash text, p_event_type text,
    p_occurred_at_nanos bigint, p_event_document jsonb,
    p_expected_version bigint, p_binding_document jsonb,
    p_result_document jsonb, p_quality_watermark_nanos bigint
) RETURNS TABLE(decision text, result_document jsonb)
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
    stored_event media.xms_provider_events%ROWTYPE;
    stored_binding media.xms_session_bindings%ROWTYPE;
    expected_binding jsonb;
    next_version bigint;
    elapsed_seconds bigint;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL
       OR context_actor IS NULL OR context_request IS NULL
       OR p_tenant_id IS NULL OR context_tenant IS DISTINCT FROM p_tenant_id
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_media_gateway', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid xms event apply context';
    END IF;
    IF p_site_id IS NULL OR p_deployment_epoch IS NULL OR p_deployment_epoch < 1
       OR p_provider_id IS NULL OR p_profile_id IS NULL OR p_session_id IS NULL
       OR media.xms_valid_runtime_identity(
            p_site_id, p_deployment_epoch, p_provider_id, p_profile_id
       ) IS NOT TRUE
       OR p_event_id IS NULL OR NOT media.xms_valid_opaque_text(p_event_id)
       OR p_request_hash IS NULL OR NOT media.xms_valid_sha256_text(p_request_hash)
       OR p_event_type IS NULL OR p_event_type NOT IN (
            'session_established', 'media_quality', 'session_ended', 'node_failover'
       ) OR p_occurred_at_nanos IS NULL
       OR media.xms_nanos_not_future(p_occurred_at_nanos) IS NOT TRUE
       OR p_expected_version IS NULL OR p_expected_version < 1
       OR p_expected_version >= 9223372036854775807
       OR NOT media.xms_valid_document_v1(p_event_document, 'event')
       OR NOT media.xms_valid_document_v1(p_binding_document, 'binding')
       OR NOT media.xms_valid_document_v1(p_result_document, 'event_result')
       OR p_occurred_at_nanos IS DISTINCT FROM media.xms_timestamp_nanos(
            p_event_document ->> 'occurred_at'
       )
       OR p_event_document ->> 'tenant_id' <> p_tenant_id::text
       OR p_event_document ->> 'deployment_id' <> context_deployment::text
       OR (p_event_document ->> 'deployment_epoch')::bigint <> p_deployment_epoch
       OR p_event_document ->> 'site_id' <> p_site_id
       OR p_event_document ->> 'provider_id' <> p_provider_id
       OR p_event_document ->> 'profile_id' <> p_profile_id
       OR p_event_document ->> 'session_id' <> p_session_id::text
       OR p_event_document ->> 'aggregate_id' <> p_session_id::text
       OR p_event_document ->> 'event_id' <> p_event_id
       OR p_event_document ->> 'idempotency_key' <> p_event_id
       OR p_event_document ->> 'request_hash' <> p_request_hash
       OR p_event_document ->> 'type' <> p_event_type
       OR p_result_document ->> 'event_id' <> p_event_id
       OR p_binding_document #>> '{session,tenant_id}' <> p_tenant_id::text
       OR p_binding_document #>> '{session,deployment_id}' <> context_deployment::text
       OR p_binding_document #>> '{session,site_id}' <> p_site_id
       OR (p_binding_document #>> '{session,deployment_epoch}')::bigint
            <> p_deployment_epoch
       OR p_binding_document #>> '{session,provider_id}' <> p_provider_id
       OR p_binding_document #>> '{session,profile_id}' <> p_profile_id
       OR p_binding_document #>> '{session,session_id}' <> p_session_id::text
       OR (p_binding_document ->> 'version')::bigint <> p_expected_version + 1
       OR (p_event_type = 'media_quality' AND p_quality_watermark_nanos
            IS DISTINCT FROM p_occurred_at_nanos)
       OR (p_event_type <> 'media_quality' AND p_quality_watermark_nanos IS NOT NULL) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid xms event apply input';
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        context_deployment::text || ':xms-event:' || p_provider_id || ':'
            || p_profile_id || ':' || p_event_id,
        491889588020650005::bigint
    ));
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        context_deployment::text || ':' || p_tenant_id::text || ':xms-event:'
            || p_provider_id || ':' || p_profile_id || ':' || p_event_id,
        491889588020650006::bigint
    ));
    SELECT candidate.* INTO stored_event
      FROM media.xms_provider_events AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.provider_id = p_provider_id
       AND candidate.profile_id = p_profile_id
       AND candidate.event_id = p_event_id
     FOR UPDATE;
    IF FOUND THEN
        IF stored_event.session_id IS DISTINCT FROM p_session_id
           OR stored_event.request_hash IS DISTINCT FROM p_request_hash
           OR stored_event.event_type IS DISTINCT FROM p_event_type
           OR stored_event.occurred_at_nanos IS DISTINCT FROM p_occurred_at_nanos
           OR stored_event.event_document IS DISTINCT FROM p_event_document THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'xms event replay conflict';
        END IF;
        RETURN QUERY SELECT 'replay'::text, stored_event.result_document;
        RETURN;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        context_deployment::text || ':xms-binding:' || p_session_id::text,
        491889588020650003::bigint
    ));
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        context_deployment::text || ':' || p_tenant_id::text || ':xms-binding:'
            || p_session_id::text,
        491889588020650004::bigint
    ));
    SELECT candidate.* INTO stored_binding
      FROM media.xms_session_bindings AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.session_id = p_session_id
     FOR UPDATE;
    IF NOT FOUND OR stored_binding.version IS DISTINCT FROM p_expected_version
       OR stored_binding.provider_id IS DISTINCT FROM p_provider_id
       OR stored_binding.profile_id IS DISTINCT FROM p_profile_id
       OR NOT media.xms_binding_transition_valid(
            stored_binding.binding_document, p_binding_document,
            p_event_type = 'session_ended'
       ) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'xms event binding conflict';
    END IF;
    IF p_event_type IN ('media_quality', 'node_failover')
       AND stored_binding.binding_document #>> '{session,state}'
            IS DISTINCT FROM 'active' THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514', MESSAGE = 'xms event requires active binding';
    END IF;
    IF p_event_type = 'session_ended'
       AND stored_binding.binding_document #>> '{session,state}'
            NOT IN ('establishing', 'active', 'ending', 'unknown') THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514', MESSAGE = 'xms ended event source state conflict';
    END IF;
    expected_binding := pg_catalog.jsonb_set(
        stored_binding.binding_document,
        '{version}', pg_catalog.to_jsonb(p_expected_version + 1)
    );
    expected_binding := pg_catalog.jsonb_set(
        pg_catalog.jsonb_set(
            expected_binding,
            '{session,deployment_epoch}', p_event_document -> 'deployment_epoch'
        ),
        '{session,site_id}', pg_catalog.to_jsonb(p_site_id)
    );
    CASE p_event_type
    WHEN 'session_established' THEN
        expected_binding := pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.jsonb_set(
                    pg_catalog.jsonb_set(
                        expected_binding,
                        '{last_confirmed_state}', '"active"'::jsonb
                    ),
                    '{session,state}', '"active"'::jsonb
                ),
                '{session,updated_at}', p_event_document -> 'occurred_at'
            ),
            '{session,reconciliation_required}', 'false'::jsonb
        );
    WHEN 'session_ended' THEN
        expected_binding := pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.jsonb_set(
                    pg_catalog.jsonb_set(
                        pg_catalog.jsonb_set(
                            pg_catalog.jsonb_set(
                                expected_binding,
                                '{session,state}', '"ended"'::jsonb
                            ),
                            '{session,updated_at}', p_event_document -> 'occurred_at'
                        ),
                        '{session,ended_at}', p_event_document -> 'occurred_at'
                    ),
                    '{session,observed_duration_seconds}',
                    p_event_document -> 'duration_seconds'
                ),
                '{session,termination_code}',
                p_event_document -> 'termination_code'
            ),
            '{session,reconciliation_required}', 'false'::jsonb
        );
    WHEN 'node_failover' THEN
        IF (stored_binding.binding_document #>> '{session,failover_count}')::numeric
                >= 9223372036854775807::numeric THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514', MESSAGE = 'xms failover counter exhausted';
        END IF;
        expected_binding := pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.jsonb_set(
                    expected_binding,
                    '{session,node_token}', p_event_document -> 'node_token'
                ),
                '{session,updated_at}', p_event_document -> 'occurred_at'
            ),
            '{session,failover_count}',
            pg_catalog.to_jsonb(
                (stored_binding.binding_document #>> '{session,failover_count}')::bigint + 1
            )
        );
    WHEN 'media_quality' THEN
        NULL;
    ELSE
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid xms event type';
    END CASE;
    IF expected_binding IS DISTINCT FROM p_binding_document
       OR media.xms_event_result_matches(
            p_result_document, p_event_document, p_binding_document
       ) IS NOT TRUE THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'xms event projection conflict';
    END IF;
    IF p_event_type = 'media_quality' THEN
        IF p_occurred_at_nanos <= stored_binding.created_at_nanos
           OR (stored_binding.quality_watermark_nanos IS NOT NULL
               AND p_occurred_at_nanos <= stored_binding.quality_watermark_nanos) THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'xms quality watermark conflict';
        END IF;
    ELSE
        IF p_occurred_at_nanos < stored_binding.lifecycle_watermark_nanos THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'xms lifecycle watermark conflict';
        END IF;
        IF p_event_type = 'session_ended' THEN
            elapsed_seconds := (p_occurred_at_nanos - stored_binding.created_at_nanos) / 1000000000;
            IF (p_event_document ->> 'duration_seconds')::bigint
                    > (stored_binding.binding_document #>> '{session,max_duration_seconds}')::bigint
               OR (p_event_document ->> 'duration_seconds')::bigint > elapsed_seconds THEN
                RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'xms ended duration conflict';
            END IF;
        END IF;
    END IF;
    next_version := p_expected_version + 1;
    PERFORM pg_catalog.set_config('app.media_xms_transition', 'on', true);
    UPDATE media.xms_session_bindings
       SET binding_document = p_binding_document,
           version = next_version,
           lifecycle_watermark_nanos = CASE WHEN p_event_type = 'media_quality'
                THEN lifecycle_watermark_nanos ELSE p_occurred_at_nanos END,
           quality_watermark_nanos = CASE WHEN p_event_type = 'media_quality'
                THEN p_occurred_at_nanos ELSE quality_watermark_nanos END,
           updated_at = pg_catalog.statement_timestamp()
     WHERE deployment_id = context_deployment
       AND tenant_id = p_tenant_id AND session_id = p_session_id;
    INSERT INTO media.xms_provider_events (
        deployment_id, tenant_id, provider_id, profile_id, event_id,
        session_id, request_hash, event_type, occurred_at_nanos,
        event_document, result_document, applied_version, applied_at
    ) VALUES (
        context_deployment, p_tenant_id, p_provider_id, p_profile_id, p_event_id,
        p_session_id, p_request_hash, p_event_type, p_occurred_at_nanos,
        p_event_document, p_result_document, next_version,
        pg_catalog.statement_timestamp()
    );
    RETURN QUERY SELECT 'applied'::text, p_result_document;
END;
$function$;

RESET ROLE;

REVOKE ALL ON TABLE media.xms_effect_operations,
    media.xms_session_bindings, media.xms_provider_events
FROM PUBLIC, anon, authenticated, service_role,
     svc_control_api, svc_ingest, svc_compliance, svc_billing,
     svc_routing, svc_scheduler, svc_dlr, svc_archive,
     svc_audit_writer, svc_media_gateway;

GRANT USAGE ON SCHEMA media TO svc_media_gateway;

REVOKE ALL ON FUNCTION media.authorize_xms_endpoint_token_v1(
    uuid,text,bigint,text,text,text,text
), media.authorize_xms_control_read_v1(
    uuid,text,bigint,text,text,text,text
), media.lookup_xms_effect_v1(
    uuid,text,bigint,text,text,text,uuid,text,text
), media.claim_xms_effect_v1(
    uuid,text,bigint,text,text,text,uuid,text,text,jsonb,jsonb,timestamptz
), media.complete_xms_effect_v1(
    uuid,text,bigint,text,text,text,uuid,text,text,jsonb,timestamptz
), media.reserve_xms_create_v1(
    uuid,text,bigint,text,text,uuid,text,text,jsonb,timestamptz
), media.save_xms_created_v1(
    uuid,text,bigint,text,text,uuid,text,jsonb,bigint,bigint,timestamptz
), media.lookup_xms_binding_v1(
    uuid,text,bigint,text,text,uuid
), media.advance_xms_binding_v1(
    uuid,text,bigint,text,text,uuid,bigint,text,text,jsonb,bigint,bigint,timestamptz
), media.authorize_xms_event_v1(
    uuid,text,bigint,text,text,uuid,text,jsonb
), media.lookup_xms_event_v1(
    uuid,text,text,text,text
), media.apply_xms_event_v1(
    uuid,text,bigint,text,text,uuid,text,text,text,bigint,jsonb,bigint,jsonb,jsonb,bigint
) FROM PUBLIC, anon, authenticated, service_role,
       svc_control_api, svc_ingest, svc_compliance, svc_billing,
       svc_routing, svc_scheduler, svc_dlr, svc_archive,
       svc_audit_writer, svc_media_gateway;

GRANT EXECUTE ON FUNCTION media.authorize_xms_endpoint_token_v1(
    uuid,text,bigint,text,text,text,text
), media.authorize_xms_control_read_v1(
    uuid,text,bigint,text,text,text,text
), media.lookup_xms_effect_v1(
    uuid,text,bigint,text,text,text,uuid,text,text
), media.claim_xms_effect_v1(
    uuid,text,bigint,text,text,text,uuid,text,text,jsonb,jsonb,timestamptz
), media.complete_xms_effect_v1(
    uuid,text,bigint,text,text,text,uuid,text,text,jsonb,timestamptz
), media.reserve_xms_create_v1(
    uuid,text,bigint,text,text,uuid,text,text,jsonb,timestamptz
), media.save_xms_created_v1(
    uuid,text,bigint,text,text,uuid,text,jsonb,bigint,bigint,timestamptz
), media.lookup_xms_binding_v1(
    uuid,text,bigint,text,text,uuid
), media.advance_xms_binding_v1(
    uuid,text,bigint,text,text,uuid,bigint,text,text,jsonb,bigint,bigint,timestamptz
), media.authorize_xms_event_v1(
    uuid,text,bigint,text,text,uuid,text,jsonb
), media.lookup_xms_event_v1(
    uuid,text,text,text,text
), media.apply_xms_event_v1(
    uuid,text,bigint,text,text,uuid,text,text,text,bigint,jsonb,bigint,jsonb,jsonb,bigint
) TO svc_media_gateway;

COMMENT ON TABLE media.xms_effect_operations IS
'Permanent Dialogic XMS effect claims and canonical completions; no TTL or reclaim path';
COMMENT ON TABLE media.xms_session_bindings IS
'Token-only XMS reservation and versioned binding projection with exact nanosecond watermarks';
COMMENT ON TABLE media.xms_provider_events IS
'Append-only authenticated XMS event dedupe and canonical token-only result journal';

DO $dialogic_xms_postcondition$
DECLARE
    table_name text;
    table_oid pg_catalog.regclass;
    runtime_role text;
    blocked_role text;
    table_privilege text;
    procedure_oid pg_catalog.regprocedure;
    procedure_name text;
BEGIN
    IF NOT EXISTS (
        SELECT 1
          FROM pg_catalog.pg_constraint AS constraint_row
         WHERE constraint_row.conrelid = 'media.session_actions'::pg_catalog.regclass
           AND constraint_row.conname = 'media_action_endpoint_token_v2'
           AND constraint_row.contype = 'c'
           AND constraint_row.convalidated
           AND EXISTS (
                SELECT 1
                  FROM pg_catalog.pg_depend AS dependency
                 WHERE dependency.classid = 'pg_catalog.pg_constraint'::pg_catalog.regclass
                   AND dependency.objid = constraint_row.oid
                   AND dependency.refobjid =
                        'media.xms_valid_endpoint_token(text)'::pg_catalog.regprocedure
           )
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514', MESSAGE = 'xms action endpoint constraint postcondition failed';
    END IF;
    FOREACH table_name IN ARRAY ARRAY[
        'media.xms_effect_operations',
        'media.xms_session_bindings',
        'media.xms_provider_events'
    ] LOOP
        table_oid := pg_catalog.to_regclass(table_name);
        IF table_oid IS NULL OR NOT EXISTS (
            SELECT 1
              FROM pg_catalog.pg_class AS relation
              JOIN pg_catalog.pg_roles AS owner_role ON owner_role.oid = relation.relowner
             WHERE relation.oid = table_oid
               AND relation.relrowsecurity AND relation.relforcerowsecurity
               AND owner_role.rolname = 'owner_media'
        ) THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'xms table postcondition failed';
        END IF;
        FOREACH runtime_role IN ARRAY ARRAY[
            'anon', 'authenticated', 'service_role',
            'svc_control_api', 'svc_ingest', 'svc_compliance', 'svc_billing',
            'svc_routing', 'svc_scheduler', 'svc_dlr', 'svc_archive',
            'svc_audit_writer', 'svc_media_gateway'
        ] LOOP
            FOREACH table_privilege IN ARRAY ARRAY[
                'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE',
                'REFERENCES', 'TRIGGER', 'MAINTAIN'
            ] LOOP
                IF pg_catalog.has_table_privilege(
                    runtime_role, table_oid, table_privilege
                ) THEN
                    RAISE EXCEPTION USING
                        ERRCODE = '23514',
                        MESSAGE = 'xms runtime table privilege postcondition failed';
                END IF;
            END LOOP;
        END LOOP;
        IF EXISTS (
            SELECT 1
              FROM pg_catalog.pg_class AS relation
              CROSS JOIN LATERAL pg_catalog.aclexplode(
                    COALESCE(
                        relation.relacl,
                        pg_catalog.acldefault('r', relation.relowner)
                    )
              ) AS privilege
             WHERE relation.oid = table_oid
               AND privilege.grantee = 0
               AND privilege.privilege_type IN (
                    'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE',
                    'REFERENCES', 'TRIGGER', 'MAINTAIN'
               )
        ) THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514', MESSAGE = 'xms PUBLIC table privilege postcondition failed';
        END IF;
    END LOOP;
    FOREACH procedure_name IN ARRAY ARRAY[
        'media.authorize_xms_endpoint_token_v1(uuid,text,bigint,text,text,text,text)',
        'media.authorize_xms_control_read_v1(uuid,text,bigint,text,text,text,text)',
        'media.lookup_xms_effect_v1(uuid,text,bigint,text,text,text,uuid,text,text)',
        'media.claim_xms_effect_v1(uuid,text,bigint,text,text,text,uuid,text,text,jsonb,jsonb,timestamptz)',
        'media.complete_xms_effect_v1(uuid,text,bigint,text,text,text,uuid,text,text,jsonb,timestamptz)',
        'media.reserve_xms_create_v1(uuid,text,bigint,text,text,uuid,text,text,jsonb,timestamptz)',
        'media.save_xms_created_v1(uuid,text,bigint,text,text,uuid,text,jsonb,bigint,bigint,timestamptz)',
        'media.lookup_xms_binding_v1(uuid,text,bigint,text,text,uuid)',
        'media.advance_xms_binding_v1(uuid,text,bigint,text,text,uuid,bigint,text,text,jsonb,bigint,bigint,timestamptz)',
        'media.authorize_xms_event_v1(uuid,text,bigint,text,text,uuid,text,jsonb)',
        'media.lookup_xms_event_v1(uuid,text,text,text,text)',
        'media.apply_xms_event_v1(uuid,text,bigint,text,text,uuid,text,text,text,bigint,jsonb,bigint,jsonb,jsonb,bigint)'
    ] LOOP
        procedure_oid := pg_catalog.to_regprocedure(procedure_name);
        IF procedure_oid IS NULL
           OR NOT pg_catalog.has_function_privilege(
                'svc_media_gateway', procedure_oid, 'EXECUTE'
           ) OR NOT EXISTS (
                SELECT 1
                  FROM pg_catalog.pg_proc AS procedure
                  JOIN pg_catalog.pg_roles AS owner_role
                    ON owner_role.oid = procedure.proowner
                 WHERE procedure.oid = procedure_oid::oid
                   AND procedure.prosecdef
                   AND procedure.proconfig IS NOT DISTINCT FROM
                        ARRAY['search_path=""']::text[]
                   AND owner_role.rolname = 'owner_media'
           ) THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'xms rpc postcondition failed';
        END IF;
        FOREACH blocked_role IN ARRAY ARRAY[
            'anon', 'authenticated', 'service_role',
            'svc_control_api', 'svc_ingest', 'svc_compliance', 'svc_billing',
            'svc_routing', 'svc_scheduler', 'svc_dlr', 'svc_archive',
            'svc_audit_writer'
        ] LOOP
            IF pg_catalog.has_function_privilege(
                blocked_role, procedure_oid, 'EXECUTE'
            ) THEN
                RAISE EXCEPTION USING
                    ERRCODE = '23514',
                    MESSAGE = 'xms non-media rpc privilege postcondition failed';
            END IF;
        END LOOP;
        IF EXISTS (
            SELECT 1
              FROM pg_catalog.pg_proc AS procedure
              CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(
                    procedure.proacl,
                    pg_catalog.acldefault('f', procedure.proowner)
              )) AS privilege
             WHERE procedure.oid = procedure_oid::oid
               AND privilege.grantee = 0
               AND privilege.privilege_type = 'EXECUTE'
        ) THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514', MESSAGE = 'xms PUBLIC rpc privilege postcondition failed';
        END IF;
    END LOOP;
    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_attribute AS attribute
         WHERE attribute.attrelid = 'media.xms_effect_operations'::pg_catalog.regclass
           AND NOT attribute.attisdropped
           AND attribute.attname IN ('expires_at', 'lease_until', 'claim_timeout', 'reclaim_at')
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'xms claims must be permanent';
    END IF;
END;
$dialogic_xms_postcondition$;

COMMIT;
