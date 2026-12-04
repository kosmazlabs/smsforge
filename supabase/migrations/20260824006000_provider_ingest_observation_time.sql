BEGIN;

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

DO $provider_ingest_observation_preflight$
DECLARE
    target_table pg_catalog.regclass := pg_catalog.to_regclass(
        'messaging.provider_ingest_blobs'
    );
    legacy_function pg_catalog.regprocedure := pg_catalog.to_regprocedure(
        'messaging.store_provider_ingest_blob_v1(uuid,uuid,text,text,text,bytea,bytea,bytea)'
    );
BEGIN
    IF target_table IS NULL OR legacy_function IS NULL
       OR NOT EXISTS (
            SELECT 1
              FROM pg_catalog.pg_attribute AS attribute
             WHERE attribute.attrelid = target_table
               AND attribute.attname = 'created_at'
               AND attribute.atttypid = 'pg_catalog.timestamptz'::pg_catalog.regtype
               AND attribute.attnotnull
               AND NOT attribute.attisdropped
       )
       OR NOT EXISTS (
            SELECT 1
              FROM pg_catalog.pg_constraint AS constraint_row
             WHERE constraint_row.conrelid = target_table
               AND constraint_row.conname = 'provider_ingest_blob_event_uidx'
               AND constraint_row.contype = 'u'
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'provider ingest observation preflight failed';
    END IF;
END;
$provider_ingest_observation_preflight$;

SET LOCAL ROLE owner_messaging;

CREATE FUNCTION messaging.store_provider_ingest_blob_v2(
    p_tenant_id uuid,
    p_id uuid,
    p_provider_id text,
    p_provider_event_key text,
    p_key_ref text,
    p_nonce bytea,
    p_ciphertext bytea,
    p_ciphertext_hash bytea
) RETURNS TABLE (decision text, observed_at timestamptz)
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
    existing messaging.provider_ingest_blobs%ROWTYPE;
    durable_created_at timestamptz;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL
       OR p_tenant_id IS NULL OR context_tenant IS DISTINCT FROM p_tenant_id
       OR context_actor IS NULL OR context_request IS NULL
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE') THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'invalid provider ingest blob context';
    END IF;
    IF p_id IS NULL OR p_provider_id IS NULL
       OR p_provider_id !~ '^[A-Za-z0-9._:-]{1,128}$'
       OR p_provider_event_key IS NULL
       OR pg_catalog.octet_length(p_provider_event_key) NOT BETWEEN 1 AND 200
       OR p_provider_event_key ~ '[[:space:][:cntrl:]]'
       OR p_key_ref IS NULL OR pg_catalog.octet_length(p_key_ref) > 512
       OR p_key_ref !~ '^(vault|kms)://[A-Za-z0-9._:/-]{3}[A-Za-z0-9._:/-]*$'
       OR p_nonce IS NULL OR pg_catalog.octet_length(p_nonce) <> 12
       OR p_ciphertext IS NULL
       OR pg_catalog.octet_length(p_ciphertext) NOT BETWEEN 18 AND 262144
       OR p_ciphertext_hash IS NULL
       OR pg_catalog.octet_length(p_ciphertext_hash) <> 32
       OR p_ciphertext_hash <> extensions.digest(p_ciphertext, 'sha256') THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'invalid provider ingest blob';
    END IF;

    -- The lock key is scoped by every logical uniqueness component. Hash
    -- collisions can only add serialization; the exact row predicate below
    -- remains the authority for identity and replay decisions.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            context_deployment::text || ':' || p_tenant_id::text || ':' ||
            pg_catalog.octet_length(p_provider_id)::text || ':' || p_provider_id || ':' ||
            pg_catalog.octet_length(p_provider_event_key)::text || ':' || p_provider_event_key,
            727744128604026312::bigint
        )
    );

    SELECT candidate.*
      INTO existing
      FROM messaging.provider_ingest_blobs AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.provider_id = p_provider_id
       AND candidate.provider_event_key = p_provider_event_key;
    IF FOUND THEN
        IF existing.id = p_id
           AND existing.key_ref = p_key_ref
           AND existing.nonce = p_nonce
           AND existing.ciphertext = p_ciphertext
           AND existing.ciphertext_hash = p_ciphertext_hash THEN
            RETURN QUERY SELECT 'replay'::text, existing.created_at;
            RETURN;
        END IF;
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'provider ingest blob replay conflict';
    END IF;

    INSERT INTO messaging.provider_ingest_blobs (
        deployment_id, tenant_id, id, provider_id, provider_event_key,
        key_ref, nonce, ciphertext, ciphertext_hash
    ) VALUES (
        context_deployment, p_tenant_id, p_id, p_provider_id, p_provider_event_key,
        p_key_ref, p_nonce, p_ciphertext, p_ciphertext_hash
    ) RETURNING created_at INTO durable_created_at;

    RETURN QUERY SELECT 'stored'::text, durable_created_at;
END;
$function$;

CREATE FUNCTION messaging.lookup_provider_ingest_blob_observation_v1(
    p_tenant_id uuid,
    p_id uuid,
    p_provider_id text,
    p_provider_event_key text
) RETURNS TABLE (decision text, observed_at timestamptz)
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
       OR p_tenant_id IS NULL OR context_tenant IS DISTINCT FROM p_tenant_id
       OR context_actor IS NULL OR context_request IS NULL
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE') THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'invalid provider ingest observation context';
    END IF;
    IF p_id IS NULL OR p_provider_id IS NULL
       OR p_provider_id !~ '^[A-Za-z0-9._:-]{1,128}$'
       OR p_provider_event_key IS NULL
       OR pg_catalog.octet_length(p_provider_event_key) NOT BETWEEN 1 AND 200
       OR p_provider_event_key ~ '[[:space:][:cntrl:]]' THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'invalid provider ingest observation identity';
    END IF;

    RETURN QUERY
    SELECT 'replay'::text, candidate.created_at
      FROM messaging.provider_ingest_blobs AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.id = p_id
       AND candidate.provider_id = p_provider_id
       AND candidate.provider_event_key = p_provider_event_key;
END;
$function$;

RESET ROLE;

REVOKE ALL ON FUNCTION
    messaging.store_provider_ingest_blob_v2(uuid, uuid, text, text, text, bytea, bytea, bytea),
    messaging.lookup_provider_ingest_blob_observation_v1(uuid, uuid, text, text)
FROM PUBLIC, anon, authenticated, service_role, svc_control_api, svc_ingest, svc_compliance,
     svc_billing, svc_routing, svc_scheduler, svc_dlr, svc_archive, svc_audit_writer;

GRANT EXECUTE ON FUNCTION
    messaging.store_provider_ingest_blob_v2(uuid, uuid, text, text, text, bytea, bytea, bytea),
    messaging.lookup_provider_ingest_blob_observation_v1(uuid, uuid, text, text)
TO svc_routing;

COMMENT ON FUNCTION
    messaging.store_provider_ingest_blob_v2(uuid, uuid, text, text, text, bytea, bytea, bytea)
IS 'Stores exact encrypted provider evidence or returns its original durable observation time';

COMMENT ON FUNCTION
    messaging.lookup_provider_ingest_blob_observation_v1(uuid, uuid, text, text)
IS 'Returns only replay decision and original observation time for an exact tenant-scoped blob identity';

DO $provider_ingest_observation_postcondition$
DECLARE
    store_function pg_catalog.regprocedure := pg_catalog.to_regprocedure(
        'messaging.store_provider_ingest_blob_v2(uuid,uuid,text,text,text,bytea,bytea,bytea)'
    );
    lookup_function pg_catalog.regprocedure := pg_catalog.to_regprocedure(
        'messaging.lookup_provider_ingest_blob_observation_v1(uuid,uuid,text,text)'
    );
    store_contract_matches boolean;
    lookup_contract_matches boolean;
BEGIN
    IF store_function IS NULL OR lookup_function IS NULL THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'provider ingest observation postcondition failed';
    END IF;

    SELECT procedure.prokind = 'f'
       AND procedure.proretset
       AND procedure.prorettype = 'pg_catalog.record'::pg_catalog.regtype
       AND procedure.provolatile = 'v'
       AND procedure.prosecdef
       AND owner_role.rolname = 'owner_messaging'
       AND EXISTS (
            SELECT 1
              FROM pg_catalog.unnest(procedure.proconfig) AS setting
             WHERE setting LIKE 'search_path=%'
               AND setting NOT LIKE '%public%'
               AND setting NOT LIKE '%$user%'
       )
       AND pg_catalog.strpos(procedure.prosrc, 'pg_advisory_xact_lock') > 0
       AND pg_catalog.strpos(procedure.prosrc, 'existing.created_at') > 0
       AND pg_catalog.strpos(procedure.prosrc, 'RETURNING created_at') > 0
       AND pg_catalog.has_function_privilege('svc_routing', store_function, 'EXECUTE')
       AND NOT pg_catalog.has_function_privilege('anon', store_function, 'EXECUTE')
       AND NOT pg_catalog.has_function_privilege('authenticated', store_function, 'EXECUTE')
       AND NOT pg_catalog.has_function_privilege('service_role', store_function, 'EXECUTE')
       AND NOT pg_catalog.has_function_privilege('svc_ingest', store_function, 'EXECUTE')
       AND NOT pg_catalog.has_function_privilege('svc_dlr', store_function, 'EXECUTE')
      INTO store_contract_matches
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_roles AS owner_role ON owner_role.oid = procedure.proowner
     WHERE procedure.oid = store_function;

    SELECT procedure.prokind = 'f'
       AND procedure.proretset
       AND procedure.prorettype = 'pg_catalog.record'::pg_catalog.regtype
       AND procedure.provolatile = 's'
       AND procedure.prosecdef
       AND owner_role.rolname = 'owner_messaging'
       AND pg_catalog.pg_get_function_result(procedure.oid) =
            'TABLE(decision text, observed_at timestamp with time zone)'
       AND EXISTS (
            SELECT 1
              FROM pg_catalog.unnest(procedure.proconfig) AS setting
             WHERE setting LIKE 'search_path=%'
               AND setting NOT LIKE '%public%'
               AND setting NOT LIKE '%$user%'
       )
       AND pg_catalog.strpos(procedure.prosrc, 'candidate.created_at') > 0
       AND pg_catalog.strpos(procedure.prosrc, 'candidate.id = p_id') > 0
       AND pg_catalog.strpos(procedure.prosrc, 'key_ref') = 0
       AND pg_catalog.strpos(procedure.prosrc, 'ciphertext') = 0
       AND pg_catalog.has_function_privilege('svc_routing', lookup_function, 'EXECUTE')
       AND NOT pg_catalog.has_function_privilege('anon', lookup_function, 'EXECUTE')
       AND NOT pg_catalog.has_function_privilege('authenticated', lookup_function, 'EXECUTE')
       AND NOT pg_catalog.has_function_privilege('service_role', lookup_function, 'EXECUTE')
       AND NOT pg_catalog.has_function_privilege('svc_ingest', lookup_function, 'EXECUTE')
       AND NOT pg_catalog.has_function_privilege('svc_dlr', lookup_function, 'EXECUTE')
       AND NOT pg_catalog.has_table_privilege(
            'svc_routing', 'messaging.provider_ingest_blobs', 'SELECT'
       )
      INTO lookup_contract_matches
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_roles AS owner_role ON owner_role.oid = procedure.proowner
     WHERE procedure.oid = lookup_function;

    IF store_contract_matches IS DISTINCT FROM true
       OR lookup_contract_matches IS DISTINCT FROM true THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'provider ingest observation postcondition failed';
    END IF;
END;
$provider_ingest_observation_postcondition$;

COMMIT;
