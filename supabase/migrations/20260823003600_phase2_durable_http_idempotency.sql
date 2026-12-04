BEGIN;

-- HTTP mutation idempotency is a separate boundary from messaging acceptance.
-- A runtime role can only use the three bounded RPCs below; it receives no
-- direct table privilege and therefore cannot forge, erase, or replay evidence.
GRANT EXECUTE ON FUNCTION private.current_deployment_id(),
    private.current_tenant_id(), private.current_actor_id()
    TO owner_platform;

SET LOCAL ROLE owner_platform;

CREATE TABLE platform.http_idempotency (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    actor_id uuid NOT NULL,
    operation text NOT NULL,
    idempotency_key text NOT NULL,
    request_sha256 bytea NOT NULL,
    state text NOT NULL DEFAULT 'processing',
    response_status smallint,
    response_headers jsonb,
    response_body bytea,
    acquired_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    completed_at timestamptz,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (deployment_id, tenant_id, actor_id, operation, idempotency_key),
    CONSTRAINT http_idempotency_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT http_idempotency_operation_format CHECK (
        operation ~ '^[a-z][a-z0-9_.:-]{2,127}$'
    ),
    CONSTRAINT http_idempotency_key_format CHECK (
        char_length(idempotency_key) BETWEEN 16 AND 128
        AND idempotency_key ~ '^[A-Za-z0-9._:-]+$'
    ),
    CONSTRAINT http_idempotency_hash_length CHECK (
        octet_length(request_sha256) = 32
    ),
    CONSTRAINT http_idempotency_state CHECK (
        state IN ('processing', 'completed', 'unknown')
    ),
    CONSTRAINT http_idempotency_expiry CHECK (expires_at > acquired_at),
    CONSTRAINT http_idempotency_response_bounds CHECK (
        response_headers IS NULL
        OR (
            jsonb_typeof(response_headers) = 'object'
            AND octet_length(response_headers::text) <= 4096
        )
    ),
    CONSTRAINT http_idempotency_body_bound CHECK (
        response_body IS NULL OR octet_length(response_body) <= 1048576
    ),
    CONSTRAINT http_idempotency_state_shape CHECK (
        (
            state = 'processing'
            AND response_status IS NULL
            AND response_headers IS NULL
            AND response_body IS NULL
            AND completed_at IS NULL
        )
        OR (
            state = 'unknown'
            AND response_status IS NULL
            AND response_headers IS NULL
            AND response_body IS NULL
            AND completed_at IS NOT NULL
        )
        OR (
            state = 'completed'
            AND response_status BETWEEN 200 AND 299
            AND response_headers IS NOT NULL
            AND response_body IS NOT NULL
            AND completed_at IS NOT NULL
        )
    )
);

CREATE INDEX http_idempotency_capacity_idx
    ON platform.http_idempotency (deployment_id, tenant_id, state, expires_at);

ALTER TABLE platform.http_idempotency ENABLE ROW LEVEL SECURITY;
ALTER TABLE platform.http_idempotency FORCE ROW LEVEL SECURITY;

CREATE POLICY http_idempotency_owner_context
ON platform.http_idempotency
FOR ALL TO owner_platform
USING (
    deployment_id = private.current_deployment_id()
    AND tenant_id = private.current_tenant_id()
    AND actor_id = private.current_actor_id()
)
WITH CHECK (
    deployment_id = private.current_deployment_id()
    AND tenant_id = private.current_tenant_id()
    AND actor_id = private.current_actor_id()
);

COMMENT ON TABLE platform.http_idempotency IS
    'Bounded, tenant/actor-scoped HTTP mutation idempotency; processing and unknown rows fail closed and require explicit operational resolution';
COMMENT ON COLUMN platform.http_idempotency.response_headers IS
    'Canonical response metadata; RPC accepts only an optional single content-type string';

CREATE FUNCTION platform.http_idempotency_claim(
    p_deployment_id uuid,
    p_tenant_id uuid,
    p_actor_id uuid,
    p_operation text,
    p_idempotency_key text,
    p_request_sha256 bytea,
    p_ttl_seconds integer,
    p_max_entries integer
)
RETURNS TABLE (
    decision text,
    stored_status integer,
    stored_headers jsonb,
    stored_body bytea
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    caller_role text := COALESCE(pg_catalog.current_setting('role', true), 'none');
    existing platform.http_idempotency%ROWTYPE;
    current_count bigint;
    now_at timestamptz := pg_catalog.clock_timestamp();
BEGIN
    IF (
        caller_role <> 'none' AND caller_role <> 'svc_control_api'
    ) OR (
        caller_role = 'none'
        AND (
            session_user IN ('postgres', 'supabase_admin', 'service_role')
            OR NOT pg_catalog.pg_has_role(session_user, 'svc_control_api', 'USAGE')
            OR EXISTS (
                SELECT 1
                FROM pg_catalog.pg_roles AS forbidden
                WHERE forbidden.rolname LIKE 'owner\_%' ESCAPE '\'
                  AND pg_catalog.pg_has_role(session_user, forbidden.oid, 'MEMBER')
            )
        )
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'unauthorized idempotency caller';
    END IF;

    IF p_deployment_id IS NULL OR p_tenant_id IS NULL OR p_actor_id IS NULL
       OR p_deployment_id IS DISTINCT FROM private.current_deployment_id()
       OR p_tenant_id IS DISTINCT FROM private.current_tenant_id()
       OR p_actor_id IS DISTINCT FROM private.current_actor_id()
       OR p_operation IS NULL
       OR p_operation !~ '^[a-z][a-z0-9_.:-]{2,127}$'
       OR p_idempotency_key IS NULL
       OR char_length(p_idempotency_key) NOT BETWEEN 16 AND 128
       OR p_idempotency_key !~ '^[A-Za-z0-9._:-]+$'
       OR p_request_sha256 IS NULL
       OR octet_length(p_request_sha256) <> 32
       OR p_ttl_seconds NOT BETWEEN 60 AND 604800
       OR p_max_entries NOT BETWEEN 1 AND 1000000 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid idempotency claim';
    END IF;

    -- Serializing admission per tenant prevents concurrent distinct keys from
    -- bypassing the configured capacity. Row locks below serialize completion.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            p_deployment_id::text || ':' || p_tenant_id::text,
            684039395241::bigint
        )
    );

    SELECT record.*
      INTO existing
      FROM platform.http_idempotency AS record
     WHERE record.deployment_id = p_deployment_id
       AND record.tenant_id = p_tenant_id
       AND record.actor_id = p_actor_id
       AND record.operation = p_operation
       AND record.idempotency_key = p_idempotency_key
     FOR UPDATE;

    IF FOUND THEN
        IF existing.state = 'completed' AND existing.expires_at <= now_at THEN
            UPDATE platform.http_idempotency AS record
               SET request_sha256 = p_request_sha256,
                   state = 'processing',
                   response_status = NULL,
                   response_headers = NULL,
                   response_body = NULL,
                   acquired_at = now_at,
                   completed_at = NULL,
                   expires_at = now_at + pg_catalog.make_interval(secs => p_ttl_seconds)
             WHERE record.deployment_id = p_deployment_id
               AND record.tenant_id = p_tenant_id
               AND record.actor_id = p_actor_id
               AND record.operation = p_operation
               AND record.idempotency_key = p_idempotency_key;
            RETURN QUERY SELECT 'claimed'::text, NULL::integer, NULL::jsonb, NULL::bytea;
            RETURN;
        END IF;

        IF existing.request_sha256 IS DISTINCT FROM p_request_sha256 THEN
            RETURN QUERY SELECT 'conflict'::text, NULL::integer, NULL::jsonb, NULL::bytea;
            RETURN;
        END IF;
        IF existing.state = 'completed' THEN
            RETURN QUERY SELECT 'replay'::text, existing.response_status::integer,
                existing.response_headers, existing.response_body;
            RETURN;
        END IF;
        RETURN QUERY SELECT 'in_flight'::text, NULL::integer, NULL::jsonb, NULL::bytea;
        RETURN;
    END IF;

    -- Reclaim only safely completed, expired rows. Processing/unknown evidence
    -- is never silently deleted because an external mutation may have happened.
    DELETE FROM platform.http_idempotency AS record
     WHERE record.ctid IN (
        SELECT candidate.ctid
          FROM platform.http_idempotency AS candidate
         WHERE candidate.deployment_id = p_deployment_id
           AND candidate.tenant_id = p_tenant_id
           AND candidate.state = 'completed'
           AND candidate.expires_at <= now_at
         ORDER BY candidate.expires_at, candidate.actor_id,
                  candidate.operation, candidate.idempotency_key
         LIMIT 1000
     );

    SELECT count(*)
      INTO current_count
      FROM platform.http_idempotency AS record
     WHERE record.deployment_id = p_deployment_id
       AND record.tenant_id = p_tenant_id;

    IF current_count >= p_max_entries THEN
        RETURN QUERY SELECT 'capacity'::text, NULL::integer, NULL::jsonb, NULL::bytea;
        RETURN;
    END IF;

    INSERT INTO platform.http_idempotency (
        deployment_id, tenant_id, actor_id, operation, idempotency_key,
        request_sha256, state, acquired_at, expires_at
    ) VALUES (
        p_deployment_id, p_tenant_id, p_actor_id, p_operation,
        p_idempotency_key, p_request_sha256, 'processing', now_at,
        now_at + pg_catalog.make_interval(secs => p_ttl_seconds)
    );

    RETURN QUERY SELECT 'claimed'::text, NULL::integer, NULL::jsonb, NULL::bytea;
END;
$$;

CREATE FUNCTION platform.http_idempotency_complete(
    p_deployment_id uuid,
    p_tenant_id uuid,
    p_actor_id uuid,
    p_operation text,
    p_idempotency_key text,
    p_request_sha256 bytea,
    p_response_status integer,
    p_response_headers jsonb,
    p_response_body bytea,
    p_ttl_seconds integer
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    caller_role text := COALESCE(pg_catalog.current_setting('role', true), 'none');
    affected integer;
    header_value text;
    now_at timestamptz := pg_catalog.clock_timestamp();
BEGIN
    IF (
        caller_role <> 'none' AND caller_role <> 'svc_control_api'
    ) OR (
        caller_role = 'none'
        AND (
            session_user IN ('postgres', 'supabase_admin', 'service_role')
            OR NOT pg_catalog.pg_has_role(session_user, 'svc_control_api', 'USAGE')
            OR EXISTS (
                SELECT 1 FROM pg_catalog.pg_roles AS forbidden
                WHERE forbidden.rolname LIKE 'owner\_%' ESCAPE '\'
                  AND pg_catalog.pg_has_role(session_user, forbidden.oid, 'MEMBER')
            )
        )
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'unauthorized idempotency caller';
    END IF;

    IF p_deployment_id IS NULL OR p_tenant_id IS NULL OR p_actor_id IS NULL
       OR p_deployment_id IS DISTINCT FROM private.current_deployment_id()
       OR p_tenant_id IS DISTINCT FROM private.current_tenant_id()
       OR p_actor_id IS DISTINCT FROM private.current_actor_id()
       OR p_operation IS NULL
       OR p_operation !~ '^[a-z][a-z0-9_.:-]{2,127}$'
       OR p_idempotency_key IS NULL
       OR char_length(p_idempotency_key) NOT BETWEEN 16 AND 128
       OR p_idempotency_key !~ '^[A-Za-z0-9._:-]+$'
       OR p_request_sha256 IS NULL OR octet_length(p_request_sha256) <> 32
       OR p_response_status NOT BETWEEN 200 AND 299
       OR p_response_headers IS NULL
       OR jsonb_typeof(p_response_headers) <> 'object'
       OR octet_length(p_response_headers::text) > 4096
       OR p_response_body IS NULL OR octet_length(p_response_body) > 1048576
       OR (p_response_status IN (204, 205) AND octet_length(p_response_body) <> 0)
       OR p_ttl_seconds NOT BETWEEN 60 AND 604800
       OR EXISTS (
            SELECT 1 FROM jsonb_object_keys(p_response_headers) AS key_name
            WHERE key_name <> 'content-type'
       ) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid idempotency completion';
    END IF;

    IF p_response_headers ? 'content-type' THEN
        IF jsonb_typeof(p_response_headers -> 'content-type') <> 'string' THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid idempotency response header';
        END IF;
        header_value := p_response_headers ->> 'content-type';
        IF char_length(header_value) < 1 OR char_length(header_value) > 128
           OR header_value ~ '[[:cntrl:]]' THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid idempotency response header';
        END IF;
    END IF;

    UPDATE platform.http_idempotency AS record
       SET state = 'completed',
           response_status = p_response_status,
           response_headers = p_response_headers,
           response_body = p_response_body,
           completed_at = now_at,
           expires_at = now_at + pg_catalog.make_interval(secs => p_ttl_seconds)
     WHERE record.deployment_id = p_deployment_id
       AND record.tenant_id = p_tenant_id
       AND record.actor_id = p_actor_id
       AND record.operation = p_operation
       AND record.idempotency_key = p_idempotency_key
       AND record.request_sha256 = p_request_sha256
       AND record.state = 'processing';
    GET DIAGNOSTICS affected = ROW_COUNT;
    IF affected <> 1 THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'idempotency completion rejected';
    END IF;
    RETURN true;
END;
$$;

CREATE FUNCTION platform.http_idempotency_mark_unknown(
    p_deployment_id uuid,
    p_tenant_id uuid,
    p_actor_id uuid,
    p_operation text,
    p_idempotency_key text,
    p_request_sha256 bytea
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    caller_role text := COALESCE(pg_catalog.current_setting('role', true), 'none');
    affected integer;
BEGIN
    IF (
        caller_role <> 'none' AND caller_role <> 'svc_control_api'
    ) OR (
        caller_role = 'none'
        AND (
            session_user IN ('postgres', 'supabase_admin', 'service_role')
            OR NOT pg_catalog.pg_has_role(session_user, 'svc_control_api', 'USAGE')
            OR EXISTS (
                SELECT 1 FROM pg_catalog.pg_roles AS forbidden
                WHERE forbidden.rolname LIKE 'owner\_%' ESCAPE '\'
                  AND pg_catalog.pg_has_role(session_user, forbidden.oid, 'MEMBER')
            )
        )
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'unauthorized idempotency caller';
    END IF;

    IF p_deployment_id IS NULL OR p_tenant_id IS NULL OR p_actor_id IS NULL
       OR p_deployment_id IS DISTINCT FROM private.current_deployment_id()
       OR p_tenant_id IS DISTINCT FROM private.current_tenant_id()
       OR p_actor_id IS DISTINCT FROM private.current_actor_id()
       OR p_operation IS NULL
       OR p_operation !~ '^[a-z][a-z0-9_.:-]{2,127}$'
       OR p_idempotency_key IS NULL
       OR char_length(p_idempotency_key) NOT BETWEEN 16 AND 128
       OR p_idempotency_key !~ '^[A-Za-z0-9._:-]+$'
       OR p_request_sha256 IS NULL OR octet_length(p_request_sha256) <> 32 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid idempotency unknown transition';
    END IF;

    UPDATE platform.http_idempotency AS record
       SET state = 'unknown', completed_at = pg_catalog.clock_timestamp()
     WHERE record.deployment_id = p_deployment_id
       AND record.tenant_id = p_tenant_id
       AND record.actor_id = p_actor_id
       AND record.operation = p_operation
       AND record.idempotency_key = p_idempotency_key
       AND record.request_sha256 = p_request_sha256
       AND record.state = 'processing';
    GET DIAGNOSTICS affected = ROW_COUNT;
    IF affected <> 1 THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'idempotency unknown transition rejected';
    END IF;
    RETURN true;
END;
$$;

RESET ROLE;

REVOKE ALL ON TABLE platform.http_idempotency FROM PUBLIC, anon,
    authenticated, service_role, svc_control_api, svc_ingest, svc_compliance,
    svc_billing, svc_routing, svc_dlr, svc_archive, svc_audit_writer;
REVOKE ALL ON FUNCTION platform.http_idempotency_claim(
    uuid, uuid, uuid, text, text, bytea, integer, integer
) FROM PUBLIC;
REVOKE ALL ON FUNCTION platform.http_idempotency_complete(
    uuid, uuid, uuid, text, text, bytea, integer, jsonb, bytea, integer
) FROM PUBLIC;
REVOKE ALL ON FUNCTION platform.http_idempotency_mark_unknown(
    uuid, uuid, uuid, text, text, bytea
) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION platform.http_idempotency_claim(
    uuid, uuid, uuid, text, text, bytea, integer, integer
) TO svc_control_api;
GRANT EXECUTE ON FUNCTION platform.http_idempotency_complete(
    uuid, uuid, uuid, text, text, bytea, integer, jsonb, bytea, integer
) TO svc_control_api;
GRANT EXECUTE ON FUNCTION platform.http_idempotency_mark_unknown(
    uuid, uuid, uuid, text, text, bytea
) TO svc_control_api;

COMMIT;
