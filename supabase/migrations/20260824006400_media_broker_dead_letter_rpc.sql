BEGIN;

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

DO $media_broker_dead_letter_preflight$
DECLARE
    dead_letter_table pg_catalog.regclass := pg_catalog.to_regclass(
        'messaging.dead_letters'
    );
BEGIN
    IF dead_letter_table IS NULL
       OR pg_catalog.to_regrole('owner_messaging') IS NULL
       OR pg_catalog.to_regrole('svc_media_gateway') IS NULL
       OR pg_catalog.to_regprocedure(
            'messaging.store_media_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)'
          ) IS NOT NULL
       OR pg_catalog.to_regprocedure('private.current_deployment_id()') IS NULL
       OR pg_catalog.to_regprocedure('private.current_tenant_id()') IS NULL
       OR pg_catalog.to_regprocedure('private.current_actor_id()') IS NULL
       OR pg_catalog.to_regprocedure('private.current_request_id()') IS NULL
       OR NOT EXISTS (
            SELECT 1
              FROM pg_catalog.pg_class AS relation
              JOIN pg_catalog.pg_roles AS owner_role
                ON owner_role.oid = relation.relowner
             WHERE relation.oid = dead_letter_table
               AND relation.relkind IN ('r', 'p')
               AND relation.relrowsecurity
               AND relation.relforcerowsecurity
               AND owner_role.rolname = 'owner_messaging'
       )
       OR NOT EXISTS (
            SELECT 1
              FROM pg_catalog.pg_policies AS policy
             WHERE policy.schemaname = 'messaging'
               AND policy.tablename = 'dead_letters'
               AND policy.policyname = 'dead_letters_owner_deployment'
               AND policy.roles = ARRAY['owner_messaging']::name[]
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'media broker dead-letter preflight failed';
    END IF;
END;
$media_broker_dead_letter_preflight$;

SET LOCAL ROLE owner_messaging;

CREATE FUNCTION messaging.store_media_dead_letter_v1(
    p_tenant_id uuid,
    p_dead_letter_id uuid,
    p_consumer text,
    p_event_id uuid,
    p_event_type text,
    p_schema_version integer,
    p_failure_class text,
    p_original_event bytea,
    p_failed_at timestamptz
) RETURNS text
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
    stored messaging.dead_letters%ROWTYPE;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL
       OR context_actor IS NULL OR context_request IS NULL
       OR p_tenant_id IS NULL
       OR context_tenant IS DISTINCT FROM p_tenant_id
       OR NOT pg_catalog.pg_has_role(
            session_user, 'svc_media_gateway', 'USAGE'
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'invalid media dead-letter context';
    END IF;

    IF p_dead_letter_id IS NULL OR p_event_id IS NULL
       OR p_tenant_id = p_dead_letter_id
       OR p_tenant_id = p_event_id
       OR p_dead_letter_id = p_event_id
       OR p_consumer IS DISTINCT FROM 'media-gateway.action.v1'
       OR p_event_type IS DISTINCT FROM 'media.action_requested'
       OR p_schema_version IS NULL
       OR p_schema_version NOT BETWEEN 1 AND 32767
       OR p_failure_class IS NULL
       OR p_failure_class NOT IN ('UNKNOWN_SCHEMA_MAJOR', 'INVALID_V1')
       OR p_original_event IS NULL
       OR pg_catalog.octet_length(p_original_event) NOT BETWEEN 2 AND 1048576
       OR p_failed_at IS NULL
       OR NOT pg_catalog.isfinite(p_failed_at)
       OR p_failed_at < pg_catalog.statement_timestamp() - interval '5 minutes'
       OR p_failed_at > pg_catalog.statement_timestamp() + interval '30 seconds' THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'invalid media dead-letter input';
    END IF;

    -- The first lock serializes deployment-wide identity drift.  The second
    -- also pins the tenant-scoped writer context without weakening that fence.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            context_deployment::text || ':' || p_dead_letter_id::text,
            491889588020640001::bigint
        )
    );
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            context_deployment::text || ':' || context_tenant::text
                || ':' || p_dead_letter_id::text,
            491889588020640002::bigint
        )
    );

    SELECT candidate.*
      INTO stored
      FROM messaging.dead_letters AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.id = p_dead_letter_id
     FOR UPDATE;

    IF FOUND THEN
        IF stored.tenant_id IS DISTINCT FROM p_tenant_id
           OR stored.consumer IS DISTINCT FROM p_consumer
           OR stored.event_id IS DISTINCT FROM p_event_id
           OR stored.event_type IS DISTINCT FROM p_event_type
           OR stored.schema_version IS DISTINCT FROM p_schema_version
           OR stored.failure_class IS DISTINCT FROM p_failure_class
           OR stored.original_event IS DISTINCT FROM p_original_event
           OR stored.attempt_count IS DISTINCT FROM 1
           OR stored.stack_fingerprint IS NOT NULL
           OR stored.replayed_at IS NOT NULL
           OR stored.first_failed_at IS DISTINCT FROM stored.last_failed_at THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'media dead-letter identity conflict';
        END IF;

        RETURN 'replay';
    END IF;

    INSERT INTO messaging.dead_letters (
        deployment_id, tenant_id, id, consumer, event_id, event_type,
        schema_version, failure_class, attempt_count, stack_fingerprint,
        original_event, first_failed_at, last_failed_at, replayed_at
    ) VALUES (
        context_deployment, p_tenant_id, p_dead_letter_id, p_consumer,
        p_event_id, p_event_type, p_schema_version, p_failure_class,
        1, NULL, p_original_event, p_failed_at, p_failed_at, NULL
    );

    RETURN 'new';
END;
$function$;

RESET ROLE;

REVOKE ALL ON TABLE messaging.dead_letters FROM svc_media_gateway;
GRANT USAGE ON SCHEMA messaging TO svc_media_gateway;

REVOKE ALL ON FUNCTION messaging.store_media_dead_letter_v1(
    uuid, uuid, text, uuid, text, integer, text, bytea, timestamptz
) FROM PUBLIC, anon, authenticated, service_role,
       svc_control_api, svc_ingest, svc_compliance, svc_billing,
       svc_routing, svc_scheduler, svc_dlr, svc_archive,
       svc_audit_writer, svc_media_gateway;
GRANT EXECUTE ON FUNCTION messaging.store_media_dead_letter_v1(
    uuid, uuid, text, uuid, text, integer, text, bytea, timestamptz
) TO svc_media_gateway;

COMMENT ON FUNCTION messaging.store_media_dead_letter_v1(
    uuid, uuid, text, uuid, text, integer, text, bytea, timestamptz
) IS
'Bounded, insert-once media action broker DLQ writer; exact replays never mutate failure timestamps or attempt state';

DO $media_broker_dead_letter_postcondition$
DECLARE
    dead_letter_table pg_catalog.regclass := pg_catalog.to_regclass(
        'messaging.dead_letters'
    );
    store_function pg_catalog.regprocedure := pg_catalog.to_regprocedure(
        'messaging.store_media_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)'
    );
BEGIN
    IF dead_letter_table IS NULL OR store_function IS NULL
       OR NOT EXISTS (
            SELECT 1
              FROM pg_catalog.pg_class AS relation
              JOIN pg_catalog.pg_roles AS owner_role
                ON owner_role.oid = relation.relowner
             WHERE relation.oid = dead_letter_table
               AND relation.relrowsecurity
               AND relation.relforcerowsecurity
               AND owner_role.rolname = 'owner_messaging'
       )
       OR NOT EXISTS (
            SELECT 1
              FROM pg_catalog.pg_proc AS procedure
              JOIN pg_catalog.pg_roles AS owner_role
                ON owner_role.oid = procedure.proowner
             WHERE procedure.oid = store_function::oid
               AND procedure.prokind = 'f'
               AND NOT procedure.proretset
               AND procedure.prorettype = 'pg_catalog.text'::pg_catalog.regtype
               AND procedure.provolatile = 'v'
               AND procedure.prosecdef
               AND owner_role.rolname = 'owner_messaging'
               AND procedure.proconfig IS NOT DISTINCT FROM
                    ARRAY['search_path=""']::text[]
       )
       OR NOT pg_catalog.has_schema_privilege(
            'svc_media_gateway', 'messaging', 'USAGE'
       )
       OR NOT pg_catalog.has_function_privilege(
            'svc_media_gateway', store_function, 'EXECUTE'
       )
       OR EXISTS (
            SELECT 1
              FROM (VALUES
                    ('anon'), ('authenticated'), ('service_role'),
                    ('svc_control_api'), ('svc_ingest'), ('svc_compliance'),
                    ('svc_billing'), ('svc_routing'), ('svc_scheduler'),
                    ('svc_dlr'), ('svc_archive'), ('svc_audit_writer')
              ) AS denied(role_name)
             WHERE pg_catalog.has_function_privilege(
                    denied.role_name, store_function, 'EXECUTE'
             )
       )
       OR pg_catalog.has_table_privilege(
            'svc_media_gateway', dead_letter_table, 'SELECT'
       )
       OR pg_catalog.has_table_privilege(
            'svc_media_gateway', dead_letter_table, 'INSERT'
       )
       OR pg_catalog.has_table_privilege(
            'svc_media_gateway', dead_letter_table, 'UPDATE'
       )
       OR pg_catalog.has_table_privilege(
            'svc_media_gateway', dead_letter_table, 'DELETE'
       )
       OR pg_catalog.has_table_privilege(
            'svc_media_gateway', dead_letter_table, 'REFERENCES'
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'media broker dead-letter postcondition failed';
    END IF;
END;
$media_broker_dead_letter_postcondition$;

COMMIT;
