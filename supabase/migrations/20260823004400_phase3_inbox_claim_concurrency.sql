BEGIN;

-- A replay can collide with both the deployment-scoped primary key and the
-- tenant-scoped unique key.  Naming either one as the conflict arbiter leaves
-- the other able to abort a concurrent identical claim.  Suppress any unique
-- collision, then require the already-durable row to match every immutable
-- event identity field before treating it as a replay.
SET LOCAL ROLE owner_messaging;

CREATE OR REPLACE FUNCTION messaging.claim_inbox(
    p_tenant_id uuid,
    p_consumer text,
    p_event_id uuid,
    p_event_type text,
    p_schema_version integer,
    p_aggregate_id uuid,
    p_payload_hash bytea
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $function$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
    inserted boolean;
    stored messaging.consumer_inbox%ROWTYPE;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR p_consumer !~ '^[a-z][a-z0-9._-]{2,127}$'
       OR p_event_type !~ '^[a-z][a-z0-9._-]{2,127}$'
       OR p_schema_version NOT BETWEEN 1 AND 32767
       OR octet_length(p_payload_hash) <> 32 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid inbox claim';
    END IF;

    INSERT INTO messaging.consumer_inbox (
        deployment_id, tenant_id, consumer, event_id, event_type,
        schema_version, aggregate_id, payload_hash
    ) VALUES (
        context_deployment, p_tenant_id, p_consumer, p_event_id, p_event_type,
        p_schema_version, p_aggregate_id, p_payload_hash
    ) ON CONFLICT DO NOTHING;
    inserted := FOUND;
    IF inserted THEN
        RETURN true;
    END IF;

    SELECT * INTO STRICT stored
      FROM messaging.consumer_inbox
     WHERE deployment_id = context_deployment
       AND consumer = p_consumer
       AND event_id = p_event_id;
    IF stored.tenant_id <> p_tenant_id OR stored.event_type <> p_event_type
       OR stored.schema_version <> p_schema_version OR stored.aggregate_id <> p_aggregate_id
       OR stored.payload_hash <> p_payload_hash THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
            MESSAGE = 'event identity replayed with different content';
    END IF;
    RETURN false;
END;
$function$;

RESET ROLE;

COMMENT ON FUNCTION messaging.claim_inbox(uuid, text, uuid, text, integer, uuid, bytea)
IS 'Claims an immutable inbox event exactly once across both deployment and tenant uniqueness arbiters; mismatched replay fails closed';

COMMIT;
