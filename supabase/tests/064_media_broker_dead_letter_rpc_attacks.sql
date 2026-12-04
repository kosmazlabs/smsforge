\set ON_ERROR_STOP on
BEGIN;

CREATE FUNCTION pg_temp.assert_true(condition boolean, description text)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
    IF condition IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'assertion failed: %', description;
    END IF;
END;
$$;

CREATE FUNCTION pg_temp.assert_sqlstate(
    statement text,
    expected_state text,
    description text
) RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    actual_state text;
BEGIN
    BEGIN
        EXECUTE statement;
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS actual_state = RETURNED_SQLSTATE;
    END;
    IF actual_state IS DISTINCT FROM expected_state THEN
        RAISE EXCEPTION 'assertion failed: % (expected %, got %)',
            description, expected_state, pg_catalog.coalesce(actual_state, 'no error');
    END IF;
END;
$$;

DO $grant_temp$
DECLARE
    temp_schema text;
    role_name text;
BEGIN
    SELECT nspname
      INTO STRICT temp_schema
      FROM pg_catalog.pg_namespace
     WHERE oid = pg_catalog.pg_my_temp_schema();

    FOREACH role_name IN ARRAY ARRAY[
        'svc_media_gateway', 'svc_routing', 'anon'
    ] LOOP
        EXECUTE pg_catalog.format(
            'GRANT USAGE ON SCHEMA %I TO %I', temp_schema, role_name
        );
        EXECUTE pg_catalog.format(
            'GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO %I',
            temp_schema, role_name
        );
        EXECUTE pg_catalog.format(
            'GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO %I',
            temp_schema, role_name
        );
    END LOOP;
END;
$grant_temp$;

SELECT pg_temp.assert_true(
    pg_catalog.to_regprocedure(
        'messaging.store_media_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)'
    ) IS NOT NULL
    AND (
        SELECT relation.relrowsecurity
           AND relation.relforcerowsecurity
           AND owner_role.rolname = 'owner_messaging'
          FROM pg_catalog.pg_class AS relation
          JOIN pg_catalog.pg_roles AS owner_role
            ON owner_role.oid = relation.relowner
         WHERE relation.oid = 'messaging.dead_letters'::pg_catalog.regclass
    )
    AND (
        SELECT procedure.prokind = 'f'
           AND NOT procedure.proretset
           AND procedure.prorettype = 'pg_catalog.text'::pg_catalog.regtype
           AND procedure.provolatile = 'v'
           AND procedure.prosecdef
           AND owner_role.rolname = 'owner_messaging'
           AND procedure.proconfig IS NOT DISTINCT FROM
                ARRAY['search_path=""']::text[]
          FROM pg_catalog.pg_proc AS procedure
          JOIN pg_catalog.pg_roles AS owner_role
            ON owner_role.oid = procedure.proowner
         WHERE procedure.oid =
            'messaging.store_media_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)'::pg_catalog.regprocedure
    ),
    'media DLQ is a FORCE-RLS owner_messaging table behind the exact volatile fixed-search-path definer'
);

SELECT pg_temp.assert_true(
    pg_catalog.has_schema_privilege(
        'svc_media_gateway', 'messaging', 'USAGE'
    )
    AND pg_catalog.has_function_privilege(
        'svc_media_gateway',
        'messaging.store_media_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)',
        'EXECUTE'
    )
    AND NOT EXISTS (
        SELECT 1
          FROM (VALUES
                ('anon'), ('authenticated'), ('service_role'),
                ('svc_control_api'), ('svc_ingest'), ('svc_compliance'),
                ('svc_billing'), ('svc_routing'), ('svc_scheduler'),
                ('svc_dlr'), ('svc_archive'), ('svc_audit_writer')
          ) AS denied(role_name)
         WHERE pg_catalog.has_function_privilege(
            denied.role_name,
            'messaging.store_media_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)',
            'EXECUTE'
         )
    )
    AND NOT pg_catalog.has_table_privilege(
        'svc_media_gateway', 'messaging.dead_letters', 'SELECT'
    )
    AND NOT pg_catalog.has_table_privilege(
        'svc_media_gateway', 'messaging.dead_letters', 'INSERT'
    )
    AND NOT pg_catalog.has_table_privilege(
        'svc_media_gateway', 'messaging.dead_letters', 'UPDATE'
    )
    AND NOT pg_catalog.has_table_privilege(
        'svc_media_gateway', 'messaging.dead_letters', 'DELETE'
    )
    AND NOT pg_catalog.has_table_privilege(
        'svc_media_gateway', 'messaging.dead_letters', 'REFERENCES'
    ),
    'only media gateway can execute the bounded RPC and it has no direct dead-letter table privilege'
);

-- Missing trusted context fails before an input can disclose durable identity.
SELECT pg_catalog.set_config('app.deployment_id', '', true);
SELECT pg_catalog.set_config('app.tenant_id', '', true);
SELECT pg_catalog.set_config('app.actor_id', '', true);
SELECT pg_catalog.set_config('app.request_id', '', true);
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000a',
        '890449f2-7bf1-537d-b0d2-00415144e8cf',
        'media-gateway.action.v1',
        '00000000-0000-4000-8000-000000000003',
        'media.action_requested', 1, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.convert_to('{"event":"golden-0003"}', 'UTF8'),
        pg_catalog.statement_timestamp()
    )
$sql$, '42501', 'media DLQ requires deployment tenant actor and request context');
RESET ROLE;

SELECT pg_catalog.set_config(
    'app.deployment_id', '30000000-0000-4000-8000-000000000001', true
);
SELECT pg_catalog.set_config(
    'app.tenant_id', '40000000-0000-4000-8000-00000000000a', true
);
SELECT pg_catalog.set_config(
    'app.actor_id', '96000000-0000-4000-8000-000000000064', true
);
SELECT pg_catalog.set_config(
    'app.request_id', 'a6400000-0000-4000-8000-000000000001', true
);

-- A different runtime cannot obtain the RPC even with otherwise valid context.
SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000a',
        '890449f2-7bf1-537d-b0d2-00415144e8cf',
        'media-gateway.action.v1',
        '00000000-0000-4000-8000-000000000003',
        'media.action_requested', 1, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.convert_to('{"event":"golden-0003"}', 'UTF8'),
        pg_catalog.statement_timestamp()
    )
$sql$, '42501', 'routing runtime cannot execute the media DLQ RPC');
RESET ROLE;

SET LOCAL ROLE svc_media_gateway;

SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000b',
        '890449f2-7bf1-537d-b0d2-00415144e8cf',
        'media-gateway.action.v1',
        '00000000-0000-4000-8000-000000000003',
        'media.action_requested', 1, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.convert_to('{"event":"golden-0003"}', 'UTF8'),
        pg_catalog.statement_timestamp()
    )
$sql$, '42501', 'RPC tenant must exactly match current tenant context');

SELECT pg_catalog.set_config('app.actor_id', '', true);
SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000a',
        '890449f2-7bf1-537d-b0d2-00415144e8cf',
        'media-gateway.action.v1',
        '00000000-0000-4000-8000-000000000003',
        'media.action_requested', 1, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.convert_to('{"event":"golden-0003"}', 'UTF8'),
        pg_catalog.statement_timestamp()
    )
$sql$, '42501', 'media DLQ rejects missing actor context');
SELECT pg_catalog.set_config(
    'app.actor_id', '96000000-0000-4000-8000-000000000064', true
);

SELECT pg_catalog.set_config('app.request_id', '', true);
SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000a',
        '890449f2-7bf1-537d-b0d2-00415144e8cf',
        'media-gateway.action.v1',
        '00000000-0000-4000-8000-000000000003',
        'media.action_requested', 1, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.convert_to('{"event":"golden-0003"}', 'UTF8'),
        pg_catalog.statement_timestamp()
    )
$sql$, '42501', 'media DLQ rejects missing request context');
SELECT pg_catalog.set_config(
    'app.request_id', 'a6400000-0000-4000-8000-000000000001', true
);

SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000a',
        '890449f2-7bf1-537d-b0d2-00415144e8cf',
        'media-gateway.action.v2',
        '00000000-0000-4000-8000-000000000003',
        'media.action_requested', 1, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.convert_to('{"event":"golden-0003"}', 'UTF8'),
        pg_catalog.statement_timestamp()
    )
$sql$, '22023', 'consumer allowlist is exact');

SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000a',
        '890449f2-7bf1-537d-b0d2-00415144e8cf',
        'media-gateway.action.v1',
        '00000000-0000-4000-8000-000000000003',
        'media.action_completed', 1, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.convert_to('{"event":"golden-0003"}', 'UTF8'),
        pg_catalog.statement_timestamp()
    )
$sql$, '22023', 'event type allowlist is exact');

SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000a',
        '890449f2-7bf1-537d-b0d2-00415144e8cf',
        'media-gateway.action.v1',
        '00000000-0000-4000-8000-000000000003',
        'media.action_requested', 1, 'OTHER_FAILURE',
        pg_catalog.convert_to('{"event":"golden-0003"}', 'UTF8'),
        pg_catalog.statement_timestamp()
    )
$sql$, '22023', 'failure class allowlist is exact');

SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000a',
        '890449f2-7bf1-537d-b0d2-00415144e8cf',
        'media-gateway.action.v1',
        '00000000-0000-4000-8000-000000000003',
        'media.action_requested', 0, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.convert_to('{"event":"golden-0003"}', 'UTF8'),
        pg_catalog.statement_timestamp()
    )
$sql$, '22023', 'schema version rejects zero');
SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000a',
        '890449f2-7bf1-537d-b0d2-00415144e8cf',
        'media-gateway.action.v1',
        '00000000-0000-4000-8000-000000000003',
        'media.action_requested', 32768, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.convert_to('{"event":"golden-0003"}', 'UTF8'),
        pg_catalog.statement_timestamp()
    )
$sql$, '22023', 'schema version rejects values above smallint range');

SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000a', NULL,
        'media-gateway.action.v1',
        '00000000-0000-4000-8000-000000000003',
        'media.action_requested', 1, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.convert_to('{"event":"golden-0003"}', 'UTF8'),
        pg_catalog.statement_timestamp()
    )
$sql$, '22023', 'dead-letter ID cannot be null');
SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000a',
        '890449f2-7bf1-537d-b0d2-00415144e8cf',
        'media-gateway.action.v1', NULL,
        'media.action_requested', 1, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.convert_to('{"event":"golden-0003"}', 'UTF8'),
        pg_catalog.statement_timestamp()
    )
$sql$, '22023', 'event ID cannot be null');
SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000a',
        '00000000-0000-4000-8000-000000000003',
        'media-gateway.action.v1',
        '00000000-0000-4000-8000-000000000003',
        'media.action_requested', 1, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.convert_to('{"event":"golden-0003"}', 'UTF8'),
        pg_catalog.statement_timestamp()
    )
$sql$, '22023', 'tenant dead-letter and event UUIDs must be pairwise distinct');

SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000a',
        '40000000-0000-4000-8000-00000000000a',
        'media-gateway.action.v1',
        '00000000-0000-4000-8000-000000000003',
        'media.action_requested', 1, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.convert_to('{"event":"golden-0003"}', 'UTF8'),
        pg_catalog.statement_timestamp()
    )
$sql$, '22023', 'tenant and dead-letter UUIDs must be distinct');
SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000a',
        '890449f2-7bf1-537d-b0d2-00415144e8cf',
        'media-gateway.action.v1',
        '40000000-0000-4000-8000-00000000000a',
        'media.action_requested', 1, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.convert_to('{"event":"golden-0003"}', 'UTF8'),
        pg_catalog.statement_timestamp()
    )
$sql$, '22023', 'tenant and event UUIDs must be distinct');

SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000a',
        '890449f2-7bf1-537d-b0d2-00415144e8cf',
        'media-gateway.action.v1',
        '00000000-0000-4000-8000-000000000003',
        'media.action_requested', 1, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.decode('01', 'hex'), pg_catalog.statement_timestamp()
    )
$sql$, '22023', 'one-byte original event is rejected');
SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000a',
        '890449f2-7bf1-537d-b0d2-00415144e8cf',
        'media-gateway.action.v1',
        '00000000-0000-4000-8000-000000000003',
        'media.action_requested', 1, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.convert_to(pg_catalog.repeat('x', 1048577), 'UTF8'),
        pg_catalog.statement_timestamp()
    )
$sql$, '22023', 'original event above one MiB is rejected');

SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000a',
        '890449f2-7bf1-537d-b0d2-00415144e8cf',
        'media-gateway.action.v1',
        '00000000-0000-4000-8000-000000000003',
        'media.action_requested', 1, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.convert_to('{"event":"golden-0003"}', 'UTF8'),
        pg_catalog.statement_timestamp() - interval '5 minutes 1 second'
    )
$sql$, '22023', 'failed_at older than five minutes is rejected');
SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000a',
        '890449f2-7bf1-537d-b0d2-00415144e8cf',
        'media-gateway.action.v1',
        '00000000-0000-4000-8000-000000000003',
        'media.action_requested', 1, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.convert_to('{"event":"golden-0003"}', 'UTF8'),
        pg_catalog.statement_timestamp() + interval '31 seconds'
    )
$sql$, '22023', 'failed_at over thirty seconds in the future is rejected');
SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000a',
        '890449f2-7bf1-537d-b0d2-00415144e8cf',
        'media-gateway.action.v1',
        '00000000-0000-4000-8000-000000000003',
        'media.action_requested', 1, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.convert_to('{"event":"golden-0003"}', 'UTF8'),
        'infinity'::pg_catalog.timestamptz
    )
$sql$, '22023', 'non-finite failed_at is rejected');

-- Direct table access remains unavailable even though the RPC schema is usable.
SELECT pg_temp.assert_sqlstate(
    'SELECT count(*) FROM messaging.dead_letters',
    '42501', 'media gateway cannot directly select dead letters'
);
SELECT pg_temp.assert_sqlstate($sql$
    INSERT INTO messaging.dead_letters (
        deployment_id, tenant_id, id, consumer, event_id, event_type,
        schema_version, failure_class, original_event,
        first_failed_at, last_failed_at
    ) VALUES (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a6400000-0000-4000-8000-000000000002',
        'media-gateway.action.v1',
        'a6400000-0000-4000-8000-000000000003',
        'media.action_requested', 1, 'INVALID_V1',
        pg_catalog.convert_to('{}', 'UTF8'),
        pg_catalog.statement_timestamp(), pg_catalog.statement_timestamp()
    )
$sql$, '42501', 'media gateway cannot bypass the bounded insert RPC');
SELECT pg_temp.assert_sqlstate(
    $sql$UPDATE messaging.dead_letters SET attempt_count = attempt_count + 1$sql$,
    '42501', 'media gateway cannot directly increment attempts'
);
SELECT pg_temp.assert_sqlstate(
    $sql$DELETE FROM messaging.dead_letters$sql$,
    '42501', 'media gateway cannot directly delete dead letters'
);

-- The corrected broker golden identity is the caller-provided durable ID.
SELECT pg_temp.assert_true(
    messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000a',
        '890449f2-7bf1-537d-b0d2-00415144e8cf',
        'media-gateway.action.v1',
        '00000000-0000-4000-8000-000000000003',
        'media.action_requested', 1, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.convert_to('{"event":"golden-0003"}', 'UTF8'),
        pg_catalog.statement_timestamp()
    ) = 'new',
    'first valid media broker failure creates one DLQ row'
);
RESET ROLE;

CREATE TEMP TABLE media_dead_letter_snapshot ON COMMIT DROP AS
SELECT *
  FROM messaging.dead_letters
 WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
   AND id = '890449f2-7bf1-537d-b0d2-00415144e8cf';

SELECT pg_temp.assert_true(
    (SELECT pg_catalog.count(*) = 1 FROM media_dead_letter_snapshot)
    AND (
        SELECT snapshot.tenant_id = '40000000-0000-4000-8000-00000000000a'
           AND snapshot.consumer = 'media-gateway.action.v1'
           AND snapshot.event_id = '00000000-0000-4000-8000-000000000003'
           AND snapshot.event_type = 'media.action_requested'
           AND snapshot.schema_version = 1
           AND snapshot.failure_class = 'UNKNOWN_SCHEMA_MAJOR'
           AND snapshot.attempt_count = 1
           AND snapshot.stack_fingerprint IS NULL
           AND snapshot.first_failed_at = snapshot.last_failed_at
           AND snapshot.replayed_at IS NULL
           AND pg_catalog.isfinite(snapshot.created_at)
          FROM media_dead_letter_snapshot AS snapshot
    ),
    'new row preserves the exact broker contract and starts at one attempt'
);

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
    messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000a',
        '890449f2-7bf1-537d-b0d2-00415144e8cf',
        'media-gateway.action.v1',
        '00000000-0000-4000-8000-000000000003',
        'media.action_requested', 1, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.convert_to('{"event":"golden-0003"}', 'UTF8'),
        pg_catalog.statement_timestamp() + interval '2 seconds'
    ) = 'replay',
    'exact replay accepts a changed in-window failed_at'
);

SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000a',
        '890449f2-7bf1-537d-b0d2-00415144e8cf',
        'media-gateway.action.v1',
        '00000000-0000-4000-8000-000000000003',
        'media.action_requested', 1, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.convert_to('{"event":"changed"}', 'UTF8'),
        pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'same DLQ ID cannot replace original raw event bytes');

SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000a',
        '890449f2-7bf1-537d-b0d2-00415144e8cf',
        'media-gateway.action.v1',
        '00000000-0000-4000-8000-000000000003',
        'media.action_requested', 1, 'INVALID_V1',
        pg_catalog.convert_to('{"event":"golden-0003"}', 'UTF8'),
        pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'same DLQ ID cannot replace failure class');

SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000a',
        '890449f2-7bf1-537d-b0d2-00415144e8cf',
        'media-gateway.action.v1',
        '00000000-0000-4000-8000-000000000003',
        'media.action_requested', 2, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.convert_to('{"event":"golden-0003"}', 'UTF8'),
        pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'same DLQ ID cannot replace schema version');

SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000a',
        '890449f2-7bf1-537d-b0d2-00415144e8cf',
        'media-gateway.action.v1',
        '00000000-0000-4000-8000-000000000004',
        'media.action_requested', 1, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.convert_to('{"event":"golden-0003"}', 'UTF8'),
        pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'same DLQ ID cannot replace source event identity');
RESET ROLE;

SELECT pg_temp.assert_true(
    (SELECT pg_catalog.count(*) = 1
       FROM messaging.dead_letters
      WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
        AND id = '890449f2-7bf1-537d-b0d2-00415144e8cf')
    AND NOT EXISTS (
        SELECT 1
          FROM messaging.dead_letters AS durable
          JOIN media_dead_letter_snapshot AS snapshot
            ON snapshot.deployment_id = durable.deployment_id
           AND snapshot.id = durable.id
         WHERE durable.tenant_id IS DISTINCT FROM snapshot.tenant_id
            OR durable.consumer IS DISTINCT FROM snapshot.consumer
            OR durable.event_id IS DISTINCT FROM snapshot.event_id
            OR durable.event_type IS DISTINCT FROM snapshot.event_type
            OR durable.schema_version IS DISTINCT FROM snapshot.schema_version
            OR durable.failure_class IS DISTINCT FROM snapshot.failure_class
            OR durable.attempt_count IS DISTINCT FROM snapshot.attempt_count
            OR durable.stack_fingerprint IS DISTINCT FROM snapshot.stack_fingerprint
            OR durable.original_event IS DISTINCT FROM snapshot.original_event
            OR durable.first_failed_at IS DISTINCT FROM snapshot.first_failed_at
            OR durable.last_failed_at IS DISTINCT FROM snapshot.last_failed_at
            OR durable.replayed_at IS DISTINCT FROM snapshot.replayed_at
            OR durable.created_at IS DISTINCT FROM snapshot.created_at
    ),
    'replay and conflicts leave original bytes times and attempt state unchanged'
);

-- RLS keeps the row invisible in another tenant to roles with reviewed SELECT.
SELECT pg_catalog.set_config(
    'app.tenant_id', '40000000-0000-4000-8000-00000000000b', true
);
SELECT pg_catalog.set_config(
    'app.actor_id', '96000000-0000-4000-8000-000000000065', true
);
SELECT pg_catalog.set_config(
    'app.request_id', 'a6400000-0000-4000-8000-000000000006', true
);
SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
          FROM messaging.dead_letters
         WHERE id = '890449f2-7bf1-537d-b0d2-00415144e8cf'
    ),
    'cross-tenant RLS hides the media DLQ row from a reviewed table reader'
);
RESET ROLE;

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.store_media_dead_letter_v1(
        '40000000-0000-4000-8000-00000000000b',
        '890449f2-7bf1-537d-b0d2-00415144e8cf',
        'media-gateway.action.v1',
        '00000000-0000-4000-8000-000000000003',
        'media.action_requested', 1, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.convert_to('{"event":"golden-0003"}', 'UTF8'),
        pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'same deployment DLQ identity cannot drift to another tenant');
RESET ROLE;

SELECT pg_catalog.set_config(
    'app.tenant_id', '40000000-0000-4000-8000-00000000000a', true
);
SELECT pg_temp.assert_true(
    (SELECT pg_catalog.count(*) = 1
       FROM messaging.dead_letters
      WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
        AND tenant_id = '40000000-0000-4000-8000-00000000000a'
        AND id = '890449f2-7bf1-537d-b0d2-00415144e8cf'
        AND attempt_count = 1),
    'cross-tenant conflict preserves the one original row without incrementing attempts'
);

ROLLBACK;
