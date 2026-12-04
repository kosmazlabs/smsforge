\set ON_ERROR_STOP on
BEGIN;

CREATE FUNCTION pg_temp.assert_true(condition boolean, description text)
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    IF condition IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'assertion failed: %', description;
    END IF;
END;
$$;

CREATE FUNCTION pg_temp.assert_sqlstate(statement text, expected_state text, description text)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE actual_state text;
BEGIN
    BEGIN EXECUTE statement;
    EXCEPTION WHEN OTHERS THEN GET STACKED DIAGNOSTICS actual_state = RETURNED_SQLSTATE;
    END;
    IF actual_state IS DISTINCT FROM expected_state THEN
        RAISE EXCEPTION 'assertion failed: % (expected %, got %)',
            description, expected_state, coalesce(actual_state, 'no error');
    END IF;
END;
$$;

DO $grant_temp$
DECLARE temp_schema text; role_name text;
BEGIN
    SELECT nspname INTO STRICT temp_schema FROM pg_namespace WHERE oid = pg_my_temp_schema();
    FOREACH role_name IN ARRAY ARRAY['svc_routing','owner_messaging'] LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', temp_schema, role_name);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO %I', temp_schema, role_name);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO %I', temp_schema, role_name);
    END LOOP;
END;
$grant_temp$;

SELECT pg_temp.assert_true(
    has_function_privilege(
        'svc_routing',
        'messaging.store_provider_ingest_quarantine_v1(uuid,uuid,text,text,text,uuid,text,timestamptz,bytea,uuid)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'anon',
        'messaging.store_provider_ingest_quarantine_v1(uuid,uuid,text,text,text,uuid,text,timestamptz,bytea,uuid)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'authenticated',
        'messaging.store_provider_ingest_quarantine_v1(uuid,uuid,text,text,text,uuid,text,timestamptz,bytea,uuid)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'service_role',
        'messaging.store_provider_ingest_quarantine_v1(uuid,uuid,text,text,text,uuid,text,timestamptz,bytea,uuid)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'svc_ingest',
        'messaging.store_provider_ingest_quarantine_v1(uuid,uuid,text,text,text,uuid,text,timestamptz,bytea,uuid)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'svc_dlr',
        'messaging.store_provider_ingest_quarantine_v1(uuid,uuid,text,text,text,uuid,text,timestamptz,bytea,uuid)',
        'EXECUTE'
    )
    AND NOT has_table_privilege('svc_routing', 'messaging.provider_ingest_quarantines', 'SELECT')
    AND NOT has_table_privilege('svc_routing', 'messaging.provider_ingest_quarantines', 'INSERT')
    AND NOT has_table_privilege('service_role', 'messaging.provider_ingest_quarantines', 'SELECT')
    AND NOT has_table_privilege('authenticated', 'messaging.provider_ingest_quarantines', 'SELECT'),
    'only routing receives the bounded quarantine RPC and no runtime receives direct table DML'
);

SELECT pg_temp.assert_true(
    (SELECT relation.relrowsecurity AND relation.relforcerowsecurity
       FROM pg_class AS relation
       JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace
      WHERE namespace.nspname = 'messaging'
        AND relation.relname = 'provider_ingest_quarantines')
    AND (SELECT procedure.prosecdef
             AND procedure.provolatile = 'v'
             AND owner_role.rolname = 'owner_messaging'
             AND pg_get_function_result(procedure.oid) =
                'TABLE(decision text, resource_id uuid, observed_at timestamp with time zone, quarantined_at timestamp with time zone)'
             AND EXISTS (
                SELECT 1 FROM unnest(procedure.proconfig) AS setting
                 WHERE setting LIKE 'search_path=%'
                   AND setting NOT LIKE '%public%'
                   AND setting NOT LIKE '%$user%'
             )
           FROM pg_proc AS procedure
           JOIN pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
           JOIN pg_roles AS owner_role ON owner_role.oid = procedure.proowner
          WHERE namespace.nspname = 'messaging'
            AND procedure.proname = 'store_provider_ingest_quarantine_v1')
    AND EXISTS (
        SELECT 1 FROM pg_trigger AS trigger_row
         WHERE trigger_row.tgrelid = 'messaging.provider_ingest_quarantines'::regclass
           AND trigger_row.tgname = 'provider_ingest_quarantine_reject_mutation'
           AND NOT trigger_row.tgisinternal
    ),
    'quarantine is FORCE-RLS append-only and the RPC is a fixed-search-path owner definer'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
          FROM information_schema.columns
         WHERE table_schema = 'messaging'
           AND table_name = 'provider_ingest_quarantines'
           AND column_name IN (
                'raw_body', 'body', 'provider_message_id', 'source', 'destination',
                'ciphertext', 'nonce', 'key_ref', 'api_key', 'password'
           )
    )
    AND EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conrelid = 'messaging.provider_ingest_quarantines'::regclass
           AND conname = 'provider_ingest_quarantine_blob_fk'
           AND contype = 'f'
    )
    AND EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conrelid = 'messaging.provider_ingest_quarantines'::regclass
           AND conname = 'provider_ingest_quarantine_outbox_fk'
           AND contype = 'f'
    )
    AND EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conrelid = 'messaging.outbox'::regclass
           AND conname = 'outbox_provider_ingest_shape'
           AND pg_get_constraintdef(oid) LIKE '%provider.ingest.quarantined.v1%'
    ),
    'quarantine has no raw-material columns and is exactly bound to blob plus outbox'
);

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.actor_id', '95000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.request_id', 'a4800000-0000-4000-8000-000000000061', true);

SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_sqlstate(
    $sql$SELECT count(*) FROM messaging.provider_ingest_quarantines$sql$,
    '42501', 'routing cannot directly read provider quarantine records');
SELECT pg_temp.assert_sqlstate(
    $sql$INSERT INTO messaging.provider_ingest_quarantines (
        deployment_id, tenant_id, id, provider_id, callback_kind,
        provider_event_key, blob_id, reason_code, original_observed_at,
        request_hash, outbox_id, outbox_payload_hash
    ) VALUES (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a4800000-0000-4000-8000-000000000062', 'carrier-a', 'delivery',
        'direct-event', 'a4800000-0000-4000-8000-000000000063',
        'UNKNOWN_DLR_STATUS', statement_timestamp(), decode(repeat('11',32),'hex'),
        'a4800000-0000-4000-8000-000000000064', decode(repeat('22',32),'hex')
    )$sql$,
    '42501', 'routing cannot bypass the atomic quarantine RPC');

SELECT pg_catalog.set_config(
    'test.provider_quarantine_observed_at', observation.observed_at::text, true
)
  FROM messaging.store_provider_ingest_blob_v2(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000063',
    'carrier-a', 'deliver-sm-quarantine-event',
    'vault://providers/carrier-a', decode(repeat('06',12),'hex'),
    convert_to(repeat('encrypted-quarantine-evidence',2),'UTF8'),
    decode('91166442e56d1fd11ba9e26280d71c2096df121f1342885108b57a151d8c45a6','hex')
  ) AS observation
 WHERE observation.decision = 'stored';

SELECT pg_catalog.set_config(
    'test.provider_quarantine_created_at', result.quarantined_at::text, true
)
  FROM messaging.store_provider_ingest_quarantine_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000062',
    'carrier-a', 'delivery', 'deliver-sm-quarantine-event',
    'a4800000-0000-4000-8000-000000000063',
    'UNKNOWN_DLR_STATUS',
    pg_catalog.current_setting('test.provider_quarantine_observed_at')::timestamptz,
    decode(repeat('71',32),'hex'),
    'a4800000-0000-4000-8000-000000000064'
  ) AS result
 WHERE result.decision = 'stored'
   AND result.resource_id = 'a4800000-0000-4000-8000-000000000062'
   AND result.observed_at =
        pg_catalog.current_setting('test.provider_quarantine_observed_at')::timestamptz;
RESET ROLE;

SELECT pg_temp.assert_true(
    (SELECT count(*) = 1
       FROM messaging.provider_ingest_quarantines AS quarantine
      WHERE quarantine.deployment_id = '30000000-0000-4000-8000-000000000001'
        AND quarantine.tenant_id = '40000000-0000-4000-8000-00000000000a'
        AND quarantine.provider_id = 'carrier-a'
        AND quarantine.callback_kind = 'delivery'
        AND quarantine.provider_event_key = 'deliver-sm-quarantine-event')
    AND (SELECT count(*) = 1
           FROM messaging.outbox AS event
          WHERE event.deployment_id = '30000000-0000-4000-8000-000000000001'
            AND event.tenant_id = '40000000-0000-4000-8000-00000000000a'
            AND event.id = 'a4800000-0000-4000-8000-000000000064'
            AND event.aggregate_type = 'provider_ingest'
            AND event.aggregate_id = 'a4800000-0000-4000-8000-000000000062'
            AND event.topic = 'provider.ingest.quarantined.v1'
            AND event.partition_key =
                '40000000-0000-4000-8000-00000000000a:a4800000-0000-4000-8000-000000000062'
            AND event.deployment_epoch IS NULL),
    'one logical semantic failure creates exactly one quarantine and one generic outbox event'
);

SELECT pg_temp.assert_true((
    SELECT quarantine.original_observed_at =
                pg_catalog.current_setting('test.provider_quarantine_observed_at')::timestamptz
       AND quarantine.created_at =
                pg_catalog.current_setting('test.provider_quarantine_created_at')::timestamptz
       AND quarantine.request_hash = decode(repeat('71',32),'hex')
       AND quarantine.outbox_payload_hash = extensions.digest(event.payload, 'sha256')
       AND convert_from(event.payload, 'UTF8')::jsonb @> pg_catalog.jsonb_build_object(
            'event_id', 'a4800000-0000-4000-8000-000000000064'::uuid,
            'event_type', 'provider.ingest_quarantined',
            'schema_version', 1,
            'deployment_id', '30000000-0000-4000-8000-000000000001'::uuid,
            'tenant_id', '40000000-0000-4000-8000-00000000000a'::uuid,
            'aggregate_id', 'a4800000-0000-4000-8000-000000000062'::uuid,
            'correlation_id', 'a4800000-0000-4000-8000-000000000062'::uuid,
            'causation_id', 'a4800000-0000-4000-8000-000000000063'::uuid,
            'traceparent', NULL,
            'payload', pg_catalog.jsonb_build_object(
                'quarantine_id', 'a4800000-0000-4000-8000-000000000062'::uuid,
                'blob_id', 'a4800000-0000-4000-8000-000000000063'::uuid,
                'provider_id', 'carrier-a',
                'callback_kind', 'delivery',
                'reason_code', 'UNKNOWN_DLR_STATUS'
            )
       )
       AND NOT (convert_from(event.payload, 'UTF8')::jsonb ?| ARRAY[
            'provider_event_key', 'provider_message_id', 'source', 'destination',
            'raw_body', 'body', 'ciphertext', 'nonce', 'key_ref',
            'request_hash', 'request_hash_sha256'
       ])
       AND pg_catalog.strpos(
            pg_catalog.lower(convert_from(event.payload, 'UTF8')),
            'deliver-sm-quarantine-event'
       ) = 0
       AND event.created_at = quarantine.created_at
      FROM messaging.provider_ingest_quarantines AS quarantine
      JOIN messaging.outbox AS event
        ON event.deployment_id = quarantine.deployment_id
       AND event.tenant_id = quarantine.tenant_id
       AND event.id = quarantine.outbox_id
     WHERE quarantine.id = 'a4800000-0000-4000-8000-000000000062'
), 'outbox envelope is hash-bound, schema-shaped, and contains no raw provider identity or material');

SET LOCAL ROLE owner_messaging;
SELECT pg_temp.assert_sqlstate(
    $sql$UPDATE messaging.provider_ingest_quarantines
            SET reason_code = 'INVALID_PROVIDER_SEMANTICS'
          WHERE id = 'a4800000-0000-4000-8000-000000000062'$sql$,
    '55000', 'quarantine reason is append-only');
SELECT pg_temp.assert_sqlstate(
    $sql$DELETE FROM messaging.provider_ingest_quarantines
          WHERE id = 'a4800000-0000-4000-8000-000000000062'$sql$,
    '55000', 'quarantine cannot be deleted');
RESET ROLE;

SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_true(EXISTS (
    SELECT 1
      FROM messaging.claim_outbox('provider-quarantine-test', 1000, interval '30 seconds') AS claim
     WHERE claim.id = 'a4800000-0000-4000-8000-000000000064'
       AND claim.topic = 'provider.ingest.quarantined.v1'
), 'generic outbox lease machinery can claim the quarantine notification');

SELECT pg_temp.assert_true((
    SELECT result.decision = 'replay'
       AND result.resource_id = 'a4800000-0000-4000-8000-000000000062'
       AND result.observed_at =
            pg_catalog.current_setting('test.provider_quarantine_observed_at')::timestamptz
       AND result.quarantined_at =
            pg_catalog.current_setting('test.provider_quarantine_created_at')::timestamptz
      FROM messaging.store_provider_ingest_quarantine_v1(
        '40000000-0000-4000-8000-00000000000a',
        'a4800000-0000-4000-8000-000000000062',
        'carrier-a', 'delivery', 'deliver-sm-quarantine-event',
        'a4800000-0000-4000-8000-000000000063',
        'UNKNOWN_DLR_STATUS',
        pg_catalog.current_setting('test.provider_quarantine_observed_at')::timestamptz,
        decode(repeat('71',32),'hex'),
        'a4800000-0000-4000-8000-000000000064'
      ) AS result
), 'exact replay survives mutable outbox lease state and returns original durable times');

SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM messaging.store_provider_ingest_quarantine_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000065',
    'carrier-a', 'delivery', 'deliver-sm-quarantine-event',
    'a4800000-0000-4000-8000-000000000063', 'UNKNOWN_DLR_STATUS',
    current_setting('test.provider_quarantine_observed_at')::timestamptz,
    decode(repeat('71',32),'hex'), 'a4800000-0000-4000-8000-000000000064')$sql$,
    '23514', 'logical replay cannot change quarantine id');

SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM messaging.store_provider_ingest_quarantine_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000062',
    'carrier-a', 'delivery', 'deliver-sm-quarantine-event',
    'a4800000-0000-4000-8000-000000000063', 'INVALID_PROVIDER_SEMANTICS',
    current_setting('test.provider_quarantine_observed_at')::timestamptz,
    decode(repeat('71',32),'hex'), 'a4800000-0000-4000-8000-000000000064')$sql$,
    '23514', 'logical replay cannot change canonical reason');

SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM messaging.store_provider_ingest_quarantine_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000062',
    'carrier-a', 'delivery', 'deliver-sm-quarantine-event',
    'a4800000-0000-4000-8000-000000000063', 'UNKNOWN_DLR_STATUS',
    current_setting('test.provider_quarantine_observed_at')::timestamptz,
    decode(repeat('72',32),'hex'), 'a4800000-0000-4000-8000-000000000064')$sql$,
    '23514', 'logical replay cannot change request hash');

SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM messaging.store_provider_ingest_quarantine_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000062',
    'carrier-a', 'delivery', 'deliver-sm-quarantine-event',
    'a4800000-0000-4000-8000-000000000063', 'UNKNOWN_DLR_STATUS',
    current_setting('test.provider_quarantine_observed_at')::timestamptz,
    decode(repeat('71',32),'hex'), 'a4800000-0000-4000-8000-000000000066')$sql$,
    '23514', 'logical replay cannot change outbox id');

SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM messaging.store_provider_ingest_quarantine_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000062',
    'carrier-a', 'delivery', 'deliver-sm-quarantine-event',
    'a4800000-0000-4000-8000-000000000067', 'UNKNOWN_DLR_STATUS',
    current_setting('test.provider_quarantine_observed_at')::timestamptz,
    decode(repeat('71',32),'hex'), 'a4800000-0000-4000-8000-000000000064')$sql$,
    '23514', 'nonexistent blob is rejected');

SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM messaging.store_provider_ingest_quarantine_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000062',
    'carrier-a', 'delivery', 'mismatched-provider-event',
    'a4800000-0000-4000-8000-000000000063', 'UNKNOWN_DLR_STATUS',
    current_setting('test.provider_quarantine_observed_at')::timestamptz,
    decode(repeat('71',32),'hex'), 'a4800000-0000-4000-8000-000000000064')$sql$,
    '23514', 'blob provider event identity must match exactly');

SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM messaging.store_provider_ingest_quarantine_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000062',
    'carrier-a', 'delivery', 'deliver-sm-quarantine-event',
    'a4800000-0000-4000-8000-000000000063', 'UNKNOWN_DLR_STATUS',
    current_setting('test.provider_quarantine_observed_at')::timestamptz + interval '1 second',
    decode(repeat('71',32),'hex'), 'a4800000-0000-4000-8000-000000000064')$sql$,
    '23514', 'caller cannot replace the original durable observation time');

SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM messaging.store_provider_ingest_quarantine_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000068',
    'carrier-a', 'inbound', 'deliver-sm-quarantine-event',
    'a4800000-0000-4000-8000-000000000063', 'UNKNOWN_DLR_STATUS',
    current_setting('test.provider_quarantine_observed_at')::timestamptz,
    decode(repeat('73',32),'hex'), 'a4800000-0000-4000-8000-000000000069')$sql$,
    '22023', 'DLR-only reason cannot be smuggled into an inbound quarantine');

SELECT set_config('app.actor_id', '', true);
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM messaging.store_provider_ingest_quarantine_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000062',
    'carrier-a', 'delivery', 'deliver-sm-quarantine-event',
    'a4800000-0000-4000-8000-000000000063', 'UNKNOWN_DLR_STATUS',
    current_setting('test.provider_quarantine_observed_at')::timestamptz,
    decode(repeat('71',32),'hex'), 'a4800000-0000-4000-8000-000000000064')$sql$,
    '42501', 'quarantine requires trusted actor context');
RESET ROLE;

SELECT set_config('app.actor_id', '95000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000b', true);
SELECT set_config('app.request_id', 'a4800000-0000-4000-8000-000000000062', true);
SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM messaging.store_provider_ingest_quarantine_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000062',
    'carrier-a', 'delivery', 'deliver-sm-quarantine-event',
    'a4800000-0000-4000-8000-000000000063', 'UNKNOWN_DLR_STATUS',
    current_setting('test.provider_quarantine_observed_at')::timestamptz,
    decode(repeat('71',32),'hex'), 'a4800000-0000-4000-8000-000000000064')$sql$,
    '42501', 'tenant cannot be selected through an RPC argument');
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM messaging.store_provider_ingest_quarantine_v1(
    '40000000-0000-4000-8000-00000000000b',
    'a4800000-0000-4000-8000-000000000062',
    'carrier-a', 'delivery', 'deliver-sm-quarantine-event',
    'a4800000-0000-4000-8000-000000000063', 'UNKNOWN_DLR_STATUS',
    current_setting('test.provider_quarantine_observed_at')::timestamptz,
    decode(repeat('71',32),'hex'), 'a4800000-0000-4000-8000-000000000064')$sql$,
    '23514', 'another tenant cannot reference the first tenant blob');
RESET ROLE;

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000002', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM messaging.store_provider_ingest_quarantine_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000062',
    'carrier-a', 'delivery', 'deliver-sm-quarantine-event',
    'a4800000-0000-4000-8000-000000000063', 'UNKNOWN_DLR_STATUS',
    current_setting('test.provider_quarantine_observed_at')::timestamptz,
    decode(repeat('71',32),'hex'), 'a4800000-0000-4000-8000-000000000064')$sql$,
    '23514', 'another deployment cannot reference the first deployment blob');
RESET ROLE;

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000b', true);
SET LOCAL ROLE owner_messaging;
SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1 FROM messaging.provider_ingest_quarantines
         WHERE id = 'a4800000-0000-4000-8000-000000000062'
    ),
    'FORCE RLS hides another tenant quarantine even from the table owner'
);
RESET ROLE;

ROLLBACK;
