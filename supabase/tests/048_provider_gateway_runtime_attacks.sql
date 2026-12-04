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
    FOREACH role_name IN ARRAY ARRAY['svc_routing','svc_dlr','svc_ingest','owner_messaging'] LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', temp_schema, role_name);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO %I', temp_schema, role_name);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO %I', temp_schema, role_name);
    END LOOP;
END;
$grant_temp$;

SELECT pg_temp.assert_true(
    has_function_privilege('svc_routing',
        'messaging.store_provider_payload_v1(uuid,uuid,text,text,text,text,text,bytea,bytea,bytea)', 'EXECUTE')
    AND has_function_privilege('svc_routing',
        'messaging.resolve_provider_payload_v1(uuid,uuid,uuid,text,text,text)', 'EXECUTE')
    AND has_function_privilege('svc_routing',
        'messaging.record_provider_part_v1(uuid,uuid,uuid,text,integer,integer,text,text)', 'EXECUTE')
    AND has_function_privilege('svc_routing',
        'messaging.store_provider_ingest_blob_v1(uuid,uuid,text,text,text,bytea,bytea,bytea)', 'EXECUTE')
    AND has_function_privilege('svc_routing',
        'messaging.store_provider_ingest_blob_v2(uuid,uuid,text,text,text,bytea,bytea,bytea)', 'EXECUTE')
    AND has_function_privilege('svc_routing',
        'messaging.lookup_provider_ingest_blob_observation_v1(uuid,uuid,text,text)', 'EXECUTE')
    AND NOT has_function_privilege('svc_dlr',
        'messaging.resolve_provider_payload_v1(uuid,uuid,uuid,text,text,text)', 'EXECUTE')
    AND NOT has_function_privilege('svc_ingest',
        'messaging.store_provider_ingest_blob_v1(uuid,uuid,text,text,text,bytea,bytea,bytea)', 'EXECUTE')
    AND NOT has_function_privilege('svc_ingest',
        'messaging.store_provider_ingest_blob_v2(uuid,uuid,text,text,text,bytea,bytea,bytea)', 'EXECUTE')
    AND NOT has_function_privilege('svc_dlr',
        'messaging.store_provider_ingest_blob_v2(uuid,uuid,text,text,text,bytea,bytea,bytea)', 'EXECUTE')
    AND NOT has_function_privilege('service_role',
        'messaging.store_provider_ingest_blob_v2(uuid,uuid,text,text,text,bytea,bytea,bytea)', 'EXECUTE')
    AND NOT has_function_privilege('svc_ingest',
        'messaging.lookup_provider_ingest_blob_observation_v1(uuid,uuid,text,text)', 'EXECUTE')
    AND NOT has_function_privilege('svc_dlr',
        'messaging.lookup_provider_ingest_blob_observation_v1(uuid,uuid,text,text)', 'EXECUTE')
    AND NOT has_function_privilege('service_role',
        'messaging.lookup_provider_ingest_blob_observation_v1(uuid,uuid,text,text)', 'EXECUTE')
    AND NOT has_function_privilege('service_role',
        'messaging.store_provider_payload_v1(uuid,uuid,text,text,text,text,text,bytea,bytea,bytea)', 'EXECUTE')
    AND NOT has_table_privilege('svc_routing', 'messaging.provider_payload_material', 'SELECT')
    AND has_table_privilege('svc_routing', 'messaging.provider_message_ids', 'SELECT')
    AND NOT has_table_privilege('svc_routing', 'messaging.provider_submit_parts', 'INSERT')
    AND NOT has_table_privilege('svc_routing', 'messaging.provider_ingest_blobs', 'SELECT')
    AND NOT has_table_privilege('service_role', 'messaging.provider_ingest_blobs', 'SELECT'),
    'provider runtime receives exact RPC execution and no direct ciphertext table privilege'
);

SELECT pg_temp.assert_true(NOT EXISTS (
    SELECT 1
      FROM pg_proc AS procedure
      JOIN pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
      JOIN pg_roles AS owner_role ON owner_role.oid = procedure.proowner
     WHERE namespace.nspname = 'messaging'
       AND procedure.proname IN (
            'store_provider_payload_v1', 'resolve_provider_payload_v1',
            'record_provider_part_v1', 'store_provider_ingest_blob_v1',
            'store_provider_ingest_blob_v2',
            'lookup_provider_ingest_blob_observation_v1'
       )
       AND (
            NOT procedure.prosecdef
            OR owner_role.rolname <> 'owner_messaging'
            OR NOT EXISTS (
                SELECT 1 FROM unnest(procedure.proconfig) AS setting
                 WHERE setting LIKE 'search_path=%' AND setting NOT LIKE '%public%'
            )
       )
), 'provider runtime definers use the NOLOGIN messaging owner and fixed non-public search_path');

SELECT pg_temp.assert_true((
    SELECT pg_catalog.strpos(procedure.prosrc, 'pg_advisory_xact_lock') > 0
       AND pg_catalog.strpos(procedure.prosrc, 'existing.created_at') > 0
       AND pg_catalog.strpos(procedure.prosrc, 'RETURNING created_at') > 0
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
     WHERE namespace.nspname = 'messaging'
       AND procedure.proname = 'store_provider_ingest_blob_v2'
), 'observed ingest replay is serialized and returns only the original durable creation time');

SELECT pg_temp.assert_true((
    SELECT pg_catalog.pg_get_function_result(procedure.oid) =
            'TABLE(decision text, observed_at timestamp with time zone)'
       AND procedure.provolatile = 's'
       AND pg_catalog.strpos(procedure.prosrc, 'key_ref') = 0
       AND pg_catalog.strpos(procedure.prosrc, 'ciphertext') = 0
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
     WHERE namespace.nspname = 'messaging'
       AND procedure.proname = 'lookup_provider_ingest_blob_observation_v1'
), 'identity lookup exposes only replay decision and original observation time');
SELECT pg_temp.assert_true(
    (SELECT NOT prosecdef
       FROM pg_proc AS procedure
       JOIN pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
      WHERE namespace.nspname = 'messaging'
        AND procedure.proname = 'ignore_exact_provider_message_replay')
    AND (SELECT relrowsecurity AND relforcerowsecurity
           FROM pg_class AS relation JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace
          WHERE namespace.nspname = 'messaging' AND relation.relname = 'provider_payload_material')
    AND (SELECT relrowsecurity AND relforcerowsecurity
           FROM pg_class AS relation JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace
          WHERE namespace.nspname = 'messaging' AND relation.relname = 'provider_submit_parts')
    AND (SELECT relrowsecurity AND relforcerowsecurity
           FROM pg_class AS relation JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace
          WHERE namespace.nspname = 'messaging' AND relation.relname = 'provider_ingest_blobs')
    AND NOT EXISTS (
        SELECT 1 FROM information_schema.columns
         WHERE table_schema = 'messaging'
           AND table_name IN ('provider_payload_material','provider_submit_parts','provider_ingest_blobs')
           AND column_name IN ('plaintext','text','body','source','destination','api_key','password','public_key')
    ),
    'ciphertext stores are FORCE-RLS append-only surfaces with no plaintext or credential column'
);

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.actor_id', '95000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.request_id', 'a4800000-0000-4000-8000-000000000001', true);

INSERT INTO messaging.messages (
    deployment_id, tenant_id, id, destination_token,
    encrypted_destination_ref, encrypted_body_ref, message_class,
    encoding, encoded_units, segments, state, state_version, deployment_epoch,
    duplicate_policy, request_hash, route_id, provider_id
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000010', decode(repeat('48',32),'hex'),
    'enc://phase7/provider/destination-a', 'enc://phase7/provider/body-a',
    'transactional', 'gsm7', 15, 1, 'DISPATCH_READY', 1, 7,
    'prefer_no_duplicate', decode(repeat('58',32),'hex'), 'route-a', 'carrier-a'
);

SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_sqlstate(
    $sql$SELECT count(*) FROM messaging.provider_ingest_blobs$sql$,
    '42501', 'routing runtime cannot directly read encrypted provider evidence');
SELECT pg_temp.assert_true(messaging.store_provider_payload_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000010', 'carrier-a',
    'enc://phase7/provider/destination-a', 'enc://phase7/provider/body-a',
    'smpp_v1', 'vault://providers/carrier-a', decode(repeat('01',12),'hex'),
    convert_to(repeat('ciphertext-a',3),'UTF8'),
    decode('04fd0492094029d143bde7f72620ff031d4b88e268f17ae3a5016ce2ccfe4fe7','hex')
) = 'stored', 'provider-ready ciphertext is stored before the first attempt');

SELECT pg_temp.assert_true(messaging.store_provider_payload_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000010', 'carrier-a',
    'enc://phase7/provider/destination-a', 'enc://phase7/provider/body-a',
    'smpp_v1', 'vault://providers/carrier-a', decode(repeat('01',12),'hex'),
    convert_to(repeat('ciphertext-a',3),'UTF8'),
    decode('04fd0492094029d143bde7f72620ff031d4b88e268f17ae3a5016ce2ccfe4fe7','hex')
) = 'replay', 'exact payload replay is idempotent before dispatch begins');

SELECT pg_temp.assert_sqlstate($sql$SELECT messaging.store_provider_payload_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000010', 'carrier-a',
    'enc://phase7/provider/destination-a', 'enc://phase7/provider/body-a',
    'smpp_v1', 'vault://providers/carrier-a', decode(repeat('02',12),'hex'),
    convert_to(repeat('changed-ciphertext',2),'UTF8'),
    decode('ded7bc74481fa937cf0f70e46247b16047b5ea8018088a657c14e6a2cdb02e24','hex'))$sql$,
    '23514', 'same logical payload cannot be replayed with changed ciphertext');

SELECT pg_temp.assert_sqlstate($sql$SELECT messaging.store_provider_payload_v1(
    '40000000-0000-4000-8000-00000000000b',
    'a4800000-0000-4000-8000-000000000010', 'carrier-a',
    'enc://phase7/provider/destination-a', 'enc://phase7/provider/body-a',
    'smpp_v1', 'vault://providers/carrier-a', decode(repeat('01',12),'hex'),
    convert_to(repeat('ciphertext-a',3),'UTF8'),
    decode('04fd0492094029d143bde7f72620ff031d4b88e268f17ae3a5016ce2ccfe4fe7','hex'))$sql$,
    '42501', 'payload tenant cannot be selected through an RPC argument');

SELECT pg_temp.assert_sqlstate($sql$SELECT messaging.store_provider_payload_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000010', 'carrier-a',
    'enc://phase7/provider/destination-a', 'enc://phase7/provider/body-a',
    'smpp_v1', 'vault://providers/carrier-a', decode(repeat('01',12),'hex'),
    convert_to(repeat('ciphertext-a',3),'UTF8'), decode(repeat('ff',32),'hex'))$sql$,
    '22023', 'ciphertext hash mismatch is rejected before persistence');
RESET ROLE;

INSERT INTO messaging.submit_attempts (
    deployment_id, tenant_id, id, message_id, attempt_number, deployment_epoch,
    route_id, provider_id, request_hash, state, in_flight, duplicate_policy, submitting_at
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000020',
    'a4800000-0000-4000-8000-000000000010', 1, 7,
    'route-a', 'carrier-a', decode(repeat('68',32),'hex'),
    'SUBMITTING', true, 'prefer_no_duplicate', statement_timestamp()
);

SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_true((
    SELECT payload_format = 'smpp_v1'
       AND key_ref = 'vault://providers/carrier-a'
       AND nonce = decode(repeat('01',12),'hex')
       AND ciphertext = convert_to(repeat('ciphertext-a',3),'UTF8')
      FROM messaging.resolve_provider_payload_v1(
        '40000000-0000-4000-8000-00000000000a',
        'a4800000-0000-4000-8000-000000000020',
        'a4800000-0000-4000-8000-000000000010', 'carrier-a',
        'enc://phase7/provider/destination-a', 'enc://phase7/provider/body-a'
      )
), 'only the exact in-flight attempt resolves ciphertext');

SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM messaging.resolve_provider_payload_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000099',
    'a4800000-0000-4000-8000-000000000010', 'carrier-a',
    'enc://phase7/provider/destination-a', 'enc://phase7/provider/body-a')$sql$,
    '23514', 'another attempt identity cannot resolve provider material');

SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM messaging.resolve_provider_payload_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000020',
    'a4800000-0000-4000-8000-000000000010', 'carrier-a',
    'enc://phase7/provider/destination-changed', 'enc://phase7/provider/body-a')$sql$,
    '23514', 'changed encrypted reference cannot resolve provider material');

SELECT pg_temp.assert_true(messaging.record_provider_part_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000020',
    'a4800000-0000-4000-8000-000000000010', 'carrier-a',
    1, 2, 'part-raw-1', 'part-normalized-1'
) = 'recorded', 'first acknowledged SMPP part is durably bound before the next write');

SELECT pg_temp.assert_true(messaging.record_provider_part_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000020',
    'a4800000-0000-4000-8000-000000000010', 'carrier-a',
    1, 2, 'part-raw-1', 'part-normalized-1'
) = 'replay', 'exact acknowledged part replay is idempotent');

SELECT pg_temp.assert_sqlstate($sql$SELECT messaging.record_provider_part_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000020',
    'a4800000-0000-4000-8000-000000000010', 'carrier-a',
    1, 2, 'part-raw-changed', 'part-normalized-1')$sql$,
    '23514', 'same part cannot be replayed with a changed provider identity');

SELECT pg_temp.assert_true(messaging.record_provider_part_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000020',
    'a4800000-0000-4000-8000-000000000010', 'carrier-a',
    2, 2, 'part-raw-2', 'part-normalized-2'
) = 'recorded', 'every acknowledged multipart identity is stored for DLR correlation');
RESET ROLE;

SELECT pg_temp.assert_true(
    (SELECT count(*) = 2 FROM messaging.provider_submit_parts
      WHERE tenant_id = '40000000-0000-4000-8000-00000000000a'
        AND attempt_id = 'a4800000-0000-4000-8000-000000000020')
    AND (SELECT count(*) = 2 FROM messaging.provider_message_ids
      WHERE tenant_id = '40000000-0000-4000-8000-00000000000a'
        AND attempt_id = 'a4800000-0000-4000-8000-000000000020'),
    'multipart recorder exposes every provider message ID to canonical DLR lookup'
);

SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_true(messaging.store_provider_ingest_blob_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000030', 'carrier-a', 'callback-event-a',
    'vault://providers/carrier-a', decode(repeat('03',12),'hex'),
    convert_to(repeat('encrypted-callback-a',2),'UTF8'),
    decode('f4ae909808ad03549a8fca7c57badc5a13fb541f70d57b02790c13a25fad8fd2','hex')
) = 'stored', 'authenticated callback evidence is durably ciphertext-only');

SELECT pg_temp.assert_true(messaging.store_provider_ingest_blob_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000030', 'carrier-a', 'callback-event-a',
    'vault://providers/carrier-a', decode(repeat('03',12),'hex'),
    convert_to(repeat('encrypted-callback-a',2),'UTF8'),
    decode('f4ae909808ad03549a8fca7c57badc5a13fb541f70d57b02790c13a25fad8fd2','hex')
) = 'replay', 'exact callback ciphertext replay is idempotent');

SELECT pg_temp.assert_sqlstate($sql$SELECT messaging.store_provider_ingest_blob_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000031', 'carrier-a', 'callback-event-a',
    'vault://providers/carrier-a', decode(repeat('04',12),'hex'),
    convert_to(repeat('changed-callback-a',2),'UTF8'),
    decode('f455430e6174c0b9816eebcbd80c8b2739bd497f519100c6c9da0d5d89df25c7','hex'))$sql$,
    '23514', 'provider event identity cannot be replayed with different encrypted evidence');

SELECT pg_temp.assert_true(NOT EXISTS (
    SELECT 1
      FROM messaging.lookup_provider_ingest_blob_observation_v1(
        '40000000-0000-4000-8000-00000000000a',
        'a4800000-0000-4000-8000-000000000033',
        'carrier-a', 'callback-event-observed'
      )
), 'observation lookup returns no row before the exact blob identity is stored');

SELECT pg_catalog.set_config(
    'test.provider_ingest_observed_at', observation.observed_at::text, true
)
  FROM messaging.store_provider_ingest_blob_v2(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000033', 'carrier-a', 'callback-event-observed',
    'vault://providers/carrier-a', decode(repeat('03',12),'hex'),
    convert_to(repeat('encrypted-callback-a',2),'UTF8'),
    decode('f4ae909808ad03549a8fca7c57badc5a13fb541f70d57b02790c13a25fad8fd2','hex')
) AS observation
 WHERE observation.decision = 'stored';

SELECT pg_temp.assert_true((
    SELECT observation.decision = 'replay'
       AND observation.observed_at = pg_catalog.current_setting(
            'test.provider_ingest_observed_at'
       )::timestamptz
      FROM messaging.lookup_provider_ingest_blob_observation_v1(
        '40000000-0000-4000-8000-00000000000a',
        'a4800000-0000-4000-8000-000000000033',
        'carrier-a', 'callback-event-observed'
      ) AS observation
), 'lookup returns the original durable observation without encrypted material');

SELECT pg_temp.assert_true(NOT EXISTS (
    SELECT 1
      FROM messaging.lookup_provider_ingest_blob_observation_v1(
        '40000000-0000-4000-8000-00000000000a',
        'a4800000-0000-4000-8000-000000000034',
        'carrier-a', 'callback-event-observed'
      )
), 'lookup requires the exact blob id as well as provider event identity');

SELECT pg_temp.assert_true((
    SELECT observation.decision = 'replay'
       AND observation.observed_at = pg_catalog.current_setting(
            'test.provider_ingest_observed_at'
       )::timestamptz
      FROM messaging.store_provider_ingest_blob_v2(
        '40000000-0000-4000-8000-00000000000a',
        'a4800000-0000-4000-8000-000000000033', 'carrier-a', 'callback-event-observed',
        'vault://providers/carrier-a', decode(repeat('03',12),'hex'),
        convert_to(repeat('encrypted-callback-a',2),'UTF8'),
        decode('f4ae909808ad03549a8fca7c57badc5a13fb541f70d57b02790c13a25fad8fd2','hex')
      ) AS observation
), 'exact v2 replay returns the original durable observation timestamp');

SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM messaging.store_provider_ingest_blob_v2(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000034', 'carrier-a', 'callback-event-observed',
    'vault://providers/carrier-a', decode(repeat('04',12),'hex'),
    convert_to(repeat('changed-callback-a',2),'UTF8'),
    decode('f455430e6174c0b9816eebcbd80c8b2739bd497f519100c6c9da0d5d89df25c7','hex'))$sql$,
    '23514', 'v2 provider event replay rejects changed encrypted material');

SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM messaging.store_provider_ingest_blob_v2(
    '40000000-0000-4000-8000-00000000000b',
    'a4800000-0000-4000-8000-000000000035', 'carrier-a', 'callback-event-cross-tenant',
    'vault://providers/carrier-a', decode(repeat('04',12),'hex'),
    convert_to(repeat('changed-callback-a',2),'UTF8'),
    decode('f455430e6174c0b9816eebcbd80c8b2739bd497f519100c6c9da0d5d89df25c7','hex'))$sql$,
    '42501', 'v2 tenant cannot be selected through an RPC argument');

SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM
    messaging.lookup_provider_ingest_blob_observation_v1(
      '40000000-0000-4000-8000-00000000000b',
      'a4800000-0000-4000-8000-000000000033',
      'carrier-a', 'callback-event-observed'
    )$sql$, '42501', 'lookup tenant cannot be selected through an RPC argument');

SELECT set_config('app.actor_id', '', true);
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM
    messaging.lookup_provider_ingest_blob_observation_v1(
      '40000000-0000-4000-8000-00000000000a',
      'a4800000-0000-4000-8000-000000000033',
      'carrier-a', 'callback-event-observed'
    )$sql$, '42501', 'lookup requires trusted actor context');

SELECT pg_temp.assert_sqlstate($sql$SELECT messaging.store_provider_ingest_blob_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a4800000-0000-4000-8000-000000000032', 'carrier-a', 'callback-event-no-actor',
    'vault://providers/carrier-a', decode(repeat('05',12),'hex'),
    convert_to(repeat('encrypted-callback-b',2),'UTF8'),
    decode('7fec43140f8d96abf919722b7ea8b7273eb0c88241ceb38a8d40562fea65e49d','hex'))$sql$,
    '42501', 'callback persistence requires trusted actor context');
RESET ROLE;

SELECT set_config('app.actor_id', '95000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000b', true);
SELECT set_config('app.request_id', 'a4800000-0000-4000-8000-000000000002', true);
SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_true((
    SELECT observation.decision = 'stored' AND observation.observed_at IS NOT NULL
      FROM messaging.store_provider_ingest_blob_v2(
        '40000000-0000-4000-8000-00000000000b',
        'a4800000-0000-4000-8000-000000000040', 'carrier-a', 'callback-event-observed',
        'vault://providers/carrier-a', decode(repeat('06',12),'hex'),
        convert_to(repeat('tenant-b-ciphertext',2),'UTF8'),
        decode('09c7e26f17f129287e4c9e3345840c30a86a9cb74c8d7f895d1e494f8ea40027','hex')
      ) AS observation
), 'same v2 provider event key remains isolated between tenants');
SELECT pg_temp.assert_true((
    SELECT observation.decision = 'replay' AND observation.observed_at IS NOT NULL
      FROM messaging.lookup_provider_ingest_blob_observation_v1(
        '40000000-0000-4000-8000-00000000000b',
        'a4800000-0000-4000-8000-000000000040',
        'carrier-a', 'callback-event-observed'
      ) AS observation
), 'tenant-B lookup resolves only its exact durable observation');

SELECT pg_temp.assert_true(NOT EXISTS (
    SELECT 1
      FROM messaging.lookup_provider_ingest_blob_observation_v1(
        '40000000-0000-4000-8000-00000000000b',
        'a4800000-0000-4000-8000-000000000033',
        'carrier-a', 'callback-event-observed'
      )
), 'tenant-B lookup cannot resolve tenant-A blob identity');

RESET ROLE;

SET LOCAL ROLE owner_messaging;
SELECT pg_temp.assert_true(
    (SELECT count(*) = 1 FROM messaging.provider_ingest_blobs)
    AND (SELECT count(*) = 0 FROM messaging.provider_payload_material)
    AND (SELECT count(*) = 0 FROM messaging.provider_submit_parts),
    'FORCE RLS exposes only the current tenant even to the table owner');
SELECT pg_temp.assert_sqlstate($sql$UPDATE messaging.provider_ingest_blobs
    SET ciphertext = convert_to('mutated-ciphertext-forbidden','UTF8')
  WHERE id = 'a4800000-0000-4000-8000-000000000040'$sql$,
    '55000', 'provider evidence is append-only');
RESET ROLE;

SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SET LOCAL ROLE owner_messaging;
SELECT pg_temp.assert_true(
    (SELECT count(*) = 2 FROM messaging.provider_ingest_blobs)
    AND (SELECT count(*) = 1 FROM messaging.provider_payload_material)
    AND (SELECT count(*) = 2 FROM messaging.provider_submit_parts),
    'switching trusted context reveals exactly the other tenant and no cross-tenant row');
SELECT pg_temp.assert_sqlstate($sql$DELETE FROM messaging.provider_payload_material
  WHERE message_id = 'a4800000-0000-4000-8000-000000000010'$sql$,
    '55000', 'provider payload material is append-only');
RESET ROLE;

ROLLBACK;
