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

CREATE FUNCTION pg_temp.assert_sqlstate(statement text, expected_state text, description text)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE actual_state text;
BEGIN
    BEGIN
        EXECUTE statement;
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS actual_state = RETURNED_SQLSTATE;
    END;
    IF actual_state IS DISTINCT FROM expected_state THEN
        RAISE EXCEPTION 'assertion failed: % (expected %, got %)',
            description, expected_state, coalesce(actual_state, 'no error');
    END IF;
END;
$$;

DO $grant_temp$
DECLARE temp_schema text;
BEGIN
    SELECT nspname INTO STRICT temp_schema FROM pg_namespace WHERE oid = pg_my_temp_schema();
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO svc_ingest', temp_schema);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO svc_ingest', temp_schema);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO svc_ingest', temp_schema);
END;
$grant_temp$;

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.request_id', 'a2950000-0000-4000-8000-000000000001', true);
SET LOCAL ROLE svc_ingest;

INSERT INTO messaging.messages (
    deployment_id, tenant_id, id, destination_token,
    encrypted_destination_ref, encrypted_body_ref, message_class,
    state, request_hash
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a2950000-0000-4000-8000-000000000010',
    pg_catalog.decode('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'hex'),
    'enc://' || pg_catalog.repeat('x', 506),
    'vault://phase3/body/max-bound', 'commercial', 'ACCEPTED',
    pg_catalog.decode('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'hex')
);

SELECT pg_temp.assert_true(
    (SELECT octet_length(encrypted_destination_ref) = 512
       FROM messaging.messages
      WHERE id = 'a2950000-0000-4000-8000-000000000010'),
    'opaque encrypted references at the explicit 512-octet bound are accepted'
);

SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO messaging.messages (
        deployment_id, tenant_id, id, destination_token,
        encrypted_destination_ref, encrypted_body_ref, message_class,
        state, request_hash
      ) VALUES (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a2950000-0000-4000-8000-000000000011',
        pg_catalog.decode('cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc', 'hex'),
        'enc://' || pg_catalog.repeat('x', 507),
        'vault://phase3/body/over-bound', 'commercial', 'ACCEPTED',
        pg_catalog.decode('dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd', 'hex')
      )$$,
    '23514',
    'opaque encrypted references over 512 octets fail closed'
);

SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO messaging.messages (
        deployment_id, tenant_id, id, destination_token,
        encrypted_destination_ref, encrypted_body_ref, message_class,
        state, request_hash
      ) VALUES (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a2950000-0000-4000-8000-000000000012',
        pg_catalog.decode('eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee', 'hex'),
        'https://not-an-opaque-reference',
        'vault://phase3/body/wrong-scheme', 'commercial', 'ACCEPTED',
        pg_catalog.decode('ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', 'hex')
      )$$,
    '23514',
    'only the reviewed encrypted reference schemes and character set are accepted'
);

RESET ROLE;
ROLLBACK;
