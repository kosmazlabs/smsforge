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
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO svc_ingest, svc_routing, svc_control_api', temp_schema);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO svc_ingest, svc_routing', temp_schema);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO svc_ingest, svc_control_api', temp_schema);
END;
$grant_temp$;

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.request_id', 'a2700000-0000-4000-8000-000000000001', true);
SET LOCAL ROLE svc_ingest;

SELECT pg_temp.assert_true(
    (SELECT decision = 'new' AND response_code IS NULL AND response_body IS NULL
       FROM messaging.claim_idempotency(
           '40000000-0000-4000-8000-00000000000a', '/v1/messages',
           pg_catalog.decode('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'hex'),
           '50000000-0000-4000-8000-00000000000a',
           pg_catalog.decode('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'hex'),
           statement_timestamp() + interval '31 days'
       )),
    'T14 first tenant+endpoint+key hash claim is durable and new'
);

SELECT pg_temp.assert_true(
    (SELECT decision = 'pending'
       FROM messaging.claim_idempotency(
           '40000000-0000-4000-8000-00000000000a', '/v1/messages',
           pg_catalog.decode('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'hex'),
           '50000000-0000-4000-8000-00000000000a',
           pg_catalog.decode('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'hex'),
           statement_timestamp() + interval '31 days'
       )),
    'T14 concurrent-equivalent claim observes the pending durable owner'
);

SELECT pg_temp.assert_true(
    messaging.complete_idempotency(
        '40000000-0000-4000-8000-00000000000a', '/v1/messages',
        pg_catalog.decode('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'hex'),
        '50000000-0000-4000-8000-00000000000a',
        pg_catalog.decode('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'hex'),
        202, pg_catalog.convert_to('{"batch_id":"a2700000-0000-4000-8000-000000000010"}', 'UTF8'),
        'a2700000-0000-4000-8000-000000000010'
    ),
    'T15 first completion stores the canonical response exactly once'
);

SELECT pg_temp.assert_true(
    (SELECT decision = 'replay'
            AND response_code = 202
            AND response_body = pg_catalog.convert_to('{"batch_id":"a2700000-0000-4000-8000-000000000010"}', 'UTF8')
            AND resource_id = 'a2700000-0000-4000-8000-000000000010'
       FROM messaging.claim_idempotency(
           '40000000-0000-4000-8000-00000000000a', '/v1/messages',
           pg_catalog.decode('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'hex'),
           '50000000-0000-4000-8000-00000000000a',
           pg_catalog.decode('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'hex'),
           statement_timestamp() + interval '31 days'
       )),
    'T15 replay is byte-for-byte identical and returns the original resource'
);

SELECT pg_temp.assert_true(
    (SELECT decision = 'conflict'
       FROM messaging.claim_idempotency(
           '40000000-0000-4000-8000-00000000000a', '/v1/messages',
           pg_catalog.decode('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'hex'),
           '50000000-0000-4000-8000-00000000000a',
           pg_catalog.decode('cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc', 'hex'),
           statement_timestamp() + interval '31 days'
       )),
    'T16 same endpoint/key with a different request hash conflicts'
);

SELECT pg_temp.assert_true(
    (SELECT decision = 'conflict'
       FROM messaging.claim_idempotency(
           '40000000-0000-4000-8000-00000000000a', '/v1/messages',
           pg_catalog.decode('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'hex'),
           '50000000-0000-4000-8000-00000000000b',
           pg_catalog.decode('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'hex'),
           statement_timestamp() + interval '31 days'
       )),
    'T16 key ownership cannot be reassigned to another principal'
);

SELECT pg_temp.assert_true(
    (SELECT decision = 'new'
       FROM messaging.claim_idempotency(
           '40000000-0000-4000-8000-00000000000a', '/v1/messages/quote',
           pg_catalog.decode('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'hex'),
           '50000000-0000-4000-8000-00000000000a',
           pg_catalog.decode('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'hex'),
           statement_timestamp() + interval '31 days'
       )),
    'T14 idempotency keys are independently scoped by endpoint'
);

SELECT pg_temp.assert_sqlstate(
    $$UPDATE messaging.idempotency_records
         SET request_hash = pg_catalog.decode('dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd', 'hex')
       WHERE endpoint = '/v1/messages'$$,
    '42501',
    'T16 caller cannot mutate the immutable request hash through column grants'
);

INSERT INTO messaging.outbox (
    deployment_id, tenant_id, id, aggregate_type, aggregate_id,
    topic, partition_key, payload, deployment_epoch
) VALUES
    (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a2700000-0000-4000-8000-000000000020', 'message',
        'a2700000-0000-4000-8000-000000000021', 'messages.accepted.v1',
        '40000000-0000-4000-8000-00000000000a:a2700000-0000-4000-8000-000000000021',
        pg_catalog.convert_to('{"event":"accepted"}', 'UTF8'), NULL
    ),
    (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a2700000-0000-4000-8000-000000000022', 'message',
        'a2700000-0000-4000-8000-000000000023', 'messages.dispatch.v1',
        '40000000-0000-4000-8000-00000000000a:a2700000-0000-4000-8000-000000000023',
        pg_catalog.convert_to('{"event":"dispatch"}', 'UTF8'), 7
    );

RESET ROLE;
SELECT set_config('app.tenant_id', '', true);
SET LOCAL ROLE svc_routing;

CREATE TEMP TABLE claimed_outbox AS
SELECT * FROM messaging.claim_outbox('phase3-worker', 10, interval '30 seconds');

SELECT pg_temp.assert_true(
    (SELECT count(*) = 2 FROM claimed_outbox
      WHERE id IN (
        'a2700000-0000-4000-8000-000000000020',
        'a2700000-0000-4000-8000-000000000022'
      ))
    AND (SELECT bool_and(partition_key = tenant_id::text || ':' || aggregate_id::text) FROM claimed_outbox)
    AND (SELECT bool_and(octet_length(payload) <= 1048576) FROM claimed_outbox)
    AND (SELECT bool_and(
        (topic = 'messages.dispatch.v1' AND deployment_epoch = 7)
        OR (topic <> 'messages.dispatch.v1' AND deployment_epoch IS NULL)
    ) FROM claimed_outbox),
    'T21/T33 deployment relay leases bounded PII-free tenant:aggregate events'
);

SELECT pg_temp.assert_true(
    messaging.release_outbox('a2700000-0000-4000-8000-000000000020', 'phase3-worker'),
    'T22 cancellation releases an unpublished lease without losing the event'
);

SELECT pg_temp.assert_true(
    NOT messaging.mark_outbox_published('a2700000-0000-4000-8000-000000000020', 'wrong-worker'),
    'T22 a worker cannot acknowledge another worker lease'
);

SELECT pg_temp.assert_true(
    messaging.mark_outbox_published('a2700000-0000-4000-8000-000000000022', 'phase3-worker'),
    'T21 successful publication is acknowledged by the lease owner'
);

SELECT pg_temp.assert_true(
    (SELECT count(*) = 1 AND bool_and(id = 'a2700000-0000-4000-8000-000000000020'::uuid)
       FROM messaging.claim_outbox('phase3-worker-2', 10, interval '30 seconds')),
    'T22 a released event is immediately reclaimable'
);

SELECT pg_temp.assert_true(
    messaging.fail_outbox(
        'a2700000-0000-4000-8000-000000000020', 'phase3-worker-2',
        'BROKER_UNAVAILABLE', interval '1 second', 1,
        'a2700000-0000-4000-8000-000000000030'
    ) = 'dead_lettered',
    'T24 exhausted bounded retries atomically move the event to DLQ'
);

SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT pg_temp.assert_true(
    (SELECT count(*) = 1 FROM messaging.dead_letters
      WHERE id = 'a2700000-0000-4000-8000-000000000030'
        AND event_id = 'a2700000-0000-4000-8000-000000000020'
        AND failure_class = 'BROKER_UNAVAILABLE' AND attempt_count = 1)
    AND NOT EXISTS (
        SELECT 1 FROM messaging.claim_outbox('phase3-worker-3', 10, interval '30 seconds')
    ),
    'T24 DLQ retains the original event and terminal outbox rows are not reclaimed'
);

RESET ROLE;
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM messaging.claim_outbox('control', 1, interval '10 seconds')$$,
    '42501',
    'control API has no outbox relay capability'
);
RESET ROLE;

ROLLBACK;
