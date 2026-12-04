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
DECLARE temp_schema text; role_name text;
BEGIN
    SELECT nspname INTO STRICT temp_schema FROM pg_namespace WHERE oid = pg_my_temp_schema();
    FOREACH role_name IN ARRAY ARRAY['svc_compliance','svc_routing','svc_dlr'] LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', temp_schema, role_name);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO %I', temp_schema, role_name);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO %I', temp_schema, role_name);
    END LOOP;
END;
$grant_temp$;

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.request_id', 'a2900000-0000-4000-8000-000000000001', true);

SET LOCAL ROLE svc_compliance;
SELECT pg_temp.assert_true(messaging.claim_inbox(
    '40000000-0000-4000-8000-00000000000a', 'consent.worker',
    'a2900000-0000-4000-8000-000000000010', 'message.accepted', 1,
    'a2900000-0000-4000-8000-000000000011',
    pg_catalog.decode('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'hex')
), 'T25 first consumer event is claimed durably');

SELECT pg_temp.assert_true(NOT messaging.claim_inbox(
    '40000000-0000-4000-8000-00000000000a', 'consent.worker',
    'a2900000-0000-4000-8000-000000000010', 'message.accepted', 1,
    'a2900000-0000-4000-8000-000000000011',
    pg_catalog.decode('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'hex')
), 'T25 exact event replay is absorbed');

SELECT pg_temp.assert_sqlstate(
    $$SELECT messaging.claim_inbox(
        '40000000-0000-4000-8000-00000000000a', 'consent.worker',
        'a2900000-0000-4000-8000-000000000010', 'message.accepted', 1,
        'a2900000-0000-4000-8000-000000000011',
        pg_catalog.decode('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'hex')
    )$$,
    '23514',
    'T26 an event ID replayed with different content fails closed'
);

SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000b', true);
SELECT pg_temp.assert_sqlstate(
    $$SELECT messaging.claim_inbox(
        '40000000-0000-4000-8000-00000000000a', 'consent.worker',
        'a2900000-0000-4000-8000-000000000012', 'message.accepted', 1,
        'a2900000-0000-4000-8000-000000000013',
        pg_catalog.decode('cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc', 'hex')
    )$$,
    '22023',
    'T23 inbox tenant argument cannot spoof transaction context'
);
RESET ROLE;

SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_true(messaging.claim_webhook_replay(
    '40000000-0000-4000-8000-00000000000a',
    'a2900000-0000-4000-8000-000000000020', 'provider-event-1',
    statement_timestamp() + interval '10 minutes'
), 'T44 a signed webhook event receives a bounded durable replay claim');

SELECT pg_temp.assert_true(NOT messaging.claim_webhook_replay(
    '40000000-0000-4000-8000-00000000000a',
    'a2900000-0000-4000-8000-000000000020', 'provider-event-1',
    statement_timestamp() + interval '10 minutes'
), 'T44 replay of the same endpoint/event pair is rejected');

SELECT pg_temp.assert_sqlstate(
    $$SELECT messaging.claim_webhook_replay(
        '40000000-0000-4000-8000-00000000000a',
        'a2900000-0000-4000-8000-000000000020', 'provider-event-2',
        statement_timestamp() + interval '16 minutes'
    )$$,
    '22023',
    'T45 webhook replay claims cannot exceed the 15 minute acceptance window'
);

INSERT INTO messaging.dead_letters (
    deployment_id, tenant_id, id, consumer, event_id, event_type,
    schema_version, failure_class, attempt_count, original_event,
    first_failed_at, last_failed_at
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a2900000-0000-4000-8000-000000000030', 'routing.worker',
    'a2900000-0000-4000-8000-000000000031', 'message.accepted', 2,
    'UNKNOWN_SCHEMA_MAJOR', 1,
    pg_catalog.convert_to('{"type":"message.accepted","schema_version":2}', 'UTF8'),
    statement_timestamp(), statement_timestamp()
);

SELECT pg_temp.assert_true(
    (SELECT event_type = 'message.accepted' AND schema_version = 2
            AND failure_class = 'UNKNOWN_SCHEMA_MAJOR'
            AND octet_length(original_event) > 0
       FROM messaging.dead_letters
      WHERE id = 'a2900000-0000-4000-8000-000000000030'),
    'T27 unknown major events are retained intact in DLQ instead of acknowledged/lost'
);

SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO messaging.dead_letters (
        deployment_id, tenant_id, id, consumer, event_type, schema_version,
        failure_class, original_event, first_failed_at, last_failed_at
      ) VALUES (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a2900000-0000-4000-8000-000000000032', 'routing.worker',
        'message.accepted', 2, 'UNKNOWN_SCHEMA_MAJOR',
        pg_catalog.convert_to(pg_catalog.repeat('x', 1048577), 'UTF8'),
        statement_timestamp(), statement_timestamp()
      )$$,
    '23514',
    'T33 DLQ payloads are bounded to one MiB'
);
RESET ROLE;

SET LOCAL ROLE svc_dlr;
SELECT pg_temp.assert_true(messaging.record_inbound(
    '40000000-0000-4000-8000-00000000000a',
    'a2900000-0000-4000-8000-000000000040', 'provider-a', 'mo-event-1',
    '12345', pg_catalog.decode('dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd', 'hex'),
    'enc://phase3/source/mo1', 'enc://phase3/body/mo1', 'ret',
    statement_timestamp(), 'a2900000-0000-4000-8000-000000000041',
    pg_catalog.convert_to('{"action":"ret"}', 'UTF8')
), 'T46 first inbound RET event is durably accepted');

SELECT pg_temp.assert_true(NOT messaging.record_inbound(
    '40000000-0000-4000-8000-00000000000a',
    'a2900000-0000-4000-8000-000000000042', 'provider-a', 'mo-event-1',
    '12345', pg_catalog.decode('dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd', 'hex'),
    'enc://phase3/source/mo1', 'enc://phase3/body/mo1', 'ret',
    statement_timestamp(), 'a2900000-0000-4000-8000-000000000043',
    pg_catalog.convert_to('{"action":"ret"}', 'UTF8')
), 'T46 duplicate provider inbound ID is absorbed');

SELECT pg_temp.assert_true(
    (SELECT count(*) = 1 FROM messaging.inbound_messages
      WHERE provider_id = 'provider-a' AND provider_inbound_id = 'mo-event-1'),
    'T46 inbound provider event is deduplicated durably'
);

RESET ROLE;
SELECT pg_temp.assert_true(
    (SELECT count(*) = 1 FROM messaging.outbox
      WHERE aggregate_type = 'inbound' AND topic = 'inbound.received.v1'
        AND aggregate_id = 'a2900000-0000-4000-8000-000000000040'),
    'T46 inbound dedupe emits exactly one durable event for compliance processing'
);

SET LOCAL ROLE svc_dlr;
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000b', true);
SELECT pg_temp.assert_sqlstate(
    $$SELECT messaging.record_inbound(
        '40000000-0000-4000-8000-00000000000a',
        'a2900000-0000-4000-8000-000000000044', 'provider-a', 'mo-event-2',
        '12345', pg_catalog.decode('eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee', 'hex'),
        'enc://phase3/source/spoof', 'enc://phase3/body/spoof', 'message',
        statement_timestamp(), 'a2900000-0000-4000-8000-000000000045',
        pg_catalog.convert_to('{}', 'UTF8')
    )$$,
    '42501',
    'T23 inbound tenant argument cannot spoof transaction context'
);
RESET ROLE;

ROLLBACK;
