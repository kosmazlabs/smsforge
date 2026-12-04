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
    FOREACH role_name IN ARRAY ARRAY['svc_ingest','svc_compliance','svc_billing','svc_routing','svc_dlr'] LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', temp_schema, role_name);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO %I', temp_schema, role_name);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO %I', temp_schema, role_name);
    END LOOP;
END;
$grant_temp$;

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.request_id', 'a2800000-0000-4000-8000-000000000001', true);

SET LOCAL ROLE svc_ingest;
INSERT INTO messaging.messages (
    deployment_id, tenant_id, id, destination_token,
    encrypted_destination_ref, encrypted_body_ref, message_class,
    state, request_hash, duplicate_policy
) VALUES
    (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a2800000-0000-4000-8000-000000000010',
        pg_catalog.decode('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'hex'),
        'enc://phase3/destination/unknown', 'enc://phase3/body/unknown',
        'commercial', 'ACCEPTED',
        pg_catalog.decode('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'hex'),
        'prefer_no_duplicate'
    ),
    (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a2800000-0000-4000-8000-000000000020',
        pg_catalog.decode('cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc', 'hex'),
        'enc://phase3/destination/accepted', 'enc://phase3/body/accepted',
        'otp', 'ACCEPTED',
        pg_catalog.decode('dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd', 'hex'),
        'prefer_no_duplicate'
    );
RESET ROLE;

-- Both messages traverse the reviewed application state machine; no worker has
-- direct UPDATE grants on message state.
SET LOCAL ROLE svc_compliance;
SELECT pg_temp.assert_true(messaging.transition_message(
    '40000000-0000-4000-8000-00000000000a', 'a2800000-0000-4000-8000-000000000010',
    'ACCEPTED', 'VALIDATED', NULL, 'a2800000-0000-4000-8000-000000000101', NULL,
    '{}'::jsonb, NULL, NULL, NULL), 'unknown-path message validates');
SELECT pg_temp.assert_true(messaging.transition_message(
    '40000000-0000-4000-8000-00000000000a', 'a2800000-0000-4000-8000-000000000010',
    'VALIDATED', 'CLEARED', NULL, 'a2800000-0000-4000-8000-000000000102', NULL,
    '{}'::jsonb, NULL, NULL, NULL), 'unknown-path message clears compliance');
SELECT pg_temp.assert_true(messaging.transition_message(
    '40000000-0000-4000-8000-00000000000a', 'a2800000-0000-4000-8000-000000000020',
    'ACCEPTED', 'VALIDATED', NULL, 'a2800000-0000-4000-8000-000000000103', NULL,
    '{}'::jsonb, NULL, NULL, NULL), 'accepted-path message validates');
SELECT pg_temp.assert_true(messaging.transition_message(
    '40000000-0000-4000-8000-00000000000a', 'a2800000-0000-4000-8000-000000000020',
    'VALIDATED', 'CLEARED', NULL, 'a2800000-0000-4000-8000-000000000104', NULL,
    '{}'::jsonb, NULL, NULL, NULL), 'accepted-path message clears compliance');
RESET ROLE;

SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_true(messaging.transition_message(
    '40000000-0000-4000-8000-00000000000a', 'a2800000-0000-4000-8000-000000000010',
    'CLEARED', 'QUOTED', NULL, 'a2800000-0000-4000-8000-000000000105', NULL,
    '{}'::jsonb, NULL, NULL, NULL), 'unknown-path message receives a route and quote');
SELECT pg_temp.assert_true(messaging.transition_message(
    '40000000-0000-4000-8000-00000000000a', 'a2800000-0000-4000-8000-000000000020',
    'CLEARED', 'QUOTED', NULL, 'a2800000-0000-4000-8000-000000000106', NULL,
    '{}'::jsonb, NULL, NULL, NULL), 'accepted-path message receives a route and quote');
RESET ROLE;

SET LOCAL ROLE svc_billing;
SELECT pg_temp.assert_true(messaging.transition_message(
    '40000000-0000-4000-8000-00000000000a', 'a2800000-0000-4000-8000-000000000010',
    'QUOTED', 'FUNDED', NULL, 'a2800000-0000-4000-8000-000000000107', NULL,
    '{}'::jsonb, NULL, NULL, NULL), 'unknown-path message is funded through billing port');
SELECT pg_temp.assert_true(messaging.transition_message(
    '40000000-0000-4000-8000-00000000000a', 'a2800000-0000-4000-8000-000000000020',
    'QUOTED', 'FUNDED', NULL, 'a2800000-0000-4000-8000-000000000108', NULL,
    '{}'::jsonb, NULL, NULL, NULL), 'accepted-path message is funded through billing port');
RESET ROLE;

SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_sqlstate(
    $missing_epoch$SELECT messaging.transition_message(
        '40000000-0000-4000-8000-00000000000a', 'a2800000-0000-4000-8000-000000000010',
        'FUNDED', 'DISPATCH_READY', NULL, 'a2800000-0000-4000-8000-000000000109', NULL,
        '{}'::jsonb, 'a2800000-0000-4000-8000-000000000301', 'messages.dispatch.v1',
        pg_catalog.convert_to('{"deployment_epoch":7}', 'UTF8')
    )$missing_epoch$,
    '22023', 'dispatch rejects missing deployment epoch'
);
SELECT pg_temp.assert_sqlstate(
    $zero_epoch$SELECT messaging.transition_message(
        '40000000-0000-4000-8000-00000000000a', 'a2800000-0000-4000-8000-000000000010',
        'FUNDED', 'DISPATCH_READY', NULL, 'a2800000-0000-4000-8000-000000000109', NULL,
        pg_catalog.jsonb_build_object('deployment_epoch', 0),
        'a2800000-0000-4000-8000-000000000301', 'messages.dispatch.v1',
        pg_catalog.convert_to('{"deployment_epoch":0}', 'UTF8')
    )$zero_epoch$,
    '22023', 'dispatch rejects zero deployment epoch'
);
SELECT pg_temp.assert_sqlstate(
    $fraction_epoch$SELECT messaging.transition_message(
        '40000000-0000-4000-8000-00000000000a', 'a2800000-0000-4000-8000-000000000010',
        'FUNDED', 'DISPATCH_READY', NULL, 'a2800000-0000-4000-8000-000000000109', NULL,
        pg_catalog.jsonb_build_object('deployment_epoch', 1.5),
        'a2800000-0000-4000-8000-000000000301', 'messages.dispatch.v1',
        pg_catalog.convert_to('{"deployment_epoch":1.5}', 'UTF8')
    )$fraction_epoch$,
    '22023', 'dispatch rejects fractional deployment epoch'
);
SELECT pg_temp.assert_sqlstate(
    $overflow_epoch$SELECT messaging.transition_message(
        '40000000-0000-4000-8000-00000000000a', 'a2800000-0000-4000-8000-000000000010',
        'FUNDED', 'DISPATCH_READY', NULL, 'a2800000-0000-4000-8000-000000000109', NULL,
        pg_catalog.jsonb_build_object('deployment_epoch', 9223372036854775808::numeric),
        'a2800000-0000-4000-8000-000000000301', 'messages.dispatch.v1',
        pg_catalog.convert_to('{"deployment_epoch":9223372036854775808}', 'UTF8')
    )$overflow_epoch$,
    '22023', 'dispatch rejects deployment epoch above bigint range'
);
SELECT pg_temp.assert_sqlstate(
    $missing_outbox$SELECT messaging.transition_message(
        '40000000-0000-4000-8000-00000000000a', 'a2800000-0000-4000-8000-000000000010',
        'FUNDED', 'DISPATCH_READY', NULL, 'a2800000-0000-4000-8000-000000000109', NULL,
        pg_catalog.jsonb_build_object(
            'deployment_epoch', 7, 'route_id', 'route-primary', 'provider_id', 'provider-a'
        ), NULL, NULL, NULL
    )$missing_outbox$,
    '22023', 'dispatch rejects a missing atomic outbox event'
);
SELECT pg_temp.assert_sqlstate(
    $wrong_topic$SELECT messaging.transition_message(
        '40000000-0000-4000-8000-00000000000a', 'a2800000-0000-4000-8000-000000000010',
        'FUNDED', 'DISPATCH_READY', NULL, 'a2800000-0000-4000-8000-000000000109', NULL,
        pg_catalog.jsonb_build_object(
            'deployment_epoch', 7, 'route_id', 'route-primary', 'provider_id', 'provider-a'
        ),
        'a2800000-0000-4000-8000-000000000301', 'messages.priority.otp.v1',
        pg_catalog.convert_to('{"deployment_epoch":7}', 'UTF8')
    )$wrong_topic$,
    '22023', 'non-OTP dispatch rejects the reserved OTP topic'
);
SELECT pg_temp.assert_sqlstate(
    $missing_route$SELECT messaging.transition_message(
        '40000000-0000-4000-8000-00000000000a', 'a2800000-0000-4000-8000-000000000010',
        'FUNDED', 'DISPATCH_READY', NULL, 'a2800000-0000-4000-8000-000000000109', NULL,
        pg_catalog.jsonb_build_object('deployment_epoch', 7, 'provider_id', 'provider-a'),
        'a2800000-0000-4000-8000-000000000301', 'messages.dispatch.v1',
        pg_catalog.convert_to('{"deployment_epoch":7}', 'UTF8')
    )$missing_route$,
    '22023', 'dispatch rejects missing authoritative route metadata'
);
SELECT pg_temp.assert_sqlstate(
    $invalid_provider$SELECT messaging.transition_message(
        '40000000-0000-4000-8000-00000000000a', 'a2800000-0000-4000-8000-000000000010',
        'FUNDED', 'DISPATCH_READY', NULL, 'a2800000-0000-4000-8000-000000000109', NULL,
        pg_catalog.jsonb_build_object(
            'deployment_epoch', 7, 'route_id', 'route-primary', 'provider_id', '../provider'
        ),
        'a2800000-0000-4000-8000-000000000301', 'messages.dispatch.v1',
        pg_catalog.convert_to('{"deployment_epoch":7}', 'UTF8')
    )$invalid_provider$,
    '22023', 'dispatch rejects malformed authoritative provider metadata'
);
SELECT pg_temp.assert_true(messaging.transition_message(
    '40000000-0000-4000-8000-00000000000a', 'a2800000-0000-4000-8000-000000000010',
    'FUNDED', 'DISPATCH_READY', NULL, 'a2800000-0000-4000-8000-000000000109', NULL,
    pg_catalog.jsonb_build_object(
        'deployment_epoch', 7, 'route_id', 'route-primary', 'provider_id', 'provider-a'
    ),
    'a2800000-0000-4000-8000-000000000301', 'messages.dispatch.v1',
    pg_catalog.convert_to('{"deployment_epoch":7}', 'UTF8')
), 'unknown-path message becomes dispatch ready with an atomic fenced event');
SELECT pg_temp.assert_sqlstate(
    $otp_normal_topic$SELECT messaging.transition_message(
        '40000000-0000-4000-8000-00000000000a', 'a2800000-0000-4000-8000-000000000020',
        'FUNDED', 'DISPATCH_READY', NULL, 'a2800000-0000-4000-8000-000000000110', NULL,
        pg_catalog.jsonb_build_object(
            'deployment_epoch', 7, 'route_id', 'route-primary', 'provider_id', 'provider-a'
        ),
        'a2800000-0000-4000-8000-000000000302', 'messages.dispatch.v1',
        pg_catalog.convert_to('{"deployment_epoch":7}', 'UTF8')
    )$otp_normal_topic$,
    '22023', 'OTP dispatch rejects the non-priority topic'
);
SELECT pg_temp.assert_true(messaging.transition_message(
    '40000000-0000-4000-8000-00000000000a', 'a2800000-0000-4000-8000-000000000020',
    'FUNDED', 'DISPATCH_READY', NULL, 'a2800000-0000-4000-8000-000000000110', NULL,
    pg_catalog.jsonb_build_object(
        'deployment_epoch', 7, 'route_id', 'route-primary', 'provider_id', 'provider-a'
    ),
    'a2800000-0000-4000-8000-000000000302', 'messages.priority.otp.v1',
    pg_catalog.convert_to('{"deployment_epoch":7}', 'UTF8')
), 'accepted-path message becomes dispatch ready with an atomic fenced event');

SELECT pg_temp.assert_true(
    (SELECT deployment_epoch = 7 AND route_id = 'route-primary' AND provider_id = 'provider-a'
       FROM messaging.messages
      WHERE id = 'a2800000-0000-4000-8000-000000000010'),
    'dispatch epoch, route and provider are atomically persisted before external I/O'
);

SELECT pg_temp.assert_true((SELECT decision = 'conflict'
  FROM messaging.claim_dispatch_attempt_v2(
    '40000000-0000-4000-8000-00000000000a',
    'a2800000-0000-4000-8000-000000000199',
    'a2800000-0000-4000-8000-000000000099',
    'a2800000-0000-4000-8000-000000000010', 1,
    'route-attacker', 'provider-a', 'commercial', 'prefer_no_duplicate',
    pg_catalog.decode(repeat('bb', 32), 'hex'), 7
)), 'submit cannot replace the route selected by the dispatch transaction');

SELECT pg_temp.assert_true((SELECT decision = 'claimed'
  FROM messaging.claim_dispatch_attempt_v2(
    '40000000-0000-4000-8000-00000000000a',
    'a2800000-0000-4000-8000-000000000111',
    'a2800000-0000-4000-8000-000000000011',
    'a2800000-0000-4000-8000-000000000010', 1,
    'route-primary', 'provider-a', 'commercial', 'prefer_no_duplicate',
    pg_catalog.decode(repeat('bb', 32), 'hex'), 7
)), 'T37 submit attempt is persisted before the external provider call');

SELECT pg_temp.assert_true(
    (SELECT deployment_epoch = 7
       FROM messaging.submit_attempts
      WHERE id = 'a2800000-0000-4000-8000-000000000011'),
    'T37 submit attempt copies the persisted deployment epoch before provider I/O'
);

SELECT pg_temp.assert_true(
    messaging.record_submit_outcome(
        '40000000-0000-4000-8000-00000000000a',
        'a2800000-0000-4000-8000-000000000011', 'unknown',
        NULL, NULL, 'PROVIDER_TIMEOUT', statement_timestamp(), NULL,
        statement_timestamp() + interval '30 seconds',
        'a2800000-0000-4000-8000-000000000012',
        'a2800000-0000-4000-8000-000000000112'
    ) = 'AMBIGUOUS',
    'T38 timeout/unknown becomes ambiguous instead of an automatic duplicate submit'
);

SELECT pg_temp.assert_true(
    (SELECT state = 'SUBMITTING' FROM messaging.messages
      WHERE id = 'a2800000-0000-4000-8000-000000000010')
    AND (SELECT state = 'AMBIGUOUS' AND NOT in_flight FROM messaging.submit_attempts
      WHERE id = 'a2800000-0000-4000-8000-000000000011')
    AND (SELECT state = 'open' AND check_count = 0 FROM messaging.reconciliation_cases
      WHERE id = 'a2800000-0000-4000-8000-000000000012')
    AND NOT EXISTS (
        SELECT 1 FROM messaging.submit_attempts
         WHERE message_id = 'a2800000-0000-4000-8000-000000000010' AND attempt_number > 1
    ),
    'T38 submit_unknown is durable and fail-closed pending explicit reconciliation'
);

SELECT pg_temp.assert_true((SELECT decision = 'claimed'
  FROM messaging.claim_dispatch_attempt_v2(
    '40000000-0000-4000-8000-00000000000a',
    'a2800000-0000-4000-8000-000000000113',
    'a2800000-0000-4000-8000-000000000021',
    'a2800000-0000-4000-8000-000000000020', 1,
    'route-primary', 'provider-a', 'otp', 'prefer_no_duplicate',
    pg_catalog.decode(repeat('dd', 32), 'hex'), 7
)), 'accepted submit attempt is persisted first');

SELECT pg_temp.assert_true(
    messaging.record_submit_outcome(
        '40000000-0000-4000-8000-00000000000a',
        'a2800000-0000-4000-8000-000000000021', 'accepted',
        '0x2a', '42', NULL, statement_timestamp(), NULL, NULL, NULL,
        'a2800000-0000-4000-8000-000000000114'
    ) = 'ACCEPTED',
    'T39 raw hexadecimal provider ID is stored beside its canonical decimal key'
);

SELECT pg_temp.assert_true(
    (SELECT raw_id = '0x2a' AND normalized_id = '42'
       FROM messaging.provider_message_ids
      WHERE provider_id = 'provider-a' AND normalized_id = '42'),
    'T39 provider ID binding is normalized once for later DLR correlation'
);

SELECT pg_temp.assert_sqlstate(
    $$SELECT messaging.transition_message(
        '40000000-0000-4000-8000-00000000000a',
        'a2800000-0000-4000-8000-000000000020',
        'ACCEPTED_BY_PROVIDER', 'VALIDATED', NULL,
        'a2800000-0000-4000-8000-000000000115', NULL, '{}'::jsonb,
        NULL, NULL, NULL
    )$$,
    '23514',
    'T40 an invalid backward state transition is rejected'
);
RESET ROLE;

SET LOCAL ROLE svc_dlr;
SELECT pg_temp.assert_true(messaging.record_delivery(
    '40000000-0000-4000-8000-00000000000a',
    'a2800000-0000-4000-8000-000000000201', 'provider-a', '42', '42',
    'DELIVERED', statement_timestamp() - interval '1 second', statement_timestamp(),
    'evidence://phase3/dlr/first', 'a2800000-0000-4000-8000-000000000202',
    pg_catalog.convert_to('{"status":"DELIVERED"}', 'UTF8')
), 'T40 first terminal DLR is durably applied');

SELECT pg_temp.assert_true(NOT messaging.record_delivery(
    '40000000-0000-4000-8000-00000000000a',
    'a2800000-0000-4000-8000-000000000201', 'provider-a', '42', '42',
    'DELIVERED', statement_timestamp() - interval '1 second', statement_timestamp(),
    'evidence://phase3/dlr/duplicate', 'a2800000-0000-4000-8000-000000000203',
    pg_catalog.convert_to('{"status":"DELIVERED"}', 'UTF8')
), 'T41 exact duplicate DLR is absorbed without duplicate effects');

SELECT pg_temp.assert_true(NOT messaging.record_delivery(
    '40000000-0000-4000-8000-00000000000a',
    'a2800000-0000-4000-8000-000000000204', 'provider-a', '0x2a', '42',
    'UNDELIVERED', statement_timestamp(), statement_timestamp(),
    'evidence://phase3/dlr/late', 'a2800000-0000-4000-8000-000000000205',
    pg_catalog.convert_to('{"status":"UNDELIVERED"}', 'UTF8')
), 'T42 a later conflicting terminal DLR cannot reverse the first terminal state');

SELECT pg_temp.assert_true(
    (SELECT state = 'DELIVERED' FROM messaging.messages
      WHERE id = 'a2800000-0000-4000-8000-000000000020')
    AND (SELECT count(*) = 2 FROM messaging.delivery_receipts
      WHERE message_id = 'a2800000-0000-4000-8000-000000000020')
    AND (SELECT count(*) = 1 FROM messaging.delivery_receipts
      WHERE message_id = 'a2800000-0000-4000-8000-000000000020' AND applied)
    AND (SELECT count(*) = 1 FROM messaging.message_status_history
      WHERE message_id = 'a2800000-0000-4000-8000-000000000020' AND to_state = 'DELIVERED'),
    'T40–T42 terminal state, history and delivery effects are monotonic and exactly once'
);

RESET ROLE;
SELECT pg_temp.assert_true(
    (SELECT count(*) = 1 FROM messaging.outbox
      WHERE aggregate_id = 'a2800000-0000-4000-8000-000000000020'
        AND topic = 'deliveries.received.v1'),
    'T40–T42 terminal DLR emits exactly one durable outbox effect'
);
SET LOCAL ROLE svc_dlr;
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000b', true);
SELECT pg_temp.assert_sqlstate(
    $$SELECT messaging.record_delivery(
        '40000000-0000-4000-8000-00000000000a',
        'a2800000-0000-4000-8000-000000000206', 'provider-a', '42', '42',
        'DELIVERED', statement_timestamp(), statement_timestamp(),
        'evidence://phase3/dlr/spoof', 'a2800000-0000-4000-8000-000000000207',
        pg_catalog.convert_to('{}', 'UTF8')
    )$$,
    '42501',
    'T23 DLR tenant parameter cannot override transaction-local tenant context'
);
RESET ROLE;

ROLLBACK;
