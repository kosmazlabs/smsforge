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
    FOREACH role_name IN ARRAY ARRAY['svc_routing','svc_ingest'] LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', temp_schema, role_name);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO %I', temp_schema, role_name);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO %I', temp_schema, role_name);
    END LOOP;
END;
$grant_temp$;

SELECT pg_temp.assert_true(
    has_function_privilege('svc_routing',
        'messaging.claim_dispatch_attempt_v2(uuid,uuid,uuid,uuid,integer,text,text,text,text,bytea,bigint)', 'EXECUTE')
    AND NOT has_function_privilege('svc_routing',
        'messaging.begin_submit_attempt(uuid,uuid,uuid,integer,text,text,bytea,text,uuid)', 'EXECUTE')
    AND NOT has_function_privilege('svc_ingest',
        'messaging.claim_dispatch_attempt_v2(uuid,uuid,uuid,uuid,integer,text,text,text,text,bytea,bigint)', 'EXECUTE')
    AND NOT has_function_privilege('service_role',
        'messaging.claim_dispatch_attempt_v2(uuid,uuid,uuid,uuid,integer,text,text,text,text,bytea,bigint)', 'EXECUTE')
    AND NOT has_table_privilege('svc_routing', 'messaging.submit_attempts', 'INSERT')
    AND NOT has_table_privilege('svc_routing', 'messaging.submit_attempts', 'UPDATE'),
    'dispatch replay repository exposes only the bounded svc_routing RPC'
);

SELECT pg_temp.assert_true(NOT EXISTS (
    SELECT 1
      FROM pg_proc AS procedure
      JOIN pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
      JOIN pg_roles AS owner_role ON owner_role.oid = procedure.proowner
     WHERE namespace.nspname = 'messaging'
       AND procedure.proname = 'claim_dispatch_attempt_v2'
       AND (
            NOT procedure.prosecdef
            OR owner_role.rolname <> 'owner_messaging'
            OR NOT EXISTS (
                SELECT 1 FROM unnest(procedure.proconfig) AS setting
                 WHERE setting LIKE 'search_path=%' AND setting NOT LIKE '%public%'
            )
       )
), 'dispatch claim uses the NOLOGIN owner and fixed empty search_path');

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.request_id', 'a3800000-0000-4000-8000-000000000001', true);

INSERT INTO messaging.messages (
    deployment_id, tenant_id, id, destination_token,
    encrypted_destination_ref, encrypted_body_ref, message_class,
    encoding, encoded_units, segments, state, state_version, deployment_epoch,
    duplicate_policy, request_hash, route_id, provider_id
) VALUES
    (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a3800000-0000-4000-8000-000000000010',
        pg_catalog.decode(repeat('10', 32), 'hex'),
        'enc://phase3/replay/destination-a', 'enc://phase3/replay/body-a',
        'commercial', 'gsm7', 10, 1, 'DISPATCH_READY', 0, 7,
        'prefer_no_duplicate', pg_catalog.decode(repeat('a1', 32), 'hex'),
        'route-primary', 'provider-a'
    ),
    (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a3800000-0000-4000-8000-000000000020',
        pg_catalog.decode(repeat('20', 32), 'hex'),
        'enc://phase3/replay/destination-b', 'enc://phase3/replay/body-b',
        'transactional', 'gsm7', 12, 1, 'DISPATCH_READY', 0, 8,
        'prefer_delivery', pg_catalog.decode(repeat('b2', 32), 'hex'),
        'route-secondary', 'provider-b'
    );

SET LOCAL ROLE svc_ingest;
SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM messaging.claim_dispatch_attempt_v2(
        '40000000-0000-4000-8000-00000000000a',
        'a3800000-0000-4000-8000-000000000101',
        'a3800000-0000-4000-8000-000000000011',
        'a3800000-0000-4000-8000-000000000010', 1,
        'route-primary', 'provider-a', 'commercial', 'prefer_no_duplicate',
        decode(repeat('a1',32),'hex'), 7)$$,
    '42501', 'non-routing worker cannot invoke the dispatch claim'
);
RESET ROLE;

SET LOCAL ROLE svc_routing;
SELECT set_config('app.actor_id', '', true);
SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM messaging.claim_dispatch_attempt_v2(
        '40000000-0000-4000-8000-00000000000a',
        'a3800000-0000-4000-8000-000000000101',
        'a3800000-0000-4000-8000-000000000011',
        'a3800000-0000-4000-8000-000000000010', 1,
        'route-primary', 'provider-a', 'commercial', 'prefer_no_duplicate',
        decode(repeat('a1',32),'hex'), 7)$$,
    '42501', 'dispatch claim requires a deployment-bound actor context'
);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.request_id', '', true);
SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM messaging.claim_dispatch_attempt_v2(
        '40000000-0000-4000-8000-00000000000a',
        'a3800000-0000-4000-8000-000000000101',
        'a3800000-0000-4000-8000-000000000011',
        'a3800000-0000-4000-8000-000000000010', 1,
        'route-primary', 'provider-a', 'commercial', 'prefer_no_duplicate',
        decode(repeat('a1',32),'hex'), 7)$$,
    '42501', 'dispatch claim requires a request context'
);
SELECT set_config('app.request_id', 'a3800000-0000-4000-8000-000000000001', true);

SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM messaging.claim_dispatch_attempt_v2(
        '40000000-0000-4000-8000-00000000000a',
        'a3800000-0000-4000-8000-000000000101',
        'a3800000-0000-4000-8000-000000000011',
        'a3800000-0000-4000-8000-000000000010', 1,
        'route-primary', 'provider-a', 'commercial', 'prefer_no_duplicate',
        decode(repeat('a1',32),'hex'), 0)$$,
    '22023', 'zero deployment epoch is rejected before a claim'
);

SELECT pg_temp.assert_true((SELECT
    decision = 'conflict' AND message_class IS NULL AND destination_token IS NULL
    AND dispatch_claim_hash IS NULL
  FROM messaging.claim_dispatch_attempt_v2(
    '40000000-0000-4000-8000-00000000000a',
    'a3800000-0000-4000-8000-000000000109',
    'a3800000-0000-4000-8000-000000000019',
    'a3800000-0000-4000-8000-000000000010', 1,
    'route-attacker', 'provider-a', 'commercial', 'prefer_no_duplicate',
    pg_catalog.decode(repeat('a1', 32), 'hex'), 7
)), 'conflict response is generic and never returns encrypted dispatch work');

SELECT pg_temp.assert_true((SELECT
    decision = 'claimed'
    AND message_class = 'commercial'
    AND octet_length(destination_token) = 32
    AND encrypted_destination_ref = 'enc://phase3/replay/destination-a'
    AND request_hash = pg_catalog.decode(repeat('a1', 32), 'hex')
    AND deployment_epoch = 7
    AND octet_length(dispatch_claim_hash) = 32
  FROM messaging.claim_dispatch_attempt_v2(
    '40000000-0000-4000-8000-00000000000a',
    'a3800000-0000-4000-8000-000000000101',
    'a3800000-0000-4000-8000-000000000011',
    'a3800000-0000-4000-8000-000000000010', 1,
    'route-primary', 'provider-a', 'commercial', 'prefer_no_duplicate',
    pg_catalog.decode(repeat('a1', 32), 'hex'), 7
)), 'first delivery atomically claims the broker-stable attempt before provider I/O');

SELECT pg_temp.assert_true(
    (SELECT state = 'SUBMITTING' AND in_flight
            AND dispatch_event_id = 'a3800000-0000-4000-8000-000000000101'
            AND pg_catalog.encode(dispatch_claim_hash, 'hex') =
                '5f36d5c7b38acbe482c2508f424aa5cac3d16b06cf447dd4a422c2542d207020'
       FROM messaging.submit_attempts
      WHERE id = 'a3800000-0000-4000-8000-000000000011')
    AND (SELECT state = 'SUBMITTING' FROM messaging.messages
      WHERE id = 'a3800000-0000-4000-8000-000000000010'),
    'event identity, claim hash, attempt and message are durable in one transaction'
);

SELECT pg_temp.assert_true((SELECT decision = 'in_flight_unknown'
  FROM messaging.claim_dispatch_attempt_v2(
    '40000000-0000-4000-8000-00000000000a',
    'a3800000-0000-4000-8000-000000000101',
    'a3800000-0000-4000-8000-000000000011',
    'a3800000-0000-4000-8000-000000000010', 1,
    'route-primary', 'provider-a', 'commercial', 'prefer_no_duplicate',
    pg_catalog.decode(repeat('a1', 32), 'hex'), 7
)), 'crash-before-write or provider-write-before-response replay never reclaims provider I/O');

SELECT pg_temp.assert_true(
    (SELECT state = 'AMBIGUOUS' AND NOT in_flight
            AND canonical_error = 'OUTCOME_UNKNOWN_REPLAY'
       FROM messaging.submit_attempts
      WHERE id = 'a3800000-0000-4000-8000-000000000011')
    AND (SELECT state = 'open' AND id = 'a3800000-0000-4000-8000-000000000101'
       FROM messaging.reconciliation_cases
      WHERE attempt_id = 'a3800000-0000-4000-8000-000000000011')
    AND (SELECT count(*) = 1 FROM messaging.submit_attempts
      WHERE message_id = 'a3800000-0000-4000-8000-000000000010'),
    'in-flight replay atomically becomes one unknown reconciliation case'
);

RESET ROLE;
CREATE TEMP TABLE replay_snapshot AS
SELECT updated_at FROM messaging.submit_attempts
 WHERE id = 'a3800000-0000-4000-8000-000000000011';
SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_true((SELECT decision = 'completed_replay'
  FROM messaging.claim_dispatch_attempt_v2(
    '40000000-0000-4000-8000-00000000000a',
    'a3800000-0000-4000-8000-000000000101',
    'a3800000-0000-4000-8000-000000000011',
    'a3800000-0000-4000-8000-000000000010', 1,
    'route-primary', 'provider-a', 'commercial', 'prefer_no_duplicate',
    pg_catalog.decode(repeat('a1', 32), 'hex'), 7
)), 'replay after the unknown outcome is side-effect-free success');
RESET ROLE;
SELECT pg_temp.assert_true(
    (SELECT attempt.updated_at = snapshot.updated_at
       FROM messaging.submit_attempts AS attempt CROSS JOIN replay_snapshot AS snapshot
      WHERE attempt.id = 'a3800000-0000-4000-8000-000000000011'),
    'completed replay does not mutate durable attempt evidence'
);

SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_true((SELECT decision = 'claimed'
  FROM messaging.claim_dispatch_attempt_v2(
    '40000000-0000-4000-8000-00000000000a',
    'a3800000-0000-4000-8000-000000000102',
    'a3800000-0000-4000-8000-000000000012',
    'a3800000-0000-4000-8000-000000000020', 1,
    'route-secondary', 'provider-b', 'transactional', 'prefer_delivery',
    pg_catalog.decode(repeat('b2', 32), 'hex'), 8
)), 'completed-outcome fixture claims exactly once');
SELECT pg_temp.assert_true(messaging.record_submit_outcome(
    '40000000-0000-4000-8000-00000000000a',
    'a3800000-0000-4000-8000-000000000012', 'accepted',
    '0x2a', '42', NULL, statement_timestamp(), NULL, NULL, NULL,
    'a3800000-0000-4000-8000-000000000202'
) = 'ACCEPTED', 'provider outcome commits before the broker offset');
SELECT pg_temp.assert_true((SELECT decision = 'completed_replay'
  FROM messaging.claim_dispatch_attempt_v2(
    '40000000-0000-4000-8000-00000000000a',
    'a3800000-0000-4000-8000-000000000102',
    'a3800000-0000-4000-8000-000000000012',
    'a3800000-0000-4000-8000-000000000020', 1,
    'route-secondary', 'provider-b', 'transactional', 'prefer_delivery',
    pg_catalog.decode(repeat('b2', 32), 'hex'), 8
)), 'outcome-commit-before-broker-commit replay is a no-op success');

SELECT pg_temp.assert_true((SELECT decision = 'conflict'
  FROM messaging.claim_dispatch_attempt_v2(
    '40000000-0000-4000-8000-00000000000a',
    'a3800000-0000-4000-8000-000000000102',
    'a3800000-0000-4000-8000-000000000012',
    'a3800000-0000-4000-8000-000000000020', 1,
    'route-secondary', 'provider-attacker', 'transactional', 'prefer_delivery',
    pg_catalog.decode(repeat('b2', 32), 'hex'), 8
)), 'same event and attempt with a changed provider is a conflict');
SELECT pg_temp.assert_true((SELECT decision = 'conflict'
  FROM messaging.claim_dispatch_attempt_v2(
    '40000000-0000-4000-8000-00000000000a',
    'a3800000-0000-4000-8000-000000000103',
    'a3800000-0000-4000-8000-000000000012',
    'a3800000-0000-4000-8000-000000000020', 1,
    'route-secondary', 'provider-b', 'transactional', 'prefer_delivery',
    pg_catalog.decode(repeat('b2', 32), 'hex'), 8
)), 'same attempt with a changed event id is a conflict');

SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000b', true);
SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM messaging.claim_dispatch_attempt_v2(
        '40000000-0000-4000-8000-00000000000a',
        'a3800000-0000-4000-8000-000000000102',
        'a3800000-0000-4000-8000-000000000012',
        'a3800000-0000-4000-8000-000000000020', 1,
        'route-secondary', 'provider-b', 'transactional', 'prefer_delivery',
        decode(repeat('b2',32),'hex'), 8)$$,
    '42501', 'tenant parameter cannot override transaction-local context'
);
RESET ROLE;

SELECT pg_temp.assert_sqlstate(
    $$UPDATE messaging.submit_attempts
          SET dispatch_claim_hash = decode(repeat('ff',32),'hex')
        WHERE id = 'a3800000-0000-4000-8000-000000000012'$$,
    '23514', 'dispatch event and claim hash remain immutable after completion'
);

SELECT pg_temp.assert_true(
    (SELECT count(*) = 1 FROM messaging.submit_attempts
      WHERE id = 'a3800000-0000-4000-8000-000000000012')
    AND (SELECT count(*) = 1 FROM messaging.provider_message_ids
      WHERE attempt_id = 'a3800000-0000-4000-8000-000000000012'),
    'conflicting and completed replays cannot duplicate attempt or provider effects'
);

ROLLBACK;
