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
    FOREACH role_name IN ARRAY ARRAY['svc_routing','svc_control_api'] LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', temp_schema, role_name);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO %I', temp_schema, role_name);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO %I', temp_schema, role_name);
    END LOOP;
END;
$grant_temp$;

SELECT pg_temp.assert_true(
    NOT has_function_privilege('svc_routing',
        'messaging.begin_reconciliation(uuid,uuid,timestamp with time zone)', 'EXECUTE')
    AND has_function_privilege('svc_routing',
        'messaging.claim_reconciliation(uuid,uuid)', 'EXECUTE')
    AND has_function_privilege('svc_routing',
        'messaging.defer_reconciliation(uuid,uuid,timestamp with time zone,text,text)', 'EXECUTE')
    AND has_function_privilege('svc_routing',
        'messaging.resolve_reconciliation(uuid,uuid,text,text,text,text,timestamp with time zone,text,timestamp with time zone,uuid,uuid,bytea)', 'EXECUTE')
    AND NOT has_function_privilege('svc_control_api',
        'messaging.claim_reconciliation(uuid,uuid)', 'EXECUTE')
    AND NOT has_function_privilege('service_role',
        'messaging.resolve_reconciliation(uuid,uuid,text,text,text,text,timestamp with time zone,text,timestamp with time zone,uuid,uuid,bytea)', 'EXECUTE'),
    'reconciliation repository surface is least-privilege and the caller-time RPC is retired'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
          FROM pg_proc AS procedure
          JOIN pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
          JOIN pg_roles AS owner_role ON owner_role.oid = procedure.proowner
         WHERE namespace.nspname = 'messaging'
           AND procedure.proname IN ('claim_reconciliation','defer_reconciliation','resolve_reconciliation')
           AND (
                NOT procedure.prosecdef
                OR owner_role.rolname <> 'owner_messaging'
                OR NOT EXISTS (
                    SELECT 1 FROM unnest(procedure.proconfig) AS setting
                     WHERE setting LIKE 'search_path=%' AND setting NOT LIKE '%public%'
                )
           )
    ),
    'reconciliation RPCs use the non-login owner and fixed empty search_path'
);

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.request_id', 'a3300000-0000-4000-8000-000000000001', true);

INSERT INTO messaging.messages (
    deployment_id, tenant_id, id, destination_token,
    encrypted_destination_ref, encrypted_body_ref, message_class,
    state, state_version, deployment_epoch, duplicate_policy, request_hash,
    route_id, provider_id
) SELECT
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a', fixture.id,
    pg_catalog.decode(fixture.token, 'hex'),
    'enc://phase3/reconciliation/destination', 'enc://phase3/reconciliation/body',
    'transactional', 'SUBMITTING', 0, 7, 'prefer_no_duplicate',
    pg_catalog.decode(fixture.request_hash, 'hex'), 'route-primary', 'provider-a'
FROM (VALUES
    ('a3300000-0000-4000-8000-000000000010'::uuid, repeat('11', 32), repeat('a1', 32)),
    ('a3300000-0000-4000-8000-000000000020'::uuid, repeat('22', 32), repeat('a2', 32)),
    ('a3300000-0000-4000-8000-000000000030'::uuid, repeat('33', 32), repeat('a3', 32)),
    ('a3300000-0000-4000-8000-000000000040'::uuid, repeat('44', 32), repeat('a4', 32)),
    ('a3300000-0000-4000-8000-000000000050'::uuid, repeat('55', 32), repeat('a5', 32))
) AS fixture(id, token, request_hash);

INSERT INTO messaging.submit_attempts (
    deployment_id, tenant_id, id, message_id, attempt_number, deployment_epoch,
    route_id, provider_id, request_hash, state, in_flight, duplicate_policy,
    reconciliation_after, submitting_at, responded_at
) SELECT
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a', fixture.attempt_id,
    fixture.message_id, 1, 7, 'route-primary', 'provider-a',
    pg_catalog.decode(fixture.request_hash, 'hex'), 'AMBIGUOUS', false,
    'prefer_no_duplicate', statement_timestamp() - interval '1 minute',
    statement_timestamp() - interval '2 minutes', statement_timestamp() - interval '1 minute'
FROM (VALUES
    ('a3300000-0000-4000-8000-000000000011'::uuid, 'a3300000-0000-4000-8000-000000000010'::uuid, repeat('a1', 32)),
    ('a3300000-0000-4000-8000-000000000021'::uuid, 'a3300000-0000-4000-8000-000000000020'::uuid, repeat('a2', 32)),
    ('a3300000-0000-4000-8000-000000000031'::uuid, 'a3300000-0000-4000-8000-000000000030'::uuid, repeat('a3', 32)),
    ('a3300000-0000-4000-8000-000000000041'::uuid, 'a3300000-0000-4000-8000-000000000040'::uuid, repeat('a4', 32)),
    ('a3300000-0000-4000-8000-000000000051'::uuid, 'a3300000-0000-4000-8000-000000000050'::uuid, repeat('a5', 32))
) AS fixture(attempt_id, message_id, request_hash);

INSERT INTO messaging.reconciliation_cases (
    deployment_id, tenant_id, id, attempt_id, message_id, state, next_check_at
) SELECT
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a', fixture.case_id,
    fixture.attempt_id, fixture.message_id, 'open', statement_timestamp() - interval '1 second'
FROM (VALUES
    ('a3300000-0000-4000-8000-000000000012'::uuid, 'a3300000-0000-4000-8000-000000000011'::uuid, 'a3300000-0000-4000-8000-000000000010'::uuid),
    ('a3300000-0000-4000-8000-000000000022'::uuid, 'a3300000-0000-4000-8000-000000000021'::uuid, 'a3300000-0000-4000-8000-000000000020'::uuid),
    ('a3300000-0000-4000-8000-000000000032'::uuid, 'a3300000-0000-4000-8000-000000000031'::uuid, 'a3300000-0000-4000-8000-000000000030'::uuid),
    ('a3300000-0000-4000-8000-000000000042'::uuid, 'a3300000-0000-4000-8000-000000000041'::uuid, 'a3300000-0000-4000-8000-000000000040'::uuid),
    ('a3300000-0000-4000-8000-000000000052'::uuid, 'a3300000-0000-4000-8000-000000000051'::uuid, 'a3300000-0000-4000-8000-000000000050'::uuid)
) AS fixture(case_id, attempt_id, message_id);

SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM messaging.claim_reconciliation(
        '40000000-0000-4000-8000-00000000000a',
        'a3300000-0000-4000-8000-000000000011')$$,
    '42501', 'control API cannot invoke the provider reconciliation surface'
);
RESET ROLE;

SET LOCAL ROLE svc_routing;
SELECT set_config('app.tenant_id', '', true);
SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM messaging.claim_reconciliation(
        '40000000-0000-4000-8000-00000000000a',
        'a3300000-0000-4000-8000-000000000011')$$,
    '42501', 'claim requires deployment-bound tenant context'
);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);

SELECT pg_temp.assert_true(
    (SELECT candidate.id = 'a3300000-0000-4000-8000-000000000012'
            AND candidate.attempt_id = 'a3300000-0000-4000-8000-000000000011'
            AND candidate.message_id = 'a3300000-0000-4000-8000-000000000010'
            AND attempt.provider_id = 'provider-a'
            AND octet_length(attempt.request_hash) = 32
            AND candidate.check_count + 1 = 1
       FROM messaging.reconciliation_cases AS candidate
       JOIN messaging.submit_attempts AS attempt
         ON attempt.deployment_id = candidate.deployment_id
        AND attempt.tenant_id = candidate.tenant_id
        AND attempt.id = candidate.attempt_id
        AND attempt.message_id = candidate.message_id
       JOIN messaging.messages AS message
         ON message.deployment_id = candidate.deployment_id
        AND message.tenant_id = candidate.tenant_id
        AND message.id = candidate.message_id
      WHERE candidate.deployment_id = '30000000-0000-4000-8000-000000000001'
        AND candidate.tenant_id = '40000000-0000-4000-8000-00000000000a'
        AND candidate.state = 'open'
        AND candidate.next_check_at <= statement_timestamp()
        AND candidate.check_count < 100
        AND attempt.state = 'AMBIGUOUS'
        AND attempt.provider_id = 'provider-a'
        AND message.state = 'SUBMITTING'
      ORDER BY candidate.next_check_at, candidate.id
      LIMIT 1),
    'routing role discovers only provider-safe due metadata before any claim'
);
SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
          FROM messaging.reconciliation_cases AS candidate
          JOIN messaging.submit_attempts AS attempt
            ON attempt.deployment_id = candidate.deployment_id
           AND attempt.tenant_id = candidate.tenant_id
           AND attempt.id = candidate.attempt_id
         WHERE candidate.deployment_id = '30000000-0000-4000-8000-000000000001'
           AND candidate.tenant_id = '40000000-0000-4000-8000-00000000000a'
           AND candidate.state = 'open'
           AND candidate.next_check_at <= statement_timestamp()
           AND attempt.provider_id = 'provider-b'
    ),
    'provider binding cannot discover another provider queue'
);

SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000b', true);
SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
          FROM messaging.reconciliation_cases AS candidate
         WHERE candidate.deployment_id = '30000000-0000-4000-8000-000000000001'
           AND candidate.tenant_id = '40000000-0000-4000-8000-00000000000a'
    ),
    'tenant RLS hides due work even when the query carries another tenant identifier'
);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT pg_temp.assert_sqlstate(
    $$UPDATE messaging.reconciliation_cases
         SET state = 'checking'
       WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
         AND tenant_id = '40000000-0000-4000-8000-00000000000a'
         AND id = 'a3300000-0000-4000-8000-000000000012'$$,
    '42501', 'routing runtime cannot bypass claim RPC with direct table mutation'
);
SELECT pg_temp.assert_true(
    (SELECT claimed AND case_id = 'a3300000-0000-4000-8000-000000000012'
            AND message_id = 'a3300000-0000-4000-8000-000000000010'
            AND provider_id = 'provider-a' AND octet_length(request_hash) = 32
            AND check_count = 1
       FROM messaging.claim_reconciliation(
            '40000000-0000-4000-8000-00000000000a',
            'a3300000-0000-4000-8000-000000000011')),
    'ambiguous submit is claimed with provider-safe metadata only'
);
SELECT pg_temp.assert_true(
    NOT (SELECT claimed FROM messaging.claim_reconciliation(
        '40000000-0000-4000-8000-00000000000a',
        'a3300000-0000-4000-8000-000000000011')),
    'same reconciliation case cannot be claimed twice'
);

SELECT pg_temp.assert_true(
    messaging.resolve_reconciliation(
        '40000000-0000-4000-8000-00000000000a',
        'a3300000-0000-4000-8000-000000000011', 'accepted',
        '0x2a', '42', NULL, NULL,
        'evidence://provider/reconciliation/accepted', NULL,
        'a3300000-0000-4000-8000-000000000013', NULL, NULL
    ) = 'applied',
    'authoritative accepted result binds the provider identity atomically'
);
SELECT pg_temp.assert_true(
    messaging.resolve_reconciliation(
        '40000000-0000-4000-8000-00000000000a',
        'a3300000-0000-4000-8000-000000000011', 'accepted',
        '0x2a', '42', NULL, NULL,
        'evidence://provider/reconciliation/accepted', NULL,
        'a3300000-0000-4000-8000-000000000013', NULL, NULL
    ) = 'replay',
    'exact accepted resolution replay is deterministic'
);
SELECT pg_temp.assert_sqlstate(
    $$SELECT messaging.resolve_reconciliation(
        '40000000-0000-4000-8000-00000000000a',
        'a3300000-0000-4000-8000-000000000011', 'accepted',
        '0x2a', '42', NULL, NULL,
        'evidence://provider/reconciliation/conflict', NULL,
        'a3300000-0000-4000-8000-000000000013', NULL, NULL)$$,
    '23514', 'conflicting accepted replay is rejected'
);
SELECT pg_temp.assert_true(
    (SELECT state = 'resolved' AND resolution = 'accepted'
       FROM messaging.reconciliation_cases WHERE attempt_id = 'a3300000-0000-4000-8000-000000000011')
    AND (SELECT state = 'ACCEPTED' AND reconciled_at IS NOT NULL
       FROM messaging.submit_attempts WHERE id = 'a3300000-0000-4000-8000-000000000011')
    AND (SELECT state = 'ACCEPTED_BY_PROVIDER' AND state_version = 1
       FROM messaging.messages WHERE id = 'a3300000-0000-4000-8000-000000000010')
    AND (SELECT count(*) = 1 FROM messaging.provider_message_ids
       WHERE provider_id = 'provider-a' AND normalized_id = '42'
         AND attempt_id = 'a3300000-0000-4000-8000-000000000011'),
    'accepted reconciliation updates case, attempt, message and provider binding exactly once'
);

SELECT pg_temp.assert_true(
    (SELECT claimed FROM messaging.claim_reconciliation(
        '40000000-0000-4000-8000-00000000000a',
        'a3300000-0000-4000-8000-000000000021')),
    'not-found case is claimed'
);
SELECT pg_temp.assert_true(
    messaging.resolve_reconciliation(
        '40000000-0000-4000-8000-00000000000a',
        'a3300000-0000-4000-8000-000000000021', 'not_found',
        NULL, NULL, NULL, NULL,
        'evidence://provider/reconciliation/not-found', statement_timestamp() + interval '2 minutes',
        'a3300000-0000-4000-8000-000000000023', NULL, NULL
    ) = 'applied',
    'authoritative not-found result is the only path that re-enables retry'
);
SELECT pg_temp.assert_true(
    (SELECT state = 'RETRY_PENDING' AND retry_at IS NOT NULL
       FROM messaging.submit_attempts WHERE id = 'a3300000-0000-4000-8000-000000000021')
    AND (SELECT state = 'RETRY_PENDING' AND state_version = 1
       FROM messaging.messages WHERE id = 'a3300000-0000-4000-8000-000000000020'),
    'not-found resolution persists retry state in attempt and message'
);
SELECT pg_temp.assert_true((SELECT decision = 'claimed'
  FROM messaging.claim_dispatch_attempt_v2(
    '40000000-0000-4000-8000-00000000000a',
    'a3300000-0000-4000-8000-000000000025',
    'a3300000-0000-4000-8000-000000000024',
    'a3300000-0000-4000-8000-000000000020', 2,
    'route-primary', 'provider-a', 'transactional', 'prefer_no_duplicate',
    pg_catalog.decode(repeat('a2', 32), 'hex'), 7
)), 'not-found resolution permits one new persisted attempt');

SELECT pg_temp.assert_true(
    (SELECT claimed FROM messaging.claim_reconciliation(
        '40000000-0000-4000-8000-00000000000a',
        'a3300000-0000-4000-8000-000000000031')),
    'delivery-observed case is claimed'
);
SELECT pg_temp.assert_true(
    messaging.resolve_reconciliation(
        '40000000-0000-4000-8000-00000000000a',
        'a3300000-0000-4000-8000-000000000031', 'delivery_observed',
        '0x2b', '43', 'DELIVERED', statement_timestamp() - interval '1 second',
        'evidence://provider/reconciliation/delivered', NULL,
        'a3300000-0000-4000-8000-000000000033',
        'a3300000-0000-4000-8000-000000000034',
        pg_catalog.convert_to('{"event_type":"delivery.received"}', 'UTF8')
    ) = 'applied',
    'observed terminal delivery is applied with receipt and outbox in one transaction'
);
SELECT pg_temp.assert_true(
    (SELECT state = 'DELIVERED' AND state_version = 2 AND terminal_at IS NOT NULL
       FROM messaging.messages WHERE id = 'a3300000-0000-4000-8000-000000000030')
    AND (SELECT count(*) = 2 FROM messaging.message_status_history
       WHERE message_id = 'a3300000-0000-4000-8000-000000000030' AND state_version IN (1,2))
    AND (SELECT state = 'resolved' AND resolution = 'delivery_observed'
       FROM messaging.reconciliation_cases WHERE attempt_id = 'a3300000-0000-4000-8000-000000000031'),
    'delivery-observed resolution advances monotonic message history'
);

RESET ROLE;
SELECT pg_temp.assert_true(
    (SELECT count(*) = 1 AND bool_and(applied) FROM messaging.delivery_receipts
      WHERE attempt_id = 'a3300000-0000-4000-8000-000000000031')
    AND (SELECT count(*) = 1 FROM messaging.outbox
      WHERE id = 'a3300000-0000-4000-8000-000000000034'
        AND topic = 'deliveries.received.v1'),
    'delivery evidence and downstream event are durable and exactly once'
);
SET LOCAL ROLE svc_routing;

SELECT pg_temp.assert_true(
    (SELECT claimed FROM messaging.claim_reconciliation(
        '40000000-0000-4000-8000-00000000000a',
        'a3300000-0000-4000-8000-000000000041')),
    'manual-review case is claimed'
);
SELECT pg_temp.assert_true(
    messaging.resolve_reconciliation(
        '40000000-0000-4000-8000-00000000000a',
        'a3300000-0000-4000-8000-000000000041', 'manual',
        NULL, NULL, NULL, NULL,
        'evidence://provider/reconciliation/manual', NULL,
        'a3300000-0000-4000-8000-000000000043', NULL, NULL
    ) = 'applied',
    'inconclusive operator decision enters explicit manual review'
);
SELECT pg_temp.assert_true(
    (SELECT state = 'manual_review' AND resolution = 'manual'
       FROM messaging.reconciliation_cases WHERE attempt_id = 'a3300000-0000-4000-8000-000000000041')
    AND (SELECT state = 'RECONCILED' FROM messaging.submit_attempts
       WHERE id = 'a3300000-0000-4000-8000-000000000041')
    AND (SELECT state = 'SUBMITTING' FROM messaging.messages
       WHERE id = 'a3300000-0000-4000-8000-000000000040')
    AND (SELECT decision = 'conflict' FROM messaging.claim_dispatch_attempt_v2(
        '40000000-0000-4000-8000-00000000000a',
        'a3300000-0000-4000-8000-000000000045',
        'a3300000-0000-4000-8000-000000000044',
        'a3300000-0000-4000-8000-000000000040', 2,
        'route-primary', 'provider-a', 'transactional', 'prefer_no_duplicate',
        pg_catalog.decode(repeat('a4', 32), 'hex'), 7)),
    'manual review never silently retries or creates a second provider effect'
);

SAVEPOINT failed_reconciliation_settlement;
SELECT pg_temp.assert_true(
    (SELECT claimed FROM messaging.claim_reconciliation(
        '40000000-0000-4000-8000-00000000000a',
        'a3300000-0000-4000-8000-000000000051')),
    'rollback fixture is claimed inside the client settlement transaction'
);
SELECT pg_temp.assert_sqlstate(
    $$SELECT messaging.defer_reconciliation(
        '40000000-0000-4000-8000-00000000000a',
        'a3300000-0000-4000-8000-000000000051',
        statement_timestamp(), 'INTEGRATION_TIMEOUT',
        'evidence://provider/reconciliation/rollback'
    )$$,
    '22023',
    'invalid second RPC aborts the settlement operation'
);
ROLLBACK TO SAVEPOINT failed_reconciliation_settlement;
SELECT pg_temp.assert_true(
    (SELECT state = 'open' AND check_count = 0
       FROM messaging.reconciliation_cases
      WHERE attempt_id = 'a3300000-0000-4000-8000-000000000051')
    AND (SELECT state = 'AMBIGUOUS'
           FROM messaging.submit_attempts
          WHERE id = 'a3300000-0000-4000-8000-000000000051'),
    'claim and failed settle roll back together without stranding checking state'
);
RELEASE SAVEPOINT failed_reconciliation_settlement;

SELECT pg_temp.assert_true(
    (SELECT claimed FROM messaging.claim_reconciliation(
        '40000000-0000-4000-8000-00000000000a',
        'a3300000-0000-4000-8000-000000000051')),
    'retryable reconciliation lookup is claimed'
);
SELECT set_config(
    'app.test_reconciliation_deadline',
    (clock_timestamp() + interval '1 second')::text,
    true
);
SELECT pg_sleep(0.05);
SELECT pg_temp.assert_sqlstate(
    $$SELECT messaging.defer_reconciliation(
        '40000000-0000-4000-8000-00000000000a',
        'a3300000-0000-4000-8000-000000000051',
        current_setting('app.test_reconciliation_deadline')::timestamptz,
        'INTEGRATION_TIMEOUT', 'evidence://provider/reconciliation/unsafe-floor'
    )$$,
    '22023',
    'a one-second application deadline is stale after ordinary settlement latency'
);
SELECT set_config(
    'app.test_reconciliation_deadline',
    (clock_timestamp() + interval '10 seconds')::text,
    true
);
SELECT pg_sleep(1);
SELECT pg_temp.assert_true(
    messaging.defer_reconciliation(
        '40000000-0000-4000-8000-00000000000a',
        'a3300000-0000-4000-8000-000000000051',
        current_setting('app.test_reconciliation_deadline')::timestamptz,
        'INTEGRATION_TIMEOUT',
        'evidence://provider/reconciliation/deferred'
    ),
    'ten-second application floor survives simulated settlement latency'
);
SELECT pg_temp.assert_true(
    (SELECT state = 'open' AND check_count = 1
       FROM messaging.reconciliation_cases WHERE attempt_id = 'a3300000-0000-4000-8000-000000000051')
    AND (SELECT state = 'AMBIGUOUS' AND canonical_error = 'INTEGRATION_TIMEOUT'
       FROM messaging.submit_attempts WHERE id = 'a3300000-0000-4000-8000-000000000051')
    AND NOT (SELECT claimed FROM messaging.claim_reconciliation(
        '40000000-0000-4000-8000-00000000000a',
        'a3300000-0000-4000-8000-000000000051')),
    'deferred case cannot be reclaimed before DB-authoritative next_check_at'
);

SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000b', true);
SELECT pg_temp.assert_sqlstate(
    $$SELECT messaging.resolve_reconciliation(
        '40000000-0000-4000-8000-00000000000a',
        'a3300000-0000-4000-8000-000000000051', 'manual',
        NULL, NULL, NULL, NULL,
        'evidence://provider/reconciliation/spoof', NULL,
        'a3300000-0000-4000-8000-000000000053', NULL, NULL)$$,
    '42501', 'tenant argument cannot override transaction-local reconciliation context'
);
RESET ROLE;

ROLLBACK;
