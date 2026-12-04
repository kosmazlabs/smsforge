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
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO svc_ingest, svc_control_api, service_role', temp_schema);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO svc_ingest', temp_schema);
    EXECUTE format(
        'GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO svc_ingest, svc_control_api, service_role',
        temp_schema
    );
END;
$grant_temp$;

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
          FROM (VALUES
            ('batches'), ('messages'), ('message_lookup'), ('recipients'),
            ('message_status_history'), ('submit_attempts'), ('provider_message_ids'),
            ('idempotency_records'), ('outbox'), ('consumer_inbox'), ('dead_letters'),
            ('delivery_receipts'), ('reconciliation_cases'), ('inbound_messages'),
            ('webhook_replay_claims')
          ) AS expected(table_name)
          LEFT JOIN pg_class AS relation ON relation.relname = expected.table_name
          LEFT JOIN pg_namespace AS namespace
            ON namespace.oid = relation.relnamespace AND namespace.nspname = 'messaging'
         WHERE relation.oid IS NULL OR NOT relation.relrowsecurity OR NOT relation.relforcerowsecurity
    ),
    'all Phase 3 messaging tables have ENABLE and FORCE RLS'
);

SELECT pg_temp.assert_true(
    (SELECT NOT rolcanlogin AND NOT rolbypassrls AND NOT rolsuper
       FROM pg_roles WHERE rolname = 'owner_messaging')
    AND has_schema_privilege('svc_control_api', 'messaging', 'USAGE')
    AND NOT has_schema_privilege('service_role', 'messaging', 'USAGE')
    AND NOT has_table_privilege('svc_control_api', 'messaging.messages', 'SELECT')
    AND NOT has_table_privilege('service_role', 'messaging.outbox', 'SELECT')
    AND has_schema_privilege('svc_ingest', 'messaging', 'USAGE')
    AND has_table_privilege('svc_ingest', 'messaging.messages', 'INSERT')
    AND NOT has_table_privilege('svc_ingest', 'messaging.messages', 'UPDATE'),
    'T31 browser/control roles are denied and ingest has no direct state mutation grant'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1 FROM information_schema.columns
         WHERE table_schema = 'messaging'
           AND table_name IN ('messages', 'recipients', 'inbound_messages')
           AND column_name IN (
               'msisdn', 'phone', 'destination', 'body', 'message_body',
               'plaintext', 'api_key', 'secret'
           )
    )
    AND (
        SELECT data_type = 'bytea' FROM information_schema.columns
         WHERE table_schema = 'messaging' AND table_name = 'messages'
           AND column_name = 'destination_token'
    ),
    'message persistence contains token/encrypted references only'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1 FROM pg_proc AS procedure
        JOIN pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
        WHERE namespace.nspname = 'messaging'
          AND procedure.prosecdef
          AND (
            procedure.proowner <> CASE
                WHEN procedure.oid IN (
                    'messaging.apply_provider_delivery_v1(uuid,uuid,text,text,text,text,text,text,timestamp with time zone,timestamp with time zone,text,bytea,uuid)'::regprocedure,
                    'messaging.control_developer_webhooks(uuid,uuid,uuid,uuid)'::regprocedure,
                    'messaging.control_developer_webhook_disable_v1(uuid,uuid,uuid,uuid,text,bytea,uuid,text)'::regprocedure
                )
                THEN 'app_authz_definer'::regrole
                ELSE 'owner_messaging'::regrole
            END
            OR NOT EXISTS (
                SELECT 1 FROM unnest(procedure.proconfig) AS setting
                 WHERE setting LIKE 'search_path=%' AND setting NOT LIKE '%public%'
            )
          )
    ),
    'messaging definer functions use their exact non-login owner and fixed empty search_path'
);

SELECT pg_temp.assert_true(
    NOT (SELECT rolcanlogin FROM pg_roles WHERE rolname = 'app_authz_definer'),
    'provider delivery ledger wrapper owner remains non-login'
);

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.request_id', 'a2600000-0000-4000-8000-000000000001', true);
SET LOCAL ROLE svc_ingest;

INSERT INTO messaging.messages (
    deployment_id, tenant_id, id, destination_token,
    encrypted_destination_ref, encrypted_body_ref, message_class,
    state, request_hash
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a2600000-0000-4000-8000-000000000010',
    pg_catalog.decode('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'hex'),
    'enc://phase3/destination/a', 'enc://phase3/body/a', 'commercial',
    'ACCEPTED',
    pg_catalog.decode('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'hex')
);

RESET ROLE;
SET LOCAL ROLE svc_compliance;
SELECT pg_temp.assert_true(
    (SELECT count(*) = 1 FROM messaging.messages
      WHERE id = 'a2600000-0000-4000-8000-000000000010')
    AND (SELECT count(*) = 1 FROM messaging.message_status_history
      WHERE message_id = 'a2600000-0000-4000-8000-000000000010'
        AND from_state IS NULL AND to_state = 'ACCEPTED' AND state_version = 0),
    'durable message insert appends initial status history atomically'
);

RESET ROLE;
SET LOCAL ROLE svc_ingest;
SELECT pg_temp.assert_sqlstate(
    $$UPDATE messaging.messages
         SET state = 'VALIDATED'
       WHERE tenant_id = '40000000-0000-4000-8000-00000000000a'
         AND id = 'a2600000-0000-4000-8000-000000000010'$$,
    '42501',
    'ingest cannot bypass the central message transition surface'
);

SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000b', true);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000b', true);

SELECT pg_temp.assert_true(
    NOT EXISTS (SELECT 1 FROM messaging.messages),
    'T23 tenant B cannot observe tenant A message rows'
);

SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO messaging.message_lookup (
        deployment_id, tenant_id, message_id, accepted_date
      ) VALUES (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000b',
        'a2600000-0000-4000-8000-000000000010', CURRENT_DATE
      )$$,
    '23503',
    'T30 composite FK rejects a child reference to another tenant message'
);

SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO messaging.messages (
        deployment_id, tenant_id, id, destination_token,
        encrypted_destination_ref, encrypted_body_ref, message_class,
        state, request_hash
      ) VALUES (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a2600000-0000-4000-8000-000000000011',
        pg_catalog.decode('cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc', 'hex'),
        'enc://phase3/destination/spoof', 'enc://phase3/body/spoof',
        'commercial', 'ACCEPTED',
        pg_catalog.decode('dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd', 'hex')
      )$$,
    '42501',
    'T23 body/statement tenant spoof is rejected by RLS context'
);

RESET ROLE;
SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000099', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SET LOCAL ROLE svc_ingest;
SELECT pg_temp.assert_true(
    NOT EXISTS (SELECT 1 FROM messaging.messages),
    'wrong deployment cannot read a valid tenant message'
);
RESET ROLE;

SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate(
    $$SELECT count(*) FROM messaging.messages$$,
    '42501',
    'control API cannot access message data plane tables'
);
RESET ROLE;
SET LOCAL ROLE service_role;
SELECT pg_temp.assert_sqlstate(
    $$SELECT count(*) FROM messaging.outbox$$,
    '42501',
    'Supabase service_role cannot access the transactional outbox'
);
RESET ROLE;

ROLLBACK;
