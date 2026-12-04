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

SELECT pg_catalog.set_config(
    'test.media_accepted_at', statement_timestamp()::text, true
);
SELECT pg_catalog.set_config(
    'test.media_trigger_document',
    pg_catalog.jsonb_build_object(
        'trigger_id', 'tok_abcdefghijklmnop',
        'idempotency_key', 'idem_abcdefghijklmnop',
        'correlation_id', 'correlation_001',
        'decision_id', 'decision-reviewed',
        'customer_profile_id', 'customer-profile',
        'trigger_contract_id', 'dmd-trigger-v1',
        'result_contract_id', 'dmd-result-v1',
        'media_kind', 'audio_video',
        'delivery_mode', 'live_session',
        'recipient_ref', 'a6300000-0000-4000-8000-000000000041',
        'asset_ref', '',
        'consent_policy_snapshot_id', 'a6300000-0000-4000-8000-000000000042',
        'codec_policy_snapshot_id', 'a6300000-0000-4000-8000-000000000043',
        'route_policy_snapshot_id', 'a6300000-0000-4000-8000-000000000044',
        'authentication_evidence_id', 'a6300000-0000-4000-8000-000000000045',
        'evidence_id', 'a6300000-0000-4000-8000-000000000046',
        'occurred_at', pg_catalog.to_char(
            statement_timestamp() - interval '1 minute',
            'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
        ),
        'profile_snapshot_id', 'a6300000-0000-4000-8000-000000000047',
        'live_acceptance_id', 'live-acceptance'
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.media_action_document',
    pg_catalog.jsonb_build_object(
        'action_kind', 'create_session',
        'delivery_mode', 'live_session',
        'media_kind', 'audio_video',
        'result_contract_id', 'dmd-result-v1',
        'effect_binding', pg_catalog.jsonb_build_object(
            'decision_id', 'decision-reviewed',
            'profile_snapshot_id', 'a6300000-0000-4000-8000-000000000047',
            'customer_profile_id', 'customer-profile',
            'trigger_contract_id', 'dmd-trigger-v1',
            'result_contract_id', 'dmd-result-v1',
            'live_acceptance_id', 'live-acceptance'
        ),
        'authentication_evidence_id', 'a6300000-0000-4000-8000-000000000045',
        'evidence_id', 'a6300000-0000-4000-8000-000000000046',
        'request', pg_catalog.jsonb_build_object(
            'provider_id', 'dialogic-xms',
            'profile_id', 'profile-reviewed',
            'codec_policy_snapshot_id', 'a6300000-0000-4000-8000-000000000043',
            'consent_policy_snapshot_id', 'a6300000-0000-4000-8000-000000000042',
            'route_policy_snapshot_id', 'a6300000-0000-4000-8000-000000000044',
            'max_duration_seconds', 300,
            'answer_timeout_seconds', 30,
            'media_kind', 'audio_video',
            'signaling', 'sip_3pcc',
            'transport', 'rtp_rtcp',
            'security', 'srtp_sdes',
            'audio_codec', 'opus',
            'video_codec', 'h264',
            'origin_endpoint_token', 'originTokenAlpha',
            'destination_endpoint_token', 'destinationTokenBeta'
        )
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.media_result_document',
    pg_catalog.jsonb_build_object(
        'outcome', 'accepted',
        'session_state', 'active',
        'canonical_error', NULL,
        'reconciliation_required', false
    )::text,
    true
);

CREATE FUNCTION pg_temp.accept_primary(
    observed_semantic_hash bytea,
    observed_request_hash bytea,
    quarantine_id uuid
) RETURNS TABLE (
    decision text,
    receipt_id uuid,
    parent_intent_id uuid,
    action_id uuid,
    action_event_id uuid,
    action_event_document jsonb
)
LANGUAGE sql VOLATILE SECURITY INVOKER SET search_path = '' AS $$
    SELECT * FROM media.accept_dmd_trigger_v1(
        '40000000-0000-4000-8000-00000000000a', 'site-primary', 7,
        'a6300000-0000-4000-8000-000000000010',
        'a6300000-0000-4000-8000-000000000011',
        'a6300000-0000-4000-8000-000000000012',
        'a6300000-0000-4000-8000-000000000013',
        'a6300000-0000-4000-8000-000000000014',
        'a6300000-0000-4000-8000-000000000015',
        'a6300000-0000-4000-8000-000000000016',
        pg_catalog.current_setting('test.media_trigger_document')::jsonb,
        pg_catalog.current_setting('test.media_action_document')::jsonb,
        observed_semantic_hash, observed_request_hash,
        pg_catalog.repeat('33',32),
        pg_catalog.decode(pg_catalog.repeat('44',32),'hex'),
        pg_catalog.current_setting('test.media_accepted_at')::timestamptz,
        quarantine_id
    )
$$;

CREATE FUNCTION pg_temp.accept_selector_conflict(quarantine_id uuid)
RETURNS TABLE (
    decision text,
    receipt_id uuid,
    parent_intent_id uuid,
    action_id uuid,
    action_event_id uuid,
    action_event_document jsonb
)
LANGUAGE sql VOLATILE SECURITY INVOKER SET search_path = '' AS $$
    SELECT * FROM media.accept_dmd_trigger_v1(
        '40000000-0000-4000-8000-00000000000a', 'site-primary', 7,
        'a6300000-0000-4000-8000-000000000110',
        'a6300000-0000-4000-8000-000000000111',
        'a6300000-0000-4000-8000-000000000112',
        'a6300000-0000-4000-8000-000000000113',
        'a6300000-0000-4000-8000-000000000114',
        'a6300000-0000-4000-8000-000000000115',
        'a6300000-0000-4000-8000-000000000116',
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.media_trigger_document')::jsonb,
            '{trigger_id}', pg_catalog.to_jsonb('tok_qrstuvwxyzABCDEF'::text)
        ),
        pg_catalog.current_setting('test.media_action_document')::jsonb,
        pg_catalog.decode(pg_catalog.repeat('13',32),'hex'),
        pg_catalog.decode(pg_catalog.repeat('24',32),'hex'),
        pg_catalog.repeat('35',32),
        pg_catalog.decode(pg_catalog.repeat('46',32),'hex'),
        pg_catalog.current_setting('test.media_accepted_at')::timestamptz,
        quarantine_id
    )
$$;

CREATE FUNCTION pg_temp.claim_primary(
    observed_claim_hash bytea,
    quarantine_id uuid,
    reconciliation_id uuid,
    claimed_at timestamptz
) RETURNS TABLE (
    decision text,
    claim_hash bytea,
    work_document jsonb,
    result_document jsonb,
    completed_at timestamptz
)
LANGUAGE sql VOLATILE SECURITY INVOKER SET search_path = '' AS $$
    SELECT * FROM media.claim_session_action_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7,
        'a6300000-0000-4000-8000-000000000012',
        'a6300000-0000-4000-8000-000000000015',
        observed_claim_hash, quarantine_id, reconciliation_id, claimed_at
    )
$$;

CREATE FUNCTION pg_temp.complete_primary(
    observed_claim_hash bytea,
    observed_result_hash bytea,
    observed_result_document jsonb,
    completed_at_value timestamptz,
    quarantine_id uuid,
    reconciliation_id uuid
) RETURNS TABLE (
    decision text,
    result_document jsonb,
    completed_at timestamptz
)
LANGUAGE sql VOLATILE SECURITY INVOKER SET search_path = '' AS $$
    SELECT * FROM media.complete_session_action_v1(
        '40000000-0000-4000-8000-00000000000a',
        'a6300000-0000-4000-8000-000000000012',
        'a6300000-0000-4000-8000-000000000015',
        'a6300000-0000-4000-8000-000000000016',
        observed_claim_hash, observed_result_hash, observed_result_document,
        completed_at_value, quarantine_id, reconciliation_id
    )
$$;

REVOKE ALL ON FUNCTION pg_temp.accept_primary(bytea,bytea,uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION pg_temp.accept_selector_conflict(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION pg_temp.claim_primary(bytea,uuid,uuid,timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION pg_temp.complete_primary(
    bytea,bytea,jsonb,timestamptz,uuid,uuid
) FROM PUBLIC;

DO $grant_temp$
DECLARE temp_schema text; role_name text;
BEGIN
    SELECT nspname INTO STRICT temp_schema
      FROM pg_namespace WHERE oid = pg_my_temp_schema();
    FOREACH role_name IN ARRAY ARRAY[
        'svc_media_gateway', 'svc_routing', 'owner_media', 'owner_messaging'
    ] LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', temp_schema, role_name);
        EXECUTE format(
            'GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO %I',
            temp_schema, role_name
        );
        EXECUTE format(
            'GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO %I',
            temp_schema, role_name
        );
    END LOOP;
    EXECUTE format(
        'GRANT EXECUTE ON FUNCTION %I.accept_primary(bytea,bytea,uuid) TO svc_media_gateway',
        temp_schema
    );
    EXECUTE format(
        'GRANT EXECUTE ON FUNCTION %I.accept_selector_conflict(uuid) TO svc_media_gateway',
        temp_schema
    );
    EXECUTE format(
        'GRANT EXECUTE ON FUNCTION %I.claim_primary(bytea,uuid,uuid,timestamptz) TO svc_media_gateway',
        temp_schema
    );
    EXECUTE format(
        'GRANT EXECUTE ON FUNCTION %I.complete_primary(bytea,bytea,jsonb,timestamptz,uuid,uuid) TO svc_media_gateway',
        temp_schema
    );
END;
$grant_temp$;

SELECT pg_temp.assert_true(
    (SELECT namespace_owner.rolname = 'owner_media'
       FROM pg_namespace AS namespace
       JOIN pg_roles AS namespace_owner ON namespace_owner.oid = namespace.nspowner
      WHERE namespace.nspname = 'media')
    AND (SELECT NOT role.rolcanlogin AND NOT role.rolinherit
                    AND NOT role.rolsuper AND NOT role.rolcreatedb
                    AND NOT role.rolcreaterole AND NOT role.rolreplication
                    AND NOT role.rolbypassrls
           FROM pg_roles AS role WHERE role.rolname = 'owner_media')
    AND (SELECT NOT role.rolcanlogin AND NOT role.rolinherit
                    AND NOT role.rolsuper AND NOT role.rolcreatedb
                    AND NOT role.rolcreaterole AND NOT role.rolreplication
                    AND NOT role.rolbypassrls
           FROM pg_roles AS role WHERE role.rolname = 'svc_media_gateway')
    AND pg_has_role('app_migrator', 'owner_media', 'MEMBER')
    AND NOT pg_has_role('svc_media_gateway', 'owner_media', 'MEMBER'),
    'media owner and runtime are isolated NOLOGIN NOBYPASSRLS roles'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
          FROM (VALUES
              ('identity_registry'), ('dmd_trigger_receipts'),
              ('delivery_intents'), ('session_actions'),
              ('semantic_quarantines'), ('reconciliation_items')
          ) AS expected(table_name)
          LEFT JOIN pg_class AS relation ON relation.relname = expected.table_name
          LEFT JOIN pg_namespace AS namespace
            ON namespace.oid = relation.relnamespace
           AND namespace.nspname = 'media'
          LEFT JOIN pg_roles AS owner_role ON owner_role.oid = relation.relowner
         WHERE relation.oid IS NULL OR relation.relkind NOT IN ('r', 'p')
            OR owner_role.rolname IS DISTINCT FROM 'owner_media'
            OR NOT relation.relrowsecurity OR NOT relation.relforcerowsecurity
    ),
    'all six media tables belong to owner_media and have ENABLE plus FORCE RLS'
);

SELECT pg_temp.assert_true(
    has_function_privilege(
        'svc_media_gateway',
        'media.accept_dmd_trigger_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,jsonb,jsonb,bytea,bytea,text,bytea,timestamptz,uuid)',
        'EXECUTE'
    )
    AND has_function_privilege(
        'svc_media_gateway',
        'media.claim_session_action_v1(uuid,text,bigint,uuid,uuid,bytea,uuid,uuid,timestamptz)',
        'EXECUTE'
    )
    AND has_function_privilege(
        'svc_media_gateway',
        'media.complete_session_action_v1(uuid,uuid,uuid,uuid,bytea,bytea,jsonb,timestamptz,uuid,uuid)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'svc_routing',
        'media.accept_dmd_trigger_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,jsonb,jsonb,bytea,bytea,text,bytea,timestamptz,uuid)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'anon',
        'media.claim_session_action_v1(uuid,text,bigint,uuid,uuid,bytea,uuid,uuid,timestamptz)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'authenticated',
        'media.complete_session_action_v1(uuid,uuid,uuid,uuid,bytea,bytea,jsonb,timestamptz,uuid,uuid)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'service_role',
        'media.accept_dmd_trigger_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,jsonb,jsonb,bytea,bytea,text,bytea,timestamptz,uuid)',
        'EXECUTE'
    ),
    'only svc_media_gateway receives the bounded repository RPCs'
);

SELECT pg_temp.assert_true(
    (
        SELECT count(*) = 3
           AND bool_and(procedure.prosecdef)
           AND bool_and(procedure.provolatile = 'v')
           AND bool_and(owner_role.rolname = 'owner_media')
           AND bool_and(EXISTS (
                SELECT 1 FROM unnest(procedure.proconfig) AS setting
                 WHERE setting LIKE 'search_path=%'
                   AND setting NOT LIKE '%public%'
                   AND setting NOT LIKE '%$user%'
           ))
          FROM pg_proc AS procedure
          JOIN pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
          JOIN pg_roles AS owner_role ON owner_role.oid = procedure.proowner
         WHERE namespace.nspname = 'media'
           AND procedure.proname IN (
               'accept_dmd_trigger_v1',
               'claim_session_action_v1',
               'complete_session_action_v1'
           )
    ),
    'media repository RPCs are volatile fixed-search-path owner definers'
);

SELECT pg_temp.assert_true((
    WITH definition AS (
        SELECT lower(pg_get_functiondef(
            'media.accept_dmd_trigger_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,jsonb,jsonb,bytea,bytea,text,bytea,timestamptz,uuid)'::regprocedure
        )) AS body
    )
    SELECT body NOT LIKE '%pg_catalog.least(%'
       AND body NOT LIKE '%pg_catalog.greatest(%'
       AND body LIKE '%when trigger_selector_lock <= idempotency_selector_lock%'
       AND body LIKE '%when trigger_selector_lock >= idempotency_selector_lock%'
      FROM definition
), 'selector advisory locks use deterministic schema-safe CASE ordering');

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1 FROM information_schema.tables AS table_row
         WHERE table_row.table_schema = 'media'
           AND (
               has_table_privilege(
                   'svc_media_gateway',
                   format('%I.%I', table_row.table_schema, table_row.table_name),
                   'SELECT'
               )
               OR has_table_privilege(
                   'svc_media_gateway',
                   format('%I.%I', table_row.table_schema, table_row.table_name),
                   'INSERT'
               )
               OR has_table_privilege(
                   'svc_media_gateway',
                   format('%I.%I', table_row.table_schema, table_row.table_name),
                   'UPDATE'
               )
               OR has_table_privilege(
                   'svc_media_gateway',
                   format('%I.%I', table_row.table_schema, table_row.table_name),
                   'DELETE'
               )
           )
    )
    AND NOT has_table_privilege('svc_media_gateway', 'messaging.outbox', 'SELECT')
    AND NOT has_table_privilege('svc_media_gateway', 'messaging.outbox', 'INSERT'),
    'media runtime is RPC-only and cannot bypass atomic media or outbox writes'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1 FROM information_schema.columns
         WHERE table_schema = 'media'
           AND column_name IN (
               'raw_body', 'raw_payload', 'body', 'sdp', 'uri', 'sip_uri',
               'tel_uri', 'ip_address', 'phone_number', 'msisdn',
               'credential', 'password', 'secret', 'rtp_payload',
               'packet_count', 'billable_seconds', 'price', 'amount', 'cdr'
           )
    )
    AND NOT EXISTS (
        SELECT 1 FROM information_schema.tables
         WHERE table_schema = 'media'
           AND table_name ~ '(cdr|billing|ledger|price)'
           AND table_name NOT IN (
               'cdr_records', 'cdr_lineage_heads',
               'playback_final_cdr_authorizations'
           )
    ),
    'non-CDR media durability contains no raw signaling/media, credential, CDR, or billing columns'
);

SELECT pg_temp.assert_true(
    EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conrelid = 'messaging.outbox'::regclass
           AND conname = 'outbox_media_action_shape'
           AND pg_get_constraintdef(oid) LIKE '%media.action_requested.v1%'
           AND pg_get_constraintdef(oid) LIKE '%media.action_completed.v1%'
           AND pg_get_constraintdef(oid) LIKE '%deployment_epoch IS NOT NULL%'
    )
    AND EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conrelid = 'messaging.outbox'::regclass
           AND conname = 'outbox_dispatch_epoch_shape'
           AND pg_get_constraintdef(oid) LIKE '%media.action_requested.v1%'
           AND pg_get_constraintdef(oid) LIKE '%campaigns.run.requested.v1%'
           AND pg_get_constraintdef(oid) LIKE '%deployment_epoch IS NOT NULL%'
           AND pg_get_constraintdef(oid) LIKE '%deployment_epoch >= 1%'
    ),
    'media action topics are closed, epoch-bound generic outbox topics'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
          FROM (VALUES
              ('identity_registry', 'media_identity_reject_mutation'),
              ('dmd_trigger_receipts', 'dmd_receipt_reject_mutation'),
              ('semantic_quarantines', 'media_quarantine_reject_mutation'),
              ('delivery_intents', 'media_intent_guard_update'),
              ('delivery_intents', 'media_intent_reject_delete'),
              ('session_actions', 'media_action_guard_update'),
              ('session_actions', 'media_action_reject_delete'),
              ('reconciliation_items', 'media_reconciliation_guard_update'),
              ('reconciliation_items', 'media_reconciliation_reject_delete')
          ) AS expected(table_name, trigger_name)
          LEFT JOIN pg_trigger AS trigger_row
            ON trigger_row.tgname = expected.trigger_name
           AND trigger_row.tgrelid = format('media.%I', expected.table_name)::regclass
           AND NOT trigger_row.tgisinternal
         WHERE trigger_row.oid IS NULL
    ),
    'immutable evidence and bounded state transitions have database guards'
);

CREATE TEMPORARY TABLE media_finance_snapshot AS
SELECT
    (SELECT count(*) FROM billing.ledger_transactions) AS ledger_transactions,
    (SELECT count(*) FROM billing.wallet_holds) AS wallet_holds,
    (SELECT count(*) FROM billing.provider_cdrs) AS provider_cdrs;

SELECT pg_catalog.set_config('app.deployment_id', '', true);
SELECT pg_catalog.set_config('app.tenant_id', '', true);
SELECT pg_catalog.set_config('app.actor_id', '', true);
SELECT pg_catalog.set_config('app.request_id', '', true);
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate(
    $sql$SELECT * FROM media.accept_dmd_trigger_v1(
        '40000000-0000-4000-8000-00000000000a', 'site-primary', 7,
        'a6300000-0000-4000-8000-000000000010',
        'a6300000-0000-4000-8000-000000000011',
        'a6300000-0000-4000-8000-000000000012',
        'a6300000-0000-4000-8000-000000000013',
        'a6300000-0000-4000-8000-000000000014',
        'a6300000-0000-4000-8000-000000000015',
        'a6300000-0000-4000-8000-000000000016',
        '{}'::jsonb, '{}'::jsonb,
        decode(repeat('11',32),'hex'), decode(repeat('22',32),'hex'),
        repeat('33',32), decode(repeat('44',32),'hex'),
        statement_timestamp(), 'a6300000-0000-4000-8000-000000000019'
    )$sql$,
    '42501',
    'accept requires deployment, tenant, actor, and request context'
);
RESET ROLE;

SELECT pg_catalog.set_config(
    'app.deployment_id', '30000000-0000-4000-8000-000000000001', true
);
SELECT pg_catalog.set_config(
    'app.tenant_id', '40000000-0000-4000-8000-00000000000a', true
);
SELECT pg_catalog.set_config(
    'app.actor_id', '95000000-0000-4000-8000-00000000000a', true
);
SELECT pg_catalog.set_config(
    'app.request_id', 'a6300000-0000-4000-8000-000000000001', true
);

SET LOCAL ROLE owner_messaging;
SELECT pg_temp.assert_sqlstate(
    $sql$INSERT INTO messaging.outbox (
        deployment_id, tenant_id, id, aggregate_type, aggregate_id,
        topic, partition_key, payload, deployment_epoch
    ) VALUES (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'd6300000-0000-4000-8000-000000000010',
        'campaign',
        'd6300000-0000-4000-8000-000000000011',
        'campaigns.run.requested.v1',
        '40000000-0000-4000-8000-00000000000a:d6300000-0000-4000-8000-000000000011',
        pg_catalog.convert_to('{}', 'UTF8'),
        NULL
    )$sql$,
    '23514',
    'campaign dispatch cannot lose its required deployment epoch'
);
INSERT INTO messaging.outbox (
    deployment_id, tenant_id, id, aggregate_type, aggregate_id,
    topic, partition_key, payload, deployment_epoch
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'd6300000-0000-4000-8000-000000000012',
    'campaign',
    'd6300000-0000-4000-8000-000000000013',
    'campaigns.run.requested.v1',
    '40000000-0000-4000-8000-00000000000a:d6300000-0000-4000-8000-000000000013',
    pg_catalog.convert_to('{}', 'UTF8'),
    7
);
INSERT INTO messaging.outbox (
    deployment_id, tenant_id, id, aggregate_type, aggregate_id,
    topic, partition_key, payload, deployment_epoch
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'd6300000-0000-4000-8000-000000000014',
    'webhook',
    'd6300000-0000-4000-8000-000000000015',
    'webhooks.pending.v1',
    '40000000-0000-4000-8000-00000000000a:d6300000-0000-4000-8000-000000000015',
    pg_catalog.convert_to('{}', 'UTF8'),
    NULL
);
RESET ROLE;
SET LOCAL ROLE owner_media;
SELECT pg_temp.assert_sqlstate(
    $sql$INSERT INTO messaging.outbox (
        deployment_id, tenant_id, id, aggregate_type, aggregate_id,
        topic, partition_key, payload, deployment_epoch
    ) VALUES (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'e6300000-0000-4000-8000-000000000010',
        'media_action',
        'e6300000-0000-4000-8000-000000000011',
        'media.action_requested.v1',
        '40000000-0000-4000-8000-00000000000a:e6300000-0000-4000-8000-000000000011',
        pg_catalog.convert_to('{}', 'UTF8'),
        NULL
    )$sql$,
    '23514',
    'media action outbox cannot lose its required deployment epoch'
);
RESET ROLE;

SELECT pg_temp.assert_true(
    (SELECT deployment_epoch = 7
       FROM messaging.outbox
      WHERE id = 'd6300000-0000-4000-8000-000000000012'
        AND aggregate_id = 'd6300000-0000-4000-8000-000000000013'
        AND aggregate_type = 'campaign'
        AND topic = 'campaigns.run.requested.v1')
    AND (SELECT deployment_epoch IS NULL
       FROM messaging.outbox
      WHERE id = 'd6300000-0000-4000-8000-000000000014'
        AND aggregate_id = 'd6300000-0000-4000-8000-000000000015'
        AND aggregate_type = 'webhook'
        AND topic = 'webhooks.pending.v1'),
    'fenced topics require a positive epoch while non-fenced topics retain NULL'
);
SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_sqlstate(
    'SELECT * FROM media.accept_dmd_trigger_v1(
        ''40000000-0000-4000-8000-00000000000a'', ''site-primary'', 7,
        ''a6300000-0000-4000-8000-000000000010'',
        ''a6300000-0000-4000-8000-000000000011'',
        ''a6300000-0000-4000-8000-000000000012'',
        ''a6300000-0000-4000-8000-000000000013'',
        ''a6300000-0000-4000-8000-000000000014'',
        ''a6300000-0000-4000-8000-000000000015'',
        ''a6300000-0000-4000-8000-000000000016'',
        ''{}''::jsonb, ''{}''::jsonb,
        decode(repeat(''11'',32),''hex''), decode(repeat(''22'',32),''hex''),
        repeat(''33'',32), decode(repeat(''44'',32),''hex''),
        statement_timestamp(), ''a6300000-0000-4000-8000-000000000019''
    )',
    '42501',
    'non-media runtime cannot invoke the media repository'
);
RESET ROLE;

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate(
    'SELECT count(*) FROM media.session_actions',
    '42501', 'media runtime cannot read durable work directly'
);
SELECT pg_catalog.set_config(
    'app.tenant_id', '40000000-0000-4000-8000-00000000000b', true
);
SELECT pg_temp.assert_sqlstate(
    'SELECT * FROM pg_temp.accept_primary(
        decode(repeat(''11'',32),''hex''),
        decode(repeat(''22'',32),''hex''),
        ''a6300000-0000-4000-8000-000000000019''
    )',
    '42501',
    'tenant parameter cannot override authenticated transaction context'
);
SELECT pg_catalog.set_config(
    'app.tenant_id', '40000000-0000-4000-8000-00000000000a', true
);
SELECT pg_temp.assert_sqlstate(
    $sql$SELECT * FROM media.accept_dmd_trigger_v1(
        '40000000-0000-4000-8000-00000000000a', 'site-primary', 7,
        'a6300000-0000-4000-8000-000000000070',
        'a6300000-0000-4000-8000-000000000071',
        'a6300000-0000-4000-8000-000000000072',
        'a6300000-0000-4000-8000-000000000073',
        'a6300000-0000-4000-8000-000000000074',
        'a6300000-0000-4000-8000-000000000075',
        'a6300000-0000-4000-8000-000000000076',
        current_setting('test.media_trigger_document')::jsonb
            || jsonb_build_object('raw_sdp', 'v=0'),
        current_setting('test.media_action_document')::jsonb,
        decode(repeat('11',32),'hex'), decode(repeat('22',32),'hex'),
        repeat('33',32), decode(repeat('44',32),'hex'),
        current_setting('test.media_accepted_at')::timestamptz,
        'a6300000-0000-4000-8000-000000000079'
    )$sql$,
    '22023',
    'extra raw SDP material is rejected before persistence'
);

SELECT pg_temp.assert_true((
    SELECT decision = 'new'
       AND receipt_id = 'a6300000-0000-4000-8000-000000000010'
       AND parent_intent_id = 'a6300000-0000-4000-8000-000000000011'
       AND action_id = 'a6300000-0000-4000-8000-000000000012'
       AND action_event_id = 'a6300000-0000-4000-8000-000000000015'
       AND action_event_document ->> 'session_id'
            = 'a6300000-0000-4000-8000-000000000013'
       AND action_event_document ->> 'claim_hash' = repeat('44',32)
      FROM pg_temp.accept_primary(
        decode(repeat('11',32),'hex'),
        decode(repeat('22',32),'hex'),
        'a6300000-0000-4000-8000-000000000019'
      )
), 'accepted trigger atomically returns canonical durable action identity');

SELECT pg_temp.assert_true((
    SELECT decision = 'same_hash_replay'
       AND receipt_id = 'a6300000-0000-4000-8000-000000000010'
       AND action_id = 'a6300000-0000-4000-8000-000000000012'
       AND action_event_id = 'a6300000-0000-4000-8000-000000000015'
      FROM pg_temp.accept_primary(
        decode(repeat('11',32),'hex'),
        decode(repeat('22',32),'hex'),
        'a6300000-0000-4000-8000-000000000019'
      )
), 'exact trigger replay returns original canonical identities');

SELECT pg_temp.assert_true((
    SELECT decision = 'different_hash_quarantined'
       AND receipt_id IS NULL AND action_id IS NULL
       AND action_event_document IS NULL
      FROM pg_temp.accept_primary(
        decode(repeat('12',32),'hex'),
        decode(repeat('23',32),'hex'),
        'a6300000-0000-4000-8000-000000000020'
      )
), 'same selectors with changed semantic/request hashes are quarantined');

SELECT pg_temp.assert_true((
    SELECT decision = 'different_hash_quarantined'
      FROM pg_temp.accept_selector_conflict(
        'a6300000-0000-4000-8000-000000000021'
      )
), 'idempotency selector collision with changed trigger is quarantined');

SELECT pg_temp.assert_true((
    SELECT decision = 'different_hash_quarantined'
      FROM pg_temp.accept_selector_conflict(
        'a6300000-0000-4000-8000-000000000022'
      )
), 'same selector conflict replay is side-effect-free success');
RESET ROLE;

SELECT pg_temp.assert_true(
    (SELECT count(*) = 7 FROM media.identity_registry
      WHERE action_id = 'a6300000-0000-4000-8000-000000000012'
        AND identity_kind NOT IN ('semantic_quarantine','reconciliation_item'))
    AND (SELECT count(*) = 1 FROM media.dmd_trigger_receipts
      WHERE tenant_id = '40000000-0000-4000-8000-00000000000a'
        AND id IN (
            'a6300000-0000-4000-8000-000000000010',
            'a6300000-0000-4000-8000-000000000110'
        ))
    AND (SELECT count(*) = 1 FROM media.session_actions
      WHERE tenant_id = '40000000-0000-4000-8000-00000000000a'
        AND id IN (
            'a6300000-0000-4000-8000-000000000012',
            'a6300000-0000-4000-8000-000000000112'
        ))
    AND (SELECT count(*) = 2 FROM media.semantic_quarantines
      WHERE action_id = 'a6300000-0000-4000-8000-000000000012'
        AND phase = 'trigger_accept')
    AND (SELECT count(*) = 1 FROM messaging.outbox
      WHERE aggregate_id = 'a6300000-0000-4000-8000-000000000012'
        AND topic = 'media.action_requested.v1'),
    'accept/replay/conflict preserves one aggregate, one requested effect, two conflicts'
);

SELECT pg_temp.assert_true((
    SELECT outbox.aggregate_type = 'media_action'
       AND outbox.partition_key = action.tenant_id::text || ':' || action.id::text
       AND outbox.deployment_epoch = 7
       AND outbox.created_at = action.created_at
       AND extensions.digest(outbox.payload, 'sha256')
            = action.action_outbox_payload_hash
       AND convert_from(outbox.payload, 'UTF8')::jsonb @>
            jsonb_build_object(
                'event_id', action.action_event_id,
                'event_type', 'media.action_requested',
                'schema_version', 1,
                'aggregate_id', action.id,
                'payload', jsonb_build_object(
                    'action_id', action.id,
                    'session_id', action.session_id,
                    'attempt_id', action.attempt_id,
                    'claim_sha256', encode(action.claim_hash, 'hex'),
                    'deployment_epoch', 7
                )
            )
       AND lower(convert_from(outbox.payload, 'UTF8')) !~
            '(raw_sdp|rtp_payload|origin_endpoint|destination_endpoint|password|secret|sip:|tel:)'
      FROM media.session_actions AS action
      JOIN messaging.outbox AS outbox
        ON outbox.deployment_id = action.deployment_id
       AND outbox.tenant_id = action.tenant_id
       AND outbox.id = action.action_outbox_id
     WHERE action.id = 'a6300000-0000-4000-8000-000000000012'
), 'requested outbox is hash-bound, epoch-fenced, contract-shaped, and token-only');

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true((
    SELECT decision = 'new'
       AND action_id = 'b6300000-0000-4000-8000-000000000012'
       AND action_event_id = 'b6300000-0000-4000-8000-000000000015'
      FROM media.accept_dmd_trigger_v1(
        '40000000-0000-4000-8000-00000000000a', 'site-primary', 7,
        'b6300000-0000-4000-8000-000000000010',
        'b6300000-0000-4000-8000-000000000011',
        'b6300000-0000-4000-8000-000000000012',
        'b6300000-0000-4000-8000-000000000013',
        'b6300000-0000-4000-8000-000000000014',
        'b6300000-0000-4000-8000-000000000015',
        'b6300000-0000-4000-8000-000000000016',
        current_setting('test.media_trigger_document')::jsonb
            || jsonb_build_object(
                'trigger_id', 'tok_pendingActionAlpha',
                'idempotency_key', 'idem_pendingActionAlpha',
                'correlation_id', 'correlation_pending_alpha'
            ),
        current_setting('test.media_action_document')::jsonb,
        decode(repeat('61',32),'hex'),
        decode(repeat('62',32),'hex'),
        repeat('63',32),
        decode(repeat('64',32),'hex'),
        current_setting('test.media_accepted_at')::timestamptz,
        'b6300000-0000-4000-8000-000000000019'
      )
), 'first independent pending action is accepted');

SELECT pg_temp.assert_true((
    SELECT decision = 'new'
       AND action_id = 'c6300000-0000-4000-8000-000000000012'
       AND action_event_id = 'c6300000-0000-4000-8000-000000000015'
      FROM media.accept_dmd_trigger_v1(
        '40000000-0000-4000-8000-00000000000a', 'site-primary', 7,
        'c6300000-0000-4000-8000-000000000010',
        'c6300000-0000-4000-8000-000000000011',
        'c6300000-0000-4000-8000-000000000012',
        'c6300000-0000-4000-8000-000000000013',
        'c6300000-0000-4000-8000-000000000014',
        'c6300000-0000-4000-8000-000000000015',
        'c6300000-0000-4000-8000-000000000016',
        current_setting('test.media_trigger_document')::jsonb
            || jsonb_build_object(
                'trigger_id', 'tok_pendingActionBravo',
                'idempotency_key', 'idem_pendingActionBravo',
                'correlation_id', 'correlation_pending_bravo'
            ),
        current_setting('test.media_action_document')::jsonb,
        decode(repeat('71',32),'hex'),
        decode(repeat('72',32),'hex'),
        repeat('73',32),
        decode(repeat('74',32),'hex'),
        current_setting('test.media_accepted_at')::timestamptz,
        'c6300000-0000-4000-8000-000000000019'
      )
), 'second independent pending action survives nullable result-outbox uniqueness');

SELECT pg_temp.assert_sqlstate(
    $sql$SELECT * FROM media.complete_session_action_v1(
        '40000000-0000-4000-8000-00000000000a',
        'b6300000-0000-4000-8000-000000000012',
        'b6300000-0000-4000-8000-000000000015',
        'b6300000-0000-4000-8000-000000000016',
        decode(repeat('64',32),'hex'),
        decode(repeat('65',32),'hex'),
        current_setting('test.media_result_document')::jsonb,
        statement_timestamp(),
        'b6300000-0000-4000-8000-000000000020',
        'b6300000-0000-4000-8000-000000000021'
    )$sql$,
    '23514',
    'completion before a durable claim is rejected without an effect'
);
RESET ROLE;

SELECT pg_temp.assert_true(
    (SELECT count(*) = 2
       FROM media.session_actions
      WHERE id IN (
            'b6300000-0000-4000-8000-000000000012',
            'c6300000-0000-4000-8000-000000000012'
      )
        AND state = 'pending'
        AND claimed_at IS NULL
        AND completed_at IS NULL
        AND result_hash IS NULL
        AND result_document IS NULL
        AND result_outbox_id IS NULL)
    AND (SELECT count(*) = 2
       FROM messaging.outbox
      WHERE aggregate_id IN (
            'b6300000-0000-4000-8000-000000000012',
            'c6300000-0000-4000-8000-000000000012'
      )
        AND topic = 'media.action_requested.v1')
    AND NOT EXISTS (
        SELECT 1
          FROM messaging.outbox
         WHERE aggregate_id = 'b6300000-0000-4000-8000-000000000012'
           AND topic = 'media.action_completed.v1'
    ),
    'two actions coexist pending and completion-before-claim leaves no result outbox'
);

SELECT pg_catalog.set_config(
    'test.media_secondary_claimed_at', statement_timestamp()::text, true
);
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true((
    SELECT decision = 'claimed'
       AND claim_hash = decode(repeat('74',32),'hex')
       AND result_document IS NULL
       AND completed_at IS NULL
      FROM media.claim_session_action_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7,
        'c6300000-0000-4000-8000-000000000012',
        'c6300000-0000-4000-8000-000000000015',
        decode(repeat('74',32),'hex'),
        'c6300000-0000-4000-8000-000000000020',
        'c6300000-0000-4000-8000-000000000021',
        current_setting('test.media_secondary_claimed_at')::timestamptz
      )
), 'secondary action records a durable claim before completion');
RESET ROLE;

SELECT pg_catalog.set_config(
    'test.media_unknown_result_document',
    pg_catalog.jsonb_build_object(
        'outcome', 'unknown',
        'session_state', 'unknown',
        'canonical_error', 'media_session_outcome_unknown',
        'reconciliation_required', true
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.media_secondary_completed_at', statement_timestamp()::text, true
);
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true((
    SELECT decision = 'applied'
       AND result_document
            = current_setting('test.media_unknown_result_document')::jsonb
       AND completed_at
            = current_setting('test.media_secondary_completed_at')::timestamptz
      FROM media.complete_session_action_v1(
        '40000000-0000-4000-8000-00000000000a',
        'c6300000-0000-4000-8000-000000000012',
        'c6300000-0000-4000-8000-000000000015',
        'c6300000-0000-4000-8000-000000000016',
        decode(repeat('74',32),'hex'),
        decode(repeat('75',32),'hex'),
        current_setting('test.media_unknown_result_document')::jsonb,
        current_setting('test.media_secondary_completed_at')::timestamptz,
        'c6300000-0000-4000-8000-000000000022',
        'c6300000-0000-4000-8000-000000000023'
      )
), 'unknown completion is applied once and requests reconciliation');
RESET ROLE;

SELECT pg_temp.assert_true(
    (SELECT state = 'completed'
            AND result_hash = decode(repeat('75',32),'hex')
            AND result_document
                = current_setting('test.media_unknown_result_document')::jsonb
            AND completed_at
                = current_setting('test.media_secondary_completed_at')::timestamptz
            AND result_outbox_id = 'c6300000-0000-4000-8000-000000000016'
       FROM media.session_actions
      WHERE id = 'c6300000-0000-4000-8000-000000000012')
    AND (SELECT state = 'reconciliation' AND completed_at IS NULL
       FROM media.delivery_intents
      WHERE id = 'c6300000-0000-4000-8000-000000000011')
    AND (SELECT count(*) = 1
       FROM media.reconciliation_items
      WHERE id = 'c6300000-0000-4000-8000-000000000023'
        AND action_id = 'c6300000-0000-4000-8000-000000000012'
        AND reason_code = 'result_unknown'
        AND observed_event_id = 'c6300000-0000-4000-8000-000000000016'
        AND state = 'open')
    AND (SELECT count(*) = 1
       FROM messaging.outbox
      WHERE id = 'c6300000-0000-4000-8000-000000000016'
        AND aggregate_id = 'c6300000-0000-4000-8000-000000000012'
        AND topic = 'media.action_completed.v1'
        AND deployment_epoch = 7
        AND convert_from(payload, 'UTF8')::jsonb @> jsonb_build_object(
            'payload', jsonb_build_object(
                'outcome', 'unknown',
                'session_state', 'unknown',
                'reconciliation_required', true
            )
        )),
    'unknown result preserves completed action evidence and one open result_unknown item'
);
SELECT pg_catalog.set_config(
    'test.media_claimed_at', statement_timestamp()::text, true
);
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true((
    SELECT decision = 'different_hash_quarantined'
       AND work_document IS NULL AND result_document IS NULL
      FROM pg_temp.claim_primary(
        decode(repeat('99',32),'hex'),
        'a6300000-0000-4000-8000-000000000023',
        'a6300000-0000-4000-8000-000000000033',
        current_setting('test.media_claimed_at')::timestamptz
      )
), 'changed action claim hash is quarantined before any effect claim');

SELECT pg_temp.assert_true((
    SELECT decision = 'claimed'
       AND claim_hash = decode(repeat('44',32),'hex')
       AND work_document -> 'action'
            = current_setting('test.media_action_document')::jsonb
       AND result_document IS NULL AND completed_at IS NULL
      FROM pg_temp.claim_primary(
        decode(repeat('44',32),'hex'),
        'a6300000-0000-4000-8000-000000000024',
        'a6300000-0000-4000-8000-000000000034',
        current_setting('test.media_claimed_at')::timestamptz
      )
), 'first exact claim commits executing state before media I/O');

SELECT pg_temp.assert_true((
    SELECT decision = 'in_flight_unknown'
       AND claim_hash = decode(repeat('44',32),'hex')
       AND work_document IS NOT NULL
       AND result_document IS NULL
      FROM pg_temp.claim_primary(
        decode(repeat('44',32),'hex'),
        'a6300000-0000-4000-8000-000000000025',
        'a6300000-0000-4000-8000-000000000035',
        current_setting('test.media_claimed_at')::timestamptz
      )
), 'executing replay is an unknown outcome and never reclaims media I/O');

SELECT pg_temp.assert_true((
    SELECT decision = 'in_flight_unknown'
      FROM pg_temp.claim_primary(
        decode(repeat('44',32),'hex'),
        'a6300000-0000-4000-8000-000000000026',
        'a6300000-0000-4000-8000-000000000036',
        current_setting('test.media_claimed_at')::timestamptz
      )
), 'repeated executing replay reuses the durable reconciliation item');
RESET ROLE;

SELECT pg_temp.assert_true(
    (SELECT state = 'reconciliation'
            AND claimed_at = current_setting('test.media_claimed_at')::timestamptz
       FROM media.session_actions
      WHERE id = 'a6300000-0000-4000-8000-000000000012')
    AND (SELECT state = 'reconciliation' FROM media.delivery_intents
      WHERE id = 'a6300000-0000-4000-8000-000000000011')
    AND (SELECT count(*) = 1 FROM media.reconciliation_items
      WHERE action_id = 'a6300000-0000-4000-8000-000000000012'
        AND reason_code = 'in_flight_replay' AND state = 'open')
    AND (SELECT count(*) = 1 FROM media.semantic_quarantines
      WHERE action_id = 'a6300000-0000-4000-8000-000000000012'
        AND phase = 'action_claim'
        AND stored_claim_hash = decode(repeat('44',32),'hex')
        AND observed_claim_hash = decode(repeat('99',32),'hex')),
    'claim conflict is isolated and executing replay is durably reconciled once'
);

SELECT pg_catalog.set_config(
    'test.media_completed_at', statement_timestamp()::text, true
);
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true((
    SELECT decision = 'applied'
       AND result_document = current_setting('test.media_result_document')::jsonb
       AND completed_at = current_setting('test.media_completed_at')::timestamptz
      FROM pg_temp.complete_primary(
        decode(repeat('44',32),'hex'),
        decode(repeat('55',32),'hex'),
        current_setting('test.media_result_document')::jsonb,
        current_setting('test.media_completed_at')::timestamptz,
        'a6300000-0000-4000-8000-000000000027',
        'a6300000-0000-4000-8000-000000000037'
      )
), 'completion atomically applies the canonical action result');

SELECT pg_temp.assert_true((
    SELECT decision = 'replay'
       AND result_document = current_setting('test.media_result_document')::jsonb
       AND completed_at = current_setting('test.media_completed_at')::timestamptz
      FROM pg_temp.complete_primary(
        decode(repeat('44',32),'hex'),
        decode(repeat('55',32),'hex'),
        current_setting('test.media_result_document')::jsonb,
        current_setting('test.media_completed_at')::timestamptz,
        'a6300000-0000-4000-8000-000000000027',
        'a6300000-0000-4000-8000-000000000037'
      )
), 'exact completion replay is a no-op returning the original result');

SELECT pg_temp.assert_true((
    SELECT decision = 'completed_replay'
       AND result_document = current_setting('test.media_result_document')::jsonb
       AND completed_at = current_setting('test.media_completed_at')::timestamptz
      FROM pg_temp.claim_primary(
        decode(repeat('44',32),'hex'),
        'a6300000-0000-4000-8000-000000000028',
        'a6300000-0000-4000-8000-000000000038',
        current_setting('test.media_completed_at')::timestamptz
      )
), 'claim replay after completion returns durable result without media I/O');

SELECT pg_temp.assert_true((
    SELECT decision = 'different_hash_quarantined'
       AND result_document = jsonb_build_object(
            'outcome', 'quarantined',
            'session_state', 'unknown',
            'canonical_error', 'idempotency_conflict',
            'reconciliation_required', true
       )
      FROM pg_temp.complete_primary(
        decode(repeat('44',32),'hex'),
        decode(repeat('88',32),'hex'),
        jsonb_build_object(
            'outcome', 'rejected',
            'session_state', 'rejected',
            'canonical_error', 'integration_permanently_rejected',
            'reconciliation_required', false
        ),
        current_setting('test.media_completed_at')::timestamptz,
        'a6300000-0000-4000-8000-000000000029',
        'a6300000-0000-4000-8000-000000000039'
      )
), 'different completion result is quarantined with generic canonical output');

SELECT pg_temp.assert_true((
    SELECT decision = 'different_hash_quarantined'
      FROM pg_temp.complete_primary(
        decode(repeat('44',32),'hex'),
        decode(repeat('88',32),'hex'),
        jsonb_build_object(
            'outcome', 'rejected',
            'session_state', 'rejected',
            'canonical_error', 'integration_permanently_rejected',
            'reconciliation_required', false
        ),
        current_setting('test.media_completed_at')::timestamptz,
        'a6300000-0000-4000-8000-000000000030',
        'a6300000-0000-4000-8000-000000000040'
      )
), 'completion conflict replay does not duplicate quarantine or reconciliation');
RESET ROLE;

SELECT pg_temp.assert_true(
    (SELECT state = 'completed'
            AND result_hash = decode(repeat('55',32),'hex')
            AND result_document = current_setting('test.media_result_document')::jsonb
            AND completed_at = current_setting('test.media_completed_at')::timestamptz
            AND result_outbox_id = 'a6300000-0000-4000-8000-000000000016'
       FROM media.session_actions
      WHERE id = 'a6300000-0000-4000-8000-000000000012')
    AND (SELECT state = 'completed'
            AND completed_at = current_setting('test.media_completed_at')::timestamptz
       FROM media.delivery_intents
      WHERE id = 'a6300000-0000-4000-8000-000000000011')
    AND (SELECT count(*) = 1 FROM media.semantic_quarantines
      WHERE action_id = 'a6300000-0000-4000-8000-000000000012'
        AND phase = 'action_complete'
        AND stored_result_hash = decode(repeat('55',32),'hex')
        AND observed_result_hash = decode(repeat('88',32),'hex'))
    AND (SELECT count(*) = 1 FROM media.reconciliation_items
      WHERE action_id = 'a6300000-0000-4000-8000-000000000012'
        AND reason_code = 'result_quarantined' AND state = 'open')
    AND (SELECT count(*) = 1 FROM media.reconciliation_items
      WHERE action_id = 'a6300000-0000-4000-8000-000000000012'
        AND reason_code = 'in_flight_replay' AND state = 'resolved'),
    'completion conflict preserves canonical result and creates one open reconciliation'
);

SELECT pg_temp.assert_true((
    SELECT outbox.aggregate_type = 'media_action'
       AND outbox.aggregate_id = action.id
       AND outbox.topic = 'media.action_completed.v1'
       AND outbox.partition_key = action.tenant_id::text || ':' || action.id::text
       AND outbox.deployment_epoch = action.deployment_epoch
       AND outbox.created_at = action.completed_at
       AND extensions.digest(outbox.payload, 'sha256')
            = action.result_outbox_payload_hash
       AND convert_from(outbox.payload, 'UTF8')::jsonb @>
            jsonb_build_object(
                'event_id', action.result_event_id,
                'event_type', 'media.action_completed',
                'schema_version', 1,
                'aggregate_id', action.id,
                'payload', jsonb_build_object(
                    'action_id', action.id,
                    'result_sha256', repeat('55',32),
                    'outcome', 'accepted',
                    'session_state', 'active',
                    'reconciliation_required', false
                )
            )
       AND lower(convert_from(outbox.payload, 'UTF8')) !~
            '(cdr|billable|price|amount|packet|raw_sdp|rtp_payload|password|secret|sip:|tel:)'
      FROM media.session_actions AS action
      JOIN messaging.outbox AS outbox
        ON outbox.deployment_id = action.deployment_id
       AND outbox.tenant_id = action.tenant_id
       AND outbox.id = action.result_outbox_id
     WHERE action.id = 'a6300000-0000-4000-8000-000000000012'
), 'one completed outbox is hash-bound action evidence, never a CDR');

SELECT pg_temp.assert_true(
    (SELECT count(*) = 1 FROM messaging.outbox
      WHERE aggregate_id = 'a6300000-0000-4000-8000-000000000012'
        AND topic = 'media.action_requested.v1')
    AND (SELECT count(*) = 1 FROM messaging.outbox
      WHERE aggregate_id = 'a6300000-0000-4000-8000-000000000012'
        AND topic = 'media.action_completed.v1')
    AND NOT EXISTS (
        SELECT 1 FROM messaging.outbox
         WHERE aggregate_id = 'a6300000-0000-4000-8000-000000000012'
           AND topic = 'media.cdr_received.v1'
    )
    AND (SELECT ledger_transactions = (SELECT count(*) FROM billing.ledger_transactions)
            AND wallet_holds = (SELECT count(*) FROM billing.wallet_holds)
            AND provider_cdrs = (SELECT count(*) FROM billing.provider_cdrs)
       FROM media_finance_snapshot),
    'media action persistence emits no CDR and performs no billing or ledger write'
);

SET LOCAL ROLE owner_media;
SELECT pg_temp.assert_sqlstate(
    $sql$UPDATE media.identity_registry
             SET identity_kind = 'media_attempt'
           WHERE identity_id = 'a6300000-0000-4000-8000-000000000010'$sql$,
    '55000', 'identity registry evidence is append-only even for owner'
);
SELECT pg_temp.assert_sqlstate(
    $sql$UPDATE media.session_actions
             SET result_hash = decode(repeat('aa',32),'hex')
           WHERE id = 'a6300000-0000-4000-8000-000000000012'$sql$,
    '23514', 'canonical action result cannot be mutated outside bounded RPC'
);
SELECT pg_temp.assert_sqlstate(
    $sql$DELETE FROM media.session_actions
           WHERE id = 'b6300000-0000-4000-8000-000000000012'$sql$,
    '55000', 'session action DELETE is rejected even for the table owner'
);
SELECT pg_catalog.set_config('app.media_transition', 'on', true);
SELECT pg_temp.assert_sqlstate(
    $sql$UPDATE media.session_actions
             SET updated_at = created_at - interval '1 microsecond'
           WHERE id = 'b6300000-0000-4000-8000-000000000012'$sql$,
    '23514', 'session action timestamp cannot regress even with transition mode enabled'
);
SELECT pg_catalog.set_config('app.media_transition', 'off', true);
SELECT pg_temp.assert_true(
    (SELECT state = 'pending'
            AND claimed_at IS NULL
            AND completed_at IS NULL
            AND updated_at = created_at
       FROM media.session_actions
      WHERE id = 'b6300000-0000-4000-8000-000000000012'),
    'failed DELETE and timestamp regression preserve the original pending action'
);
SELECT pg_catalog.set_config(
    'app.tenant_id', '40000000-0000-4000-8000-00000000000b', true
);
SELECT pg_temp.assert_true(
    (SELECT count(*) = 0 FROM media.session_actions),
    'FORCE RLS hides tenant A media rows from owner under tenant B context'
);
RESET ROLE;

ROLLBACK;
