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
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO svc_control_api,svc_scheduler,service_role', temp_schema);
    EXECUTE format(
        'GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text), %I.assert_sqlstate(text,text,text) TO svc_control_api,svc_scheduler,service_role',
        temp_schema, temp_schema
    );
END;
$grant_temp$;

SELECT pg_temp.assert_true(
    has_function_privilege(
        'svc_control_api',
        'campaign.control_snapshot_material(uuid,uuid,uuid,uuid,uuid,uuid)',
        'EXECUTE'
    )
    AND has_function_privilege(
        'svc_control_api',
        'campaign.control_finalize_snapshot(uuid,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bigint,text,text,bytea,bigint,bigint,bigint,bigint,jsonb)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'service_role',
        'campaign.control_snapshot_material(uuid,uuid,uuid,uuid,uuid,uuid)',
        'EXECUTE'
    )
    AND NOT has_table_privilege('svc_control_api', 'contacts.contacts', 'SELECT')
    AND NOT has_table_privilege('svc_control_api', 'campaign.recipient_snapshots', 'INSERT'),
    'snapshot control runtime can invoke only ciphertext/evidence RPCs, not tables'
);

SELECT pg_temp.assert_true(
    has_function_privilege(
        'svc_scheduler',
        'campaign.scheduler_claim_due(uuid,uuid,uuid,uuid,bigint,integer)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'svc_control_api',
        'campaign.scheduler_claim_due(uuid,uuid,uuid,uuid,bigint,integer)',
        'EXECUTE'
    )
    AND NOT has_table_privilege('svc_scheduler', 'campaign.campaigns', 'SELECT')
    AND NOT has_table_privilege('svc_scheduler', 'campaign.schedules', 'UPDATE')
    AND NOT has_table_privilege('svc_scheduler', 'messaging.outbox', 'INSERT')
    AND NOT (SELECT rolbypassrls FROM pg_roles WHERE rolname = 'svc_scheduler')
    AND (SELECT rolbypassrls AND NOT rolcanlogin FROM pg_roles WHERE rolname = 'app_workflow_definer'),
    'scheduler runtime is NOBYPASSRLS and reaches a single BYPASSRLS NOLOGIN definer RPC'
);

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.actor_id', 'a4600000-0000-4000-8000-000000000001', true);
SELECT set_config('app.request_id', 'a4600000-0000-4000-8000-000000000002', true);

INSERT INTO contacts.contacts (
    id, deployment_id, tenant_id, msisdn_ciphertext, msisdn_token,
    first_name_ciphertext, attributes_ciphertext, source, status, created_by
) VALUES (
    'a4600000-0000-4000-8000-000000000030',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '{"v":1,"ciphertext":"opaque-msisdn"}',
    pg_catalog.decode(repeat('d1', 32), 'hex'),
    '{"v":1,"ciphertext":"opaque-first-name"}',
    '{"v":1,"ciphertext":"opaque-attributes"}',
    'manual', 'active', 'a4600000-0000-4000-8000-000000000001'
);

INSERT INTO contacts.segments (
    id, deployment_id, tenant_id, name, description, status,
    current_version, created_by
) VALUES (
    'a4600000-0000-4000-8000-000000000020',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'Phase 4 scheduler SQL test', 'bounded contact selector', 'active', 1,
    'a4600000-0000-4000-8000-000000000001'
);

INSERT INTO contacts.segment_versions (
    id, deployment_id, tenant_id, segment_id, version, rule_ast,
    rule_hash, estimated_count, created_by
) VALUES (
    'a4600000-0000-4000-8000-000000000021',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a4600000-0000-4000-8000-000000000020', 1,
    '{"op":"eq","field":"contact_id","value":"a4600000-0000-4000-8000-000000000030"}',
    pg_catalog.decode(repeat('d2', 32), 'hex'), 1,
    'a4600000-0000-4000-8000-000000000001'
);

INSERT INTO campaign.campaigns (
    id, deployment_id, tenant_id, brand_id, sender_header_id,
    template_version_id, authorization_session_id, name, message_class,
    timezone, state, review_required, requested_rate_tps, version, created_by
) VALUES (
    'a4600000-0000-4000-8000-000000000010',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '80000000-0000-4000-8000-000000000001',
    '81000000-0000-4000-8000-000000000001',
    '84100000-0000-4000-8000-000000000004',
    '83000000-0000-4000-8000-000000000001',
    'Phase 4 scheduled snapshot SQL test', 'commercial',
    'Europe/Istanbul', 'draft', true, 25, 1,
    'a4600000-0000-4000-8000-000000000001'
);

INSERT INTO campaign.campaign_variants (
    id, deployment_id, tenant_id, campaign_id, template_version_id, name, weight
) VALUES (
    'a4600000-0000-4000-8000-000000000040',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a4600000-0000-4000-8000-000000000010',
    '84100000-0000-4000-8000-000000000004',
    'Primary', 100
);

SET LOCAL ROLE svc_control_api;

SELECT pg_temp.assert_sqlstate(
    $$SELECT campaign.control_snapshot_material(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000b',
        'a4600000-0000-4000-8000-000000000001',
        'a4600000-0000-4000-8000-000000000002',
        'a4600000-0000-4000-8000-000000000010',
        'a4600000-0000-4000-8000-000000000021'
    )$$,
    '42501',
    'cross-tenant snapshot material argument cannot override transaction tenant'
);

SELECT pg_temp.assert_true(
    (
        WITH material AS (
            SELECT campaign.control_snapshot_material(
                '30000000-0000-4000-8000-000000000001',
                '40000000-0000-4000-8000-00000000000a',
                'a4600000-0000-4000-8000-000000000001',
                'a4600000-0000-4000-8000-000000000002',
                'a4600000-0000-4000-8000-000000000010',
                'a4600000-0000-4000-8000-000000000021'
            ) AS value
        )
        SELECT value ->> 'campaign_id' = 'a4600000-0000-4000-8000-000000000010'
           AND pg_catalog.jsonb_array_length(value -> 'contacts') = 1
           AND pg_catalog.jsonb_array_length(value -> 'variants') = 1
           AND value::text NOT LIKE '%+905%'
           AND value::text NOT LIKE '%first_name%Ayse%'
        FROM material
    ),
    'snapshot material is bounded ciphertext/token evidence without plaintext recipients'
);

SELECT pg_temp.assert_sqlstate(
    $$SELECT campaign.control_finalize_snapshot(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a4600000-0000-4000-8000-000000000001',
        'a4600000-0000-4000-8000-000000000002',
        'a4600000-0000-4000-8000-000000000050',
        'a4600000-0000-4000-8000-000000000010',
        'a4600000-0000-4000-8000-000000000021',
        '84100000-0000-4000-8000-000000000004',
        1, 'local-policy-v1', 'local-try-v1',
        pg_catalog.decode(repeat('d3', 32), 'hex'), 1, 1, 0, 0,
        '[{"contact_id":"a4600000-0000-4000-8000-000000000030",
           "variant_id":"a4600000-0000-4000-8000-000000000040",
           "recipient_token":"+905551112233",
           "variables_ciphertext":{"v":1,"ciphertext":"opaque"},
           "rendered_body_hash":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
           "quote_hash":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"}]'::jsonb
    )$$,
    '22023',
    'plaintext recipient cannot enter snapshot evidence'
);

SELECT pg_temp.assert_true(
    (
        campaign.control_finalize_snapshot(
            '30000000-0000-4000-8000-000000000001',
            '40000000-0000-4000-8000-00000000000a',
            'a4600000-0000-4000-8000-000000000001',
            'a4600000-0000-4000-8000-000000000002',
            'a4600000-0000-4000-8000-000000000050',
            'a4600000-0000-4000-8000-000000000010',
            'a4600000-0000-4000-8000-000000000021',
            '84100000-0000-4000-8000-000000000004',
            1, 'local-policy-v1', 'local-try-v1',
            pg_catalog.decode(repeat('d3', 32), 'hex'), 1, 1, 0, 0,
            pg_catalog.jsonb_build_array(pg_catalog.jsonb_build_object(
                'contact_id', 'a4600000-0000-4000-8000-000000000030',
                'variant_id', 'a4600000-0000-4000-8000-000000000040',
                'recipient_token', repeat('d1', 32),
                'variables_ciphertext', '{"v":1,"ciphertext":"opaque"}'::jsonb,
                'rendered_body_hash', repeat('d4', 32),
                'quote_hash', repeat('d5', 32)
            ))
        ) ->> 'eligible_count'
    )::bigint = 1,
    'valid snapshot finalization atomically persists one token-only recipient item'
);

SELECT pg_temp.assert_sqlstate(
    $$SELECT campaign.control_finalize_snapshot(
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a4600000-0000-4000-8000-000000000001',
        'a4600000-0000-4000-8000-000000000002',
        'a4600000-0000-4000-8000-000000000051',
        'a4600000-0000-4000-8000-000000000010',
        'a4600000-0000-4000-8000-000000000021',
        '84100000-0000-4000-8000-000000000004',
        1, 'local-policy-v1', 'local-try-v1',
        pg_catalog.decode(repeat('d3', 32), 'hex'), 1, 1, 0, 0,
        pg_catalog.jsonb_build_array(pg_catalog.jsonb_build_object(
            'contact_id', 'a4600000-0000-4000-8000-000000000030',
            'variant_id', 'a4600000-0000-4000-8000-000000000040',
            'recipient_token', repeat('d1', 32),
            'variables_ciphertext', '{"ciphertext":"opaque"}'::jsonb,
            'rendered_body_hash', repeat('d4', 32),
            'quote_hash', repeat('d5', 32)
        ))
    )$$,
    '55000',
    'a campaign cannot receive a second mutable snapshot'
);

RESET ROLE;

SELECT pg_catalog.set_config('app.phase4_transition_guard', 'allowed', true);
UPDATE campaign.campaigns
SET state = 'scheduled',
    version = version + 1,
    scheduled_at = pg_catalog.statement_timestamp() - interval '1 minute'
WHERE id = 'a4600000-0000-4000-8000-000000000010';

INSERT INTO campaign.schedules (
    id, deployment_id, tenant_id, campaign_id, timezone, local_schedule,
    send_window_start, send_window_end, next_run_at, status
) VALUES (
    'a4600000-0000-4000-8000-000000000060',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a4600000-0000-4000-8000-000000000010',
    'Europe/Istanbul', '{"test":"due"}', '09:00', '18:00',
    pg_catalog.statement_timestamp() - interval '1 minute', 'active'
);

SELECT set_config('app.tenant_id', '', true);
SELECT set_config('app.actor_id', 'a4600000-0000-4000-8000-000000000003', true);
SELECT set_config('app.request_id', 'a4600000-0000-4000-8000-000000000004', true);

SET LOCAL ROLE service_role;
SELECT pg_temp.assert_sqlstate(
    $$SELECT campaign.scheduler_claim_due(
        '30000000-0000-4000-8000-000000000001',
        'a4600000-0000-4000-8000-000000000003',
        'a4600000-0000-4000-8000-000000000004',
        'a4600000-0000-4000-8000-000000000005', 7, 25
    )$$,
    '42501',
    'browser-facing service role cannot invoke the deployment scheduler'
);
RESET ROLE;

SET LOCAL ROLE svc_scheduler;
SELECT pg_temp.assert_sqlstate(
    $$SELECT campaign.scheduler_claim_due(
        '30000000-0000-4000-8000-000000000099',
        'a4600000-0000-4000-8000-000000000003',
        'a4600000-0000-4000-8000-000000000004',
        'a4600000-0000-4000-8000-000000000005', 7, 25
    )$$,
    '42501',
    'scheduler cannot override its transaction deployment'
);

SELECT pg_temp.assert_true(
    pg_catalog.jsonb_array_length(campaign.scheduler_claim_due(
        '30000000-0000-4000-8000-000000000001',
        'a4600000-0000-4000-8000-000000000003',
        'a4600000-0000-4000-8000-000000000004',
        'a4600000-0000-4000-8000-000000000005', 7, 25
    )) = 1,
    'fresh primary epoch claims exactly one due campaign'
);

SELECT pg_temp.assert_true(
    pg_catalog.jsonb_array_length(campaign.scheduler_claim_due(
        '30000000-0000-4000-8000-000000000001',
        'a4600000-0000-4000-8000-000000000003',
        'a4600000-0000-4000-8000-000000000004',
        'a4600000-0000-4000-8000-000000000005', 7, 25
    )) = 0,
    'claimed schedule cannot be emitted twice'
);

SELECT pg_temp.assert_sqlstate(
    $$SELECT campaign.scheduler_claim_due(
        '30000000-0000-4000-8000-000000000001',
        'a4600000-0000-4000-8000-000000000003',
        'a4600000-0000-4000-8000-000000000004',
        'a4600000-0000-4000-8000-000000000005', 6, 25
    )$$,
    '55000',
    'deployment epoch rollback is rejected even when no schedule remains due'
);
RESET ROLE;

SELECT pg_temp.assert_true(
    (SELECT state = 'reserving' AND version = 3
       FROM campaign.campaigns
      WHERE id = 'a4600000-0000-4000-8000-000000000010')
    AND
    (SELECT status = 'completed' AND next_run_at IS NULL
       FROM campaign.schedules
      WHERE id = 'a4600000-0000-4000-8000-000000000060')
    AND
    (SELECT count(*) = 1
       FROM campaign.transitions
      WHERE campaign_id = 'a4600000-0000-4000-8000-000000000010'
        AND from_state = 'scheduled' AND to_state = 'reserving'
        AND reason_code = 'scheduler_due')
    AND
    (SELECT count(*) = 1
       FROM messaging.outbox
      WHERE aggregate_id = 'a4600000-0000-4000-8000-000000000010'
        AND aggregate_type = 'campaign'
        AND topic = 'campaigns.run.requested.v1'
        AND deployment_epoch = 7
        AND pg_catalog.convert_from(payload, 'UTF8')::jsonb #>> '{payload,site_id}'
            = 'a4600000-0000-4000-8000-000000000005'
        AND pg_catalog.convert_from(payload, 'UTF8') NOT LIKE '%msisdn%'
        AND pg_catalog.convert_from(payload, 'UTF8') NOT LIKE '%recipient_token%'
        AND pg_catalog.convert_from(payload, 'UTF8') NOT LIKE '%variables_ciphertext%'),
    'claim atomically transitions, completes schedule and emits one PII-free fenced event'
);

ROLLBACK;
