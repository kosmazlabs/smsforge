\set ON_ERROR_STOP on
BEGIN;

-- 1. Privilege boundary: ONLY svc_compliance may execute the evaluator RPC.
DO $$
BEGIN
    IF pg_catalog.has_function_privilege('public', 'compliance.pipeline_evaluate_message_decision_v1(uuid,uuid)', 'EXECUTE')
       OR pg_catalog.has_function_privilege('anon', 'compliance.pipeline_evaluate_message_decision_v1(uuid,uuid)', 'EXECUTE')
       OR pg_catalog.has_function_privilege('authenticated', 'compliance.pipeline_evaluate_message_decision_v1(uuid,uuid)', 'EXECUTE')
       OR pg_catalog.has_function_privilege('service_role', 'compliance.pipeline_evaluate_message_decision_v1(uuid,uuid)', 'EXECUTE')
       OR pg_catalog.has_function_privilege('svc_control_api', 'compliance.pipeline_evaluate_message_decision_v1(uuid,uuid)', 'EXECUTE')
       OR pg_catalog.has_function_privilege('svc_ingest', 'compliance.pipeline_evaluate_message_decision_v1(uuid,uuid)', 'EXECUTE')
       OR pg_catalog.has_function_privilege('svc_billing', 'compliance.pipeline_evaluate_message_decision_v1(uuid,uuid)', 'EXECUTE')
       OR pg_catalog.has_function_privilege('svc_routing', 'compliance.pipeline_evaluate_message_decision_v1(uuid,uuid)', 'EXECUTE')
       OR pg_catalog.has_function_privilege('svc_dlr', 'compliance.pipeline_evaluate_message_decision_v1(uuid,uuid)', 'EXECUTE')
       OR pg_catalog.has_function_privilege('svc_archive', 'compliance.pipeline_evaluate_message_decision_v1(uuid,uuid)', 'EXECUTE') THEN
        RAISE EXCEPTION 'unexpected EXECUTE privilege on compliance.pipeline_evaluate_message_decision_v1';
    END IF;
    IF NOT pg_catalog.has_function_privilege('svc_compliance', 'compliance.pipeline_evaluate_message_decision_v1(uuid,uuid)', 'EXECUTE') THEN
        RAISE EXCEPTION 'svc_compliance missing EXECUTE privilege on compliance.pipeline_evaluate_message_decision_v1';
    END IF;
END;
$$;

-- 2. Prepare an isolated INTL tenant + approved header + accepted message + suppressed message
--    inside this rolled-back test transaction.
INSERT INTO platform.tenants (
    id, deployment_id, tenant_code, tenant_type, legal_name, trade_name,
    status, risk_score, jurisdiction_profile, duplicate_risk_policy
) VALUES (
    '40000000-0000-4000-8000-000000000820',
    '30000000-0000-4000-8000-000000000001',
    'tenant-intl-082',
    'direct',
    'Synthetic INTL Tenant Ltd.',
    'INTL Tenant',
    'active',
    0,
    'INTL',
    'allow'
);

INSERT INTO compliance.sender_headers (
    id, deployment_id, tenant_id, normalized_value, display_value, status, created_by,
    submitted_at, decided_at
) VALUES (
    '81000000-0000-4000-8000-000000000820',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-000000000820',
    'SMSFORGE',
    'SMSFORGE',
    'approved',
    '70000000-0000-4000-8000-000000000002',
    statement_timestamp() - interval '2 minutes',
    statement_timestamp() - interval '1 minute'
);

-- Set RLS scope for INTL tenant fixture setup
SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true),
       set_config('app.tenant_id', '40000000-0000-4000-8000-000000000820', true),
       set_config('app.actor_id', '70000000-0000-4000-8000-000000000002', true),
       set_config('app.request_id', '91000000-0000-4000-8000-000000000820', true);

-- Allowed INTL transactional message
INSERT INTO messaging.messages (
    deployment_id, tenant_id, id, sender_header_id, destination_token,
    encrypted_destination_ref, encrypted_body_ref, message_class,
    encoding, encoded_units, segments, state, request_hash
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-000000000820',
    '99000000-0000-4000-8000-000000000821',
    '81000000-0000-4000-8000-000000000820',
    decode(repeat('a1', 32), 'hex'),
    'enc://dest/821',
    'enc://body/821',
    'transactional',
    'gsm7', 16, 1, 'ACCEPTED',
    decode(repeat('b1', 32), 'hex')
);

-- Suppressed INTL message
INSERT INTO contacts.suppressions (
    deployment_id, tenant_id, msisdn_token, reason_code, source
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-000000000820',
    decode(repeat('a2', 32), 'hex'),
    'recipient_opt_out',
    'ret'
);

INSERT INTO messaging.messages (
    deployment_id, tenant_id, id, sender_header_id, destination_token,
    encrypted_destination_ref, encrypted_body_ref, message_class,
    encoding, encoded_units, segments, state, request_hash
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-000000000820',
    '99000000-0000-4000-8000-000000000822',
    '81000000-0000-4000-8000-000000000820',
    decode(repeat('a2', 32), 'hex'),
    'enc://dest/822',
    'enc://body/822',
    'transactional',
    'gsm7', 16, 1, 'ACCEPTED',
    decode(repeat('b2', 32), 'hex')
);

-- Switch RLS scope for TR tenant fixture setup
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);

-- TR message without e-sign session must fail closed (esign_required)
INSERT INTO messaging.messages (
    deployment_id, tenant_id, id, sender_header_id, destination_token,
    encrypted_destination_ref, encrypted_body_ref, message_class,
    encoding, encoded_units, segments, state, request_hash
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '99000000-0000-4000-8000-000000000823',
    '81000000-0000-4000-8000-000000000001',
    decode(repeat('a3', 32), 'hex'),
    'enc://dest/823',
    'enc://body/823',
    'transactional',
    'gsm7', 16, 1, 'ACCEPTED',
    decode(repeat('b3', 32), 'hex')
);

-- 3. Exercise evaluator under a real NOLOGIN-inherited compliance test role
CREATE ROLE sms_test_compliance_082 LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT svc_compliance TO sms_test_compliance_082;
SET LOCAL SESSION AUTHORIZATION sms_test_compliance_082;

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true),
       set_config('app.tenant_id', '40000000-0000-4000-8000-000000000820', true),
       set_config('app.actor_id', 'f1000000-0000-4000-8000-000000000001', true),
       set_config('app.request_id', '91000000-0000-4000-8000-000000000820', true);

-- Cross-tenant call must fail closed
DO $$
BEGIN
    PERFORM * FROM compliance.pipeline_evaluate_message_decision_v1(
        '40000000-0000-4000-8000-00000000000a',
        '99000000-0000-4000-8000-000000000823'
    );
    RAISE EXCEPTION 'cross-tenant compliance evaluation unexpectedly succeeded';
EXCEPTION WHEN insufficient_privilege THEN
    NULL;
END;
$$;

-- INTL allowed + idempotent replay produces identical snapshot_id
DO $$
DECLARE
    first_row record;
    replay_row record;
    suppressed_row record;
    tr_row record;
BEGIN
    SELECT * INTO first_row FROM compliance.pipeline_evaluate_message_decision_v1(
        '40000000-0000-4000-8000-000000000820',
        '99000000-0000-4000-8000-000000000821'
    );
    IF first_row.decision <> 'allow' OR first_row.reason_code <> 'policy_cleared' OR first_row.policy_version <> 'intl-policy-v1' THEN
        RAISE EXCEPTION 'expected INTL allow decision, got %', first_row;
    END IF;

    SELECT * INTO replay_row FROM compliance.pipeline_evaluate_message_decision_v1(
        '40000000-0000-4000-8000-000000000820',
        '99000000-0000-4000-8000-000000000821'
    );
    IF replay_row.snapshot_id IS DISTINCT FROM first_row.snapshot_id THEN
        RAISE EXCEPTION 'replay created duplicate compliance decision row';
    END IF;

    SELECT * INTO suppressed_row FROM compliance.pipeline_evaluate_message_decision_v1(
        '40000000-0000-4000-8000-000000000820',
        '99000000-0000-4000-8000-000000000822'
    );
    IF suppressed_row.decision <> 'block' OR suppressed_row.reason_code <> 'recipient_suppressed' THEN
        RAISE EXCEPTION 'expected recipient_suppressed block, got %', suppressed_row;
    END IF;

    -- Switch tenant scope to TR tenant and verify TR e-sign hard gate remains fail-closed
    PERFORM set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
    SELECT * INTO tr_row FROM compliance.pipeline_evaluate_message_decision_v1(
        '40000000-0000-4000-8000-00000000000a',
        '99000000-0000-4000-8000-000000000823'
    );
    IF tr_row.decision <> 'block' OR tr_row.reason_code <> 'esign_required' THEN
        RAISE EXCEPTION 'expected TR esign_required block, got %', tr_row;
    END IF;
END;
$$;

RESET SESSION AUTHORIZATION;
ROLLBACK;
