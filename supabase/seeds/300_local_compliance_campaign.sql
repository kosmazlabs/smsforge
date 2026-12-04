BEGIN;

-- Synthetic compliance, template, campaign, and SMPP fixtures. The SMPP
-- variable is a bcrypt hash produced by the private seed runner; plaintext is
-- never persisted by this SQL.
INSERT INTO platform.brands (
    id, deployment_id, tenant_id, name, normalized_name, iys_code_token,
    brand_code, status, created_at, updated_at
) VALUES (
    '80000000-0000-4000-8000-000000000001',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'Synthetic Local Brand', 'synthetic local brand',
    pg_catalog.decode(repeat('80', 32), 'hex'), 'LOCALBRAND', 'active',
    '2026-01-01 09:05:00+03', '2026-01-01 09:05:00+03'
);

INSERT INTO compliance.sender_headers (
    id, deployment_id, tenant_id, normalized_value, display_value, status,
    created_by, submitted_at, decided_at, created_at, updated_at
) VALUES
    ('81000000-0000-4000-8000-000000000001', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', 'LOCALSMS', 'LOCALSMS', 'under_review', '70000000-0000-4000-8000-000000000002', '2026-01-01 09:10:00+03', NULL, '2026-01-01 09:05:00+03', '2026-01-01 09:10:00+03'),
    ('81000000-0000-4000-8000-000000000002', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', 'REJECTED', 'REJECTED', 'under_review', '70000000-0000-4000-8000-000000000002', '2026-01-01 09:10:00+03', NULL, '2026-01-01 09:05:00+03', '2026-01-01 09:10:00+03');

INSERT INTO compliance.header_reviews (
    id, deployment_id, tenant_id, header_id, reviewer_actor_id, decision,
    reason_code, reason_text, policy_version, request_id, created_at
) VALUES
    ('81100000-0000-4000-8000-000000000001', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '81000000-0000-4000-8000-000000000001', '70000000-0000-4000-8000-000000000005', 'approve', 'fixture_approved', 'Synthetic ownership evidence accepted.', 'local-policy-v1', '81100000-0000-4000-8000-000000000101', '2026-01-01 09:15:00+03'),
    ('81100000-0000-4000-8000-000000000002', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '81000000-0000-4000-8000-000000000002', '70000000-0000-4000-8000-000000000005', 'reject', 'fixture_rejected', 'Synthetic ownership evidence rejected.', 'local-policy-v1', '81100000-0000-4000-8000-000000000102', '2026-01-01 09:15:00+03');

INSERT INTO compliance.verified_domains (
    id, deployment_id, tenant_id, normalized_domain, verification_method,
    challenge_token_hash, verification_status, status, verified_at, created_by,
    submitted_at, decided_at, created_at, updated_at
) VALUES
    ('81200000-0000-4000-8000-000000000001', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', 'approved.example.invalid', 'dns_txt', pg_catalog.decode(repeat('81', 32), 'hex'), 'verified', 'under_review', '2026-01-01 09:12:00+03', '70000000-0000-4000-8000-000000000002', '2026-01-01 09:10:00+03', NULL, '2026-01-01 09:05:00+03', '2026-01-01 09:10:00+03'),
    ('81200000-0000-4000-8000-000000000002', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', 'rejected.example.invalid', 'well_known_file', pg_catalog.decode(repeat('82', 32), 'hex'), 'failed', 'under_review', NULL, '70000000-0000-4000-8000-000000000002', '2026-01-01 09:10:00+03', NULL, '2026-01-01 09:05:00+03', '2026-01-01 09:10:00+03');

INSERT INTO compliance.domain_reviews (
    id, deployment_id, tenant_id, domain_id, reviewer_actor_id, decision,
    reason_code, reason_text, policy_version, request_id, created_at
) VALUES
    ('81300000-0000-4000-8000-000000000001', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '81200000-0000-4000-8000-000000000001', '70000000-0000-4000-8000-000000000005', 'approve', 'fixture_approved', 'Synthetic DNS proof accepted.', 'local-policy-v1', '81300000-0000-4000-8000-000000000101', '2026-01-01 09:15:00+03'),
    ('81300000-0000-4000-8000-000000000002', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '81200000-0000-4000-8000-000000000002', '70000000-0000-4000-8000-000000000005', 'reject', 'fixture_rejected', 'Synthetic proof did not match.', 'local-policy-v1', '81300000-0000-4000-8000-000000000102', '2026-01-01 09:15:00+03');

INSERT INTO compliance.iys_consents (
    id, deployment_id, tenant_id, brand_id, recipient_token, consent_type,
    status, consent_occurred_at, observed_at, cache_expires_at, source,
    source_change_id, created_at, updated_at
) VALUES
    ('82000000-0000-4000-8000-000000000001', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '80000000-0000-4000-8000-000000000001', pg_catalog.decode(repeat('91', 32), 'hex'), 'MESAJ', 'ONAY', '2026-01-01 08:00:00+03', '2026-01-01 08:01:00+03', '2099-12-31 23:59:59+03', 'iys_pull', 'local-onay-1', '2026-01-01 08:01:00+03', '2026-01-01 08:01:00+03'),
    ('82000000-0000-4000-8000-000000000002', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '80000000-0000-4000-8000-000000000001', pg_catalog.decode(repeat('92', 32), 'hex'), 'MESAJ', 'RET', '2026-01-01 08:00:00+03', '2026-01-01 08:01:00+03', '2099-12-31 23:59:59+03', 'iys_pull', 'local-ret-1', '2026-01-01 08:01:00+03', '2026-01-01 08:01:00+03');

-- repeat('93', 32) is the deterministic unknown-consent recipient token. Its
-- intentional absence from iys_consents exercises fail-closed UNKNOWN logic.
INSERT INTO iam.esign_sessions (
    id, deployment_id, tenant_id, user_id, auth_session_token, method,
    purpose, payload_scope_hash, certificate_fingerprint, issuer_token,
    serial_token, ocsp_status, tsa_hash, ip_binding_token,
    device_binding_token, verified_at, expires_at, created_at
) VALUES (
    '83000000-0000-4000-8000-000000000001',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '70000000-0000-4000-8000-000000000002',
    pg_catalog.decode(repeat('a1', 32), 'hex'), 'nes', 'campaign_send',
    pg_catalog.decode(repeat('a2', 32), 'hex'), pg_catalog.decode(repeat('a3', 32), 'hex'),
    pg_catalog.decode(repeat('a4', 32), 'hex'), pg_catalog.decode(repeat('a5', 32), 'hex'),
    'good', pg_catalog.decode(repeat('a6', 32), 'hex'), pg_catalog.decode(repeat('a7', 32), 'hex'),
    pg_catalog.decode(repeat('a8', 32), 'hex'), '2026-01-01 09:20:00+03',
    '2026-01-01 17:20:00+03', '2026-01-01 09:20:00+03'
);

INSERT INTO campaign.templates (
    id, deployment_id, tenant_id, brand_id, name, message_class, status,
    current_version, created_by, created_at, updated_at
) VALUES
    ('84000000-0000-4000-8000-000000000001', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '80000000-0000-4000-8000-000000000001', 'Local GSM7', 'transactional', 'active', 1, '70000000-0000-4000-8000-000000000006', '2026-01-01 09:25:00+03', '2026-01-01 09:25:00+03'),
    ('84000000-0000-4000-8000-000000000002', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '80000000-0000-4000-8000-000000000001', 'Local Turkish NLI', 'transactional', 'active', 1, '70000000-0000-4000-8000-000000000006', '2026-01-01 09:25:00+03', '2026-01-01 09:25:00+03'),
    ('84000000-0000-4000-8000-000000000003', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '80000000-0000-4000-8000-000000000001', 'Local UCS2', 'transactional', 'active', 1, '70000000-0000-4000-8000-000000000006', '2026-01-01 09:25:00+03', '2026-01-01 09:25:00+03'),
    ('84000000-0000-4000-8000-000000000004', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '80000000-0000-4000-8000-000000000001', 'Local Long Multipart', 'commercial', 'active', 1, '70000000-0000-4000-8000-000000000006', '2026-01-01 09:25:00+03', '2026-01-01 09:25:00+03');

INSERT INTO campaign.template_versions (
    id, deployment_id, tenant_id, template_id, version, body_ciphertext,
    body_hash, variable_schema, message_class, policy_version, created_by, created_at
) VALUES
    ('84100000-0000-4000-8000-000000000001', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '84000000-0000-4000-8000-000000000001', 1, '{"alg":"local-fixture","ref":"enc://template/gsm7"}', pg_catalog.decode(repeat('b1', 32), 'hex'), '{"fixture_encoding":"gsm7","type":"object"}', 'transactional', 'local-policy-v1', '70000000-0000-4000-8000-000000000006', '2026-01-01 09:25:00+03'),
    ('84100000-0000-4000-8000-000000000002', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '84000000-0000-4000-8000-000000000002', 1, '{"alg":"local-fixture","ref":"enc://template/tr-nli"}', pg_catalog.decode(repeat('b2', 32), 'hex'), '{"fixture_encoding":"gsm7_tr_nli","type":"object"}', 'transactional', 'local-policy-v1', '70000000-0000-4000-8000-000000000006', '2026-01-01 09:25:00+03'),
    ('84100000-0000-4000-8000-000000000003', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '84000000-0000-4000-8000-000000000003', 1, '{"alg":"local-fixture","ref":"enc://template/ucs2"}', pg_catalog.decode(repeat('b3', 32), 'hex'), '{"fixture_encoding":"ucs2","type":"object"}', 'transactional', 'local-policy-v1', '70000000-0000-4000-8000-000000000006', '2026-01-01 09:25:00+03'),
    ('84100000-0000-4000-8000-000000000004', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '84000000-0000-4000-8000-000000000004', 1, '{"alg":"local-fixture","ref":"enc://template/long"}', pg_catalog.decode(repeat('b4', 32), 'hex'), '{"fixture_encoding":"gsm7","fixture_segments":3,"type":"object"}', 'commercial', 'local-policy-v1', '70000000-0000-4000-8000-000000000006', '2026-01-01 09:25:00+03');

INSERT INTO campaign.template_reviews (
    id, deployment_id, tenant_id, template_version_id, decision,
    reviewer_actor_id, reason_code, reason_text, policy_version, request_id, created_at
)
SELECT
    ('84200000-0000-4000-8000-' || lpad(row_number() OVER (ORDER BY version.id)::text, 12, '0'))::uuid,
    version.deployment_id, version.tenant_id, version.id, 'approve',
    '70000000-0000-4000-8000-000000000005'::uuid, 'fixture_approved',
    'Synthetic local template approved.', 'local-policy-v1',
    ('84200000-0000-4000-8001-' || lpad(row_number() OVER (ORDER BY version.id)::text, 12, '0'))::uuid,
    '2026-01-01 09:30:00+03'::timestamptz
  FROM campaign.template_versions AS version
 WHERE version.id BETWEEN '84100000-0000-4000-8000-000000000001' AND '84100000-0000-4000-8000-000000000004';

INSERT INTO campaign.campaigns (
    id, deployment_id, tenant_id, brand_id, sender_header_id,
    template_version_id, authorization_session_id, name, message_class,
    timezone, state, review_required, requested_rate_tps, version, created_by,
    scheduled_at, started_at, completed_at, created_at, updated_at
) VALUES (
    '85000000-0000-4000-8000-000000000001',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '80000000-0000-4000-8000-000000000001',
    '81000000-0000-4000-8000-000000000001',
    '84100000-0000-4000-8000-000000000004',
    '83000000-0000-4000-8000-000000000001',
    'Synthetic Completed Campaign', 'commercial', 'Europe/Istanbul',
    'completed', true, 100, 6, '70000000-0000-4000-8000-000000000006',
    '2026-01-01 10:00:00+03', '2026-01-01 10:05:00+03',
    '2026-01-01 10:10:00+03', '2026-01-01 09:35:00+03',
    '2026-01-01 10:10:00+03'
);

INSERT INTO campaign.transitions (
    id, deployment_id, tenant_id, campaign_id, from_state, to_state,
    actor_id, reason_code, request_id, occurred_at
) VALUES
    ('85100000-0000-4000-8000-000000000001', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '85000000-0000-4000-8000-000000000001', 'draft', 'ready_for_review', '70000000-0000-4000-8000-000000000006', 'fixture_submit', '85100000-0000-4000-8001-000000000001', '2026-01-01 09:40:00+03'),
    ('85100000-0000-4000-8000-000000000002', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '85000000-0000-4000-8000-000000000001', 'ready_for_review', 'approved', '70000000-0000-4000-8000-000000000005', 'fixture_approve', '85100000-0000-4000-8001-000000000002', '2026-01-01 09:45:00+03'),
    ('85100000-0000-4000-8000-000000000003', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '85000000-0000-4000-8000-000000000001', 'approved', 'scheduled', '70000000-0000-4000-8000-000000000006', 'fixture_schedule', '85100000-0000-4000-8001-000000000003', '2026-01-01 09:50:00+03'),
    ('85100000-0000-4000-8000-000000000004', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '85000000-0000-4000-8000-000000000001', 'scheduled', 'running', '70000000-0000-4000-8000-000000000006', 'fixture_start', '85100000-0000-4000-8001-000000000004', '2026-01-01 10:05:00+03'),
    ('85100000-0000-4000-8000-000000000005', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '85000000-0000-4000-8000-000000000001', 'running', 'completed', '70000000-0000-4000-8000-000000000006', 'fixture_complete', '85100000-0000-4000-8001-000000000005', '2026-01-01 10:10:00+03');

INSERT INTO campaign.schedules (
    id, deployment_id, tenant_id, campaign_id, timezone, local_schedule,
    send_window_start, send_window_end, status, created_at, updated_at
) VALUES (
    '85200000-0000-4000-8000-000000000001',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '85000000-0000-4000-8000-000000000001', 'Europe/Istanbul',
    '{"fixture":"one-shot","local_time":"10:00"}', '09:00', '18:00',
    'completed', '2026-01-01 09:50:00+03', '2026-01-01 10:10:00+03'
);

INSERT INTO campaign.steps (
    id, deployment_id, tenant_id, campaign_id, sequence, delay_seconds,
    condition_ast, template_version_id, created_at
) VALUES (
    '85300000-0000-4000-8000-000000000001',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '85000000-0000-4000-8000-000000000001', 1, 0,
    '{"op":"always"}', '84100000-0000-4000-8000-000000000004',
    '2026-01-01 09:35:00+03'
);

INSERT INTO iam.smpp_systems (
    deployment_id, tenant_id, id, service_account_id, system_id,
    password_hash, brand_id, ip_allowlist, allowed_classes, max_tps,
    max_binds, window_size, status, password_rotated_at, created_by,
    created_at, updated_at
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '86000000-0000-4000-8000-000000000001',
    '50000000-0000-4000-8000-00000000000a', 'local_smpp',
    :'local_smpp_password_hash', '80000000-0000-4000-8000-000000000001',
    ARRAY['127.0.0.1/32'::cidr, '172.16.0.0/12'::cidr],
    ARRAY['transactional', 'otp']::text[], 100, 2, 20, 'active',
    '2026-01-01 09:30:00+03', '70000000-0000-4000-8000-000000000002',
    '2026-01-01 09:30:00+03', '2026-01-01 09:30:00+03'
);

INSERT INTO iam.smpp_system_headers (
    deployment_id, tenant_id, smpp_system_id, sender_header_id
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '86000000-0000-4000-8000-000000000001',
    '81000000-0000-4000-8000-000000000001'
);

COMMIT;
