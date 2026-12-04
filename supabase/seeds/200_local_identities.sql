BEGIN;

-- LOCAL/CI only. auth.users are provisioned by the GoTrue Admin API one-shot
-- before this seed runs. No password or API-key plaintext is present here.
INSERT INTO platform.tenants (
    id, deployment_id, tenant_code, tenant_type, legal_name, trade_name,
    status, risk_score, jurisdiction_profile, duplicate_risk_policy
) VALUES
    (
        '40000000-0000-4000-8000-00000000000c',
        '30000000-0000-4000-8000-000000000001',
        'tenant-pending', 'direct', 'Synthetic Pending Tenant Ltd.',
        'Pending Tenant', 'pending', 20, 'TR', 'review'
    ),
    (
        '40000000-0000-4000-8000-00000000000d',
        '30000000-0000-4000-8000-000000000001',
        'tenant-suspended', 'direct', 'Synthetic Suspended Tenant Ltd.',
        'Suspended Tenant', 'suspended', 80, 'TR', 'block'
    );

INSERT INTO iam.profiles (
    id, display_name_ciphertext, email_masked, locale, status,
    created_at, updated_at
) VALUES
    ('70000000-0000-4000-8000-000000000001', '{"alg":"local-fixture","ref":"enc://profile/platform-admin"}', 'p***@sms.example.invalid', 'tr-TR', 'active', '2026-01-01 09:00:00+03', '2026-01-01 09:00:00+03'),
    ('70000000-0000-4000-8000-000000000002', '{"alg":"local-fixture","ref":"enc://profile/owner"}', 'o***@tenant-a.sms.example.invalid', 'tr-TR', 'active', '2026-01-01 09:00:00+03', '2026-01-01 09:00:00+03'),
    ('70000000-0000-4000-8000-000000000003', '{"alg":"local-fixture","ref":"enc://profile/admin"}', 'a***@tenant-a.sms.example.invalid', 'tr-TR', 'active', '2026-01-01 09:00:00+03', '2026-01-01 09:00:00+03'),
    ('70000000-0000-4000-8000-000000000004', '{"alg":"local-fixture","ref":"enc://profile/finance"}', 'f***@tenant-a.sms.example.invalid', 'tr-TR', 'active', '2026-01-01 09:00:00+03', '2026-01-01 09:00:00+03'),
    ('70000000-0000-4000-8000-000000000005', '{"alg":"local-fixture","ref":"enc://profile/compliance"}', 'c***@tenant-a.sms.example.invalid', 'tr-TR', 'active', '2026-01-01 09:00:00+03', '2026-01-01 09:00:00+03'),
    ('70000000-0000-4000-8000-000000000006', '{"alg":"local-fixture","ref":"enc://profile/operator"}', 'o***@tenant-a.sms.example.invalid', 'tr-TR', 'active', '2026-01-01 09:00:00+03', '2026-01-01 09:00:00+03'),
    ('70000000-0000-4000-8000-000000000007', '{"alg":"local-fixture","ref":"enc://profile/analyst"}', 'a***@tenant-a.sms.example.invalid', 'tr-TR', 'active', '2026-01-01 09:00:00+03', '2026-01-01 09:00:00+03'),
    ('70000000-0000-4000-8000-000000000008', '{"alg":"local-fixture","ref":"enc://profile/developer"}', 'd***@tenant-a.sms.example.invalid', 'tr-TR', 'active', '2026-01-01 09:00:00+03', '2026-01-01 09:00:00+03');

INSERT INTO iam.roles (
    id, tenant_id, code, name, scope, description, is_system, status
) VALUES
    ('21000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', 'local_finance', 'Local Finance', 'tenant', 'Synthetic finance fixture role', false, 'active'),
    ('21000000-0000-4000-8000-000000000002', '40000000-0000-4000-8000-00000000000a', 'local_analyst', 'Local Analyst', 'tenant', 'Synthetic reporting fixture role', false, 'active'),
    ('21000000-0000-4000-8000-000000000003', '40000000-0000-4000-8000-00000000000a', 'local_developer', 'Local Developer', 'tenant', 'Synthetic integration fixture role', false, 'active');

INSERT INTO iam.role_permissions (role_id, permission_id)
SELECT '21000000-0000-4000-8000-000000000001'::uuid, permission.id
  FROM iam.permissions AS permission
 WHERE permission.code IN ('tenant.read', 'message.read', 'audit.read');
INSERT INTO iam.role_permissions (role_id, permission_id)
SELECT '21000000-0000-4000-8000-000000000002'::uuid, permission.id
  FROM iam.permissions AS permission
 WHERE permission.code IN ('tenant.read', 'message.read', 'campaigns.read', 'audit.read');
INSERT INTO iam.role_permissions (role_id, permission_id)
SELECT '21000000-0000-4000-8000-000000000003'::uuid, permission.id
  FROM iam.permissions AS permission
 WHERE permission.code IN (
    'tenant.read', 'message.read', 'message.send',
    'iam.api_key.read', 'iam.api_key.manage',
    'iam.service_account.read', 'iam.service_account.manage',
    'messaging.webhook.read', 'messaging.webhook.manage',
    'storage.read', 'storage.write'
 );

INSERT INTO iam.memberships (
    id, user_id, tenant_id, role_id, role_tenant_id, status,
    valid_from, invited_by, modified_by, created_at, updated_at
) VALUES
    ('71000000-0000-4000-8000-000000000001', '70000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '20000000-0000-4000-8000-000000000001', NULL, 'active', '2026-01-01 09:00:00+03', '70000000-0000-4000-8000-000000000001', '70000000-0000-4000-8000-000000000001', '2026-01-01 09:00:00+03', '2026-01-01 09:00:00+03'),
    ('71000000-0000-4000-8000-000000000002', '70000000-0000-4000-8000-000000000002', '40000000-0000-4000-8000-00000000000a', '20000000-0000-4000-8000-000000000001', NULL, 'active', '2026-01-01 09:00:00+03', '70000000-0000-4000-8000-000000000001', '70000000-0000-4000-8000-000000000001', '2026-01-01 09:00:00+03', '2026-01-01 09:00:00+03'),
    ('71000000-0000-4000-8000-000000000003', '70000000-0000-4000-8000-000000000003', '40000000-0000-4000-8000-00000000000a', '20000000-0000-4000-8000-000000000002', NULL, 'active', '2026-01-01 09:00:00+03', '70000000-0000-4000-8000-000000000001', '70000000-0000-4000-8000-000000000001', '2026-01-01 09:00:00+03', '2026-01-01 09:00:00+03'),
    ('71000000-0000-4000-8000-000000000004', '70000000-0000-4000-8000-000000000004', '40000000-0000-4000-8000-00000000000a', '21000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', 'active', '2026-01-01 09:00:00+03', '70000000-0000-4000-8000-000000000001', '70000000-0000-4000-8000-000000000001', '2026-01-01 09:00:00+03', '2026-01-01 09:00:00+03'),
    ('71000000-0000-4000-8000-000000000005', '70000000-0000-4000-8000-000000000005', '40000000-0000-4000-8000-00000000000a', '20000000-0000-4000-8000-000000000103', NULL, 'active', '2026-01-01 09:00:00+03', '70000000-0000-4000-8000-000000000001', '70000000-0000-4000-8000-000000000001', '2026-01-01 09:00:00+03', '2026-01-01 09:00:00+03'),
    ('71000000-0000-4000-8000-000000000006', '70000000-0000-4000-8000-000000000006', '40000000-0000-4000-8000-00000000000a', '20000000-0000-4000-8000-000000000003', NULL, 'active', '2026-01-01 09:00:00+03', '70000000-0000-4000-8000-000000000001', '70000000-0000-4000-8000-000000000001', '2026-01-01 09:00:00+03', '2026-01-01 09:00:00+03'),
    ('71000000-0000-4000-8000-000000000007', '70000000-0000-4000-8000-000000000007', '40000000-0000-4000-8000-00000000000a', '21000000-0000-4000-8000-000000000002', '40000000-0000-4000-8000-00000000000a', 'active', '2026-01-01 09:00:00+03', '70000000-0000-4000-8000-000000000001', '70000000-0000-4000-8000-000000000001', '2026-01-01 09:00:00+03', '2026-01-01 09:00:00+03'),
    ('71000000-0000-4000-8000-000000000008', '70000000-0000-4000-8000-000000000008', '40000000-0000-4000-8000-00000000000a', '21000000-0000-4000-8000-000000000003', '40000000-0000-4000-8000-00000000000a', 'active', '2026-01-01 09:00:00+03', '70000000-0000-4000-8000-000000000001', '70000000-0000-4000-8000-000000000001', '2026-01-01 09:00:00+03', '2026-01-01 09:00:00+03');

INSERT INTO iam.api_keys (
    id, tenant_id, service_account_id, visible_prefix, secret_hash,
    hash_key_version, scopes, ip_allowlist, created_by, created_at
) VALUES (
    '72000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '50000000-0000-4000-8000-00000000000a',
    :'local_api_key_visible_prefix',
    pg_catalog.decode(:'local_api_key_digest_hex', 'hex'),
    1,
    ARRAY['message.read', 'tenant.read']::text[],
    ARRAY['127.0.0.1/32'::cidr, '172.16.0.0/12'::cidr],
    '70000000-0000-4000-8000-000000000002',
    '2026-01-01 09:00:00+03'
);

COMMIT;
