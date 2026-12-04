BEGIN;

-- One-shot, reviewed reference data.  Run with the migration connection after
-- migrations; this file intentionally fails on a second application.
INSERT INTO iam.permissions (id, code, name, scope, description) VALUES
    ('10000000-0000-4000-8000-000000000001', 'tenant.read',                'Tenant: read',                 'tenant', 'Read the active tenant'),
    ('10000000-0000-4000-8000-000000000002', 'tenant.manage',              'Tenant: manage',               'tenant', 'Change mutable tenant settings'),
    ('10000000-0000-4000-8000-000000000003', 'iam.membership.read',        'Membership: read',             'tenant', 'Read tenant memberships'),
    ('10000000-0000-4000-8000-000000000004', 'iam.membership.manage',      'Membership: manage',           'tenant', 'Invite, change, or revoke memberships'),
    ('10000000-0000-4000-8000-000000000005', 'iam.role.read',              'Role: read',                   'tenant', 'Read tenant roles'),
    ('10000000-0000-4000-8000-000000000006', 'iam.role.manage',            'Role: manage',                 'tenant', 'Manage tenant custom roles'),
    ('10000000-0000-4000-8000-000000000007', 'iam.service_account.read',   'Service account: read',        'tenant', 'Read service accounts'),
    ('10000000-0000-4000-8000-000000000008', 'iam.service_account.manage', 'Service account: manage',      'tenant', 'Manage service accounts'),
    ('10000000-0000-4000-8000-000000000009', 'iam.api_key.read',           'API key metadata: read',       'tenant', 'Read non-secret API key metadata'),
    ('10000000-0000-4000-8000-00000000000a', 'iam.api_key.manage',         'API key: manage',              'tenant', 'Issue, rotate, and revoke API keys'),
    ('10000000-0000-4000-8000-00000000000b', 'audit.read',                 'Audit: read',                  'tenant', 'Read tenant audit events');

INSERT INTO iam.roles (id, tenant_id, code, name, scope, description, is_system, status) VALUES
    ('20000000-0000-4000-8000-000000000001', NULL, 'tenant_owner',    'Tenant Owner',    'tenant', 'Full tenant administration', true, 'active'),
    ('20000000-0000-4000-8000-000000000002', NULL, 'tenant_admin',    'Tenant Admin',    'tenant', 'Tenant administration without role template mutation', true, 'active'),
    ('20000000-0000-4000-8000-000000000003', NULL, 'tenant_operator', 'Tenant Operator', 'tenant', 'Operational read access', true, 'active'),
    ('20000000-0000-4000-8000-000000000004', NULL, 'tenant_auditor',  'Tenant Auditor',  'tenant', 'Read memberships and audit evidence', true, 'active'),
    ('20000000-0000-4000-8000-000000000005', NULL, 'tenant_viewer',   'Tenant Viewer',   'tenant', 'Tenant summary read access', true, 'active');

-- Owner: all Phase 1 tenant permissions.
INSERT INTO iam.role_permissions (role_id, permission_id)
SELECT '20000000-0000-4000-8000-000000000001'::uuid, id
FROM iam.permissions
WHERE scope = 'tenant';

-- Admin: operational IAM, tenant, and audit administration.
INSERT INTO iam.role_permissions (role_id, permission_id)
SELECT '20000000-0000-4000-8000-000000000002'::uuid, id
FROM iam.permissions
WHERE code IN (
    'tenant.read', 'tenant.manage',
    'iam.membership.read', 'iam.membership.manage', 'iam.role.read',
    'iam.service_account.read', 'iam.service_account.manage',
    'iam.api_key.read', 'iam.api_key.manage', 'audit.read',
    'onboarding.read', 'onboarding.manage',
    'contacts.read', 'contacts.manage', 'contacts.import', 'contacts.export',
    'contacts.suppression.manage', 'storage.read', 'storage.write',
    'compliance.header.read', 'compliance.header.manage',
    'compliance.domain.read', 'compliance.domain.manage',
    'campaigns.read', 'campaigns.manage', 'campaigns.approve', 'campaigns.test_send',
    'templates.read', 'templates.manage', 'templates.approve',
    'segments.read', 'segments.manage',
    'compliance.consent.read', 'compliance.consent.manage'
);

INSERT INTO iam.role_permissions (role_id, permission_id)
SELECT '20000000-0000-4000-8000-000000000003'::uuid, id
FROM iam.permissions
WHERE code IN (
    'tenant.read', 'iam.service_account.read', 'iam.api_key.read',
    'onboarding.read', 'contacts.read', 'contacts.manage', 'contacts.import',
    'storage.read', 'storage.write', 'compliance.header.read',
    'compliance.domain.read',
    'campaigns.read', 'campaigns.manage', 'campaigns.test_send',
    'templates.read', 'segments.read', 'compliance.consent.read'
);

INSERT INTO iam.role_permissions (role_id, permission_id)
SELECT '20000000-0000-4000-8000-000000000004'::uuid, id
FROM iam.permissions
WHERE code IN (
    'tenant.read', 'iam.membership.read', 'iam.role.read', 'audit.read',
    'onboarding.read', 'contacts.read', 'storage.read',
    'compliance.header.read', 'compliance.domain.read',
    'campaigns.read', 'templates.read', 'segments.read', 'compliance.consent.read'
);

INSERT INTO iam.role_permissions (role_id, permission_id)
SELECT '20000000-0000-4000-8000-000000000005'::uuid, id
FROM iam.permissions
WHERE code IN (
    'tenant.read', 'onboarding.read', 'contacts.read', 'storage.read',
    'compliance.header.read', 'compliance.domain.read',
    'campaigns.read', 'templates.read', 'segments.read'
);

COMMIT;
