BEGIN;

-- Security-boundary note: Phase 2 deliberately reuses the already-reviewed
-- NOLOGIN/NOBYPASSRLS owners.  It does not add a login role, a superuser, or a
-- new RLS-bypass principal.  A future owner-role split can be an expand/contract
-- migration after production role provisioning is available.
CREATE SCHEMA onboarding  AUTHORIZATION owner_platform;
CREATE SCHEMA compliance  AUTHORIZATION owner_platform;
CREATE SCHEMA contacts    AUTHORIZATION owner_iam;
CREATE SCHEMA objectstore AUTHORIZATION owner_private;

REVOKE ALL ON SCHEMA onboarding, compliance, contacts, objectstore FROM PUBLIC;
REVOKE ALL ON SCHEMA onboarding, compliance, contacts, objectstore
    FROM anon, authenticated, service_role;

-- Stable schema-level permission catalog.  The final Phase 2 migration installs
-- a trigger which attaches these permissions to reviewed system role templates
-- on both clean seed load and upgrades; no mutable customer seed is embedded.
INSERT INTO iam.permissions (id, code, name, scope, description) VALUES
    ('10000000-0000-4000-8000-000000000101', 'onboarding.read',             'Onboarding: read',              'tenant', 'Read application and decision metadata'),
    ('10000000-0000-4000-8000-000000000102', 'onboarding.manage',           'Onboarding: manage',            'tenant', 'Submit and correct an application'),
    ('10000000-0000-4000-8000-000000000103', 'contacts.read',               'Contacts: read',                'tenant', 'Read masked contact and list data'),
    ('10000000-0000-4000-8000-000000000104', 'contacts.manage',             'Contacts: manage',              'tenant', 'Manage contacts, lists, tags, and custom fields'),
    ('10000000-0000-4000-8000-000000000105', 'contacts.import',             'Contacts: import',              'tenant', 'Create and inspect contact imports'),
    ('10000000-0000-4000-8000-000000000106', 'contacts.export',             'Contacts: export',              'tenant', 'Create and inspect contact exports'),
    ('10000000-0000-4000-8000-000000000107', 'contacts.suppression.manage', 'Suppression: manage',           'tenant', 'Create and lift tenant suppressions'),
    ('10000000-0000-4000-8000-000000000108', 'storage.read',                'Storage metadata: read',        'tenant', 'Read reviewed tenant object metadata'),
    ('10000000-0000-4000-8000-000000000109', 'storage.write',               'Storage upload: write',         'tenant', 'Request tenant-scoped uploads'),
    ('10000000-0000-4000-8000-00000000010a', 'compliance.header.read',      'Sender header: read',           'tenant', 'Read sender header applications'),
    ('10000000-0000-4000-8000-00000000010b', 'compliance.header.manage',    'Sender header: manage',         'tenant', 'Submit and correct sender header applications'),
    ('10000000-0000-4000-8000-00000000010c', 'compliance.domain.read',      'Domain: read',                  'tenant', 'Read domain verification state'),
    ('10000000-0000-4000-8000-00000000010d', 'compliance.domain.manage',    'Domain: manage',                'tenant', 'Submit and correct verified domains')
ON CONFLICT (id) DO UPDATE
SET code = EXCLUDED.code,
    name = EXCLUDED.name,
    scope = EXCLUDED.scope,
    description = EXCLUDED.description;

COMMENT ON SCHEMA onboarding IS 'Tenant business application, review, KYC, and contract metadata';
COMMENT ON SCHEMA compliance IS 'Tenant sender-header and verified-domain approval metadata';
COMMENT ON SCHEMA contacts IS 'Encrypted/tokenized tenant contact, list, tag, suppression, and transfer metadata';
COMMENT ON SCHEMA objectstore IS 'Authorization metadata only; object bytes stay in private S3-compatible storage';

COMMIT;
