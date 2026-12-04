BEGIN;

-- Every business schema has an isolated, non-login owner.  Runtime identities
-- are deliberately not members of these roles and therefore cannot bypass
-- FORCE RLS by owning a table.
CREATE ROLE owner_onboarding NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE owner_contacts NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE owner_campaign NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE owner_messaging NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE owner_compliance NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE owner_billing NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE owner_routing NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE owner_integration NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE owner_reporting NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE owner_objectstore NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

GRANT owner_onboarding, owner_contacts, owner_campaign, owner_messaging,
      owner_compliance, owner_billing, owner_routing, owner_integration,
      owner_reporting, owner_objectstore
TO app_migrator;

ALTER SCHEMA onboarding OWNER TO owner_onboarding;
ALTER SCHEMA contacts OWNER TO owner_contacts;
ALTER SCHEMA compliance OWNER TO owner_compliance;
ALTER SCHEMA objectstore OWNER TO owner_objectstore;

CREATE SCHEMA campaign AUTHORIZATION owner_campaign;
CREATE SCHEMA messaging AUTHORIZATION owner_messaging;
CREATE SCHEMA billing AUTHORIZATION owner_billing;
CREATE SCHEMA routing AUTHORIZATION owner_routing;
CREATE SCHEMA integration AUTHORIZATION owner_integration;
CREATE SCHEMA reporting AUTHORIZATION owner_reporting;

REVOKE ALL ON SCHEMA onboarding, contacts, campaign, messaging, compliance,
    billing, routing, integration, reporting, objectstore FROM PUBLIC;
REVOKE ALL ON SCHEMA onboarding, contacts, campaign, messaging, compliance,
    billing, routing, integration, reporting, objectstore
    FROM anon, authenticated, service_role;

ALTER TABLE onboarding.applications OWNER TO owner_onboarding;
ALTER TABLE onboarding.application_documents OWNER TO owner_onboarding;
ALTER TABLE onboarding.reviews OWNER TO owner_onboarding;
ALTER TABLE onboarding.contracts OWNER TO owner_onboarding;
ALTER TABLE onboarding.kyc_checks OWNER TO owner_onboarding;
ALTER TABLE onboarding.application_events OWNER TO owner_onboarding;

ALTER TABLE contacts.custom_field_definitions OWNER TO owner_contacts;
ALTER TABLE contacts.contacts OWNER TO owner_contacts;
ALTER TABLE contacts.lists OWNER TO owner_contacts;
ALTER TABLE contacts.list_members OWNER TO owner_contacts;
ALTER TABLE contacts.tags OWNER TO owner_contacts;
ALTER TABLE contacts.contact_tags OWNER TO owner_contacts;
ALTER TABLE contacts.suppressions OWNER TO owner_contacts;
ALTER TABLE contacts.import_jobs OWNER TO owner_contacts;
ALTER TABLE contacts.import_errors OWNER TO owner_contacts;
ALTER TABLE contacts.export_jobs OWNER TO owner_contacts;

ALTER TABLE compliance.sender_headers OWNER TO owner_compliance;
ALTER TABLE compliance.header_reviews OWNER TO owner_compliance;
ALTER TABLE compliance.verified_domains OWNER TO owner_compliance;
ALTER TABLE compliance.domain_reviews OWNER TO owner_compliance;

ALTER TABLE objectstore.objects OWNER TO owner_objectstore;
ALTER TABLE objectstore.scan_results OWNER TO owner_objectstore;
ALTER TABLE objectstore.signed_url_requests OWNER TO owner_objectstore;

-- New objects never inherit PostgreSQL's PUBLIC table/function defaults.
ALTER DEFAULT PRIVILEGES FOR ROLE owner_onboarding REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_onboarding REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_onboarding REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_contacts REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_contacts REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_contacts REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_campaign REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_campaign REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_campaign REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_messaging REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_messaging REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_messaging REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_compliance REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_compliance REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_compliance REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_billing REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_billing REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_billing REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_routing REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_routing REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_routing REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_integration REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_integration REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_integration REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_reporting REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_reporting REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_reporting REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_objectstore REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_objectstore REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_objectstore REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

COMMENT ON ROLE owner_onboarding IS 'NOLOGIN owner for onboarding; never a runtime connection role';
COMMENT ON ROLE owner_contacts IS 'NOLOGIN owner for contacts; never a runtime connection role';
COMMENT ON ROLE owner_campaign IS 'NOLOGIN owner for campaign; never a runtime connection role';
COMMENT ON ROLE owner_messaging IS 'NOLOGIN owner for messaging; never a runtime connection role';
COMMENT ON ROLE owner_compliance IS 'NOLOGIN owner for compliance; never a runtime connection role';
COMMENT ON ROLE owner_billing IS 'NOLOGIN owner for billing; never a runtime connection role';
COMMENT ON ROLE owner_routing IS 'NOLOGIN owner for routing; never a runtime connection role';
COMMENT ON ROLE owner_integration IS 'NOLOGIN owner for integration; never a runtime connection role';
COMMENT ON ROLE owner_reporting IS 'NOLOGIN owner for reporting; never a runtime connection role';
COMMENT ON ROLE owner_objectstore IS 'NOLOGIN owner for private object authorization metadata; never a runtime connection role';

-- Upgrade-safe role template enrichment.  On a fresh installation the same
-- mapping is performed by 000_reference.sql after every migration has run.
INSERT INTO iam.role_permissions (role_id, permission_id)
SELECT role.id, permission.id
FROM iam.roles AS role
CROSS JOIN iam.permissions AS permission
WHERE role.code = 'tenant_owner'
  AND role.tenant_id IS NULL
  AND role.is_system
  AND role.status = 'active'
  AND permission.scope = 'tenant'
ON CONFLICT DO NOTHING;

INSERT INTO iam.role_permissions (role_id, permission_id)
SELECT role.id, permission.id
FROM iam.roles AS role
JOIN iam.permissions AS permission ON permission.code IN (
    'onboarding.read', 'onboarding.manage',
    'contacts.read', 'contacts.manage', 'contacts.import', 'contacts.export',
    'contacts.suppression.manage', 'storage.read', 'storage.write',
    'compliance.header.read', 'compliance.header.manage',
    'compliance.domain.read', 'compliance.domain.manage'
)
WHERE role.code = 'tenant_admin'
  AND role.tenant_id IS NULL
  AND role.is_system
  AND role.status = 'active'
ON CONFLICT DO NOTHING;

COMMIT;
