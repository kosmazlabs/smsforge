BEGIN;

-- The project ledger is normally created by run-migrations.sh before the first
-- migration.  Creating the same bounded shape here keeps direct PostgreSQL test
-- runners deterministic without making the application trust repository files.
CREATE SCHEMA IF NOT EXISTS supabase_migrations;
CREATE TABLE IF NOT EXISTS supabase_migrations.sms_project_migrations (
    version text PRIMARY KEY CHECK (version ~ '^[0-9]{14}$'),
    migration_name text NOT NULL UNIQUE,
    checksum text NOT NULL CHECK (checksum ~ '^[0-9a-f]{64}$'),
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

REVOKE ALL ON TABLE supabase_migrations.sms_project_migrations
    FROM PUBLIC, anon, authenticated, service_role,
         svc_control_api, svc_ingest, svc_compliance, svc_billing,
         svc_routing, svc_dlr, svc_archive, svc_audit_writer;
GRANT USAGE ON SCHEMA supabase_migrations TO owner_platform;
GRANT SELECT ON TABLE supabase_migrations.sms_project_migrations TO owner_platform;
GRANT USAGE ON SCHEMA extensions TO owner_platform;
GRANT EXECUTE ON FUNCTION extensions.digest(bytea, text) TO owner_platform;

SET LOCAL ROLE owner_platform;

-- Return exactly one release-evidence row only when every ledger row has the
-- canonical migration-runner shape.  Malformed or empty state returns no row,
-- which the Go source treats as unavailable.  The final LF and ordered
-- version:raw-file-sha256 records are identical to
-- scripts/migration_release_integrity.py.
CREATE FUNCTION platform.runtime_integrity()
RETURNS TABLE (
    applied_migration_version text,
    rls_migration_checksum text
)
LANGUAGE sql
STABLE
SECURITY DEFINER
PARALLEL RESTRICTED
ROWS 1
SET search_path = ''
AS $function$
    WITH ledger AS (
        SELECT
            migration.version,
            migration.migration_name,
            migration.checksum
        FROM supabase_migrations.sms_project_migrations AS migration
    ),
    evidence AS (
        SELECT
            count(*) AS migration_count,
            max(ledger.version) AS latest_version,
            bool_and(
                ledger.version ~ '^[0-9]{14}$'
                AND ledger.checksum ~ '^[0-9a-f]{64}$'
                AND ledger.migration_name ~ '^[0-9]{14}_[A-Za-z0-9][A-Za-z0-9_.-]*[.]sql$'
                AND left(ledger.migration_name, 15) = ledger.version || '_'
            ) AS rows_are_canonical,
            string_agg(
                ledger.version || ':' || ledger.checksum || E'\n',
                '' ORDER BY ledger.version
            ) AS canonical_chain
        FROM ledger
    )
    SELECT
        evidence.latest_version,
        'sha256:' || encode(
            extensions.digest(
                pg_catalog.convert_to(evidence.canonical_chain, 'UTF8'),
                'sha256'
            ),
            'hex'
        )
    FROM evidence
    WHERE evidence.migration_count BETWEEN 1 AND 10000
      AND evidence.rows_are_canonical
      AND octet_length(evidence.canonical_chain) BETWEEN 80 AND 1000000;
$function$;

REVOKE ALL ON FUNCTION platform.runtime_integrity()
    FROM PUBLIC, anon, authenticated, service_role,
         app_authz_definer, app_audit_definer;

RESET ROLE;

GRANT USAGE ON SCHEMA platform
    TO svc_control_api, svc_ingest, svc_compliance, svc_billing,
       svc_routing, svc_dlr, svc_archive, svc_audit_writer;
GRANT EXECUTE ON FUNCTION platform.runtime_integrity()
    TO svc_control_api, svc_ingest, svc_compliance, svc_billing,
       svc_routing, svc_dlr, svc_archive, svc_audit_writer;

COMMENT ON FUNCTION platform.runtime_integrity() IS
    'Bounded SECURITY DEFINER release evidence; runtime roles cannot read the migration ledger';

COMMIT;
