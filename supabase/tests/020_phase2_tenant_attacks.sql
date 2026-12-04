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

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
        FROM (VALUES
            ('objectstore', 'objects'),
            ('objectstore', 'scan_results'),
            ('objectstore', 'signed_url_requests'),
            ('onboarding', 'applications'),
            ('onboarding', 'application_documents'),
            ('onboarding', 'reviews'),
            ('onboarding', 'contracts'),
            ('onboarding', 'kyc_checks'),
            ('onboarding', 'application_events'),
            ('compliance', 'sender_headers'),
            ('compliance', 'header_reviews'),
            ('compliance', 'verified_domains'),
            ('compliance', 'domain_reviews'),
            ('contacts', 'custom_field_definitions'),
            ('contacts', 'contacts'),
            ('contacts', 'lists'),
            ('contacts', 'list_members'),
            ('contacts', 'tags'),
            ('contacts', 'contact_tags'),
            ('contacts', 'suppressions'),
            ('contacts', 'import_jobs'),
            ('contacts', 'import_errors'),
            ('contacts', 'export_jobs')
        ) expected(schema_name, table_name)
        LEFT JOIN pg_class relation ON relation.relname = expected.table_name
        LEFT JOIN pg_namespace namespace
          ON namespace.oid = relation.relnamespace
         AND namespace.nspname = expected.schema_name
        WHERE relation.oid IS NULL
           OR NOT relation.relrowsecurity
           OR NOT relation.relforcerowsecurity
    ),
    'all Phase 2 tenant tables have ENABLE and FORCE RLS'
);

INSERT INTO objectstore.objects (
    id, deployment_id, tenant_id, bucket, category, state
) VALUES
    (
        '81000000-0000-4000-8000-00000000000a',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'tenant-documents', 'documents', 'upload_pending'
    ),
    (
        '81000000-0000-4000-8000-00000000000b',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000b',
        'tenant-documents', 'documents', 'upload_pending'
    );

SELECT pg_temp.assert_true(
    (
        SELECT object_key
        FROM objectstore.objects
        WHERE id = '81000000-0000-4000-8000-00000000000a'
    ) = '40000000-0000-4000-8000-00000000000a/documents/81000000-0000-4000-8000-00000000000a',
    'storage key is derived as tenant_id/category/uuid'
);

SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO objectstore.objects (
        id, deployment_id, tenant_id, bucket, category, object_key, state
      ) VALUES (
        '81000000-0000-4000-8000-0000000000ff',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000b',
        'tenant-documents', 'documents',
        '40000000-0000-4000-8000-00000000000a/documents/81000000-0000-4000-8000-0000000000ff',
        'upload_pending'
      )$$,
    '428C9',
    'T32 caller cannot override the database-generated tenant object key'
);

SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO objectstore.signed_url_requests (
        id, deployment_id, tenant_id, object_id, requested_key_hash,
        operation, actor_type, actor_id, reason_code, outcome
      ) VALUES (
        '82000000-0000-4000-8000-00000000000b',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000b',
        '81000000-0000-4000-8000-00000000000a',
        digest('synthetic-cross-tenant-key', 'sha256'),
        'download', 'user', '83000000-0000-4000-8000-00000000000b',
        'document_review', 'denied'
      )$$,
    '23503',
    'T32 tenant B signed URL evidence cannot reference tenant A object'
);

INSERT INTO contacts.contacts (
    id, deployment_id, tenant_id, msisdn_ciphertext, msisdn_token, source
) VALUES (
    '84000000-0000-4000-8000-00000000000b',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000b',
    '{"ciphertext":"synthetic"}'::jsonb,
    digest('synthetic-tenant-b-msisdn-token', 'sha256'),
    'manual'
);
INSERT INTO contacts.lists (
    id, deployment_id, tenant_id, name, name_normalized, created_by
) VALUES (
    '85000000-0000-4000-8000-00000000000a',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'Synthetic A', 'synthetic a',
    '83000000-0000-4000-8000-00000000000a'
);

SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO contacts.list_members (
        id, deployment_id, tenant_id, list_id, contact_id
      ) VALUES (
        '86000000-0000-4000-8000-00000000000b',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000b',
        '85000000-0000-4000-8000-00000000000a',
        '84000000-0000-4000-8000-00000000000b'
      )$$,
    '23503',
    'T30 child row cannot reference another tenant list'
);

INSERT INTO compliance.sender_headers (
    id, deployment_id, tenant_id, normalized_value, display_value,
    status, created_by, submitted_at, decided_at
) VALUES (
    '87000000-0000-4000-8000-00000000000a',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'SYNTHA', 'SYNTHA', 'approved',
    '83000000-0000-4000-8000-00000000000a',
    statement_timestamp(), statement_timestamp()
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1 FROM compliance.sender_headers
        WHERE tenant_id = '40000000-0000-4000-8000-00000000000b'
          AND id = '87000000-0000-4000-8000-00000000000a'
          AND status = 'approved'
    ),
    'T2 tenant-scoped header lookup cannot treat tenant A header as tenant B approved'
);

INSERT INTO onboarding.applications (
    id, deployment_id, tenant_id, source, company_identity_token,
    requested_services, status, created_by, submitted_at
) VALUES (
    '88000000-0000-4000-8000-00000000000a',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'portal', digest('synthetic-company-token', 'sha256'),
    ARRAY['sms']::text[], 'submitted',
    '83000000-0000-4000-8000-00000000000a',
    statement_timestamp()
);

SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO onboarding.reviews (
        id, deployment_id, tenant_id, application_id,
        decision, reason_code, reason_text, policy_version, request_id
      ) VALUES (
        '89000000-0000-4000-8000-00000000000a',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '88000000-0000-4000-8000-00000000000a',
        'approve', 'documents_verified', 'Synthetic reason',
        'tr-2026-08', '8a000000-0000-4000-8000-00000000000a'
      )$$,
    '23502',
    'admin onboarding decision cannot omit actor'
);

-- Even if a future accidental direct SELECT grant appears, missing Phase 2
-- policies remain deny-by-default today. This rollback-only grant exercises RLS.
GRANT USAGE ON SCHEMA contacts, compliance, objectstore TO authenticated;
GRANT SELECT ON contacts.contacts, compliance.sender_headers, objectstore.objects TO authenticated;
SELECT set_config('request.jwt.claim.sub', '60000000-0000-4000-8000-00000000000b', true);
SET LOCAL ROLE authenticated;
SELECT pg_temp.assert_true(
    NOT EXISTS (SELECT 1 FROM contacts.contacts)
    AND NOT EXISTS (SELECT 1 FROM compliance.sender_headers)
    AND NOT EXISTS (SELECT 1 FROM objectstore.objects),
    'authenticated receives zero Phase 2 rows without an explicit reviewed policy'
);
RESET ROLE;

ROLLBACK;
