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

CREATE FUNCTION pg_temp.assert_sqlstate(
    statement text,
    expected_state text,
    description text
)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    actual_state text;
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
DECLARE
    temp_schema text;
    role_name text;
BEGIN
    SELECT nspname INTO STRICT temp_schema
      FROM pg_namespace
     WHERE oid = pg_my_temp_schema();

    FOREACH role_name IN ARRAY ARRAY[
        'svc_control_api', 'svc_compliance', 'svc_ingest', 'svc_archive'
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
END;
$grant_temp$;

-- Migration posture and exact column contracts.
SELECT pg_temp.assert_true(
    (
        SELECT count(*) = 5
          FROM pg_proc AS procedure
          JOIN pg_namespace AS namespace
            ON namespace.oid = procedure.pronamespace
         WHERE namespace.nspname = 'private'
           AND procedure.proname IN (
               'current_request_id',
               'enforce_phase2_actor_context',
               'enforce_suppression_lift',
               'audit_suppression_lift',
               'enforce_object_lifecycle'
           )
           AND NOT procedure.prosecdef
           AND EXISTS (
               SELECT 1
                 FROM unnest(procedure.proconfig) AS setting
                WHERE setting LIKE 'search_path=%'
                  AND setting NOT LIKE '%public%'
           )
    ),
    '014 helpers are SECURITY INVOKER with a PG17-safe fixed search_path'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
          FROM pg_proc AS procedure
          JOIN pg_namespace AS namespace
            ON namespace.oid = procedure.pronamespace
         WHERE namespace.nspname = 'private'
           AND procedure.proname IN (
               'current_request_id',
               'enforce_phase2_actor_context',
               'enforce_suppression_lift',
               'audit_suppression_lift',
               'enforce_object_lifecycle'
           )
           AND has_function_privilege(
               'public',
               procedure.oid,
               'EXECUTE'
           )
    ),
    '014 helpers are not executable by PUBLIC'
);

SELECT pg_temp.assert_true(
    (
        SELECT count(*) = 18
          FROM pg_trigger
         WHERE NOT tgisinternal
           AND tgname IN (
               'applications_enforce_actor_context',
               'application_documents_enforce_actor_context',
               'reviews_enforce_actor_context',
               'sender_headers_enforce_actor_context',
               'header_reviews_enforce_actor_context',
               'verified_domains_enforce_actor_context',
               'domain_reviews_enforce_actor_context',
               'objects_enforce_actor_context',
               'signed_url_requests_enforce_actor_context',
               'custom_fields_enforce_actor_context',
               'contacts_enforce_actor_context',
               'lists_enforce_actor_context',
               'list_members_enforce_actor_context',
               'tags_enforce_actor_context',
               'contact_tags_enforce_actor_context',
               'suppressions_enforce_actor_context',
               'import_jobs_enforce_actor_context',
               'export_jobs_enforce_actor_context'
           )
    ),
    'every Phase 2 runtime-supplied actor column has an insert guard'
);

SELECT pg_temp.assert_true(
    NOT has_column_privilege(
        'svc_control_api', 'onboarding.applications', 'risk_score', 'INSERT'
    )
    AND NOT has_column_privilege(
        'svc_control_api', 'onboarding.applications', 'risk_score', 'UPDATE'
    )
    AND has_column_privilege(
        'svc_compliance', 'onboarding.applications', 'risk_score', 'UPDATE'
    )
    AND NOT has_column_privilege(
        'svc_control_api', 'objectstore.objects', 'retention_until', 'INSERT'
    )
    AND NOT has_column_privilege(
        'svc_control_api', 'objectstore.objects', 'legal_hold', 'UPDATE'
    )
    AND has_column_privilege(
        'svc_archive', 'objectstore.objects', 'retention_until', 'UPDATE'
    )
    AND has_column_privilege(
        'svc_archive', 'objectstore.objects', 'legal_hold', 'UPDATE'
    ),
    'risk and retention fields have service-specific column grants'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
          FROM pg_auth_members AS membership
          JOIN pg_roles AS member_role ON member_role.oid = membership.member
          JOIN pg_roles AS granted_role ON granted_role.oid = membership.roleid
         WHERE member_role.rolname IN (
             'svc_control_api', 'svc_compliance', 'svc_ingest', 'svc_archive'
         )
           AND granted_role.rolname = 'app_migrator'
    ),
    'the seed-only app_migrator exception is unreachable from runtime roles'
);

SELECT set_config(
    'app.deployment_id', '30000000-0000-4000-8000-000000000001', true
);
SELECT set_config(
    'app.tenant_id', '40000000-0000-4000-8000-00000000000a', true
);
SELECT set_config(
    'app.request_id', 'a4200000-0000-4000-8000-000000000001', true
);

-- Control API: actor context is mandatory and cannot be impersonated.
SELECT set_config('app.actor_id', '', true);
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO onboarding.applications (
        id, deployment_id, tenant_id, source, company_identity_token,
        requested_services, status, created_by, submitted_at
      ) VALUES (
        'a4100000-0000-4000-8000-000000000001',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'portal',
        '\xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'::bytea,
        ARRAY['sms']::text[], 'submitted',
        'a4000000-0000-4000-8000-00000000000a',
        statement_timestamp()
      )$$,
    '42501',
    'control insert fails closed without actor context'
);
RESET ROLE;

SELECT set_config(
    'app.actor_id', 'a4000000-0000-4000-8000-00000000000b', true
);
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO onboarding.applications (
        id, deployment_id, tenant_id, source, company_identity_token,
        requested_services, status, created_by, submitted_at
      ) VALUES (
        'a4100000-0000-4000-8000-000000000001',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'portal',
        '\xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'::bytea,
        ARRAY['sms']::text[], 'submitted',
        'a4000000-0000-4000-8000-00000000000a',
        statement_timestamp()
      )$$,
    '42501',
    'control insert cannot impersonate created_by'
);
RESET ROLE;

SELECT set_config(
    'app.actor_id', 'a4000000-0000-4000-8000-00000000000a', true
);
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO onboarding.applications (
        id, deployment_id, tenant_id, source, company_identity_token,
        requested_services, risk_score, status, created_by, submitted_at
      ) VALUES (
        'a4100000-0000-4000-8000-000000000001',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'portal',
        '\xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'::bytea,
        ARRAY['sms']::text[], 99, 'submitted',
        'a4000000-0000-4000-8000-00000000000a',
        statement_timestamp()
      )$$,
    '42501',
    'tenant API cannot choose an application risk score'
);

INSERT INTO onboarding.applications (
    id, deployment_id, tenant_id, source, company_identity_token,
    requested_services, status, created_by, submitted_at
) VALUES (
    'a4100000-0000-4000-8000-000000000001',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'portal',
    '\xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'::bytea,
    ARRAY['sms']::text[], 'submitted',
    'a4000000-0000-4000-8000-00000000000a',
    statement_timestamp()
);

SELECT pg_temp.assert_true(
    (
        SELECT risk_score = 0
          FROM onboarding.applications
         WHERE id = 'a4100000-0000-4000-8000-000000000001'
    ),
    'application risk score is server-defaulted to zero'
);
SELECT pg_temp.assert_sqlstate(
    $$UPDATE onboarding.applications
         SET risk_score = 100
       WHERE id = 'a4100000-0000-4000-8000-000000000001'$$,
    '42501',
    'tenant API cannot tamper with risk score after insert'
);
SELECT pg_temp.assert_sqlstate(
    $$UPDATE onboarding.applications
         SET created_by = 'a4000000-0000-4000-8000-00000000000b'
       WHERE id = 'a4100000-0000-4000-8000-000000000001'$$,
    '42501',
    'created_by is not runtime-updatable'
);
RESET ROLE;

-- Compliance alone can assess risk, and review rows bind the reviewer actor.
SET LOCAL ROLE svc_compliance;
UPDATE onboarding.applications
   SET risk_score = 37.50
 WHERE id = 'a4100000-0000-4000-8000-000000000001';
SELECT pg_temp.assert_true(
    (
        SELECT risk_score = 37.50
          FROM onboarding.applications
         WHERE id = 'a4100000-0000-4000-8000-000000000001'
    ),
    'compliance can apply a context-bound risk assessment'
);
RESET ROLE;

SELECT set_config('app.actor_id', '', true);
SET LOCAL ROLE svc_compliance;
SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO onboarding.reviews (
        id, deployment_id, tenant_id, application_id, reviewer_actor_id,
        decision, reason_code, reason_text, policy_version, request_id
      ) VALUES (
        'a4110000-0000-4000-8000-000000000001',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a4100000-0000-4000-8000-000000000001',
        'a4000000-0000-4000-8000-00000000000a',
        'start_review', 'queue_claimed', 'Synthetic review start',
        'phase2-actor-test-v1',
        'a4210000-0000-4000-8000-000000000001'
      )$$,
    '42501',
    'compliance review fails closed without actor context'
);
RESET ROLE;

SELECT set_config(
    'app.actor_id', 'a4000000-0000-4000-8000-00000000000a', true
);
SET LOCAL ROLE svc_compliance;
SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO onboarding.reviews (
        id, deployment_id, tenant_id, application_id, reviewer_actor_id,
        decision, reason_code, reason_text, policy_version, request_id
      ) VALUES (
        'a4110000-0000-4000-8000-000000000001',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a4100000-0000-4000-8000-000000000001',
        'a4000000-0000-4000-8000-00000000000b',
        'start_review', 'queue_claimed', 'Synthetic review start',
        'phase2-actor-test-v1',
        'a4210000-0000-4000-8000-000000000001'
      )$$,
    '42501',
    'compliance review cannot impersonate reviewer_actor_id'
);

INSERT INTO onboarding.reviews (
    id, deployment_id, tenant_id, application_id, reviewer_actor_id,
    decision, reason_code, reason_text, policy_version, request_id
) VALUES (
    'a4110000-0000-4000-8000-000000000001',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a4100000-0000-4000-8000-000000000001',
    'a4000000-0000-4000-8000-00000000000a',
    'start_review', 'queue_claimed', 'Synthetic review start',
    'phase2-actor-test-v1',
    'a4210000-0000-4000-8000-000000000001'
);
RESET ROLE;

SELECT pg_temp.assert_true(
    (
        SELECT status = 'under_review'
          FROM onboarding.applications
         WHERE id = 'a4100000-0000-4000-8000-000000000001'
    )
    AND EXISTS (
        SELECT 1
          FROM onboarding.application_events
         WHERE application_id = 'a4100000-0000-4000-8000-000000000001'
           AND actor_id = 'a4000000-0000-4000-8000-00000000000a'
           AND request_id = 'a4210000-0000-4000-8000-000000000001'
    )
    AND EXISTS (
        SELECT 1
          FROM audit.events
         WHERE target_id = 'a4100000-0000-4000-8000-000000000001'
           AND actor_id = 'a4000000-0000-4000-8000-00000000000a'
           AND request_id = 'a4210000-0000-4000-8000-000000000001'
    ),
    'valid review atomically updates state and records workflow plus audit evidence'
);

-- Ingest role receives the same actor-binding guarantee on contact writes.
SELECT set_config('app.actor_id', '', true);
SET LOCAL ROLE svc_ingest;
SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO contacts.contacts (
        id, deployment_id, tenant_id, msisdn_ciphertext, msisdn_token,
        source, created_by
      ) VALUES (
        'a4400000-0000-4000-8000-000000000001',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '{"ciphertext":"synthetic"}'::jsonb,
        '\xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'::bytea,
        'csv', 'a4000000-0000-4000-8000-00000000000a'
      )$$,
    '42501',
    'ingest contact write fails closed without actor context'
);
RESET ROLE;

SELECT set_config(
    'app.actor_id', 'a4000000-0000-4000-8000-00000000000b', true
);
SET LOCAL ROLE svc_ingest;
SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO contacts.contacts (
        id, deployment_id, tenant_id, msisdn_ciphertext, msisdn_token,
        source, created_by
      ) VALUES (
        'a4400000-0000-4000-8000-000000000001',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '{"ciphertext":"synthetic"}'::jsonb,
        '\xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'::bytea,
        'csv', 'a4000000-0000-4000-8000-00000000000a'
      )$$,
    '42501',
    'ingest cannot impersonate contact created_by'
);
RESET ROLE;

SELECT set_config(
    'app.actor_id', 'a4000000-0000-4000-8000-00000000000a', true
);
SET LOCAL ROLE svc_ingest;
INSERT INTO contacts.contacts (
    id, deployment_id, tenant_id, msisdn_ciphertext, msisdn_token,
    source, created_by
) VALUES (
    'a4400000-0000-4000-8000-000000000001',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '{"ciphertext":"synthetic"}'::jsonb,
    '\xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'::bytea,
    'csv', 'a4000000-0000-4000-8000-00000000000a'
);
SELECT pg_temp.assert_sqlstate(
    $$UPDATE contacts.contacts
         SET created_by = 'a4000000-0000-4000-8000-00000000000b'
       WHERE id = 'a4400000-0000-4000-8000-000000000001'$$,
    '42501',
    'contact created_by remains immutable through column ACL'
);
RESET ROLE;

-- Object creation uses server-owned defaults and scan transitions are explicit.
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO objectstore.objects (
        id, deployment_id, tenant_id, bucket, category, declared_mime,
        state, retention_until, legal_hold, created_by
      ) VALUES (
        'a4300000-0000-4000-8000-000000000001',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'imports-quarantine', 'imports', 'text/csv',
        'available', statement_timestamp() + interval '1 day', true,
        'a4000000-0000-4000-8000-00000000000a'
      )$$,
    '42501',
    'tenant API cannot choose initial lifecycle, retention, or legal hold'
);

SELECT * FROM objectstore.create_upload(
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a4000000-0000-4000-8000-00000000000a',
    'a4200000-0000-4000-8000-000000000001',
    'a4300000-0000-4000-8000-000000000001',
    'imports-quarantine', 'imports', 'text/csv', 10,
    decode(repeat('cc', 32), 'hex')
);
SELECT pg_temp.assert_true(
    (
        SELECT state = 'upload_pending'
           AND scan_status = 'pending'
           AND retention_until IS NULL
           AND NOT legal_hold
          FROM objectstore.objects
         WHERE id = 'a4300000-0000-4000-8000-000000000001'
    ),
    'object starts from fail-closed server defaults'
);
SELECT pg_temp.assert_sqlstate(
    $$UPDATE objectstore.objects
         SET retention_until = statement_timestamp() + interval '1 day'
       WHERE id = 'a4300000-0000-4000-8000-000000000001'$$,
    '42501',
    'tenant API cannot manage retention'
);
SELECT pg_temp.assert_sqlstate(
    $$UPDATE objectstore.objects
         SET scan_status = 'clean'
       WHERE id = 'a4300000-0000-4000-8000-000000000001'$$,
    '42501',
    'control API cannot self-attest a malware scan'
);
SELECT pg_temp.assert_sqlstate(
    $$UPDATE objectstore.objects
         SET state = 'available'
       WHERE id = 'a4300000-0000-4000-8000-000000000001'$$,
    '42501',
    'tenant API cannot bypass verified upload and scan RPCs'
);
SELECT pg_temp.assert_sqlstate(
    $$UPDATE objectstore.objects
         SET state = 'quarantined'
       WHERE id = 'a4300000-0000-4000-8000-000000000001'$$,
    '42501',
    'tenant API cannot directly quarantine an unverified object'
);
SELECT * FROM objectstore.complete_upload(
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a4000000-0000-4000-8000-00000000000a',
    'a4200000-0000-4000-8000-000000000001',
    'a4300000-0000-4000-8000-000000000001',
    'text/csv', 10, decode(repeat('cc', 32), 'hex')
);
RESET ROLE;

SET LOCAL ROLE svc_ingest;
SELECT pg_temp.assert_sqlstate(
    $$UPDATE objectstore.objects
         SET detected_mime = 'text/csv',
             byte_size = 10,
             content_sha256 = decode(repeat('cc', 32), 'hex'),
             scan_status = 'clean', state = 'available'
       WHERE id = 'a4300000-0000-4000-8000-000000000001'$$,
    '42501',
    'ingest cannot self-attest object inspection or malware scan evidence'
);
RESET ROLE;

SELECT set_config('app.tenant_id', '', true);
SET LOCAL ROLE svc_compliance;
SELECT * FROM objectstore.claim_scan('retention-scan-one', 30, 5)
\gset retention_scan_one_
RESET ROLE;

SELECT set_config(
    'app.tenant_id', '40000000-0000-4000-8000-00000000000a', true
);
SET LOCAL ROLE svc_compliance;
SELECT pg_temp.assert_true(
    objectstore.complete_scan(
        :'retention_scan_one_tenant_id'::uuid,
        :'retention_scan_one_object_id'::uuid,
        'retention-scan-one', :'retention_scan_one_lease_token'::uuid,
        'clean', 'clamav', '1.0', 'synthetic', 'clean', false, 1, 5
    ),
    'leased scan atomically makes the first verified object available'
);
RESET ROLE;

SET LOCAL ROLE svc_archive;
UPDATE objectstore.objects
   SET retention_until = statement_timestamp() + interval '2 days',
       legal_hold = true
 WHERE id = 'a4300000-0000-4000-8000-000000000001';

SELECT pg_temp.assert_sqlstate(
    $$UPDATE objectstore.objects
         SET retention_until = retention_until - interval '1 hour'
       WHERE id = 'a4300000-0000-4000-8000-000000000001'$$,
    '23514',
    'archive cannot shorten retention'
);
SELECT pg_temp.assert_sqlstate(
    $$UPDATE objectstore.objects
         SET retention_until = NULL
       WHERE id = 'a4300000-0000-4000-8000-000000000001'$$,
    '23514',
    'archive cannot clear retention'
);
SELECT pg_temp.assert_sqlstate(
    $$UPDATE objectstore.objects
         SET legal_hold = false
       WHERE id = 'a4300000-0000-4000-8000-000000000001'$$,
    '23514',
    'archive cannot clear legal hold in place'
);
SELECT pg_temp.assert_sqlstate(
    $$UPDATE objectstore.objects
         SET state = 'deleted'
       WHERE id = 'a4300000-0000-4000-8000-000000000001'$$,
    '23514',
    'retained or legally held object cannot be deleted'
);
UPDATE objectstore.objects
   SET retention_until = retention_until + interval '1 day'
 WHERE id = 'a4300000-0000-4000-8000-000000000001';
SELECT pg_temp.assert_true(
    (
        SELECT legal_hold
           AND retention_until > statement_timestamp() + interval '2 days'
          FROM objectstore.objects
         WHERE id = 'a4300000-0000-4000-8000-000000000001'
    ),
    'archive can monotonically extend retention while preserving legal hold'
);
RESET ROLE;

-- Deletion is valid only for an unretained, unheld, verified object and is
-- terminal afterwards.
SET LOCAL ROLE svc_control_api;
SELECT * FROM objectstore.create_upload(
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a4000000-0000-4000-8000-00000000000a',
    'a4200000-0000-4000-8000-000000000001',
    'a4300000-0000-4000-8000-000000000002',
    'imports-quarantine', 'imports', 'text/csv', 11,
    decode(repeat('dd', 32), 'hex')
);
SELECT pg_temp.assert_sqlstate(
    $$UPDATE objectstore.objects
         SET state = 'quarantined'
       WHERE id = 'a4300000-0000-4000-8000-000000000002'$$,
    '42501',
    'second object also rejects direct quarantine DML'
);
SELECT * FROM objectstore.complete_upload(
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a4000000-0000-4000-8000-00000000000a',
    'a4200000-0000-4000-8000-000000000001',
    'a4300000-0000-4000-8000-000000000002',
    'text/csv', 11, decode(repeat('dd', 32), 'hex')
);
RESET ROLE;

SET LOCAL ROLE svc_ingest;
SELECT pg_temp.assert_sqlstate(
    $$UPDATE objectstore.objects
         SET detected_mime = 'text/csv',
             byte_size = 11,
             content_sha256 = decode(repeat('dd', 32), 'hex'),
             scan_status = 'clean', state = 'available'
       WHERE id = 'a4300000-0000-4000-8000-000000000002'$$,
    '42501',
    'ingest cannot directly complete the second scan'
);
RESET ROLE;

SELECT set_config('app.tenant_id', '', true);
SET LOCAL ROLE svc_compliance;
SELECT * FROM objectstore.claim_scan('retention-scan-two', 30, 5)
\gset retention_scan_two_
RESET ROLE;

SELECT set_config(
    'app.tenant_id', '40000000-0000-4000-8000-00000000000a', true
);
SET LOCAL ROLE svc_compliance;
SELECT pg_temp.assert_true(
    objectstore.complete_scan(
        :'retention_scan_two_tenant_id'::uuid,
        :'retention_scan_two_object_id'::uuid,
        'retention-scan-two', :'retention_scan_two_lease_token'::uuid,
        'clean', 'clamav', '1.0', 'synthetic', 'clean', false, 1, 5
    ),
    'leased scan atomically makes the second verified object available'
);
RESET ROLE;

SET LOCAL ROLE svc_archive;
UPDATE objectstore.objects
   SET state = 'deleted'
 WHERE id = 'a4300000-0000-4000-8000-000000000002';
SELECT pg_temp.assert_sqlstate(
    $$UPDATE objectstore.objects
         SET retention_until = statement_timestamp() + interval '1 day'
       WHERE id = 'a4300000-0000-4000-8000-000000000002'$$,
    '23514',
    'deleted object lifecycle evidence is terminal'
);
RESET ROLE;

-- Suppression creation and lifting require an exact actor, request, fresh
-- reason, and an audit event in the same transaction.
SELECT set_config('app.actor_id', '', true);
SET LOCAL ROLE svc_compliance;
SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO contacts.suppressions (
        id, deployment_id, tenant_id, msisdn_token, reason_code,
        source, created_by
      ) VALUES (
        'a4500000-0000-4000-8000-000000000001',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '\xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee'::bytea,
        'user_opt_out', 'manual',
        'a4000000-0000-4000-8000-00000000000a'
      )$$,
    '42501',
    'suppression insert fails closed without actor context'
);
RESET ROLE;

SELECT set_config(
    'app.actor_id', 'a4000000-0000-4000-8000-00000000000b', true
);
SET LOCAL ROLE svc_compliance;
SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO contacts.suppressions (
        id, deployment_id, tenant_id, msisdn_token, reason_code,
        source, created_by
      ) VALUES (
        'a4500000-0000-4000-8000-000000000001',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '\xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee'::bytea,
        'user_opt_out', 'manual',
        'a4000000-0000-4000-8000-00000000000a'
      )$$,
    '42501',
    'suppression insert cannot impersonate created_by'
);
RESET ROLE;

SELECT set_config(
    'app.actor_id', 'a4000000-0000-4000-8000-00000000000a', true
);
SET LOCAL ROLE svc_compliance;
INSERT INTO contacts.suppressions (
    id, deployment_id, tenant_id, msisdn_token, reason_code,
    source, created_by
) VALUES (
    'a4500000-0000-4000-8000-000000000001',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '\xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee'::bytea,
    'user_opt_out', 'manual',
    'a4000000-0000-4000-8000-00000000000a'
);

SELECT set_config('app.request_id', '', true);
SELECT pg_temp.assert_sqlstate(
    $$UPDATE contacts.suppressions
         SET lifted_at = statement_timestamp(),
             lifted_by = 'a4000000-0000-4000-8000-00000000000a',
             lift_reason_code = 'consent_recorded'
       WHERE id = 'a4500000-0000-4000-8000-000000000001'$$,
    '42501',
    'suppression lift fails closed without request context'
);
SELECT set_config(
    'app.request_id', 'a4200000-0000-4000-8000-000000000002', true
);
SELECT pg_temp.assert_sqlstate(
    $$UPDATE contacts.suppressions
         SET lifted_at = statement_timestamp(),
             lifted_by = 'a4000000-0000-4000-8000-00000000000b',
             lift_reason_code = 'consent_recorded'
       WHERE id = 'a4500000-0000-4000-8000-000000000001'$$,
    '42501',
    'suppression lift cannot impersonate lifted_by'
);
SELECT pg_temp.assert_sqlstate(
    $$UPDATE contacts.suppressions
         SET lifted_at = statement_timestamp(),
             lifted_by = 'a4000000-0000-4000-8000-00000000000a'
       WHERE id = 'a4500000-0000-4000-8000-000000000001'$$,
    '42501',
    'suppression lift requires a fresh reason'
);

UPDATE contacts.suppressions
   SET lifted_at = statement_timestamp(),
       lifted_by = 'a4000000-0000-4000-8000-00000000000a',
       lift_reason_code = 'consent_recorded'
 WHERE id = 'a4500000-0000-4000-8000-000000000001';

SELECT pg_temp.assert_sqlstate(
    $$UPDATE contacts.suppressions
         SET lift_reason_code = 'tampered_reason'
       WHERE id = 'a4500000-0000-4000-8000-000000000001'$$,
    '23514',
    'suppression lift evidence is immutable'
);
SELECT pg_temp.assert_sqlstate(
    $$UPDATE contacts.suppressions
         SET created_by = 'a4000000-0000-4000-8000-00000000000b'
       WHERE id = 'a4500000-0000-4000-8000-000000000001'$$,
    '42501',
    'suppression created_by is not runtime-updatable'
);
RESET ROLE;

SELECT pg_temp.assert_true(
    (
        SELECT lifted_by = 'a4000000-0000-4000-8000-00000000000a'
           AND lift_reason_code = 'consent_recorded'
          FROM contacts.suppressions
         WHERE id = 'a4500000-0000-4000-8000-000000000001'
    )
    AND (
        SELECT count(*) = 1
          FROM audit.events
         WHERE event_type = 'contacts.suppression_lifted'
           AND target_id = 'a4500000-0000-4000-8000-000000000001'
           AND actor_id = 'a4000000-0000-4000-8000-00000000000a'
           AND reason_code = 'consent_recorded'
           AND request_id = 'a4200000-0000-4000-8000-000000000002'
    ),
    'valid suppression lift persists exact actor/reason and one audit event'
);

ROLLBACK;
