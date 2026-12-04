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

CREATE FUNCTION pg_temp.assert_affected(
    statement text,
    expected_rows bigint,
    description text
)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    actual_rows bigint;
BEGIN
    EXECUTE statement;
    GET DIAGNOSTICS actual_rows = ROW_COUNT;
    IF actual_rows <> expected_rows THEN
        RAISE EXCEPTION 'assertion failed: % (expected rows %, got %)',
            description, expected_rows, actual_rows;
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
        EXECUTE format(
            'GRANT EXECUTE ON FUNCTION %I.assert_affected(text,bigint,text) TO %I',
            temp_schema, role_name
        );
    END LOOP;
END;
$grant_temp$;

-- Role and function posture: no Phase 2 runtime/definer bypass was introduced.
SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
        FROM pg_roles
        WHERE rolname IN (
            'svc_control_api', 'svc_compliance', 'svc_ingest', 'svc_archive'
        )
          AND (
              rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole
              OR rolreplication OR rolbypassrls
          )
    ),
    'Phase 2 runtime roles are NOLOGIN, NOSUPERUSER, and NOBYPASSRLS'
);

SELECT pg_temp.assert_true(
    (
        SELECT NOT rolcanlogin
           AND NOT rolsuper
           AND NOT rolbypassrls
        FROM pg_roles
        WHERE rolname = 'app_migrator'
    )
    AND NOT EXISTS (
        SELECT 1
        FROM pg_auth_members AS membership
        JOIN pg_roles AS member_role ON member_role.oid = membership.member
        JOIN pg_roles AS granted_role ON granted_role.oid = membership.roleid
        WHERE member_role.rolname IN (
            'svc_control_api', 'svc_compliance', 'svc_ingest', 'svc_archive'
        )
          AND granted_role.rolname = 'app_migrator'
    ),
    'the non-login migration exception is unreachable from every runtime role'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
        FROM pg_proc AS procedure
        JOIN pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
        WHERE namespace.nspname IN ('private', 'onboarding', 'compliance')
          AND procedure.proname IN (
              'phase2_context_matches',
              'reject_phase2_scope_reassignment',
              'reject_phase2_history_mutation',
              'guard_application_transition',
              'apply_application_review',
              'guard_header_transition',
              'guard_domain_transition',
              'apply_header_review',
              'apply_domain_review'
          )
          AND (
              procedure.prosecdef
              OR NOT EXISTS (
                  SELECT 1
                  FROM unnest(coalesce(procedure.proconfig, ARRAY[]::text[])) AS config(setting)
                  WHERE config.setting LIKE 'search_path=%'
                    AND config.setting NOT LIKE '%public%'
              )
          )
    ),
    'Phase 2 helpers are SECURITY INVOKER with an empty fixed search_path'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
        FROM pg_policies
        WHERE schemaname IN ('onboarding', 'contacts', 'compliance', 'objectstore')
          AND (
              'anon' = ANY (roles)
              OR 'authenticated' = ANY (roles)
              OR 'service_role' = ANY (roles)
          )
    )
    AND NOT has_table_privilege('anon', 'onboarding.applications', 'SELECT')
    AND NOT has_table_privilege('authenticated', 'contacts.contacts', 'SELECT')
    AND NOT has_table_privilege('service_role', 'objectstore.objects', 'SELECT'),
    'browser roles and Supabase service_role have no Phase 2 direct surface'
);

SELECT pg_temp.assert_true(
    has_column_privilege(
        'svc_control_api', 'onboarding.applications', 'company_identity_token', 'SELECT'
    )
    AND NOT has_column_privilege(
        'svc_compliance', 'onboarding.applications', 'company_identity_token', 'SELECT'
    )
    AND has_column_privilege(
        'svc_ingest', 'contacts.contacts', 'msisdn_token', 'SELECT'
    )
    AND NOT has_column_privilege(
        'svc_ingest', 'contacts.contacts', 'msisdn_ciphertext', 'SELECT'
    ),
    'runtime read grants are column-scoped around service responsibilities'
);

SELECT pg_temp.assert_true(
    (
        SELECT count(*) = 11
        FROM pg_trigger
        WHERE NOT tgisinternal
          AND tgname IN (
              'applications_touch_updated_at',
              'contracts_touch_updated_at',
              'sender_headers_touch_updated_at',
              'verified_domains_touch_updated_at',
              'objects_touch_updated_at',
              'custom_fields_touch_updated_at',
              'contacts_touch_updated_at',
              'lists_touch_updated_at',
              'tags_touch_updated_at',
              'import_jobs_touch_updated_at',
              'export_jobs_touch_updated_at'
          )
    )
    AND (
        SELECT count(*) = 23
        FROM pg_trigger
        WHERE NOT tgisinternal
          AND tgname LIKE '%_reject_scope_reassignment'
    )
    AND (
        SELECT count(*) = 7
        FROM pg_trigger
        WHERE NOT tgisinternal
          AND tgname IN (
              'reviews_reject_mutation',
              'application_events_reject_mutation',
              'header_reviews_reject_mutation',
              'domain_reviews_reject_mutation',
              'scan_results_reject_mutation',
              'signed_url_requests_reject_mutation',
              'import_errors_reject_mutation'
          )
    ),
    'all mutable, tenant-scoped, and append-only Phase 2 trigger contracts exist'
);

-- No context means no rows and no write path.
SELECT set_config('app.deployment_id', '', true);
SELECT set_config('app.tenant_id', '', true);
SELECT set_config('app.actor_id', '', true);
SELECT set_config('app.request_id', '', true);
SET LOCAL ROLE svc_control_api;

SELECT pg_temp.assert_true(
    NOT EXISTS (SELECT 1 FROM onboarding.applications),
    'missing tenant/deployment context returns zero Phase 2 rows'
);
SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO onboarding.applications (
        id, deployment_id, tenant_id, source, company_identity_token,
        requested_services, status, created_by, submitted_at
      ) VALUES (
        '90000000-0000-4000-8000-000000000001',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'portal',
        '\xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'::bytea,
        ARRAY['sms']::text[], 'submitted',
        '93000000-0000-4000-8000-000000000001',
        statement_timestamp()
      )$$,
    '42501',
    'missing context rejects a Phase 2 insert'
);
RESET ROLE;

-- Tenant A creates only tenant-owned/request-owned data.
SELECT set_config(
    'app.deployment_id', '30000000-0000-4000-8000-000000000001', true
);
SELECT set_config(
    'app.tenant_id', '40000000-0000-4000-8000-00000000000a', true
);
SELECT set_config(
    'app.actor_id', '93000000-0000-4000-8000-00000000000a', true
);
SELECT set_config(
    'app.request_id', '93100000-0000-4000-8000-00000000000a', true
);
SET LOCAL ROLE svc_control_api;

INSERT INTO onboarding.applications (
    id, deployment_id, tenant_id, source, company_identity_token,
    requested_services, status, created_by, submitted_at
) VALUES (
    '90000000-0000-4000-8000-00000000000a',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'portal',
    '\xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'::bytea,
    ARRAY['sms']::text[], 'submitted',
    '93000000-0000-4000-8000-00000000000a',
    statement_timestamp()
);

INSERT INTO compliance.sender_headers (
    id, deployment_id, tenant_id, normalized_value, display_value,
    status, created_by, submitted_at
) VALUES (
    '90100000-0000-4000-8000-00000000000a',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'RUNTESTA', 'RUNTESTA', 'submitted',
    '93000000-0000-4000-8000-00000000000a',
    statement_timestamp()
);

INSERT INTO compliance.verified_domains (
    id, deployment_id, tenant_id, normalized_domain, verification_method,
    challenge_token_hash, verification_status, status, created_by, submitted_at
) VALUES (
    '90200000-0000-4000-8000-00000000000a',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'runtime-a.example.invalid', 'dns_txt',
    '\xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'::bytea,
    'pending', 'submitted',
    '93000000-0000-4000-8000-00000000000a',
    statement_timestamp()
);

SELECT * FROM objectstore.create_upload(
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '93000000-0000-4000-8000-00000000000a',
    '93100000-0000-4000-8000-00000000000a',
    '90300000-0000-4000-8000-00000000000a',
    'imports-quarantine', 'imports', 'text/csv', 10,
    decode(repeat('cc', 32), 'hex')
);
SELECT * FROM objectstore.complete_upload(
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '93000000-0000-4000-8000-00000000000a',
    '93100000-0000-4000-8000-00000000000a',
    '90300000-0000-4000-8000-00000000000a',
    'text/csv', 10, decode(repeat('cc', 32), 'hex')
);

INSERT INTO contacts.lists (
    id, deployment_id, tenant_id, name, name_normalized, created_by
) VALUES (
    '90400000-0000-4000-8000-00000000000a',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'Runtime A', 'runtime a',
    '93000000-0000-4000-8000-00000000000a'
);

INSERT INTO contacts.import_jobs (
    id, deployment_id, tenant_id, source_object_id, format, status, created_by
) VALUES (
    '90500000-0000-4000-8000-00000000000a',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '90300000-0000-4000-8000-00000000000a',
    'csv', 'uploaded', '93000000-0000-4000-8000-00000000000a'
);

UPDATE contacts.lists
   SET description = 'touch trigger evidence'
 WHERE id = '90400000-0000-4000-8000-00000000000a';
SELECT pg_temp.assert_true(
    (
        SELECT updated_at > created_at
        FROM contacts.lists
        WHERE id = '90400000-0000-4000-8000-00000000000a'
    ),
    'database touch trigger advances updated_at on a mutable Phase 2 row'
);

SELECT pg_temp.assert_sqlstate(
    $$UPDATE onboarding.applications
         SET status = 'approved'
       WHERE id = '90000000-0000-4000-8000-00000000000a'$$,
    '23514',
    'control API cannot bypass application review with a direct state update'
);
SELECT pg_temp.assert_sqlstate(
    $$UPDATE compliance.sender_headers
         SET status = 'approved'
       WHERE id = '90100000-0000-4000-8000-00000000000a'$$,
    '23514',
    'control API cannot bypass header review with a direct state update'
);
SELECT pg_temp.assert_sqlstate(
    $$UPDATE compliance.verified_domains
         SET status = 'approved'
       WHERE id = '90200000-0000-4000-8000-00000000000a'$$,
    '23514',
    'control API cannot bypass domain review with a direct state update'
);
RESET ROLE;

-- Compliance reviews drive parent state, workflow evidence, and audit evidence
-- in one statement/transaction.  Direct event fabrication remains blocked.
SET LOCAL ROLE svc_compliance;

SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO onboarding.reviews (
        id, deployment_id, tenant_id, application_id,
        decision, reason_code, reason_text, policy_version, request_id
      ) VALUES (
        '91000000-0000-4000-8000-000000000090',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '90000000-0000-4000-8000-00000000000a',
        'start_review', 'missing_actor', 'Synthetic invalid decision',
        'runtime-test-v1', '91100000-0000-4000-8000-000000000090'
      )$$,
    '42501',
    'review decision requires an actor bound to request context'
);
SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO onboarding.reviews (
        id, deployment_id, tenant_id, application_id, reviewer_actor_id,
        decision, reason_code, reason_text, policy_version, request_id
      ) VALUES (
        '91000000-0000-4000-8000-000000000091',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '90000000-0000-4000-8000-00000000000a',
        '93000000-0000-4000-8000-00000000000a',
        'start_review', 'blank_reason', '   ',
        'runtime-test-v1', '91100000-0000-4000-8000-000000000091'
      )$$,
    '23514',
    'review decision requires a nonblank bounded reason'
);

SELECT pg_temp.assert_sqlstate(
    $$UPDATE onboarding.applications
         SET status = 'approved', decided_at = statement_timestamp()
       WHERE id = '90000000-0000-4000-8000-00000000000a'$$,
    '23514',
    'compliance service cannot directly write an operator-owned state'
);
SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO onboarding.application_events (
        deployment_id, tenant_id, application_id, from_status, to_status,
        actor_type, actor_id, reason_code, request_id
      ) VALUES (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '90000000-0000-4000-8000-00000000000a',
        'submitted', 'approved', 'operator',
        '93000000-0000-4000-8000-00000000000a',
        'fabricated_event',
        '90600000-0000-4000-8000-000000000001'
      )$$,
    '42501',
    'application event inserts are accepted only from a review trigger'
);
SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO audit.events (
        deployment_id, tenant_id, actor_type, actor_id, event_type,
        target_type, target_id, reason_code, request_id
      ) VALUES (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'operator', '93000000-0000-4000-8000-00000000000a',
        'onboarding.application_reviewed', 'onboarding_application',
        '90000000-0000-4000-8000-00000000000a',
        'fabricated_audit',
        '90600000-0000-4000-8000-000000000002'
      )$$,
    '42501',
    'Phase 2 audit inserts are accepted only from a review trigger'
);

INSERT INTO onboarding.reviews (
    id, deployment_id, tenant_id, application_id, reviewer_actor_id,
    decision, reason_code, reason_text, policy_version, request_id
) VALUES
    (
        '91000000-0000-4000-8000-000000000001',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '90000000-0000-4000-8000-00000000000a',
        '93000000-0000-4000-8000-00000000000a',
        'start_review', 'queue_claimed', 'Synthetic review start',
        'runtime-test-v1', '91100000-0000-4000-8000-000000000001'
    ),
    (
        '91000000-0000-4000-8000-000000000002',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '90000000-0000-4000-8000-00000000000a',
        '93000000-0000-4000-8000-00000000000a',
        'approve', 'documents_verified', 'Synthetic approval',
        'runtime-test-v1', '91100000-0000-4000-8000-000000000002'
    );

INSERT INTO compliance.header_reviews (
    id, deployment_id, tenant_id, header_id, reviewer_actor_id,
    decision, reason_code, reason_text, policy_version, request_id
) VALUES
    (
        '91200000-0000-4000-8000-000000000001',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '90100000-0000-4000-8000-00000000000a',
        '93000000-0000-4000-8000-00000000000a',
        'start_review', 'queue_claimed', 'Synthetic review start',
        'runtime-test-v1', '91300000-0000-4000-8000-000000000001'
    ),
    (
        '91200000-0000-4000-8000-000000000002',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '90100000-0000-4000-8000-00000000000a',
        '93000000-0000-4000-8000-00000000000a',
        'approve', 'registry_verified', 'Synthetic approval',
        'runtime-test-v1', '91300000-0000-4000-8000-000000000002'
    );

INSERT INTO compliance.domain_reviews (
    id, deployment_id, tenant_id, domain_id, reviewer_actor_id,
    decision, reason_code, reason_text, policy_version, request_id
) VALUES (
    '91400000-0000-4000-8000-000000000001',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '90200000-0000-4000-8000-00000000000a',
    '93000000-0000-4000-8000-00000000000a',
    'start_review', 'queue_claimed', 'Synthetic review start',
    'runtime-test-v1', '91500000-0000-4000-8000-000000000001'
);

SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO compliance.domain_reviews (
        id, deployment_id, tenant_id, domain_id, reviewer_actor_id,
        decision, reason_code, reason_text, policy_version, request_id
      ) VALUES (
        '91400000-0000-4000-8000-000000000099',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '90200000-0000-4000-8000-00000000000a',
        '93000000-0000-4000-8000-00000000000a',
        'approve', 'premature_approval', 'Synthetic rejected attempt',
        'runtime-test-v1', '91500000-0000-4000-8000-000000000099'
      )$$,
    '23514',
    'domain approval is rejected before verification is complete'
);
RESET ROLE;

SET LOCAL ROLE svc_control_api;
UPDATE compliance.verified_domains
   SET verification_status = 'verified',
       verified_at = statement_timestamp()
 WHERE id = '90200000-0000-4000-8000-00000000000a';
RESET ROLE;

SET LOCAL ROLE svc_compliance;
INSERT INTO compliance.domain_reviews (
    id, deployment_id, tenant_id, domain_id, reviewer_actor_id,
    decision, reason_code, reason_text, policy_version, request_id
) VALUES (
    '91400000-0000-4000-8000-000000000002',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '90200000-0000-4000-8000-00000000000a',
    '93000000-0000-4000-8000-00000000000a',
    'approve', 'dns_verified', 'Synthetic approval',
    'runtime-test-v1', '91500000-0000-4000-8000-000000000002'
);
RESET ROLE;

SELECT pg_temp.assert_true(
    (SELECT status = 'approved' AND decided_at IS NOT NULL
       FROM onboarding.applications
      WHERE id = '90000000-0000-4000-8000-00000000000a')
    AND
    (SELECT status = 'approved' AND decided_at IS NOT NULL
       FROM compliance.sender_headers
      WHERE id = '90100000-0000-4000-8000-00000000000a')
    AND
    (SELECT status = 'approved'
            AND verification_status = 'verified'
            AND decided_at IS NOT NULL
       FROM compliance.verified_domains
      WHERE id = '90200000-0000-4000-8000-00000000000a'),
    'review insertion atomically advances all three parent state machines'
);

SELECT pg_temp.assert_true(
    (SELECT count(*) = 2
       FROM onboarding.application_events
      WHERE application_id = '90000000-0000-4000-8000-00000000000a')
    AND
    (SELECT count(*) = 6
       FROM audit.events
      WHERE request_id IN (
          '91100000-0000-4000-8000-000000000001',
          '91100000-0000-4000-8000-000000000002',
          '91300000-0000-4000-8000-000000000001',
          '91300000-0000-4000-8000-000000000002',
          '91500000-0000-4000-8000-000000000001',
          '91500000-0000-4000-8000-000000000002'
      ))
    AND NOT EXISTS (
        SELECT 1
        FROM audit.events
        WHERE request_id = '91500000-0000-4000-8000-000000000099'
    ),
    'successful reviews create exact event/audit evidence and failed reviews create none'
);

-- Generate scan evidence only through the leased compliance workflow.
SELECT set_config('app.tenant_id', '', true);
SET LOCAL ROLE svc_compliance;
SELECT * FROM objectstore.claim_scan('runtime-integrity-scan', 30, 5)
\gset runtime_scan_
RESET ROLE;
SELECT set_config(
    'app.tenant_id', '40000000-0000-4000-8000-00000000000a', true
);
SET LOCAL ROLE svc_compliance;
SELECT pg_temp.assert_true(
    objectstore.complete_scan(
        :'runtime_scan_tenant_id'::uuid,
        :'runtime_scan_object_id'::uuid,
        'runtime-integrity-scan', :'runtime_scan_lease_token'::uuid,
        'clean', 'clamav', '1.0', 'fixture-1', 'clean', false, 1, 5
    ),
    'append-only scan result is produced through an active lease'
);
RESET ROLE;

SET LOCAL ROLE svc_ingest;
INSERT INTO contacts.import_errors (
    id, deployment_id, tenant_id, import_job_id,
    row_number, column_key, error_code
) VALUES (
    '92100000-0000-4000-8000-000000000001',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '90500000-0000-4000-8000-00000000000a',
    2, 'msisdn', 'invalid_format'
);
RESET ROLE;

SET LOCAL ROLE svc_control_api;
INSERT INTO objectstore.signed_url_requests (
    id, deployment_id, tenant_id, object_id, requested_key_hash,
    operation, actor_type, actor_id, reason_code, outcome, request_id
) VALUES (
    '92200000-0000-4000-8000-000000000001',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '90300000-0000-4000-8000-00000000000a',
    '\xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc'::bytea,
    'download', 'user', '93000000-0000-4000-8000-00000000000a',
    'import_preview', 'denied',
    '92300000-0000-4000-8000-000000000001'
);
RESET ROLE;

SELECT pg_temp.assert_sqlstate(
    $$UPDATE onboarding.reviews SET reason_code = 'tamper'
       WHERE id = '91000000-0000-4000-8000-000000000001'$$,
    '55000',
    'application reviews are append-only'
);
SELECT pg_temp.assert_sqlstate(
    $$DELETE FROM onboarding.application_events
       WHERE application_id = '90000000-0000-4000-8000-00000000000a'$$,
    '55000',
    'application workflow events are append-only'
);
SELECT pg_temp.assert_sqlstate(
    $$DELETE FROM compliance.header_reviews
       WHERE id = '91200000-0000-4000-8000-000000000001'$$,
    '55000',
    'header reviews are append-only'
);
SELECT pg_temp.assert_sqlstate(
    $$UPDATE compliance.domain_reviews SET reason_code = 'tamper'
       WHERE id = '91400000-0000-4000-8000-000000000001'$$,
    '55000',
    'domain reviews are append-only'
);
SELECT pg_temp.assert_sqlstate(
    $$UPDATE objectstore.scan_results SET result_code = 'tamper'
       WHERE object_id = '90300000-0000-4000-8000-00000000000a'$$,
    '55000',
    'scan results are append-only'
);
SELECT pg_temp.assert_sqlstate(
    $$DELETE FROM objectstore.signed_url_requests
       WHERE id = '92200000-0000-4000-8000-000000000001'$$,
    '55000',
    'signed URL authorization evidence is append-only'
);
SELECT pg_temp.assert_sqlstate(
    $$UPDATE contacts.import_errors SET error_code = 'tamper'
       WHERE id = '92100000-0000-4000-8000-000000000001'$$,
    '55000',
    'import errors are append-only'
);
SELECT pg_temp.assert_sqlstate(
    $$UPDATE contacts.lists
         SET tenant_id = '40000000-0000-4000-8000-00000000000b'
       WHERE id = '90400000-0000-4000-8000-00000000000a'$$,
    '23514',
    'tenant ownership is immutable even for a migration/admin connection'
);
SELECT pg_temp.assert_sqlstate(
    $$UPDATE contacts.lists
         SET deployment_id = '93000000-0000-4000-8000-000000000099'
       WHERE id = '90400000-0000-4000-8000-00000000000a'$$,
    '23514',
    'deployment ownership is immutable even for a migration/admin connection'
);

-- T30: a child row in tenant B cannot attach to tenant A's list.
SELECT set_config(
    'app.tenant_id', '40000000-0000-4000-8000-00000000000b', true
);
SELECT set_config(
    'app.actor_id', '93000000-0000-4000-8000-00000000000b', true
);
SELECT set_config(
    'app.request_id', '93100000-0000-4000-8000-00000000000b', true
);
SET LOCAL ROLE svc_ingest;
INSERT INTO contacts.contacts (
    id, deployment_id, tenant_id, msisdn_ciphertext, msisdn_token, source,
    created_by
) VALUES (
    '92400000-0000-4000-8000-00000000000b',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000b',
    '{"ciphertext":"synthetic"}'::jsonb,
    '\xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd'::bytea,
    'csv', '93000000-0000-4000-8000-00000000000b'
);
SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO contacts.list_members (
        id, deployment_id, tenant_id, list_id, contact_id, added_by
      ) VALUES (
        '92500000-0000-4000-8000-00000000000b',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000b',
        '90400000-0000-4000-8000-00000000000a',
        '92400000-0000-4000-8000-00000000000b',
        '93000000-0000-4000-8000-00000000000b'
      )$$,
    '23503',
    'T30 cross-tenant list membership is rejected by composite parent FK'
);

-- T2: tenant B ingest cannot see tenant A's approved sender identity.
SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
        FROM compliance.sender_headers
        WHERE id = '90100000-0000-4000-8000-00000000000a'
          AND status = 'approved'
    ),
    'T2 sender-header authorization cannot cross the tenant boundary'
);
RESET ROLE;

-- T32: tenant B cannot observe or authorize tenant A's object.
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
        FROM objectstore.objects
        WHERE id = '90300000-0000-4000-8000-00000000000a'
    ),
    'T32 tenant B cannot read tenant A object metadata'
);
SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO objectstore.signed_url_requests (
        id, deployment_id, tenant_id, object_id, requested_key_hash,
        operation, actor_type, actor_id, reason_code, outcome
      ) VALUES (
        '92600000-0000-4000-8000-00000000000b',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000b',
        '90300000-0000-4000-8000-00000000000a',
        '\xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee'::bytea,
        'download', 'user', '93000000-0000-4000-8000-00000000000b',
        'cross_tenant_probe', 'denied'
      )$$,
    '23503',
    'T32 signed URL evidence cannot reference another tenant object'
);
RESET ROLE;

-- Wrong deployment with a valid tenant is also denied (tenant-only checks are
-- insufficient in active/passive deployment topology).
SELECT set_config(
    'app.deployment_id', '93000000-0000-4000-8000-000000000099', true
);
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true(
    NOT EXISTS (SELECT 1 FROM contacts.contacts),
    'wrong deployment context returns zero tenant rows'
);
SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO contacts.lists (
        id, deployment_id, tenant_id, name, name_normalized, created_by
      ) VALUES (
        '92700000-0000-4000-8000-00000000000b',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000b',
        'Wrong deployment', 'wrong deployment',
        '93000000-0000-4000-8000-00000000000b'
      )$$,
    '42501',
    'wrong deployment context rejects a tenant write'
);
RESET ROLE;

-- T31: control/browser roles cannot access the message data plane and ingest
-- cannot access billing. The control API has namespace resolution only for
-- bounded Developer Center RPCs; it still has no messaging table privilege.
SELECT pg_temp.assert_true(
    NOT has_schema_privilege('svc_ingest', 'billing', 'USAGE')
    AND NOT has_schema_privilege('svc_archive', 'billing', 'USAGE')
    AND has_schema_privilege('svc_control_api', 'messaging', 'USAGE')
    AND NOT has_table_privilege('svc_control_api', 'messaging.messages', 'SELECT')
    AND NOT has_table_privilege('svc_control_api', 'messaging.webhook_endpoints', 'SELECT')
    AND NOT has_schema_privilege('service_role', 'messaging', 'USAGE'),
    'T31 control/browser roles cannot access the message data plane and ingest cannot access billing'
);

ROLLBACK;
