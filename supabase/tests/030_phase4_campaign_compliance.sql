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
            ('platform', 'tenant_settings'),
            ('platform', 'tenant_holidays'),
            ('platform', 'brands'),
            ('iam', 'esign_sessions'),
            ('contacts', 'segments'),
            ('contacts', 'segment_versions'),
            ('campaign', 'templates'),
            ('campaign', 'template_versions'),
            ('campaign', 'template_reviews'),
            ('campaign', 'campaigns'),
            ('campaign', 'campaign_variants'),
            ('campaign', 'recipient_snapshots'),
            ('campaign', 'recipient_snapshot_items'),
            ('campaign', 'schedules'),
            ('campaign', 'steps'),
            ('campaign', 'transitions'),
            ('compliance', 'jurisdiction_profiles'),
            ('compliance', 'legal_rule_sets'),
            ('compliance', 'iys_consents'),
            ('compliance', 'iys_sync_jobs'),
            ('compliance', 'iys_sync_errors'),
            ('compliance', 'iys_write_jobs'),
            ('compliance', 'opt_out_events'),
            ('compliance', 'content_policies'),
            ('compliance', 'shortener_domains'),
            ('compliance', 'content_reviews'),
            ('compliance', 'kep_evidence'),
            ('compliance', 'esign_verifications'),
            ('compliance', 'dispatch_decisions'),
            ('audit', 'evidence_manifests'),
            ('audit', 'worm_mutation_attempts')
        ) expected(schema_name, table_name)
        LEFT JOIN pg_class relation ON relation.relname = expected.table_name
        LEFT JOIN pg_namespace namespace
          ON namespace.oid = relation.relnamespace
         AND namespace.nspname = expected.schema_name
        WHERE relation.oid IS NULL
           OR NOT relation.relrowsecurity
           OR NOT relation.relforcerowsecurity
    ),
    'all Phase 4 tables have ENABLE and FORCE RLS'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1 FROM pg_roles
        WHERE rolname IN ('owner_campaign', 'owner_compliance', 'owner_contacts')
          AND (rolcanlogin OR rolbypassrls OR rolsuper)
    ),
    'Phase 4 object owners cannot login, bypass RLS, or act as superuser'
);

INSERT INTO auth.users (id) VALUES ('91000000-0000-4000-8000-00000000000a');

INSERT INTO platform.brands (
    id, deployment_id, tenant_id, name, normalized_name, brand_code, status
) VALUES
    (
        '92000000-0000-4000-8000-00000000000a',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'Synthetic A', 'synthetic a', 'SYNTH_A', 'active'
    ),
    (
        '92000000-0000-4000-8000-00000000000b',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000b',
        'Synthetic B', 'synthetic b', 'SYNTH_B', 'active'
    );

INSERT INTO iam.esign_sessions (
    id, deployment_id, tenant_id, user_id, auth_session_token, method, purpose,
    payload_scope_hash, certificate_fingerprint, issuer_token, serial_token,
    ocsp_status, tsa_hash, ip_binding_token, device_binding_token,
    verified_at, expires_at
) VALUES (
    '93000000-0000-4000-8000-00000000000a',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '91000000-0000-4000-8000-00000000000a',
    digest('synthetic-auth-session', 'sha256'), 'nes', 'campaign_send',
    digest('synthetic-payload-scope', 'sha256'), digest('synthetic-certificate', 'sha256'),
    digest('synthetic-issuer', 'sha256'), digest('synthetic-serial', 'sha256'),
    'good', digest('synthetic-tsa', 'sha256'), digest('synthetic-ip', 'sha256'),
    digest('synthetic-device', 'sha256'), statement_timestamp(), statement_timestamp() + interval '1 hour'
);

INSERT INTO contacts.contacts (
    id, deployment_id, tenant_id, msisdn_ciphertext, msisdn_token, source
) VALUES
    (
        '94000000-0000-4000-8000-00000000000a',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '{"ciphertext":"synthetic-a"}'::jsonb, digest('synthetic-recipient-a', 'sha256'), 'manual'
    ),
    (
        '94000000-0000-4000-8000-00000000000b',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000b',
        '{"ciphertext":"synthetic-b"}'::jsonb, digest('synthetic-recipient-b', 'sha256'), 'manual'
    );

INSERT INTO contacts.segments (
    id, deployment_id, tenant_id, name, status, current_version, created_by
) VALUES (
    '95000000-0000-4000-8000-00000000000a',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'Synthetic Segment A', 'active', 1, '91000000-0000-4000-8000-00000000000a'
);
INSERT INTO contacts.segment_versions (
    id, deployment_id, tenant_id, segment_id, version, rule_ast, rule_hash, estimated_count, created_by
) VALUES (
    '95100000-0000-4000-8000-00000000000a',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '95000000-0000-4000-8000-00000000000a', 1,
    '{"op":"eq","field":"tag","value":"synthetic"}'::jsonb,
    digest('synthetic-segment-rule', 'sha256'), 1,
    '91000000-0000-4000-8000-00000000000a'
);

INSERT INTO compliance.sender_headers (
    id, deployment_id, tenant_id, normalized_value, display_value,
    status, created_by, submitted_at, decided_at
) VALUES (
    '96000000-0000-4000-8000-00000000000a',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'PHASEFOUR', 'PHASEFOUR', 'approved',
    '91000000-0000-4000-8000-00000000000a', statement_timestamp(), statement_timestamp()
);

INSERT INTO campaign.templates (
    id, deployment_id, tenant_id, brand_id, name, message_class, status, current_version, created_by
) VALUES (
    '97000000-0000-4000-8000-00000000000a',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '92000000-0000-4000-8000-00000000000a',
    'Synthetic Template A', 'commercial', 'active', 1,
    '91000000-0000-4000-8000-00000000000a'
);
INSERT INTO campaign.template_versions (
    id, deployment_id, tenant_id, template_id, version, body_ciphertext,
    body_hash, variable_schema, message_class, policy_version, created_by
) VALUES (
    '97100000-0000-4000-8000-00000000000a',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '97000000-0000-4000-8000-00000000000a', 1,
    '{"ciphertext":"synthetic"}'::jsonb, digest('synthetic-template-body', 'sha256'),
    '{"name":"string"}'::jsonb, 'commercial', 'tr-policy-1',
    '91000000-0000-4000-8000-00000000000a'
);

SELECT pg_temp.assert_sqlstate(
    $$UPDATE campaign.template_versions
      SET policy_version = 'tampered'
      WHERE id = '97100000-0000-4000-8000-00000000000a'$$,
    '55000',
    'template version cannot be mutated after creation'
);

INSERT INTO campaign.campaigns (
    id, deployment_id, tenant_id, brand_id, sender_header_id,
    template_version_id, authorization_session_id, name, message_class,
    timezone, state, requested_rate_tps, created_by
) VALUES (
    '98000000-0000-4000-8000-00000000000a',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '92000000-0000-4000-8000-00000000000a',
    '96000000-0000-4000-8000-00000000000a',
    '97100000-0000-4000-8000-00000000000a',
    '93000000-0000-4000-8000-00000000000a',
    'Synthetic Campaign A', 'commercial', 'Europe/Istanbul', 'draft', 100,
    '91000000-0000-4000-8000-00000000000a'
);
INSERT INTO campaign.campaign_variants (
    id, deployment_id, tenant_id, campaign_id, template_version_id, name, weight
) VALUES (
    '98100000-0000-4000-8000-00000000000a',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '98000000-0000-4000-8000-00000000000a',
    '97100000-0000-4000-8000-00000000000a', 'A', 100
);
INSERT INTO campaign.recipient_snapshots (
    id, deployment_id, tenant_id, campaign_id, segment_version_id,
    template_version_id, policy_version, price_version, manifest_hash,
    total_count, eligible_count, suppressed_count, invalid_count, finalized_at
) VALUES (
    '98200000-0000-4000-8000-00000000000a',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '98000000-0000-4000-8000-00000000000a',
    '95100000-0000-4000-8000-00000000000a',
    '97100000-0000-4000-8000-00000000000a',
    'tr-policy-1', 'price-1', digest('synthetic-snapshot', 'sha256'),
    1, 1, 0, 0, statement_timestamp()
);

SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO campaign.recipient_snapshot_items (
        id, deployment_id, tenant_id, campaign_id, snapshot_id, contact_id,
        variant_id, recipient_token, variables_ciphertext, rendered_body_hash, quote_hash
      ) VALUES (
        '98300000-0000-4000-8000-00000000000b',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        '98000000-0000-4000-8000-00000000000a',
        '98200000-0000-4000-8000-00000000000a',
        '94000000-0000-4000-8000-00000000000b',
        '98100000-0000-4000-8000-00000000000a',
        digest('synthetic-recipient-b', 'sha256'), '{"ciphertext":"synthetic"}'::jsonb,
        digest('synthetic-render', 'sha256'), digest('synthetic-quote', 'sha256')
      )$$,
    '23503',
    'T30 campaign snapshot cannot reference another tenant contact'
);

INSERT INTO campaign.recipient_snapshot_items (
    id, deployment_id, tenant_id, campaign_id, snapshot_id, contact_id,
    variant_id, recipient_token, variables_ciphertext, rendered_body_hash, quote_hash
) VALUES (
    '98300000-0000-4000-8000-00000000000a',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '98000000-0000-4000-8000-00000000000a',
    '98200000-0000-4000-8000-00000000000a',
    '94000000-0000-4000-8000-00000000000a',
    '98100000-0000-4000-8000-00000000000a',
    digest('synthetic-recipient-a', 'sha256'), '{"ciphertext":"synthetic"}'::jsonb,
    digest('synthetic-render', 'sha256'), digest('synthetic-quote', 'sha256')
);

SELECT pg_temp.assert_sqlstate(
    $$UPDATE campaign.recipient_snapshot_items
      SET quote_hash = digest('tampered-quote', 'sha256')
      WHERE id = '98300000-0000-4000-8000-00000000000a'$$,
    '55000',
    'T47 recipient quote snapshot cannot change while campaign is running'
);

SELECT pg_temp.assert_sqlstate(
    $$UPDATE campaign.recipient_snapshots
      SET manifest_hash = digest('tampered', 'sha256')
      WHERE id = '98200000-0000-4000-8000-00000000000a'$$,
    '55000',
    'T47 finalized recipient/price snapshot is immutable'
);

INSERT INTO compliance.iys_consents (
    id, deployment_id, tenant_id, brand_id, recipient_token, status,
    consent_occurred_at, observed_at, cache_expires_at, source, source_change_id
) VALUES (
    '99000000-0000-4000-8000-00000000000a',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '92000000-0000-4000-8000-00000000000a',
    digest('synthetic-recipient-a', 'sha256'), 'RET',
    statement_timestamp(), statement_timestamp(), statement_timestamp() + interval '5 minutes',
    'mo', 'synthetic-mo-event'
);

SELECT pg_temp.assert_sqlstate(
    $$UPDATE compliance.iys_consents
      SET status = 'ONAY', source = 'iys_pull'
      WHERE id = '99000000-0000-4000-8000-00000000000a'$$,
    '23514',
    'T3 RET always wins over a later ONAY write'
);

SELECT pg_temp.assert_sqlstate(
    $$UPDATE compliance.jurisdiction_profiles
      SET active = false
      WHERE code = 'TR'$$,
    '55000',
    'TR hard-gate jurisdiction profile cannot be disabled at runtime'
);

INSERT INTO objectstore.objects (
    id, deployment_id, tenant_id, bucket, category, detected_mime,
    byte_size, content_sha256, scan_status, state, retention_until
) VALUES (
    '9a000000-0000-4000-8000-00000000000a',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'audit-evidence', 'evidence', 'application/json', 128,
    digest('synthetic-evidence-object', 'sha256'), 'clean', 'available',
    statement_timestamp() + interval '4 years'
);

INSERT INTO audit.evidence_manifests (
    id, deployment_id, tenant_id, evidence_id, sequence, event_type,
    aggregate_type, aggregate_id, event_occurred_at, requested_at, generated_at,
    payload_hash, previous_hash, chain_hash, evidence_object_id,
    object_version_token, retention_until
) VALUES (
    '9b000000-0000-4000-8000-00000000000a',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'synthetic-evidence-1', 1, 'message.delivered', 'message',
    '9c000000-0000-4000-8000-00000000000a',
    statement_timestamp() - interval '3 years',
    statement_timestamp() - interval '1 minute', statement_timestamp(),
    digest('synthetic-payload', 'sha256'), NULL, digest('synthetic-chain', 'sha256'),
    '9a000000-0000-4000-8000-00000000000a',
    digest('synthetic-object-version', 'sha256'), statement_timestamp() + interval '4 years'
);

SELECT pg_temp.assert_sqlstate(
    $$UPDATE audit.evidence_manifests
      SET retention_until = statement_timestamp()
      WHERE id = '9b000000-0000-4000-8000-00000000000a'$$,
    '55000',
    'T34 WORM evidence update is blocked'
);
SELECT pg_temp.assert_sqlstate(
    $$DELETE FROM audit.evidence_manifests
      WHERE id = '9b000000-0000-4000-8000-00000000000a'$$,
    '55000',
    'T34 WORM evidence delete is blocked'
);

SELECT pg_temp.assert_true(
    NOT has_table_privilege('svc_control_api', 'campaign.campaigns', 'SELECT')
    AND NOT has_table_privilege('svc_control_api', 'campaign.campaigns', 'INSERT')
    AND NOT has_table_privilege('svc_compliance', 'compliance.iys_consents', 'SELECT')
    AND NOT has_table_privilege('svc_compliance', 'compliance.iys_consents', 'INSERT')
    AND NOT has_table_privilege('svc_compliance', 'compliance.iys_consents', 'UPDATE')
    AND NOT has_table_privilege('svc_archive', 'audit.evidence_manifests', 'UPDATE')
    AND NOT has_table_privilege('svc_archive', 'audit.evidence_manifests', 'DELETE'),
    'Phase 4 does not broaden runtime database roles'
);

-- Accidental future direct grants remain deny-by-default until explicit policies
-- and a reviewed repository transaction are introduced.
GRANT USAGE ON SCHEMA campaign, compliance TO authenticated;
GRANT SELECT ON campaign.campaigns, compliance.iys_consents TO authenticated;
SELECT set_config('request.jwt.claim.sub', '91000000-0000-4000-8000-00000000000a', true);
SET LOCAL ROLE authenticated;
SELECT pg_temp.assert_true(
    NOT EXISTS (SELECT 1 FROM campaign.campaigns)
    AND NOT EXISTS (SELECT 1 FROM compliance.iys_consents),
    'authenticated receives zero Phase 4 rows without explicit reviewed policy'
);
RESET ROLE;

ROLLBACK;
