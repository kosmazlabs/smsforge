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
    statement text, expected_state text, description text
) RETURNS void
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
            description, expected_state, COALESCE(actual_state, 'no error');
    END IF;
END;
$$;

CREATE FUNCTION pg_temp.assert_sqlstate_message(
    statement text, expected_state text, expected_message text,
    description text
) RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    actual_state text;
    actual_message text;
BEGIN
    BEGIN
        EXECUTE statement;
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS
            actual_state = RETURNED_SQLSTATE,
            actual_message = MESSAGE_TEXT;
    END;
    IF actual_state IS DISTINCT FROM expected_state
       OR actual_message IS DISTINCT FROM expected_message THEN
        RAISE EXCEPTION
            'assertion failed: % (expected %/%, got %/%)',
            description, expected_state, expected_message,
            COALESCE(actual_state, 'no error'),
            COALESCE(actual_message, 'no error');
    END IF;
END;
$$;

DO $grant_temp$
DECLARE
    temp_schema text;
    role_name text;
BEGIN
    SELECT nspname
      INTO STRICT temp_schema
      FROM pg_catalog.pg_namespace
     WHERE oid = pg_catalog.pg_my_temp_schema();
    FOREACH role_name IN ARRAY ARRAY['svc_media_gateway', 'svc_routing', 'anon'] LOOP
        EXECUTE pg_catalog.format(
            'GRANT USAGE ON SCHEMA %I TO %I', temp_schema, role_name
        );
        EXECUTE pg_catalog.format(
            'GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO %I',
            temp_schema, role_name
        );
        EXECUTE pg_catalog.format(
            'GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO %I',
            temp_schema, role_name
        );
        EXECUTE pg_catalog.format(
            'GRANT EXECUTE ON FUNCTION %I.assert_sqlstate_message(text,text,text,text) TO %I',
            temp_schema, role_name
        );
    END LOOP;
END;
$grant_temp$;

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
          FROM (VALUES
                ('media.xms_effect_operations'),
                ('media.xms_session_bindings'),
                ('media.xms_provider_events')
          ) AS expected(relation_name)
          LEFT JOIN pg_catalog.pg_class AS relation
            ON relation.oid = pg_catalog.to_regclass(expected.relation_name)
          LEFT JOIN pg_catalog.pg_roles AS owner_role
            ON owner_role.oid = relation.relowner
         WHERE relation.oid IS NULL
            OR NOT relation.relrowsecurity
            OR NOT relation.relforcerowsecurity
            OR owner_role.rolname IS DISTINCT FROM 'owner_media'
            OR EXISTS (
                SELECT 1
                  FROM (VALUES
                        ('anon'), ('authenticated'), ('service_role'),
                        ('svc_control_api'), ('svc_ingest'), ('svc_compliance'),
                        ('svc_billing'), ('svc_routing'), ('svc_scheduler'),
                        ('svc_dlr'), ('svc_archive'), ('svc_audit_writer'),
                        ('svc_media_gateway')
                  ) AS runtime(role_name)
                  CROSS JOIN (VALUES
                        ('SELECT'), ('INSERT'), ('UPDATE'), ('DELETE'),
                        ('TRUNCATE'), ('REFERENCES'), ('TRIGGER'), ('MAINTAIN')
                  ) AS candidate(privilege_name)
                 WHERE pg_catalog.has_table_privilege(
                    runtime.role_name, relation.oid, candidate.privilege_name
                 )
            )
            OR EXISTS (
                SELECT 1
                  FROM pg_catalog.aclexplode(COALESCE(
                        relation.relacl,
                        pg_catalog.acldefault('r', relation.relowner)
                  )) AS privilege
                 WHERE privilege.grantee = 0
                   AND privilege.privilege_type IN (
                        'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE',
                        'REFERENCES', 'TRIGGER', 'MAINTAIN'
                   )
            )
    ),
    'XMS durable authority tables are owner_media FORCE-RLS with zero runtime table privilege'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
          FROM (VALUES
                ('media.authorize_xms_endpoint_token_v1(uuid,text,bigint,text,text,text,text)'),
                ('media.authorize_xms_control_read_v1(uuid,text,bigint,text,text,text,text)'),
                ('media.lookup_xms_effect_v1(uuid,text,bigint,text,text,text,uuid,text,text)'),
                ('media.claim_xms_effect_v1(uuid,text,bigint,text,text,text,uuid,text,text,jsonb,jsonb,timestamptz)'),
                ('media.complete_xms_effect_v1(uuid,text,bigint,text,text,text,uuid,text,text,jsonb,timestamptz)'),
                ('media.reserve_xms_create_v1(uuid,text,bigint,text,text,uuid,text,text,jsonb,timestamptz)'),
                ('media.save_xms_created_v1(uuid,text,bigint,text,text,uuid,text,jsonb,bigint,bigint,timestamptz)'),
                ('media.lookup_xms_binding_v1(uuid,text,bigint,text,text,uuid)'),
                ('media.advance_xms_binding_v1(uuid,text,bigint,text,text,uuid,bigint,text,text,jsonb,bigint,bigint,timestamptz)'),
                ('media.authorize_xms_event_v1(uuid,text,bigint,text,text,uuid,text,jsonb)'),
                ('media.lookup_xms_event_v1(uuid,text,text,text,text)'),
                ('media.apply_xms_event_v1(uuid,text,bigint,text,text,uuid,text,text,text,bigint,jsonb,bigint,jsonb,jsonb,bigint)')
          ) AS expected(signature)
          LEFT JOIN pg_catalog.pg_proc AS procedure
            ON procedure.oid = pg_catalog.to_regprocedure(expected.signature)
          LEFT JOIN pg_catalog.pg_roles AS owner_role
            ON owner_role.oid = procedure.proowner
         WHERE procedure.oid IS NULL
            OR NOT procedure.prosecdef
            OR procedure.proconfig IS DISTINCT FROM ARRAY['search_path=""']::text[]
            OR owner_role.rolname IS DISTINCT FROM 'owner_media'
            OR NOT pg_catalog.has_function_privilege(
                'svc_media_gateway', procedure.oid, 'EXECUTE'
            )
            OR EXISTS (
                SELECT 1
                  FROM (VALUES
                        ('anon'), ('authenticated'), ('service_role'),
                        ('svc_control_api'), ('svc_ingest'), ('svc_compliance'),
                        ('svc_billing'), ('svc_routing'), ('svc_scheduler'),
                        ('svc_dlr'), ('svc_archive'), ('svc_audit_writer')
                  ) AS blocked(role_name)
                 WHERE pg_catalog.has_function_privilege(
                    blocked.role_name, procedure.oid, 'EXECUTE'
                 )
            )
            OR EXISTS (
                SELECT 1
                  FROM pg_catalog.aclexplode(COALESCE(
                        procedure.proacl,
                        pg_catalog.acldefault('f', procedure.proowner)
                  )) AS privilege
                 WHERE privilege.grantee = 0
                   AND privilege.privilege_type = 'EXECUTE'
            )
    ),
    'only media gateway can execute every fixed-search-path XMS definer RPC'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
          FROM information_schema.columns
         WHERE table_schema = 'media'
           AND table_name IN (
                'xms_effect_operations', 'xms_session_bindings',
                'xms_provider_events'
           )
           AND column_name ~ '(expires|expiry|lease|reclaim|retry_after)'
    ),
    'permanent XMS claims expose no TTL lease or reclaim column'
);

SELECT pg_temp.assert_true(
    EXISTS (
        SELECT 1
          FROM pg_catalog.pg_constraint AS constraint_row
         WHERE constraint_row.conrelid = 'media.session_actions'::pg_catalog.regclass
           AND constraint_row.conname = 'media_action_endpoint_token_v2'
           AND constraint_row.contype = 'c'
           AND constraint_row.convalidated
           AND EXISTS (
                SELECT 1
                  FROM pg_catalog.pg_depend AS dependency
                 WHERE dependency.classid = 'pg_catalog.pg_constraint'::pg_catalog.regclass
                   AND dependency.objid = constraint_row.oid
                   AND dependency.refobjid =
                        'media.xms_valid_endpoint_token(text)'::pg_catalog.regprocedure
           )
    )
    AND NOT EXISTS (
        SELECT 1
          FROM media.session_actions AS action
         WHERE media.xms_valid_endpoint_token(
                action.action_document #>> '{request,origin_endpoint_token}'
               ) IS NOT TRUE
            OR media.xms_valid_endpoint_token(
                action.action_document #>> '{request,destination_endpoint_token}'
               ) IS NOT TRUE
    ),
    'upgrade validates every historical action and keeps an explicit endpoint CHECK'
);

-- Endpoint identifiers mirror integrations/media.IsSafeEndpointToken exactly:
-- 1..200 bytes, leading alphanumeric, PII guards, exact 7..15 digit runs, and
-- no SHA-256-looking values. Runs of 16+ digits remain accepted by that public
-- contract and guard against accidentally narrowing it with [0-9]{7}.
SELECT pg_temp.assert_true(
    media.xms_valid_endpoint_token('x')
    AND media.xms_valid_endpoint_token('9')
    AND media.xms_valid_endpoint_token('a1')
    AND media.xms_valid_endpoint_token('9' || pg_catalog.repeat('a', 199))
    AND media.xms_valid_endpoint_token('x1234567890123456y')
    AND NOT media.xms_valid_endpoint_token('')
    AND NOT media.xms_valid_endpoint_token('x' || pg_catalog.repeat('a', 200))
    AND NOT media.xms_valid_endpoint_token('telToken')
    AND NOT media.xms_valid_endpoint_token('sipToken')
    AND NOT media.xms_valid_endpoint_token('httpToken')
    AND NOT media.xms_valid_endpoint_token('x1234567y')
    AND NOT media.xms_valid_endpoint_token(pg_catalog.repeat('a', 64)),
    'endpoint-token validator has exact public Go parity'
);

SELECT pg_catalog.set_config(
    'test.xms_action_document',
    pg_catalog.jsonb_build_object(
        'action_kind', 'create_session',
        'delivery_mode', 'live_session',
        'media_kind', 'audio',
        'result_contract_id', 'dmd-result-v1',
        'effect_binding', pg_catalog.jsonb_build_object(
            'decision_id', 'decision-reviewed',
            'profile_snapshot_id', 'a6500000-0000-4000-8000-000000000031',
            'customer_profile_id', 'customer-profile',
            'trigger_contract_id', 'dmd-trigger-v1',
            'result_contract_id', 'dmd-result-v1',
            'live_acceptance_id', 'live-acceptance'
        ),
        'authentication_evidence_id', 'a6500000-0000-4000-8000-000000000032',
        'evidence_id', 'a6500000-0000-4000-8000-000000000033',
        'request', pg_catalog.jsonb_build_object(
            'provider_id', 'dialogic_xms',
            'profile_id', 'dialogic_xms_2_public_call_resource',
            'codec_policy_snapshot_id', 'a6500000-0000-4000-8000-000000000041',
            'consent_policy_snapshot_id', 'a6500000-0000-4000-8000-000000000042',
            'route_policy_snapshot_id', 'a6500000-0000-4000-8000-000000000043',
            'max_duration_seconds', 300,
            'answer_timeout_seconds', 30,
            'media_kind', 'audio',
            'signaling', 'sip_1pcc',
            'transport', 'rtp_rtcp',
            'security', 'srtp_sdes',
            'audio_codec', 'opus',
            'video_codec', '',
            'origin_endpoint_token', 'originTokenAlpha',
            'destination_endpoint_token', 'destinationTokenBeta'
        )
    )::text,
    true
);

SELECT pg_temp.assert_true(
    media.valid_action_document_v1(
        pg_catalog.current_setting('test.xms_action_document')::jsonb
    )
    AND media.valid_action_document_v1(
        pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.current_setting('test.xms_action_document')::jsonb,
                '{request,origin_endpoint_token}', '"x"'::jsonb
            ),
            '{request,destination_endpoint_token}', '"9a"'::jsonb
        )
    )
    AND media.valid_action_document_v1(
        pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.current_setting('test.xms_action_document')::jsonb,
                '{request,origin_endpoint_token}',
                pg_catalog.to_jsonb('9' || pg_catalog.repeat('a', 199))
            ),
            '{request,destination_endpoint_token}',
            pg_catalog.to_jsonb('b' || pg_catalog.repeat('c', 199))
        )
    )
    AND NOT media.valid_action_document_v1(
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_action_document')::jsonb,
            '{request,origin_endpoint_token}', '"x1234567y"'::jsonb
        )
    )
    AND NOT media.valid_action_document_v1(
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_action_document')::jsonb,
            '{request,origin_endpoint_token}',
            pg_catalog.to_jsonb(pg_catalog.repeat('a', 64))
        )
    ),
    '063 action acceptance retained its legacy corpus and now accepts the full endpoint contract'
);

SELECT pg_catalog.set_config(
    'test.xms_now',
    pg_catalog.to_char(
        pg_catalog.statement_timestamp(), 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
    ),
    true
);
SELECT pg_catalog.set_config(
    'test.xms_now_nanos',
    media.xms_timestamp_nanos(
        pg_catalog.current_setting('test.xms_now')
    )::text,
    true
);

SELECT pg_catalog.set_config(
    'test.xms_create_request',
    pg_catalog.jsonb_build_object(
        'schema_version', 1,
        'tenant_id', '40000000-0000-4000-8000-00000000000a',
        'aggregate_id', 'a6500000-0000-4000-8000-000000000013',
        'idempotency_key', 'a6500000-0000-4000-8000-000000000012',
        'request_hash', pg_catalog.repeat('11', 32),
        'deployment_id', '30000000-0000-4000-8000-000000000001',
        'deployment_epoch', 7,
        'site_id', 'site-primary',
        'provider_id', 'dialogic_xms',
        'profile_id', 'dialogic_xms_2_public_call_resource',
        'session_id', 'a6500000-0000-4000-8000-000000000013',
        'attempt_id', 'a6500000-0000-4000-8000-000000000014',
        'codec_policy_snapshot_id', 'a6500000-0000-4000-8000-000000000041',
        'consent_policy_snapshot_id', 'a6500000-0000-4000-8000-000000000042',
        'route_policy_snapshot_id', 'a6500000-0000-4000-8000-000000000043',
        'max_duration_seconds', 300,
        'answer_timeout_seconds', 30,
        'media_kind', 'audio',
        'signaling', 'sip_1pcc',
        'transport', 'rtp_rtcp',
        'security', 'srtp_sdes',
        'audio_codec', 'opus',
        'video_codec', '',
        'origin_endpoint_token_sha256', pg_catalog.encode(extensions.digest(
            pg_catalog.convert_to('originTokenAlpha', 'UTF8'), 'sha256'
        ), 'hex'),
        'destination_endpoint_token_sha256', pg_catalog.encode(extensions.digest(
            pg_catalog.convert_to('destinationTokenBeta', 'UTF8'), 'sha256'
        ), 'hex')
    )::text,
    true
);

SELECT pg_catalog.set_config(
    'test.xms_initial_binding',
    pg_catalog.jsonb_build_object(
        'schema_version', 1,
        'profile_id', 'dialogic_xms_2_public_call_resource',
        'profile_evidence_sha256', pg_catalog.repeat('33', 32),
        'video_only_3pcc_profile_id', '',
        'video_only_3pcc_evidence_sha256', '',
        'production_create_safety_profile_id', 'safety-profile',
        'production_create_safety_evidence_sha256', pg_catalog.repeat('44', 32),
        'control_route_sha256', pg_catalog.repeat('45', 32),
        'app_id', 'safe-app',
        'request_hash', pg_catalog.repeat('11', 32),
        'vendor_call_id', 'call-alpha',
        'version', 1,
        'last_confirmed_state', 'establishing',
        'session', pg_catalog.jsonb_build_object(
            'tenant_id', '40000000-0000-4000-8000-00000000000a',
            'deployment_id', '30000000-0000-4000-8000-000000000001',
            'deployment_epoch', 7,
            'site_id', 'site-primary',
            'provider_id', 'dialogic_xms',
            'profile_id', 'dialogic_xms_2_public_call_resource',
            'attempt_id', 'a6500000-0000-4000-8000-000000000014',
            'max_duration_seconds', 300,
            'session_id', 'a6500000-0000-4000-8000-000000000013',
            'state', 'establishing',
            'media_kind', 'audio',
            'signaling', 'sip_1pcc',
            'transport', 'rtp_rtcp',
            'security', 'srtp_sdes',
            'audio_codec', 'opus',
            'video_codec', '',
            'node_token', 'node-alpha',
            'failover_count', 0,
            'created_at', pg_catalog.current_setting('test.xms_now'),
            'updated_at', pg_catalog.current_setting('test.xms_now'),
            'ended_at', '0001-01-01T00:00:00Z',
            'observed_duration_seconds', 0,
            'termination_code', '',
            'reconciliation_required', false
        )
    )::text,
    true
);

SELECT pg_catalog.set_config(
    'test.xms_unknown_binding',
    pg_catalog.jsonb_set(
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_initial_binding')::jsonb,
            '{session,state}', '"unknown"'::jsonb
        ),
        '{session,reconciliation_required}', 'true'::jsonb
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.xms_active_binding',
    pg_catalog.jsonb_set(
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_initial_binding')::jsonb,
            '{session,state}', '"active"'::jsonb
        ),
        '{last_confirmed_state}', '"active"'::jsonb
    )::text,
    true
);

SELECT pg_catalog.set_config(
    'test.xms_accepted_completion',
    pg_catalog.jsonb_build_object(
        'schema_version', 1,
        'result', pg_catalog.jsonb_build_object(
            'outcome', 'accepted',
            'session', pg_catalog.current_setting('test.xms_initial_binding')::jsonb
                -> 'session',
            'canonical_error', '',
            'retry_after_nanoseconds', 0
        ),
        'binding', pg_catalog.current_setting('test.xms_initial_binding')::jsonb
            - 'schema_version',
        'adapter_error', NULL
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.xms_unknown_completion',
    pg_catalog.jsonb_build_object(
        'schema_version', 1,
        'result', pg_catalog.jsonb_build_object(
            'outcome', 'unknown',
            'session', pg_catalog.current_setting('test.xms_unknown_binding')::jsonb
                -> 'session',
            'canonical_error', 'media_session_outcome_unknown',
            'retry_after_nanoseconds', 0
        ),
        'binding', pg_catalog.current_setting('test.xms_unknown_binding')::jsonb
            - 'schema_version',
        'adapter_error', pg_catalog.jsonb_build_object(
            'code', 'media_session_outcome_unknown',
            'kind', 'ambiguous',
            'retryable', false,
            'ambiguous', true,
            'committed', true,
            'retry_after_nanoseconds', 0
        )
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.xms_stale_unknown_binding',
    pg_catalog.jsonb_set(
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_unknown_binding')::jsonb,
            '{session,created_at}', '"1970-01-01T00:00:00Z"'::jsonb
        ),
        '{session,updated_at}', '"1970-01-01T00:00:00Z"'::jsonb
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.xms_stale_unknown_completion',
    pg_catalog.jsonb_set(
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_unknown_completion')::jsonb,
            '{result,session}',
            pg_catalog.current_setting('test.xms_stale_unknown_binding')::jsonb
                -> 'session'
        ),
        '{binding}',
        pg_catalog.current_setting('test.xms_stale_unknown_binding')::jsonb
            - 'schema_version'
    )::text,
    true
);

SELECT pg_catalog.set_config(
    'test.xms_zero_session',
    pg_catalog.jsonb_build_object(
        'tenant_id', '', 'deployment_id', '', 'deployment_epoch', 0,
        'site_id', '', 'provider_id', '', 'profile_id', '', 'attempt_id', '',
        'max_duration_seconds', 0, 'session_id', '', 'state', '',
        'media_kind', '', 'signaling', '', 'transport', '', 'security', '',
        'audio_codec', '', 'video_codec', '', 'node_token', '',
        'failover_count', 0, 'created_at', '0001-01-01T00:00:00Z',
        'updated_at', '0001-01-01T00:00:00Z',
        'ended_at', '0001-01-01T00:00:00Z',
        'observed_duration_seconds', 0, 'termination_code', '',
        'reconciliation_required', false
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.xms_rejected_completion',
    pg_catalog.jsonb_build_object(
        'schema_version', 1,
        'result', pg_catalog.jsonb_build_object(
            'outcome', 'rejected',
            'session', pg_catalog.current_setting('test.xms_zero_session')::jsonb,
            'canonical_error', 'integration_permanently_rejected',
            'retry_after_nanoseconds', 0
        ),
        'binding', NULL,
        'adapter_error', pg_catalog.jsonb_build_object(
            'code', 'integration_permanently_rejected',
            'kind', 'permanent', 'retryable', false, 'ambiguous', false,
            'committed', false, 'retry_after_nanoseconds', 0
        )
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.xms_retryable_completion',
    pg_catalog.jsonb_build_object(
        'schema_version', 1,
        'result', pg_catalog.jsonb_build_object(
            'outcome', 'retryable_failure',
            'session', pg_catalog.current_setting('test.xms_zero_session')::jsonb,
            'canonical_error', 'integration_temporarily_unavailable',
            'retry_after_nanoseconds', 1000000000
        ),
        'binding', NULL,
        'adapter_error', pg_catalog.jsonb_build_object(
            'code', 'integration_temporarily_unavailable',
            'kind', 'transient', 'retryable', true, 'ambiguous', false,
            'committed', false, 'retry_after_nanoseconds', 1000000000
        )
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.xms_request_only_unknown_session',
    pg_catalog.jsonb_build_object(
        'tenant_id', '40000000-0000-4000-8000-00000000000a',
        'deployment_id', '30000000-0000-4000-8000-000000000001',
        'deployment_epoch', 7, 'site_id', 'site-primary',
        'provider_id', 'dialogic_xms',
        'profile_id', 'dialogic_xms_2_public_call_resource',
        'attempt_id', 'a6500000-0000-4000-8000-000000000014',
        'max_duration_seconds', 300,
        'session_id', 'a6500000-0000-4000-8000-000000000013',
        'state', 'unknown', 'media_kind', 'audio', 'signaling', 'sip_1pcc',
        'transport', 'rtp_rtcp', 'security', 'srtp_sdes',
        'audio_codec', 'opus', 'video_codec', '', 'node_token', '',
        'failover_count', 0, 'created_at', '0001-01-01T00:00:00Z',
        'updated_at', '0001-01-01T00:00:00Z',
        'ended_at', '0001-01-01T00:00:00Z',
        'observed_duration_seconds', 0, 'termination_code', '',
        'reconciliation_required', true
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.xms_unknown_null_completion',
    pg_catalog.jsonb_build_object(
        'schema_version', 1,
        'result', pg_catalog.jsonb_build_object(
            'outcome', 'unknown',
            'session', pg_catalog.current_setting(
                'test.xms_request_only_unknown_session'
            )::jsonb,
            'canonical_error', 'media_session_outcome_unknown',
            'retry_after_nanoseconds', 0
        ),
        'binding', NULL,
        'adapter_error', pg_catalog.jsonb_build_object(
            'code', 'media_session_outcome_unknown',
            'kind', 'ambiguous', 'retryable', false, 'ambiguous', true,
            'committed', true, 'retry_after_nanoseconds', 0
        )
    )::text,
    true
);

SELECT pg_catalog.set_config(
    'test.xms_end_target',
    (
        (
            pg_catalog.current_setting('test.xms_initial_binding')::jsonb
            - ARRAY['schema_version', 'version', 'last_confirmed_state']
        ) || pg_catalog.jsonb_build_object(
            'session',
            (
                pg_catalog.current_setting('test.xms_initial_binding')::jsonb
                -> 'session'
            ) - ARRAY[
                'deployment_epoch', 'site_id', 'state', 'node_token',
                'failover_count', 'updated_at', 'ended_at',
                'observed_duration_seconds', 'termination_code',
                'reconciliation_required'
            ]
        )
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.xms_end_request',
    pg_catalog.jsonb_build_object(
        'schema_version', 1,
        'tenant_id', '40000000-0000-4000-8000-00000000000a',
        'aggregate_id', 'a6500000-0000-4000-8000-000000000013',
        'idempotency_key', 'end-alpha',
        'request_hash', pg_catalog.repeat('22', 32),
        'deployment_id', '30000000-0000-4000-8000-000000000001',
        'deployment_epoch', 7,
        'site_id', 'site-primary',
        'provider_id', 'dialogic_xms',
        'profile_id', 'dialogic_xms_2_public_call_resource',
        'session_id', 'a6500000-0000-4000-8000-000000000013',
        'termination_reason', 'normal',
        'binding', pg_catalog.current_setting('test.xms_end_target')::jsonb
    )::text,
    true
);

SELECT pg_catalog.set_config(
    'test.xms_end_completion',
    (
        WITH completion_binding AS (
            SELECT (
                pg_catalog.jsonb_set(
                    pg_catalog.jsonb_set(
                        pg_catalog.current_setting('test.xms_initial_binding')::jsonb,
                        '{version}', '2'::jsonb
                    ),
                    '{session,state}', '"ending"'::jsonb
                ) - 'schema_version'
            ) AS document
        )
        SELECT pg_catalog.jsonb_build_object(
            'schema_version', 1,
            'result', pg_catalog.jsonb_build_object(
                'session', document -> 'session'
            ),
            'binding', document,
            'adapter_error', NULL
        )
          FROM completion_binding
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.xms_end_ambiguous_completion',
    pg_catalog.jsonb_build_object(
        'schema_version', 1,
        'result', pg_catalog.jsonb_build_object(
            'session', pg_catalog.jsonb_set(
                pg_catalog.jsonb_set(
                    pg_catalog.current_setting('test.xms_active_binding')::jsonb
                        -> 'session',
                    '{state}', '"unknown"'::jsonb
                ),
                '{reconciliation_required}', 'true'::jsonb
            )
        ),
        'binding', NULL,
        'adapter_error', pg_catalog.jsonb_build_object(
            'code', 'media_session_outcome_unknown',
            'kind', 'ambiguous',
            'retryable', false,
            'ambiguous', true,
            'committed', true,
            'retry_after_nanoseconds', 0
        )
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.xms_end_rejected_completion',
    pg_catalog.jsonb_build_object(
        'schema_version', 1,
        'result', pg_catalog.jsonb_build_object(
            'session', pg_catalog.current_setting('test.xms_zero_session')::jsonb
        ),
        'binding', NULL,
        'adapter_error', pg_catalog.jsonb_build_object(
            'code', 'media_state_conflict',
            'kind', 'conflict', 'retryable', false, 'ambiguous', false,
            'committed', false, 'retry_after_nanoseconds', 0
        )
    )::text,
    true
);

SELECT pg_temp.assert_true(
    media.xms_valid_session_identity(
        pg_catalog.current_setting('test.xms_initial_binding')::jsonb
            -> 'session'
    )
    AND media.xms_valid_end_session_identity(
        pg_catalog.current_setting('test.xms_end_target')::jsonb
            -> 'session'
    )
    AND NOT media.xms_valid_session_identity(pg_catalog.jsonb_set(
        pg_catalog.current_setting('test.xms_initial_binding')::jsonb
            -> 'session',
        '{signaling}', 'null'::jsonb
    ))
    AND NOT media.xms_valid_session_identity(pg_catalog.jsonb_set(
        pg_catalog.current_setting('test.xms_initial_binding')::jsonb
            -> 'session',
        '{security}', 'null'::jsonb
    ))
    AND NOT media.xms_valid_session_identity(pg_catalog.jsonb_set(
        pg_catalog.current_setting('test.xms_initial_binding')::jsonb
            -> 'session',
        '{signaling}', '{}'::jsonb
    ))
    AND NOT media.xms_valid_session_identity(pg_catalog.jsonb_set(
        pg_catalog.current_setting('test.xms_initial_binding')::jsonb
            -> 'session',
        '{security}', '7'::jsonb
    ))
    AND NOT media.xms_valid_end_session_identity(pg_catalog.jsonb_set(
        pg_catalog.current_setting('test.xms_end_target')::jsonb
            -> 'session',
        '{signaling}', 'null'::jsonb
    ))
    AND NOT media.xms_valid_end_session_identity(pg_catalog.jsonb_set(
        pg_catalog.current_setting('test.xms_end_target')::jsonb
            -> 'session',
        '{security}', 'null'::jsonb
    ))
    AND NOT media.xms_valid_end_session_identity(pg_catalog.jsonb_set(
        pg_catalog.current_setting('test.xms_end_target')::jsonb
            -> 'session',
        '{signaling}', '{}'::jsonb
    ))
    AND NOT media.xms_valid_end_session_identity(pg_catalog.jsonb_set(
        pg_catalog.current_setting('test.xms_end_target')::jsonb
            -> 'session',
        '{security}', '7'::jsonb
    )),
    'full and immutable End session identities reject null or non-string signaling and security'
);

SELECT pg_temp.assert_true(
    media.xms_valid_document_v1(
        pg_catalog.current_setting('test.xms_create_request')::jsonb,
        'create_request'
    )
    AND media.xms_valid_document_v1(
        pg_catalog.current_setting('test.xms_initial_binding')::jsonb,
        'binding'
    )
    AND media.xms_initial_binding_matches_create(
        pg_catalog.current_setting('test.xms_unknown_binding')::jsonb,
        pg_catalog.current_setting('test.xms_create_request')::jsonb
    )
    AND media.xms_valid_document_v1(
        pg_catalog.current_setting('test.xms_end_request')::jsonb,
        'end_request'
    )
    AND media.xms_valid_document_v1(
        pg_catalog.current_setting('test.xms_end_completion')::jsonb,
        'end_completion'
    )
    AND media.xms_valid_document_v1(
        pg_catalog.current_setting('test.xms_end_ambiguous_completion')::jsonb,
        'end_completion'
    )
    AND media.xms_valid_document_v1(
        pg_catalog.current_setting('test.xms_end_rejected_completion')::jsonb,
        'end_completion'
    )
    AND media.xms_completion_matches_request(
        pg_catalog.current_setting('test.xms_end_ambiguous_completion')::jsonb,
        pg_catalog.current_setting('test.xms_end_request')::jsonb,
        'end'
    )
    AND media.xms_valid_document_v1(
        pg_catalog.current_setting('test.xms_accepted_completion')::jsonb,
        'create_completion'
    )
    AND media.xms_valid_document_v1(
        pg_catalog.current_setting('test.xms_unknown_completion')::jsonb,
        'create_completion'
    )
    AND media.xms_valid_document_v1(
        pg_catalog.current_setting('test.xms_stale_unknown_completion')::jsonb,
        'create_completion'
    )
    AND media.xms_valid_document_v1(
        pg_catalog.current_setting('test.xms_rejected_completion')::jsonb,
        'create_completion'
    )
    AND media.xms_valid_document_v1(
        pg_catalog.current_setting('test.xms_retryable_completion')::jsonb,
        'create_completion'
    )
    AND media.xms_valid_document_v1(
        pg_catalog.current_setting('test.xms_unknown_null_completion')::jsonb,
        'create_completion'
    )
    ,
    'canonical completion, replay-repair and end fixtures satisfy the closed schemas'
);

SELECT pg_catalog.set_config(
    'test.xms_event_result',
    pg_catalog.jsonb_build_object(
        'schema_version', 1,
        'event_id', 'event-alpha',
        'duplicate', false,
        'session', pg_catalog.jsonb_build_object(
            'tenant_id', '40000000-0000-4000-8000-00000000000a',
            'session_id', 'a6500000-0000-4000-8000-000000000013',
            'event_id', 'event-alpha',
            'type', 'session_established',
            'state', 'active',
            'occurred_at', pg_catalog.current_setting('test.xms_now'),
            'node_token', 'node-alpha'
        ),
        'cdr', NULL,
        'quality', NULL
    )::text,
    true
);
SELECT pg_temp.assert_true(
    media.xms_valid_document_v1(
        pg_catalog.current_setting('test.xms_event_result')::jsonb,
        'event_result'
    )
    AND NOT media.xms_valid_document_v1(
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_event_result')::jsonb,
            '{duplicate}', 'null'::jsonb
        ),
        'event_result'
    )
    AND NOT media.xms_valid_document_v1(
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_event_result')::jsonb,
            '{cdr}', '{}'::jsonb
        ),
        'event_result'
    )
    AND NOT media.xms_valid_document_v1(
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_event_result')::jsonb,
            '{cdr}', '"forbidden"'::jsonb
        ),
        'event_result'
    )
    AND NOT media.xms_valid_document_v1(
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_event_result')::jsonb,
            '{session,extra}', '"safe-looking"'::jsonb
        ),
        'event_result'
    )
    AND NOT media.xms_valid_document_v1(
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_event_result')::jsonb,
            '{schema_version}', '"1"'::jsonb
        ),
        'event_result'
    ),
    'event results require canonical duplicate=false and null CDR, rejecting nested or version drift'
);

SELECT pg_temp.assert_true(
    media.xms_valid_write_time(pg_catalog.statement_timestamp())
    AND NOT media.xms_valid_write_time(
        pg_catalog.statement_timestamp() - interval '6 minutes'
    )
    AND NOT media.xms_valid_write_time(
        pg_catalog.statement_timestamp() + interval '31 seconds'
    )
    AND media.xms_nanos_in_write_window(
        media.xms_timestamp_nanos(pg_catalog.current_setting('test.xms_now'))
    )
    AND NOT media.xms_nanos_not_future(
        media.xms_timestamp_nanos(
            pg_catalog.to_char(
                pg_catalog.statement_timestamp() + interval '31 seconds',
                'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
            )
        )
    )
    AND media.xms_timestamp_nanos('2026-01-01T24:00:00Z') IS NULL
    AND media.xms_timestamp_nanos('2026-01-01T23:59:60Z') IS NULL,
    'caller write times and event future skew are bounded at the SQL authority'
);
SELECT pg_temp.assert_true(
    NOT media.xms_valid_sha256_text(pg_catalog.repeat('0', 64))
    AND NOT media.xms_valid_document_v1(
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_create_request')::jsonb,
            '{request_hash}',
            pg_catalog.to_jsonb(pg_catalog.repeat('0', 64))
        ),
        'create_request'
    ),
    'all-zero SHA-256 evidence is rejected at the durable SQL boundary'
);

SELECT pg_catalog.set_config(
    'app.deployment_id', '30000000-0000-4000-8000-000000000001', true
);
SELECT pg_catalog.set_config(
    'app.tenant_id', '40000000-0000-4000-8000-00000000000a', true
);
SELECT pg_catalog.set_config(
    'app.actor_id', '96000000-0000-4000-8000-000000000065', true
);
SELECT pg_catalog.set_config(
    'app.request_id', 'a6500000-0000-4000-8000-000000000099', true
);

SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_sqlstate($sql$
    SELECT media.lookup_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'end',
        'a6500000-0000-4000-8000-000000000013',
        'end-alpha', pg_catalog.repeat('22', 32)
    )
$sql$, '42501', 'non-media runtime cannot execute XMS effect RPCs');
RESET ROLE;

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate($sql$
    SELECT media.lookup_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        NULL, 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'end',
        'a6500000-0000-4000-8000-000000000013',
        'end-alpha', pg_catalog.repeat('22', 32)
    )
$sql$, '22023', 'NULL site cannot bypass durable effect identity checks');

SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.authorize_xms_endpoint_token_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', NULL,
        'destinationTokenBeta'
    )
$sql$, '22023', 'invalid xms endpoint input',
    'NULL endpoint purpose cannot fall through to destination authorization');
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.authorize_xms_control_read_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', NULL,
        'a6500000-0000-4000-8000-000000000013'
    )
$sql$, '22023', 'invalid xms control input',
    'NULL control operation cannot fall through to generic binding authorization');

SELECT pg_temp.assert_true(
    media.authorize_xms_endpoint_token_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'origin', 'x'
    ) = false
    AND media.authorize_xms_endpoint_token_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'origin',
        '9' || pg_catalog.repeat('a', 199)
    ) = false,
    'valid one-byte digit-leading and 200-byte endpoint tokens reach authorization'
);
SELECT pg_temp.assert_sqlstate($sql$
    SELECT media.authorize_xms_endpoint_token_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'origin', 'x1234567y'
    )
$sql$, '22023', 'phone-like endpoint token is rejected before authorization');

SELECT pg_catalog.set_config('app.actor_id', '', true);
SELECT pg_temp.assert_sqlstate($sql$
    SELECT media.lookup_xms_binding_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013'
    )
$sql$, '42501', 'XMS RPC requires non-null trusted actor context');
RESET ROLE;

SELECT pg_catalog.set_config(
    'app.actor_id', '96000000-0000-4000-8000-000000000065', true
);

-- Seed only durable, secret-free documents. Replica mode disables FK and
-- guard triggers for this isolated attack fixture; CHECK constraints remain
-- active and all tested mutations still enter through svc_media_gateway RPCs.
SET LOCAL session_replication_role = replica;
INSERT INTO media.session_actions (
    deployment_id, tenant_id, id, receipt_id, parent_intent_id, trigger_id,
    session_id, attempt_id, action_event_id, result_event_id, site_id,
    deployment_epoch, action_kind, delivery_mode, media_kind,
    result_contract_id, effect_binding, action_document, action_event_document,
    trigger_semantic_hash, trigger_request_hash, trigger_idempotency_key,
    action_request_hash, claim_hash, action_outbox_id,
    action_outbox_payload_hash, state, claimed_at, created_at, updated_at
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a6500000-0000-4000-8000-000000000012',
    'a6500000-0000-4000-8000-000000000010',
    'a6500000-0000-4000-8000-000000000011',
    'trigger-alpha',
    'a6500000-0000-4000-8000-000000000013',
    'a6500000-0000-4000-8000-000000000014',
    'a6500000-0000-4000-8000-000000000015',
    'a6500000-0000-4000-8000-000000000016',
    'site-primary', 7, 'create_session', 'live_session', 'audio',
    'dmd-result-v1',
    pg_catalog.current_setting('test.xms_action_document')::jsonb
        -> 'effect_binding',
    pg_catalog.current_setting('test.xms_action_document')::jsonb,
    pg_catalog.jsonb_build_object(
        'deployment_id', '30000000-0000-4000-8000-000000000001',
        'tenant_id', '40000000-0000-4000-8000-00000000000a',
        'site_id', 'site-primary',
        'deployment_epoch', 7,
        'event_id', 'a6500000-0000-4000-8000-000000000015',
        'trigger_id', 'trigger-alpha',
        'receipt_id', 'a6500000-0000-4000-8000-000000000010',
        'parent_intent_id', 'a6500000-0000-4000-8000-000000000011',
        'action_id', 'a6500000-0000-4000-8000-000000000012',
        'session_id', 'a6500000-0000-4000-8000-000000000013',
        'attempt_id', 'a6500000-0000-4000-8000-000000000014',
        'result_event_id', 'a6500000-0000-4000-8000-000000000016',
        'result_contract_id', 'dmd-result-v1',
        'action_kind', 'create_session',
        'delivery_mode', 'live_session',
        'effect_binding',
            pg_catalog.current_setting('test.xms_action_document')::jsonb
                -> 'effect_binding',
        'authentication_evidence_id',
            pg_catalog.current_setting('test.xms_action_document')::jsonb
                ->> 'authentication_evidence_id',
        'evidence_id',
            pg_catalog.current_setting('test.xms_action_document')::jsonb
                ->> 'evidence_id',
        'media_kind', 'audio',
        'trigger_semantic_hash', pg_catalog.repeat('77', 32),
        'trigger_request_hash', pg_catalog.repeat('78', 32),
        'trigger_idempotency_key', 'trigger-idempotency-alpha',
        'request_hash', pg_catalog.repeat('11', 32),
        'claim_hash', pg_catalog.repeat('79', 32),
        'schema_version', 1
    ),
    pg_catalog.decode(pg_catalog.repeat('77', 32), 'hex'),
    pg_catalog.decode(pg_catalog.repeat('78', 32), 'hex'),
    'trigger-idempotency-alpha', pg_catalog.repeat('11', 32),
    pg_catalog.decode(pg_catalog.repeat('79', 32), 'hex'),
    'a6500000-0000-4000-8000-000000000015',
    pg_catalog.decode(pg_catalog.repeat('7a', 32), 'hex'),
    'executing', pg_catalog.statement_timestamp(),
    pg_catalog.statement_timestamp(), pg_catalog.statement_timestamp()
);
INSERT INTO media.xms_effect_operations (
    deployment_id, tenant_id, site_id, deployment_epoch, provider_id,
    profile_id, operation, session_id, idempotency_key, request_hash,
    request_document, effect_binding_document, completion_document,
    claimed_at, completed_at
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'site-primary', 7, 'dialogic_xms',
    'dialogic_xms_2_public_call_resource', 'end',
    'a6500000-0000-4000-8000-000000000013',
    'end-alpha', pg_catalog.repeat('22', 32),
    pg_catalog.current_setting('test.xms_end_request')::jsonb,
    pg_catalog.current_setting('test.xms_initial_binding')::jsonb,
    NULL, pg_catalog.statement_timestamp(), NULL
);
INSERT INTO media.xms_effect_operations (
    deployment_id, tenant_id, site_id, deployment_epoch, provider_id,
    profile_id, operation, session_id, idempotency_key, request_hash,
    request_document, effect_binding_document, completion_document,
    claimed_at, completed_at
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'site-primary', 7, 'dialogic_xms',
    'dialogic_xms_2_public_call_resource', 'create',
    'a6500000-0000-4000-8000-000000000013',
    'a6500000-0000-4000-8000-000000000012',
    pg_catalog.repeat('11', 32),
    pg_catalog.current_setting('test.xms_create_request')::jsonb,
    NULL, NULL, pg_catalog.statement_timestamp(), NULL
);
INSERT INTO media.xms_session_bindings (
    deployment_id, tenant_id, session_id, provider_id, profile_id,
    reservation_site_id, reservation_epoch, idempotency_key, request_hash,
    reservation_document, created_binding_document, binding_document,
    version, created_at_nanos, lifecycle_watermark_nanos,
    quality_watermark_nanos, reserved_at, updated_at
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a6500000-0000-4000-8000-000000000013',
    'dialogic_xms', 'dialogic_xms_2_public_call_resource',
    'site-primary', 7,
    'a6500000-0000-4000-8000-000000000012',
    pg_catalog.repeat('11', 32),
    pg_catalog.current_setting('test.xms_create_request')::jsonb,
    NULL, NULL, 0, NULL, NULL, NULL,
    pg_catalog.statement_timestamp(), pg_catalog.statement_timestamp()
);

SET LOCAL session_replication_role = origin;

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
    media.authorize_xms_endpoint_token_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'origin', 'originTokenAlpha'
    )
    AND media.authorize_xms_endpoint_token_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'destination',
        'destinationTokenBeta'
    )
    AND NOT media.authorize_xms_endpoint_token_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'origin',
        'destinationTokenBeta'
    )
    AND NOT media.authorize_xms_endpoint_token_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'destination',
        'forgedTokenGamma'
    ),
    'endpoint authorization accepts exact purpose-bound tokens and rejects swapped or forged values'
);
RESET ROLE;

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate($sql$
    SELECT media.complete_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'end',
        'a6500000-0000-4000-8000-000000000013',
        'end-alpha', pg_catalog.repeat('22', 32),
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_end_completion')::jsonb,
            '{binding,vendor_call_id}', '"call-beta"'::jsonb
        ),
        pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'End completion cannot poison the durable immutable vendor target');
RESET ROLE;

SELECT pg_temp.assert_true(
    (
        SELECT completion_document IS NULL
          FROM media.xms_effect_operations
         WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
           AND tenant_id = '40000000-0000-4000-8000-00000000000a'
           AND operation = 'end'
           AND session_id = 'a6500000-0000-4000-8000-000000000013'
    ),
    'rejected End poison leaves the permanent claim incomplete'
);

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
    media.reserve_xms_create_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        'a6500000-0000-4000-8000-000000000012',
        pg_catalog.repeat('11', 32),
        pg_catalog.current_setting('test.xms_create_request')::jsonb,
        '1970-01-01T00:00:00Z'::timestamptz
    ),
    'stale exact reservation replay is a permanent no-op without a live create claim'
);
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.reserve_xms_create_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        'a6500000-0000-4000-8000-000000000012',
        pg_catalog.repeat('55', 32),
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_create_request')::jsonb,
            '{request_hash}', pg_catalog.to_jsonb(pg_catalog.repeat('55', 32))
        ),
        '1970-01-01T00:00:00Z'::timestamptz
    )
$sql$, '23514', 'xms reservation conflict',
    'any non-exact reuse of a permanently reserved SessionID conflicts');
RESET ROLE;
SELECT pg_temp.assert_true(
    (
        SELECT version = 0
           AND created_binding_document IS NULL
           AND binding_document IS NULL
           AND reservation_document =
                pg_catalog.current_setting('test.xms_create_request')::jsonb
           AND reserved_at > '1970-01-01T00:00:00Z'::timestamptz
          FROM media.xms_session_bindings
         WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
           AND tenant_id = '40000000-0000-4000-8000-00000000000a'
           AND session_id = 'a6500000-0000-4000-8000-000000000013'
    ),
    'stale exact reservation replay preserves every durable reservation field'
);

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.save_xms_created_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        pg_catalog.repeat('11', 32),
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_initial_binding')::jsonb,
            '{session,security}', 'null'::jsonb
        ),
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        pg_catalog.statement_timestamp()
    )
$sql$, '22023', 'invalid xms save-created input',
    'SaveCreated rejects JSON-null session security before durable mutation');
SELECT pg_temp.assert_sqlstate($sql$
    SELECT media.save_xms_created_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        pg_catalog.repeat('11', 32),
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_initial_binding')::jsonb,
            '{session,attempt_id}',
            '"a6500000-0000-4000-8000-000000000015"'::jsonb
        ),
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'SaveCreated cannot poison immutable create provenance');

SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.save_xms_created_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        pg_catalog.repeat('11', 32),
        pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.current_setting('test.xms_initial_binding')::jsonb,
                '{session,created_at}', '"1970-01-01T00:00:00Z"'::jsonb
            ),
            '{session,updated_at}', '"1970-01-01T00:00:00Z"'::jsonb
        ),
        0, 0, pg_catalog.statement_timestamp()
    )
$sql$, '22023', 'stale xms save-created has no exact completed effect',
    'SaveCreated rejects stale caller-controlled lifecycle time under an incomplete claim');

SELECT pg_temp.assert_true(
    media.save_xms_created_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        pg_catalog.repeat('11', 32),
        pg_catalog.current_setting('test.xms_unknown_binding')::jsonb,
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        pg_catalog.statement_timestamp()
    ),
    'SaveCreated preserves version-one Unknown reconciliation replay repair'
);
RESET ROLE;

SELECT pg_temp.assert_true(
    (
        SELECT version = 1
           AND binding_document =
                pg_catalog.current_setting('test.xms_unknown_binding')::jsonb
          FROM media.xms_session_bindings
         WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
           AND tenant_id = '40000000-0000-4000-8000-00000000000a'
           AND session_id = 'a6500000-0000-4000-8000-000000000013'
    ),
    'replay-repair binding was durably recorded without a second create effect'
);

SET LOCAL session_replication_role = replica;
DELETE FROM media.xms_effect_operations
 WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
   AND tenant_id = '40000000-0000-4000-8000-00000000000a'
   AND operation = 'create'
   AND session_id = 'a6500000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role = origin;

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate($sql$
    SELECT media.claim_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'create',
        'a6500000-0000-4000-8000-000000000013',
        'a6500000-0000-4000-8000-000000000012',
        pg_catalog.repeat('11', 32),
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_create_request')::jsonb,
            '{audio_codec}', '"pcmu"'::jsonb
        ),
        NULL,
        pg_catalog.statement_timestamp()
    )
$sql$, '42501', 'create claim cannot substitute a codec under an accepted action hash');

SELECT pg_temp.assert_true(
    (
        SELECT decision = 'execute' AND effect_binding_document IS NULL
          FROM media.claim_xms_effect_v1(
            '40000000-0000-4000-8000-00000000000a',
            'site-primary', 7, 'dialogic_xms',
            'dialogic_xms_2_public_call_resource', 'create',
            'a6500000-0000-4000-8000-000000000013',
            'a6500000-0000-4000-8000-000000000012',
            pg_catalog.repeat('11', 32),
            pg_catalog.current_setting('test.xms_create_request')::jsonb,
            NULL,
            pg_catalog.statement_timestamp()
          )
    ),
    'exact accepted create intent obtains one permanent execute claim'
);
SELECT pg_temp.assert_true(
    (
        SELECT decision = 'in_flight' AND effect_binding_document IS NULL
          FROM media.claim_xms_effect_v1(
            '40000000-0000-4000-8000-00000000000a',
            'site-primary', 7, 'dialogic_xms',
            'dialogic_xms_2_public_call_resource', 'create',
            'a6500000-0000-4000-8000-000000000013',
            'a6500000-0000-4000-8000-000000000012',
            pg_catalog.repeat('11', 32),
            pg_catalog.current_setting('test.xms_create_request')::jsonb,
            NULL,
            pg_catalog.statement_timestamp()
          )
    ),
    'an incomplete claim replays as in-flight and is never TTL-reclaimed'
);
RESET ROLE;

-- Exercise the real first reservation path under that exact incomplete claim.
SET LOCAL session_replication_role = replica;
DELETE FROM media.xms_session_bindings
 WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
   AND tenant_id = '40000000-0000-4000-8000-00000000000a'
   AND session_id = 'a6500000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role = origin;

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
    media.reserve_xms_create_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        'a6500000-0000-4000-8000-000000000012',
        pg_catalog.repeat('11', 32),
        pg_catalog.current_setting('test.xms_create_request')::jsonb,
        pg_catalog.statement_timestamp()
    ),
    'fresh missing reservation is inserted only under its exact incomplete create claim'
);
SELECT pg_temp.assert_true(
    media.reserve_xms_create_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        'a6500000-0000-4000-8000-000000000012',
        pg_catalog.repeat('11', 32),
        pg_catalog.current_setting('test.xms_create_request')::jsonb,
        '1970-01-01T00:00:00Z'::timestamptz
    ),
    'newly inserted exact reservation immediately becomes a permanent replay no-op'
);
RESET ROLE;
SELECT pg_temp.assert_true(
    (
        SELECT version = 0
           AND created_binding_document IS NULL
           AND binding_document IS NULL
           AND reservation_document =
                pg_catalog.current_setting('test.xms_create_request')::jsonb
          FROM media.xms_session_bindings
         WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
           AND tenant_id = '40000000-0000-4000-8000-00000000000a'
           AND session_id = 'a6500000-0000-4000-8000-000000000013'
    ),
    'first reservation and stale exact replay retain one version-zero row'
);

SET LOCAL session_replication_role = replica;
UPDATE media.xms_session_bindings
   SET created_binding_document = NULL,
       binding_document = NULL,
       version = 0,
       created_at_nanos = NULL,
       lifecycle_watermark_nanos = NULL,
       quality_watermark_nanos = NULL,
       updated_at = pg_catalog.statement_timestamp()
 WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
   AND tenant_id = '40000000-0000-4000-8000-00000000000a'
   AND session_id = 'a6500000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role = origin;

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate($sql$
    SELECT media.complete_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'create',
        'a6500000-0000-4000-8000-000000000013',
        'a6500000-0000-4000-8000-000000000012',
        pg_catalog.repeat('11', 32),
        pg_catalog.current_setting('test.xms_accepted_completion')::jsonb,
        pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'accepted create completion requires its durable created projection first');
SELECT pg_temp.assert_sqlstate($sql$
    SELECT media.complete_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'create',
        'a6500000-0000-4000-8000-000000000013',
        'a6500000-0000-4000-8000-000000000012',
        pg_catalog.repeat('11', 32),
        pg_catalog.current_setting('test.xms_stale_unknown_completion')::jsonb,
        pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'a direct caller cannot bless a stale unknown create binding');
SELECT pg_temp.assert_true(
    media.complete_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'create',
        'a6500000-0000-4000-8000-000000000013',
        'a6500000-0000-4000-8000-000000000012',
        pg_catalog.repeat('11', 32),
        pg_catalog.current_setting('test.xms_unknown_completion')::jsonb,
        pg_catalog.statement_timestamp()
    ),
    'recent unknown create completion may authorize version-zero crash repair'
);
SELECT pg_temp.assert_true(
    media.complete_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'create',
        'a6500000-0000-4000-8000-000000000013',
        'a6500000-0000-4000-8000-000000000012',
        pg_catalog.repeat('11', 32),
        pg_catalog.current_setting('test.xms_unknown_completion')::jsonb,
        pg_catalog.statement_timestamp()
    ),
    'exact canonical create completion replay remains idempotent'
);
SELECT pg_temp.assert_true(
    media.save_xms_created_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        pg_catalog.repeat('11', 32),
        pg_catalog.current_setting('test.xms_unknown_binding')::jsonb,
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        pg_catalog.statement_timestamp()
    ),
    'recent exact unknown completion repairs its missing projection'
);
SELECT pg_temp.assert_true(
    media.reserve_xms_create_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        'a6500000-0000-4000-8000-000000000012',
        pg_catalog.repeat('11', 32),
        pg_catalog.current_setting('test.xms_create_request')::jsonb,
        pg_catalog.statement_timestamp()
    ),
    'completed exact reservation replay remains a permanent no-op'
);
RESET ROLE;
SELECT pg_temp.assert_true(
    (
        SELECT version = 1
           AND created_binding_document =
                pg_catalog.current_setting('test.xms_unknown_binding')::jsonb
           AND binding_document = created_binding_document
           AND reservation_document =
                pg_catalog.current_setting('test.xms_create_request')::jsonb
          FROM media.xms_session_bindings
         WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
           AND tenant_id = '40000000-0000-4000-8000-00000000000a'
           AND session_id = 'a6500000-0000-4000-8000-000000000013'
    ),
    'completed reservation replay cannot overwrite its later created projection'
);

-- Recast the same FK-backed action as an exact historical projection whose
-- effect completion was delayed. Replica mode is fixture time travel only;
-- the completion and both repair writes still use production definers.
SET LOCAL session_replication_role = replica;
UPDATE media.xms_effect_operations
   SET completion_document = NULL,
       claimed_at = '1970-01-01T00:00:00Z'::timestamptz,
       completed_at = NULL
 WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
   AND tenant_id = '40000000-0000-4000-8000-00000000000a'
   AND operation = 'create'
   AND session_id = 'a6500000-0000-4000-8000-000000000013';
UPDATE media.xms_session_bindings
   SET created_binding_document =
            pg_catalog.current_setting('test.xms_stale_unknown_binding')::jsonb,
       binding_document =
            pg_catalog.current_setting('test.xms_stale_unknown_binding')::jsonb,
       version = 1,
       created_at_nanos = 0,
       lifecycle_watermark_nanos = 0,
       quality_watermark_nanos = NULL,
       reserved_at = '1970-01-01T00:00:00Z'::timestamptz,
       updated_at = '1970-01-01T00:00:00Z'::timestamptz
 WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
   AND tenant_id = '40000000-0000-4000-8000-00000000000a'
   AND session_id = 'a6500000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role = origin;

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.claim_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'end',
        'a6500000-0000-4000-8000-000000000013',
        'end-alpha', pg_catalog.repeat('22', 32),
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_end_request')::jsonb,
            '{binding,session,signaling}', 'null'::jsonb
        ),
        pg_catalog.current_setting('test.xms_active_binding')::jsonb,
        pg_catalog.statement_timestamp()
    )
$sql$, '22023', 'invalid xms effect claim input',
    'End claim rejects JSON-null immutable signaling before durable mutation');
SELECT pg_temp.assert_true(
    (
        SELECT decision = 'in_flight' AND completion_document IS NULL
          FROM media.lookup_xms_effect_v1(
            '40000000-0000-4000-8000-00000000000a',
            'site-primary', 7, 'dialogic_xms',
            'dialogic_xms_2_public_call_resource', 'end',
            'a6500000-0000-4000-8000-000000000013',
            'end-alpha', pg_catalog.repeat('22', 32)
          )
    ),
    'rejected JSON-null End identity leaves the existing in-flight claim unchanged'
);
SELECT pg_temp.assert_true(
    media.complete_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'create',
        'a6500000-0000-4000-8000-000000000013',
        'a6500000-0000-4000-8000-000000000012',
        pg_catalog.repeat('11', 32),
        pg_catalog.current_setting('test.xms_stale_unknown_completion')::jsonb,
        pg_catalog.statement_timestamp()
    ),
    'stalled first completion accepts an exact already-created projection'
);
SELECT pg_temp.assert_true(
    media.complete_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'create',
        'a6500000-0000-4000-8000-000000000013',
        'a6500000-0000-4000-8000-000000000012',
        pg_catalog.repeat('11', 32),
        pg_catalog.current_setting('test.xms_stale_unknown_completion')::jsonb,
        pg_catalog.statement_timestamp()
    ),
    'stalled exact completion replay is independent of caller-time windows'
);
RESET ROLE;

SET LOCAL session_replication_role = replica;
UPDATE media.xms_session_bindings
   SET created_binding_document = NULL,
       binding_document = NULL,
       version = 0,
       created_at_nanos = NULL,
       lifecycle_watermark_nanos = NULL,
       quality_watermark_nanos = NULL,
       updated_at = '1970-01-01T00:00:00Z'::timestamptz
 WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
   AND tenant_id = '40000000-0000-4000-8000-00000000000a'
   AND session_id = 'a6500000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role = origin;

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
    media.save_xms_created_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        pg_catalog.repeat('11', 32),
        pg_catalog.current_setting('test.xms_stale_unknown_binding')::jsonb,
        0, 0,
        pg_catalog.statement_timestamp()
    ),
    'exact historical unknown completion authorizes late crash repair'
);
SELECT pg_temp.assert_true(
    media.save_xms_created_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        pg_catalog.repeat('11', 32),
        pg_catalog.current_setting('test.xms_stale_unknown_binding')::jsonb,
        0, 0,
        pg_catalog.statement_timestamp()
    ),
    'exact stored SaveCreated replay is exempt from the first-write time window'
);
RESET ROLE;

SELECT pg_temp.assert_true(
    (
        SELECT version = 1
           AND created_binding_document =
                pg_catalog.current_setting('test.xms_stale_unknown_binding')::jsonb
           AND binding_document = created_binding_document
           AND created_at_nanos = 0
          FROM media.xms_session_bindings
         WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
           AND tenant_id = '40000000-0000-4000-8000-00000000000a'
           AND session_id = 'a6500000-0000-4000-8000-000000000013'
    ),
    'late repair materializes only the exact canonical completion binding'
);

-- Restore an exact active v1 binding for projection attacks. The fixture
-- write bypasses guards only as superuser; every asserted mutation below is
-- made through the production svc_media_gateway definer.
SET LOCAL session_replication_role = replica;
UPDATE media.xms_session_bindings
   SET created_binding_document =
            pg_catalog.current_setting('test.xms_active_binding')::jsonb,
       binding_document =
            pg_catalog.current_setting('test.xms_active_binding')::jsonb,
       version = 1,
       created_at_nanos =
            pg_catalog.current_setting('test.xms_now_nanos')::bigint,
       lifecycle_watermark_nanos =
            pg_catalog.current_setting('test.xms_now_nanos')::bigint,
       quality_watermark_nanos = NULL,
       updated_at = pg_catalog.statement_timestamp()
 WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
   AND tenant_id = '40000000-0000-4000-8000-00000000000a'
   AND session_id = 'a6500000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role = origin;

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate($sql$
    SELECT media.complete_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'end',
        'a6500000-0000-4000-8000-000000000013',
        'end-alpha', pg_catalog.repeat('22', 32),
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_end_completion')::jsonb,
            '{binding,version}', '1'::jsonb
        ),
        pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'successful End completion requires a durable ending or ended projection');
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.complete_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'end',
        'a6500000-0000-4000-8000-000000000013',
        'end-alpha', pg_catalog.repeat('22', 32),
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_end_ambiguous_completion')::jsonb,
            '{result,session,node_token}', '"node-forged"'::jsonb
        ),
        pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'xms ambiguous end completion projection conflict',
    'ambiguous End completion cannot forge the captured provider node');
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.complete_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'end',
        'a6500000-0000-4000-8000-000000000013',
        'end-alpha', pg_catalog.repeat('22', 32),
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_end_ambiguous_completion')::jsonb,
            '{result,session,failover_count}', '1'::jsonb
        ),
        pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'xms ambiguous end completion projection conflict',
    'ambiguous End completion cannot forge the captured failover count');
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.complete_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'end',
        'a6500000-0000-4000-8000-000000000013',
        'end-alpha', pg_catalog.repeat('22', 32),
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_end_ambiguous_completion')::jsonb,
            '{result,session,updated_at}', '"2099-01-01T00:00:00Z"'::jsonb
        ),
        pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'xms ambiguous end completion projection conflict',
    'ambiguous End completion cannot forge a future lifecycle timestamp');
SELECT pg_temp.assert_true(
    media.complete_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'end',
        'a6500000-0000-4000-8000-000000000013',
        'end-alpha', pg_catalog.repeat('22', 32),
        pg_catalog.current_setting('test.xms_end_ambiguous_completion')::jsonb,
        pg_catalog.statement_timestamp()
    ),
    'ambiguous End completion with null canonical binding is valid while durable state is active'
);
SELECT pg_temp.assert_true(
    media.complete_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'end',
        'a6500000-0000-4000-8000-000000000013',
        'end-alpha', pg_catalog.repeat('22', 32),
        pg_catalog.current_setting('test.xms_end_ambiguous_completion')::jsonb,
        pg_catalog.statement_timestamp()
    ),
    'exact ambiguous End completion replay remains canonical and idempotent'
);
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.advance_xms_binding_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        1, 'termination', pg_catalog.repeat('22', 32),
        pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.current_setting('test.xms_active_binding')::jsonb,
                '{version}', '2'::jsonb
            ),
            '{session,state}', '"ending"'::jsonb
        ),
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        NULL, pg_catalog.statement_timestamp()
    )
$sql$, '42501', 'xms termination has no durable claim',
    'null ambiguous completion first permanently blocks termination CAS');
RESET ROLE;
SELECT pg_temp.assert_true(
    (SELECT binding.binding_document =
                pg_catalog.current_setting('test.xms_active_binding')::jsonb
            AND effect.effect_binding_document =
                pg_catalog.current_setting('test.xms_initial_binding')::jsonb
            AND effect.completion_document =
                pg_catalog.current_setting('test.xms_end_ambiguous_completion')::jsonb
       FROM media.xms_session_bindings AS binding
       JOIN media.xms_effect_operations AS effect
         ON effect.deployment_id = binding.deployment_id
        AND effect.tenant_id = binding.tenant_id
        AND effect.session_id = binding.session_id
        AND effect.operation = 'end'
      WHERE binding.deployment_id = '30000000-0000-4000-8000-000000000001'
        AND binding.tenant_id = '40000000-0000-4000-8000-00000000000a'
        AND binding.session_id = 'a6500000-0000-4000-8000-000000000013'),
    'completion-first termination rejection leaves the exact graph unchanged'
);

-- Reset only the synthetic completed End fixture, then exercise the real
-- exact-binding compare-and-claim path used before DELETE egress.
SET LOCAL session_replication_role = replica;
DELETE FROM media.xms_effect_operations
 WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
   AND tenant_id = '40000000-0000-4000-8000-00000000000a'
   AND operation = 'end'
   AND session_id = 'a6500000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role = origin;

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
    (
        SELECT decision = 'execute'
           AND effect_binding_document =
                pg_catalog.current_setting('test.xms_active_binding')::jsonb
          FROM media.claim_xms_effect_v1(
            '40000000-0000-4000-8000-00000000000a',
            'site-primary', 7, 'dialogic_xms',
            'dialogic_xms_2_public_call_resource', 'end',
            'a6500000-0000-4000-8000-000000000013',
            'end-alpha', pg_catalog.repeat('22', 32),
            pg_catalog.current_setting('test.xms_end_request')::jsonb,
            pg_catalog.current_setting('test.xms_active_binding')::jsonb,
            pg_catalog.statement_timestamp()
          )
    ),
    'fresh End claim atomically captures the exact active binding'
);
SELECT pg_temp.assert_true(
    media.authorize_xms_control_read_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'end',
        'a6500000-0000-4000-8000-000000000013'
    ),
    'last-mile End control read accepts the unchanged exact claim binding'
);
RESET ROLE;

SELECT pg_catalog.set_config(
    'test.xms_v2_ending_binding',
    pg_catalog.jsonb_set(
        pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.current_setting('test.xms_active_binding')::jsonb,
                '{version}', '2'::jsonb
            ),
            '{session,state}', '"ending"'::jsonb
        ),
        '{session,updated_at}',
        pg_catalog.to_jsonb(pg_catalog.current_setting('test.xms_now'))
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.xms_ending_completion',
    pg_catalog.jsonb_build_object(
        'schema_version', 1,
        'result', pg_catalog.jsonb_build_object(
            'session',
            pg_catalog.current_setting('test.xms_v2_ending_binding')::jsonb
                -> 'session'
        ),
        'binding',
            pg_catalog.current_setting('test.xms_v2_ending_binding')::jsonb
                - 'schema_version',
        'adapter_error', NULL
    )::text,
    true
);
SELECT pg_temp.assert_true(
    media.xms_valid_document_v1(
        pg_catalog.current_setting('test.xms_ending_completion')::jsonb,
        'end_completion'
    ),
    'canonical active-to-ending completion fixture is valid'
);

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.advance_xms_binding_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        1, NULL, NULL,
        pg_catalog.current_setting('test.xms_v2_ending_binding')::jsonb,
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        NULL, pg_catalog.statement_timestamp()
    )
$sql$, '22023', 'invalid xms binding advance input',
    'NULL binding mode cannot fall through to a claimless termination projection');
SELECT pg_temp.assert_true(
    media.authorize_xms_control_read_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'end',
        'a6500000-0000-4000-8000-000000000013'
    ),
    'NULL-mode rejection leaves the exact live and effect binding graph unchanged'
);
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.advance_xms_binding_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        1, 'termination', pg_catalog.repeat('22', 32),
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_v2_ending_binding')::jsonb,
            '{session,failover_count}', '1'::jsonb
        ),
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        NULL, pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'xms binding mode projection conflict',
    'termination CAS rejects a valid-time forged mutable projection');
SELECT pg_temp.assert_true(
    media.advance_xms_binding_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        1, 'termination', pg_catalog.repeat('22', 32),
        pg_catalog.current_setting('test.xms_v2_ending_binding')::jsonb,
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        NULL, pg_catalog.statement_timestamp()
    ),
    'termination CAS advances the live binding and its exact End claim together'
);
SELECT pg_temp.assert_true(
    media.authorize_xms_control_read_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'end',
        'a6500000-0000-4000-8000-000000000013'
    ),
    'last-mile End control read accepts the atomically advanced ending binding'
);
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.complete_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'end',
        'a6500000-0000-4000-8000-000000000013',
        'end-alpha', pg_catalog.repeat('22', 32),
        pg_catalog.current_setting('test.xms_end_rejected_completion')::jsonb,
        pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'xms end failure conflicts with termination projection',
    'termination CAS first cannot be contradicted by non-ambiguous failure');
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.complete_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'end',
        'a6500000-0000-4000-8000-000000000013',
        'end-alpha', pg_catalog.repeat('22', 32),
        pg_catalog.current_setting('test.xms_end_ambiguous_completion')::jsonb,
        pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'xms end failure conflicts with termination projection',
    'termination CAS first cannot be contradicted by crafted ambiguous failure');
SELECT pg_temp.assert_true(
    media.authorize_xms_control_read_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'end',
        'a6500000-0000-4000-8000-000000000013'
    ),
    'rejected null completions leave the exact in-flight Ending graph unchanged'
);
SELECT pg_temp.assert_true(
    media.complete_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'end',
        'a6500000-0000-4000-8000-000000000013',
        'end-alpha', pg_catalog.repeat('22', 32),
        pg_catalog.current_setting('test.xms_ending_completion')::jsonb,
        pg_catalog.statement_timestamp()
    ),
    'successful End completion commits after the durable termination CAS'
);
SELECT pg_temp.assert_true(
    media.complete_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'end',
        'a6500000-0000-4000-8000-000000000013',
        'end-alpha', pg_catalog.repeat('22', 32),
        pg_catalog.current_setting('test.xms_ending_completion')::jsonb,
        pg_catalog.statement_timestamp()
    ),
    'exact successful End completion replay is canonical and idempotent'
);
SELECT pg_temp.assert_true(
    (
        SELECT decision = 'completed'
           AND completion_document =
                pg_catalog.current_setting('test.xms_ending_completion')::jsonb
           AND effect_binding_document =
                pg_catalog.current_setting('test.xms_v2_ending_binding')::jsonb
          FROM media.claim_xms_effect_v1(
            '40000000-0000-4000-8000-00000000000a',
            'site-primary', 7, 'dialogic_xms',
            'dialogic_xms_2_public_call_resource', 'end',
            'a6500000-0000-4000-8000-000000000013',
            'end-alpha', pg_catalog.repeat('22', 32),
            pg_catalog.current_setting('test.xms_end_request')::jsonb,
            pg_catalog.current_setting('test.xms_v2_ending_binding')::jsonb,
            pg_catalog.statement_timestamp()
          )
    ),
    'completed End claim replay ignores a later caller binding snapshot'
);
RESET ROLE;

SELECT pg_temp.assert_true(
    (
        SELECT binding.binding_document =
                    pg_catalog.current_setting('test.xms_v2_ending_binding')::jsonb
           AND binding.version = 2
           AND effect.effect_binding_document = binding.binding_document
           AND effect.completion_document =
                    pg_catalog.current_setting('test.xms_ending_completion')::jsonb
          FROM media.xms_session_bindings AS binding
          JOIN media.xms_effect_operations AS effect
            ON effect.deployment_id = binding.deployment_id
           AND effect.tenant_id = binding.tenant_id
           AND effect.session_id = binding.session_id
           AND effect.operation = 'end'
         WHERE binding.deployment_id = '30000000-0000-4000-8000-000000000001'
           AND binding.tenant_id = '40000000-0000-4000-8000-00000000000a'
           AND binding.session_id = 'a6500000-0000-4000-8000-000000000013'
    ),
    'termination and successful completion retain one exact durable binding graph'
);

-- Re-arm one in-flight End claim so authenticated event advancement can prove
-- the final pre-egress exact-binding check fails closed after the claim.
SET LOCAL session_replication_role = replica;
DELETE FROM media.xms_effect_operations
 WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
   AND tenant_id = '40000000-0000-4000-8000-00000000000a'
   AND operation = 'end'
   AND session_id = 'a6500000-0000-4000-8000-000000000013';
UPDATE media.xms_session_bindings
   SET binding_document =
            pg_catalog.current_setting('test.xms_active_binding')::jsonb,
       version = 1,
       lifecycle_watermark_nanos =
            pg_catalog.current_setting('test.xms_now_nanos')::bigint,
       quality_watermark_nanos = NULL,
       updated_at = pg_catalog.statement_timestamp()
 WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
   AND tenant_id = '40000000-0000-4000-8000-00000000000a'
   AND session_id = 'a6500000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role = origin;

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
    (
        SELECT decision = 'execute'
           AND effect_binding_document =
                pg_catalog.current_setting('test.xms_active_binding')::jsonb
          FROM media.claim_xms_effect_v1(
            '40000000-0000-4000-8000-00000000000a',
            'site-primary', 7, 'dialogic_xms',
            'dialogic_xms_2_public_call_resource', 'end',
            'a6500000-0000-4000-8000-000000000013',
            'end-alpha', pg_catalog.repeat('22', 32),
            pg_catalog.current_setting('test.xms_end_request')::jsonb,
            pg_catalog.current_setting('test.xms_active_binding')::jsonb,
            pg_catalog.statement_timestamp()
          )
    ),
    'second fresh End claim captures the active binding for event-race tests'
);
SELECT pg_temp.assert_true(
    media.authorize_xms_control_read_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'end',
        'a6500000-0000-4000-8000-000000000013'
    ),
    'second in-flight End claim is exact before a competing event'
);
RESET ROLE;

SELECT pg_catalog.set_config(
    'test.xms_v2_active_binding',
    pg_catalog.jsonb_set(
        pg_catalog.current_setting('test.xms_active_binding')::jsonb,
        '{version}', '2'::jsonb
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.xms_future',
    '2099-01-01T00:00:00Z',
    true
);
SELECT pg_catalog.set_config(
    'test.xms_future_nanos',
    media.xms_timestamp_nanos(
        pg_catalog.current_setting('test.xms_future')
    )::text,
    true
);
SELECT pg_temp.assert_true(
    NOT media.xms_nanos_in_write_window(
        pg_catalog.current_setting('test.xms_future_nanos')::bigint
    )
    AND NOT media.xms_nanos_not_future(
        pg_catalog.current_setting('test.xms_future_nanos')::bigint
    ),
    'far-future exact nanoseconds are outside every caller/event write window'
);

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate($sql$
    SELECT media.advance_xms_binding_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        1, 'snapshot', NULL,
        pg_catalog.current_setting('test.xms_v2_active_binding')::jsonb,
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        NULL, pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'snapshot cannot churn CAS version without a semantic observation');

SELECT pg_temp.assert_sqlstate($sql$
    SELECT media.advance_xms_binding_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        1, 'snapshot', NULL,
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_v2_active_binding')::jsonb,
            '{session,failover_count}', '1'::jsonb
        ),
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        NULL, pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'snapshot cannot poison failover or lifecycle fields');

SELECT pg_temp.assert_sqlstate($sql$
    SELECT media.advance_xms_binding_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        1, 'termination', pg_catalog.repeat('22', 32),
        pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.current_setting('test.xms_v2_active_binding')::jsonb,
                '{session,state}', '"ending"'::jsonb
            ),
            '{session,updated_at}',
            pg_catalog.to_jsonb(pg_catalog.current_setting('test.xms_future'))
        ),
        pg_catalog.current_setting('test.xms_future_nanos')::bigint,
        NULL, pg_catalog.statement_timestamp()
    )
$sql$, '22023', 'termination cannot freeze lifecycle with a future timestamp');
RESET ROLE;

SELECT pg_catalog.set_config(
    'test.xms_established_event',
    pg_catalog.jsonb_build_object(
        'schema_version', 1,
        'tenant_id', '40000000-0000-4000-8000-00000000000a',
        'aggregate_id', 'a6500000-0000-4000-8000-000000000013',
        'idempotency_key', 'event-alpha',
        'request_hash', pg_catalog.repeat('88', 32),
        'deployment_id', '30000000-0000-4000-8000-000000000001',
        'deployment_epoch', 7,
        'site_id', 'site-primary',
        'provider_id', 'dialogic_xms',
        'profile_id', 'dialogic_xms_2_public_call_resource',
        'event_id', 'event-alpha',
        'session_id', 'a6500000-0000-4000-8000-000000000013',
        'type', 'session_established',
        'occurred_at', pg_catalog.current_setting('test.xms_now'),
        'duration_seconds', 0,
        'termination_code', '',
        'node_token', '',
        'packet_loss_basis_points', 0,
        'jitter_milliseconds', 0,
        'round_trip_milliseconds', 0
    )::text,
    true
);

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.apply_xms_event_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        'event-alpha', pg_catalog.repeat('88', 32),
        NULL,
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        pg_catalog.current_setting('test.xms_established_event')::jsonb,
        1, pg_catalog.current_setting('test.xms_v2_active_binding')::jsonb,
        pg_catalog.current_setting('test.xms_event_result')::jsonb,
        NULL
    )
$sql$, '22023', 'invalid xms event apply input',
    'NULL event type cannot enter a projection or journal branch');
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.apply_xms_event_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        'event-alpha', pg_catalog.repeat('88', 32),
        'session_established',
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        pg_catalog.current_setting('test.xms_established_event')::jsonb,
        1, pg_catalog.current_setting('test.xms_v2_active_binding')::jsonb,
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_event_result')::jsonb,
            '{duplicate}', 'null'::jsonb
        ),
        NULL
    )
$sql$, '22023', 'invalid xms event apply input',
    'duplicate=null cannot enter the durable event-result journal');
SELECT pg_temp.assert_true(
    (
        SELECT binding_document =
                pg_catalog.current_setting('test.xms_active_binding')::jsonb
          FROM media.lookup_xms_binding_v1(
            '40000000-0000-4000-8000-00000000000a',
            'site-primary', 7, 'dialogic_xms',
            'dialogic_xms_2_public_call_resource',
            'a6500000-0000-4000-8000-000000000013'
          )
    )
    AND (
        SELECT decision = 'missing' AND result_document IS NULL
          FROM media.lookup_xms_event_v1(
            '40000000-0000-4000-8000-00000000000a',
            'dialogic_xms', 'dialogic_xms_2_public_call_resource',
            'event-alpha', pg_catalog.repeat('88', 32)
          )
    ),
    'NULL event type and duplicate=null leave binding and provider-event journal unchanged'
);
SELECT pg_temp.assert_sqlstate($sql$
    SELECT media.apply_xms_event_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        'event-alpha', pg_catalog.repeat('88', 32),
        'session_established',
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        pg_catalog.current_setting('test.xms_established_event')::jsonb,
        1,
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_v2_active_binding')::jsonb,
            '{session,failover_count}', '1'::jsonb
        ),
        pg_catalog.current_setting('test.xms_event_result')::jsonb,
        NULL
    )
$sql$, '23514', 'event cannot poison a non-projected binding field');

SELECT pg_temp.assert_sqlstate($sql$
    SELECT media.apply_xms_event_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        'event-alpha', pg_catalog.repeat('88', 32),
        'session_established',
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        pg_catalog.current_setting('test.xms_established_event')::jsonb,
        1, pg_catalog.current_setting('test.xms_v2_active_binding')::jsonb,
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_event_result')::jsonb,
            '{session,node_token}', '"node-beta"'::jsonb
        ),
        NULL
    )
$sql$, '23514', 'event cannot persist a valid-shaped but incorrect result');

SELECT pg_temp.assert_sqlstate($sql$
    SELECT media.apply_xms_event_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        'event-future', pg_catalog.repeat('89', 32),
        'session_established',
        pg_catalog.current_setting('test.xms_future_nanos')::bigint,
        pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.jsonb_set(
                    pg_catalog.current_setting('test.xms_established_event')::jsonb,
                    '{event_id}', '"event-future"'::jsonb
                ),
                '{idempotency_key}', '"event-future"'::jsonb
            ),
            '{occurred_at}',
            pg_catalog.to_jsonb(pg_catalog.current_setting('test.xms_future'))
        ) || pg_catalog.jsonb_build_object('request_hash', pg_catalog.repeat('89', 32)),
        1,
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_v2_active_binding')::jsonb,
            '{session,updated_at}',
            pg_catalog.to_jsonb(pg_catalog.current_setting('test.xms_future'))
        ),
        pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.jsonb_set(
                    pg_catalog.current_setting('test.xms_event_result')::jsonb,
                    '{event_id}', '"event-future"'::jsonb
                ),
                '{session,event_id}', '"event-future"'::jsonb
            ),
            '{session,occurred_at}',
            pg_catalog.to_jsonb(pg_catalog.current_setting('test.xms_future'))
        ),
        NULL
    )
$sql$, '22023', 'far-future event cannot freeze a lifecycle watermark');

SELECT pg_temp.assert_true(
    (
        SELECT decision = 'applied'
          FROM media.apply_xms_event_v1(
            '40000000-0000-4000-8000-00000000000a',
            'site-primary', 7, 'dialogic_xms',
            'dialogic_xms_2_public_call_resource',
            'a6500000-0000-4000-8000-000000000013',
            'event-alpha', pg_catalog.repeat('88', 32),
            'session_established',
            pg_catalog.current_setting('test.xms_now_nanos')::bigint,
            pg_catalog.current_setting('test.xms_established_event')::jsonb,
            1, pg_catalog.current_setting('test.xms_v2_active_binding')::jsonb,
            pg_catalog.current_setting('test.xms_event_result')::jsonb,
            NULL
          )
    ),
    'equal-time authenticated lifecycle event applies exact projection'
);
SELECT pg_temp.assert_true(
    (
        SELECT decision = 'replay'
           AND result_document =
                pg_catalog.current_setting('test.xms_event_result')::jsonb
          FROM media.apply_xms_event_v1(
            '40000000-0000-4000-8000-00000000000a',
            'site-primary', 7, 'dialogic_xms',
            'dialogic_xms_2_public_call_resource',
            'a6500000-0000-4000-8000-000000000013',
            'event-alpha', pg_catalog.repeat('88', 32),
            'session_established',
            pg_catalog.current_setting('test.xms_now_nanos')::bigint,
            pg_catalog.current_setting('test.xms_established_event')::jsonb,
            1, pg_catalog.current_setting('test.xms_v2_active_binding')::jsonb,
            pg_catalog.current_setting('test.xms_event_result')::jsonb,
            NULL
          )
    ),
    'exact event replay returns canonical result before current-state projection'
);
SELECT pg_temp.assert_true(
    NOT media.authorize_xms_control_read_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'end',
        'a6500000-0000-4000-8000-000000000013'
    ),
    'an event after End claim invalidates the exact final pre-egress binding check'
);
SELECT pg_temp.assert_sqlstate($sql$
    SELECT media.lookup_xms_event_v1(
        '40000000-0000-4000-8000-00000000000a',
        'dialogic_xms', 'dialogic_xms_2_public_call_resource',
        'event-alpha', pg_catalog.repeat('87', 32)
    )
$sql$, '23514', 'same provider event ID with a different hash is a durable conflict');
RESET ROLE;

SELECT pg_catalog.set_config(
    'test.xms_quality_time',
    pg_catalog.to_char(
        pg_catalog.current_setting('test.xms_now')::timestamptz + interval '1 second',
        'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
    ),
    true
);
SELECT pg_catalog.set_config(
    'test.xms_quality_nanos',
    media.xms_timestamp_nanos(
        pg_catalog.current_setting('test.xms_quality_time')
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.xms_quality_event',
    (
    pg_catalog.jsonb_set(
        pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.jsonb_set(
                    pg_catalog.jsonb_set(
                        pg_catalog.jsonb_set(
                            pg_catalog.jsonb_set(
                                pg_catalog.current_setting(
                                    'test.xms_established_event'
                                )::jsonb,
                                '{event_id}', '"event-quality"'::jsonb
                            ),
                            '{idempotency_key}', '"event-quality"'::jsonb
                        ),
                        '{request_hash}', pg_catalog.to_jsonb(
                            pg_catalog.repeat('aa', 32)
                        )
                    ),
                    '{type}', '"media_quality"'::jsonb
                ),
                '{occurred_at}', pg_catalog.to_jsonb(
                    pg_catalog.current_setting('test.xms_quality_time')
                )
            ),
            '{packet_loss_basis_points}', '10'::jsonb
        ),
        '{jitter_milliseconds}', '20'::jsonb
    ) || pg_catalog.jsonb_build_object('round_trip_milliseconds', 30)
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.xms_quality_result',
    pg_catalog.jsonb_build_object(
        'schema_version', 1,
        'event_id', 'event-quality',
        'duplicate', false,
        'session', NULL,
        'cdr', NULL,
        'quality', pg_catalog.jsonb_build_object(
            'tenant_id', '40000000-0000-4000-8000-00000000000a',
            'session_id', 'a6500000-0000-4000-8000-000000000013',
            'event_id', 'event-quality',
            'occurred_at', pg_catalog.current_setting('test.xms_quality_time'),
            'packet_loss_basis_points', 10,
            'jitter_milliseconds', 20,
            'round_trip_milliseconds', 30
        )
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.xms_v3_quality_binding',
    pg_catalog.jsonb_set(
        pg_catalog.current_setting('test.xms_v2_active_binding')::jsonb,
        '{version}', '3'::jsonb
    )::text,
    true
);

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
    (
        SELECT decision = 'applied'
          FROM media.apply_xms_event_v1(
            '40000000-0000-4000-8000-00000000000a',
            'site-primary', 7, 'dialogic_xms',
            'dialogic_xms_2_public_call_resource',
            'a6500000-0000-4000-8000-000000000013',
            'event-quality', pg_catalog.repeat('aa', 32),
            'media_quality',
            pg_catalog.current_setting('test.xms_quality_nanos')::bigint,
            pg_catalog.current_setting('test.xms_quality_event')::jsonb,
            2,
            pg_catalog.current_setting('test.xms_v3_quality_binding')::jsonb,
            pg_catalog.current_setting('test.xms_quality_result')::jsonb,
            pg_catalog.current_setting('test.xms_quality_nanos')::bigint
          )
    ),
    'quality event advances only its independent exact-nanosecond watermark'
);
RESET ROLE;
SELECT pg_temp.assert_true(
    (
        SELECT version = 3
           AND lifecycle_watermark_nanos =
                pg_catalog.current_setting('test.xms_now_nanos')::bigint
           AND quality_watermark_nanos =
                pg_catalog.current_setting('test.xms_quality_nanos')::bigint
           AND binding_document #>> '{session,updated_at}' =
                pg_catalog.current_setting('test.xms_now')
          FROM media.xms_session_bindings
         WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
           AND tenant_id = '40000000-0000-4000-8000-00000000000a'
           AND session_id = 'a6500000-0000-4000-8000-000000000013'
    ),
    'quality projection leaves lifecycle timestamp and watermark unchanged'
);

SELECT pg_catalog.set_config(
    'test.xms_ended_event',
    (
    pg_catalog.jsonb_set(
        pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.jsonb_set(
                    pg_catalog.current_setting('test.xms_established_event')::jsonb,
                    '{event_id}', '"event-ended"'::jsonb
                ),
                '{idempotency_key}', '"event-ended"'::jsonb
            ),
            '{request_hash}', pg_catalog.to_jsonb(pg_catalog.repeat('99', 32))
        ),
        '{type}', '"session_ended"'::jsonb
    ) || pg_catalog.jsonb_build_object('termination_code', 'normal')
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.xms_v3_ended_binding',
    pg_catalog.jsonb_set(
        pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.jsonb_set(
                    pg_catalog.jsonb_set(
                        pg_catalog.current_setting('test.xms_v3_quality_binding')::jsonb,
                        '{version}', '4'::jsonb
                    ),
                    '{session,state}', '"ended"'::jsonb
                ),
                '{session,ended_at}',
                pg_catalog.to_jsonb(pg_catalog.current_setting('test.xms_now'))
            ),
            '{session,termination_code}', '"normal"'::jsonb
        ),
        '{session,reconciliation_required}', 'false'::jsonb
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.xms_ended_result',
    pg_catalog.jsonb_set(
        pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.current_setting('test.xms_event_result')::jsonb,
                '{event_id}', '"event-ended"'::jsonb
            ),
            '{session,event_id}', '"event-ended"'::jsonb
        ),
        '{session,type}', '"session_ended"'::jsonb
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.xms_ended_result',
    pg_catalog.jsonb_set(
        pg_catalog.current_setting('test.xms_ended_result')::jsonb,
        '{session,state}', '"ended"'::jsonb
    )::text,
    true
);

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
    (
        SELECT decision = 'applied'
          FROM media.apply_xms_event_v1(
            '40000000-0000-4000-8000-00000000000a',
            'site-primary', 7, 'dialogic_xms',
            'dialogic_xms_2_public_call_resource',
            'a6500000-0000-4000-8000-000000000013',
            'event-ended', pg_catalog.repeat('99', 32),
            'session_ended',
            pg_catalog.current_setting('test.xms_now_nanos')::bigint,
            pg_catalog.current_setting('test.xms_ended_event')::jsonb,
            3, pg_catalog.current_setting('test.xms_v3_ended_binding')::jsonb,
            pg_catalog.current_setting('test.xms_ended_result')::jsonb,
            NULL
          )
    ),
    'authenticated session-ended event can terminate an active binding'
);
RESET ROLE;
SELECT pg_catalog.set_config(
    'test.xms_terminal_time',
    pg_catalog.to_char(
        pg_catalog.current_setting('test.xms_quality_time')::timestamptz
            + interval '1 second',
        'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
    ),
    true
);
SELECT pg_catalog.set_config(
    'test.xms_terminal_nanos',
    media.xms_timestamp_nanos(
        pg_catalog.current_setting('test.xms_terminal_time')
    )::text,
    true
);
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.apply_xms_event_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        'event-quality-ended', pg_catalog.repeat('ac', 32),
        'media_quality',
        pg_catalog.current_setting('test.xms_terminal_nanos')::bigint,
        pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.jsonb_set(
                    pg_catalog.jsonb_set(
                        pg_catalog.current_setting('test.xms_quality_event')::jsonb,
                        '{event_id}', '"event-quality-ended"'::jsonb
                    ),
                    '{idempotency_key}', '"event-quality-ended"'::jsonb
                ),
                '{request_hash}', pg_catalog.to_jsonb(pg_catalog.repeat('ac', 32))
            ),
            '{occurred_at}',
            pg_catalog.to_jsonb(pg_catalog.current_setting('test.xms_terminal_time'))
        ),
        4,
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_v3_ended_binding')::jsonb,
            '{version}', '5'::jsonb
        ),
        pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.jsonb_set(
                    pg_catalog.jsonb_set(
                        pg_catalog.current_setting('test.xms_quality_result')::jsonb,
                        '{event_id}', '"event-quality-ended"'::jsonb
                    ),
                    '{quality,event_id}', '"event-quality-ended"'::jsonb
                ),
                '{quality,occurred_at}',
                pg_catalog.to_jsonb(pg_catalog.current_setting('test.xms_terminal_time'))
            ),
            '{duplicate}', 'false'::jsonb
        ),
        pg_catalog.current_setting('test.xms_terminal_nanos')::bigint
    )
$sql$, '23514', 'xms event requires active binding',
    'quality events cannot mutate a terminal binding');
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.apply_xms_event_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        'event-failover-ended', pg_catalog.repeat('ad', 32),
        'node_failover',
        pg_catalog.current_setting('test.xms_terminal_nanos')::bigint,
        pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.jsonb_set(
                    pg_catalog.jsonb_set(
                        pg_catalog.current_setting('test.xms_established_event')::jsonb,
                        '{event_id}', '"event-failover-ended"'::jsonb
                    ),
                    '{idempotency_key}', '"event-failover-ended"'::jsonb
                ),
                '{request_hash}', pg_catalog.to_jsonb(pg_catalog.repeat('ad', 32))
            ),
            '{type}', '"node_failover"'::jsonb
        ) || pg_catalog.jsonb_build_object(
            'node_token', 'node-beta',
            'occurred_at', pg_catalog.current_setting('test.xms_terminal_time')
        ),
        4,
        pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.jsonb_set(
                    pg_catalog.jsonb_set(
                        pg_catalog.current_setting('test.xms_v3_ended_binding')::jsonb,
                        '{version}', '5'::jsonb
                    ),
                    '{session,node_token}', '"node-beta"'::jsonb
                ),
                '{session,failover_count}', '1'::jsonb
            ),
            '{session,updated_at}',
            pg_catalog.to_jsonb(pg_catalog.current_setting('test.xms_terminal_time'))
        ),
        pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.jsonb_set(
                    pg_catalog.jsonb_set(
                        pg_catalog.jsonb_set(
                            pg_catalog.current_setting('test.xms_event_result')::jsonb,
                            '{event_id}', '"event-failover-ended"'::jsonb
                        ),
                        '{session,event_id}', '"event-failover-ended"'::jsonb
                    ),
                    '{session,type}', '"node_failover"'::jsonb
                ),
                '{session,node_token}', '"node-beta"'::jsonb
            ),
            '{session,occurred_at}',
            pg_catalog.to_jsonb(pg_catalog.current_setting('test.xms_terminal_time'))
        ),
        NULL
    )
$sql$, '23514', 'xms event requires active binding',
    'node failover cannot mutate a terminal binding');
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.apply_xms_event_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        'event-ended-again', pg_catalog.repeat('ae', 32),
        'session_ended',
        pg_catalog.current_setting('test.xms_terminal_nanos')::bigint,
        pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.jsonb_set(
                    pg_catalog.jsonb_set(
                        pg_catalog.current_setting('test.xms_ended_event')::jsonb,
                        '{event_id}', '"event-ended-again"'::jsonb
                    ),
                    '{idempotency_key}', '"event-ended-again"'::jsonb
                ),
                '{request_hash}', pg_catalog.to_jsonb(pg_catalog.repeat('ae', 32))
            ),
            '{occurred_at}',
            pg_catalog.to_jsonb(pg_catalog.current_setting('test.xms_terminal_time'))
        ),
        4,
        pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.jsonb_set(
                    pg_catalog.current_setting('test.xms_v3_ended_binding')::jsonb,
                    '{version}', '5'::jsonb
                ),
                '{session,updated_at}',
                pg_catalog.to_jsonb(pg_catalog.current_setting('test.xms_terminal_time'))
            ),
            '{session,ended_at}',
            pg_catalog.to_jsonb(pg_catalog.current_setting('test.xms_terminal_time'))
        ),
        pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.jsonb_set(
                    pg_catalog.current_setting('test.xms_ended_result')::jsonb,
                    '{event_id}', '"event-ended-again"'::jsonb
                ),
                '{session,event_id}', '"event-ended-again"'::jsonb
            ),
            '{session,occurred_at}',
            pg_catalog.to_jsonb(pg_catalog.current_setting('test.xms_terminal_time'))
        ),
        NULL
    )
$sql$, '23514', 'xms ended event source state conflict',
    'a distinct second ended event cannot rewrite an ended binding');
RESET ROLE;

SELECT pg_catalog.set_config(
    'test.xms_forged_ended_binding',
    pg_catalog.jsonb_set(
        pg_catalog.current_setting('test.xms_v3_ended_binding')::jsonb,
        '{session,node_token}', '"node-forged"'::jsonb
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.xms_forged_end_completion',
    pg_catalog.jsonb_build_object(
        'schema_version', 1,
        'result', pg_catalog.jsonb_build_object(
            'session',
            pg_catalog.current_setting('test.xms_forged_ended_binding')::jsonb
                -> 'session'
        ),
        'binding',
            pg_catalog.current_setting('test.xms_forged_ended_binding')::jsonb
                - 'schema_version',
        'adapter_error', NULL
    )::text,
    true
);
SELECT pg_temp.assert_true(
    media.xms_valid_document_v1(
        pg_catalog.current_setting('test.xms_forged_end_completion')::jsonb,
        'end_completion'
    ),
    'forged End completion is valid-shaped before durable graph checks'
);

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
    (
        SELECT decision = 'in_flight' AND completion_document IS NULL
           AND effect_binding_document =
                pg_catalog.current_setting('test.xms_active_binding')::jsonb
          FROM media.claim_xms_effect_v1(
            '40000000-0000-4000-8000-00000000000a',
            'site-primary', 7, 'dialogic_xms',
            'dialogic_xms_2_public_call_resource', 'end',
            'a6500000-0000-4000-8000-000000000013',
            'end-alpha', pg_catalog.repeat('22', 32),
            pg_catalog.current_setting('test.xms_end_request')::jsonb,
            pg_catalog.current_setting('test.xms_v3_ended_binding')::jsonb,
            pg_catalog.statement_timestamp()
          )
    ),
    'existing in-flight End claim replay ignores later caller lifecycle drift'
);
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.complete_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'end',
        'a6500000-0000-4000-8000-000000000013',
        'end-alpha', pg_catalog.repeat('22', 32),
        pg_catalog.current_setting('test.xms_forged_end_completion')::jsonb,
        pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'xms end completion binding conflict',
    'valid-shaped forged node and unclaimed lifecycle completion is rejected');
SELECT pg_temp.assert_true(
    media.complete_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'end',
        'a6500000-0000-4000-8000-000000000013',
        'end-alpha', pg_catalog.repeat('22', 32),
        pg_catalog.current_setting('test.xms_end_ambiguous_completion')::jsonb,
        pg_catalog.statement_timestamp()
    ),
    'canonical pre-termination failure remains completable after independent ended event'
);
RESET ROLE;
SELECT pg_temp.assert_true(
    (SELECT binding.binding_document =
                pg_catalog.current_setting('test.xms_v3_ended_binding')::jsonb
            AND effect.effect_binding_document =
                pg_catalog.current_setting('test.xms_active_binding')::jsonb
            AND effect.completion_document =
                pg_catalog.current_setting('test.xms_end_ambiguous_completion')::jsonb
       FROM media.xms_session_bindings AS binding
       JOIN media.xms_effect_operations AS effect
         ON effect.deployment_id = binding.deployment_id
        AND effect.tenant_id = binding.tenant_id
        AND effect.session_id = binding.session_id
        AND effect.operation = 'end'
      WHERE binding.deployment_id = '30000000-0000-4000-8000-000000000001'
        AND binding.tenant_id = '40000000-0000-4000-8000-00000000000a'
        AND binding.session_id = 'a6500000-0000-4000-8000-000000000013'),
    'post-event failure preserves independent live binding and captured effect target'
);

-- With no existing claim, a stale full binding snapshot cannot race a newer
-- authenticated lifecycle transition into a second DELETE execution.
SET LOCAL session_replication_role = replica;
DELETE FROM media.xms_effect_operations
 WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
   AND tenant_id = '40000000-0000-4000-8000-00000000000a'
   AND operation = 'end'
   AND session_id = 'a6500000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role = origin;

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.claim_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'end',
        'a6500000-0000-4000-8000-000000000013',
        'end-alpha', pg_catalog.repeat('22', 32),
        pg_catalog.current_setting('test.xms_end_request')::jsonb,
        pg_catalog.current_setting('test.xms_active_binding')::jsonb,
        pg_catalog.statement_timestamp()
    )
$sql$, '42501', 'xms end binding not current',
    'new End claim rejects a stale binding after authenticated lifecycle advance');
RESET ROLE;
SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1 FROM media.xms_effect_operations
         WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
           AND tenant_id = '40000000-0000-4000-8000-00000000000a'
           AND operation = 'end'
           AND session_id = 'a6500000-0000-4000-8000-000000000013'
    ),
    'stale new End claim leaves no executable durable effect row'
);

SET LOCAL session_replication_role = replica;
UPDATE media.xms_session_bindings
   SET binding_document = pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_active_binding')::jsonb,
            '{session,failover_count}',
            pg_catalog.to_jsonb(9223372036854775807::bigint)
       ),
       version = 1,
       lifecycle_watermark_nanos =
            pg_catalog.current_setting('test.xms_now_nanos')::bigint,
       quality_watermark_nanos = NULL,
       updated_at = pg_catalog.statement_timestamp()
 WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
   AND tenant_id = '40000000-0000-4000-8000-00000000000a'
   AND session_id = 'a6500000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role = origin;

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate($sql$
    SELECT media.apply_xms_event_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        'event-failover-max', pg_catalog.repeat('ab', 32),
        'node_failover',
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.jsonb_set(
                    pg_catalog.jsonb_set(
                        pg_catalog.current_setting('test.xms_established_event')::jsonb,
                        '{event_id}', '"event-failover-max"'::jsonb
                    ),
                    '{idempotency_key}', '"event-failover-max"'::jsonb
                ),
                '{request_hash}', pg_catalog.to_jsonb(pg_catalog.repeat('ab', 32))
            ),
            '{type}', '"node_failover"'::jsonb
        ) || pg_catalog.jsonb_build_object('node_token', 'node-beta'),
        1,
        pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.jsonb_set(
                    pg_catalog.current_setting('test.xms_active_binding')::jsonb,
                    '{version}', '2'::jsonb
                ),
                '{session,failover_count}',
                pg_catalog.to_jsonb(9223372036854775807::bigint)
            ),
            '{session,node_token}', '"node-beta"'::jsonb
        ),
        pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
                pg_catalog.jsonb_set(
                    pg_catalog.jsonb_set(
                        pg_catalog.current_setting('test.xms_event_result')::jsonb,
                        '{event_id}', '"event-failover-max"'::jsonb
                    ),
                    '{session,event_id}', '"event-failover-max"'::jsonb
                ),
                '{session,type}', '"node_failover"'::jsonb
            ),
            '{session,node_token}', '"node-beta"'::jsonb
        ),
        NULL
    )
$sql$, '23514', 'failover counter exhaustion is a controlled durable conflict');
RESET ROLE;

-- Missing reservations remain first writes: stale caller time fails before
-- authority lookup, and a completed create claim cannot authorize insertion.
SET LOCAL session_replication_role = replica;
DELETE FROM media.xms_session_bindings
 WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
   AND tenant_id = '40000000-0000-4000-8000-00000000000a'
   AND session_id = 'a6500000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role = origin;

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.reserve_xms_create_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        'a6500000-0000-4000-8000-000000000012',
        pg_catalog.repeat('11', 32),
        pg_catalog.current_setting('test.xms_create_request')::jsonb,
        '1970-01-01T00:00:00Z'::timestamptz
    )
$sql$, '22023', 'invalid xms reservation input',
    'stale missing reservation is rejected as a first write');
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.reserve_xms_create_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        'a6500000-0000-4000-8000-000000000012',
        pg_catalog.repeat('11', 32),
        pg_catalog.current_setting('test.xms_create_request')::jsonb,
        pg_catalog.statement_timestamp()
    )
$sql$, '42501', 'xms reservation has no live claim',
    'completed create claim cannot authorize a missing reservation');
RESET ROLE;
SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1 FROM media.xms_session_bindings
         WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
           AND tenant_id = '40000000-0000-4000-8000-00000000000a'
           AND session_id = 'a6500000-0000-4000-8000-000000000013'
    ),
    'rejected missing reservation paths insert no durable binding row'
);

-- Isolated positive authority/projection fixture. Replica is used only to
-- seed the exact immutable action parent and its starting binding; every
-- observed transition is a production svc_media_gateway definer call with
-- exact post-state evidence.
SELECT pg_catalog.set_config(
    'test.xms_positive_request',
    pg_catalog.jsonb_set(
      pg_catalog.jsonb_set(
        pg_catalog.jsonb_set(
          pg_catalog.jsonb_set(
            pg_catalog.jsonb_set(
              pg_catalog.current_setting('test.xms_create_request')::jsonb,
              '{aggregate_id}', '"a6500000-0000-4000-8000-000000000301"'::jsonb
            ),
            '{session_id}', '"a6500000-0000-4000-8000-000000000301"'::jsonb
          ),
          '{idempotency_key}', '"a6500000-0000-4000-8000-000000000302"'::jsonb
        ),
        '{attempt_id}', '"a6500000-0000-4000-8000-000000000303"'::jsonb
      ),
      '{request_hash}', pg_catalog.to_jsonb(pg_catalog.repeat('71', 32))
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.xms_positive_active_binding',
    pg_catalog.jsonb_set(
      pg_catalog.jsonb_set(
        pg_catalog.jsonb_set(
          pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_active_binding')::jsonb,
            '{request_hash}', pg_catalog.to_jsonb(pg_catalog.repeat('71', 32))
          ),
          '{vendor_call_id}', '"positive-call-alpha"'::jsonb
        ),
        '{session,session_id}', '"a6500000-0000-4000-8000-000000000301"'::jsonb
      ),
      '{session,attempt_id}', '"a6500000-0000-4000-8000-000000000303"'::jsonb
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.xms_positive_unknown_v2',
    pg_catalog.jsonb_set(
      pg_catalog.jsonb_set(
        pg_catalog.jsonb_set(
          pg_catalog.current_setting('test.xms_positive_active_binding')::jsonb,
          '{version}', '2'::jsonb
        ),
        '{session,state}', '"unknown"'::jsonb
      ),
      '{session,reconciliation_required}', 'true'::jsonb
    )::text,
    true
);
SELECT pg_temp.assert_true(
    media.xms_initial_binding_matches_create(
        pg_catalog.current_setting('test.xms_positive_active_binding')::jsonb,
        pg_catalog.current_setting('test.xms_positive_request')::jsonb
    ),
    'isolated positive binding is exactly derived from its create request'
);

SET LOCAL session_replication_role = replica;
INSERT INTO media.session_actions (
    deployment_id, tenant_id, id, receipt_id, parent_intent_id, trigger_id,
    session_id, attempt_id, action_event_id, result_event_id, site_id,
    deployment_epoch, action_kind, delivery_mode, media_kind,
    result_contract_id, effect_binding, action_document, action_event_document,
    trigger_semantic_hash, trigger_request_hash, trigger_idempotency_key,
    action_request_hash, claim_hash, action_outbox_id,
    action_outbox_payload_hash, state, claimed_at, created_at, updated_at
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a6500000-0000-4000-8000-000000000302',
    'a6500000-0000-4000-8000-000000000010',
    'a6500000-0000-4000-8000-000000000011',
    'trigger-alpha',
    'a6500000-0000-4000-8000-000000000301',
    'a6500000-0000-4000-8000-000000000303',
    'a6500000-0000-4000-8000-000000000304',
    'a6500000-0000-4000-8000-000000000305',
    'site-primary', 7, 'create_session', 'live_session', 'audio',
    'dmd-result-v1',
    pg_catalog.current_setting('test.xms_action_document')::jsonb
        -> 'effect_binding',
    pg_catalog.current_setting('test.xms_action_document')::jsonb,
    pg_catalog.jsonb_build_object(
        'deployment_id', '30000000-0000-4000-8000-000000000001',
        'tenant_id', '40000000-0000-4000-8000-00000000000a',
        'site_id', 'site-primary',
        'deployment_epoch', 7,
        'event_id', 'a6500000-0000-4000-8000-000000000304',
        'trigger_id', 'trigger-alpha',
        'receipt_id', 'a6500000-0000-4000-8000-000000000010',
        'parent_intent_id', 'a6500000-0000-4000-8000-000000000011',
        'action_id', 'a6500000-0000-4000-8000-000000000302',
        'session_id', 'a6500000-0000-4000-8000-000000000301',
        'attempt_id', 'a6500000-0000-4000-8000-000000000303',
        'result_event_id', 'a6500000-0000-4000-8000-000000000305',
        'result_contract_id', 'dmd-result-v1',
        'action_kind', 'create_session',
        'delivery_mode', 'live_session',
        'effect_binding',
            pg_catalog.current_setting('test.xms_action_document')::jsonb
                -> 'effect_binding',
        'authentication_evidence_id',
            pg_catalog.current_setting('test.xms_action_document')::jsonb
                ->> 'authentication_evidence_id',
        'evidence_id',
            pg_catalog.current_setting('test.xms_action_document')::jsonb
                ->> 'evidence_id',
        'media_kind', 'audio',
        'trigger_semantic_hash', pg_catalog.repeat('77', 32),
        'trigger_request_hash', pg_catalog.repeat('78', 32),
        'trigger_idempotency_key', 'trigger-idempotency-alpha',
        'request_hash', pg_catalog.repeat('71', 32),
        'claim_hash', pg_catalog.repeat('79', 32),
        'schema_version', 1
    ),
    pg_catalog.decode(pg_catalog.repeat('77', 32), 'hex'),
    pg_catalog.decode(pg_catalog.repeat('78', 32), 'hex'),
    'trigger-idempotency-alpha', pg_catalog.repeat('71', 32),
    pg_catalog.decode(pg_catalog.repeat('79', 32), 'hex'),
    'a6500000-0000-4000-8000-000000000304',
    pg_catalog.decode(pg_catalog.repeat('7a', 32), 'hex'),
    'executing', pg_catalog.statement_timestamp(),
    pg_catalog.statement_timestamp(), pg_catalog.statement_timestamp()
);
INSERT INTO media.xms_session_bindings (
    deployment_id, tenant_id, session_id, provider_id, profile_id,
    reservation_site_id, reservation_epoch, idempotency_key, request_hash,
    reservation_document, created_binding_document, binding_document,
    version, created_at_nanos, lifecycle_watermark_nanos,
    quality_watermark_nanos, reserved_at, updated_at
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a6500000-0000-4000-8000-000000000301',
    'dialogic_xms', 'dialogic_xms_2_public_call_resource',
    'site-primary', 7,
    'a6500000-0000-4000-8000-000000000302', pg_catalog.repeat('71', 32),
    pg_catalog.current_setting('test.xms_positive_request')::jsonb,
    pg_catalog.current_setting('test.xms_positive_active_binding')::jsonb,
    pg_catalog.current_setting('test.xms_positive_active_binding')::jsonb,
    1, pg_catalog.current_setting('test.xms_now_nanos')::bigint,
    pg_catalog.current_setting('test.xms_now_nanos')::bigint,
    NULL, pg_catalog.statement_timestamp(), pg_catalog.statement_timestamp()
);
SET LOCAL session_replication_role = origin;

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
    media.advance_xms_binding_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000301',
        1, 'snapshot', NULL,
        pg_catalog.current_setting('test.xms_positive_unknown_v2')::jsonb,
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        NULL, pg_catalog.statement_timestamp()
    ),
    'snapshot CAS records a real observed Active-to-Unknown transition'
);
RESET ROLE;
SELECT pg_temp.assert_true(
    (SELECT version = 2
            AND binding_document =
                pg_catalog.current_setting('test.xms_positive_unknown_v2')::jsonb
            AND lifecycle_watermark_nanos =
                pg_catalog.current_setting('test.xms_now_nanos')::bigint
       FROM media.xms_session_bindings
      WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
        AND tenant_id = '40000000-0000-4000-8000-00000000000a'
        AND session_id = 'a6500000-0000-4000-8000-000000000301'),
    'successful snapshot CAS stores its exact version/state and no new watermark'
);

-- Reset only this isolated fixture so event authorization and positive
-- node-failover start from the independently proven canonical Active v1 row.
SET LOCAL session_replication_role = replica;
UPDATE media.xms_session_bindings
   SET binding_document =
            pg_catalog.current_setting('test.xms_positive_active_binding')::jsonb,
       version = 1,
       lifecycle_watermark_nanos =
            pg_catalog.current_setting('test.xms_now_nanos')::bigint,
       quality_watermark_nanos = NULL,
       updated_at = pg_catalog.statement_timestamp()
 WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
   AND tenant_id = '40000000-0000-4000-8000-00000000000a'
   AND session_id = 'a6500000-0000-4000-8000-000000000301';
SET LOCAL session_replication_role = origin;

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
    media.authorize_xms_event_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000301', pg_catalog.repeat('73', 32),
        pg_catalog.current_setting('test.xms_positive_active_binding')::jsonb
    )
    AND NOT media.authorize_xms_event_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000301', pg_catalog.repeat('73', 32),
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_positive_active_binding')::jsonb,
            '{session,node_token}', '"node-forged"'::jsonb
        )
    ),
    'event authorization accepts only the exact current durable binding'
);
RESET ROLE;

SELECT pg_catalog.set_config(
    'test.xms_positive_failover_event',
    pg_catalog.jsonb_build_object(
        'schema_version', 1,
        'tenant_id', '40000000-0000-4000-8000-00000000000a',
        'aggregate_id', 'a6500000-0000-4000-8000-000000000301',
        'idempotency_key', 'event-positive-failover',
        'request_hash', pg_catalog.repeat('73', 32),
        'deployment_id', '30000000-0000-4000-8000-000000000001',
        'deployment_epoch', 7, 'site_id', 'site-primary',
        'provider_id', 'dialogic_xms',
        'profile_id', 'dialogic_xms_2_public_call_resource',
        'event_id', 'event-positive-failover',
        'session_id', 'a6500000-0000-4000-8000-000000000301',
        'type', 'node_failover',
        'occurred_at', pg_catalog.current_setting('test.xms_now'),
        'duration_seconds', 0, 'termination_code', '',
        'node_token', 'node-beta', 'packet_loss_basis_points', 0,
        'jitter_milliseconds', 0, 'round_trip_milliseconds', 0
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.xms_positive_failover_binding',
    pg_catalog.jsonb_set(
      pg_catalog.jsonb_set(
        pg_catalog.jsonb_set(
          pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_positive_active_binding')::jsonb,
            '{version}', '2'::jsonb
          ),
          '{session,node_token}', '"node-beta"'::jsonb
        ),
        '{session,failover_count}', '1'::jsonb
      ),
      '{session,updated_at}',
      pg_catalog.to_jsonb(pg_catalog.current_setting('test.xms_now'))
    )::text,
    true
);
SELECT pg_catalog.set_config(
    'test.xms_positive_failover_result',
    pg_catalog.jsonb_build_object(
        'schema_version', 1, 'event_id', 'event-positive-failover',
        'duplicate', false,
        'session', pg_catalog.jsonb_build_object(
            'tenant_id', '40000000-0000-4000-8000-00000000000a',
            'session_id', 'a6500000-0000-4000-8000-000000000301',
            'event_id', 'event-positive-failover', 'type', 'node_failover',
            'state', 'active',
            'occurred_at', pg_catalog.current_setting('test.xms_now'),
            'node_token', 'node-beta'
        ),
        'cdr', NULL, 'quality', NULL
    )::text,
    true
);

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
    (SELECT decision = 'applied'
            AND result_document = pg_catalog.current_setting(
                'test.xms_positive_failover_result'
            )::jsonb
       FROM media.apply_xms_event_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000301',
        'event-positive-failover', pg_catalog.repeat('73', 32),
        'node_failover',
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        pg_catalog.current_setting('test.xms_positive_failover_event')::jsonb,
        1,
        pg_catalog.current_setting('test.xms_positive_failover_binding')::jsonb,
        pg_catalog.current_setting('test.xms_positive_failover_result')::jsonb,
        NULL
       ))
    ,
    'authenticated node-failover applies one canonical Active projection'
);
RESET ROLE;
SELECT pg_temp.assert_true(
    (SELECT binding.version = 2
            AND binding.binding_document = pg_catalog.current_setting(
                'test.xms_positive_failover_binding'
            )::jsonb
            AND binding.lifecycle_watermark_nanos =
                pg_catalog.current_setting('test.xms_now_nanos')::bigint
            AND event.event_type = 'node_failover'
            AND event.applied_version = 2
            AND event.result_document = pg_catalog.current_setting(
                'test.xms_positive_failover_result'
            )::jsonb
       FROM media.xms_session_bindings AS binding
       JOIN media.xms_provider_events AS event
         USING (deployment_id, tenant_id, session_id)
      WHERE binding.deployment_id = '30000000-0000-4000-8000-000000000001'
        AND binding.tenant_id = '40000000-0000-4000-8000-00000000000a'
        AND binding.session_id = 'a6500000-0000-4000-8000-000000000301'
        AND event.event_id = 'event-positive-failover'),
    'positive node-failover atomically stores binding, lifecycle watermark and journal'
);

-- Prove both orderings of the create projection/completion graph. The helper
-- only resets the isolated fixture while replication-role bypass is explicit;
-- every transition under assertion uses the production definer RPCs.
CREATE FUNCTION pg_temp.reset_xms_create_graph()
RETURNS void
LANGUAGE plpgsql
SET search_path = ''
AS $function$
BEGIN
    UPDATE media.xms_effect_operations
       SET completion_document = NULL,
           claimed_at = pg_catalog.statement_timestamp(),
           completed_at = NULL
     WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
       AND tenant_id = '40000000-0000-4000-8000-00000000000a'
       AND operation = 'create'
       AND session_id = 'a6500000-0000-4000-8000-000000000013';
    INSERT INTO media.xms_session_bindings (
        deployment_id, tenant_id, session_id, provider_id, profile_id,
        reservation_site_id, reservation_epoch, idempotency_key, request_hash,
        reservation_document, created_binding_document, binding_document,
        version, created_at_nanos, lifecycle_watermark_nanos,
        quality_watermark_nanos, reserved_at, updated_at
    ) VALUES (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a6500000-0000-4000-8000-000000000013',
        'dialogic_xms', 'dialogic_xms_2_public_call_resource',
        'site-primary', 7,
        'a6500000-0000-4000-8000-000000000012',
        pg_catalog.repeat('11', 32),
        pg_catalog.current_setting('test.xms_create_request')::jsonb,
        NULL, NULL, 0, NULL, NULL, NULL,
        pg_catalog.statement_timestamp(), pg_catalog.statement_timestamp()
    )
    ON CONFLICT (deployment_id, tenant_id, session_id) DO UPDATE
       SET provider_id = EXCLUDED.provider_id,
           profile_id = EXCLUDED.profile_id,
           reservation_site_id = EXCLUDED.reservation_site_id,
           reservation_epoch = EXCLUDED.reservation_epoch,
           idempotency_key = EXCLUDED.idempotency_key,
           request_hash = EXCLUDED.request_hash,
           reservation_document = EXCLUDED.reservation_document,
           created_binding_document = NULL,
           binding_document = NULL,
           version = 0,
           created_at_nanos = NULL,
           lifecycle_watermark_nanos = NULL,
           quality_watermark_nanos = NULL,
           reserved_at = EXCLUDED.reserved_at,
           updated_at = EXCLUDED.updated_at;
END;
$function$;

SET LOCAL session_replication_role = replica;
SELECT pg_temp.reset_xms_create_graph();
SET LOCAL session_replication_role = origin;
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
    media.save_xms_created_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013',
        pg_catalog.repeat('11', 32),
        pg_catalog.current_setting('test.xms_initial_binding')::jsonb,
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        pg_catalog.statement_timestamp()
    ),
    'an exact incomplete create claim permits its fresh created projection'
);
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.complete_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'create',
        'a6500000-0000-4000-8000-000000000013',
        'a6500000-0000-4000-8000-000000000012',
        pg_catalog.repeat('11', 32),
        pg_catalog.current_setting('test.xms_rejected_completion')::jsonb,
        pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'xms create failure conflicts with created binding',
    'created projection cannot later be contradicted by rejected completion');
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.complete_xms_effect_v1(
        '40000000-0000-4000-8000-00000000000a',
        'site-primary', 7, 'dialogic_xms',
        'dialogic_xms_2_public_call_resource', 'create',
        'a6500000-0000-4000-8000-000000000013',
        'a6500000-0000-4000-8000-000000000012',
        pg_catalog.repeat('11', 32),
        pg_catalog.current_setting('test.xms_unknown_null_completion')::jsonb,
        pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'xms create failure conflicts with created binding',
    'created projection cannot later be contradicted by unknown-null completion');
RESET ROLE;
SELECT pg_temp.assert_true(
    (SELECT version = 1
            AND created_binding_document =
                pg_catalog.current_setting('test.xms_initial_binding')::jsonb
            AND completion_document IS NULL
       FROM media.xms_session_bindings AS binding
       JOIN media.xms_effect_operations AS effect
         USING (deployment_id, tenant_id, session_id)
      WHERE binding.deployment_id = '30000000-0000-4000-8000-000000000001'
        AND binding.tenant_id = '40000000-0000-4000-8000-00000000000a'
        AND binding.session_id = 'a6500000-0000-4000-8000-000000000013'
        AND effect.operation = 'create'),
    'failed reverse-order completions leave the created graph unchanged'
);

-- Completion-first failure/null outcomes permanently prohibit a later v1
-- projection. Exercise rejected, retryable and unknown-null independently.
SET LOCAL session_replication_role = replica;
SELECT pg_temp.reset_xms_create_graph();
SET LOCAL session_replication_role = origin;
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(media.complete_xms_effect_v1(
    '40000000-0000-4000-8000-00000000000a', 'site-primary', 7,
    'dialogic_xms', 'dialogic_xms_2_public_call_resource', 'create',
    'a6500000-0000-4000-8000-000000000013',
    'a6500000-0000-4000-8000-000000000012', pg_catalog.repeat('11', 32),
    pg_catalog.current_setting('test.xms_rejected_completion')::jsonb,
    pg_catalog.statement_timestamp()
), 'rejected create completion may close an exact version-zero reservation');
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.save_xms_created_v1(
        '40000000-0000-4000-8000-00000000000a', 'site-primary', 7,
        'dialogic_xms', 'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013', pg_catalog.repeat('11', 32),
        pg_catalog.current_setting('test.xms_initial_binding')::jsonb,
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'xms save-created effect conflict',
    'rejected completion permanently blocks a later created projection');
RESET ROLE;

SET LOCAL session_replication_role = replica;
SELECT pg_temp.reset_xms_create_graph();
SET LOCAL session_replication_role = origin;
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(media.complete_xms_effect_v1(
    '40000000-0000-4000-8000-00000000000a', 'site-primary', 7,
    'dialogic_xms', 'dialogic_xms_2_public_call_resource', 'create',
    'a6500000-0000-4000-8000-000000000013',
    'a6500000-0000-4000-8000-000000000012', pg_catalog.repeat('11', 32),
    pg_catalog.current_setting('test.xms_retryable_completion')::jsonb,
    pg_catalog.statement_timestamp()
), 'retryable create completion may close an exact version-zero reservation');
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.save_xms_created_v1(
        '40000000-0000-4000-8000-00000000000a', 'site-primary', 7,
        'dialogic_xms', 'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013', pg_catalog.repeat('11', 32),
        pg_catalog.current_setting('test.xms_initial_binding')::jsonb,
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'xms save-created effect conflict',
    'retryable completion permanently blocks a later created projection');
RESET ROLE;

SET LOCAL session_replication_role = replica;
SELECT pg_temp.reset_xms_create_graph();
SET LOCAL session_replication_role = origin;
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(media.complete_xms_effect_v1(
    '40000000-0000-4000-8000-00000000000a', 'site-primary', 7,
    'dialogic_xms', 'dialogic_xms_2_public_call_resource', 'create',
    'a6500000-0000-4000-8000-000000000013',
    'a6500000-0000-4000-8000-000000000012', pg_catalog.repeat('11', 32),
    pg_catalog.current_setting('test.xms_unknown_null_completion')::jsonb,
    pg_catalog.statement_timestamp()
), 'unknown-null create completion may close an exact version-zero reservation');
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.save_xms_created_v1(
        '40000000-0000-4000-8000-00000000000a', 'site-primary', 7,
        'dialogic_xms', 'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013', pg_catalog.repeat('11', 32),
        pg_catalog.current_setting('test.xms_initial_binding')::jsonb,
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'xms save-created effect conflict',
    'unknown-null completion permanently blocks a later created projection');
RESET ROLE;
SELECT pg_temp.assert_true(
    (SELECT binding.version = 0
            AND binding.created_binding_document IS NULL
            AND effect.completion_document =
                pg_catalog.current_setting('test.xms_unknown_null_completion')::jsonb
       FROM media.xms_session_bindings AS binding
       JOIN media.xms_effect_operations AS effect
         USING (deployment_id, tenant_id, session_id)
      WHERE binding.deployment_id = '30000000-0000-4000-8000-000000000001'
        AND binding.tenant_id = '40000000-0000-4000-8000-00000000000a'
        AND binding.session_id = 'a6500000-0000-4000-8000-000000000013'
        AND effect.operation = 'create'),
    'completion-first failure graph remains version zero after rejected Save'
);

-- A completed unknown binding is the only late-repair oracle. A different
-- valid vendor target is rejected for both current and historical timestamps.
SET LOCAL session_replication_role = replica;
SELECT pg_temp.reset_xms_create_graph();
SET LOCAL session_replication_role = origin;
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(media.complete_xms_effect_v1(
    '40000000-0000-4000-8000-00000000000a', 'site-primary', 7,
    'dialogic_xms', 'dialogic_xms_2_public_call_resource', 'create',
    'a6500000-0000-4000-8000-000000000013',
    'a6500000-0000-4000-8000-000000000012', pg_catalog.repeat('11', 32),
    pg_catalog.current_setting('test.xms_unknown_completion')::jsonb,
    pg_catalog.statement_timestamp()
), 'canonical unknown binding becomes the sole durable repair authority');
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.save_xms_created_v1(
        '40000000-0000-4000-8000-00000000000a', 'site-primary', 7,
        'dialogic_xms', 'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013', pg_catalog.repeat('11', 32),
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_unknown_binding')::jsonb,
            '{vendor_call_id}', '"call-substitute"'::jsonb
        ),
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        pg_catalog.current_setting('test.xms_now_nanos')::bigint,
        pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'xms save-created effect conflict',
    'fresh valid substitute cannot replace canonical unknown completion binding');
SELECT pg_temp.assert_sqlstate_message($sql$
    SELECT media.save_xms_created_v1(
        '40000000-0000-4000-8000-00000000000a', 'site-primary', 7,
        'dialogic_xms', 'dialogic_xms_2_public_call_resource',
        'a6500000-0000-4000-8000-000000000013', pg_catalog.repeat('11', 32),
        pg_catalog.jsonb_set(
            pg_catalog.current_setting('test.xms_stale_unknown_binding')::jsonb,
            '{vendor_call_id}', '"call-substitute"'::jsonb
        ),
        0, 0, pg_catalog.statement_timestamp()
    )
$sql$, '23514', 'xms save-created effect conflict',
    'historical valid substitute cannot replace canonical unknown completion binding');
RESET ROLE;
SELECT pg_temp.assert_true(
    (SELECT binding.version = 0
            AND binding.created_binding_document IS NULL
            AND effect.completion_document =
                pg_catalog.current_setting('test.xms_unknown_completion')::jsonb
       FROM media.xms_session_bindings AS binding
       JOIN media.xms_effect_operations AS effect
         USING (deployment_id, tenant_id, session_id)
      WHERE binding.deployment_id = '30000000-0000-4000-8000-000000000001'
        AND binding.tenant_id = '40000000-0000-4000-8000-00000000000a'
        AND binding.session_id = 'a6500000-0000-4000-8000-000000000013'
        AND effect.operation = 'create'),
    'substitution attempts leave canonical effect and version-zero reservation unchanged'
);

ROLLBACK;
