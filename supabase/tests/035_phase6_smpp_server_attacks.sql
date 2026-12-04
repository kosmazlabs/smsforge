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

DO $grant_temp$
DECLARE temp_schema text;
BEGIN
    SELECT nspname INTO STRICT temp_schema FROM pg_namespace WHERE oid = pg_my_temp_schema();
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO svc_ingest, svc_control_api, service_role, anon', temp_schema);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO svc_ingest', temp_schema);
    EXECUTE format(
        'GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO svc_ingest, svc_control_api, service_role, anon',
        temp_schema
    );
END;
$grant_temp$;

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
          FROM (VALUES
            ('iam', 'smpp_systems'),
            ('iam', 'smpp_system_headers'),
            ('iam', 'smpp_bind_leases'),
            ('iam', 'smpp_auth_failures'),
            ('iam', 'smpp_auth_sentinels'),
            ('messaging', 'smpp_submissions'),
            ('messaging', 'smpp_delivery_state')
          ) AS expected(schema_name, table_name)
          LEFT JOIN pg_namespace AS namespace ON namespace.nspname = expected.schema_name
          LEFT JOIN pg_class AS relation
            ON relation.relnamespace = namespace.oid AND relation.relname = expected.table_name
         WHERE relation.oid IS NULL OR NOT relation.relrowsecurity OR NOT relation.relforcerowsecurity
    ),
    'all SMPP credential, lease and delivery tables use ENABLE and FORCE RLS'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1 FROM information_schema.columns
         WHERE table_schema IN ('iam', 'messaging')
           AND table_name LIKE 'smpp_%'
           AND column_name IN (
                'password', 'secret', 'plaintext', 'msisdn', 'destination',
                'message_body', 'body'
           )
    )
    AND (
        SELECT data_type = 'text'
          FROM information_schema.columns
         WHERE table_schema = 'iam' AND table_name = 'smpp_systems'
           AND column_name = 'password_hash'
    ),
    'SMPP persistence stores only bcrypt password hashes and no message/destination plaintext'
);

SELECT pg_temp.assert_true(
    has_function_privilege('svc_ingest', 'iam.smpp_bind(text,bytea,inet,uuid,text)', 'EXECUTE')
    AND has_function_privilege('svc_ingest', 'iam.smpp_renew_bind(uuid,uuid,uuid)', 'EXECUTE')
    AND has_function_privilege('svc_ingest', 'iam.smpp_close_bind(uuid,uuid,uuid)', 'EXECUTE')
    AND has_function_privilege('svc_ingest', 'iam.smpp_authorize_submit(uuid,uuid,uuid,uuid,text,text)', 'EXECUTE')
    AND has_function_privilege('svc_ingest', 'messaging.smpp_record_submission(uuid,uuid,uuid,uuid,boolean)', 'EXECUTE')
    AND has_function_privilege('svc_ingest', 'messaging.smpp_claim_delivery(uuid,uuid,uuid,integer)', 'EXECUTE')
    AND has_function_privilege('svc_ingest', 'messaging.smpp_settle_delivery(uuid,uuid,uuid,uuid,integer,boolean)', 'EXECUTE')
    AND NOT has_function_privilege('svc_control_api', 'iam.smpp_bind(text,bytea,inet,uuid,text)', 'EXECUTE')
    AND NOT has_function_privilege('service_role', 'iam.smpp_bind(text,bytea,inet,uuid,text)', 'EXECUTE')
    AND NOT has_function_privilege('anon', 'messaging.smpp_claim_delivery(uuid,uuid,uuid,integer)', 'EXECUTE')
    AND NOT has_table_privilege('svc_ingest', 'iam.smpp_systems', 'SELECT')
    AND NOT has_table_privilege('svc_ingest', 'iam.smpp_auth_failures', 'SELECT')
    AND NOT has_table_privilege('svc_ingest', 'messaging.smpp_delivery_state', 'SELECT'),
    'SMPP runtime surface is svc_ingest-only RPC access with no direct table enumeration'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
          FROM pg_proc AS procedure
          JOIN pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
          JOIN pg_roles AS owner_role ON owner_role.oid = procedure.proowner
         WHERE namespace.nspname IN ('iam', 'messaging')
           AND procedure.proname IN (
                'control_smpp_system_create', 'control_smpp_rotate_password',
                'smpp_bind', 'smpp_bind_is_live', 'smpp_renew_bind',
                'smpp_close_bind', 'smpp_authorize_submit',
                'smpp_record_submission', 'smpp_claim_delivery', 'smpp_settle_delivery'
           )
           AND (
                NOT procedure.prosecdef
                OR owner_role.rolcanlogin
                OR owner_role.rolname IS DISTINCT FROM CASE
                    WHEN procedure.proname IN (
                        'control_smpp_system_create', 'control_smpp_rotate_password'
                    ) THEN 'app_authz_definer'
                    WHEN namespace.nspname = 'iam' THEN 'owner_iam'
                    ELSE 'owner_messaging'
                END
                OR NOT EXISTS (
                    SELECT 1 FROM unnest(procedure.proconfig) AS setting
                     WHERE setting LIKE 'search_path=%'
                       AND setting NOT LIKE '%public%'
                       AND setting NOT LIKE '%$user%'
                )
           )
    ),
    'SMPP repository functions use non-login owners and fixed empty search_path'
);

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.request_id', 'a3500000-0000-4000-8000-000000000001', true);

INSERT INTO compliance.sender_headers (
    id, deployment_id, tenant_id, normalized_value, display_value,
    status, created_by, submitted_at, decided_at
) VALUES (
    'a3500000-0000-4000-8000-000000000010',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'SMPPTEST', 'SMPPTEST', 'approved',
    '50000000-0000-4000-8000-00000000000a',
    statement_timestamp(), statement_timestamp()
);

SET LOCAL ROLE owner_iam;
INSERT INTO iam.smpp_systems (
    deployment_id, tenant_id, id, service_account_id, system_id,
    password_hash, brand_id, ip_allowlist, allowed_classes,
    max_tps, max_binds, window_size, created_by
) VALUES
    (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a3500000-0000-4000-8000-000000000020',
        '50000000-0000-4000-8000-00000000000a',
        'tenant-a', extensions.crypt('correct-horse-battery', extensions.gen_salt('bf', 10)),
        '80000000-0000-4000-8000-000000000001', ARRAY['192.0.2.0/24'::cidr],
        ARRAY['commercial','transactional','otp'], 100, 1, 4,
        '50000000-0000-4000-8000-00000000000a'
    ),
    (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a3500000-0000-4000-8000-000000000021',
        '50000000-0000-4000-8000-00000000000a',
        'locked-a', extensions.crypt('second-correct-password', extensions.gen_salt('bf', 10)),
        '80000000-0000-4000-8000-000000000001', ARRAY['192.0.2.0/24'::cidr],
        ARRAY['commercial'], 100, 1, 4,
        '50000000-0000-4000-8000-00000000000a'
    );
INSERT INTO iam.smpp_system_headers (
    deployment_id, tenant_id, smpp_system_id, sender_header_id
) VALUES
    (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a3500000-0000-4000-8000-000000000020',
        'a3500000-0000-4000-8000-000000000010'
    ),
    (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'a3500000-0000-4000-8000-000000000021',
        'a3500000-0000-4000-8000-000000000010'
    );
RESET ROLE;

SELECT set_config('app.tenant_id', '', true);
SELECT set_config('app.actor_id', '', true);
SELECT set_config('app.request_id', 'a3500000-0000-4000-8000-000000000101', true);
SET LOCAL ROLE svc_ingest;

SELECT pg_temp.assert_true(
    (SELECT authenticated
       AND tenant_id = '40000000-0000-4000-8000-00000000000a'
       AND principal_id = '50000000-0000-4000-8000-00000000000a'
       AND credential_id = 'a3500000-0000-4000-8000-000000000020'
       AND brand_id = '80000000-0000-4000-8000-000000000001'
       AND bind_mode = 'transceiver'
       AND max_tps = 100 AND window_size = 4
       AND allowed_classes = ARRAY['commercial','transactional','otp']
       AND lease_until > statement_timestamp()
       FROM iam.smpp_bind(
            'tenant-a', pg_catalog.convert_to('correct-horse-battery', 'UTF8'),
            '192.0.2.10', 'a3500000-0000-4000-8000-000000000101', 'transceiver'
       )),
    'valid bind returns only server-authoritative tenant/principal/limits and a short lease'
);

SELECT pg_temp.assert_true(
    NOT (SELECT authenticated FROM iam.smpp_bind(
        'tenant-a', pg_catalog.convert_to('correct-horse-battery', 'UTF8'),
        '198.51.100.10', 'a3500000-0000-4000-8000-000000000102', 'transmitter'))
    AND NOT (SELECT authenticated FROM iam.smpp_bind(
        'unknown-a', pg_catalog.convert_to('correct-horse-battery', 'UTF8'),
        '192.0.2.11', 'a3500000-0000-4000-8000-000000000103', 'transmitter'))
    AND NOT (SELECT authenticated FROM iam.smpp_bind(
        'tenant-a', pg_catalog.convert_to('wrong-password-value', 'UTF8'),
        '192.0.2.12', 'a3500000-0000-4000-8000-000000000104', 'transmitter')),
    'wrong IP, unknown system and wrong password all return the same generic bind failure shape'
);

SELECT pg_temp.assert_true(
    NOT (SELECT authenticated FROM iam.smpp_bind(
        'tenant-a', pg_catalog.convert_to('correct-horse-battery', 'UTF8'),
        '192.0.2.13', 'a3500000-0000-4000-8000-000000000105', 'transmitter')),
    'global max-bind lease rejects a second concurrent bind'
);

SELECT pg_temp.assert_true(
    NOT (SELECT authenticated FROM iam.smpp_bind('locked-a', pg_catalog.convert_to('wrong-password-value', 'UTF8'), '192.0.2.20', 'a3500000-0000-4000-8000-000000000110', 'transmitter'))
    AND NOT (SELECT authenticated FROM iam.smpp_bind('locked-a', pg_catalog.convert_to('wrong-password-value', 'UTF8'), '192.0.2.20', 'a3500000-0000-4000-8000-000000000111', 'transmitter'))
    AND NOT (SELECT authenticated FROM iam.smpp_bind('locked-a', pg_catalog.convert_to('wrong-password-value', 'UTF8'), '192.0.2.20', 'a3500000-0000-4000-8000-000000000112', 'transmitter'))
    AND NOT (SELECT authenticated FROM iam.smpp_bind('locked-a', pg_catalog.convert_to('wrong-password-value', 'UTF8'), '192.0.2.20', 'a3500000-0000-4000-8000-000000000113', 'transmitter'))
    AND NOT (SELECT authenticated FROM iam.smpp_bind('locked-a', pg_catalog.convert_to('wrong-password-value', 'UTF8'), '192.0.2.20', 'a3500000-0000-4000-8000-000000000114', 'transmitter'))
    AND NOT (SELECT authenticated FROM iam.smpp_bind('locked-a', pg_catalog.convert_to('second-correct-password', 'UTF8'), '192.0.2.20', 'a3500000-0000-4000-8000-000000000115', 'transmitter')),
    'five failures lock the system/IP tuple and a later correct password remains fail-closed'
);

SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000b', true);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000b', true);
SELECT set_config('app.request_id', 'a3500000-0000-4000-8000-000000000101', true);
SELECT pg_temp.assert_true(
    NOT (SELECT authorized FROM iam.smpp_authorize_submit(
        '40000000-0000-4000-8000-00000000000a',
        '50000000-0000-4000-8000-00000000000a',
        'a3500000-0000-4000-8000-000000000020',
        'a3500000-0000-4000-8000-000000000101', 'SMPPTEST', 'commercial')),
    'tenant B context cannot authorize a tenant A bind even with all tenant A identifiers'
);

SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000a', true);
SELECT pg_temp.assert_true(
    (SELECT authorized
       AND header_id = 'a3500000-0000-4000-8000-000000000010'
       AND brand_id = '80000000-0000-4000-8000-000000000001'
       FROM iam.smpp_authorize_submit(
            '40000000-0000-4000-8000-00000000000a',
            '50000000-0000-4000-8000-00000000000a',
            'a3500000-0000-4000-8000-000000000020',
            'a3500000-0000-4000-8000-000000000101', 'SMPPTEST', 'otp'))
    AND NOT (SELECT authorized FROM iam.smpp_authorize_submit(
            '40000000-0000-4000-8000-00000000000a',
            '50000000-0000-4000-8000-00000000000a',
            'a3500000-0000-4000-8000-000000000020',
            'a3500000-0000-4000-8000-000000000101', 'OTHER', 'otp')),
    'live bind authorizes only mapped approved source headers and allowed classes'
);

-- Create one accepted SMPP message through the same canonical persistence
-- namespace used by the Go application service, then attach DLR state.
INSERT INTO messaging.batches (
    deployment_id, tenant_id, id, endpoint, principal_id, request_hash,
    brand_id, sender_header_id, message_class, duplicate_policy,
    total_count, accepted_count, rejected_count, total_segments,
    quoted_amount_minor, quoted_currency
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a3500000-0000-4000-8000-000000000200', '/smpp/submit_sm',
    '50000000-0000-4000-8000-00000000000a',
    pg_catalog.decode(repeat('21', 32), 'hex'),
    'a3500000-0000-4000-8000-000000000030',
    'a3500000-0000-4000-8000-000000000010',
    'otp', 'prefer_no_duplicate', 1, 1, 0, 1, 1, 'TRY'
);
INSERT INTO messaging.messages (
    deployment_id, tenant_id, id, batch_id, recipient_position,
    sender_header_id, brand_id, destination_token,
    encrypted_destination_ref, encrypted_body_ref, message_class,
    encoding, encoded_units, segments, state, duplicate_policy, request_hash
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a3500000-0000-4000-8000-000000000201',
    'a3500000-0000-4000-8000-000000000200', 0,
    'a3500000-0000-4000-8000-000000000010',
    'a3500000-0000-4000-8000-000000000030',
    pg_catalog.decode(repeat('22', 32), 'hex'),
    'enc://phase6/smpp/destination', 'enc://phase6/smpp/body',
    'otp', 'gsm7', 8, 1, 'ACCEPTED', 'prefer_no_duplicate',
    pg_catalog.decode(repeat('23', 32), 'hex')
);

SELECT pg_temp.assert_true(
    messaging.smpp_record_submission(
        '40000000-0000-4000-8000-00000000000a',
        '50000000-0000-4000-8000-00000000000a',
        'a3500000-0000-4000-8000-000000000020',
        'a3500000-0000-4000-8000-000000000201', true
    )
    AND messaging.smpp_record_submission(
        '40000000-0000-4000-8000-00000000000a',
        '50000000-0000-4000-8000-00000000000a',
        'a3500000-0000-4000-8000-000000000020',
        'a3500000-0000-4000-8000-000000000201', true
    ),
    'submission mapping is exact-replay idempotent and tied to a live bind'
);

RESET ROLE;
INSERT INTO messaging.submit_attempts (
    deployment_id, tenant_id, id, message_id, attempt_number, deployment_epoch,
    route_id, provider_id, request_hash, state, in_flight, duplicate_policy,
    provider_message_id_raw, provider_message_id_normalized, submitting_at, responded_at
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a3500000-0000-4000-8000-000000000202',
    'a3500000-0000-4000-8000-000000000201', 1, 7,
    'route-primary', 'provider-a', pg_catalog.decode(repeat('24', 32), 'hex'),
    'ACCEPTED', false, 'prefer_no_duplicate', '42', '42',
    statement_timestamp() - interval '2 seconds', statement_timestamp() - interval '1 second'
);
INSERT INTO messaging.delivery_receipts (
    deployment_id, tenant_id, event_id, provider_id,
    provider_message_id_raw, provider_message_id_normalized,
    message_id, attempt_id, canonical_status, provider_occurred_at,
    received_at, evidence_ref, applied
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a3500000-0000-4000-8000-000000000203', 'provider-a', '42', '42',
    'a3500000-0000-4000-8000-000000000201',
    'a3500000-0000-4000-8000-000000000202', 'DELIVERED',
    statement_timestamp() - interval '1 second', statement_timestamp(),
    'evidence://phase6/smpp/dlr', true
);

SET LOCAL ROLE svc_ingest;
SELECT pg_temp.assert_true(
    (SELECT found
       AND event_id = 'a3500000-0000-4000-8000-000000000203'
       AND message_id = 'a3500000-0000-4000-8000-000000000201'
       AND source_address = 'SMPPTEST' AND canonical_status = 'DELIVERED'
       AND sequence_number = 17 AND attempt_count = 1
       FROM messaging.smpp_claim_delivery(
            '40000000-0000-4000-8000-00000000000a',
            'a3500000-0000-4000-8000-000000000020',
            'a3500000-0000-4000-8000-000000000101', 17
       )),
    'terminal receipt is claimed once with a bounded connection/sequence lease and no destination'
);
SELECT pg_temp.assert_true(
    NOT (SELECT found FROM messaging.smpp_claim_delivery(
        '40000000-0000-4000-8000-00000000000a',
        'a3500000-0000-4000-8000-000000000020',
        'a3500000-0000-4000-8000-000000000101', 18)),
    'in-flight delivery cannot be concurrently/repeatedly claimed'
);
SELECT pg_temp.assert_true(
    messaging.smpp_settle_delivery(
        '40000000-0000-4000-8000-00000000000a',
        'a3500000-0000-4000-8000-000000000020',
        'a3500000-0000-4000-8000-000000000101',
        'a3500000-0000-4000-8000-000000000203', 17, false
    ),
    'negative deliver_sm_resp persists a bounded retry instead of dropping the receipt'
);
SELECT pg_temp.assert_true(
    NOT messaging.smpp_settle_delivery(
        '40000000-0000-4000-8000-00000000000a',
        'a3500000-0000-4000-8000-000000000020',
        'a3500000-0000-4000-8000-000000000101',
        'a3500000-0000-4000-8000-000000000203', 17, true
    ),
    'settlement replay cannot acknowledge a retry-pending receipt'
);

RESET ROLE;
SET LOCAL ROLE owner_messaging;
UPDATE messaging.smpp_delivery_state
   SET retry_at = statement_timestamp() - interval '1 second'
 WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
   AND event_id = 'a3500000-0000-4000-8000-000000000203';
RESET ROLE;
SET LOCAL ROLE svc_ingest;
SELECT pg_temp.assert_true(
    (SELECT found AND sequence_number = 18 AND attempt_count = 2
       FROM messaging.smpp_claim_delivery(
            '40000000-0000-4000-8000-00000000000a',
            'a3500000-0000-4000-8000-000000000020',
            'a3500000-0000-4000-8000-000000000101', 18
       ))
    AND messaging.smpp_settle_delivery(
        '40000000-0000-4000-8000-00000000000a',
        'a3500000-0000-4000-8000-000000000020',
        'a3500000-0000-4000-8000-000000000101',
        'a3500000-0000-4000-8000-000000000203', 18, true
    )
    AND NOT messaging.smpp_settle_delivery(
        '40000000-0000-4000-8000-00000000000a',
        'a3500000-0000-4000-8000-000000000020',
        'a3500000-0000-4000-8000-000000000101',
        'a3500000-0000-4000-8000-000000000203', 18, true
    ),
    'delivery retry is eventually acknowledged exactly once and later replay is rejected'
);

SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000b', true);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000b', true);
SELECT pg_temp.assert_true(
    NOT (SELECT found FROM messaging.smpp_claim_delivery(
        '40000000-0000-4000-8000-00000000000a',
        'a3500000-0000-4000-8000-000000000020',
        'a3500000-0000-4000-8000-000000000101', 19)),
    'tenant context spoof cannot enumerate or claim another tenant delivery'
);
RESET ROLE;

SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate('SELECT count(*) FROM iam.smpp_systems', '42501',
    'control API cannot enumerate credential hashes or bind evidence');
SELECT pg_temp.assert_sqlstate('SELECT count(*) FROM messaging.smpp_submissions', '42501',
    'control API cannot enumerate SMPP message mappings');
RESET ROLE;
SET LOCAL ROLE service_role;
SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM iam.smpp_bind('tenant-a', 'x'::bytea, '192.0.2.10',
        'a3500000-0000-4000-8000-000000000199', 'transmitter')$$,
    '42501', 'Supabase service_role cannot authenticate SMPP binds'
);
RESET ROLE;

ROLLBACK;
