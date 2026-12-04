\set ON_ERROR_STOP on
BEGIN;

CREATE FUNCTION pg_temp.assert_true(condition boolean, description text)
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    IF condition IS DISTINCT FROM true THEN RAISE EXCEPTION 'assertion failed: %', description; END IF;
END;
$$;
CREATE FUNCTION pg_temp.assert_sqlstate(statement text, expected text, description text)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE actual text;
BEGIN
    BEGIN EXECUTE statement;
    EXCEPTION WHEN OTHERS THEN GET STACKED DIAGNOSTICS actual = RETURNED_SQLSTATE;
    END;
    IF actual IS DISTINCT FROM expected THEN
        RAISE EXCEPTION 'assertion failed: % (expected %, got %)', description, expected, actual;
    END IF;
END;
$$;
CREATE FUNCTION pg_temp.issue(
    p_id uuid DEFAULT 'a0800000-0000-4000-8000-000000000011',
    p_prefix text DEFAULT 'smsk_v1_f1b_send', p_scopes text[] DEFAULT ARRAY['message.send','tenant.read'],
    p_esign uuid DEFAULT 'a0800000-0000-4000-8000-000000000021',
    p_cidrs text[] DEFAULT ARRAY['192.0.2.0/24'],
    p_send_expires timestamptz DEFAULT transaction_timestamp()+interval '1 hour',
    p_key_expires timestamptz DEFAULT transaction_timestamp()+interval '2 hours',
    p_tenant uuid DEFAULT '40000000-0000-4000-8000-00000000000a',
    p_account uuid DEFAULT '50000000-0000-4000-8000-00000000000a',
    p_created timestamptz DEFAULT transaction_timestamp()-interval '1 second'
)
RETURNS boolean LANGUAGE sql SECURITY INVOKER AS $$
    SELECT iam.control_api_key_create_v2(p_id,p_tenant,p_account,p_prefix,decode(repeat('81',32),'hex'),
        1,p_scopes,p_cidrs,p_esign,p_send_expires,p_key_expires,p_created)
$$;
DO $$
DECLARE ns text;
BEGIN
    SELECT nspname INTO STRICT ns FROM pg_namespace WHERE oid=pg_my_temp_schema();
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO svc_control_api, authenticated, service_role, svc_ingest',ns);
    EXECUTE format('GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA %I TO svc_control_api, authenticated, service_role, svc_ingest',ns);
END;
$$;

SELECT pg_temp.assert_true((
    SELECT count(*)=3 AND bool_and(p.proowner='app_authz_definer'::regrole AND p.prosecdef
        AND p.proconfig @> ARRAY['search_path=""']::text[]
        AND has_function_privilege('svc_control_api',p.oid,'EXECUTE')
        AND NOT has_function_privilege('anon',p.oid,'EXECUTE')
        AND NOT has_function_privilege('authenticated',p.oid,'EXECUTE')
        AND NOT has_function_privilege('service_role',p.oid,'EXECUTE')
        AND (
            (p.proname IN ('control_api_key_find_v2','control_api_key_mark_last_used_v2')
             AND has_function_privilege('svc_ingest',p.oid,'EXECUTE'))
            OR (p.proname = 'control_api_key_create_v2'
                AND NOT has_function_privilege('svc_ingest',p.oid,'EXECUTE'))
        )
        AND NOT has_function_privilege('svc_media_gateway',p.oid,'EXECUTE'))
    FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
    WHERE n.nspname='iam' AND p.proname IN ('control_api_key_create_v2','control_api_key_find_v2','control_api_key_mark_last_used_v2')
),'exact three API-key v2 functions with narrow definer/ACL');
SELECT pg_temp.assert_true(
    NOT has_table_privilege('svc_control_api','iam.api_keys','SELECT,INSERT,UPDATE,DELETE')
    AND NOT has_table_privilege('svc_control_api','iam.esign_sessions','SELECT,INSERT,UPDATE,DELETE')
    -- 081 permits only revocation columns for the password-change trigger;
    -- neither API-key RPCs nor that trigger may manufacture e-sign evidence.
    AND NOT has_table_privilege('app_authz_definer','iam.esign_sessions','INSERT,UPDATE')
    AND NOT has_column_privilege('app_authz_definer','iam.esign_sessions','payload_scope_hash','UPDATE')
    AND NOT has_column_privilege('app_authz_definer','iam.esign_sessions','certificate_fingerprint','UPDATE')
    AND NOT has_schema_privilege('app_authz_definer','iam','CREATE')
    AND NOT has_schema_privilege('app_authz_definer','private','CREATE')
    AND (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid='iam.api_keys'::regclass),
    'runtime remains RPC-only, no e-sign evidence writer, no leftover CREATE, FORCE RLS retained');

-- Independent literal framing vector: same exact bytes are tested by Go.
SELECT pg_temp.assert_true(private.api_key_send_scope_hash_v1(
    '30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
    'a0800000-0000-4000-8000-000000000001','a0800000-0000-4000-8000-000000000011',
    '50000000-0000-4000-8000-00000000000a',ARRAY['tenant.read','message.send'],
    ARRAY['2001:db8::/64','192.0.2.0/24']::cidr[],
    to_timestamp(1800000000)+interval '0.123456 seconds',to_timestamp(1800003600)+interval '0.654321 seconds')
    = sha256(convert_to(E'sms-platform/api-key-send/v1\n30000000-0000-4000-8000-000000000001\n40000000-0000-4000-8000-00000000000a\na0800000-0000-4000-8000-000000000001\na0800000-0000-4000-8000-000000000011\n50000000-0000-4000-8000-00000000000a\nmessage.send,tenant.read\n192.0.2.0/24,2001:db8::/64\n1800000000123456\n1800003600654321','UTF8')),
    'PostgreSQL and Go share closed literal scope framing');

INSERT INTO auth.users(id) VALUES ('a0800000-0000-4000-8000-000000000001'),('a0800000-0000-4000-8000-000000000002');
INSERT INTO iam.profiles(id) VALUES ('a0800000-0000-4000-8000-000000000001'),('a0800000-0000-4000-8000-000000000002');
INSERT INTO iam.memberships(id,user_id,tenant_id,role_id,status,valid_from) VALUES (
    'a0800000-0000-4000-8000-000000000003','a0800000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a','20000000-0000-4000-8000-000000000001','active',transaction_timestamp()-interval '1 hour');
INSERT INTO iam.esign_sessions (
    id,deployment_id,tenant_id,user_id,auth_session_token,method,purpose,payload_scope_hash,
    certificate_fingerprint,issuer_token,serial_token,ocsp_status,tsa_hash,ip_binding_token,
    device_binding_token,verified_at,expires_at
) VALUES (
    'a0800000-0000-4000-8000-000000000021','30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a','a0800000-0000-4000-8000-000000000001',
    decode(repeat('82',32),'hex'),'nes','api_key_send_authorization',
    private.api_key_send_scope_hash_v1(
        '30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
        'a0800000-0000-4000-8000-000000000001','a0800000-0000-4000-8000-000000000011',
        '50000000-0000-4000-8000-00000000000a',ARRAY['message.send','tenant.read'],ARRAY['192.0.2.0/24']::cidr[],
        transaction_timestamp()+interval '1 hour',transaction_timestamp()+interval '2 hours'),
    decode(repeat('83',32),'hex'),decode(repeat('84',32),'hex'),decode(repeat('85',32),'hex'),'good',
    decode(repeat('86',32),'hex'),decode(repeat('87',32),'hex'),decode(repeat('88',32),'hex'),
    transaction_timestamp()-interval '2 minutes',transaction_timestamp()+interval '3 hours');

SET LOCAL app.deployment_id='';
SET LOCAL app.actor_id='';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate($s$SELECT * FROM iam.control_api_key_find_v2('smsk_v1_f1b_send')$s$,'42501','missing deployment');
SET LOCAL app.deployment_id='30000000-0000-4000-8000-000000000001';
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue()$s$,'42501','create requires verified actor');
SET LOCAL app.actor_id='a0800000-0000-4000-8000-000000000002';
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue()$s$,'42501','nonmember cannot issue');
SET LOCAL app.actor_id='a0800000-0000-4000-8000-000000000001';
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue(p_tenant=>'40000000-0000-4000-8000-00000000000b',p_account=>'50000000-0000-4000-8000-00000000000b')$s$,'42501','cross-tenant issuance');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue(p_account=>'50000000-0000-4000-8000-00000000000b')$s$,'42501','cross-tenant account');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue(p_scopes=>ARRAY['iam.api_key.manage'])$s$,'22023','non-runtime scope');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue(p_scopes=>ARRAY['message.send','message.send'])$s$,'22023','duplicate scope');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue(p_scopes=>NULL)$s$,'22023','null scopes');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue(p_cidrs=>ARRAY[]::text[])$s$,'22023','empty allowlist');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue(p_cidrs=>ARRAY['0.0.0.0/0'])$s$,'22023','open IPv4 allowlist');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue(p_cidrs=>ARRAY['::/0'])$s$,'22023','open IPv6 allowlist');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue(p_cidrs=>ARRAY['::ffff:192.0.2.0/120'])$s$,'22023','mapped IPv4');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue(p_cidrs=>ARRAY['192.0.2.0/24','192.0.2.0/24'])$s$,'22023','duplicate CIDR');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue(p_cidrs=>ARRAY['not-an-ip'])$s$,'22023','bad CIDR');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue(p_key_expires=>'infinity')$s$,'22023','infinite expiry');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue(p_key_expires=>transaction_timestamp()+interval '91 days')$s$,'22023','maximum key TTL');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue(p_created=>transaction_timestamp()-interval '1 hour')$s$,'22023','backdating');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue(p_prefix=>'bad*prefix')$s$,'22023','prefix pattern');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue(p_esign=>NULL)$s$,'22023','missing signature ID');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue(p_send_expires=>NULL)$s$,'22023','missing signature expiry');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue(p_scopes=>ARRAY['tenant.read'])$s$,'22023','read-only key cannot carry send authority');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue(p_esign=>'a0800000-0000-4000-8000-000000000099')$s$,'42501','nonexistent signature');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue(p_id=>'a0800000-0000-4000-8000-000000000012')$s$,'42501','signature cannot authorize another key');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue(p_scopes=>ARRAY['message.send','tenant.read','message.read'])$s$,'42501','signed scopes cannot expand');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue(p_cidrs=>ARRAY['192.0.2.128/25'])$s$,'42501','signed network cannot change');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue(p_send_expires=>transaction_timestamp()+interval '2 hours')$s$,'42501','signed expiry cannot extend');
SELECT pg_temp.assert_sqlstate($s$SELECT * FROM iam.esign_sessions$s$,'42501','no evidence enumeration');
SELECT pg_temp.assert_sqlstate($s$UPDATE iam.esign_sessions SET revoked_at=NULL$s$,'42501','no evidence writer');
RESET ROLE;

SAVEPOINT wrong_signer;
UPDATE iam.esign_sessions SET user_id='a0800000-0000-4000-8000-000000000002' WHERE id='a0800000-0000-4000-8000-000000000021';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue()$s$,'42501','signature signer must match issuer');
ROLLBACK TO wrong_signer;
SAVEPOINT wrong_purpose;
UPDATE iam.esign_sessions SET purpose='message_send' WHERE id='a0800000-0000-4000-8000-000000000021';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue()$s$,'42501','generic message signature cannot issue API key');
ROLLBACK TO wrong_purpose;
SAVEPOINT wrong_tenant;
UPDATE iam.esign_sessions SET tenant_id='40000000-0000-4000-8000-00000000000b' WHERE id='a0800000-0000-4000-8000-000000000021';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue()$s$,'42501','signature tenant must match key');
ROLLBACK TO wrong_tenant;
SAVEPOINT revoked;
UPDATE iam.esign_sessions SET revoked_at=transaction_timestamp(),revoke_reason='test_revocation' WHERE id='a0800000-0000-4000-8000-000000000021';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue()$s$,'42501','revoked signature cannot issue');
ROLLBACK TO revoked;
SAVEPOINT expired;
UPDATE iam.esign_sessions SET expires_at=transaction_timestamp()-interval '1 second' WHERE id='a0800000-0000-4000-8000-000000000021';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue()$s$,'42501','expired signature cannot issue');
ROLLBACK TO expired;

SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true(pg_temp.issue(),'exact signed key issued');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.issue()$s$,'23505','duplicate issuance is atomic, not another key');
SELECT pg_temp.assert_true(pg_temp.issue(p_id=>'a0800000-0000-4000-8000-000000000012',p_prefix=>'smsk_v1_f1b_read',
    p_scopes=>ARRAY['tenant.read'],p_esign=>NULL,p_send_expires=>NULL),'bounded read-only key needs no signature');
SELECT pg_temp.assert_true((SELECT count(*)=0 FROM iam.control_api_key_find_v2('smsk_v1_f1b_send')),'human actor cannot impersonate service account lookup');
SET LOCAL app.actor_id='';
SELECT pg_temp.assert_true((SELECT count(*)=1 FROM iam.control_api_key_find_v2('smsk_v1_f1b_send')
    WHERE authorized_by_esign_session_id='a0800000-0000-4000-8000-000000000021'),'pre-auth lookup returns exact stored authority');
SELECT pg_temp.assert_true((SELECT count(*)=0 FROM iam.control_api_key_find_v2('smsk_v1_f1b_missing')),'unknown prefix does not enumerate');
SELECT pg_temp.assert_sqlstate($s$SELECT * FROM iam.control_api_key_find_v2('smsk_v1_%')$s$,'22023','wildcard prefix denied');
SELECT pg_temp.assert_true(NOT iam.control_api_key_mark_last_used_v2('a0800000-0000-4000-8000-000000000011',statement_timestamp(),'198.51.100.1'),'outside network denied at durable auth write');
SELECT pg_temp.assert_sqlstate($s$SELECT iam.control_api_key_mark_last_used_v2('a0800000-0000-4000-8000-000000000011',statement_timestamp(),'192.0.2.1/24')$s$,'22023','remote address must be a host');
SELECT pg_temp.assert_true(iam.control_api_key_mark_last_used_v2('a0800000-0000-4000-8000-000000000011',statement_timestamp(),'192.0.2.1'),'allowed IP is durably recorded');
SELECT pg_temp.assert_true(iam.control_api_key_mark_last_used_v2('a0800000-0000-4000-8000-000000000011',transaction_timestamp()-interval '0.5 seconds','192.0.2.2'),'older in-flight usage remains valid without regressing record');
RESET ROLE;
SELECT pg_temp.assert_true((SELECT last_used_at>=transaction_timestamp() AND last_used_ip='192.0.2.1'::inet
    FROM iam.api_keys WHERE id='a0800000-0000-4000-8000-000000000011'),'stale usage cannot overwrite timestamp/IP');
SELECT pg_temp.assert_true((SELECT count(*)=1 FROM audit.events WHERE target_id='a0800000-0000-4000-8000-000000000011'
    AND event_type='developer.api_key_created' AND actor_id='a0800000-0000-4000-8000-000000000001'
    AND NOT (metadata ?| ARRAY['secret_hash','payload_scope_hash','visible_prefix','secret','password'])
    AND metadata::text NOT LIKE '%'||repeat('81',32)||'%'),'one secret-free issuance audit');
SELECT pg_temp.assert_sqlstate($s$UPDATE iam.api_keys SET authorized_by_esign_session_id=NULL WHERE id='a0800000-0000-4000-8000-000000000011'$s$,'23514','bound authority cannot be stripped');
SELECT pg_temp.assert_sqlstate($s$UPDATE iam.api_keys SET scopes=ARRAY['message.send'] WHERE id='a0800000-0000-4000-8000-000000000011'$s$,'23514','bound scope is immutable');

SAVEPOINT revocation_recheck;
UPDATE iam.esign_sessions SET revoked_at=transaction_timestamp(),revoke_reason='test_revocation' WHERE id='a0800000-0000-4000-8000-000000000021';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true((SELECT count(*)=0 FROM iam.control_api_key_find_v2('smsk_v1_f1b_send')),'e-sign revocation disables send key, including read scopes');
SELECT pg_temp.assert_true(NOT iam.control_api_key_mark_last_used_v2('a0800000-0000-4000-8000-000000000011',statement_timestamp(),'192.0.2.1'),'revocation between find and mark fails closed');
SELECT pg_temp.assert_true((SELECT count(*)=1 FROM iam.control_api_key_find_v2('smsk_v1_f1b_read')),'separate read-only key remains independent');
ROLLBACK TO revocation_recheck;
SAVEPOINT membership_recheck;
UPDATE iam.memberships SET status='revoked' WHERE id='a0800000-0000-4000-8000-000000000003';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true((SELECT count(*)=0 FROM iam.control_api_key_find_v2('smsk_v1_f1b_send')),'issuer membership loss revokes delegated send authority');
ROLLBACK TO membership_recheck;
SAVEPOINT profile_recheck;
UPDATE iam.profiles SET status='suspended' WHERE id='a0800000-0000-4000-8000-000000000001';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true((SELECT count(*)=0 FROM iam.control_api_key_find_v2('smsk_v1_f1b_send')),'issuer suspension revokes delegated send authority');
ROLLBACK TO profile_recheck;
SAVEPOINT account_recheck;
UPDATE iam.service_accounts SET status='suspended' WHERE id='50000000-0000-4000-8000-00000000000a';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true((SELECT count(*)=0 FROM iam.control_api_key_find_v2('smsk_v1_f1b_read')),'account suspension denies all keys');
ROLLBACK TO account_recheck;
SAVEPOINT expiry_recheck;
UPDATE iam.esign_sessions SET expires_at=transaction_timestamp()-interval '1 second' WHERE id='a0800000-0000-4000-8000-000000000021';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true((SELECT count(*)=0 FROM iam.control_api_key_find_v2('smsk_v1_f1b_send')),'signature expiry is rechecked');
ROLLBACK TO expiry_recheck;

-- Historical v1 data is preserved, but cannot become sending authority in v2.
SET LOCAL app.actor_id='a0800000-0000-4000-8000-000000000001';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true(iam.control_api_key_create(
    'a0800000-0000-4000-8000-000000000013','40000000-0000-4000-8000-00000000000a',
    '50000000-0000-4000-8000-00000000000a','smsk_v1_f1b_legacy',decode(repeat('89',32),'hex'),
    1,ARRAY['message.send'],ARRAY['192.0.2.0/24'],transaction_timestamp()+interval '1 hour',
    transaction_timestamp()+interval '2 hours',transaction_timestamp()),'legacy data can still exist without synthesized e-sign');
SET LOCAL app.actor_id='';
SELECT pg_temp.assert_true((SELECT count(*)=0 FROM iam.control_api_key_find_v2('smsk_v1_f1b_legacy')),'unbound legacy send key is inert in v2');
SET LOCAL app.deployment_id='a0800000-0000-4000-8000-000000000099';
SELECT pg_temp.assert_true((SELECT count(*)=0 FROM iam.control_api_key_find_v2('smsk_v1_f1b_read')),'cross-deployment equality lookup denied');
SELECT pg_temp.assert_true(NOT iam.control_api_key_mark_last_used_v2('a0800000-0000-4000-8000-000000000012',statement_timestamp(),'192.0.2.1'),'cross-deployment usage write denied');
SET LOCAL app.deployment_id='30000000-0000-4000-8000-000000000001';
SET LOCAL app.actor_id='a0800000-0000-4000-8000-000000000001';
SELECT pg_temp.assert_true(iam.control_api_key_revoke('a0800000-0000-4000-8000-000000000011',statement_timestamp()),'existing revoke works for v2 keys');
SET LOCAL app.actor_id='';
SELECT pg_temp.assert_true((SELECT count(*)=0 FROM iam.control_api_key_find_v2('smsk_v1_f1b_send')),'key revocation denies authentication');
SELECT pg_temp.assert_true(NOT iam.control_api_key_mark_last_used_v2('a0800000-0000-4000-8000-000000000011',statement_timestamp(),'192.0.2.1'),'revoked key cannot write usage');
RESET ROLE;
SET LOCAL ROLE authenticated;
SELECT pg_temp.assert_sqlstate($s$SELECT * FROM iam.control_api_key_find_v2('smsk_v1_f1b_read')$s$,'42501','browser cannot enumerate internal digests');
RESET ROLE;
SET LOCAL ROLE service_role;
SELECT pg_temp.assert_sqlstate($s$SELECT * FROM iam.control_api_key_find_v2('smsk_v1_f1b_read')$s$,'42501','service_role has no internal key authority');
RESET ROLE;
ROLLBACK;
\echo 'IAM API-key v2 attack tests: passed (signature scope, revocation, isolation, ACL, monotonic usage)'
