\set ON_ERROR_STOP on
BEGIN;
CREATE FUNCTION pg_temp.assert_true(condition boolean, description text)
RETURNS void LANGUAGE plpgsql AS $$ BEGIN
    IF condition IS DISTINCT FROM true THEN RAISE EXCEPTION 'assertion failed: %', description; END IF;
END; $$;
CREATE FUNCTION pg_temp.assert_sqlstate(statement text, expected text, description text)
RETURNS void LANGUAGE plpgsql AS $$ DECLARE actual text; BEGIN
    BEGIN EXECUTE statement; EXCEPTION WHEN OTHERS THEN GET STACKED DIAGNOSTICS actual=RETURNED_SQLSTATE; END;
    IF actual IS DISTINCT FROM expected THEN RAISE EXCEPTION 'assertion failed: % (expected %, got %)',description,expected,actual; END IF;
END; $$;
CREATE FUNCTION pg_temp.live(p_at timestamptz DEFAULT statement_timestamp())
RETURNS bigint LANGUAGE sql SECURITY INVOKER AS $$
    SELECT count(*) FROM iam.control_auth_session_state_v1(
        'a0810000-0000-4000-8000-000000000001','a0810000-0000-4000-8000-000000000011',p_at)
$$;
DO $$ DECLARE ns text; BEGIN
    SELECT nspname INTO STRICT ns FROM pg_namespace WHERE oid=pg_my_temp_schema();
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO svc_control_api,authenticated,service_role,svc_ingest',ns);
    EXECUTE format('GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA %I TO svc_control_api,authenticated,service_role,svc_ingest',ns);
END; $$;

SELECT pg_temp.assert_true((SELECT p.proowner='app_authz_definer'::regrole AND p.prosecdef
    AND p.proconfig @> ARRAY['search_path=""']::text[]
    AND has_function_privilege('svc_control_api',p.oid,'EXECUTE')
    AND NOT has_function_privilege('anon',p.oid,'EXECUTE')
    AND NOT has_function_privilege('authenticated',p.oid,'EXECUTE')
    AND NOT has_function_privilege('service_role',p.oid,'EXECUTE')
    AND has_function_privilege('svc_ingest',p.oid,'EXECUTE')
    AND NOT has_function_privilege('svc_billing',p.oid,'EXECUTE')
    FROM pg_proc p WHERE p.oid='iam.control_auth_session_state_v1(uuid,uuid,timestamptz)'::regprocedure),
    'live Auth RPC has closed definer and ACL');
SELECT pg_temp.assert_true(
    NOT has_table_privilege('svc_control_api','iam.subject_security_state','SELECT,INSERT,UPDATE,DELETE')
    AND NOT has_table_privilege('svc_control_api','auth.sessions','SELECT,INSERT,UPDATE,DELETE')
    AND NOT has_column_privilege('app_authz_definer','auth.users','encrypted_password','SELECT,UPDATE')
    AND NOT has_column_privilege('app_authz_definer','auth.mfa_factors','secret','SELECT')
    AND NOT has_table_privilege('app_authz_definer','auth.sessions','INSERT,UPDATE,DELETE')
    AND NOT has_schema_privilege('owner_iam','iam','CREATE')
    AND NOT has_schema_privilege('app_authz_definer','iam','CREATE')
    AND NOT has_schema_privilege('app_audit_definer','private','CREATE')
    AND (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid='iam.subject_security_state'::regclass),
    'no password/factor secret exposure, no forged Auth state, no leftover CREATE, FORCE RLS');

INSERT INTO auth.users(id,aud,role,created_at) VALUES
 ('a0810000-0000-4000-8000-000000000001','authenticated','authenticated',statement_timestamp()-interval '1 hour'),
 ('a0810000-0000-4000-8000-000000000002','authenticated','authenticated',statement_timestamp()-interval '1 hour');
INSERT INTO iam.profiles(id) VALUES ('a0810000-0000-4000-8000-000000000001'),('a0810000-0000-4000-8000-000000000002');
INSERT INTO iam.memberships(user_id,tenant_id,role_id,status,valid_from) VALUES
 ('a0810000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
  '20000000-0000-4000-8000-000000000001','active',statement_timestamp()-interval '1 hour');
INSERT INTO auth.mfa_factors(id,user_id,factor_type,status,created_at,updated_at) VALUES
 ('a0810000-0000-4000-8000-000000000021','a0810000-0000-4000-8000-000000000001','totp','verified',statement_timestamp(),statement_timestamp());
INSERT INTO auth.sessions(id,user_id,created_at,aal,factor_id) VALUES
 ('a0810000-0000-4000-8000-000000000011','a0810000-0000-4000-8000-000000000001',statement_timestamp()-interval '1 minute','aal2','a0810000-0000-4000-8000-000000000021'),
 ('a0810000-0000-4000-8000-000000000012','a0810000-0000-4000-8000-000000000002',statement_timestamp()-interval '1 minute','aal1',NULL);
INSERT INTO iam.bff_sessions(deployment_id,session_hash,csrf_hash,subject_id,auth_session_id,issued_at,expires_at) VALUES
 ('30000000-0000-4000-8000-000000000001',decode(repeat('a1',32),'hex'),decode(repeat('b1',32),'hex'),
  'a0810000-0000-4000-8000-000000000001','a0810000-0000-4000-8000-000000000011',statement_timestamp()-interval '1 minute',statement_timestamp()+interval '1 hour'),
 ('30000000-0000-4000-8000-000000000001',decode(repeat('a2',32),'hex'),decode(repeat('b2',32),'hex'),
  'a0810000-0000-4000-8000-000000000002','a0810000-0000-4000-8000-000000000012',statement_timestamp()-interval '1 minute',statement_timestamp()+interval '1 hour');
INSERT INTO iam.esign_sessions(id,deployment_id,tenant_id,user_id,auth_session_token,method,purpose,payload_scope_hash,
 certificate_fingerprint,issuer_token,serial_token,ocsp_status,tsa_hash,ip_binding_token,device_binding_token,verified_at,expires_at)
SELECT ('a0810000-0000-4000-8000-00000000003'||n)::uuid,'30000000-0000-4000-8000-000000000001',
 '40000000-0000-4000-8000-00000000000a',('a0810000-0000-4000-8000-00000000000'||n)::uuid,
 sha256(convert_to('auth-session-test-'||n,'UTF8')),'nes','message_send',decode(repeat('c2',32),'hex'),
 decode(repeat('c3',32),'hex'),decode(repeat('c4',32),'hex'),decode(repeat('c5',32),'hex'),'good',
 decode(repeat('c6',32),'hex'),decode(repeat('c7',32),'hex'),decode(repeat('c8',32),'hex'),
 statement_timestamp()-interval '1 minute',statement_timestamp()+interval '1 hour' FROM generate_series(1,2) n;

SET LOCAL app.deployment_id='';
SET LOCAL app.actor_id='';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate('SELECT pg_temp.live()','42501','no deployment');
SET LOCAL app.deployment_id='30000000-0000-4000-8000-000000000001';
SELECT pg_temp.assert_sqlstate('SELECT pg_temp.live()','42501','no actor');
SET LOCAL app.actor_id='a0810000-0000-4000-8000-000000000002';
SELECT pg_temp.assert_sqlstate('SELECT pg_temp.live()','42501','other subject cannot probe');
SET LOCAL app.actor_id='a0810000-0000-4000-8000-000000000001';
SELECT pg_temp.assert_true(pg_temp.live()=1,'exact live session visible');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.live('infinity')$s$,'22023','infinite observation');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.live(NULL)$s$,'22023','null observation');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.live(statement_timestamp()-interval '6 minutes')$s$,'22023','backdating');
SELECT pg_temp.assert_sqlstate($s$SELECT pg_temp.live(statement_timestamp()+interval '31 seconds')$s$,'22023','future observation');
SELECT pg_temp.assert_true((SELECT count(*)=0 FROM iam.control_auth_session_state_v1(
 'a0810000-0000-4000-8000-000000000001','a0810000-0000-4000-8000-000000000012',statement_timestamp())),'cross-user session denied');
SELECT pg_temp.assert_sqlstate('SELECT * FROM auth.sessions','42501','no Auth session enumeration');
SELECT pg_temp.assert_sqlstate('UPDATE iam.subject_security_state SET password_change_required=false','42501','no setup bypass writer');
RESET ROLE;

SAVEPOINT banned;
UPDATE auth.users SET banned_until=statement_timestamp()+interval '1 hour' WHERE id='a0810000-0000-4000-8000-000000000001';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true(pg_temp.live()=0,'banned user loses session access immediately');
ROLLBACK TO banned;
SAVEPOINT deleted;
UPDATE auth.users SET deleted_at=statement_timestamp() WHERE id='a0810000-0000-4000-8000-000000000001';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true(pg_temp.live()=0,'soft-deleted user denied');
ROLLBACK TO deleted;
SAVEPOINT anonymous;
UPDATE auth.users SET is_anonymous=true WHERE id='a0810000-0000-4000-8000-000000000001';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true(pg_temp.live()=0,'anonymous user denied');
ROLLBACK TO anonymous;
SAVEPOINT suspended;
UPDATE iam.profiles SET status='suspended' WHERE id='a0810000-0000-4000-8000-000000000001';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true(pg_temp.live()=0,'suspended profile denied');
ROLLBACK TO suspended;
SAVEPOINT expired;
UPDATE auth.sessions SET not_after=statement_timestamp()-interval '1 second' WHERE id='a0810000-0000-4000-8000-000000000011';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true(pg_temp.live(statement_timestamp()-interval '1 minute')=0,'not_after expires on server clock even with backdated caller');
ROLLBACK TO expired;
SAVEPOINT too_old;
UPDATE auth.sessions SET created_at=statement_timestamp()-interval '24 hours 1 second' WHERE id='a0810000-0000-4000-8000-000000000011';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true(pg_temp.live()=0,'BFF rotation cannot extend original Auth session beyond 24h');
ROLLBACK TO too_old;
SAVEPOINT removed_factor;
DELETE FROM auth.mfa_factors WHERE id='a0810000-0000-4000-8000-000000000021';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true(pg_temp.live()=0,'removed factor cannot preserve stale AAL2');
ROLLBACK TO removed_factor;
SAVEPOINT unverified_factor;
UPDATE auth.mfa_factors SET status='unverified' WHERE id='a0810000-0000-4000-8000-000000000021';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true(pg_temp.live()=0,'unverified factor cannot assert AAL2');
ROLLBACK TO unverified_factor;
SAVEPOINT signout;
DELETE FROM auth.sessions WHERE id='a0810000-0000-4000-8000-000000000011';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true(pg_temp.live()=0,'GoTrue signout invalidates still-unexpired JWT/BFF authority');
ROLLBACK TO signout;

INSERT INTO iam.subject_security_state(user_id,password_change_required) VALUES ('a0810000-0000-4000-8000-000000000001',true);
SELECT pg_temp.assert_true((SELECT count(*)=1 FROM audit.events WHERE target_id='a0810000-0000-4000-8000-000000000001'
 AND event_type='auth.subject_security_changed' AND reason_code='first_password_required'
 AND tenant_id IS NULL AND metadata='{"password_change_required":true}'::jsonb),'first-password requirement is auditable without PII');
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true((SELECT password_change_required FROM iam.control_auth_session_state_v1(
 'a0810000-0000-4000-8000-000000000001','a0810000-0000-4000-8000-000000000011',statement_timestamp())), 'setup gate projected');
RESET ROLE;
-- Execute as the actual GoTrue DB role, not an application runtime or superuser.
SET LOCAL ROLE supabase_auth_admin;
UPDATE auth.users SET encrypted_password=encrypted_password,updated_at=statement_timestamp()
 WHERE id='a0810000-0000-4000-8000-000000000001';
RESET ROLE;
SELECT pg_temp.assert_true((SELECT credentials_changed_at IS NULL AND password_change_required FROM iam.subject_security_state
 WHERE user_id='a0810000-0000-4000-8000-000000000001'),'no epoch/event for unchanged digest or unrelated update');
SET LOCAL ROLE supabase_auth_admin;
UPDATE auth.users SET encrypted_password='structural-fixture-not-a-usable-password-digest'
 WHERE id='a0810000-0000-4000-8000-000000000001';
RESET ROLE;
SELECT pg_temp.assert_true((SELECT credentials_changed_at IS NOT NULL AND NOT password_change_required FROM iam.subject_security_state
 WHERE user_id='a0810000-0000-4000-8000-000000000001'),'password change advances epoch and clears first-password gate');
SELECT pg_temp.assert_true((SELECT revoked_at IS NOT NULL AND revocation_reason='password_changed' FROM iam.bff_sessions WHERE session_hash=decode(repeat('a1',32),'hex'))
 AND (SELECT revoked_at IS NULL FROM iam.bff_sessions WHERE session_hash=decode(repeat('a2',32),'hex')),'only changed subject BFF revoked');
SELECT pg_temp.assert_true((SELECT revoked_at IS NOT NULL AND revoke_reason='password_changed' FROM iam.esign_sessions WHERE id='a0810000-0000-4000-8000-000000000031')
 AND (SELECT revoked_at IS NULL FROM iam.esign_sessions WHERE id='a0810000-0000-4000-8000-000000000032'),'only changed subject e-sign authority revoked');
SELECT pg_temp.assert_true((SELECT count(*)=1 FROM audit.events WHERE target_id='a0810000-0000-4000-8000-000000000001'
 AND event_type='auth.subject_security_changed' AND reason_code='password_changed' AND actor_type='system'
 AND metadata='{"password_change_required":false}'::jsonb),'password change audit contains no digest/token/session/PII');
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true(pg_temp.live()=0,'even retained GoTrue current session predating password epoch is denied');
RESET ROLE;
UPDATE auth.sessions SET created_at=clock_timestamp() WHERE id='a0810000-0000-4000-8000-000000000011';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true(pg_temp.live()=1,'fresh post-change verified session can proceed');
RESET ROLE;
ROLLBACK;
\echo '081 Auth liveness, credential epoch, MFA, audit and permission attacks: passed'
