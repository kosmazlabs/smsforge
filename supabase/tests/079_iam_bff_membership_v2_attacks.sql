\set ON_ERROR_STOP on
BEGIN;

CREATE FUNCTION pg_temp.assert_true(condition boolean, description text)
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    IF condition IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'assertion failed: %', description;
    END IF;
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
DO $$
DECLARE ns text;
BEGIN
    SELECT nspname INTO STRICT ns FROM pg_namespace WHERE oid = pg_my_temp_schema();
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO svc_control_api, svc_ingest, authenticated, service_role', ns);
    EXECUTE format('GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA %I TO svc_control_api, svc_ingest, authenticated, service_role', ns);
END;
$$;

SELECT pg_temp.assert_true((
    SELECT count(*) = 7 AND bool_and(
        p.proowner = 'app_authz_definer'::regrole AND p.prosecdef
        AND p.proconfig @> ARRAY['search_path=""']::text[]
        AND has_function_privilege('svc_control_api', p.oid, 'EXECUTE')
        AND NOT has_function_privilege('anon', p.oid, 'EXECUTE')
        AND NOT has_function_privilege('authenticated', p.oid, 'EXECUTE')
        AND NOT has_function_privilege('service_role', p.oid, 'EXECUTE')
        AND (
            (p.proname IN ('control_bff_session_find_v2', 'control_resolve_active_membership_v2')
             AND has_function_privilege('svc_ingest', p.oid, 'EXECUTE'))
            OR (p.proname NOT IN ('control_bff_session_find_v2', 'control_resolve_active_membership_v2')
                AND NOT has_function_privilege('svc_ingest', p.oid, 'EXECUTE'))
        )
        AND NOT has_function_privilege('svc_media_gateway', p.oid, 'EXECUTE')
    ) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'iam' AND p.proname IN (
        'control_bff_session_create_v2', 'control_bff_session_find_v2',
        'control_bff_session_rotate_v2', 'control_bff_session_revoke_v2',
        'control_bff_session_revoke_subject_v2', 'control_list_active_memberships_v2',
        'control_resolve_active_membership_v2'
    )
), 'exact seven hardened RPCs, control-only execution');
SELECT pg_temp.assert_true(
    NOT has_table_privilege('svc_control_api', 'iam.bff_sessions', 'SELECT,INSERT,UPDATE,DELETE')
    AND NOT has_table_privilege('svc_control_api', 'iam.memberships', 'SELECT,INSERT,UPDATE,DELETE')
    AND NOT has_schema_privilege('app_authz_definer', 'iam', 'CREATE'),
    'no table grants and temporary schema CREATE revoked');

-- Only synthetic rollback-scoped users; no real admin provisioning.
INSERT INTO auth.users (id) VALUES
    ('a0790000-0000-4000-8000-000000000001'),
    ('a0790000-0000-4000-8000-000000000002');
INSERT INTO iam.profiles (id) VALUES
    ('a0790000-0000-4000-8000-000000000001'),
    ('a0790000-0000-4000-8000-000000000002');
INSERT INTO iam.memberships (id, user_id, tenant_id, role_id, status, valid_from, valid_until) VALUES
    ('a0790000-0000-4000-8000-000000000011', 'a0790000-0000-4000-8000-000000000001',
     '40000000-0000-4000-8000-00000000000a', '20000000-0000-4000-8000-000000000002',
     'active', transaction_timestamp() - interval '1 hour', transaction_timestamp() + interval '1 hour'),
    ('a0790000-0000-4000-8000-000000000012', 'a0790000-0000-4000-8000-000000000001',
     '40000000-0000-4000-8000-00000000000a', '20000000-0000-4000-8000-000000000001',
     'active', transaction_timestamp() - interval '1 hour', NULL);
INSERT INTO iam.platform_memberships (id, deployment_id, user_id, role_id, status, reason_code)
VALUES ('a0790000-0000-4000-8000-000000000013', '30000000-0000-4000-8000-000000000001',
        'a0790000-0000-4000-8000-000000000002', '20000000-0000-4000-8000-000000000301',
        'active', 'f1a_rollback_fixture');

SET LOCAL app.deployment_id = '';
SET LOCAL app.actor_id = '';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate($s$SELECT * FROM iam.control_bff_session_find_v2(decode(repeat('11',32),'hex'))$s$,
    '42501', 'missing deployment denied');
SET LOCAL app.deployment_id = '30000000-0000-4000-8000-000000000001';
SELECT pg_temp.assert_sqlstate($s$SELECT * FROM iam.control_list_active_memberships_v2(
    'a0790000-0000-4000-8000-000000000001', statement_timestamp())$s$,
    '42501', 'membership lookup requires an exact verified actor');
SET LOCAL app.actor_id = 'a0790000-0000-4000-8000-000000000001';
SELECT pg_temp.assert_true(iam.control_bff_session_create_v2(
    decode(repeat('11',32),'hex'), decode(repeat('12',32),'hex'),
    'a0790000-0000-4000-8000-000000000001', 'a0790000-0000-4000-8000-000000000021',
    statement_timestamp(), statement_timestamp()+interval '1 hour'), 'create exact hash-only session');
SELECT pg_temp.assert_true((SELECT count(*) = 1 FROM iam.control_bff_session_find_v2(decode(repeat('11',32),'hex'))),
    'exact session found');
SELECT pg_temp.assert_sqlstate($s$SELECT * FROM iam.bff_sessions$s$, '42501', 'direct enumeration denied');
SELECT pg_temp.assert_sqlstate($s$SELECT * FROM iam.control_bff_session_find_v2(NULL)$s$, '22023', 'null hash rejected');
SELECT pg_temp.assert_sqlstate($s$SELECT * FROM iam.control_bff_session_find_v2(decode('ab','hex'))$s$, '22023', 'short hash rejected');

SELECT pg_temp.assert_sqlstate($s$SELECT iam.control_bff_session_create_v2(
    decode(repeat('21',32),'hex'), decode(repeat('22',32),'hex'),
    'a0790000-0000-4000-8000-000000000002','a0790000-0000-4000-8000-000000000022',
    statement_timestamp(),statement_timestamp()+interval '1 hour')$s$, '42501', 'cross-subject create denied');
SELECT pg_temp.assert_sqlstate($s$SELECT iam.control_bff_session_create_v2(
    decode(repeat('21',32),'hex'), decode(repeat('21',32),'hex'),
    'a0790000-0000-4000-8000-000000000001','a0790000-0000-4000-8000-000000000022',
    statement_timestamp(),statement_timestamp()+interval '1 hour')$s$, '22023', 'credential hash domains must differ');
SELECT pg_temp.assert_sqlstate($s$SELECT iam.control_bff_session_create_v2(
    decode(repeat('00',32),'hex'), decode(repeat('22',32),'hex'),
    'a0790000-0000-4000-8000-000000000001','a0790000-0000-4000-8000-000000000022',
    statement_timestamp(),statement_timestamp()+interval '1 hour')$s$, '22023', 'zero digest denied');
SELECT pg_temp.assert_sqlstate($s$SELECT iam.control_bff_session_create_v2(
    decode(repeat('21',32),'hex'), decode(repeat('22',32),'hex'),
    'a0790000-0000-4000-8000-000000000001','a0790000-0000-4000-8000-000000000022',
    statement_timestamp(),statement_timestamp()+interval '25 hours')$s$, '22023', 'maximum TTL enforced');
SELECT pg_temp.assert_sqlstate($s$SELECT iam.control_bff_session_create_v2(
    decode(repeat('21',32),'hex'), decode(repeat('22',32),'hex'),
    'a0790000-0000-4000-8000-000000000001','a0790000-0000-4000-8000-000000000022',
    'infinity','infinity')$s$, '22023', 'infinite time rejected');

-- An explicitly bound wrong actor cannot use a known hash. The pre-auth
-- equality lookup is allowed only with no actor and the private runtime ACL.
SET LOCAL app.actor_id = 'a0790000-0000-4000-8000-000000000002';
SELECT pg_temp.assert_true((SELECT count(*) = 0 FROM iam.control_bff_session_find_v2(decode(repeat('11',32),'hex'))),
    'known hash does not override a different actor');
SELECT pg_temp.assert_true(NOT iam.control_bff_session_rotate_v2(
    decode(repeat('11',32),'hex'), decode(repeat('31',32),'hex'), decode(repeat('32',32),'hex'),
    statement_timestamp(), statement_timestamp()+interval '1 hour'), 'wrong actor cannot rotate');
SELECT pg_temp.assert_true(NOT iam.control_bff_session_revoke_v2(decode(repeat('11',32),'hex'),statement_timestamp(),'logout'),
    'wrong actor cannot revoke');
SELECT pg_temp.assert_true((SELECT count(*) = 0 FROM iam.control_list_active_memberships_v2(
    'a0790000-0000-4000-8000-000000000002',statement_timestamp())), 'platform owner does not gain any tenant membership');
SET LOCAL app.actor_id = '';
SELECT pg_temp.assert_true((SELECT count(*) = 1 FROM iam.control_bff_session_find_v2(decode(repeat('11',32),'hex'))),
    'pre-auth hash equality lookup works without actor');
SET LOCAL app.deployment_id = 'a0790000-0000-4000-8000-000000000099';
SELECT pg_temp.assert_true((SELECT count(*) = 0 FROM iam.control_bff_session_find_v2(decode(repeat('11',32),'hex'))),
    'different deployment cannot find session');
SELECT pg_temp.assert_true(NOT iam.control_bff_session_rotate_v2(
    decode(repeat('11',32),'hex'), decode(repeat('31',32),'hex'), decode(repeat('32',32),'hex'),
    statement_timestamp(), statement_timestamp()+interval '1 hour'), 'different deployment cannot consume old hash');
SET LOCAL app.deployment_id = '30000000-0000-4000-8000-000000000001';
SET LOCAL app.actor_id = 'a0790000-0000-4000-8000-000000000001';

SELECT pg_temp.assert_true((SELECT count(*) = 1 FROM iam.control_list_active_memberships_v2(
    'a0790000-0000-4000-8000-000000000001',statement_timestamp())
    WHERE tenant_id='40000000-0000-4000-8000-00000000000a'
      AND membership_id='a0790000-0000-4000-8000-000000000011'
      AND role_id='20000000-0000-4000-8000-000000000002'
      AND valid_until=transaction_timestamp()+interval '1 hour'
      AND 'iam.api_key.manage'=ANY(permissions)),
    'role union is one tenant projection, identity pair is consistent, earliest expiry preserved');
SELECT pg_temp.assert_true((SELECT count(*)=0 FROM iam.control_resolve_active_membership_v2(
    'a0790000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000b',statement_timestamp())),
    'tenant selector cannot manufacture membership');
SELECT pg_temp.assert_sqlstate($s$SELECT * FROM iam.control_resolve_active_membership_v2(
    'a0790000-0000-4000-8000-000000000002','40000000-0000-4000-8000-00000000000a',statement_timestamp())$s$,
    '42501','cross-subject membership lookup rejected');
SELECT pg_temp.assert_sqlstate($s$SELECT * FROM iam.control_list_active_memberships_v2(
    'a0790000-0000-4000-8000-000000000001',statement_timestamp()-interval '1 day')$s$,
    '22023','historical time cannot resurrect authority');

-- Reusing a different session's CSRF hash fails atomically, leaving the old
-- session usable. The unique lineage plus tuple lock also covers the race test.
SELECT pg_temp.assert_true(iam.control_bff_session_create_v2(
    decode(repeat('21',32),'hex'),decode(repeat('22',32),'hex'),
    'a0790000-0000-4000-8000-000000000001','a0790000-0000-4000-8000-000000000022',
    statement_timestamp(),statement_timestamp()+interval '1 hour'), 'second session created');
SELECT pg_temp.assert_sqlstate($s$SELECT iam.control_bff_session_rotate_v2(
    decode(repeat('11',32),'hex'),decode(repeat('31',32),'hex'),decode(repeat('22',32),'hex'),
    statement_timestamp(),statement_timestamp()+interval '1 hour')$s$, '23505', 'collision rolls rotation back');
SELECT pg_temp.assert_true((SELECT count(*)=1 FROM iam.control_bff_session_find_v2(decode(repeat('11',32),'hex'))),
    'old credential survives rejected replacement');
SELECT pg_temp.assert_true(iam.control_bff_session_rotate_v2(
    decode(repeat('11',32),'hex'),decode(repeat('31',32),'hex'),decode(repeat('32',32),'hex'),
    statement_timestamp(),statement_timestamp()+interval '1 hour'), 'rotation succeeds once');
SELECT pg_temp.assert_true(NOT iam.control_bff_session_rotate_v2(
    decode(repeat('11',32),'hex'),decode(repeat('41',32),'hex'),decode(repeat('42',32),'hex'),
    statement_timestamp(),statement_timestamp()+interval '1 hour'), 'old hash replay is inert');
SELECT pg_temp.assert_true((SELECT count(*)=0 FROM iam.control_bff_session_find_v2(decode(repeat('11',32),'hex'))),
    'rotated hash no longer authenticates');
SELECT pg_temp.assert_true((SELECT count(*)=1 FROM iam.control_bff_session_find_v2(decode(repeat('31',32),'hex'))
    WHERE subject_id='a0790000-0000-4000-8000-000000000001'
      AND auth_session_id='a0790000-0000-4000-8000-000000000021'), 'replacement preserves subject and GoTrue session identity');

RESET ROLE;
UPDATE iam.profiles SET status='suspended' WHERE id='a0790000-0000-4000-8000-000000000001';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true((SELECT count(*)=0 FROM iam.control_bff_session_find_v2(decode(repeat('31',32),'hex'))),
    'profile suspension invalidates lookup immediately');
SELECT pg_temp.assert_true((SELECT count(*)=0 FROM iam.control_list_active_memberships_v2(
    'a0790000-0000-4000-8000-000000000001',statement_timestamp())), 'suspended profile has no memberships');
RESET ROLE;
UPDATE iam.profiles SET status='active' WHERE id='a0790000-0000-4000-8000-000000000001';
UPDATE iam.memberships SET valid_until=statement_timestamp()-interval '1 second'
WHERE user_id='a0790000-0000-4000-8000-000000000001';
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true((SELECT count(*)=0 FROM iam.control_list_active_memberships_v2(
    'a0790000-0000-4000-8000-000000000001',statement_timestamp()-interval '1 minute')),
    'even a tolerated clock skew cannot resurrect expired memberships');
SELECT pg_temp.assert_true(iam.control_bff_session_revoke_v2(decode(repeat('21',32),'hex'),statement_timestamp(),'logout'),
    'explicit logout is durable');
SELECT pg_temp.assert_true(NOT iam.control_bff_session_revoke_v2(decode(repeat('21',32),'hex'),statement_timestamp(),'logout'),
    'logout replay does not overwrite evidence');
SELECT pg_temp.assert_sqlstate($s$SELECT iam.control_bff_session_revoke_subject_v2(
    'a0790000-0000-4000-8000-000000000002',statement_timestamp(),'logout_all')$s$, '42501', 'cannot revoke another subject');
SELECT pg_temp.assert_true(iam.control_bff_session_revoke_subject_v2(
    'a0790000-0000-4000-8000-000000000001',statement_timestamp(),'logout_all')=1, 'subject logout revokes remaining session');
SELECT pg_temp.assert_true((SELECT count(*)=0 FROM iam.control_bff_session_find_v2(decode(repeat('31',32),'hex'))),
    'revoked replacement cannot authenticate');

RESET ROLE;
SET LOCAL ROLE authenticated;
SELECT pg_temp.assert_sqlstate($s$SELECT * FROM iam.control_bff_session_find_v2(decode(repeat('31',32),'hex'))$s$,
    '42501','browser role cannot call internal auth RPC');
RESET ROLE;
SET LOCAL ROLE service_role;
SELECT pg_temp.assert_sqlstate($s$SELECT * FROM iam.control_list_active_memberships_v2(
    'a0790000-0000-4000-8000-000000000001',statement_timestamp())$s$,
    '42501','Supabase service role cannot call internal membership RPC');
RESET ROLE;
SET LOCAL ROLE svc_ingest;
SELECT pg_temp.assert_sqlstate($s$SELECT * FROM iam.control_bff_session_revoke_v2(decode(repeat('31',32),'hex'),statement_timestamp(),'attacker')$s$,
    '42501','svc_ingest cannot call BFF mutation RPC');
RESET ROLE;

ROLLBACK;
\echo 'IAM BFF/membership v2 attacks: passed (runtime RPC-only, tenant-safe, rotation/revocation, no platform-to-tenant authority)'
