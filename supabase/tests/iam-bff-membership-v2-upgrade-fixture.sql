\set ON_ERROR_STOP on
BEGIN;
-- Nonempty v1 state: migration 079 must not rewrite it or synthesize authority.
INSERT INTO auth.users(id) VALUES ('a0791000-0000-4000-8000-000000000001');
INSERT INTO iam.profiles(id) VALUES ('a0791000-0000-4000-8000-000000000001');
INSERT INTO iam.roles(id,code,name,scope,status)
VALUES ('a0791000-0000-4000-8000-000000000004','f1a_upgrade_fixture','F1a upgrade fixture','tenant','active');
INSERT INTO iam.memberships(id,user_id,tenant_id,role_id,status,valid_from)
VALUES ('a0791000-0000-4000-8000-000000000002','a0791000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a','a0791000-0000-4000-8000-000000000004',
    'active',statement_timestamp()-interval '1 hour');
SET LOCAL app.deployment_id = '30000000-0000-4000-8000-000000000001';
SET LOCAL app.actor_id = 'a0791000-0000-4000-8000-000000000001';
SET LOCAL ROLE svc_control_api;
SELECT iam.control_bff_session_create(
    decode(repeat('79',32),'hex'),decode(repeat('7a',32),'hex'),
    'a0791000-0000-4000-8000-000000000001','a0791000-0000-4000-8000-000000000003',
    statement_timestamp(),statement_timestamp()+interval '1 hour');
COMMIT;
