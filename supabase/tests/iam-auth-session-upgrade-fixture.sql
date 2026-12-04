\set ON_ERROR_STOP on
BEGIN;
-- A nonempty GoTrue session and preexisting BFF must survive 080 -> 081.
-- This is structural fixture data, not evidence of successful GoTrue login.
INSERT INTO auth.users(id,aud,role,created_at) VALUES
 ('a0811000-0000-4000-8000-000000000001','authenticated','authenticated',statement_timestamp()-interval '1 hour');
INSERT INTO iam.profiles(id) VALUES ('a0811000-0000-4000-8000-000000000001');
INSERT INTO auth.mfa_factors(id,user_id,factor_type,status,created_at,updated_at) VALUES
 ('a0811000-0000-4000-8000-000000000002','a0811000-0000-4000-8000-000000000001','totp','verified',statement_timestamp(),statement_timestamp());
INSERT INTO auth.sessions(id,user_id,created_at,aal,factor_id) VALUES
 ('a0811000-0000-4000-8000-000000000003','a0811000-0000-4000-8000-000000000001',statement_timestamp()-interval '1 minute','aal2','a0811000-0000-4000-8000-000000000002');
INSERT INTO iam.bff_sessions(deployment_id,session_hash,csrf_hash,subject_id,auth_session_id,issued_at,expires_at) VALUES
 ('30000000-0000-4000-8000-000000000001',decode(repeat('81',32),'hex'),decode(repeat('82',32),'hex'),
  'a0811000-0000-4000-8000-000000000001','a0811000-0000-4000-8000-000000000003',
  statement_timestamp()-interval '1 minute',statement_timestamp()+interval '1 hour');
COMMIT;
