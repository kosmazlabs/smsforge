\set ON_ERROR_STOP on

-- Recreate the exact reviewed 069 active-session authority chain. The numbered
-- 068/069 adversarial tests intentionally clean their committed fixtures.
\ir media-cdr-finality-upgrade-fixture.sql

BEGIN;

SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),
       set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),
       set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),
       set_config('app.request_id','a7000000-0000-4000-8000-000000000001',true);

CREATE FUNCTION pg_temp.assert_true(value boolean,description text)
RETURNS void LANGUAGE plpgsql AS $function$
BEGIN
  IF value IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'assertion failed: %',description;
  END IF;
END
$function$;

CREATE FUNCTION pg_temp.assert_sqlstate(statement text,expected text,description text)
RETURNS void LANGUAGE plpgsql AS $function$
DECLARE actual text;
BEGIN
  BEGIN EXECUTE statement;
  EXCEPTION WHEN OTHERS THEN GET STACKED DIAGNOSTICS actual=RETURNED_SQLSTATE;
  END;
  IF actual IS DISTINCT FROM expected THEN
    RAISE EXCEPTION 'assertion failed: % expected %, got %',
      description,expected,COALESCE(actual,'none');
  END IF;
END
$function$;

-- Migration 075 requires runtime RPCs to be reached by a real, constrained
-- pool identity rather than by a privileged migration connection using only
-- SET ROLE. Keep one exact direct service-role membership per disposable
-- login; every role and membership below is rolled back with this test.
CREATE ROLE sms_test_m70_control_login
  LOGIN INHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
CREATE ROLE sms_test_m70_gateway_login
  LOGIN INHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
CREATE ROLE sms_test_m70_archive_login
  LOGIN INHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
GRANT svc_control_api TO sms_test_m70_control_login
  WITH ADMIN FALSE, INHERIT TRUE, SET TRUE;
GRANT svc_media_gateway TO sms_test_m70_gateway_login
  WITH ADMIN FALSE, INHERIT TRUE, SET TRUE;
GRANT svc_archive TO sms_test_m70_archive_login
  WITH ADMIN FALSE, INHERIT TRUE, SET TRUE;

SELECT pg_temp.assert_true(
  (SELECT count(*)=3
     FROM (VALUES
       ('sms_test_m70_control_login','svc_control_api'),
       ('sms_test_m70_gateway_login','svc_media_gateway'),
       ('sms_test_m70_archive_login','svc_archive')
     ) AS expected(login_name,runtime_name)
     JOIN pg_catalog.pg_roles AS login_role
       ON login_role.rolname=expected.login_name
    WHERE login_role.rolcanlogin AND login_role.rolinherit
      AND NOT login_role.rolsuper AND NOT login_role.rolbypassrls
      AND NOT login_role.rolcreaterole AND NOT login_role.rolcreatedb
      AND NOT login_role.rolreplication
      AND (SELECT pg_catalog.count(*)
             FROM pg_catalog.pg_auth_members AS all_membership
            WHERE all_membership.member=login_role.oid)=1
      AND EXISTS (
        SELECT 1
          FROM pg_catalog.pg_auth_members AS exact_membership
          JOIN pg_catalog.pg_roles AS runtime_role
            ON runtime_role.oid=exact_membership.roleid
         WHERE exact_membership.member=login_role.oid
           AND runtime_role.rolname=expected.runtime_name
           AND NOT exact_membership.admin_option
           AND exact_membership.inherit_option
           AND exact_membership.set_option
      )),
  'runtime fixtures are constrained LOGIN identities with one exact membership');

-- A privileged migration session cannot become a runtime caller merely by
-- impersonating the otherwise allowed service role.
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate($sql$
  SELECT * FROM media.lookup_playback_orchestration_authority_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a7000000-0000-4000-8000-000000000061'
  )
$sql$,'42501','privileged SET ROLE cannot impersonate media gateway runtime');
RESET ROLE;

CREATE FUNCTION pg_temp.playback_dlq_redaction(value bytea)
RETURNS bytea LANGUAGE sql IMMUTABLE STRICT AS $function$
  SELECT pg_catalog.convert_to(pg_catalog.format(
    '{"schema_version":1,"redaction":"sha256_only","original_event_bytes":%s,"original_event_sha256":"%s"}',
    pg_catalog.octet_length(value),
    pg_catalog.encode(extensions.digest(value,'sha256'),'hex')
  ),'UTF8')
$function$;

CREATE TEMP TABLE m70_clock(t0 timestamptz NOT NULL,t1 timestamptz NOT NULL,
  t2 timestamptz NOT NULL,t3 timestamptz NOT NULL) ON COMMIT DROP;
INSERT INTO m70_clock SELECT statement_timestamp()-interval '4 minutes',
  statement_timestamp()-interval '3 minutes',
  statement_timestamp()-interval '2 minutes',
  statement_timestamp()-interval '1 minute';
GRANT SELECT ON m70_clock TO svc_control_api,svc_compliance,
  svc_media_gateway,svc_archive;

CREATE TEMP TABLE m70_dlq_redactions(
  operation_unknown bytea NOT NULL,operation_invalid bytea NOT NULL,
  orchestration_unknown bytea NOT NULL,orchestration_invalid bytea NOT NULL
) ON COMMIT DROP;
INSERT INTO m70_dlq_redactions SELECT
 pg_temp.playback_dlq_redaction(pg_catalog.convert_to(
   pg_catalog.jsonb_build_object('schema_version',2,'raw_token',
     pg_catalog.concat('smsmg_v1_p_',pg_catalog.repeat('a',24)))::text,'UTF8')),
 pg_temp.playback_dlq_redaction(pg_catalog.convert_to(
   pg_catalog.jsonb_build_object('schema_version',1,'raw_token',
     pg_catalog.concat('smsmg_v1_p_',pg_catalog.repeat('b',24)))::text,'UTF8')),
 pg_temp.playback_dlq_redaction(pg_catalog.convert_to(
   pg_catalog.jsonb_build_object('schema_version',2,'raw_token',
     pg_catalog.concat('smsmg_v1_p_',pg_catalog.repeat('c',24)))::text,'UTF8')),
 pg_temp.playback_dlq_redaction(pg_catalog.convert_to(
   pg_catalog.jsonb_build_object('schema_version',1,'raw_token',
     pg_catalog.concat('smsmg_v1_p_',pg_catalog.repeat('d',24)))::text,'UTF8'));
GRANT SELECT ON m70_dlq_redactions TO svc_control_api,svc_media_gateway;

CREATE TEMP TABLE m70_before ON COMMIT DROP AS SELECT
  (SELECT count(*) FROM media.sessions) AS sessions,
  (SELECT count(*) FROM media.session_lifecycle) AS lifecycle,
  (SELECT count(*) FROM media.cdr_records) AS cdrs,
  (SELECT count(*) FROM billing.ledger_transactions) AS ledger,
  (SELECT count(*) FROM billing.wallet_holds) AS holds,
  (SELECT count(*) FROM billing.provider_cdrs) AS provider_cdrs;

SELECT pg_temp.assert_true(
  (SELECT count(*)=7 AND bool_and(relation.relrowsecurity)
      AND bool_and(relation.relforcerowsecurity)
      AND bool_and(role.rolname='owner_media')
     FROM pg_class AS relation
     JOIN pg_namespace AS namespace ON namespace.oid=relation.relnamespace
     JOIN pg_roles AS role ON role.oid=relation.relowner
    WHERE namespace.nspname='media' AND relation.relname IN(
      'assets','asset_grants','asset_accesses','playback_actions',
      'playback_operations','playback_events',
      'playback_grant_key_versions')),
  'all seven 070 tables are owner_media FORCE RLS');

SELECT pg_temp.assert_true(
  NOT has_table_privilege('svc_control_api','media.assets','SELECT')
  AND NOT has_table_privilege('svc_media_gateway','media.asset_grants','INSERT')
  AND NOT has_table_privilege('svc_archive','media.playback_events','SELECT')
  AND NOT has_table_privilege('service_role','media.assets','UPDATE')
  AND has_function_privilege('svc_control_api',
    'objectstore.create_media_upload_v1(uuid,uuid,uuid,uuid,uuid,text,bigint,bytea)','EXECUTE')
  AND has_function_privilege('svc_control_api',
    'media.issue_sms_asset_grant_v1(uuid,text,bigint,uuid,uuid,bytea,text,integer,bytea,text,timestamptz,timestamptz)','EXECUTE')
  AND NOT has_function_privilege('svc_control_api',
    'media.issue_playback_asset_grant_v1(uuid,text,bigint,uuid,uuid,uuid,bytea,text,integer,bytea,text,timestamptz,timestamptz)','EXECUTE')
  AND NOT has_function_privilege('svc_media_gateway',
    'media.issue_playback_asset_grant_v1(uuid,text,bigint,uuid,uuid,uuid,bytea,text,integer,bytea,text,timestamptz,timestamptz)','EXECUTE')
  AND NOT has_function_privilege('svc_media_gateway',
    'messaging.valid_media_playback_dead_letter_redaction_v1(bytea)','EXECUTE')
  AND NOT has_table_privilege('svc_media_gateway',
    'media.playback_grant_key_versions','SELECT')
  AND NOT has_table_privilege('svc_control_api',
    'media.playback_grant_key_versions','UPDATE')
  AND NOT has_function_privilege('svc_media_gateway',
    'media.claim_playback_operation_with_jit_grant_v2(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text)','EXECUTE')
  AND NOT has_function_privilege('svc_control_api',
    'media.claim_playback_operation_with_jit_grant_v2(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text)','EXECUTE')
  AND has_function_privilege('svc_media_gateway',
    'media.pin_playback_grant_key_version_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid)','EXECUTE')
  AND has_function_privilege('svc_media_gateway',
    'media.resolve_playback_operation_v3(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid)','EXECUTE')
  AND has_function_privilege('svc_media_gateway',
    'media.claim_playback_operation_with_jit_grant_v3(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text)','EXECUTE')
  AND NOT has_function_privilege('svc_control_api',
    'media.claim_playback_operation_with_jit_grant_v3(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text)','EXECUTE')
  AND NOT has_function_privilege('svc_media_gateway',
    'media.rotate_playback_grant_key_v1(integer,integer)','EXECUTE')
  AND NOT has_function_privilege('svc_media_gateway',
    'media.retire_playback_grant_key_v1(integer)','EXECUTE')
  AND NOT has_function_privilege('svc_media_gateway',
    'media.playback_grant_key_dependencies_v1(uuid,text,integer)','EXECUTE')
  AND has_function_privilege('svc_media_gateway',
    'media.apply_playback_event_v1(uuid,text,bigint,uuid,uuid,uuid,bytea,jsonb,timestamptz)','EXECUTE')
  AND NOT has_function_privilege('authenticated',
    'media.lookup_media_asset_v1(uuid,uuid)','EXECUTE'),
  'direct tables stay private and RPC ACLs are purpose-separated');

SELECT pg_temp.assert_true(
  (SELECT procedure.prokind='f' AND procedure.proretset
      AND procedure.prorettype='record'::regtype
      AND procedure.provolatile='s' AND procedure.prosecdef
      AND role.rolname='owner_media'
      AND pg_get_function_result(procedure.oid)=
        'TABLE(playback_document jsonb, authorization_evidence_id uuid)'
      AND procedure.proconfig @>
        ARRAY['search_path=""','TimeZone=UTC']::text[]
      AND cardinality(procedure.proconfig)=2
     FROM pg_proc AS procedure
     JOIN pg_roles AS role ON role.oid=procedure.proowner
    WHERE procedure.oid=
      'media.lookup_playback_orchestration_authority_v1(uuid,uuid)'::regprocedure)
  AND has_function_privilege('svc_media_gateway',
    'media.lookup_playback_orchestration_authority_v1(uuid,uuid)','EXECUTE')
  AND NOT EXISTS(
    SELECT 1 FROM (VALUES ('anon'),('authenticated'),('service_role'),
      ('svc_control_api'),('svc_ingest'),('svc_compliance'),('svc_billing'),
      ('svc_routing'),('svc_scheduler'),('svc_dlr'),('svc_archive'),
      ('svc_audit_writer')) AS denied(role_name)
    WHERE has_function_privilege(denied.role_name,
      'media.lookup_playback_orchestration_authority_v1(uuid,uuid)','EXECUTE')),
  'playback orchestration authority lookup has an exact gateway-only contract');

SELECT pg_temp.assert_true(
  (SELECT procedure.prokind='f' AND procedure.proretset
      AND procedure.prorettype='record'::regtype
      AND procedure.provolatile='v' AND procedure.prosecdef
      AND role.rolname='owner_media'
      AND procedure.proconfig @>
        ARRAY['search_path=""','TimeZone=UTC']::text[]
      AND pg_get_function_arguments(procedure.oid) NOT LIKE '%timestamp%'
     FROM pg_proc AS procedure
     JOIN pg_roles AS role ON role.oid=procedure.proowner
    WHERE procedure.oid=
      'media.claim_playback_operation_with_jit_grant_v3(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text)'::regprocedure)
  AND has_function_privilege('svc_media_gateway',
    'media.claim_playback_operation_with_jit_grant_v3(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text)','EXECUTE')
  AND NOT EXISTS(
    SELECT 1 FROM (VALUES ('anon'),('authenticated'),('service_role'),
      ('svc_control_api'),('svc_ingest'),('svc_compliance'),('svc_billing'),
      ('svc_routing'),('svc_scheduler'),('svc_dlr'),('svc_archive'),
      ('svc_audit_writer')) AS denied(role_name)
    WHERE has_function_privilege(denied.role_name,
      'media.claim_playback_operation_with_jit_grant_v3(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text)','EXECUTE')),
  'two-phase JIT claim has no caller timestamp and is gateway-only');

-- Version metadata carries no secret. Provisioning is deliberately an
-- owner-only maintenance boundary until a later migration supplies durable
-- exact-version worker/KMS readiness attestation.
RESET ROLE;
SELECT set_config('app.tenant_id','',true);
SET LOCAL ROLE owner_media;
SELECT * FROM media.rotate_playback_grant_key_v1(NULL::integer,4)
  \gset key_bootstrap_
RESET ROLE;
SELECT set_config(
  'app.tenant_id','40000000-0000-4000-8000-00000000000a',true
);
SELECT pg_temp.assert_true(
  :'key_bootstrap_decision'='activated'
  AND :'key_bootstrap_active_hmac_key_version'::integer=4
  AND (SELECT state='active' AND purpose='xms_playback_fetch'
         FROM media.playback_grant_key_versions
        WHERE deployment_id='30000000-0000-4000-8000-000000000001'
          AND hmac_key_version=4),
  'owner maintenance provisions one metadata-only active key version');
SET SESSION AUTHORIZATION sms_test_m70_control_login;
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate($sql$
  UPDATE media.playback_grant_key_versions SET state='retired'
   WHERE deployment_id='30000000-0000-4000-8000-000000000001'
     AND purpose='xms_playback_fetch' AND hmac_key_version=4
$sql$,'42501','runtime cannot mutate the key registry directly');
SELECT pg_temp.assert_sqlstate($sql$
  SELECT * FROM media.rotate_playback_grant_key_v1(4,9)
$sql$,'42501','runtime cannot invoke owner-only key rotation');
RESET ROLE;
RESET SESSION AUTHORIZATION;

-- Playback operation DLQ is deliberately separate from the generic 064 media
-- action boundary: it accepts one consumer/event pair and two parse failures.
SELECT pg_temp.assert_true(
  (SELECT procedure.prokind='f' AND NOT procedure.proretset
      AND procedure.prorettype='text'::regtype AND procedure.provolatile='v'
      AND procedure.prosecdef AND role.rolname='owner_messaging'
      AND procedure.proconfig IS NOT DISTINCT FROM ARRAY['search_path=""']::text[]
     FROM pg_proc AS procedure
     JOIN pg_roles AS role ON role.oid=procedure.proowner
    WHERE procedure.oid=
      'messaging.store_media_playback_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)'::regprocedure)
  AND has_function_privilege('svc_media_gateway',
    'messaging.store_media_playback_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)','EXECUTE')
  AND NOT EXISTS(
    SELECT 1 FROM (VALUES ('anon'),('authenticated'),('service_role'),
      ('svc_control_api'),('svc_ingest'),('svc_compliance'),('svc_billing'),
      ('svc_routing'),('svc_scheduler'),('svc_dlr'),('svc_archive'),
      ('svc_audit_writer')) AS denied(role_name)
    WHERE has_function_privilege(denied.role_name,
      'messaging.store_media_playback_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)','EXECUTE'))
  AND NOT has_table_privilege('svc_media_gateway','messaging.dead_letters','SELECT')
  AND NOT has_table_privilege('svc_media_gateway','messaging.dead_letters','INSERT'),
  'playback DLQ is an exact owner_messaging definer executable only by media gateway');

SELECT pg_temp.assert_true(
  (SELECT procedure.prokind='f' AND NOT procedure.proretset
      AND procedure.prorettype='text'::regtype AND procedure.provolatile='v'
      AND procedure.prosecdef AND role.rolname='owner_messaging'
      AND procedure.proconfig IS NOT DISTINCT FROM ARRAY['search_path=""']::text[]
     FROM pg_proc AS procedure
     JOIN pg_roles AS role ON role.oid=procedure.proowner
    WHERE procedure.oid=
      'messaging.store_media_playback_orchestration_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)'::regprocedure)
  AND has_function_privilege('svc_media_gateway',
    'messaging.store_media_playback_orchestration_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)','EXECUTE')
  AND NOT EXISTS(
    SELECT 1 FROM (VALUES ('anon'),('authenticated'),('service_role'),
      ('svc_control_api'),('svc_ingest'),('svc_compliance'),('svc_billing'),
      ('svc_routing'),('svc_scheduler'),('svc_dlr'),('svc_archive'),
      ('svc_audit_writer')) AS denied(role_name)
    WHERE has_function_privilege(denied.role_name,
      'messaging.store_media_playback_orchestration_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)','EXECUTE')),
  'playback-request orchestration DLQ has an isolated gateway-only definer');

SET SESSION AUTHORIZATION sms_test_m70_control_login;
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate($sql$SELECT messaging.store_media_playback_dead_letter_v1(
 '40000000-0000-4000-8000-00000000000a','a7000000-0000-4000-8000-000000000080',
 'media-gateway.playback.v1','a7000000-0000-4000-8000-000000000081',
 'media.playback_operation_requested',2,'UNKNOWN_SCHEMA_MAJOR',
 (SELECT operation_unknown FROM m70_dlq_redactions),statement_timestamp())$sql$,
 '42501','non-gateway runtime cannot store playback dead letters');
SELECT pg_temp.assert_sqlstate($sql$SELECT messaging.store_media_playback_orchestration_dead_letter_v1(
 '40000000-0000-4000-8000-00000000000a','a7000000-0000-4000-8000-000000000084',
 'media-gateway.playback-orchestration.v1','a7000000-0000-4000-8000-000000000085',
 'media.playback_requested',2,'UNKNOWN_SCHEMA_MAJOR',
 (SELECT orchestration_unknown FROM m70_dlq_redactions),statement_timestamp())$sql$,
 '42501','non-gateway runtime cannot store playback-request dead letters');
RESET ROLE;
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION sms_test_m70_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate($sql$SELECT messaging.store_media_playback_dead_letter_v1(
 '40000000-0000-4000-8000-00000000000a','a7060000-0000-4000-8000-000000000080',
 'media-gateway.playback.v1','a7060000-0000-4000-8000-000000000081',
 'media.playback_operation_requested',2,'UNKNOWN_SCHEMA_MAJOR',
 convert_to('{"raw_token":"smsmg_v1_p_must_never_reach_playback_dlq"}','UTF8'),
 statement_timestamp())$sql$,
 '22023','playback DLQ rejects a raw capability-bearing broker event');
SELECT pg_temp.assert_sqlstate($sql$SELECT messaging.store_media_playback_orchestration_dead_letter_v1(
 '40000000-0000-4000-8000-00000000000a','a7060000-0000-4000-8000-000000000084',
 'media-gateway.playback-orchestration.v1','a7060000-0000-4000-8000-000000000085',
 'media.playback_requested',2,'UNKNOWN_SCHEMA_MAJOR',
 convert_to('{"raw_token":"smsmg_v1_p_must_never_reach_orchestration_dlq"}','UTF8'),
 statement_timestamp())$sql$,
 '22023','playback orchestration DLQ rejects a raw capability-bearing event');
SELECT pg_temp.assert_sqlstate($sql$SELECT messaging.store_media_playback_dead_letter_v1(
 '40000000-0000-4000-8000-00000000000a','a7000000-0000-4000-8000-000000000080',
 'media-gateway.action.v1','a7000000-0000-4000-8000-000000000081',
 'media.playback_operation_requested',2,'UNKNOWN_SCHEMA_MAJOR',
 (SELECT operation_unknown FROM m70_dlq_redactions),statement_timestamp())$sql$,
 '22023','playback DLQ rejects the generic media action consumer');
SELECT pg_temp.assert_sqlstate($sql$SELECT messaging.store_media_playback_dead_letter_v1(
 '40000000-0000-4000-8000-00000000000a','a7000000-0000-4000-8000-000000000080',
 'media-gateway.playback.v1','a7000000-0000-4000-8000-000000000081',
 'media.action_requested',2,'UNKNOWN_SCHEMA_MAJOR',
 (SELECT operation_unknown FROM m70_dlq_redactions),statement_timestamp())$sql$,
 '22023','playback DLQ rejects a non-playback event type');
SELECT pg_temp.assert_sqlstate($sql$SELECT messaging.store_media_playback_dead_letter_v1(
 '40000000-0000-4000-8000-00000000000a','a7000000-0000-4000-8000-000000000080',
 'media-gateway.playback.v1','a7000000-0000-4000-8000-000000000081',
 'media.playback_operation_requested',1,'TRANSIENT_PROVIDER_ERROR',
 (SELECT operation_invalid FROM m70_dlq_redactions),statement_timestamp())$sql$,
 '22023','playback DLQ accepts only schema-validation failure classes');

SELECT pg_temp.assert_true(messaging.store_media_playback_dead_letter_v1(
 '40000000-0000-4000-8000-00000000000a','a7000000-0000-4000-8000-000000000080',
 'media-gateway.playback.v1','a7000000-0000-4000-8000-000000000081',
 'media.playback_operation_requested',2,'UNKNOWN_SCHEMA_MAJOR',
 (SELECT operation_unknown FROM m70_dlq_redactions),statement_timestamp())='new',
 'unknown playback schema major is stored once');
SELECT pg_temp.assert_true(messaging.store_media_playback_dead_letter_v1(
 '40000000-0000-4000-8000-00000000000a','a7000000-0000-4000-8000-000000000080',
 'media-gateway.playback.v1','a7000000-0000-4000-8000-000000000081',
 'media.playback_operation_requested',2,'UNKNOWN_SCHEMA_MAJOR',
 (SELECT operation_unknown FROM m70_dlq_redactions),statement_timestamp()+interval '1 second')='replay',
 'exact playback dead letter is immutable replay');
SELECT pg_temp.assert_true(messaging.store_media_playback_dead_letter_v1(
 '40000000-0000-4000-8000-00000000000a','a7000000-0000-4000-8000-000000000082',
 'media-gateway.playback.v1','a7000000-0000-4000-8000-000000000083',
 'media.playback_operation_requested',1,'INVALID_V1',
 (SELECT operation_invalid FROM m70_dlq_redactions),statement_timestamp())='new',
 'invalid playback v1 is the second admitted DLQ decision');

SELECT pg_temp.assert_sqlstate($sql$SELECT messaging.store_media_playback_orchestration_dead_letter_v1(
 '40000000-0000-4000-8000-00000000000a','a7000000-0000-4000-8000-000000000084',
 'media-gateway.playback.v1','a7000000-0000-4000-8000-000000000085',
 'media.playback_requested',2,'UNKNOWN_SCHEMA_MAJOR',
 (SELECT orchestration_unknown FROM m70_dlq_redactions),statement_timestamp())$sql$,
 '22023','orchestration DLQ rejects the playback-operation consumer');
SELECT pg_temp.assert_sqlstate($sql$SELECT messaging.store_media_playback_orchestration_dead_letter_v1(
 '40000000-0000-4000-8000-00000000000a','a7000000-0000-4000-8000-000000000084',
 'media-gateway.playback-orchestration.v1','a7000000-0000-4000-8000-000000000085',
 'media.playback_operation_requested',2,'UNKNOWN_SCHEMA_MAJOR',
 (SELECT orchestration_unknown FROM m70_dlq_redactions),statement_timestamp())$sql$,
 '22023','orchestration DLQ rejects the playback-operation event');
SELECT pg_temp.assert_true(
 messaging.store_media_playback_orchestration_dead_letter_v1(
 '40000000-0000-4000-8000-00000000000a','a7000000-0000-4000-8000-000000000084',
 'media-gateway.playback-orchestration.v1','a7000000-0000-4000-8000-000000000085',
 'media.playback_requested',2,'UNKNOWN_SCHEMA_MAJOR',
 (SELECT orchestration_unknown FROM m70_dlq_redactions),statement_timestamp())='new',
 'unknown playback-request schema major is stored once');
SELECT pg_temp.assert_true(
 messaging.store_media_playback_orchestration_dead_letter_v1(
 '40000000-0000-4000-8000-00000000000a','a7000000-0000-4000-8000-000000000084',
 'media-gateway.playback-orchestration.v1','a7000000-0000-4000-8000-000000000085',
 'media.playback_requested',2,'UNKNOWN_SCHEMA_MAJOR',
 (SELECT orchestration_unknown FROM m70_dlq_redactions),statement_timestamp()+interval '1 second')='replay',
 'exact playback-request dead letter is immutable replay');
SELECT pg_temp.assert_sqlstate($sql$SELECT messaging.store_media_playback_orchestration_dead_letter_v1(
 '40000000-0000-4000-8000-00000000000a','a7000000-0000-4000-8000-000000000080',
 'media-gateway.playback-orchestration.v1','a7000000-0000-4000-8000-000000000087',
 'media.playback_requested',1,'INVALID_V1',
 (SELECT orchestration_invalid FROM m70_dlq_redactions),statement_timestamp())$sql$,
 '23514','a playback-operation DLQ UUID cannot cross into orchestration');
SELECT pg_temp.assert_sqlstate($sql$SELECT count(*) FROM messaging.dead_letters$sql$,
 '42501','media gateway has no direct playback dead-letter read authority');
RESET ROLE;
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
  (SELECT count(*)=1 AND min(consumer)='media-gateway.playback.v1'
      AND min(event_type)='media.playback_operation_requested'
      AND min(failure_class)='UNKNOWN_SCHEMA_MAJOR'
      AND bool_and(
        original_event=(SELECT operation_unknown FROM m70_dlq_redactions)
      )
      AND bool_and(pg_catalog.strpos(
        pg_catalog.convert_from(original_event,'UTF8'),'smsmg_v1_p_'
      )=0)
     FROM messaging.dead_letters
    WHERE id='a7000000-0000-4000-8000-000000000080'),
  'playback DLQ stores only exact identities plus a capability-free digest/size summary');

SELECT pg_temp.assert_true(
  (SELECT count(*)=1
      AND min(consumer)='media-gateway.playback-orchestration.v1'
      AND min(event_type)='media.playback_requested'
      AND min(failure_class)='UNKNOWN_SCHEMA_MAJOR'
      AND min(first_failed_at)=min(last_failed_at)
      AND bool_and(
        original_event=(SELECT orchestration_unknown FROM m70_dlq_redactions)
      )
      AND bool_and(pg_catalog.strpos(
        pg_catalog.convert_from(original_event,'UTF8'),'smsmg_v1_p_'
      )=0)
     FROM messaging.dead_letters
    WHERE id='a7000000-0000-4000-8000-000000000084'),
  'orchestration DLQ stores exact immutable identities plus a capability-free summary');

SELECT pg_temp.assert_true(
  EXISTS(SELECT 1 FROM pg_constraint
    WHERE conrelid='objectstore.objects'::regclass
      AND conname='objects_bucket_allowlist'
      AND pg_get_constraintdef(oid) LIKE '%media-assets%'),
  'media-assets bucket is admitted additively');

SELECT pg_temp.assert_true(
  NOT EXISTS(SELECT 1 FROM information_schema.columns
   WHERE table_schema='media' AND table_name IN(
     'assets','asset_grants','asset_accesses','playback_actions',
     'playback_operations','playback_events')
   AND column_name~'(raw|token|secret_value|url|object_key|credential|sdp|rtp|vendor_payload|charge|billing|duration)'),
  '070 tables expose no raw bearer, URL, storage, RTP, vendor or finance columns');

-- Media upload wrappers accept only the reviewed MIME/size/hash tuple.
SET SESSION AUTHORIZATION sms_test_m70_control_login;
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM objectstore.create_media_upload_v1(
 '30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000b',
 '95000000-0000-4000-8000-00000000000a','a7000000-0000-4000-8000-000000000001',
 'a7000000-0000-4000-8000-000000000010','audio/wav',32,decode(repeat('10',32),'hex'))$sql$,
 '22023','cross-tenant media upload is rejected');
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM objectstore.create_media_upload_v1(
 '30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
 '95000000-0000-4000-8000-00000000000a','a7000000-0000-4000-8000-000000000001',
 'a7000000-0000-4000-8000-000000000010','application/octet-stream',32,decode(repeat('10',32),'hex'))$sql$,
 '22023','unreviewed media MIME is rejected');

SELECT * FROM objectstore.create_media_upload_v1(
 '30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
 '95000000-0000-4000-8000-00000000000a','a7000000-0000-4000-8000-000000000001',
 'a7000000-0000-4000-8000-000000000010','audio/wav',32,decode(repeat('10',32),'hex'));
SELECT * FROM objectstore.complete_media_upload_v1(
 '30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
 '95000000-0000-4000-8000-00000000000a','a7000000-0000-4000-8000-000000000001',
 'a7000000-0000-4000-8000-000000000010','audio/wav',32,decode(repeat('10',32),'hex'));
RESET ROLE;
RESET SESSION AUTHORIZATION;

SELECT set_config('app.tenant_id','',true);
SET LOCAL ROLE svc_compliance;
SELECT * FROM objectstore.claim_scan('media-070-audio',30,5) \gset scan_audio_
RESET ROLE;
SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true);
SET LOCAL ROLE svc_compliance;
SELECT pg_temp.assert_true(objectstore.complete_scan(
 :'scan_audio_tenant_id'::uuid,:'scan_audio_object_id'::uuid,'media-070-audio',
 :'scan_audio_lease_token'::uuid,'clean','clamav','1.0','2026-08-29','clean',false,1,5),
 'audio object receives current clean scan evidence');
RESET ROLE;

SET LOCAL session_replication_role=replica;
UPDATE objectstore.objects SET retention_until=statement_timestamp()+interval '1 day'
 WHERE id='a7000000-0000-4000-8000-000000000010';
SET LOCAL session_replication_role=origin;

-- Add video and audio_video clean objects as trusted scanner fixtures. The
-- production upload path was exercised above; replica mode is only test setup.
SET LOCAL session_replication_role=replica;
INSERT INTO objectstore.objects(id,deployment_id,tenant_id,bucket,category,
 declared_mime,detected_mime,byte_size,content_sha256,state,
 scan_status,created_by,retention_until,legal_hold)
VALUES
 ('a7000000-0000-4000-8000-000000000020','30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a','media-assets','media_asset','video/webm','video/webm',64,decode(repeat('20',32),'hex'),'available','clean','95000000-0000-4000-8000-00000000000a',statement_timestamp()+interval '1 day',false),
 ('a7000000-0000-4000-8000-000000000030','30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a','media-assets','media_asset','video/mp4','video/mp4',96,decode(repeat('30',32),'hex'),'available','clean','95000000-0000-4000-8000-00000000000a',statement_timestamp()+interval '1 day',true);
INSERT INTO objectstore.scan_results(id,deployment_id,tenant_id,object_id,
 engine,engine_version,signature_version,result,result_code,scanned_at)
VALUES
 ('a7000000-0000-4000-8000-000000000021','30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a','a7000000-0000-4000-8000-000000000020','clamav','1.0','2026-08-29','clean','clean',(SELECT t0 FROM m70_clock)),
 ('a7000000-0000-4000-8000-000000000031','30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a','a7000000-0000-4000-8000-000000000030','clamav','1.0','2026-08-29','clean','clean',(SELECT t0 FROM m70_clock));
SET LOCAL session_replication_role=origin;

SELECT id AS audio_scan_id FROM objectstore.scan_results
 WHERE object_id='a7000000-0000-4000-8000-000000000010' \gset

SET SESSION AUTHORIZATION sms_test_m70_control_login;
SET LOCAL ROLE svc_control_api;
SELECT decision AS audio_decision FROM media.register_media_asset_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000011','a7000000-0000-4000-8000-000000000010',
 :'audio_scan_id'::uuid,'audio','a7000000-0000-4000-8000-000000000012',(SELECT t1 FROM m70_clock)) \gset
SELECT decision AS video_decision FROM media.register_media_asset_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000022','a7000000-0000-4000-8000-000000000020',
 'a7000000-0000-4000-8000-000000000021','video','a7000000-0000-4000-8000-000000000023',(SELECT t1 FROM m70_clock)) \gset
SELECT decision AS av_decision FROM media.register_media_asset_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000032','a7000000-0000-4000-8000-000000000030',
 'a7000000-0000-4000-8000-000000000031','audio_video','a7000000-0000-4000-8000-000000000033',(SELECT t1 FROM m70_clock)) \gset
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(:'audio_decision'='registered'
 AND :'video_decision'='registered' AND :'av_decision'='registered',
 'audio, video and audio_video assets register from current clean evidence');

SET SESSION AUTHORIZATION sms_test_m70_control_login;
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true(
 (SELECT asset_document->>'media_kind'='audio_video'
    AND (asset_document->>'legal_hold_snapshot')::boolean
    AND asset_document ? 'object_id'
    AND NOT (asset_document ?| ARRAY['object_key','url','credential','raw_media','sdp','rtp'])
  FROM media.lookup_media_asset_v1(
   '40000000-0000-4000-8000-00000000000a','a7000000-0000-4000-8000-000000000032')),
 'asset lookup is bounded metadata and legal hold is only a snapshot');
RESET ROLE;
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_sqlstate($sql$INSERT INTO media.assets(
 deployment_id,tenant_id,id,object_id,clean_scan_result_id,media_kind,
 detected_mime,byte_size,content_sha256,policy_snapshot_id,registered_by,
 registration_request_id,origin_site_id,origin_deployment_epoch,
 legal_hold_snapshot,state,registered_at,registration_outbox_payload_sha256)
 SELECT deployment_id,tenant_id,'a7000000-0000-4000-8000-000000000099',object_id,
 clean_scan_result_id,media_kind,detected_mime,byte_size,content_sha256,
 policy_snapshot_id,registered_by,registration_request_id,origin_site_id,
 origin_deployment_epoch,legal_hold_snapshot,state,registered_at,
 registration_outbox_payload_sha256 FROM media.assets
 WHERE id='a7000000-0000-4000-8000-000000000011'$sql$,
 '42501','runtime direct DML cannot forge an asset');

-- SMS grant: digest/version only, single use, exact replay and purpose ACL.
SELECT set_config('app.request_id','a7000000-0000-4000-8000-000000000040',true);
SET SESSION AUTHORIZATION sms_test_m70_control_login;
SET LOCAL ROLE svc_control_api;
SELECT * FROM media.issue_sms_asset_grant_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000041','a7000000-0000-4000-8000-000000000011',
 decode(repeat('41',32),'hex'),'v1',3,decode(repeat('42',32),'hex'),
 'idem_sms_asset_grant_070_a',(SELECT t3+interval '10 minutes' FROM m70_clock),(SELECT t3 FROM m70_clock)) \gset sms_
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(:'sms_decision'='issued'
 AND NOT (:'sms_grant_document'::jsonb ?| ARRAY['secret','token','secret_digest_sha256','url'])
 AND (SELECT encode(secret_digest_sha256,'hex')=repeat('41',32)
      AND purpose='sms_download' AND max_accesses=1
      FROM media.asset_grants WHERE id='a7000000-0000-4000-8000-000000000041'),
 'only digest and format/key versions persist; bearer material is never returned');

SELECT set_config('app.request_id','a7000000-0000-4000-8000-000000000043',true);
SET SESSION AUTHORIZATION sms_test_m70_control_login;
SET LOCAL ROLE svc_control_api;
SELECT * FROM media.redeem_media_asset_grant_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000041','a7000000-0000-4000-8000-000000000044',
 decode(repeat('41',32),'hex'),'v1',3,decode(repeat('43',32),'hex'),
 (SELECT t3+interval '1 minute' FROM m70_clock)) \gset sms_access_
SELECT pg_temp.assert_true(:'sms_access_decision'='redeemed',
 'valid SMS grant redeems exactly once');
SELECT pg_temp.assert_true((SELECT decision='same_request_replay'
 FROM media.redeem_media_asset_grant_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000041','a7000000-0000-4000-8000-000000000044',
 decode(repeat('41',32),'hex'),'v1',3,decode(repeat('43',32),'hex'),
 (SELECT t3+interval '1 minute' FROM m70_clock))),
 'same access identity and request replay exactly');
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM media.redeem_media_asset_grant_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000041','a7000000-0000-4000-8000-000000000045',
 decode(repeat('41',32),'hex'),'v1',3,decode(repeat('45',32),'hex'),statement_timestamp())$sql$,
 '42501','single-use grant rejects a second access identity');
RESET ROLE;
RESET SESSION AUTHORIZATION;

-- Legal hold does not authorize access, but a separately valid grant remains
-- usable; the same hold blocks retirement.
SELECT set_config('app.request_id','a7000000-0000-4000-8000-000000000046',true);
SET SESSION AUTHORIZATION sms_test_m70_control_login;
SET LOCAL ROLE svc_control_api;
SELECT * FROM media.issue_sms_asset_grant_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000047','a7000000-0000-4000-8000-000000000032',
 decode(repeat('47',32),'hex'),'v1',3,decode(repeat('48',32),'hex'),
 'idem_sms_legal_hold_070_a',(SELECT t3+interval '10 minutes' FROM m70_clock),(SELECT t3 FROM m70_clock));
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT set_config('app.request_id','a7000000-0000-4000-8000-000000000049',true);
SET SESSION AUTHORIZATION sms_test_m70_control_login;
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_true((SELECT decision='redeemed'
 FROM media.redeem_media_asset_grant_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000047','a7000000-0000-4000-8000-000000000050',
 decode(repeat('47',32),'hex'),'v1',3,decode(repeat('50',32),'hex'),statement_timestamp())),
 'legal hold is not access authority and does not invalidate a valid grant');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT set_config('app.request_id','a7000000-0000-4000-8000-000000000051',true);
SET SESSION AUTHORIZATION sms_test_m70_archive_login;
SET LOCAL ROLE svc_archive;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM media.retire_media_asset_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000032','a7000000-0000-4000-8000-000000000052',
 decode(repeat('52',32),'hex'),'retention_expired',statement_timestamp())$sql$,
 '55000','legal hold blocks asset retirement');
RESET ROLE;
RESET SESSION AUTHORIZATION;

-- Revocation and wall-clock expiry independently remove access authority.
SELECT set_config('app.request_id','a7000000-0000-4000-8000-000000000053',true);
SET SESSION AUTHORIZATION sms_test_m70_control_login;
SET LOCAL ROLE svc_control_api;
SELECT * FROM media.issue_sms_asset_grant_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000054','a7000000-0000-4000-8000-000000000022',
 decode(repeat('54',32),'hex'),'v1',3,decode(repeat('55',32),'hex'),
 'idem_sms_revoke_grant_070_a',(SELECT t3+interval '10 minutes' FROM m70_clock),(SELECT t3 FROM m70_clock));
SELECT * FROM media.revoke_media_asset_grant_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000054','a7000000-0000-4000-8000-000000000055',
 decode(repeat('56',32),'hex'),'operator_revoked',statement_timestamp());
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM media.redeem_media_asset_grant_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000054','a7000000-0000-4000-8000-000000000056',
 decode(repeat('54',32),'hex'),'v1',3,decode(repeat('57',32),'hex'),statement_timestamp())$sql$,
 '42501','revoked grant cannot be redeemed');

SELECT set_config('app.request_id','a7000000-0000-4000-8000-000000000057',true);
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM media.issue_sms_asset_grant_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000058','a7000000-0000-4000-8000-000000000022',
 decode(repeat('58',32),'hex'),'v1',3,decode(repeat('59',32),'hex'),
 'idem_sms_expired_grant_070_a',(SELECT t0+interval '1 minute' FROM m70_clock),(SELECT t0 FROM m70_clock))$sql$,
 '23514','database wall clock rejects an already-expired grant at issuance');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(
 NOT EXISTS(SELECT 1 FROM media.asset_grants
   WHERE id='a7000000-0000-4000-8000-000000000058')
 AND NOT EXISTS(SELECT 1 FROM messaging.outbox
   WHERE id='a7000000-0000-4000-8000-000000000058'),
 'rejected expired issuance leaves no grant or outbox');

SELECT set_config('app.request_id','a7040000-0000-4000-8000-000000000057',true);
SET SESSION AUTHORIZATION sms_test_m70_control_login;
SET LOCAL ROLE svc_control_api;
SELECT * FROM media.issue_sms_asset_grant_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7040000-0000-4000-8000-000000000058','a7000000-0000-4000-8000-000000000022',
 decode(repeat('5c',32),'hex'),'v1',3,decode(repeat('5d',32),'hex'),
 'idem_sms_backdate_grant_070_a',statement_timestamp()+interval '10 minutes',statement_timestamp());
RESET ROLE;
RESET SESSION AUTHORIZATION;
SET LOCAL session_replication_role=replica;
UPDATE media.asset_grants
 SET issued_at=statement_timestamp()-interval '2 minutes',
     expires_at=statement_timestamp()-interval '1 minute'
 WHERE id='a7040000-0000-4000-8000-000000000058';
SET LOCAL session_replication_role=origin;
SELECT set_config(
 'app.test_expired_grant_expires_at',
 (SELECT expires_at::text FROM media.asset_grants
   WHERE id='a7040000-0000-4000-8000-000000000058'),true);
SELECT set_config('app.request_id','a7040000-0000-4000-8000-000000000059',true);
SET SESSION AUTHORIZATION sms_test_m70_control_login;
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM media.redeem_media_asset_grant_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7040000-0000-4000-8000-000000000058','a7040000-0000-4000-8000-000000000059',
 decode(repeat('5c',32),'hex'),'v1',3,decode(repeat('5e',32),'hex'),
 current_setting('app.test_expired_grant_expires_at')::timestamptz-interval '1 microsecond')$sql$,
 '42501','database wall clock rejects expiry bypass by backdated access metadata');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(
 NOT EXISTS(SELECT 1 FROM media.asset_accesses
   WHERE id='a7040000-0000-4000-8000-000000000059')
 AND NOT EXISTS(SELECT 1 FROM messaging.outbox
   WHERE id='a7040000-0000-4000-8000-000000000059'),
 'backdated expired redemption leaves no access or outbox');

-- The canonical UUID namespace rejects cross-kind swaps atomically.
SELECT set_config('app.request_id','a7000000-0000-4000-8000-00000000005a',true);
SET SESSION AUTHORIZATION sms_test_m70_control_login;
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM media.issue_sms_asset_grant_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000022','a7000000-0000-4000-8000-000000000022',
 decode(repeat('5a',32),'hex'),'v1',3,decode(repeat('5b',32),'hex'),
 'idem_sms_uuid_swap_070_a',statement_timestamp()+interval '10 minutes',statement_timestamp())$sql$,
 '23514','asset UUID cannot be reused as a grant UUID');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(NOT EXISTS(SELECT 1 FROM media.asset_grants
 WHERE id='a7000000-0000-4000-8000-000000000022'),
 'cross-kind UUID collision rolls back the candidate grant');

-- A clean result ceases to be authority as soon as newer scan evidence exists.
SET LOCAL session_replication_role=replica;
INSERT INTO objectstore.scan_results(id,deployment_id,tenant_id,object_id,
 engine,engine_version,signature_version,result,result_code,scanned_at)
VALUES('a7000000-0000-4000-8000-00000000005c',
 '30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
 'a7000000-0000-4000-8000-000000000020','clamav','1.0','2026-08-29',
 'error','scan_error',statement_timestamp());
SET LOCAL session_replication_role=origin;
SELECT set_config('app.request_id','a7000000-0000-4000-8000-00000000005d',true);
SET SESSION AUTHORIZATION sms_test_m70_control_login;
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM media.issue_sms_asset_grant_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-00000000005e','a7000000-0000-4000-8000-000000000022',
 decode(repeat('5e',32),'hex'),'v1',3,decode(repeat('5f',32),'hex'),
 'idem_sms_stale_scan_070_a',statement_timestamp()+interval '10 minutes',statement_timestamp())$sql$,
 '23514','superseded clean scan evidence cannot issue a grant');
RESET ROLE;
RESET SESSION AUTHORIZATION;

-- Playback action is fenced to the authoritative active audio session.
SELECT set_config('app.request_id','a7000000-0000-4000-8000-000000000060',true);
SET SESSION AUTHORIZATION sms_test_m70_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate(format($sql$SELECT * FROM media.accept_playback_action_v1(
 '40000000-0000-4000-8000-00000000000a','site-wrong',7,
 'a7000000-0000-4000-8000-000000000061','a6680000-0000-4000-8000-000000000012',
 'a6680000-0000-4000-8000-000000000013','a7000000-0000-4000-8000-000000000011',
 'a7000000-0000-4000-8000-000000000062','idem_playback_action_070_a',decode(repeat('60',32),'hex'),%L::jsonb,%L::timestamptz)$sql$,
 jsonb_build_object('schema_version',1,'playback_action_id','a7000000-0000-4000-8000-000000000061','source_session_action_id','a6680000-0000-4000-8000-000000000012','session_id','a6680000-0000-4000-8000-000000000013','asset_id','a7000000-0000-4000-8000-000000000011','media_kind','audio','policy_snapshot_id','a7000000-0000-4000-8000-000000000012','authorization_evidence_id','a7000000-0000-4000-8000-000000000063')::text,
 (SELECT t3::text FROM m70_clock)),'23514','playback action rejects a stale site fence');

SELECT * FROM media.accept_playback_action_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000061','a6680000-0000-4000-8000-000000000012',
 'a6680000-0000-4000-8000-000000000013','a7000000-0000-4000-8000-000000000011',
 'a7000000-0000-4000-8000-000000000062','idem_playback_action_070_a',decode(repeat('60',32),'hex'),
 jsonb_build_object('schema_version',1,'playback_action_id','a7000000-0000-4000-8000-000000000061','source_session_action_id','a6680000-0000-4000-8000-000000000012','session_id','a6680000-0000-4000-8000-000000000013','asset_id','a7000000-0000-4000-8000-000000000011','media_kind','audio','policy_snapshot_id','a7000000-0000-4000-8000-000000000012','authorization_evidence_id','a7000000-0000-4000-8000-000000000063'),
 (SELECT t3 FROM m70_clock)) \gset action_
SELECT pg_temp.assert_true(:'action_decision'='accepted',
 'authority-bound audio playback action is accepted');

SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM media.issue_playback_asset_grant_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7050000-0000-4000-8000-000000000064','a7000000-0000-4000-8000-000000000011',
 'a7000000-0000-4000-8000-000000000061',decode(repeat('64',32),'hex'),'v1',4,
 decode(repeat('65',32),'hex'),'idem_standalone_playback_accepted_070_a',
 statement_timestamp()+interval '10 minutes',statement_timestamp())$sql$,
 '42501','gateway cannot mint a standalone playback grant for an accepted action');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(
 NOT EXISTS(SELECT 1 FROM media.asset_grants
   WHERE id='a7050000-0000-4000-8000-000000000064')
 AND NOT EXISTS(SELECT 1 FROM messaging.outbox
   WHERE id='a7050000-0000-4000-8000-000000000064'),
 'accepted-action standalone mint attempt leaves no grant or outbox');
SET SESSION AUTHORIZATION sms_test_m70_gateway_login;

SELECT * FROM media.lookup_playback_orchestration_authority_v1(
 '40000000-0000-4000-8000-00000000000a',
 'a7000000-0000-4000-8000-000000000061') \gset authority_
SELECT pg_temp.assert_true(
 :'authority_authorization_evidence_id'=
   'a7000000-0000-4000-8000-000000000063'
 AND :'authority_playback_document'::jsonb=
   :'action_playback_document'::jsonb
 AND octet_length(convert_to(:'authority_playback_document','UTF8'))<=16384
 AND (SELECT array_agg(key ORDER BY key)=ARRAY[
   'accepted_at','asset_id','canonical_error','deployment_epoch','deployment_id',
   'last_event_id','last_operation_id','media_kind','playback_action_id',
   'policy_snapshot_id','profile_id','provider_id','reconciliation_required',
   'request_event_id','schema_version','session_id','site_id',
   'source_session_action_id','state','tenant_id','updated_at','version']
   FROM jsonb_object_keys(
     :'authority_playback_document'::jsonb
   ) AS keys(key))
 AND NOT (:'authority_playback_document'::jsonb ?| ARRAY[
   'authorization_evidence_id','action_document','object_key','url',
   'credential','token','raw_media','sdp','rtp','vendor_payload']),
 'authority lookup returns only exact canonical action and durable evidence');

SELECT pg_temp.assert_true(
 (SELECT count(*)=0
    FROM media.lookup_playback_orchestration_authority_v1(
      '40000000-0000-4000-8000-00000000000a',
      'a7000000-0000-4000-8000-000000000099')),
 'unknown playback authority returns no fabricated row');
SELECT pg_temp.assert_sqlstate($sql$SELECT *
 FROM media.lookup_playback_orchestration_authority_v1(
  '40000000-0000-4000-8000-00000000000b',
  'a7000000-0000-4000-8000-000000000061')$sql$,
 '42501','playback authority rejects a cross-tenant request');

SELECT set_config('app.actor_id','',true);
SELECT pg_temp.assert_sqlstate($sql$SELECT *
 FROM media.lookup_playback_orchestration_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a7000000-0000-4000-8000-000000000061')$sql$,
 '42501','playback authority requires an exact actor context');
SELECT set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true);

SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000099',true);
SELECT pg_temp.assert_true(
 (SELECT count(*)=0
    FROM media.lookup_playback_orchestration_authority_v1(
      '40000000-0000-4000-8000-00000000000a',
      'a7000000-0000-4000-8000-000000000061')),
 'a foreign deployment context cannot resolve playback authority');
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true);

RESET ROLE;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION sms_test_m70_control_login;
SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate($sql$SELECT *
 FROM media.lookup_playback_orchestration_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a7000000-0000-4000-8000-000000000061')$sql$,
 '42501','non-gateway runtime cannot read playback authority');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SET LOCAL session_replication_role=replica;
UPDATE media.playback_actions
 SET action_document=jsonb_set(action_document,'{authorization_evidence_id}',
   '"a7000000-0000-4000-8000-000000000088"'::jsonb)
 WHERE id='a7000000-0000-4000-8000-000000000061';
SET LOCAL session_replication_role=origin;
SET SESSION AUTHORIZATION sms_test_m70_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate($sql$SELECT *
 FROM media.lookup_playback_orchestration_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a7000000-0000-4000-8000-000000000061')$sql$,
 '23514','evidence drift from the accepted outbox hash fails closed');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SET LOCAL session_replication_role=replica;
UPDATE media.playback_actions
 SET action_document=jsonb_set(action_document,'{authorization_evidence_id}',
   '"a7000000-0000-4000-8000-000000000063"'::jsonb)
 WHERE id='a7000000-0000-4000-8000-000000000061';
SET LOCAL session_replication_role=origin;
SET SESSION AUTHORIZATION sms_test_m70_gateway_login;
SET LOCAL ROLE svc_media_gateway;

SELECT set_config('app.request_id','a7000000-0000-4000-8000-000000000067',true);
SELECT * FROM media.request_playback_operation_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000068','a7000000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000069','a7000000-0000-4000-8000-000000000070',
 'play','idem_play_operation_070_a',decode(repeat('68',32),'hex'),decode(repeat('69',32),'hex'),
 jsonb_build_object('schema_version',1,'operation_id','a7000000-0000-4000-8000-000000000068','playback_action_id','a7000000-0000-4000-8000-000000000061','asset_id','a7000000-0000-4000-8000-000000000011','operation','play','grant_id','a7000000-0000-4000-8000-000000000065','expected_action_version',1),
 statement_timestamp()) \gset op_
SELECT pg_temp.assert_true(:'op_decision'='requested',
 'play request reserves request and result identities durably');
SELECT set_config(
 'app.test_playback_operation_requested_at',
 :'op_operation_document'::jsonb->>'requested_at',true
);
SELECT * FROM media.request_playback_operation_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000068','a7000000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000069','a7000000-0000-4000-8000-000000000070',
 'play','idem_play_operation_070_a',decode(repeat('68',32),'hex'),decode(repeat('69',32),'hex'),
 jsonb_build_object('schema_version',1,'operation_id','a7000000-0000-4000-8000-000000000068','playback_action_id','a7000000-0000-4000-8000-000000000061','asset_id','a7000000-0000-4000-8000-000000000011','operation','play','grant_id','a7000000-0000-4000-8000-000000000065','expected_action_version',1),
 current_setting('app.test_playback_operation_requested_at')::timestamptz+
   interval '10 seconds') \gset op_delayed_replay_
SELECT pg_temp.assert_true(
 :'op_delayed_replay_decision'='same_request_replay'
 AND :'op_delayed_replay_operation_document'::jsonb=
     :'op_operation_document'::jsonb,
 'response-loss replay with a later enqueue time returns the immutable row');
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM media.request_playback_operation_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000068','a7000000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000069','a7000000-0000-4000-8000-000000000070',
 'play','idem_play_operation_070_a',decode(repeat('68',32),'hex'),decode(repeat('69',32),'hex'),
 jsonb_build_object('schema_version',1,'operation_id','a7000000-0000-4000-8000-000000000068','playback_action_id','a7000000-0000-4000-8000-000000000061','asset_id','a7000000-0000-4000-8000-000000000011','operation','play','grant_id','a7000000-0000-4000-8000-000000000065','expected_action_version',1),
 statement_timestamp()+interval '2 hours')$sql$,
 '22023','far-future exact replay cannot bypass canonical write-time validation');
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM media.request_playback_operation_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000068','a7000000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000069','a7000000-0000-4000-8000-000000000070',
 'play','idem_play_operation_070_a',decode(repeat('68',32),'hex'),decode(repeat('69',32),'hex'),
 jsonb_build_object('schema_version',1,'operation_id','a7000000-0000-4000-8000-000000000068','playback_action_id','a7000000-0000-4000-8000-000000000061','asset_id','a7000000-0000-4000-8000-000000000011','operation','play','grant_id','a7000000-0000-4000-8000-000000000065','expected_action_version',1),
 current_setting('app.test_playback_operation_requested_at')::timestamptz-
   interval '1 microsecond')$sql$,
 '23514','an earlier response-loss replay timestamp is a rollback conflict');

RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(
 (SELECT grant_id IS NULL AND state='pending'
    FROM media.playback_operations
   WHERE id='a7000000-0000-4000-8000-000000000068')
 AND (:'op_operation_document'::jsonb->>'grant_id')=
      'a7000000-0000-4000-8000-000000000065'
 AND NOT EXISTS(SELECT 1 FROM media.asset_grants
   WHERE id='a7000000-0000-4000-8000-000000000065')
 AND (SELECT convert_from(payload,'UTF8')::jsonb#>>'{payload,asset_id}'=
      'a7000000-0000-4000-8000-000000000011'
      FROM messaging.outbox
     WHERE id='a7000000-0000-4000-8000-000000000069')
 AND (SELECT count(*)=1 FROM messaging.outbox
      WHERE id='a7000000-0000-4000-8000-000000000069')
 AND (SELECT requested_at=updated_at FROM media.playback_operations
      WHERE id='a7000000-0000-4000-8000-000000000068'),
 'play request and later response-loss replay preserve one immutable outbox row');

SET SESSION AUTHORIZATION sms_test_m70_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT * FROM media.resolve_playback_operation_v3(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000068','a7000000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000011','a7000000-0000-4000-8000-000000000069',
 decode(repeat('69',32),'hex'),'a7000000-0000-4000-8000-000000000065')
 \gset key_resolve_before_
SELECT pg_temp.assert_true(
 :'key_resolve_before_decision'='key_version_required',
 'identity-only resolve asks the database to pin a key version');
SELECT * FROM media.pin_playback_grant_key_version_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000068','a7000000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000011','a7000000-0000-4000-8000-000000000069',
 decode(repeat('69',32),'hex'),'a7000000-0000-4000-8000-000000000065')
 \gset key_pin_
SELECT * FROM media.pin_playback_grant_key_version_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000068','a7000000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000011','a7000000-0000-4000-8000-000000000069',
 decode(repeat('69',32),'hex'),'a7000000-0000-4000-8000-000000000065')
 \gset key_pin_replay_
SELECT * FROM media.resolve_playback_operation_v3(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000068','a7000000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000011','a7000000-0000-4000-8000-000000000069',
 decode(repeat('69',32),'hex'),'a7000000-0000-4000-8000-000000000065')
 \gset key_resolve_after_
SELECT pg_temp.assert_true(
 :'key_pin_decision'='pinned'
 AND :'key_pin_pinned_hmac_key_version'::integer=4
 AND :'key_pin_replay_decision'='existing_pin'
 AND :'key_pin_replay_pinned_hmac_key_version'::integer=4
 AND :'key_resolve_after_decision'='grant_material_required'
 AND :'key_resolve_after_pinned_hmac_key_version'::integer=4,
 'pending pin is first-write-wins and resolve returns its exact version');
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000099',true);
SELECT pg_temp.assert_sqlstate($sql$
 SELECT * FROM media.pin_playback_grant_key_version_v1(
  '40000000-0000-4000-8000-00000000000a','site-primary',7,
  'a7000000-0000-4000-8000-000000000068','a7000000-0000-4000-8000-000000000061',
  'a7000000-0000-4000-8000-000000000011','a7000000-0000-4000-8000-000000000069',
  decode(repeat('69',32),'hex'),'a7000000-0000-4000-8000-000000000065')
$sql$,'P0002','key pin cannot cross deployment scope');
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true);
SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000b',true);
SELECT pg_temp.assert_sqlstate($sql$
 SELECT * FROM media.resolve_playback_operation_v3(
  '40000000-0000-4000-8000-00000000000a','site-primary',7,
  'a7000000-0000-4000-8000-000000000068','a7000000-0000-4000-8000-000000000061',
  'a7000000-0000-4000-8000-000000000011','a7000000-0000-4000-8000-000000000069',
  decode(repeat('69',32),'hex'),'a7000000-0000-4000-8000-000000000065')
$sql$,'42501','identity-only resolve cannot cross tenant scope');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT set_config('app.tenant_id','',true);
SELECT set_config('app.request_id','a7000000-0000-4000-8000-000000000075',true);
SET LOCAL ROLE owner_media;
SELECT * FROM media.rotate_playback_grant_key_v1(4,5) \gset key_rotated_
RESET ROLE;
SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true);
SELECT pg_temp.assert_true(
 :'key_rotated_decision'='rotated'
 AND :'key_rotated_active_hmac_key_version'::integer=5
 AND :'key_rotated_retiring_hmac_key_version'::integer=4
 AND (SELECT pinned_hmac_key_version=4 AND requested_at=updated_at
      FROM media.playback_operations
      WHERE id='a7000000-0000-4000-8000-000000000068')
 AND (SELECT bool_and((hmac_key_version=4 AND state='retiring')
                  OR (hmac_key_version=5 AND state='active'))
      FROM media.playback_grant_key_versions
      WHERE deployment_id='30000000-0000-4000-8000-000000000001'),
 'rotation preserves the old pending pin and selects version five for new work');

SET SESSION AUTHORIZATION sms_test_m70_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM media.issue_playback_asset_grant_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7050000-0000-4000-8000-000000000066','a7000000-0000-4000-8000-000000000011',
 'a7000000-0000-4000-8000-000000000061',decode(repeat('66',32),'hex'),'v1',4,
 decode(repeat('67',32),'hex'),'idem_standalone_play_pending_070_a',
 statement_timestamp()+interval '10 minutes',statement_timestamp())$sql$,
 '42501','gateway cannot mint a standalone playback grant for a play-pending action');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(
 NOT EXISTS(SELECT 1 FROM media.asset_grants
   WHERE id='a7050000-0000-4000-8000-000000000066')
 AND NOT EXISTS(SELECT 1 FROM messaging.outbox
   WHERE id='a7050000-0000-4000-8000-000000000066'),
 'play-pending standalone mint attempt leaves no grant or outbox');

SET SESSION AUTHORIZATION sms_test_m70_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM media.claim_playback_operation_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000068','a7000000-0000-4000-8000-000000000069',
 decode(repeat('69',32),'hex'),statement_timestamp())$sql$,
 '42501','legacy claim fails closed for an unbound JIT play grant');

SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM media.claim_playback_operation_with_jit_grant_v3(
 '40000000-0000-4000-8000-00000000000b','site-primary',7,
 'a7000000-0000-4000-8000-000000000068','a7000000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000011','a7000000-0000-4000-8000-000000000069',decode(repeat('69',32),'hex'),
 'a7000000-0000-4000-8000-000000000065',decode(repeat('65',32),'hex'),'v1',4,decode(repeat('66',32),'hex'),'idem_playback_grant_070_a')$sql$,
 '42501','JIT claim rejects a cross-tenant scope');
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM media.claim_playback_operation_with_jit_grant_v3(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000068','a7000000-0000-4000-8000-000000000099',
 'a7000000-0000-4000-8000-000000000011','a7000000-0000-4000-8000-000000000069',decode(repeat('69',32),'hex'),
 'a7000000-0000-4000-8000-000000000065',decode(repeat('65',32),'hex'),'v1',4,decode(repeat('66',32),'hex'),'idem_playback_grant_070_a')$sql$,
 '23514','JIT claim rejects a cross-action identity');
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM media.claim_playback_operation_with_jit_grant_v3(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000068','a7000000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000022','a7000000-0000-4000-8000-000000000069',decode(repeat('69',32),'hex'),
 'a7000000-0000-4000-8000-000000000065',decode(repeat('65',32),'hex'),'v1',4,decode(repeat('66',32),'hex'),'idem_playback_grant_070_a')$sql$,
 '23514','JIT claim rejects a cross-asset identity');
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM media.claim_playback_operation_with_jit_grant_v3(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000068','a7000000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000011','a7000000-0000-4000-8000-000000000069',decode(repeat('69',32),'hex'),
 'a7000000-0000-4000-8000-000000000066',decode(repeat('65',32),'hex'),'v1',4,decode(repeat('66',32),'hex'),'idem_playback_grant_070_a')$sql$,
 '23514','JIT claim rejects a grant UUID not planned by the request');
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM media.claim_playback_operation_with_jit_grant_v3(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000068','a7000000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000011','a7000000-0000-4000-8000-000000000069',decode(repeat('69',32),'hex'),
 'a7000000-0000-4000-8000-000000000065',decode(repeat('00',32),'hex'),'v1',4,decode(repeat('66',32),'hex'),'idem_playback_grant_070_a')$sql$,
 '22023','JIT claim rejects a zero token digest');
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM media.claim_playback_operation_with_jit_grant_v3(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000068','a7000000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000011','a7000000-0000-4000-8000-000000000069',decode(repeat('69',32),'hex'),
 'a7000000-0000-4000-8000-000000000065',decode(repeat('65',32),'hex'),'v2',4,decode(repeat('66',32),'hex'),'idem_playback_grant_070_a')$sql$,
 '22023','JIT claim rejects an unreviewed token format');
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM media.claim_playback_operation_with_jit_grant_v3(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000068','a7000000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000011','a7000000-0000-4000-8000-000000000069',decode(repeat('69',32),'hex'),
 'a7000000-0000-4000-8000-000000000065',decode(repeat('65',32),'hex'),'v1',0,decode(repeat('66',32),'hex'),'idem_playback_grant_070_a')$sql$,
 '22023','JIT claim rejects an invalid HMAC key version');
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM media.claim_playback_operation_with_jit_grant_v3(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000068','a7000000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000011','a7000000-0000-4000-8000-000000000069',decode(repeat('69',32),'hex'),
 'a7000000-0000-4000-8000-000000000065',decode(repeat('65',32),'hex'),'v1',5,decode(repeat('66',32),'hex'),'idem_playback_grant_070_a')$sql$,
 '23514','pending full claim accepts only the immutable pinned key version');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT set_config('app.tenant_id','',true);
SELECT set_config('app.request_id','a7000000-0000-4000-8000-000000000076',true);
SET LOCAL ROLE owner_media;
SELECT pg_temp.assert_sqlstate($sql$
 SELECT * FROM media.retire_playback_grant_key_v1(4)
$sql$,'55000','retirement fails closed while a pending operation pins the key');
RESET ROLE;
SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true);

-- Simulate a broker item that remained pending for more than the full grant
-- TTL. Its immutable request/outbox time stays old; grant time must not.
CREATE TEMP TABLE m70_jit_lag(requested_at timestamptz NOT NULL,
 payload bytea NOT NULL) ON COMMIT DROP;
INSERT INTO m70_jit_lag
SELECT lag_time,media.safe_media_outbox_envelope_v1(
 'a7000000-0000-4000-8000-000000000069','media.playback_operation_requested',
 '30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
 'a7000000-0000-4000-8000-000000000061','a6680000-0000-4000-8000-000000000013',
 'a7000000-0000-4000-8000-000000000062',lag_time,
 jsonb_build_object('operation_id','a7000000-0000-4000-8000-000000000068','playback_action_id','a7000000-0000-4000-8000-000000000061','asset_id','a7000000-0000-4000-8000-000000000011','operation','play','grant_id','a7000000-0000-4000-8000-000000000065','expected_action_version',1,'site_id','site-primary','deployment_epoch',7)
) FROM (SELECT date_trunc('microseconds',statement_timestamp()-interval '20 minutes') AS lag_time) AS clock;
SET LOCAL session_replication_role=replica;
UPDATE media.playback_operations SET
 requested_at=(SELECT requested_at FROM m70_jit_lag),
 updated_at=(SELECT requested_at FROM m70_jit_lag),
 request_outbox_payload_sha256=extensions.digest((SELECT payload FROM m70_jit_lag),'sha256')
 WHERE id='a7000000-0000-4000-8000-000000000068';
UPDATE messaging.outbox SET payload=(SELECT payload FROM m70_jit_lag),
 created_at=(SELECT requested_at FROM m70_jit_lag),
 available_at=(SELECT requested_at FROM m70_jit_lag)
 WHERE id='a7000000-0000-4000-8000-000000000069';
SET LOCAL session_replication_role=origin;

SELECT set_config('app.request_id','a7000000-0000-4000-8000-000000000071',true);
SET SESSION AUTHORIZATION sms_test_m70_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT * FROM media.claim_playback_operation_with_jit_grant_v3(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000068','a7000000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000011','a7000000-0000-4000-8000-000000000069',decode(repeat('69',32),'hex'),
 'a7000000-0000-4000-8000-000000000065',decode(repeat('65',32),'hex'),'v1',4,decode(repeat('66',32),'hex'),'idem_playback_grant_070_a') \gset claim_
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(:'claim_decision'='claimed'
 AND octet_length(convert_to(:'claim_work_document','UTF8'))<=16384
 AND (:'claim_work_document'::jsonb#>>'{operation,claimed_at}') IS NOT NULL
 AND (:'claim_work_document'::jsonb#>>'{action,request_event_id}')=
      'a7000000-0000-4000-8000-000000000062'
 AND (SELECT array_agg(key ORDER BY key)=ARRAY[
        'asset_id','claim_hash','claimed_at','deployment_epoch','deployment_id',
        'grant_id','idempotency_key','operation','operation_id',
        'playback_action_id','request_document','request_event_id','request_hash',
        'requested_at','result_event_id','schema_version','site_id','tenant_id']
      FROM jsonb_object_keys(:'claim_work_document'::jsonb->'operation') AS keys(key))
 AND (SELECT array_agg(key ORDER BY key)=ARRAY[
        'accepted_at','action_document','asset_id','authorization_evidence_id',
        'deployment_epoch','media_kind','playback_action_id','policy_snapshot_id',
        'profile_id','provider_id','request_event_id','schema_version','session_id',
        'site_id','source_session_action_id']
      FROM jsonb_object_keys(:'claim_work_document'::jsonb->'action') AS keys(key))
 AND (SELECT state='play_executing' AND version=3
      FROM media.playback_actions WHERE id='a7000000-0000-4000-8000-000000000061'),
 'one JIT claim enters executing without claiming playback completion');
SELECT pg_temp.assert_true(
 (SELECT count(*)=1 AND min(issued_at)=min(expires_at)-interval '15 minutes'
      AND min(issued_at)=(SELECT claimed_at FROM media.playback_operations
        WHERE id='a7000000-0000-4000-8000-000000000068')
      AND min(issued_at)>(SELECT requested_at+interval '15 minutes'
        FROM media.playback_operations
       WHERE id='a7000000-0000-4000-8000-000000000068')
      AND bool_and(secret_digest_sha256=decode(repeat('65',32),'hex'))
      AND min(hmac_key_version)=4
     FROM media.asset_grants
    WHERE id='a7000000-0000-4000-8000-000000000065')
 AND (SELECT grant_id='a7000000-0000-4000-8000-000000000065'
      FROM media.playback_operations
     WHERE id='a7000000-0000-4000-8000-000000000068')
 AND (SELECT count(*)=1 FROM messaging.outbox
      WHERE id='a7000000-0000-4000-8000-000000000065'
        AND topic='media.asset_grant_issued.v1'),
 'a greater-than-15-minute pending lag gets one database-timed 15-minute grant');

-- The claim response was lost after commit and active selection has already
-- rotated. Identity-only resolution must recover using stored metadata only.
SET SESSION AUTHORIZATION sms_test_m70_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT * FROM media.resolve_playback_operation_v3(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000068','a7000000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000011','a7000000-0000-4000-8000-000000000069',decode(repeat('69',32),'hex'),
 'a7000000-0000-4000-8000-000000000065') \gset unknown_
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(:'unknown_decision'='in_flight_unknown'
 AND (SELECT state='unknown' AND reconciliation_required
      FROM media.playback_actions WHERE id='a7000000-0000-4000-8000-000000000061')
 AND (SELECT revoked_at IS NOT NULL
       AND revocation_reason_code='playback_outcome_unknown'
      FROM media.asset_grants WHERE id='a7000000-0000-4000-8000-000000000065')
 AND (SELECT count(*)=1 FROM media.asset_grants
      WHERE id='a7000000-0000-4000-8000-000000000065')
 AND (SELECT count(*)=1 FROM messaging.outbox
      WHERE aggregate_id='a7000000-0000-4000-8000-000000000065'
        AND topic='media.asset_grant_revoked.v1'),
 'response-loss duplicate marks unknown, revokes and never issues twice');
SELECT set_config('app.tenant_id','',true);
SELECT set_config('app.request_id','a7000000-0000-4000-8000-000000000077',true);
SET LOCAL ROLE owner_media;
SELECT * FROM media.retire_playback_grant_key_v1(4) \gset key_retired_
SELECT * FROM media.retire_playback_grant_key_v1(4) \gset key_retired_replay_
RESET ROLE;
SELECT set_config('app.request_id','a7000000-0000-4000-8000-000000000078',true);
SET LOCAL ROLE owner_media;
SELECT pg_temp.assert_sqlstate($sql$
 SELECT * FROM media.retire_playback_grant_key_v1(4)
$sql$,'23514','stale retirement request cannot impersonate exact replay');
RESET ROLE;
SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true);
SET SESSION AUTHORIZATION sms_test_m70_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT * FROM media.resolve_playback_operation_v3(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000068','a7000000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000011','a7000000-0000-4000-8000-000000000069',decode(repeat('69',32),'hex'),
 'a7000000-0000-4000-8000-000000000065') \gset retired_terminal_
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(
 :'key_retired_decision'='retired'
 AND :'key_retired_replay_decision'='same_retirement_replay'
 AND :'retired_terminal_decision'='in_flight_unknown'
 AND (SELECT state='retired' AND retired_at IS NOT NULL
             AND retirement_request_id=
                 'a7000000-0000-4000-8000-000000000077'
      FROM media.playback_grant_key_versions
      WHERE deployment_id='30000000-0000-4000-8000-000000000001'
        AND purpose='xms_playback_fetch' AND hmac_key_version=4)
 AND (SELECT count(*)=1 FROM messaging.outbox
      WHERE aggregate_id='a7000000-0000-4000-8000-000000000065'
        AND topic='media.asset_grant_revoked.v1'),
 'terminal duplicate resolves after old key retirement without key material');
SET SESSION AUTHORIZATION sms_test_m70_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM media.redeem_media_asset_grant_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000065','a7000000-0000-4000-8000-000000000074',
 decode(repeat('65',32),'hex'),'v1',4,decode(repeat('74',32),'hex'),statement_timestamp())$sql$,
 '42501','unknown response-loss grant is no longer redeemable');

-- A successful adapter operation (including an HTTP 2xx-style success) is
-- not provider playback-completed evidence and cannot end the call or bill it.
SELECT set_config('app.request_id','a7000000-0000-4000-8000-000000000072',true);
SELECT * FROM media.complete_playback_operation_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000068','a7000000-0000-4000-8000-000000000069',
 'a7000000-0000-4000-8000-000000000070',decode(repeat('69',32),'hex'),
 jsonb_build_object('schema_version',1,'operation_id','a7000000-0000-4000-8000-000000000068','outcome','succeeded','playback_state','playing','canonical_error',NULL,'reconciliation_required',false),
 statement_timestamp()) \gset complete_
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(:'complete_decision'='completed'
 AND (:'complete_operation_document'::jsonb->>'result_hash')~'^[0-9a-f]{64}$'
 AND (SELECT array_agg(key ORDER BY key)=ARRAY[
        'asset_id','claimed_at','completed_at','deployment_epoch','deployment_id',
        'grant_id','operation','operation_id','playback_action_id','request_event_id',
        'requested_at','result','result_event_id','result_hash','schema_version',
        'site_id','state','tenant_id','updated_at']
      FROM jsonb_object_keys(:'complete_operation_document'::jsonb) AS keys(key))
 AND (SELECT state='playing' AND NOT reconciliation_required
      FROM media.playback_actions WHERE id='a7000000-0000-4000-8000-000000000061')
 AND NOT EXISTS(SELECT 1 FROM media.playback_events
      WHERE playback_action_id='a7000000-0000-4000-8000-000000000061')
 AND (SELECT sessions=(SELECT count(*) FROM media.sessions)
      AND lifecycle=(SELECT count(*) FROM media.session_lifecycle)
      AND cdrs=(SELECT count(*) FROM media.cdr_records)
      AND ledger=(SELECT count(*) FROM billing.ledger_transactions)
      AND holds=(SELECT count(*) FROM billing.wallet_holds)
      AND provider_cdrs=(SELECT count(*) FROM billing.provider_cdrs)
      FROM m70_before),
 'operation success is not playback_completed, session end, CDR or billing authority');
SET SESSION AUTHORIZATION sms_test_m70_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT * FROM media.resolve_playback_operation_v3(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000068','a7000000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000011','a7000000-0000-4000-8000-000000000069',decode(repeat('69',32),'hex'),
 'a7000000-0000-4000-8000-000000000065') \gset completed_resolve_
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(
 :'completed_resolve_decision'='completed_replay'
 AND :'completed_resolve_result_document'::jsonb=
     :'complete_operation_document'::jsonb->'result',
 'completed duplicate resolves without retired key or caller grant material');

-- A durable completion replay is immutable evidence. Later grant expiry,
-- asset retirement or authority-site demotion cannot turn it into a new call
-- or hide the already committed result.
RESET ROLE;
SET LOCAL session_replication_role=replica;
UPDATE media.asset_grants
 SET expires_at=issued_at+interval '30 seconds'
 WHERE id='a7000000-0000-4000-8000-000000000065';
UPDATE media.assets SET state='retired',retired_at=statement_timestamp(),
 retired_by='95000000-0000-4000-8000-00000000000a',
 retirement_request_id='a7000000-0000-4000-8000-00000000007b',
 retirement_event_id='a7000000-0000-4000-8000-00000000007c',
 retirement_request_hash=decode(repeat('7b',32),'hex'),
 retirement_reason_code='retention_expired',
 retirement_outbox_payload_sha256=decode(repeat('7c',32),'hex')
 WHERE id='a7000000-0000-4000-8000-000000000011';
UPDATE media.session_lifecycle SET site_id='site-demoted'
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role=origin;
SELECT set_config('app.request_id','a7000000-0000-4000-8000-00000000007d',true);
SET SESSION AUTHORIZATION sms_test_m70_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT * FROM media.complete_playback_operation_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000068','a7000000-0000-4000-8000-000000000069',
 'a7000000-0000-4000-8000-000000000070',decode(repeat('69',32),'hex'),
 jsonb_build_object('schema_version',1,'operation_id','a7000000-0000-4000-8000-000000000068','outcome','succeeded','playback_state','playing','canonical_error',NULL,'reconciliation_required',false),
 (:'complete_operation_document'::jsonb->>'completed_at')::timestamptz) \gset complete_replay_
SELECT pg_temp.assert_true(:'complete_replay_decision'='same_result_replay',
 'completed result replays after expiry, retirement and authority demotion');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SET LOCAL session_replication_role=replica;
UPDATE media.assets SET state='active',retired_at=NULL,retired_by=NULL,
 retirement_request_id=NULL,retirement_event_id=NULL,
 retirement_request_hash=NULL,retirement_reason_code=NULL,
 retirement_outbox_payload_sha256=NULL
 WHERE id='a7000000-0000-4000-8000-000000000011';
UPDATE media.session_lifecycle SET site_id='site-primary'
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role=origin;

-- Definitive pre-effect authority loss is terminal evidence, not an endless
-- broker retry. No fetch grant or provider work is authorized.
SELECT set_config('app.request_id','a7020000-0000-4000-8000-000000000060',true);
SET SESSION AUTHORIZATION sms_test_m70_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT * FROM media.accept_playback_action_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7020000-0000-4000-8000-000000000061','a6680000-0000-4000-8000-000000000012',
 'a6680000-0000-4000-8000-000000000013','a7000000-0000-4000-8000-000000000011',
 'a7020000-0000-4000-8000-000000000062','idem_pre_effect_session_action_070',decode(repeat('a2',32),'hex'),
 jsonb_build_object('schema_version',1,'playback_action_id','a7020000-0000-4000-8000-000000000061','source_session_action_id','a6680000-0000-4000-8000-000000000012','session_id','a6680000-0000-4000-8000-000000000013','asset_id','a7000000-0000-4000-8000-000000000011','media_kind','audio','policy_snapshot_id','a7000000-0000-4000-8000-000000000012','authorization_evidence_id','a7020000-0000-4000-8000-000000000063'),
 statement_timestamp());
SELECT set_config('app.request_id','a7020000-0000-4000-8000-000000000067',true);
SELECT * FROM media.request_playback_operation_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7020000-0000-4000-8000-000000000068','a7020000-0000-4000-8000-000000000061',
 'a7020000-0000-4000-8000-000000000069','a7020000-0000-4000-8000-000000000070',
 'play','idem_pre_effect_session_play_070',decode(repeat('a8',32),'hex'),decode(repeat('a9',32),'hex'),
 jsonb_build_object('schema_version',1,'operation_id','a7020000-0000-4000-8000-000000000068','playback_action_id','a7020000-0000-4000-8000-000000000061','asset_id','a7000000-0000-4000-8000-000000000011','operation','play','grant_id','a7020000-0000-4000-8000-000000000065','expected_action_version',1),statement_timestamp());
SELECT * FROM media.pin_playback_grant_key_version_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7020000-0000-4000-8000-000000000068','a7020000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000011','a7020000-0000-4000-8000-000000000069',decode(repeat('a9',32),'hex'),
 'a7020000-0000-4000-8000-000000000065') \gset pre_session_pin_
RESET ROLE;
RESET SESSION AUTHORIZATION;
SET LOCAL session_replication_role=replica;
UPDATE media.sessions SET state='failed',reconciliation_required=false,
 canonical_error='media_state_conflict',updated_at=statement_timestamp()
 WHERE id='a6680000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role=origin;
SELECT set_config('app.request_id','a7020000-0000-4000-8000-000000000071',true);
SET SESSION AUTHORIZATION sms_test_m70_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT * FROM media.claim_playback_operation_with_jit_grant_v3(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7020000-0000-4000-8000-000000000068','a7020000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000011','a7020000-0000-4000-8000-000000000069',decode(repeat('a9',32),'hex'),
 'a7020000-0000-4000-8000-000000000065',decode(repeat('a5',32),'hex'),'v1',5,decode(repeat('a6',32),'hex'),'idem_pre_effect_session_grant_070') \gset pre_session_
SELECT * FROM media.claim_playback_operation_with_jit_grant_v3(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7020000-0000-4000-8000-000000000068','a7020000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000011','a7020000-0000-4000-8000-000000000069',decode(repeat('a9',32),'hex'),
 'a7020000-0000-4000-8000-000000000065',decode(repeat('a5',32),'hex'),'v1',5,decode(repeat('a6',32),'hex'),'idem_pre_effect_session_grant_070') \gset pre_session_replay_
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(
 :'pre_session_pin_decision'='pinned'
 AND :'pre_session_pin_pinned_hmac_key_version'::integer=5
 AND :'pre_session_decision'='pre_effect_rejected'
 AND :'pre_session_replay_decision'='pre_effect_rejected'
 AND (:'pre_session_result_document'::jsonb->>'canonical_error')=
      'media_state_conflict'
 AND (:'pre_session_work_document'::jsonb#>>'{operation,grant_id}')=
      'a7020000-0000-4000-8000-000000000065'
 AND (SELECT state='completed' AND grant_id IS NULL
       AND claimed_at=completed_at
      FROM media.playback_operations
     WHERE id='a7020000-0000-4000-8000-000000000068')
 AND (SELECT state='failed' AND canonical_error='media_state_conflict'
      FROM media.playback_actions
     WHERE id='a7020000-0000-4000-8000-000000000061')
 AND NOT EXISTS(SELECT 1 FROM media.asset_grants
      WHERE id='a7020000-0000-4000-8000-000000000065')
 AND (SELECT count(*)=1 FROM messaging.outbox
      WHERE id='a7020000-0000-4000-8000-000000000070'
        AND topic='media.playback_operation_completed.v1'),
 'inactive session becomes one grants-free terminal rejection and exact replay');
SET LOCAL session_replication_role=replica;
UPDATE media.sessions SET state='active',reconciliation_required=false,
 canonical_error=NULL,updated_at=statement_timestamp()
 WHERE id='a6680000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role=origin;

-- An object/scan authority error stays retryable and leaves no partial grant,
-- operation result or outbox. If the asset is then retired, that distinct
-- definitive state is terminalized without a provider effect.
SELECT set_config('app.request_id','a7030000-0000-4000-8000-000000000060',true);
SET SESSION AUTHORIZATION sms_test_m70_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT * FROM media.accept_playback_action_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7030000-0000-4000-8000-000000000061','a6680000-0000-4000-8000-000000000012',
 'a6680000-0000-4000-8000-000000000013','a7000000-0000-4000-8000-000000000011',
 'a7030000-0000-4000-8000-000000000062','idem_pre_effect_asset_action_070',decode(repeat('b2',32),'hex'),
 jsonb_build_object('schema_version',1,'playback_action_id','a7030000-0000-4000-8000-000000000061','source_session_action_id','a6680000-0000-4000-8000-000000000012','session_id','a6680000-0000-4000-8000-000000000013','asset_id','a7000000-0000-4000-8000-000000000011','media_kind','audio','policy_snapshot_id','a7000000-0000-4000-8000-000000000012','authorization_evidence_id','a7030000-0000-4000-8000-000000000063'),statement_timestamp());
SELECT set_config('app.request_id','a7030000-0000-4000-8000-000000000067',true);
SELECT * FROM media.request_playback_operation_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7030000-0000-4000-8000-000000000068','a7030000-0000-4000-8000-000000000061',
 'a7030000-0000-4000-8000-000000000069','a7030000-0000-4000-8000-000000000070',
 'play','idem_pre_effect_asset_play_070',decode(repeat('b8',32),'hex'),decode(repeat('b9',32),'hex'),
 jsonb_build_object('schema_version',1,'operation_id','a7030000-0000-4000-8000-000000000068','playback_action_id','a7030000-0000-4000-8000-000000000061','asset_id','a7000000-0000-4000-8000-000000000011','operation','play','grant_id','a7030000-0000-4000-8000-000000000065','expected_action_version',1),statement_timestamp());
SELECT * FROM media.pin_playback_grant_key_version_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7030000-0000-4000-8000-000000000068','a7030000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000011','a7030000-0000-4000-8000-000000000069',decode(repeat('b9',32),'hex'),
 'a7030000-0000-4000-8000-000000000065') \gset pre_asset_pin_
RESET ROLE;
RESET SESSION AUTHORIZATION;
SET LOCAL session_replication_role=replica;
INSERT INTO objectstore.scan_results(id,deployment_id,tenant_id,object_id,
 engine,engine_version,signature_version,result,result_code,scanned_at)
VALUES('a7030000-0000-4000-8000-00000000005c',
 '30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
 'a7000000-0000-4000-8000-000000000010','clamav','1.0','2026-08-29',
 'error','scan_error',statement_timestamp());
SET LOCAL session_replication_role=origin;
SELECT set_config('app.request_id','a7030000-0000-4000-8000-000000000071',true);
SET SESSION AUTHORIZATION sms_test_m70_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM media.claim_playback_operation_with_jit_grant_v3(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7030000-0000-4000-8000-000000000068','a7030000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000011','a7030000-0000-4000-8000-000000000069',decode(repeat('b9',32),'hex'),
 'a7030000-0000-4000-8000-000000000065',decode(repeat('b5',32),'hex'),'v1',5,decode(repeat('b6',32),'hex'),'idem_pre_effect_asset_grant_070')$sql$,
 '23514','object authority error remains retryable rather than fabricated completion');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(
 :'pre_asset_pin_decision'='pinned'
 AND :'pre_asset_pin_pinned_hmac_key_version'::integer=5
 AND (SELECT state='pending' AND grant_id IS NULL AND result_document IS NULL
    FROM media.playback_operations
   WHERE id='a7030000-0000-4000-8000-000000000068')
 AND NOT EXISTS(SELECT 1 FROM media.asset_grants
   WHERE id='a7030000-0000-4000-8000-000000000065')
 AND NOT EXISTS(SELECT 1 FROM messaging.outbox
   WHERE id='a7030000-0000-4000-8000-000000000070'),
 'retryable object error leaves operation, grant and result outbox untouched');
SET LOCAL session_replication_role=replica;
DELETE FROM objectstore.scan_results
 WHERE id='a7030000-0000-4000-8000-00000000005c';
UPDATE media.assets SET state='retired',retired_at=statement_timestamp(),
 retired_by='95000000-0000-4000-8000-00000000000a',
 retirement_request_id='a7030000-0000-4000-8000-00000000007b',
 retirement_event_id='a7030000-0000-4000-8000-00000000007c',
 retirement_request_hash=decode(repeat('bb',32),'hex'),
 retirement_reason_code='retention_expired',
 retirement_outbox_payload_sha256=decode(repeat('bc',32),'hex')
 WHERE id='a7000000-0000-4000-8000-000000000011';
SET LOCAL session_replication_role=origin;
SET SESSION AUTHORIZATION sms_test_m70_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT * FROM media.claim_playback_operation_with_jit_grant_v3(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7030000-0000-4000-8000-000000000068','a7030000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000011','a7030000-0000-4000-8000-000000000069',decode(repeat('b9',32),'hex'),
 'a7030000-0000-4000-8000-000000000065',decode(repeat('b5',32),'hex'),'v1',5,decode(repeat('b6',32),'hex'),'idem_pre_effect_asset_grant_070') \gset pre_asset_
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(:'pre_asset_decision'='pre_effect_rejected'
 AND NOT EXISTS(SELECT 1 FROM media.asset_grants
   WHERE id='a7030000-0000-4000-8000-000000000065')
 AND (SELECT state='completed' AND grant_id IS NULL
      FROM media.playback_operations
     WHERE id='a7030000-0000-4000-8000-000000000068')
 AND (SELECT count(*)=1 FROM messaging.outbox
      WHERE id='a7030000-0000-4000-8000-000000000070'),
 'retired asset terminalizes once without grant or provider authority');
SET LOCAL session_replication_role=replica;
UPDATE media.assets SET state='active',retired_at=NULL,retired_by=NULL,
 retirement_request_id=NULL,retirement_event_id=NULL,
 retirement_request_hash=NULL,retirement_reason_code=NULL,
 retirement_outbox_payload_sha256=NULL
 WHERE id='a7000000-0000-4000-8000-000000000011';
SET LOCAL session_replication_role=origin;
SET SESSION AUTHORIZATION sms_test_m70_gateway_login;
SET LOCAL ROLE svc_media_gateway;

-- The pre-reserved operation result UUID cannot be stolen by a provider event.
SELECT pg_temp.assert_sqlstate(format($sql$SELECT * FROM media.apply_playback_event_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000070','a7000000-0000-4000-8000-000000000061',
 'a7000000-0000-4000-8000-000000000068',decode(repeat('70',32),'hex'),%L::jsonb,statement_timestamp())$sql$,
 jsonb_build_object('schema_version',1,'event_id','a7000000-0000-4000-8000-000000000070','playback_action_id','a7000000-0000-4000-8000-000000000061','event_type','playback_started','occurred_at',to_char((SELECT t3 FROM m70_clock),'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),'authentication_evidence_id','a7000000-0000-4000-8000-000000000073','evidence_id','a7000000-0000-4000-8000-000000000074')::text),
 '23514','reserved result UUID cannot be reused as provider event identity');
SELECT pg_temp.assert_sqlstate(format($sql$SELECT * FROM media.apply_playback_event_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000075','a7000000-0000-4000-8000-000000000061',NULL,
 decode(repeat('75',32),'hex'),%L::jsonb,statement_timestamp())$sql$,
 jsonb_build_object('schema_version',1,'event_id','a7000000-0000-4000-8000-000000000075','playback_action_id','a7000000-0000-4000-8000-000000000061','event_type','playback_started','occurred_at',to_char((SELECT t3 FROM m70_clock),'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),'authentication_evidence_id','a7000000-0000-4000-8000-000000000076','evidence_id','a7000000-0000-4000-8000-000000000076')::text),
 '22023','authentication evidence and event evidence must be distinct');

SELECT * FROM media.apply_playback_event_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000075','a7000000-0000-4000-8000-000000000061',NULL,
 decode(repeat('75',32),'hex'),
 jsonb_build_object('schema_version',1,'event_id','a7000000-0000-4000-8000-000000000075','playback_action_id','a7000000-0000-4000-8000-000000000061','event_type','playback_started','occurred_at',to_char((SELECT t3 FROM m70_clock),'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),'authentication_evidence_id','a7000000-0000-4000-8000-000000000076','evidence_id','a7000000-0000-4000-8000-000000000077'),
 statement_timestamp()) \gset event_
SELECT pg_temp.assert_true(:'event_decision'='applied',
 'authority-bound playback_started event applies');
SELECT * FROM media.apply_playback_event_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000075','a7000000-0000-4000-8000-000000000061',NULL,
 decode(repeat('75',32),'hex'),
 jsonb_build_object('schema_version',1,'event_id','a7000000-0000-4000-8000-000000000075','playback_action_id','a7000000-0000-4000-8000-000000000061','event_type','playback_started','occurred_at',to_char((SELECT t3 FROM m70_clock),'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),'authentication_evidence_id','a7000000-0000-4000-8000-000000000076','evidence_id','a7000000-0000-4000-8000-000000000077'),
 statement_timestamp()) \gset replay_
SELECT pg_temp.assert_true(:'replay_decision'='same_event_replay',
 'exact provider event replays without a second row/outbox');
SELECT pg_temp.assert_sqlstate(format($sql$SELECT * FROM media.apply_playback_event_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7000000-0000-4000-8000-000000000078','a7000000-0000-4000-8000-000000000061',NULL,
 decode(repeat('78',32),'hex'),%L::jsonb,statement_timestamp())$sql$,
 jsonb_build_object('schema_version',1,'event_id','a7000000-0000-4000-8000-000000000078','playback_action_id','a7000000-0000-4000-8000-000000000061','event_type','playback_completed','occurred_at',to_char((SELECT t2 FROM m70_clock),'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),'authentication_evidence_id','a7000000-0000-4000-8000-000000000079','evidence_id','a7000000-0000-4000-8000-00000000007a')::text),
 '23514','out-of-order playback event cannot overwrite a newer state');
RESET ROLE;
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
 (SELECT count(*)=1 FROM media.playback_events
   WHERE id='a7000000-0000-4000-8000-000000000075')
 AND (SELECT count(*)=1 FROM messaging.outbox
   WHERE id='a7000000-0000-4000-8000-000000000075')
 AND NOT EXISTS(SELECT 1 FROM messaging.outbox
   WHERE aggregate_id='a7000000-0000-4000-8000-000000000061'
     AND convert_from(payload,'UTF8')~*'(https?://|bearer|token|object_key|sdp|rtp|vendor_payload)'),
 'event replay is singular and all playback outboxes exclude forbidden material');

SELECT pg_temp.assert_true(
 current_setting('app.media_asset_writer',true)=''
 AND current_setting('app.media_playback_writer',true)=''
 AND (SELECT sessions=(SELECT count(*) FROM media.sessions)
   AND lifecycle=(SELECT count(*) FROM media.session_lifecycle)
   AND cdrs=(SELECT count(*) FROM media.cdr_records)
   AND ledger=(SELECT count(*) FROM billing.ledger_transactions)
   AND holds=(SELECT count(*) FROM billing.wallet_holds)
   AND provider_cdrs=(SELECT count(*) FROM billing.provider_cdrs)
   FROM m70_before),
 'writer GUCs are cleared and playback never mutates session, CDR or finance');

ROLLBACK;
