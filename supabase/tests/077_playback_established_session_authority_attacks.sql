\set ON_ERROR_STOP on

-- Rebuild the reviewed active Dialogic source/lifecycle authority. The attack
-- transaction changes its canonical create result to an exact establishing
-- projection without weakening the already-active lifecycle evidence.
\ir media-cdr-finality-upgrade-fixture.sql

BEGIN;

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '120s';
SET LOCAL TimeZone = 'UTC';

SELECT set_config('app.deployment_id',
         '30000000-0000-4000-8000-000000000001',true),
       set_config('app.tenant_id',
         '40000000-0000-4000-8000-00000000000a',true),
       set_config('app.actor_id',
         '95000000-0000-4000-8000-00000000000a',true),
       set_config('app.request_id',
         'a7770000-0000-4000-8000-000000000001',true);

CREATE ROLE m77_control_login LOGIN INHERIT NOSUPERUSER NOCREATEDB
  NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE m77_gateway_login LOGIN INHERIT NOSUPERUSER NOCREATEDB
  NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT svc_control_api TO m77_control_login
  WITH ADMIN FALSE, INHERIT TRUE, SET TRUE;
GRANT svc_media_gateway TO m77_gateway_login
  WITH ADMIN FALSE, INHERIT TRUE, SET TRUE;

CREATE FUNCTION pg_temp.assert_true(value boolean,description text)
RETURNS void LANGUAGE plpgsql AS $function$
BEGIN
  IF value IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'assertion failed: %',description;
  END IF;
END
$function$;

CREATE FUNCTION pg_temp.assert_sqlstate(
  statement text,expected text,description text
) RETURNS void LANGUAGE plpgsql AS $function$
DECLARE actual text;
BEGIN
  BEGIN EXECUTE statement;
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS actual=RETURNED_SQLSTATE;
  END;
  IF actual IS DISTINCT FROM expected THEN
    RAISE EXCEPTION 'assertion failed: % expected %, got %',
      description,expected,COALESCE(actual,'none');
  END IF;
END
$function$;

-- Test-only durable projection switch. Replica mode is set by each caller so
-- trigger guards cannot synthesize a different state. The source completion
-- outbox and both canonical projections are rebuilt to exact parity before
-- any authority assertion executes.
CREATE FUNCTION pg_temp.set_source_state(p_state text)
RETURNS void LANGUAGE plpgsql AS $function$
DECLARE
  action_row media.session_actions%ROWTYPE;
  next_outcome text;
  next_error text;
  next_reconciliation boolean;
  next_result_document jsonb;
  next_result_payload bytea;
  next_result_payload_hash bytea;
BEGIN
  IF p_state IN ('pending','establishing','active') THEN
    next_outcome:='accepted';
    next_error:=NULL;
    next_reconciliation:=false;
  ELSIF p_state='rejected' THEN
    next_outcome:='rejected';
    next_error:='media_state_conflict';
    next_reconciliation:=false;
  ELSIF p_state='failed' THEN
    next_outcome:='retryable_failure';
    next_error:='media_state_conflict';
    next_reconciliation:=false;
  ELSIF p_state='unknown' THEN
    next_outcome:='unknown';
    next_error:='media_state_conflict';
    next_reconciliation:=true;
  ELSE
    RAISE EXCEPTION 'unsupported 077 source state: %',p_state;
  END IF;

  SELECT candidate.* INTO STRICT action_row
    FROM media.session_actions AS candidate
   WHERE candidate.deployment_id=
           '30000000-0000-4000-8000-000000000001'
     AND candidate.tenant_id=
           '40000000-0000-4000-8000-00000000000a'
     AND candidate.id='a6680000-0000-4000-8000-000000000012';
  next_result_document:=pg_catalog.jsonb_build_object(
    'outcome',next_outcome,'session_state',p_state,
    'canonical_error',next_error,
    'reconciliation_required',next_reconciliation
  );
  IF media.valid_result_document_v1(next_result_document) IS NOT TRUE THEN
    RAISE EXCEPTION 'invalid 077 source result construction';
  END IF;
  next_result_payload:=media.action_completed_envelope_v1(
    action_row.action_event_document,action_row.result_hash,
    next_result_document,action_row.completed_at
  );
  next_result_payload_hash:=extensions.digest(
    next_result_payload,'sha256'
  );

  UPDATE media.session_actions SET
    result_document=next_result_document,
    result_outbox_payload_hash=next_result_payload_hash
   WHERE deployment_id=action_row.deployment_id
     AND tenant_id=action_row.tenant_id AND id=action_row.id;
  UPDATE messaging.outbox SET payload=next_result_payload
   WHERE deployment_id=action_row.deployment_id
     AND tenant_id=action_row.tenant_id
     AND id=action_row.result_outbox_id;
  UPDATE media.sessions SET state=p_state,
    reconciliation_required=next_reconciliation,
    canonical_error=next_error
   WHERE deployment_id=action_row.deployment_id
     AND tenant_id=action_row.tenant_id AND id=action_row.session_id;
  UPDATE media.session_attempts SET outcome=next_outcome,
    reconciliation_required=next_reconciliation,
    canonical_error=next_error
   WHERE deployment_id=action_row.deployment_id
     AND tenant_id=action_row.tenant_id AND id=action_row.attempt_id;

  SELECT candidate.* INTO STRICT action_row
    FROM media.session_actions AS candidate
   WHERE candidate.deployment_id=action_row.deployment_id
     AND candidate.tenant_id=action_row.tenant_id
     AND candidate.id=action_row.id;
  PERFORM media.verify_session_action_projection_v1(action_row);
  IF NOT EXISTS (
    SELECT 1 FROM messaging.outbox AS result_outbox
     WHERE result_outbox.deployment_id=action_row.deployment_id
       AND result_outbox.tenant_id=action_row.tenant_id
       AND result_outbox.id=action_row.result_outbox_id
       AND result_outbox.payload=next_result_payload
       AND extensions.digest(result_outbox.payload,'sha256')=
             action_row.result_outbox_payload_hash
  ) THEN
    RAISE EXCEPTION '077 source completion outbox parity failed';
  END IF;
END
$function$;

SELECT pg_temp.assert_true(
  (SELECT pg_catalog.count(*)=1
     FROM supabase_migrations.sms_project_migrations
    WHERE version='20260824007700'
      AND migration_name=
        '20260824007700_playback_established_session_authority.sql'
      AND checksum=
        '9b48452f688f4b7f1982cfff8686b35bb73a24466c579f4eb9790ca86f7ade03'),
  '077 ledger pins the exact reviewed migration checksum');

SELECT pg_temp.assert_true(
  (SELECT pg_catalog.count(*)=2
     FROM pg_catalog.pg_roles AS login_role
    WHERE login_role.rolname IN ('m77_control_login','m77_gateway_login')
      AND login_role.rolcanlogin AND login_role.rolinherit
      AND NOT login_role.rolsuper AND NOT login_role.rolbypassrls
      AND NOT login_role.rolcreaterole AND NOT login_role.rolcreatedb
      AND NOT login_role.rolreplication
      AND (SELECT pg_catalog.count(*)
             FROM pg_catalog.pg_auth_members AS membership
            WHERE membership.member=login_role.oid)=1)
  AND (SELECT pg_catalog.count(*)=3
     FROM (VALUES
       (
        'media.assert_playback_session_authority_v1(uuid,uuid,uuid,text,bigint)',
        false,1
       ),
       (
        'media.claim_playback_operation_with_jit_grant_v2(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text)',
        true,2
       ),
       (
        'media.assert_playback_event_authority_v1(uuid,uuid,uuid,text,bigint,text)',
        false,1
       )
     ) AS expected(signature,is_definer,config_count)
     JOIN pg_catalog.pg_proc AS procedure
       ON procedure.oid=pg_catalog.to_regprocedure(expected.signature)
     JOIN pg_catalog.pg_roles AS owner_role
       ON owner_role.oid=procedure.proowner
    WHERE owner_role.rolname='owner_media'
      AND procedure.prokind='f' AND procedure.provolatile='v'
      AND procedure.prosecdef=expected.is_definer
      AND pg_catalog.cardinality(procedure.proconfig)=
            expected.config_count
      AND procedure.proconfig @> ARRAY['search_path=""']::text[]
      AND NOT EXISTS (
        SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
          procedure.proacl,
          pg_catalog.acldefault('f',procedure.proowner)
        )) AS privilege
         WHERE privilege.privilege_type='EXECUTE'
           AND privilege.grantee<>procedure.proowner
      )),
  '077 preserves constrained logins and exact private function authority');

-- Establishing is admitted only after durable source/core parity and an exact
-- active lifecycle fence already exist.
SET LOCAL session_replication_role=replica;
SELECT pg_temp.set_source_state('establishing');
SET LOCAL session_replication_role=origin;

SELECT pg_temp.assert_true(
  (SELECT provider_id='dialogic_xms'
       AND profile_id='dialogic_xms_2_public_call_resource'
       AND session_media_kind='audio'
     FROM media.assert_playback_session_authority_v1(
       '40000000-0000-4000-8000-00000000000a',
       'a6680000-0000-4000-8000-000000000012',
       'a6680000-0000-4000-8000-000000000013','site-primary',7
     )),
  'exact establishing source/core plus active lifecycle is authoritative');
SELECT media.assert_playback_event_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000012',
  'a6680000-0000-4000-8000-000000000013','site-primary',7,
  'playback_started');

-- Legacy active/active remains accepted by both internal boundaries.
SAVEPOINT active_regression;
SET LOCAL session_replication_role=replica;
SELECT pg_temp.set_source_state('active');
SET LOCAL session_replication_role=origin;
SELECT pg_temp.assert_true(
  (SELECT pg_catalog.count(*)=1
     FROM media.assert_playback_session_authority_v1(
       '40000000-0000-4000-8000-00000000000a',
       'a6680000-0000-4000-8000-000000000012',
       'a6680000-0000-4000-8000-000000000013','site-primary',7
     )),
  'legacy exact active source/core authority remains accepted');
SELECT media.assert_playback_event_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000012',
  'a6680000-0000-4000-8000-000000000013','site-primary',7,
  'playback_started');
ROLLBACK TO SAVEPOINT active_regression;

-- Accepted pending and every non-accepted terminal/reconciliation state remain
-- outside playback authority even when source and core exactly agree.
SAVEPOINT pending_state;
SET LOCAL session_replication_role=replica;
SELECT pg_temp.set_source_state('pending');
SET LOCAL session_replication_role=origin;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM
 media.assert_playback_session_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000012',
  'a6680000-0000-4000-8000-000000000013','site-primary',7)$sql$,
 '23514','accepted pending core/source remains unauthorized');
SELECT pg_temp.assert_sqlstate($sql$SELECT
 media.assert_playback_event_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000012',
  'a6680000-0000-4000-8000-000000000013','site-primary',7,
  'playback_started')$sql$,
 '23514','playback_started rejects accepted pending source/core');
ROLLBACK TO SAVEPOINT pending_state;

SAVEPOINT rejected_state;
SET LOCAL session_replication_role=replica;
SELECT pg_temp.set_source_state('rejected');
SET LOCAL session_replication_role=origin;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM
 media.assert_playback_session_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000012',
  'a6680000-0000-4000-8000-000000000013','site-primary',7)$sql$,
 '23514','rejected source/core remains unauthorized');
ROLLBACK TO SAVEPOINT rejected_state;

SAVEPOINT failed_state;
SET LOCAL session_replication_role=replica;
SELECT pg_temp.set_source_state('failed');
SET LOCAL session_replication_role=origin;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM
 media.assert_playback_session_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000012',
  'a6680000-0000-4000-8000-000000000013','site-primary',7)$sql$,
 '23514','failed source/core remains unauthorized');
ROLLBACK TO SAVEPOINT failed_state;

SAVEPOINT unknown_state;
SET LOCAL session_replication_role=replica;
SELECT pg_temp.set_source_state('unknown');
SET LOCAL session_replication_role=origin;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM
 media.assert_playback_session_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000012',
  'a6680000-0000-4000-8000-000000000013','site-primary',7)$sql$,
 '23514','unknown reconciliation source/core remains unauthorized');
SELECT pg_temp.assert_sqlstate($sql$SELECT
 media.assert_playback_event_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000012',
  'a6680000-0000-4000-8000-000000000013','site-primary',7,
  'playback_started')$sql$,
 '23514','playback_started rejects unknown reconciliation source/core');
ROLLBACK TO SAVEPOINT unknown_state;

SAVEPOINT mismatched_source;
SET LOCAL session_replication_role=replica;
UPDATE media.sessions SET state='active'
 WHERE id='a6680000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role=origin;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM
 media.assert_playback_session_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000012',
  'a6680000-0000-4000-8000-000000000013','site-primary',7)$sql$,
 '23514','core state cannot outrun the durable source result');
ROLLBACK TO SAVEPOINT mismatched_source;

-- Missing, ended and identity-drifted lifecycle rows all fail closed.
SAVEPOINT missing_lifecycle;
SET LOCAL session_replication_role=replica;
DELETE FROM media.session_lifecycle
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role=origin;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM
 media.assert_playback_session_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000012',
  'a6680000-0000-4000-8000-000000000013','site-primary',7)$sql$,
 '23514','missing lifecycle remains unauthorized');
ROLLBACK TO SAVEPOINT missing_lifecycle;

SAVEPOINT ended_lifecycle;
SET LOCAL session_replication_role=replica;
UPDATE media.session_lifecycle SET
 confirmed_state='ended',confirmed_rank=3,
 last_source_event_id='ended-authority-077',
 last_source_event_type='session_ended',
 last_source_request_hash=repeat('e7',32),
 last_source_applied_version=last_source_applied_version+1,
 ended_at=lifecycle_confirmed_at,duration_seconds=1,
 termination_code='normal'
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role=origin;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM
 media.assert_playback_session_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000012',
  'a6680000-0000-4000-8000-000000000013','site-primary',7)$sql$,
 '23514','ended lifecycle cannot start or accept new playback');
SELECT pg_temp.assert_sqlstate($sql$SELECT
 media.assert_playback_event_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000012',
  'a6680000-0000-4000-8000-000000000013','site-primary',7,
  'playback_started')$sql$,
 '23514','playback_started rejects an ended lifecycle');
ROLLBACK TO SAVEPOINT ended_lifecycle;

SAVEPOINT wrong_site;
SET LOCAL session_replication_role=replica;
UPDATE media.session_lifecycle SET site_id='site-wrong'
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role=origin;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM
 media.assert_playback_session_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000012',
  'a6680000-0000-4000-8000-000000000013','site-primary',7)$sql$,
 '23514','wrong lifecycle site remains unauthorized');
ROLLBACK TO SAVEPOINT wrong_site;

SAVEPOINT wrong_epoch;
SET LOCAL session_replication_role=replica;
UPDATE media.session_lifecycle SET deployment_epoch=8
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role=origin;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM
 media.assert_playback_session_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000012',
  'a6680000-0000-4000-8000-000000000013','site-primary',7)$sql$,
 '23514','wrong lifecycle epoch remains unauthorized');
ROLLBACK TO SAVEPOINT wrong_epoch;

SAVEPOINT wrong_provider;
SET LOCAL session_replication_role=replica;
UPDATE media.session_lifecycle SET provider_id='provider-other-077'
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role=origin;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM
 media.assert_playback_session_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000012',
  'a6680000-0000-4000-8000-000000000013','site-primary',7)$sql$,
 '23514','wrong lifecycle provider remains unauthorized');
SELECT pg_temp.assert_sqlstate($sql$SELECT
 media.assert_playback_event_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000012',
  'a6680000-0000-4000-8000-000000000013','site-primary',7,
  'playback_started')$sql$,
 '23514','event authority rejects lifecycle provider drift');
ROLLBACK TO SAVEPOINT wrong_provider;

SAVEPOINT wrong_profile;
SET LOCAL session_replication_role=replica;
UPDATE media.session_lifecycle SET profile_id='profile-other-077'
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role=origin;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM
 media.assert_playback_session_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000012',
  'a6680000-0000-4000-8000-000000000013','site-primary',7)$sql$,
 '23514','wrong lifecycle profile remains unauthorized');
SELECT pg_temp.assert_sqlstate($sql$SELECT
 media.assert_playback_event_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000012',
  'a6680000-0000-4000-8000-000000000013','site-primary',7,
  'playback_started')$sql$,
 '23514','event authority rejects lifecycle profile drift');
ROLLBACK TO SAVEPOINT wrong_profile;

-- Minimal clean local object fixture; production playback APIs own every
-- media asset, playback action, operation, pin, JIT grant and event row below.
SET LOCAL session_replication_role=replica;
INSERT INTO objectstore.objects(
 id,deployment_id,tenant_id,bucket,category,declared_mime,detected_mime,
 byte_size,content_sha256,state,scan_status,created_by,retention_until,
 legal_hold
) VALUES (
 'a7770000-0000-4000-8000-000000000010',
 '30000000-0000-4000-8000-000000000001',
 '40000000-0000-4000-8000-00000000000a',
 'media-assets','media_asset','audio/wav','audio/wav',64,
 decode(repeat('10',32),'hex'),'available','clean',
 '95000000-0000-4000-8000-00000000000a',
 pg_catalog.clock_timestamp()+interval '1 day',false
);
INSERT INTO objectstore.scan_results(
 id,deployment_id,tenant_id,object_id,engine,engine_version,
 signature_version,result,result_code,scanned_at
) VALUES (
 'a7770000-0000-4000-8000-000000000011',
 '30000000-0000-4000-8000-000000000001',
 '40000000-0000-4000-8000-00000000000a',
 'a7770000-0000-4000-8000-000000000010',
 'clamav','1.0','2026-08-31','clean','clean',
 pg_catalog.clock_timestamp()-interval '1 second'
);
SET LOCAL session_replication_role=origin;

SELECT set_config('app.request_id',
         'a7770000-0000-4000-8000-000000000050',true),
       set_config('app.m77_registered_at',
         pg_catalog.date_trunc(
           'microseconds',pg_catalog.clock_timestamp()
         )::text,true);
SET SESSION AUTHORIZATION m77_control_login;
SET LOCAL ROLE svc_control_api;
SELECT * FROM media.register_media_asset_v1(
  '40000000-0000-4000-8000-00000000000a','site-primary',7,
  'a7770000-0000-4000-8000-000000000012',
  'a7770000-0000-4000-8000-000000000010',
  'a7770000-0000-4000-8000-000000000011','audio',
  'a7770000-0000-4000-8000-000000000013',
  current_setting('app.m77_registered_at')::timestamptz
) \gset m77_asset_
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(:'m77_asset_decision'='registered',
  '077 clean audio asset registers through the control API');

SELECT set_config('app.tenant_id','',true),
       set_config('app.request_id',
         'a7770000-0000-4000-8000-000000000051',true);
SET LOCAL ROLE owner_media;
SELECT * FROM media.rotate_playback_grant_key_v1(NULL::integer,77)
  \gset m77_key_
RESET ROLE;
SELECT set_config('app.tenant_id',
         '40000000-0000-4000-8000-00000000000a',true);
SELECT pg_temp.assert_true(
  :'m77_key_decision'='activated'
  AND :'m77_key_active_hmac_key_version'::integer=77,
  '077 provisions one test-only active JIT key metadata version');

-- Full reviewed establishing path: accept -> request -> pin -> v3/JIT claim.
SELECT set_config('app.request_id',
         'a7770000-0000-4000-8000-000000000052',true),
       set_config('app.m77_accepted_at',
         pg_catalog.date_trunc(
           'microseconds',pg_catalog.clock_timestamp()
         )::text,true);
SET SESSION AUTHORIZATION m77_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT * FROM media.accept_playback_action_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7770000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000012',
 'a6680000-0000-4000-8000-000000000013',
 'a7770000-0000-4000-8000-000000000012',
 'a7770000-0000-4000-8000-000000000021',
 'idem_establishing_action_077',decode(repeat('21',32),'hex'),
 pg_catalog.jsonb_build_object(
   'schema_version',1,
   'playback_action_id','a7770000-0000-4000-8000-000000000020',
   'source_session_action_id','a6680000-0000-4000-8000-000000000012',
   'session_id','a6680000-0000-4000-8000-000000000013',
   'asset_id','a7770000-0000-4000-8000-000000000012',
   'media_kind','audio',
   'policy_snapshot_id','a7770000-0000-4000-8000-000000000013',
   'authorization_evidence_id','a7770000-0000-4000-8000-000000000022'
 ),current_setting('app.m77_accepted_at')::timestamptz
) \gset m77_action_
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(:'m77_action_decision'='accepted',
  'establishing source/core accepts playback action');

SELECT set_config('app.request_id',
         'a7770000-0000-4000-8000-000000000053',true),
       set_config('app.m77_requested_at',
         pg_catalog.date_trunc(
           'microseconds',pg_catalog.clock_timestamp()
         )::text,true);
SET SESSION AUTHORIZATION m77_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT * FROM media.request_playback_operation_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7770000-0000-4000-8000-000000000030',
 'a7770000-0000-4000-8000-000000000020',
 'a7770000-0000-4000-8000-000000000031',
 'a7770000-0000-4000-8000-000000000032','play',
 'idem_establishing_operation_077',decode(repeat('31',32),'hex'),
 decode(repeat('32',32),'hex'),pg_catalog.jsonb_build_object(
   'schema_version',1,
   'operation_id','a7770000-0000-4000-8000-000000000030',
   'playback_action_id','a7770000-0000-4000-8000-000000000020',
   'asset_id','a7770000-0000-4000-8000-000000000012',
   'operation','play',
   'grant_id','a7770000-0000-4000-8000-000000000033',
   'expected_action_version',1
 ),current_setting('app.m77_requested_at')::timestamptz
) \gset m77_operation_
SELECT * FROM media.pin_playback_grant_key_version_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7770000-0000-4000-8000-000000000030',
 'a7770000-0000-4000-8000-000000000020',
 'a7770000-0000-4000-8000-000000000012',
 'a7770000-0000-4000-8000-000000000031',
 decode(repeat('32',32),'hex'),
 'a7770000-0000-4000-8000-000000000033'
) \gset m77_pin_
SELECT set_config('app.request_id',
         'a7770000-0000-4000-8000-000000000054',true);
SELECT * FROM media.claim_playback_operation_with_jit_grant_v3(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7770000-0000-4000-8000-000000000030',
 'a7770000-0000-4000-8000-000000000020',
 'a7770000-0000-4000-8000-000000000012',
 'a7770000-0000-4000-8000-000000000031',
 decode(repeat('32',32),'hex'),
 'a7770000-0000-4000-8000-000000000033',
 decode(repeat('34',32),'hex'),'v1',77,
 decode(repeat('35',32),'hex'),'idem_establishing_grant_077'
) \gset m77_claim_
RESET ROLE;
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
  :'m77_operation_decision'='requested'
  AND :'m77_pin_decision'='pinned'
  AND :'m77_pin_pinned_hmac_key_version'::integer=77
  AND :'m77_claim_decision'='claimed'
  AND (SELECT state='executing' AND grant_id=
         'a7770000-0000-4000-8000-000000000033'
       FROM media.playback_operations
      WHERE id='a7770000-0000-4000-8000-000000000030')
  AND (SELECT state='play_executing'
       FROM media.playback_actions
      WHERE id='a7770000-0000-4000-8000-000000000020')
  AND (SELECT pg_catalog.count(*)=1
       FROM media.asset_grants
      WHERE id='a7770000-0000-4000-8000-000000000033'
        AND purpose='xms_playback_fetch'
        AND hmac_key_version=77),
  'establishing parity reaches one pinned and claimed JIT playback effect');

-- The event helper is exercised through its public caller after the JIT
-- claim. playback_started still requires an active exact lifecycle.
SELECT set_config('app.request_id',
         'a7770000-0000-4000-8000-000000000055',true),
       set_config('app.m77_event_at',
         pg_catalog.date_trunc(
           'microseconds',pg_catalog.clock_timestamp()
         )::text,true);
SET SESSION AUTHORIZATION m77_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT * FROM media.apply_playback_event_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7770000-0000-4000-8000-000000000040',
 'a7770000-0000-4000-8000-000000000020',NULL,
 decode(repeat('40',32),'hex'),pg_catalog.jsonb_build_object(
   'schema_version',1,
   'event_id','a7770000-0000-4000-8000-000000000040',
   'playback_action_id','a7770000-0000-4000-8000-000000000020',
   'event_type','playback_started',
   'occurred_at',pg_catalog.to_char(
      current_setting('app.m77_event_at')::timestamptz,
      'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
   ),
   'authentication_evidence_id','a7770000-0000-4000-8000-000000000041',
   'evidence_id','a7770000-0000-4000-8000-000000000042'
 ),current_setting('app.m77_event_at')::timestamptz
) \gset m77_event_
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(
  :'m77_event_decision'='applied'
  AND (SELECT state='playing'
       FROM media.playback_actions
      WHERE id='a7770000-0000-4000-8000-000000000020')
  AND (SELECT pg_catalog.count(*)=1
       FROM media.playback_events
      WHERE id='a7770000-0000-4000-8000-000000000040'
        AND event_type='playback_started'),
  'establishing parity authorizes one active-lifecycle playback_started event');

-- Force a second pending play through the pre-effect conflict path. Both JIT
-- v2 authority predicates execute and must terminalize rather than mint a
-- grant when the canonical source/core state is pending.
SAVEPOINT jit_pending_attack;
SELECT set_config('app.request_id',
         'a7770000-0000-4000-8000-000000000060',true);
SET SESSION AUTHORIZATION m77_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT * FROM media.accept_playback_action_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7770000-0000-4000-8000-000000000061',
 'a6680000-0000-4000-8000-000000000012',
 'a6680000-0000-4000-8000-000000000013',
 'a7770000-0000-4000-8000-000000000012',
 'a7770000-0000-4000-8000-000000000062',
 'idem_pending_jit_action_077',decode(repeat('61',32),'hex'),
 pg_catalog.jsonb_build_object(
   'schema_version',1,
   'playback_action_id','a7770000-0000-4000-8000-000000000061',
   'source_session_action_id','a6680000-0000-4000-8000-000000000012',
   'session_id','a6680000-0000-4000-8000-000000000013',
   'asset_id','a7770000-0000-4000-8000-000000000012',
   'media_kind','audio',
   'policy_snapshot_id','a7770000-0000-4000-8000-000000000013',
   'authorization_evidence_id','a7770000-0000-4000-8000-000000000063'
 ),pg_catalog.date_trunc('microseconds',pg_catalog.clock_timestamp())
);
SELECT set_config('app.request_id',
         'a7770000-0000-4000-8000-000000000064',true);
SELECT * FROM media.request_playback_operation_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7770000-0000-4000-8000-000000000065',
 'a7770000-0000-4000-8000-000000000061',
 'a7770000-0000-4000-8000-000000000066',
 'a7770000-0000-4000-8000-000000000067','play',
 'idem_pending_jit_operation_077',decode(repeat('65',32),'hex'),
 decode(repeat('66',32),'hex'),pg_catalog.jsonb_build_object(
   'schema_version',1,
   'operation_id','a7770000-0000-4000-8000-000000000065',
   'playback_action_id','a7770000-0000-4000-8000-000000000061',
   'asset_id','a7770000-0000-4000-8000-000000000012',
   'operation','play',
   'grant_id','a7770000-0000-4000-8000-000000000068',
   'expected_action_version',1
 ),pg_catalog.date_trunc('microseconds',pg_catalog.clock_timestamp())
);
SELECT * FROM media.pin_playback_grant_key_version_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7770000-0000-4000-8000-000000000065',
 'a7770000-0000-4000-8000-000000000061',
 'a7770000-0000-4000-8000-000000000012',
 'a7770000-0000-4000-8000-000000000066',
 decode(repeat('66',32),'hex'),
 'a7770000-0000-4000-8000-000000000068'
);
RESET ROLE;
RESET SESSION AUTHORIZATION;
SET LOCAL session_replication_role=replica;
SELECT pg_temp.set_source_state('pending');
SET LOCAL session_replication_role=origin;
SELECT set_config('app.request_id',
         'a7770000-0000-4000-8000-000000000069',true);
SET SESSION AUTHORIZATION m77_gateway_login;
SET LOCAL ROLE svc_media_gateway;
SELECT * FROM media.claim_playback_operation_with_jit_grant_v3(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7770000-0000-4000-8000-000000000065',
 'a7770000-0000-4000-8000-000000000061',
 'a7770000-0000-4000-8000-000000000012',
 'a7770000-0000-4000-8000-000000000066',
 decode(repeat('66',32),'hex'),
 'a7770000-0000-4000-8000-000000000068',
 decode(repeat('68',32),'hex'),'v1',77,
 decode(repeat('69',32),'hex'),'idem_pending_jit_grant_077'
) \gset m77_pending_jit_
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(
  :'m77_pending_jit_decision'='pre_effect_rejected'
  AND (:'m77_pending_jit_result_document'::jsonb->>'canonical_error')=
        'media_state_conflict'
  AND NOT EXISTS (
    SELECT 1 FROM media.asset_grants
     WHERE id='a7770000-0000-4000-8000-000000000068'
  )
  AND (SELECT state='completed' AND grant_id IS NULL
       FROM media.playback_operations
      WHERE id='a7770000-0000-4000-8000-000000000065'),
  'both JIT predicates reject pending parity without minting a grant');
ROLLBACK TO SAVEPOINT jit_pending_attack;

SELECT pg_temp.assert_true(
  (SELECT state='establishing' AND NOT reconciliation_required
     FROM media.sessions
    WHERE id='a6680000-0000-4000-8000-000000000013')
  AND (SELECT result_document->>'session_state'='establishing'
     FROM media.session_actions
    WHERE id='a6680000-0000-4000-8000-000000000012')
  AND (SELECT confirmed_state='active' AND site_id='site-primary'
       AND deployment_epoch=7 AND provider_id='dialogic_xms'
       AND profile_id='dialogic_xms_2_public_call_resource'
     FROM media.session_lifecycle
    WHERE session_id='a6680000-0000-4000-8000-000000000013'),
  '077 attacks leave the exact establishing/active authority fixture intact');

ROLLBACK;

-- The reviewed 069 authority fixture commits its nested 068 source chain
-- before this attack transaction begins. Remove that exact committed baseline
-- after the rollback so later concurrency suites receive the same sterile
-- database they had before 077. Test-owned a777 rows and constrained roles
-- were already removed by the rollback above.
BEGIN;
SET LOCAL session_replication_role=replica;
DELETE FROM media.session_leg_quality
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_leg_quality_observations
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_leg_rtcp
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_leg_rtcp_observations
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_legs
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_leg_authority_events
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_quality
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_quality_observations
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_lifecycle
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_lifecycle_events
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.xms_provider_events
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.xms_session_bindings
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.xms_effect_operations
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_attempts
 WHERE source_action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.sessions
 WHERE source_action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.reconciliation_items
 WHERE action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.semantic_quarantines
 WHERE action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.session_actions
 WHERE id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.delivery_intents
 WHERE id='a6680000-0000-4000-8000-000000000011';
DELETE FROM media.dmd_trigger_receipts
 WHERE id='a6680000-0000-4000-8000-000000000010';
DELETE FROM media.identity_registry
 WHERE action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM messaging.outbox
 WHERE aggregate_id='a6680000-0000-4000-8000-000000000012';
COMMIT;
