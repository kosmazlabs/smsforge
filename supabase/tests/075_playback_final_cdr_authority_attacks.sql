\set ON_ERROR_STOP on

-- Rebuild the exact committed N-1 causal projection after earlier numbered
-- suites have cleaned their shared a667 lifecycle fixture.  The attack
-- transaction below rolls back while this fixture remains for concurrency.
\ir playback-final-cdr-authority-upgrade-fixture.sql

BEGIN;

SELECT set_config('app.deployment_id',
         '30000000-0000-4000-8000-000000000001',true),
       set_config('app.tenant_id',
         '40000000-0000-4000-8000-00000000000a',true),
       set_config('app.actor_id',
         '95000000-0000-4000-8000-00000000000a',true),
       set_config('app.request_id',
         'a6750000-0000-4000-8000-000000000049',true);

CREATE ROLE m75_gateway_login LOGIN INHERIT NOSUPERUSER NOCREATEDB
  NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE m75_billing_login LOGIN INHERIT NOSUPERUSER NOCREATEDB
  NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE m75_archive_login LOGIN INHERIT NOSUPERUSER NOCREATEDB
  NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE m75_multi_login LOGIN INHERIT NOSUPERUSER NOCREATEDB
  NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE m75_bypass_login LOGIN INHERIT NOSUPERUSER NOCREATEDB
  NOCREATEROLE NOREPLICATION BYPASSRLS;
GRANT svc_media_gateway TO m75_gateway_login,m75_multi_login,
  m75_bypass_login;
GRANT svc_billing TO m75_billing_login,m75_multi_login;
GRANT svc_archive TO m75_archive_login;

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

CREATE FUNCTION pg_temp.assert_error(
  statement text,expected_state text,expected_message text,description text
) RETURNS void LANGUAGE plpgsql AS $function$
DECLARE actual_state text; actual_message text;
BEGIN
  BEGIN EXECUTE statement;
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS actual_state=RETURNED_SQLSTATE,
      actual_message=MESSAGE_TEXT;
  END;
  IF actual_state IS DISTINCT FROM expected_state
     OR actual_message IS DISTINCT FROM expected_message THEN
    RAISE EXCEPTION
      'assertion failed: % expected %/%, got %/%',description,
      expected_state,expected_message,COALESCE(actual_state,'none'),
      COALESCE(actual_message,'none');
  END IF;
END
$function$;

CREATE TEMP TABLE m75_evidence(value jsonb NOT NULL) ON COMMIT DROP;
INSERT INTO m75_evidence
SELECT pg_catalog.jsonb_build_object(
  'schema_version',1,
  'provider_record_identity_token',
    pg_catalog.concat('tok_',pg_catalog.repeat('a',16)),
  'vendor_semantic_sha256',repeat('a1',32),
  'source_artifact_sha256',repeat('a2',32),
  'provider_occurred_at',media.cdr_timestamp_v1(
    pg_catalog.date_trunc('microseconds',statement_timestamp())
  ),
  'authentication_evidence_id',
    'a6670000-0000-4000-8000-000000000045',
  'cdr_evidence_id','a6750000-0000-4000-8000-000000000052'
);
GRANT SELECT ON m75_evidence TO svc_media_gateway;

SELECT pg_temp.assert_true(
  (SELECT relation.relrowsecurity AND relation.relforcerowsecurity
     FROM pg_catalog.pg_class AS relation
     JOIN pg_catalog.pg_namespace AS namespace
       ON namespace.oid=relation.relnamespace
    WHERE namespace.nspname='media'
      AND relation.relname='playback_final_cdr_authorizations')
  AND NOT EXISTS (
    SELECT role_name FROM pg_catalog.unnest(ARRAY[
      'anon','authenticated','service_role','svc_media_gateway',
      'svc_billing','svc_archive'
    ]::text[]) AS role_name
     WHERE pg_catalog.has_table_privilege(
       role_name,'media.playback_final_cdr_authorizations',
       'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
     )
  )
  AND NOT pg_catalog.has_function_privilege(
    'svc_media_gateway',
    'media.apply_session_cdr_v1(uuid,text,bigint,uuid,uuid,uuid,jsonb)',
    'EXECUTE'
  )
  AND pg_catalog.has_function_privilege(
    'svc_media_gateway',
    'media.apply_completed_playback_final_cdr_v1(uuid,uuid,uuid,uuid,jsonb)',
    'EXECUTE'
  )
  AND NOT pg_catalog.has_function_privilege(
    'svc_billing',
    'media.apply_completed_playback_final_cdr_v1(uuid,uuid,uuid,uuid,jsonb)',
    'EXECUTE'
  )
  AND NOT pg_catalog.has_function_privilege(
    'svc_media_gateway',
    'messaging.lock_media_outbox_rows_v1(uuid,uuid,uuid[])','EXECUTE'
  )
  AND pg_catalog.has_function_privilege(
    'owner_media',
    'messaging.lock_media_outbox_rows_v1(uuid,uuid,uuid[])','EXECUTE'
  )
  AND NOT pg_catalog.has_table_privilege(
    'owner_media','messaging.outbox','UPDATE'
  )
  AND NOT pg_catalog.has_table_privilege(
    'owner_media','messaging.outbox','DELETE'
  ),
  '075 is FORCE-RLS/RPC-only and raw 069 plus lock helper stay private');

SELECT pg_temp.assert_true(
  pg_catalog.encode(media.playback_final_cdr_evidence_hash_v1(
    pg_catalog.jsonb_build_object(
      'schema_version',1,
      'provider_record_identity_token',
        pg_catalog.concat('tok_','01234567','89abcdef'),
      'vendor_semantic_sha256',pg_catalog.encode(extensions.digest(
        pg_catalog.convert_to('vendor-semantic-final','UTF8'),'sha256'
      ),'hex'),
      'source_artifact_sha256',pg_catalog.encode(extensions.digest(
        pg_catalog.convert_to('source-artifact-final','UTF8'),'sha256'
      ),'hex'),
      'provider_occurred_at','2026-08-28T09:10:10.123456Z',
      'authentication_evidence_id',
        '00000000-0000-4000-8000-000000000007',
      'cdr_evidence_id','00000000-0000-4000-8000-000000000008'
    )
  ),'hex')='03044d0b9eb9b421859d03c51df2423d4904fdfb9e22f56fab58b89aead84260',
  'PostgreSQL evidence hash matches the cross-runtime golden');

SET LOCAL ROLE anon;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM
 media.apply_completed_playback_final_cdr_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000050',
  'a6750000-0000-4000-8000-000000000051','{}')$sql$,
 '42501','anon cannot execute the write RPC');
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM
 media.playback_final_cdr_authorizations$sql$,
 '42501','anon cannot read the authorization table');
RESET ROLE;

SET LOCAL ROLE service_role;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM
 media.lookup_playback_final_cdr_authorization_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000051')$sql$,
 '42501','service_role cannot execute the readback RPC');
RESET ROLE;

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM
 media.apply_session_cdr_v1(
  '40000000-0000-4000-8000-00000000000a','site-primary',7,
  'a6670000-0000-4000-8000-000000000013',
  'a6750000-0000-4000-8000-000000000050',
  'a6750000-0000-4000-8000-000000000051','{}')$sql$,
 '42501','gateway cannot bypass playback causality through raw 069');
SELECT pg_temp.assert_sqlstate($sql$SELECT
 messaging.lock_media_outbox_rows_v1(
  '30000000-0000-4000-8000-000000000001',
  '40000000-0000-4000-8000-00000000000a',
  ARRAY['a6750000-0000-4000-8000-000000000031'::uuid])$sql$,
 '42501','gateway cannot call the owner-only outbox lock helper');
SELECT pg_temp.assert_sqlstate($sql$SELECT result.*
 FROM m75_evidence,LATERAL
 media.apply_completed_playback_final_cdr_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000050',
  'a6750000-0000-4000-8000-000000000051',m75_evidence.value) AS result$sql$,
 '42501','privileged migration session cannot spoof gateway with SET ROLE');
RESET ROLE;

SET SESSION AUTHORIZATION m75_bypass_login;
SELECT pg_temp.assert_sqlstate($sql$SELECT result.*
 FROM m75_evidence,LATERAL
 media.apply_completed_playback_final_cdr_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000050',
  'a6750000-0000-4000-8000-000000000051',m75_evidence.value) AS result$sql$,
 '42501','BYPASSRLS login cannot enter the runtime writer boundary');
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION m75_multi_login;
SET ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate($sql$SELECT result.*
 FROM m75_evidence,LATERAL
 media.apply_completed_playback_final_cdr_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000050',
  'a6750000-0000-4000-8000-000000000051',m75_evidence.value) AS result$sql$,
 '42501','SET ROLE requires one exact direct runtime membership');
RESET ROLE;
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION m75_billing_login;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM
 media.apply_completed_playback_final_cdr_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000050',
  'a6750000-0000-4000-8000-000000000051','{}')$sql$,
 '42501','billing is read-only at the playback CDR boundary');
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION m75_archive_login;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM
 media.apply_completed_playback_final_cdr_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000050',
  'a6750000-0000-4000-8000-000000000051','{}')$sql$,
 '42501','archive is read-only at the playback CDR boundary');
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION m75_gateway_login;
SELECT pg_temp.assert_sqlstate($sql$SELECT result.*
 FROM m75_evidence, LATERAL
 media.apply_completed_playback_final_cdr_v1(
  '40000000-0000-4000-8000-00000000000b',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000050',
  'a6750000-0000-4000-8000-000000000051',m75_evidence.value) AS result$sql$,
 '42501','write RPC rejects a cross-tenant scope');
SELECT pg_temp.assert_sqlstate($sql$SELECT result.*
 FROM m75_evidence, LATERAL
 media.apply_completed_playback_final_cdr_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000099',
  'a6750000-0000-4000-8000-000000000050',
  'a6750000-0000-4000-8000-000000000051',m75_evidence.value) AS result$sql$,
 'P0002','write RPC rejects an unknown operation');
SELECT pg_temp.assert_sqlstate($sql$SELECT result.*
 FROM m75_evidence, LATERAL
 media.apply_completed_playback_final_cdr_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000050',
  'a6750000-0000-4000-8000-000000000050',m75_evidence.value) AS result$sql$,
 '22023','write RPC rejects equal CDR event and record identities');
RESET SESSION AUTHORIZATION;

-- Every non-successful or non-play terminal branch fails before CDR state.
SAVEPOINT unknown_operation;
SET LOCAL session_replication_role=replica;
UPDATE media.playback_operations SET state='unknown',result_hash=NULL,
 result_document=NULL,result_outbox_payload_sha256=NULL,completed_at=NULL,
 updated_at=claimed_at
 WHERE id='a6750000-0000-4000-8000-000000000040';
UPDATE media.playback_actions SET state='unknown',
 reconciliation_required=true,canonical_error='playback_outcome_unknown',
 updated_at=(SELECT claimed_at FROM media.playback_operations
              WHERE id='a6750000-0000-4000-8000-000000000040')
 WHERE id='a6750000-0000-4000-8000-000000000030';
SET LOCAL session_replication_role=origin;
SET SESSION AUTHORIZATION m75_gateway_login;
SELECT pg_temp.assert_sqlstate($sql$SELECT result.*
 FROM m75_evidence,LATERAL media.apply_completed_playback_final_cdr_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000070',
  'a6750000-0000-4000-8000-000000000071',m75_evidence.value) AS result$sql$,
 '23514','unknown operation cannot create a final CDR');
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT unknown_operation;

SAVEPOINT failed_operation;
SET LOCAL session_replication_role=replica;
UPDATE media.playback_operations SET
 result_document=pg_catalog.jsonb_build_object(
  'schema_version',1,'operation_id',id,'outcome','failed',
  'playback_state','failed','canonical_error','integration_timeout',
  'reconciliation_required',false),
 result_hash=media.playback_result_hash_v1(pg_catalog.jsonb_build_object(
  'schema_version',1,'operation_id',id,'outcome','failed',
  'playback_state','failed','canonical_error','integration_timeout',
  'reconciliation_required',false),'play')
 WHERE id='a6750000-0000-4000-8000-000000000040';
UPDATE media.playback_actions SET state='failed',
 reconciliation_required=false,canonical_error='integration_timeout'
 WHERE id='a6750000-0000-4000-8000-000000000030';
SET LOCAL session_replication_role=origin;
SET SESSION AUTHORIZATION m75_gateway_login;
SELECT pg_temp.assert_sqlstate($sql$SELECT result.*
 FROM m75_evidence,LATERAL media.apply_completed_playback_final_cdr_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000072',
  'a6750000-0000-4000-8000-000000000073',m75_evidence.value) AS result$sql$,
 '23514','failed operation cannot create a final CDR');
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT failed_operation;

SAVEPOINT query_operation;
SET LOCAL session_replication_role=replica;
UPDATE media.playback_operations SET operation_kind='query',grant_id=NULL,
 pinned_hmac_key_version=NULL,
 request_document=pg_catalog.jsonb_build_object(
  'schema_version',1,'operation_id',id,
  'playback_action_id',playback_action_id,'operation','query',
  'asset_id',asset_id,'grant_id',NULL,'expected_action_version',1)
 WHERE id='a6750000-0000-4000-8000-000000000040';
SET LOCAL session_replication_role=origin;
SET SESSION AUTHORIZATION m75_gateway_login;
SELECT pg_temp.assert_sqlstate($sql$SELECT result.*
 FROM m75_evidence,LATERAL media.apply_completed_playback_final_cdr_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000074',
  'a6750000-0000-4000-8000-000000000075',m75_evidence.value) AS result$sql$,
 '23514','query operation cannot create a final CDR');
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT query_operation;

SAVEPOINT stop_operation;
SET LOCAL session_replication_role=replica;
UPDATE media.playback_operations SET operation_kind='stop',grant_id=NULL,
 pinned_hmac_key_version=NULL,
 request_document=pg_catalog.jsonb_build_object(
  'schema_version',1,'operation_id',id,
  'playback_action_id',playback_action_id,'operation','stop',
  'asset_id',asset_id,'grant_id',NULL,'expected_action_version',1),
 result_document=pg_catalog.jsonb_build_object(
  'schema_version',1,'operation_id',id,'outcome','succeeded',
  'playback_state','stopped','canonical_error',NULL,
  'reconciliation_required',false),
 result_hash=media.playback_result_hash_v1(pg_catalog.jsonb_build_object(
  'schema_version',1,'operation_id',id,'outcome','succeeded',
  'playback_state','stopped','canonical_error',NULL,
  'reconciliation_required',false),'stop')
 WHERE id='a6750000-0000-4000-8000-000000000040';
UPDATE media.playback_actions SET state='stopped'
 WHERE id='a6750000-0000-4000-8000-000000000030';
SET LOCAL session_replication_role=origin;
SET SESSION AUTHORIZATION m75_gateway_login;
SELECT pg_temp.assert_sqlstate($sql$SELECT result.*
 FROM m75_evidence,LATERAL media.apply_completed_playback_final_cdr_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000076',
  'a6750000-0000-4000-8000-000000000077',m75_evidence.value) AS result$sql$,
 '23514','stop operation cannot create a final CDR');
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT stop_operation;

SELECT pg_temp.assert_true(
  NOT EXISTS(SELECT 1 FROM media.cdr_records
    WHERE cdr_record_id IN (
      'a6750000-0000-4000-8000-000000000071',
      'a6750000-0000-4000-8000-000000000073',
      'a6750000-0000-4000-8000-000000000075',
      'a6750000-0000-4000-8000-000000000077'))
  AND NOT EXISTS(SELECT 1
    FROM media.playback_final_cdr_authorizations),
  'unknown failed query and stop attacks leave zero new CDR/auth rows');

-- A validly stored N-1 CDR without an authorization can never gain one.
CREATE TEMP TABLE m75_preexisting_evidence(value jsonb NOT NULL)
ON COMMIT DROP;
INSERT INTO m75_preexisting_evidence
SELECT pg_catalog.jsonb_build_object(
  'schema_version',1,
  'provider_record_identity_token',
    pg_catalog.concat('tok_',pg_catalog.repeat('c',16)),
  'vendor_semantic_sha256',repeat('d1',32),
  'source_artifact_sha256',repeat('d2',32),
  'provider_occurred_at',media.cdr_timestamp_v1(
    lifecycle.ended_at::timestamptz
  ),
  'authentication_evidence_id',
    'a6670000-0000-4000-8000-000000000045',
  'cdr_evidence_id','a6750000-0000-4000-8000-000000000062'
 )
 FROM media.session_lifecycle AS lifecycle
 WHERE lifecycle.session_id='a6670000-0000-4000-8000-000000000013';
GRANT SELECT ON m75_preexisting_evidence TO svc_media_gateway;
SET SESSION AUTHORIZATION m75_gateway_login;
SELECT pg_temp.assert_sqlstate($sql$SELECT result.*
 FROM m75_preexisting_evidence,LATERAL
 media.apply_completed_playback_final_cdr_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000060',
  'a6750000-0000-4000-8000-000000000061',
  m75_preexisting_evidence.value) AS result$sql$,
 '23514','pre-existing CDR cannot gain a retroactive authorization');
RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(
  (SELECT pg_catalog.count(*)=1 FROM media.cdr_records
    WHERE cdr_record_id='a6750000-0000-4000-8000-000000000061')
  AND NOT EXISTS(SELECT 1
    FROM media.playback_final_cdr_authorizations),
  'retroactive authorization rejection preserves original CDR only');

-- Time and authenticated-source evidence remain explicit and bounded.
CREATE TEMP TABLE m75_time_attacks ON COMMIT DROP AS
SELECT
  media.cdr_timestamp_v1(operation.completed_at-interval '1 microsecond')
    AS before_operation_completion,
  media.cdr_timestamp_v1(
    lifecycle.ended_at::timestamptz-interval '1 microsecond'
  ) AS before_session_end,
  media.cdr_timestamp_v1(statement_timestamp()+interval '1 day')
    AS after_database_receipt
FROM media.playback_operations AS operation
JOIN media.playback_actions AS action
  ON (action.deployment_id,action.tenant_id,action.id)=(
    operation.deployment_id,operation.tenant_id,
    operation.playback_action_id
  )
JOIN media.session_lifecycle AS lifecycle
  ON (lifecycle.deployment_id,lifecycle.tenant_id,lifecycle.session_id)=(
    action.deployment_id,action.tenant_id,action.session_id
  )
WHERE operation.id='a6750000-0000-4000-8000-000000000040';
GRANT SELECT ON m75_time_attacks TO svc_media_gateway;

SELECT pg_temp.assert_true(
  (SELECT operation.completed_at<lifecycle.ended_at::timestamptz
     AND (SELECT before_session_end::timestamptz
            FROM m75_time_attacks)>=operation.completed_at
     FROM media.playback_operations AS operation
     JOIN media.playback_actions AS action
       ON (action.deployment_id,action.tenant_id,action.id)=(
         operation.deployment_id,operation.tenant_id,
         operation.playback_action_id
       )
     JOIN media.session_lifecycle AS lifecycle
       ON (lifecycle.deployment_id,lifecycle.tenant_id,
           lifecycle.session_id)=(
         action.deployment_id,action.tenant_id,action.session_id
       )
    WHERE operation.id='a6750000-0000-4000-8000-000000000040'),
  'time regression fixture has op <= candidate < strict session end gap');

SET SESSION AUTHORIZATION m75_gateway_login;
SELECT pg_temp.assert_sqlstate($sql$SELECT result.* FROM m75_evidence,
 LATERAL media.apply_completed_playback_final_cdr_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000078',
  'a6750000-0000-4000-8000-000000000079',
  jsonb_set(m75_evidence.value,'{provider_occurred_at}',to_jsonb(
    (SELECT before_operation_completion FROM m75_time_attacks))))
    AS result$sql$,
 '23514','provider time before playback completion is rejected');
SELECT pg_temp.assert_error($sql$SELECT result.* FROM m75_evidence,
 LATERAL media.apply_completed_playback_final_cdr_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000083',
  'a6750000-0000-4000-8000-000000000084',
  jsonb_set(m75_evidence.value,'{provider_occurred_at}',to_jsonb(
    (SELECT before_session_end FROM m75_time_attacks)))) AS result$sql$,
 '23514','playback final CDR durable authority conflict',
 'provider time before ended lifecycle is rejected');
SELECT pg_temp.assert_sqlstate($sql$SELECT result.* FROM m75_evidence,
 LATERAL media.apply_completed_playback_final_cdr_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000085',
  'a6750000-0000-4000-8000-000000000086',
  jsonb_set(m75_evidence.value,'{provider_occurred_at}',to_jsonb(
    (SELECT after_database_receipt FROM m75_time_attacks)))) AS result$sql$,
 '22023','provider time after database receipt is rejected');
SELECT pg_temp.assert_sqlstate($sql$SELECT result.* FROM m75_evidence,
 LATERAL media.apply_completed_playback_final_cdr_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000080',
  'a6750000-0000-4000-8000-000000000081',
  jsonb_set(m75_evidence.value,'{authentication_evidence_id}',
    '"a6750000-0000-4000-8000-000000000082"')) AS result$sql$,
 '23514','unbound source authentication evidence is rejected');
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
  NOT EXISTS(SELECT 1 FROM media.cdr_records
    WHERE cdr_record_id IN (
      'a6750000-0000-4000-8000-000000000079',
      'a6750000-0000-4000-8000-000000000081',
      'a6750000-0000-4000-8000-000000000084',
      'a6750000-0000-4000-8000-000000000086'))
  AND NOT EXISTS(SELECT 1
    FROM media.playback_final_cdr_authorizations),
  'all time and authentication attacks rollback CDR and authorization');

SET SESSION AUTHORIZATION m75_gateway_login;
SELECT result.* FROM m75_evidence,LATERAL
 media.apply_completed_playback_final_cdr_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000050',
  'a6750000-0000-4000-8000-000000000051',m75_evidence.value) AS result
\gset applied_
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
  :'applied_decision'='applied'
  AND (:'applied_authorization_document'::jsonb->>'cdr_event_id')=
      'a6750000-0000-4000-8000-000000000050'
  AND (:'applied_authorization_document'::jsonb->>'cdr_record_id')=
      'a6750000-0000-4000-8000-000000000051'
  AND (:'applied_authorization_document'::jsonb->>'action_fence_version')
      ::bigint=4
  AND (:'applied_authorization_document'::jsonb->>'operation_completed_at')
      ::timestamptz<=(:'applied_authorization_document'::jsonb
        ->>'session_ended_at')::timestamptz
  AND (:'applied_authorization_document'::jsonb->>'session_ended_at')
      ::timestamptz<=(:'applied_authorization_document'::jsonb
        ->>'authorized_at')::timestamptz
  AND EXISTS(
    SELECT 1
      FROM media.playback_operations AS operation
      JOIN media.playback_actions AS action
        ON (action.deployment_id,action.tenant_id,action.id)=(
          operation.deployment_id,operation.tenant_id,
          operation.playback_action_id
        )
      JOIN media.session_lifecycle AS lifecycle
        ON (lifecycle.deployment_id,lifecycle.tenant_id,
            lifecycle.session_id)=(
          action.deployment_id,action.tenant_id,action.session_id
        )
      JOIN media.cdr_records AS cdr
        ON (cdr.deployment_id,cdr.tenant_id,cdr.session_id)=(
          action.deployment_id,action.tenant_id,action.session_id
        )
     WHERE operation.id='a6750000-0000-4000-8000-000000000040'
       AND cdr.cdr_record_id='a6750000-0000-4000-8000-000000000051'
       AND operation.completed_at<=lifecycle.ended_at::timestamptz
       AND lifecycle.ended_at::timestamptz<=cdr.provider_occurred_at
       AND cdr.provider_occurred_at<=cdr.received_at
       AND cdr.received_at=(
         :'applied_authorization_document'::jsonb->>'authorized_at'
       )::timestamptz
  )
  AND (SELECT pg_catalog.array_agg(key ORDER BY key)=ARRAY[
    'action_fence_version','authorized_at','cdr_event_id',
    'cdr_evidence_document_sha256','cdr_outbox_sha256','cdr_record_id',
    'deployment_epoch','deployment_id','lifecycle_source_applied_version',
    'lifecycle_source_event_id','lifecycle_source_request_sha256',
    'media_kind','operation_completed_at','operation_id',
    'operation_request_event_id','operation_result_event_id',
    'operation_result_sha256','playback_action_id',
    'playback_action_request_outbox_sha256',
    'playback_operation_request_outbox_sha256',
    'playback_operation_result_outbox_sha256','schema_version',
    'session_ended_at','session_id','site_id',
    'source_action_request_outbox_sha256',
    'source_action_result_outbox_sha256','source_session_action_id',
    'tenant_id']::text[]
    FROM pg_catalog.jsonb_object_keys(
      :'applied_authorization_document'::jsonb
    ) AS keys(key))
  AND (SELECT pg_catalog.count(*)=1
    FROM media.playback_final_cdr_authorizations)
  AND (SELECT pg_catalog.count(*)=1 FROM media.cdr_records
    WHERE cdr_record_id='a6750000-0000-4000-8000-000000000051'),
  'one successful play creates one exact canonical authorization and CDR');

SET SESSION AUTHORIZATION m75_gateway_login;
SELECT result.* FROM m75_evidence,LATERAL
 media.apply_completed_playback_final_cdr_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000050',
  'a6750000-0000-4000-8000-000000000051',m75_evidence.value) AS result
\gset replay_
SELECT pg_temp.assert_true(
  :'replay_decision'='replay'
  AND :'replay_authorization_document'::jsonb=
      :'applied_authorization_document'::jsonb
  AND :'replay_record_document'::jsonb=:'applied_record_document'::jsonb,
  'exact write replay returns immutable first provenance');
SELECT pg_temp.assert_sqlstate($sql$SELECT result.* FROM m75_evidence,
 LATERAL media.apply_completed_playback_final_cdr_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000050',
  'a6750000-0000-4000-8000-000000000051',
  jsonb_set(m75_evidence.value,'{vendor_semantic_sha256}',
    to_jsonb(repeat('ff',32)))) AS result$sql$,
 '23514','semantic mutation cannot impersonate exact authorization replay');
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION m75_gateway_login;
SELECT lookup.* FROM media.lookup_playback_final_cdr_authorization_v1(
 '40000000-0000-4000-8000-00000000000a',
 'a6750000-0000-4000-8000-000000000040',
 'a6750000-0000-4000-8000-000000000051') AS lookup
\gset gateway_lookup_
SELECT pg_temp.assert_true(
 :'gateway_lookup_authorization_document'::jsonb=
   :'applied_authorization_document'::jsonb
 AND :'gateway_lookup_record_document'::jsonb=
   :'applied_record_document'::jsonb,
 'gateway readback revalidates and returns exact canonical proof');
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION m75_billing_login;
SELECT pg_temp.assert_true((SELECT pg_catalog.count(*)=1
 FROM media.lookup_playback_final_cdr_authorization_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000051')),
 'billing has narrow revalidating readback only');
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION m75_archive_login;
SELECT pg_temp.assert_true((SELECT pg_catalog.count(*)=1
 FROM media.lookup_playback_final_cdr_authorization_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000051')),
 'archive has narrow revalidating readback only');
RESET SESSION AUTHORIZATION;

-- Privileged corruption simulations prove readback fail-closed. Each savepoint
-- restores the exact durable projection and the one authorization/CDR pair.
SAVEPOINT outbox_mutation;
SET LOCAL session_replication_role=replica;
UPDATE messaging.outbox SET payload=payload||decode('00','hex')
 WHERE id='a6750000-0000-4000-8000-000000000042';
SET LOCAL session_replication_role=origin;
SET SESSION AUTHORIZATION m75_gateway_login;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM
 media.lookup_playback_final_cdr_authorization_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000051')$sql$,
 '23514','completed outbox payload mutation fails readback closed');
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT outbox_mutation;

SAVEPOINT outbox_delete;
SET LOCAL session_replication_role=replica;
DELETE FROM messaging.outbox
 WHERE id='a6750000-0000-4000-8000-000000000042';
SET LOCAL session_replication_role=origin;
SET SESSION AUTHORIZATION m75_gateway_login;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM
 media.lookup_playback_final_cdr_authorization_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000051')$sql$,
 '23514','completed outbox deletion fails readback closed');
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT outbox_delete;

SAVEPOINT outbox_replace;
SET LOCAL session_replication_role=replica;
DO $replace$
DECLARE replacement messaging.outbox%ROWTYPE;
BEGIN
  DELETE FROM messaging.outbox
   WHERE id='a6750000-0000-4000-8000-000000000042'
   RETURNING * INTO STRICT replacement;
  replacement.payload:=replacement.payload||decode('00','hex');
  INSERT INTO messaging.outbox SELECT replacement.*;
END
$replace$;
SET LOCAL session_replication_role=origin;
SET SESSION AUTHORIZATION m75_gateway_login;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM
 media.lookup_playback_final_cdr_authorization_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000051')$sql$,
 '23514','same-identity completed outbox replacement fails readback closed');
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT outbox_replace;

SAVEPOINT identity_delete;
SET LOCAL session_replication_role=replica;
DELETE FROM media.identity_registry
 WHERE identity_id='a6750000-0000-4000-8000-000000000042';
SET LOCAL session_replication_role=origin;
SET SESSION AUTHORIZATION m75_gateway_login;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM
 media.lookup_playback_final_cdr_authorization_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000051')$sql$,
 '23514','result identity deletion fails readback closed');
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT identity_delete;

SAVEPOINT operation_hash_mutation;
SET LOCAL session_replication_role=replica;
UPDATE media.playback_operations SET result_hash=decode(repeat('ef',32),'hex')
 WHERE id='a6750000-0000-4000-8000-000000000040';
SET LOCAL session_replication_role=origin;
SET SESSION AUTHORIZATION m75_gateway_login;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM
 media.lookup_playback_final_cdr_authorization_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000051')$sql$,
 '23514','operation result hash mutation fails readback closed');
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT operation_hash_mutation;

SAVEPOINT lifecycle_mutation;
SET LOCAL session_replication_role=replica;
UPDATE media.session_lifecycle SET site_id='site-wrong'
 WHERE session_id='a6670000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role=origin;
SET SESSION AUTHORIZATION m75_gateway_login;
SELECT pg_temp.assert_sqlstate($sql$SELECT * FROM
 media.lookup_playback_final_cdr_authorization_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6750000-0000-4000-8000-000000000040',
  'a6750000-0000-4000-8000-000000000051')$sql$,
 '23514','lifecycle site mutation fails readback closed');
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT lifecycle_mutation;

SELECT pg_temp.assert_true(
  (SELECT pg_catalog.count(*)=1
    FROM media.playback_final_cdr_authorizations)
  AND (SELECT pg_catalog.count(*)=1 FROM media.cdr_records
    WHERE cdr_record_id='a6750000-0000-4000-8000-000000000051')
  AND pg_catalog.current_setting(
        'app.playback_final_cdr_writer',true
      )='',
  'all corruption probes rollback and writer GUC is cleared');

ROLLBACK;
