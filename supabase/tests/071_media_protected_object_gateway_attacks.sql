\set ON_ERROR_STOP on

-- Recreate one reviewed active primary XMS session. The runner removes this
-- committed fixture after this numbered test.
\ir media-assets-playback-upgrade-fixture.sql

BEGIN;

SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),
       set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),
       set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),
       set_config('app.request_id','a7100000-0000-4000-8000-000000000001',true);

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
  EXCEPTION WHEN OTHERS THEN GET STACKED DIAGNOSTICS actual=RETURNED_SQLSTATE;
  END;
  IF actual IS DISTINCT FROM expected THEN
    RAISE EXCEPTION 'assertion failed: % expected %, got %',
      description,expected,COALESCE(actual,'none');
  END IF;
END
$function$;

-- Migration 075 rejects privileged SET ROLE impersonation. Exercise the
-- object-gateway RPCs through one disposable production-shaped pool identity:
-- LOGIN+INHERIT, no admin capabilities, and exactly one direct membership.
CREATE ROLE sms_test_m71_object_gateway_login
  LOGIN INHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
GRANT svc_media_object_gateway TO sms_test_m71_object_gateway_login
  WITH ADMIN FALSE, INHERIT TRUE, SET TRUE;

SELECT pg_temp.assert_true(
  (SELECT login_role.rolcanlogin AND login_role.rolinherit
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
           AND runtime_role.rolname='svc_media_object_gateway'
           AND NOT exact_membership.admin_option
           AND exact_membership.inherit_option
           AND exact_membership.set_option
      )
     FROM pg_catalog.pg_roles AS login_role
    WHERE login_role.rolname='sms_test_m71_object_gateway_login'),
  'object-gateway fixture is one constrained exact-membership LOGIN identity');

SET LOCAL ROLE svc_media_object_gateway;
SELECT pg_temp.assert_sqlstate($sql$
  SELECT * FROM media.resolve_protected_object_fetch_v1(
    '40000000-0000-4000-8000-00000000000a','site-primary',7,
    'a7100000-0000-4000-8000-000000000040',
    'a7100000-0000-4000-8000-000000000050',
    'a7100000-0000-4000-8000-000000000030',
    'a7100000-0000-4000-8000-000000000012',
    'a7100000-0000-4000-8000-000000000020',
    'a6680000-0000-4000-8000-000000000013',
    'a6680000-0000-4000-8000-000000000012',decode(repeat('71',32),'hex')
  )
$sql$,'42501','privileged SET ROLE cannot impersonate object gateway runtime');
RESET ROLE;

SELECT pg_temp.assert_true(
  media.object_gateway_timestamp_v1('2026-08-30 12:00:00+00')=
    '2026-08-30T12:00:00Z'
  AND media.object_gateway_timestamp_v1('2026-08-30 12:00:00.123+00')=
    '2026-08-30T12:00:00.123Z'
  AND media.object_gateway_timestamp_v1(
    '2026-08-30 12:00:00.123456+00'
  )='2026-08-30T12:00:00.123456Z',
  'SQL timestamp canonicalization matches Go RFC3339Nano microsecond values');

WITH vector AS (
  SELECT media.object_gateway_request_hash_v1(
    '071b0001-0000-4000-8000-000000000001',
    '071b0002-0000-4000-8000-000000000002',
    '071b0003-0000-4000-8000-000000000003',
    '071b0004-0000-4000-8000-000000000004','site-a',71,
    '071b0005-0000-4000-8000-000000000005',
    '071b0006-0000-4000-8000-000000000006',
    '071b0007-0000-4000-8000-000000000007',
    '071b0008-0000-4000-8000-000000000008',
    '071b0009-0000-4000-8000-000000000009',
    '071b000a-0000-4000-8000-00000000000a',
    '071b000b-0000-4000-8000-00000000000b'
  ) AS request_hash
), hashes AS (
  SELECT media.object_gateway_canonical_hash_v1(VARIADIC ARRAY[
    'media_object_fetch_claim_v1',
    '071b0001-0000-4000-8000-000000000001',
    '071b0002-0000-4000-8000-000000000002',
    '071b0005-0000-4000-8000-000000000005',
    '071b0006-0000-4000-8000-000000000006',
    '071b0007-0000-4000-8000-000000000007',
    '071b0008-0000-4000-8000-000000000008',
    '071b0009-0000-4000-8000-000000000009',
    '071b000a-0000-4000-8000-00000000000a',
    '071b000b-0000-4000-8000-00000000000b',
    '071b000c-0000-4000-8000-00000000000c',
    '071b000d-0000-4000-8000-00000000000d',
    '071b000e-0000-4000-8000-00000000000e',
    'dialogic-xms','fixture-profile','audio','audio/wav','131091',
    'c212b81a88973ad006738ca258875e46994d4edfe0b33bfb54f057044825b569',
    issued_at,expires_at,retention_until,'1','71',
    '5cdbde1b3b69987e5b636f6fbd5170fdb1e6fc7bc3924482768909d14edb0914',
    pg_catalog.encode(vector.request_hash,'hex')
  ]::text[]) AS claim_hash,kind
  FROM vector CROSS JOIN (VALUES
    ('2026-08-30T11:59:00Z','2026-08-30T12:05:00Z',
      '2026-08-30T13:00:00Z','whole'),
    ('2026-08-30T11:59:00.123Z','2026-08-30T12:05:00.123Z',
      '2026-08-30T13:00:00.123Z','fractional')
  ) AS times(issued_at,expires_at,retention_until,kind)
)
SELECT pg_temp.assert_true(
  (SELECT pg_catalog.encode(claim_hash,'hex') FROM hashes WHERE kind='whole')=
    '0e86d0923c31969889536e44f4e175c48220be006148f68c22e3e2cd532c8381'
  AND (SELECT pg_catalog.encode(claim_hash,'hex') FROM hashes
       WHERE kind='fractional')=
    '5e1902a39b329db56ec18326bf701cde7485393cab3726497ad6159d12d7a52a',
  'SQL claim hash matches both reviewed Go RFC3339Nano parity vectors');

SELECT pg_temp.assert_true(
  (SELECT relation.relrowsecurity AND relation.relforcerowsecurity
      AND owner_role.rolname='owner_media'
     FROM pg_catalog.pg_class AS relation
     JOIN pg_catalog.pg_roles AS owner_role ON owner_role.oid=relation.relowner
    WHERE relation.oid='media.protected_object_fetches'::regclass)
  AND NOT has_table_privilege(
    'svc_media_object_gateway','media.protected_object_fetches','SELECT'
  ) AND NOT has_table_privilege(
    'svc_media_object_gateway','media.protected_object_fetches','INSERT'
  ) AND NOT has_function_privilege(
    'svc_media_gateway',
    'media.redeem_media_asset_grant_v1(uuid,text,bigint,uuid,uuid,bytea,text,integer,bytea,timestamp with time zone)',
    'EXECUTE'
  ) AND NOT has_function_privilege(
    'svc_media_object_gateway',
    'media.redeem_media_asset_grant_v1(uuid,text,bigint,uuid,uuid,bytea,text,integer,bytea,timestamp with time zone)',
    'EXECUTE'
  ) AND has_function_privilege(
    'svc_control_api',
    'media.redeem_media_asset_grant_v1(uuid,text,bigint,uuid,uuid,bytea,text,integer,bytea,timestamp with time zone)',
    'EXECUTE'
  ),'RPC-only FORCE-RLS and SMS-only legacy redemption ACL hold');

SET LOCAL session_replication_role=replica;
INSERT INTO objectstore.objects(id,deployment_id,tenant_id,bucket,category,
 declared_mime,detected_mime,byte_size,content_sha256,state,scan_status,
 created_by,retention_until,legal_hold)
VALUES('a7100000-0000-4000-8000-000000000010',
 '30000000-0000-4000-8000-000000000001',
 '40000000-0000-4000-8000-00000000000a','media-assets','media_asset',
 'audio/wav','audio/wav',32,decode(repeat('10',32),'hex'),'available','clean',
 '95000000-0000-4000-8000-00000000000a',
 statement_timestamp()+interval '1 day',false);
INSERT INTO objectstore.scan_results(id,deployment_id,tenant_id,object_id,
 engine,engine_version,signature_version,result,result_code,scanned_at)
VALUES('a7100000-0000-4000-8000-000000000011',
 '30000000-0000-4000-8000-000000000001',
 '40000000-0000-4000-8000-00000000000a',
 'a7100000-0000-4000-8000-000000000010','clamav','1.0','2026-08-30',
 'clean','clean',statement_timestamp()-interval '2 minutes');
INSERT INTO media.assets(deployment_id,tenant_id,id,object_id,
 clean_scan_result_id,media_kind,detected_mime,byte_size,content_sha256,
 policy_snapshot_id,registered_by,registration_request_id,origin_site_id,
 origin_deployment_epoch,retention_until_snapshot,legal_hold_snapshot,state,
 registered_at,registration_outbox_payload_sha256)
VALUES('30000000-0000-4000-8000-000000000001',
 '40000000-0000-4000-8000-00000000000a',
 'a7100000-0000-4000-8000-000000000012',
 'a7100000-0000-4000-8000-000000000010',
 'a7100000-0000-4000-8000-000000000011','audio','audio/wav',32,
 decode(repeat('10',32),'hex'),'a7100000-0000-4000-8000-000000000013',
 '95000000-0000-4000-8000-00000000000a',
 'a7100000-0000-4000-8000-000000000014','site-primary',7,
 statement_timestamp()+interval '1 day',false,'active',
 statement_timestamp()-interval '2 minutes',decode(repeat('14',32),'hex'));

INSERT INTO media.playback_actions(deployment_id,tenant_id,id,
 source_session_action_id,session_id,asset_id,request_event_id,idempotency_key,
 request_hash,action_document,provider_id,profile_id,media_kind,
 policy_snapshot_id,site_id,deployment_epoch,state,version,last_operation_id,
 reconciliation_required,request_outbox_payload_sha256,accepted_at,updated_at)
VALUES
('30000000-0000-4000-8000-000000000001',
 '40000000-0000-4000-8000-00000000000a',
 'a7100000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000012',
 'a6680000-0000-4000-8000-000000000013',
 'a7100000-0000-4000-8000-000000000012',
 'a7100000-0000-4000-8000-000000000021','idem_object_gateway_action_a',
 decode(repeat('20',32),'hex'),
 jsonb_build_object('schema_version',1,'fixture','object-gateway-a'),
 'dialogic_xms','dialogic_xms_2_public_call_resource','audio',
 'a7100000-0000-4000-8000-000000000013','site-primary',7,
 'play_executing',3,'a7100000-0000-4000-8000-000000000040',false,
 decode(repeat('21',32),'hex'),statement_timestamp()-interval '1 minute',
 statement_timestamp()-interval '30 seconds'),
('30000000-0000-4000-8000-000000000001',
 '40000000-0000-4000-8000-00000000000a',
 'a7110000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000012',
 'a6680000-0000-4000-8000-000000000013',
 'a7100000-0000-4000-8000-000000000012',
 'a7110000-0000-4000-8000-000000000021','idem_object_gateway_action_b',
 decode(repeat('22',32),'hex'),
 jsonb_build_object('schema_version',1,'fixture','object-gateway-b'),
 'dialogic_xms','dialogic_xms_2_public_call_resource','audio',
 'a7100000-0000-4000-8000-000000000013','site-primary',7,
 'play_executing',3,'a7110000-0000-4000-8000-000000000040',false,
 decode(repeat('23',32),'hex'),statement_timestamp()-interval '1 minute',
 statement_timestamp()-interval '30 seconds');

INSERT INTO media.asset_grants(deployment_id,tenant_id,id,asset_id,purpose,
 playback_action_id,secret_digest_sha256,secret_format_version,hmac_key_version,
 idempotency_key,request_hash,issuer_actor_id,issuer_request_id,site_id,
 deployment_epoch,max_accesses,expires_at,retention_until_snapshot,
 legal_hold_snapshot,issued_at,issued_outbox_payload_sha256)
VALUES
('30000000-0000-4000-8000-000000000001',
 '40000000-0000-4000-8000-00000000000a',
 'a7100000-0000-4000-8000-000000000030',
 'a7100000-0000-4000-8000-000000000012','xms_playback_fetch',
 'a7100000-0000-4000-8000-000000000020',decode(repeat('30',32),'hex'),
 'v1',4,'idem_object_gateway_grant_a',decode(repeat('31',32),'hex'),
 '95000000-0000-4000-8000-00000000000a',
 'a7100000-0000-4000-8000-000000000031','site-primary',7,1,
 statement_timestamp()+interval '10 minutes',
 statement_timestamp()+interval '1 day',false,
 statement_timestamp()-interval '1 minute',decode(repeat('32',32),'hex')),
('30000000-0000-4000-8000-000000000001',
 '40000000-0000-4000-8000-00000000000a',
 'a7110000-0000-4000-8000-000000000030',
 'a7100000-0000-4000-8000-000000000012','xms_playback_fetch',
 'a7110000-0000-4000-8000-000000000020',decode(repeat('33',32),'hex'),
 'v1',4,'idem_object_gateway_grant_b',decode(repeat('34',32),'hex'),
 '95000000-0000-4000-8000-00000000000a',
 'a7110000-0000-4000-8000-000000000031','site-primary',7,1,
 statement_timestamp()+interval '10 minutes',
 statement_timestamp()+interval '1 day',false,
 statement_timestamp()-interval '1 minute',decode(repeat('35',32),'hex'));

INSERT INTO media.playback_operations(deployment_id,tenant_id,id,
 playback_action_id,asset_id,grant_id,request_event_id,result_event_id,
 operation_kind,idempotency_key,request_hash,claim_hash,request_document,
 site_id,deployment_epoch,action_fence_version,pinned_hmac_key_version,state,
 request_outbox_payload_sha256,requested_at,claimed_at,updated_at)
VALUES
('30000000-0000-4000-8000-000000000001',
 '40000000-0000-4000-8000-00000000000a',
 'a7100000-0000-4000-8000-000000000040',
 'a7100000-0000-4000-8000-000000000020',
 'a7100000-0000-4000-8000-000000000012',
 'a7100000-0000-4000-8000-000000000030',
 'a7100000-0000-4000-8000-000000000041',
 'a7100000-0000-4000-8000-000000000042','play',
 'idem_object_gateway_operation_a',decode(repeat('40',32),'hex'),
 decode(repeat('41',32),'hex'),jsonb_build_object('schema_version',1),
 'site-primary',7,3,4,'executing',decode(repeat('42',32),'hex'),
 statement_timestamp()-interval '1 minute',
 statement_timestamp()-interval '30 seconds',
 statement_timestamp()-interval '30 seconds'),
('30000000-0000-4000-8000-000000000001',
 '40000000-0000-4000-8000-00000000000a',
 'a7110000-0000-4000-8000-000000000040',
 'a7110000-0000-4000-8000-000000000020',
 'a7100000-0000-4000-8000-000000000012',
 'a7110000-0000-4000-8000-000000000030',
 'a7110000-0000-4000-8000-000000000041',
 'a7110000-0000-4000-8000-000000000042','play',
 'idem_object_gateway_operation_b',decode(repeat('43',32),'hex'),
 decode(repeat('44',32),'hex'),jsonb_build_object('schema_version',1),
 'site-primary',7,3,4,'executing',decode(repeat('45',32),'hex'),
 statement_timestamp()-interval '1 minute',
 statement_timestamp()-interval '30 seconds',
 statement_timestamp()-interval '30 seconds');
SET LOCAL session_replication_role=origin;

CREATE TEMP TABLE m71_contract(
  chain text PRIMARY KEY,decision text,binding_document jsonb,
  token_version smallint,hmac_key_version integer,secret_digest_sha256 bytea,
  request_hash bytea NOT NULL,claim_hash bytea,final_fence_hash bytea,
  prepared_at timestamptz NOT NULL,released_at timestamptz,
  claimed_at timestamptz,completed_at timestamptz
) ON COMMIT DROP;
CREATE TEMP TABLE m71_results(
  step text PRIMARY KEY,decision text,claim_hash bytea,owner_id uuid,
  binding_document jsonb,access_document jsonb,result_document jsonb
) ON COMMIT DROP;
GRANT SELECT,INSERT,UPDATE ON m71_contract,m71_results
TO svc_media_object_gateway;

INSERT INTO m71_contract(chain,request_hash,prepared_at) VALUES
('a',media.object_gateway_request_hash_v1(
 '30000000-0000-4000-8000-000000000001',
 '40000000-0000-4000-8000-00000000000a',
 '95000000-0000-4000-8000-00000000000a',
 'a7100000-0000-4000-8000-000000000001','site-primary',7,
 'a7100000-0000-4000-8000-000000000040',
 'a7100000-0000-4000-8000-000000000050',
 'a7100000-0000-4000-8000-000000000030',
 'a7100000-0000-4000-8000-000000000012',
 'a7100000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012'),
 statement_timestamp()-interval '2 seconds'),
('b',media.object_gateway_request_hash_v1(
 '30000000-0000-4000-8000-000000000001',
 '40000000-0000-4000-8000-00000000000a',
 '95000000-0000-4000-8000-00000000000a',
 'a7100000-0000-4000-8000-000000000001','site-primary',7,
 'a7110000-0000-4000-8000-000000000040',
 'a7110000-0000-4000-8000-000000000050',
 'a7110000-0000-4000-8000-000000000030',
 'a7100000-0000-4000-8000-000000000012',
 'a7110000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012'),
 statement_timestamp()-interval '1 second');

-- Resolve returns only safe, immutable binding and grant-verification material.
SET SESSION AUTHORIZATION sms_test_m71_object_gateway_login;
UPDATE m71_contract AS contract SET
  decision=resolved.decision,binding_document=resolved.binding_document,
  token_version=resolved.token_version,
  hmac_key_version=resolved.hmac_key_version,
  secret_digest_sha256=resolved.secret_digest_sha256
FROM media.resolve_protected_object_fetch_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7100000-0000-4000-8000-000000000040',
 'a7100000-0000-4000-8000-000000000050',
 'a7100000-0000-4000-8000-000000000030',
 'a7100000-0000-4000-8000-000000000012',
 'a7100000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012',
 (SELECT request_hash FROM m71_contract WHERE chain='a')
) AS resolved WHERE contract.chain='a';
UPDATE m71_contract AS contract SET
  decision=resolved.decision,binding_document=resolved.binding_document,
  token_version=resolved.token_version,
  hmac_key_version=resolved.hmac_key_version,
  secret_digest_sha256=resolved.secret_digest_sha256
FROM media.resolve_protected_object_fetch_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7110000-0000-4000-8000-000000000040',
 'a7110000-0000-4000-8000-000000000050',
 'a7110000-0000-4000-8000-000000000030',
 'a7100000-0000-4000-8000-000000000012',
 'a7110000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012',
 (SELECT request_hash FROM m71_contract WHERE chain='b')
) AS resolved WHERE contract.chain='b';
RESET ROLE;
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
  (SELECT count(*) FROM m71_contract WHERE decision='ready')=2
  AND NOT EXISTS (
    SELECT 1 FROM m71_contract
     WHERE lower(binding_document::text)~
       '(bearer|presigned|storage[_ -]?key|locator|credential|raw[_ -]?byte|url)'
  ) AND NOT EXISTS (
    SELECT 1 FROM m71_contract
     WHERE binding_document->>'object_id' IS NULL
        OR binding_document->>'clean_scan_result_id' IS NULL
        OR binding_document->>'policy_snapshot_id' IS NULL
        OR binding_document->>'provider_id'<>'dialogic_xms'
        OR binding_document->>'profile_id'<>
             'dialogic_xms_2_public_call_resource'
        OR binding_document->>'source_session_action_id'<>
             'a6680000-0000-4000-8000-000000000012'
        OR binding_document->>'issued_at' IS NULL
        OR binding_document->>'expires_at' IS NULL
        OR binding_document->>'retention_until' IS NULL
  ),'Resolve returns complete safe binding without locator or credential data');

UPDATE m71_contract AS contract SET claim_hash=
  media.object_gateway_canonical_hash_v1(VARIADIC ARRAY[
    'media_object_fetch_claim_v1',
    contract.binding_document->>'deployment_id',
    contract.binding_document->>'tenant_id',
    contract.binding_document->>'operation_id',
    contract.binding_document->>'access_id',
    contract.binding_document->>'grant_id',
    contract.binding_document->>'asset_id',
    contract.binding_document->>'playback_action_id',
    contract.binding_document->>'session_id',
    contract.binding_document->>'source_session_action_id',
    contract.binding_document->>'object_id',
    contract.binding_document->>'clean_scan_result_id',
    contract.binding_document->>'policy_snapshot_id',
    contract.binding_document->>'provider_id',
    contract.binding_document->>'profile_id',
    contract.binding_document->>'media_kind',
    contract.binding_document->>'detected_mime',
    contract.binding_document->>'byte_size',
    contract.binding_document->>'content_sha256',
    media.object_gateway_timestamp_v1(
      (contract.binding_document->>'issued_at')::timestamptz
    ),media.object_gateway_timestamp_v1(
      (contract.binding_document->>'expires_at')::timestamptz
    ),media.object_gateway_timestamp_v1(
      (contract.binding_document->>'retention_until')::timestamptz
    ),contract.token_version::text,contract.hmac_key_version::text,
    encode(contract.secret_digest_sha256,'hex'),
    encode(contract.request_hash,'hex')
  ]::text[]);

-- First preparation consumes exactly one grant access and atomically owns the
-- pre-body fetch. The caller clock is deliberately two seconds behind DB time.
SET SESSION AUTHORIZATION sms_test_m71_object_gateway_login;
SET LOCAL ROLE svc_media_object_gateway;
INSERT INTO m71_results
SELECT 'prepare_a',prepared.* FROM m71_contract AS contract
CROSS JOIN LATERAL media.prepare_protected_object_fetch_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7100000-0000-4000-8000-000000000040',
 'a7100000-0000-4000-8000-000000000050',
 'a7100000-0000-4000-8000-000000000030',
 'a7100000-0000-4000-8000-000000000012',
 'a7100000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012',
 'a7100000-0000-4000-8000-000000000060',contract.claim_hash,
 contract.token_version,contract.hmac_key_version,
 contract.secret_digest_sha256,contract.request_hash,contract.prepared_at
) AS prepared WHERE contract.chain='a';

-- An exact concurrent/replayed Prepare with another owner never acquires the
-- source or creates a second access while the first owner is fetching.
INSERT INTO m71_results
SELECT 'prepare_a_loser',prepared.* FROM m71_contract AS contract
CROSS JOIN LATERAL media.prepare_protected_object_fetch_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7100000-0000-4000-8000-000000000040',
 'a7100000-0000-4000-8000-000000000050',
 'a7100000-0000-4000-8000-000000000030',
 'a7100000-0000-4000-8000-000000000012',
 'a7100000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012',
 'a7100000-0000-4000-8000-000000000061',contract.claim_hash,
 contract.token_version,contract.hmac_key_version,
 contract.secret_digest_sha256,contract.request_hash,contract.prepared_at
) AS prepared WHERE contract.chain='a';
RESET ROLE;
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
  (SELECT decision='prepared' AND owner_id=
     'a7100000-0000-4000-8000-000000000060'
     FROM m71_results WHERE step='prepare_a')
  AND (SELECT decision='in_flight_unknown' AND owner_id IS NULL
       AND access_document IS NULL
       FROM m71_results WHERE step='prepare_a_loser')
  AND (SELECT count(*)=1 FROM media.asset_accesses
       WHERE id='a7100000-0000-4000-8000-000000000050')
  AND (SELECT state='fetching' AND prebody_attempt_count=1
       AND accessed_at>prepared_at
       FROM media.protected_object_fetches
       WHERE operation_id='a7100000-0000-4000-8000-000000000040')
  AND (SELECT access_document->>'accessed_at' IS NOT NULL
       AND lower((binding_document::text||access_document::text))!~
         '(bearer|presigned|storage[_ -]?key|locator|credential|raw[_ -]?byte|url)'
       FROM m71_results WHERE step='prepare_a'),
  'Prepare is atomic, one-owner, one-access, safe and DB-clock authoritative');

SET SESSION AUTHORIZATION sms_test_m71_object_gateway_login;
SET LOCAL ROLE svc_media_object_gateway;
SELECT pg_temp.assert_sqlstate(
  $sql$UPDATE media.protected_object_fetches SET updated_at=updated_at
        WHERE operation_id='a7100000-0000-4000-8000-000000000040'$sql$,
  '42501','object gateway cannot bypass RPC-only table ACL');
SELECT pg_temp.assert_sqlstate(
  $sql$SELECT * FROM media.release_prepared_object_fetch_v1(
    '40000000-0000-4000-8000-00000000000a','site-primary',7,
    'a7100000-0000-4000-8000-000000000040',
    'a7100000-0000-4000-8000-000000000050',
    'a7100000-0000-4000-8000-000000000030',
    'a7100000-0000-4000-8000-000000000012',
    'a7100000-0000-4000-8000-000000000020',
    'a6680000-0000-4000-8000-000000000013',
    'a6680000-0000-4000-8000-000000000012',
    (SELECT request_hash FROM m71_contract WHERE chain='a'),
    'a7100000-0000-4000-8000-000000000099',
    (SELECT claim_hash FROM m71_contract WHERE chain='a'),
    statement_timestamp())$sql$,
  '42501','release rejects a stale owner');
RESET ROLE;
RESET SESSION AUTHORIZATION;

UPDATE m71_contract SET released_at=statement_timestamp() WHERE chain='a';
SET SESSION AUTHORIZATION sms_test_m71_object_gateway_login;
SET LOCAL ROLE svc_media_object_gateway;
INSERT INTO m71_results(step,decision)
SELECT 'release_a',released.decision FROM m71_contract AS contract
CROSS JOIN LATERAL media.release_prepared_object_fetch_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7100000-0000-4000-8000-000000000040',
 'a7100000-0000-4000-8000-000000000050',
 'a7100000-0000-4000-8000-000000000030',
 'a7100000-0000-4000-8000-000000000012',
 'a7100000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012',contract.request_hash,
 'a7100000-0000-4000-8000-000000000060',contract.claim_hash,
 contract.released_at
) AS released WHERE contract.chain='a';
INSERT INTO m71_results(step,decision)
SELECT 'release_a_replay',released.decision FROM m71_contract AS contract
CROSS JOIN LATERAL media.release_prepared_object_fetch_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7100000-0000-4000-8000-000000000040',
 'a7100000-0000-4000-8000-000000000050',
 'a7100000-0000-4000-8000-000000000030',
 'a7100000-0000-4000-8000-000000000012',
 'a7100000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012',contract.request_hash,
 'a7100000-0000-4000-8000-000000000060',contract.claim_hash,
 contract.released_at
) AS released WHERE contract.chain='a';
INSERT INTO m71_results
SELECT 'retry_a',prepared.* FROM m71_contract AS contract
CROSS JOIN LATERAL media.prepare_protected_object_fetch_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7100000-0000-4000-8000-000000000040',
 'a7100000-0000-4000-8000-000000000050',
 'a7100000-0000-4000-8000-000000000030',
 'a7100000-0000-4000-8000-000000000012',
 'a7100000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012',
 'a7100000-0000-4000-8000-000000000061',contract.claim_hash,
 contract.token_version,contract.hmac_key_version,
 contract.secret_digest_sha256,contract.request_hash,contract.prepared_at
) AS prepared WHERE contract.chain='a';
RESET ROLE;
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
  (SELECT decision='released' FROM m71_results WHERE step='release_a')
  AND (SELECT decision='release_replay' FROM m71_results
       WHERE step='release_a_replay')
  AND (SELECT decision='retry_acquired' AND owner_id=
       'a7100000-0000-4000-8000-000000000061'
       FROM m71_results WHERE step='retry_a')
  AND (SELECT claim_hash=(SELECT claim_hash FROM m71_results
                          WHERE step='prepare_a')
       AND access_document=(SELECT access_document FROM m71_results
                            WHERE step='prepare_a')
       FROM m71_results WHERE step='retry_a')
  AND (SELECT state='fetching' AND prebody_attempt_count=2
       FROM media.protected_object_fetches
       WHERE operation_id='a7100000-0000-4000-8000-000000000040')
  AND (SELECT count(*)=1 FROM media.asset_accesses
       WHERE id='a7100000-0000-4000-8000-000000000050'),
  'pre-body release is replay-safe and retry reacquires immutable access once');

UPDATE m71_contract AS contract SET
 final_fence_hash=media.protected_object_final_fence_hash_v1(gateway_fetch),
 claimed_at=statement_timestamp()
FROM media.protected_object_fetches AS gateway_fetch
WHERE contract.chain='a'
  AND gateway_fetch.operation_id='a7100000-0000-4000-8000-000000000040';

SET SESSION AUTHORIZATION sms_test_m71_object_gateway_login;
SET LOCAL ROLE svc_media_object_gateway;
INSERT INTO m71_results(step,decision,claim_hash,result_document)
SELECT 'claim_a_stale',claimed.decision,claimed.claim_hash,
       claimed.result_document
FROM m71_contract AS contract
CROSS JOIN LATERAL media.claim_protected_object_fetch_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7100000-0000-4000-8000-000000000040',
 'a7100000-0000-4000-8000-000000000050',
 'a7100000-0000-4000-8000-000000000030',
 'a7100000-0000-4000-8000-000000000012',
 'a7100000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012',contract.request_hash,
 'a7100000-0000-4000-8000-000000000060',contract.claim_hash,
 contract.final_fence_hash,contract.claimed_at
) AS claimed WHERE contract.chain='a';
INSERT INTO m71_results(step,decision,claim_hash,result_document)
SELECT 'claim_a',claimed.decision,claimed.claim_hash,claimed.result_document
FROM m71_contract AS contract
CROSS JOIN LATERAL media.claim_protected_object_fetch_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7100000-0000-4000-8000-000000000040',
 'a7100000-0000-4000-8000-000000000050',
 'a7100000-0000-4000-8000-000000000030',
 'a7100000-0000-4000-8000-000000000012',
 'a7100000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012',contract.request_hash,
 'a7100000-0000-4000-8000-000000000061',contract.claim_hash,
 contract.final_fence_hash,contract.claimed_at
) AS claimed WHERE contract.chain='a';
INSERT INTO m71_results(step,decision,claim_hash,result_document)
SELECT 'claim_a_replay',claimed.decision,claimed.claim_hash,
       claimed.result_document
FROM m71_contract AS contract
CROSS JOIN LATERAL media.claim_protected_object_fetch_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7100000-0000-4000-8000-000000000040',
 'a7100000-0000-4000-8000-000000000050',
 'a7100000-0000-4000-8000-000000000030',
 'a7100000-0000-4000-8000-000000000012',
 'a7100000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012',contract.request_hash,
 'a7100000-0000-4000-8000-000000000061',contract.claim_hash,
 contract.final_fence_hash,contract.claimed_at
) AS claimed WHERE contract.chain='a';
RESET ROLE;
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
  (SELECT decision='in_flight_unknown' FROM m71_results
   WHERE step='claim_a_stale')
  AND (SELECT decision='claimed' FROM m71_results WHERE step='claim_a')
  AND (SELECT decision='in_flight_unknown' FROM m71_results
       WHERE step='claim_a_replay')
  AND (SELECT state='streaming' AND body_attempt_id=
       'a7100000-0000-4000-8000-000000000061'
       FROM media.protected_object_fetches
       WHERE operation_id='a7100000-0000-4000-8000-000000000040'),
  'only the exact fetching owner receives the single claimed body authority');

UPDATE m71_contract SET completed_at=statement_timestamp() WHERE chain='a';
SET SESSION AUTHORIZATION sms_test_m71_object_gateway_login;
SET LOCAL ROLE svc_media_object_gateway;
INSERT INTO m71_results(step,decision,result_document)
SELECT 'complete_a',completed.decision,completed.result_document
FROM m71_contract AS contract
CROSS JOIN LATERAL media.complete_protected_object_fetch_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7100000-0000-4000-8000-000000000040',
 'a7100000-0000-4000-8000-000000000050',
 'a7100000-0000-4000-8000-000000000030',
 'a7100000-0000-4000-8000-000000000012',
 'a7100000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012',contract.request_hash,
 'a7100000-0000-4000-8000-000000000061',contract.claim_hash,
 contract.final_fence_hash,'succeeded',false,'','audio','audio/wav',32,
 decode(repeat('10',32),'hex'),contract.completed_at
) AS completed WHERE contract.chain='a';
INSERT INTO m71_results(step,decision,result_document)
SELECT 'complete_a_replay',completed.decision,completed.result_document
FROM m71_contract AS contract
CROSS JOIN LATERAL media.complete_protected_object_fetch_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7100000-0000-4000-8000-000000000040',
 'a7100000-0000-4000-8000-000000000050',
 'a7100000-0000-4000-8000-000000000030',
 'a7100000-0000-4000-8000-000000000012',
 'a7100000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012',contract.request_hash,
 'a7100000-0000-4000-8000-000000000061',contract.claim_hash,
 contract.final_fence_hash,'succeeded',false,'','audio','audio/wav',32,
 decode(repeat('10',32),'hex'),contract.completed_at
) AS completed WHERE contract.chain='a';
INSERT INTO m71_results(step,decision,result_document)
SELECT 'resolve_a_terminal',resolved.decision,resolved.result_document
FROM m71_contract AS contract
CROSS JOIN LATERAL media.resolve_protected_object_fetch_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7100000-0000-4000-8000-000000000040',
 'a7100000-0000-4000-8000-000000000050',
 'a7100000-0000-4000-8000-000000000030',
 'a7100000-0000-4000-8000-000000000012',
 'a7100000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012',contract.request_hash
) AS resolved WHERE contract.chain='a';
RESET ROLE;
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
  (SELECT decision='applied' AND result_document->>'outcome'='succeeded'
   FROM m71_results WHERE step='complete_a')
  AND (SELECT decision='replay' FROM m71_results
       WHERE step='complete_a_replay')
  AND (SELECT decision='completed_replay'
       AND result_document=(SELECT result_document FROM m71_results
                            WHERE step='complete_a')
       FROM m71_results WHERE step='resolve_a_terminal')
  AND (SELECT state='served' AND NOT reconciliation_required
       FROM media.protected_object_fetches
       WHERE operation_id='a7100000-0000-4000-8000-000000000040'),
  'exact owner/claim/fence completion is durable and exact-replay safe');

-- Chain B exercises exact permanent failure/replay in a savepoint, then rolls
-- it back to test fence-pass -> revocation -> Claim in one final DB recheck.
SET SESSION AUTHORIZATION sms_test_m71_object_gateway_login;
SET LOCAL ROLE svc_media_object_gateway;
INSERT INTO m71_results
SELECT 'prepare_b',prepared.* FROM m71_contract AS contract
CROSS JOIN LATERAL media.prepare_protected_object_fetch_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7110000-0000-4000-8000-000000000040',
 'a7110000-0000-4000-8000-000000000050',
 'a7110000-0000-4000-8000-000000000030',
 'a7100000-0000-4000-8000-000000000012',
 'a7110000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012',
 'a7110000-0000-4000-8000-000000000060',contract.claim_hash,
 contract.token_version,contract.hmac_key_version,
 contract.secret_digest_sha256,contract.request_hash,contract.prepared_at
) AS prepared WHERE contract.chain='b';
RESET ROLE;
RESET SESSION AUTHORIZATION;
UPDATE m71_contract AS contract SET
 final_fence_hash=media.protected_object_final_fence_hash_v1(gateway_fetch),
 claimed_at=statement_timestamp()
FROM media.protected_object_fetches AS gateway_fetch
WHERE contract.chain='b'
  AND gateway_fetch.operation_id='a7110000-0000-4000-8000-000000000040';

SAVEPOINT before_permanent_failure;
UPDATE m71_contract SET completed_at=statement_timestamp() WHERE chain='b';
SET SESSION AUTHORIZATION sms_test_m71_object_gateway_login;
SET LOCAL ROLE svc_media_object_gateway;
INSERT INTO m71_results(step,decision)
SELECT 'fail_b',failed.decision FROM m71_contract AS contract
CROSS JOIN LATERAL media.fail_prepared_object_fetch_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7110000-0000-4000-8000-000000000040',
 'a7110000-0000-4000-8000-000000000050',
 'a7110000-0000-4000-8000-000000000030',
 'a7100000-0000-4000-8000-000000000012',
 'a7110000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012',contract.request_hash,
 'a7110000-0000-4000-8000-000000000060',contract.claim_hash,
 'object_integrity_failed',contract.completed_at
) AS failed WHERE contract.chain='b';
INSERT INTO m71_results(step,decision)
SELECT 'fail_b_replay',failed.decision FROM m71_contract AS contract
CROSS JOIN LATERAL media.fail_prepared_object_fetch_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7110000-0000-4000-8000-000000000040',
 'a7110000-0000-4000-8000-000000000050',
 'a7110000-0000-4000-8000-000000000030',
 'a7100000-0000-4000-8000-000000000012',
 'a7110000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012',contract.request_hash,
 'a7110000-0000-4000-8000-000000000060',contract.claim_hash,
 'object_integrity_failed',contract.completed_at
) AS failed WHERE contract.chain='b';
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(
  (SELECT decision='failed' FROM m71_results WHERE step='fail_b')
  AND (SELECT decision='failure_replay' FROM m71_results
       WHERE step='fail_b_replay')
  AND (SELECT state='failed' AND canonical_error='object_integrity_failed'
       FROM media.protected_object_fetches
       WHERE operation_id='a7110000-0000-4000-8000-000000000040'),
  'permanent pre-body integrity failure is terminal and replay safe');
ROLLBACK TO SAVEPOINT before_permanent_failure;

SAVEPOINT before_profile_failover;
SET LOCAL session_replication_role=replica;
UPDATE media.sessions SET profile_id='dialogic_xms_failover_profile'
WHERE deployment_id='30000000-0000-4000-8000-000000000001'
  AND id='a6680000-0000-4000-8000-000000000013';
UPDATE media.session_lifecycle
SET profile_id='dialogic_xms_failover_profile'
WHERE deployment_id='30000000-0000-4000-8000-000000000001'
  AND session_id='a6680000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role=origin;
SET SESSION AUTHORIZATION sms_test_m71_object_gateway_login;
SET LOCAL ROLE svc_media_object_gateway;
INSERT INTO m71_results(step,decision,claim_hash,result_document)
SELECT 'claim_b_profile_failover',claimed.decision,claimed.claim_hash,
       claimed.result_document
FROM m71_contract AS contract
CROSS JOIN LATERAL media.claim_protected_object_fetch_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7110000-0000-4000-8000-000000000040',
 'a7110000-0000-4000-8000-000000000050',
 'a7110000-0000-4000-8000-000000000030',
 'a7100000-0000-4000-8000-000000000012',
 'a7110000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012',contract.request_hash,
 'a7110000-0000-4000-8000-000000000060',contract.claim_hash,
 contract.final_fence_hash,contract.claimed_at
) AS claimed WHERE contract.chain='b';
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(
  (SELECT decision='denied' FROM m71_results
   WHERE step='claim_b_profile_failover')
  AND (SELECT state='failed'
       AND canonical_error='delivery_authority_denied'
       AND stream_fence_hash IS NULL AND body_attempt_id IS NULL
       FROM media.protected_object_fetches
       WHERE operation_id='a7110000-0000-4000-8000-000000000040'),
  'Claim rechecks current session provider/profile after final fence');
ROLLBACK TO SAVEPOINT before_profile_failover;

-- The fence was calculated before revocation. Claim must not trust that echo:
-- it re-locks every authority row and terminalizes the exact owner without a
-- streaming/body attempt when current grant authority is gone.
SELECT set_config('app.media_asset_writer','on',true);
UPDATE media.asset_grants SET
 revoked_at=statement_timestamp(),
 revoked_by='95000000-0000-4000-8000-00000000000a',
 revocation_request_id='a7100000-0000-4000-8000-000000000001',
 revocation_event_id='a7110000-0000-4000-8000-000000000070',
 revocation_request_hash=decode(repeat('70',32),'hex'),
 revocation_reason_code='authority_revoked',
 revoked_outbox_payload_sha256=decode(repeat('71',32),'hex')
WHERE deployment_id='30000000-0000-4000-8000-000000000001'
  AND id='a7110000-0000-4000-8000-000000000030';
SELECT set_config('app.media_asset_writer','',true);

SET SESSION AUTHORIZATION sms_test_m71_object_gateway_login;
SET LOCAL ROLE svc_media_object_gateway;
INSERT INTO m71_results(step,decision,claim_hash,result_document)
SELECT 'claim_b_revoked',claimed.decision,claimed.claim_hash,
       claimed.result_document
FROM m71_contract AS contract
CROSS JOIN LATERAL media.claim_protected_object_fetch_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7110000-0000-4000-8000-000000000040',
 'a7110000-0000-4000-8000-000000000050',
 'a7110000-0000-4000-8000-000000000030',
 'a7100000-0000-4000-8000-000000000012',
 'a7110000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012',contract.request_hash,
 'a7110000-0000-4000-8000-000000000060',contract.claim_hash,
 contract.final_fence_hash,contract.claimed_at
) AS claimed WHERE contract.chain='b';
INSERT INTO m71_results(step,decision,result_document)
SELECT 'resolve_b_denied',resolved.decision,resolved.result_document
FROM m71_contract AS contract
CROSS JOIN LATERAL media.resolve_protected_object_fetch_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a7110000-0000-4000-8000-000000000040',
 'a7110000-0000-4000-8000-000000000050',
 'a7110000-0000-4000-8000-000000000030',
 'a7100000-0000-4000-8000-000000000012',
 'a7110000-0000-4000-8000-000000000020',
 'a6680000-0000-4000-8000-000000000013',
 'a6680000-0000-4000-8000-000000000012',contract.request_hash
) AS resolved WHERE contract.chain='b';
RESET ROLE;
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
  (SELECT decision='denied' FROM m71_results WHERE step='claim_b_revoked')
  AND (SELECT decision='denied' FROM m71_results
       WHERE step='resolve_b_denied')
  AND (SELECT state='failed'
       AND canonical_error='delivery_authority_denied'
       AND stream_fence_hash IS NULL AND body_attempt_id IS NULL
       AND stream_started_at IS NULL
       FROM media.protected_object_fetches
       WHERE operation_id='a7110000-0000-4000-8000-000000000040'),
  'Claim closes fence/revocation TOCTOU and denied creates zero body attempts');

SELECT pg_temp.assert_true(
  NOT EXISTS (
    SELECT 1 FROM information_schema.columns
     WHERE table_schema='media' AND table_name='protected_object_fetches'
       AND column_name~'(bearer|url|locator|credential|storage_key|raw|body_bytes)'
  ) AND NOT EXISTS (
    SELECT 1 FROM media.protected_object_fetches
     WHERE octet_length(content_sha256)<>32
        OR octet_length(secret_digest_sha256)<>32
        OR octet_length(request_hash)<>32
  ),'journal schema stores only safe identifiers, metadata and fixed digests');

ROLLBACK;
