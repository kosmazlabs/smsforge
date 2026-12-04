\set ON_ERROR_STOP on

-- N-1 creates a real ended Dialogic session. At migration 074 high water the
-- lifecycle trigger is already installed, so the three source events project
-- the same exact ended authority as a fresh migration chain.
\ir media-session-lifecycle-upgrade-fixture.sql

BEGIN;

SELECT set_config('app.deployment_id',
         '30000000-0000-4000-8000-000000000001',true),
       set_config('app.tenant_id',
         '40000000-0000-4000-8000-00000000000a',true),
       set_config('app.actor_id',
         '95000000-0000-4000-8000-00000000000a',true),
       set_config('app.request_id',
         'a6750000-0000-4000-8000-000000000001',true);

-- The inherited lifecycle source fixture intentionally leaves its DMD action
-- pending. Complete it through the reviewed runtime APIs before attaching
-- playback authority; direct fixture mutation would bypass the durable source
-- action/result-outbox proof that migration 075 revalidates.
SET LOCAL ROLE svc_media_gateway;
SELECT decision FROM media.claim_session_action_v2(
  '40000000-0000-4000-8000-00000000000a','site-primary',7,
  'a6670000-0000-4000-8000-000000000012',
  'a6670000-0000-4000-8000-000000000015',
  decode(repeat('84',32),'hex'),
  'a6750000-0000-4000-8000-000000000010',
  'a6750000-0000-4000-8000-000000000011',clock_timestamp());
SELECT decision FROM media.complete_session_action_v2(
  '40000000-0000-4000-8000-00000000000a',
  'a6670000-0000-4000-8000-000000000012',
  'a6670000-0000-4000-8000-000000000015',
  'a6670000-0000-4000-8000-000000000016',
  decode(repeat('84',32),'hex'),decode(repeat('88',32),'hex'),
  pg_catalog.jsonb_build_object(
    'outcome','accepted','session_state','active',
    'canonical_error',NULL,'reconciliation_required',false
  ),clock_timestamp(),
  'a6750000-0000-4000-8000-000000000012',
  'a6750000-0000-4000-8000-000000000013');
RESET ROLE;

DO $fixture$
DECLARE
  deployment constant uuid:='30000000-0000-4000-8000-000000000001';
  tenant constant uuid:='40000000-0000-4000-8000-00000000000a';
  source_action_id constant uuid:='a6670000-0000-4000-8000-000000000012';
  fixture_session_id constant uuid:=
    'a6670000-0000-4000-8000-000000000013';
  object_id constant uuid:='a6750000-0000-4000-8000-000000000020';
  scan_id constant uuid:='a6750000-0000-4000-8000-000000000021';
  asset_id constant uuid:='a6750000-0000-4000-8000-000000000022';
  policy_id constant uuid:='a6750000-0000-4000-8000-000000000023';
  playback_action_id constant uuid:='a6750000-0000-4000-8000-000000000030';
  action_event_id constant uuid:='a6750000-0000-4000-8000-000000000031';
  authorization_evidence_id constant uuid:=
    'a6750000-0000-4000-8000-000000000032';
  grant_id constant uuid:='a6750000-0000-4000-8000-000000000033';
  operation_id constant uuid:='a6750000-0000-4000-8000-000000000040';
  operation_request_event_id constant uuid:=
    'a6750000-0000-4000-8000-000000000041';
  operation_result_event_id constant uuid:=
    'a6750000-0000-4000-8000-000000000042';
  ended_at timestamptz;
  accepted_at timestamptz;
  requested_at timestamptz;
  claimed_at timestamptz;
  completed_at timestamptz;
  action_document jsonb;
  operation_request_document jsonb;
  operation_result_document jsonb;
  action_payload bytea;
  operation_request_payload bytea;
  operation_result_payload bytea;
  operation_result_hash bytea;
BEGIN
  SELECT lifecycle.ended_at::timestamptz INTO STRICT ended_at
    FROM media.session_lifecycle AS lifecycle
   WHERE lifecycle.deployment_id=deployment
     AND lifecycle.tenant_id=tenant
     AND lifecycle.session_id=fixture_session_id
     AND lifecycle.confirmed_state='ended'
     AND lifecycle.last_source_event_type='session_ended'
     AND lifecycle.site_id='site-primary'
     AND lifecycle.deployment_epoch=7;
  accepted_at:=ended_at-interval '4 microseconds';
  requested_at:=ended_at-interval '3 microseconds';
  claimed_at:=ended_at-interval '2 microseconds';
  completed_at:=ended_at-interval '1 microsecond';

  action_document:=pg_catalog.jsonb_build_object(
    'schema_version',1,
    'playback_action_id',playback_action_id,
    'source_session_action_id',source_action_id,
    'session_id',fixture_session_id,
    'asset_id',asset_id,
    'media_kind','audio',
    'policy_snapshot_id',policy_id,
    'authorization_evidence_id',authorization_evidence_id
  );
  operation_request_document:=pg_catalog.jsonb_build_object(
    'schema_version',1,
    'operation_id',operation_id,
    'playback_action_id',playback_action_id,
    'operation','play',
    'asset_id',asset_id,
    'grant_id',grant_id,
    'expected_action_version',1
  );
  operation_result_document:=pg_catalog.jsonb_build_object(
    'schema_version',1,
    'operation_id',operation_id,
    'outcome','succeeded',
    'playback_state','playing',
    'canonical_error',NULL,
    'reconciliation_required',false
  );
  operation_result_hash:=media.playback_result_hash_v1(
    operation_result_document,'play'
  );
  action_payload:=media.safe_media_outbox_envelope_v1(
    action_event_id,'media.playback_requested',deployment,tenant,
    playback_action_id,fixture_session_id,source_action_id,accepted_at,
    pg_catalog.jsonb_build_object(
      'playback_action_id',playback_action_id,
      'source_session_action_id',source_action_id,
      'session_id',fixture_session_id,
      'asset_id',asset_id,
      'media_kind','audio',
      'policy_snapshot_id',policy_id,
      'authorization_evidence_id',authorization_evidence_id,
      'site_id','site-primary',
      'deployment_epoch',7
    )
  );
  operation_request_payload:=media.safe_media_outbox_envelope_v1(
    operation_request_event_id,'media.playback_operation_requested',
    deployment,tenant,playback_action_id,fixture_session_id,action_event_id,
    requested_at,pg_catalog.jsonb_build_object(
      'operation_id',operation_id,
      'playback_action_id',playback_action_id,
      'asset_id',asset_id,
      'operation','play',
      'grant_id',grant_id,
      'expected_action_version',1,
      'site_id','site-primary',
      'deployment_epoch',7
    )
  );
  operation_result_payload:=media.safe_media_outbox_envelope_v1(
    operation_result_event_id,'media.playback_operation_completed',
    deployment,tenant,playback_action_id,fixture_session_id,
    operation_request_event_id,completed_at,
    pg_catalog.jsonb_build_object(
      'operation_id',operation_id,
      'playback_action_id',playback_action_id,
      'operation','play',
      'result_sha256',pg_catalog.encode(operation_result_hash,'hex'),
      'outcome','succeeded',
      'playback_state','playing',
      'canonical_error',NULL,
      'reconciliation_required',false,
      'site_id','site-primary',
      'deployment_epoch',7
    )
  );

  PERFORM pg_catalog.set_config('session_replication_role','replica',true);
  INSERT INTO objectstore.objects (
    id,deployment_id,tenant_id,bucket,category,declared_mime,
    detected_mime,byte_size,content_sha256,state,scan_status,created_by,
    retention_until,legal_hold
  ) VALUES (
    object_id,deployment,tenant,'media-assets','media_asset','audio/wav',
    'audio/wav',32,decode(repeat('75',32),'hex'),'available','clean',
    '95000000-0000-4000-8000-00000000000a',
    ended_at+interval '1 day',false
  );
  INSERT INTO objectstore.scan_results (
    id,deployment_id,tenant_id,object_id,engine,engine_version,
    signature_version,result,result_code,scanned_at
  ) VALUES (
    scan_id,deployment,tenant,object_id,'clamav','1.0','2026-08-30',
    'clean','clean',accepted_at
  );
  INSERT INTO media.assets (
    deployment_id,tenant_id,id,object_id,clean_scan_result_id,media_kind,
    detected_mime,byte_size,content_sha256,policy_snapshot_id,
    registered_by,registration_request_id,origin_site_id,
    origin_deployment_epoch,retention_until_snapshot,legal_hold_snapshot,
    state,registered_at,registration_outbox_payload_sha256
  ) VALUES (
    deployment,tenant,asset_id,object_id,scan_id,'audio','audio/wav',32,
    decode(repeat('75',32),'hex'),policy_id,
    '95000000-0000-4000-8000-00000000000a',
    'a6750000-0000-4000-8000-000000000024','site-primary',7,
    ended_at+interval '1 day',false,'active',accepted_at,
    decode(repeat('76',32),'hex')
  );
  INSERT INTO media.playback_actions (
    deployment_id,tenant_id,id,source_session_action_id,session_id,
    asset_id,request_event_id,idempotency_key,request_hash,
    action_document,provider_id,profile_id,media_kind,policy_snapshot_id,
    site_id,deployment_epoch,state,version,last_operation_id,
    reconciliation_required,request_outbox_payload_sha256,accepted_at,
    updated_at
  ) VALUES (
    deployment,tenant,playback_action_id,source_action_id,
    fixture_session_id,
    asset_id,action_event_id,'idem_playback_final_cdr_075_action',
    decode(repeat('77',32),'hex'),action_document,'dialogic_xms',
    'dialogic_xms_2_public_call_resource','audio',policy_id,
    'site-primary',7,'playing',4,operation_id,false,
    extensions.digest(action_payload,'sha256'),accepted_at,completed_at
  );
  INSERT INTO media.asset_grants (
    deployment_id,tenant_id,id,asset_id,purpose,playback_action_id,
    secret_digest_sha256,secret_format_version,hmac_key_version,
    idempotency_key,request_hash,issuer_actor_id,issuer_request_id,site_id,
    deployment_epoch,max_accesses,expires_at,retention_until_snapshot,
    legal_hold_snapshot,issued_at,issued_outbox_payload_sha256
  ) VALUES (
    deployment,tenant,grant_id,asset_id,'xms_playback_fetch',
    playback_action_id,decode(repeat('78',32),'hex'),'v1',1,
    'idem_playback_final_cdr_075_grant',decode(repeat('79',32),'hex'),
    '95000000-0000-4000-8000-00000000000a',
    'a6750000-0000-4000-8000-000000000034','site-primary',7,1,
    accepted_at+interval '15 minutes',ended_at+interval '1 day',false,
    accepted_at,decode(repeat('7a',32),'hex')
  );
  INSERT INTO media.playback_operations (
    deployment_id,tenant_id,id,playback_action_id,asset_id,grant_id,
    request_event_id,result_event_id,operation_kind,idempotency_key,
    request_hash,claim_hash,request_document,site_id,deployment_epoch,
    action_fence_version,pinned_hmac_key_version,state,result_hash,
    result_document,request_outbox_payload_sha256,
    result_outbox_payload_sha256,requested_at,claimed_at,completed_at,
    updated_at
  ) VALUES (
    deployment,tenant,operation_id,playback_action_id,asset_id,grant_id,
    operation_request_event_id,operation_result_event_id,'play',
    'idem_playback_final_cdr_075_operation',decode(repeat('7b',32),'hex'),
    decode(repeat('7c',32),'hex'),operation_request_document,
    'site-primary',7,4,1,'completed',operation_result_hash,
    operation_result_document,
    extensions.digest(operation_request_payload,'sha256'),
    extensions.digest(operation_result_payload,'sha256'),requested_at,
    claimed_at,completed_at,completed_at
  );

  INSERT INTO messaging.outbox (
    deployment_id,tenant_id,id,aggregate_type,aggregate_id,topic,
    partition_key,payload,deployment_epoch,created_at,available_at
  ) VALUES
    (deployment,tenant,action_event_id,'media_playback',
     playback_action_id,'media.playback_requested.v1',
     tenant::text||':'||playback_action_id::text,action_payload,7,
     accepted_at,accepted_at),
    (deployment,tenant,operation_request_event_id,'media_playback',
     playback_action_id,'media.playback_operation_requested.v1',
     tenant::text||':'||playback_action_id::text,operation_request_payload,7,
     requested_at,requested_at),
    (deployment,tenant,operation_result_event_id,'media_playback',
     playback_action_id,'media.playback_operation_completed.v1',
     tenant::text||':'||playback_action_id::text,operation_result_payload,7,
     completed_at,completed_at);

  INSERT INTO media.identity_registry (
    deployment_id,tenant_id,identity_id,identity_kind,action_id,created_at
  ) VALUES
    (deployment,tenant,playback_action_id,'playback_action',
     source_action_id,accepted_at),
    (deployment,tenant,action_event_id,'playback_event',
     source_action_id,accepted_at),
    (deployment,tenant,operation_id,'playback_operation',
     source_action_id,requested_at),
    (deployment,tenant,operation_request_event_id,'playback_event',
     source_action_id,requested_at),
    (deployment,tenant,operation_result_event_id,'playback_event',
     source_action_id,requested_at);
  PERFORM pg_catalog.set_config('session_replication_role','origin',true);

  IF media.valid_playback_action_document_v1(action_document) IS NOT TRUE
     OR media.valid_playback_operation_document_v1(
          operation_request_document
        ) IS NOT TRUE
     OR media.valid_playback_result_document_v1(
          operation_result_document,'play'
        ) IS NOT TRUE
     OR (SELECT pg_catalog.count(*) FROM messaging.outbox
          WHERE deployment_id=deployment AND tenant_id=tenant
            AND id IN (
              action_event_id,operation_request_event_id,
              operation_result_event_id
            ))<>3 THEN
    RAISE EXCEPTION '075 N-1 playback authority fixture is not exact';
  END IF;
END
$fixture$;

-- On N-1 this CDR is deliberately written through the gateway primitive that
-- 075 revokes.  The same deterministic fixture may be rebuilt after 075 for
-- the numbered attack/concurrency suites, but then it can reach that reviewed
-- storage primitive only through owner_media fixture authority.  In either
-- mode no playback authorization is synthesized or attached retroactively.
SELECT media.cdr_timestamp_v1(lifecycle.ended_at::timestamptz)
         AS fixture_provider_occurred_at
  FROM media.session_lifecycle AS lifecycle
 WHERE lifecycle.session_id='a6670000-0000-4000-8000-000000000013'
\gset
SELECT pg_catalog.has_function_privilege(
  'svc_media_gateway',
  'media.apply_session_cdr_v1(uuid,text,bigint,uuid,uuid,uuid,jsonb)',
  'EXECUTE'
) AS fixture_legacy_gateway_cdr
\gset
\if :fixture_legacy_gateway_cdr
SET LOCAL ROLE svc_media_gateway;
\else
SET LOCAL ROLE owner_media;
\endif
SELECT decision AS preexisting_cdr_decision
  FROM media.apply_session_cdr_v1(
    '40000000-0000-4000-8000-00000000000a','site-primary',7,
    'a6670000-0000-4000-8000-000000000013',
    'a6750000-0000-4000-8000-000000000060',
    'a6750000-0000-4000-8000-000000000061',
    pg_catalog.jsonb_build_object(
      'schema_version',1,
      'deployment_id','30000000-0000-4000-8000-000000000001',
      'tenant_id','40000000-0000-4000-8000-00000000000a',
      'session_id','a6670000-0000-4000-8000-000000000013',
      'event_id','a6750000-0000-4000-8000-000000000060',
      'cdr_record_id','a6750000-0000-4000-8000-000000000061',
      'provider_record_identity_token',
        pg_catalog.concat('tok_',pg_catalog.repeat('c',16)),
      'vendor_semantic_sha256',repeat('d1',32),
      'source_artifact_sha256',repeat('d2',32),
      'finality','final','correction_of',NULL,
      'provider_occurred_at',:'fixture_provider_occurred_at',
      'authentication_evidence_id',
        'a6670000-0000-4000-8000-000000000045',
      'cdr_evidence_id','a6750000-0000-4000-8000-000000000062'
    )
  ) \gset
RESET ROLE;

DO $fixture_postcondition$
BEGIN
  IF (SELECT pg_catalog.count(*) FROM media.cdr_records
          WHERE cdr_record_id=
                'a6750000-0000-4000-8000-000000000061')<>1 THEN
    RAISE EXCEPTION '075 N-1 pre-existing CDR fixture is not exact';
  END IF;
END
$fixture_postcondition$;

COMMIT;
