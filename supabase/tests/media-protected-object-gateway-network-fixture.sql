\set ON_ERROR_STOP on

-- Trusted local/CI-only setup for the protected object gateway network
-- fixture. The reviewed 066-069 active audio authority chain must already
-- exist. Object and scan rows below model the external upload/scanner
-- boundary; every 070 media transition still uses its production RPC.
BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
SET LOCAL TimeZone = 'UTC';

-- psql does not substitute variables inside dollar-quoted PL/pgSQL bodies.
-- Snapshot the complete caller document before entering any DO block.
SELECT set_config('app.fixture_deployment_id', :'deployment_id', true),
       set_config('app.fixture_tenant_id', :'tenant_id', true),
       set_config('app.fixture_media_gateway_actor_id', :'media_gateway_actor_id', true),
       set_config('app.fixture_fake_xms_actor_id', :'fake_xms_actor_id', true),
       set_config('app.fixture_site_id', :'site_id', true),
       set_config('app.fixture_deployment_epoch', :'deployment_epoch', true),
       set_config('app.fixture_media_case', :'media_case', true),
       set_config('app.fixture_source_session_action_id', :'source_session_action_id', true),
       set_config('app.fixture_session_id', :'session_id', true),
       set_config('app.fixture_av_source_session_action_id', :'av_source_session_action_id', true),
       set_config('app.fixture_av_session_id', :'av_session_id', true),
       set_config('app.fixture_object_id', :'object_id', true),
       set_config('app.fixture_scan_result_id', :'scan_result_id', true),
       set_config('app.fixture_asset_id', :'asset_id', true),
       set_config('app.fixture_policy_snapshot_id', :'policy_snapshot_id', true),
       set_config('app.fixture_playback_action_id', :'playback_action_id', true),
       set_config('app.fixture_action_request_event_id', :'action_request_event_id', true),
       set_config('app.fixture_authorization_evidence_id', :'authorization_evidence_id', true),
       set_config('app.fixture_operation_id', :'operation_id', true),
       set_config('app.fixture_operation_request_event_id', :'operation_request_event_id', true),
       set_config('app.fixture_operation_result_event_id', :'operation_result_event_id', true),
       set_config('app.fixture_grant_id', :'grant_id', true),
       set_config('app.fixture_access_id', :'access_id', true),
       set_config('app.fixture_media_kind', :'media_kind', true),
       set_config('app.fixture_detected_mime', :'detected_mime', true),
       set_config('app.fixture_byte_size', :'byte_size', true),
       set_config('app.fixture_content_sha256', :'content_sha256', true),
       set_config('app.fixture_operation_request_hash', :'operation_request_hash', true),
       set_config('app.fixture_operation_claim_hash', :'operation_claim_hash', true),
       set_config('app.fixture_operation_idempotency_key', :'operation_idempotency_key', true),
       set_config('app.fixture_grant_secret_digest_sha256', :'grant_secret_digest_sha256', true),
       set_config('app.fixture_grant_request_hash', :'grant_request_hash', true),
       set_config('app.fixture_grant_idempotency_key', :'grant_idempotency_key', true),
       set_config('app.fixture_hmac_key_version', :'hmac_key_version', true)
\g /dev/null

-- Context request IDs are deterministic fixture metadata, not public
-- identities. SHA-256 label separation prevents reuse of a business UUID and
-- keeps these audit selectors reproducible without accepting extra input.
WITH labels(label) AS (
  VALUES ('registration'),('key_activation'),('action_accept'),
         ('operation_request'),('operation_claim'),('resolver_preflight')
), digests AS (
  SELECT label,pg_catalog.encode(extensions.digest(pg_catalog.convert_to(
           'media-object-gateway-072b:'||
             current_setting('app.fixture_media_case')||':'||label||':'||
             current_setting('app.fixture_asset_id'),
           'UTF8'
         ),'sha256'),'hex') AS value
    FROM labels
)
SELECT set_config(
         'app.fixture_'||label||'_context_id',
         (
           pg_catalog.substr(value,1,8)||'-'||
           pg_catalog.substr(value,9,4)||'-4'||
           pg_catalog.substr(value,14,3)||'-8'||
           pg_catalog.substr(value,18,3)||'-'||
           pg_catalog.substr(value,21,12)
         )::uuid::text,
         true
       )
  FROM digests
\g /dev/null

DO $preflight$
DECLARE
  fixture_id uuid;
BEGIN
  IF current_setting('app.fixture_deployment_id')::uuid IS DISTINCT FROM
       '30000000-0000-4000-8000-000000000001'::uuid
     OR current_setting('app.fixture_tenant_id')::uuid IS DISTINCT FROM
       '40000000-0000-4000-8000-00000000000a'::uuid
     OR current_setting('app.fixture_media_gateway_actor_id')::uuid IS DISTINCT FROM
       '95000000-0000-4000-8000-00000000000a'::uuid
     OR current_setting('app.fixture_fake_xms_actor_id')::uuid IS DISTINCT FROM
       '95000000-0000-4000-8000-00000000000b'::uuid
     OR current_setting('app.fixture_site_id') IS DISTINCT FROM 'site-primary'
     OR current_setting('app.fixture_deployment_epoch')::bigint IS DISTINCT FROM 7
     OR current_setting('app.fixture_av_source_session_action_id')::uuid=
          current_setting('app.fixture_av_session_id')::uuid
     OR current_setting('app.fixture_av_source_session_action_id')::uuid=
          'a6680000-0000-4000-8000-000000000012'::uuid
     OR current_setting('app.fixture_av_session_id')::uuid=
          'a6680000-0000-4000-8000-000000000013'::uuid
     OR NOT (
       (current_setting('app.fixture_media_case')='audio'
        AND current_setting('app.fixture_source_session_action_id')::uuid=
              'a6680000-0000-4000-8000-000000000012'::uuid
        AND current_setting('app.fixture_session_id')::uuid=
              'a6680000-0000-4000-8000-000000000013'::uuid
        AND current_setting('app.fixture_media_kind')='audio'
        AND current_setting('app.fixture_detected_mime')='audio/wav'
        AND current_setting('app.fixture_byte_size')::bigint=16044
        AND current_setting('app.fixture_content_sha256')=
              '56d4af65701c26df20bd4021eda95b6e830348ce3a746086079fe89285548dc9')
       OR (current_setting('app.fixture_media_case')='video'
        AND current_setting('app.fixture_source_session_action_id')::uuid=
              current_setting('app.fixture_av_source_session_action_id')::uuid
        AND current_setting('app.fixture_session_id')::uuid=
              current_setting('app.fixture_av_session_id')::uuid
        AND current_setting('app.fixture_media_kind')='video'
        AND current_setting('app.fixture_detected_mime')='video/mp4'
        AND current_setting('app.fixture_byte_size')::bigint=32768
        AND current_setting('app.fixture_content_sha256')=
              '463e0b1ace67a63462ddcde1c1386b030bbc1e37a137bef253e1fb677a997839')
       OR (current_setting('app.fixture_media_case')='audio_video'
        AND current_setting('app.fixture_source_session_action_id')::uuid=
              current_setting('app.fixture_av_source_session_action_id')::uuid
        AND current_setting('app.fixture_session_id')::uuid=
              current_setting('app.fixture_av_session_id')::uuid
        AND current_setting('app.fixture_media_kind')='audio_video'
        AND current_setting('app.fixture_detected_mime')='video/mp4'
        AND current_setting('app.fixture_byte_size')::bigint=49152
        AND current_setting('app.fixture_content_sha256')=
              'c2d1711d20f40b8f9cb3ce8d4acc4a7e3e02e64999f9f81a7962989a567f2bf8')
     )
     OR current_setting('app.fixture_hmac_key_version')::integer IS DISTINCT FROM 1 THEN
    RAISE EXCEPTION 'protected object gateway fixture identity is invalid';
  END IF;

  IF pg_catalog.to_regclass('media.protected_object_fetches') IS NULL
     OR pg_catalog.to_regrole('svc_media_object_gateway') IS NULL
     OR pg_catalog.to_regprocedure(
          'media.register_media_asset_v1(uuid,text,bigint,uuid,uuid,uuid,text,uuid,timestamp with time zone)'
        ) IS NULL
     OR pg_catalog.to_regprocedure(
          'media.accept_playback_action_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,text,bytea,jsonb,timestamp with time zone)'
        ) IS NULL
     OR pg_catalog.to_regprocedure(
          'media.request_playback_operation_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,text,text,bytea,bytea,jsonb,timestamp with time zone)'
        ) IS NULL
     OR pg_catalog.to_regprocedure(
          'media.pin_playback_grant_key_version_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid)'
        ) IS NULL
     OR pg_catalog.to_regprocedure(
          'media.claim_playback_operation_with_jit_grant_v3(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text)'
        ) IS NULL
     OR pg_catalog.to_regprocedure(
          'media.resolve_protected_object_fetch_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea)'
        ) IS NULL THEN
    RAISE EXCEPTION 'protected object gateway fixture requires migrations 070 and 071';
  END IF;

  IF NOT pg_catalog.has_function_privilege(
       'svc_media_gateway',
       'media.request_playback_operation_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,text,text,bytea,bytea,jsonb,timestamp with time zone)',
       'EXECUTE'
     )
     OR NOT pg_catalog.has_function_privilege(
       'svc_media_gateway',
       'media.claim_playback_operation_with_jit_grant_v3(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text)',
       'EXECUTE'
     )
     OR NOT pg_catalog.has_function_privilege(
       'svc_media_object_gateway',
       'media.resolve_protected_object_fetch_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea)',
       'EXECUTE'
     ) THEN
    RAISE EXCEPTION 'protected object gateway fixture runtime ACL drift';
  END IF;

  IF current_setting('app.fixture_content_sha256')
       !~ '^[0-9a-f]{64}$'
     OR current_setting('app.fixture_operation_request_hash')
       !~ '^[0-9a-f]{64}$'
     OR current_setting('app.fixture_operation_claim_hash')
       !~ '^[0-9a-f]{64}$'
     OR current_setting('app.fixture_grant_secret_digest_sha256')
       !~ '^[0-9a-f]{64}$'
     OR current_setting('app.fixture_grant_request_hash')
       !~ '^[0-9a-f]{64}$'
     OR current_setting('app.fixture_content_sha256')=repeat('0',64)
     OR current_setting('app.fixture_operation_request_hash')=repeat('0',64)
     OR current_setting('app.fixture_operation_claim_hash')=repeat('0',64)
     OR current_setting('app.fixture_grant_secret_digest_sha256')=repeat('0',64)
     OR current_setting('app.fixture_grant_request_hash')=repeat('0',64)
     OR (SELECT pg_catalog.count(DISTINCT digest_value)
           FROM pg_catalog.unnest(ARRAY[
             current_setting('app.fixture_content_sha256'),
             current_setting('app.fixture_operation_request_hash'),
             current_setting('app.fixture_operation_claim_hash'),
             current_setting('app.fixture_grant_secret_digest_sha256'),
             current_setting('app.fixture_grant_request_hash')
           ]) AS digests(digest_value))<>5
     OR current_setting('app.fixture_operation_idempotency_key')
          !~ '^idem_[A-Za-z0-9_-]{15,123}$'
     OR pg_catalog.octet_length(
          current_setting('app.fixture_operation_idempotency_key')
        ) NOT BETWEEN 20 AND 128
     OR current_setting('app.fixture_grant_idempotency_key')
          !~ '^idem_[A-Za-z0-9_-]{15,123}$'
     OR pg_catalog.octet_length(
          current_setting('app.fixture_grant_idempotency_key')
        ) NOT BETWEEN 20 AND 128
     OR current_setting('app.fixture_operation_idempotency_key')=
          current_setting('app.fixture_grant_idempotency_key') THEN
    RAISE EXCEPTION 'protected object gateway fixture digest material is invalid';
  END IF;

  FOREACH fixture_id IN ARRAY ARRAY[
    current_setting('app.fixture_object_id')::uuid,
    current_setting('app.fixture_scan_result_id')::uuid,
    current_setting('app.fixture_asset_id')::uuid,
    current_setting('app.fixture_policy_snapshot_id')::uuid,
    current_setting('app.fixture_playback_action_id')::uuid,
    current_setting('app.fixture_action_request_event_id')::uuid,
    current_setting('app.fixture_authorization_evidence_id')::uuid,
    current_setting('app.fixture_operation_id')::uuid,
    current_setting('app.fixture_operation_request_event_id')::uuid,
    current_setting('app.fixture_operation_result_event_id')::uuid,
    current_setting('app.fixture_grant_id')::uuid,
    current_setting('app.fixture_access_id')::uuid
  ] LOOP
    IF fixture_id IS NULL THEN
      RAISE EXCEPTION 'protected object gateway fixture UUID is null';
    END IF;
  END LOOP;

  IF (SELECT pg_catalog.count(DISTINCT identity_uuid)
        FROM pg_catalog.unnest(ARRAY[
          current_setting('app.fixture_object_id')::uuid,
          current_setting('app.fixture_scan_result_id')::uuid,
          current_setting('app.fixture_asset_id')::uuid,
          current_setting('app.fixture_policy_snapshot_id')::uuid,
          current_setting('app.fixture_playback_action_id')::uuid,
          current_setting('app.fixture_action_request_event_id')::uuid,
          current_setting('app.fixture_authorization_evidence_id')::uuid,
          current_setting('app.fixture_operation_id')::uuid,
          current_setting('app.fixture_operation_request_event_id')::uuid,
          current_setting('app.fixture_operation_result_event_id')::uuid,
          current_setting('app.fixture_grant_id')::uuid,
          current_setting('app.fixture_access_id')::uuid,
          current_setting('app.fixture_av_source_session_action_id')::uuid,
          current_setting('app.fixture_av_session_id')::uuid,
          current_setting('app.fixture_registration_context_id')::uuid,
          current_setting('app.fixture_key_activation_context_id')::uuid,
          current_setting('app.fixture_action_accept_context_id')::uuid,
          current_setting('app.fixture_operation_request_context_id')::uuid,
          current_setting('app.fixture_operation_claim_context_id')::uuid,
          current_setting('app.fixture_resolver_preflight_context_id')::uuid
        ]) AS identities(identity_uuid))<>20 THEN
    RAISE EXCEPTION 'protected object gateway fixture UUIDs are not distinct';
  END IF;

  IF NOT EXISTS (
       SELECT 1 FROM media.session_actions AS action
        WHERE action.deployment_id=current_setting('app.fixture_deployment_id')::uuid
          AND action.tenant_id=current_setting('app.fixture_tenant_id')::uuid
          AND action.id=current_setting('app.fixture_source_session_action_id')::uuid
          AND action.session_id=current_setting('app.fixture_session_id')::uuid
          AND action.state='completed'
          AND action.result_document->>'outcome'='accepted'
     )
     OR NOT EXISTS (
       SELECT 1 FROM media.sessions AS session_row
        WHERE session_row.deployment_id=current_setting('app.fixture_deployment_id')::uuid
          AND session_row.tenant_id=current_setting('app.fixture_tenant_id')::uuid
          AND session_row.id=current_setting('app.fixture_session_id')::uuid
          AND session_row.source_action_id=current_setting('app.fixture_source_session_action_id')::uuid
          AND session_row.media_kind=CASE
                WHEN current_setting('app.fixture_media_case')='audio'
                THEN 'audio' ELSE 'audio_video' END
          AND session_row.state='active'
          AND NOT session_row.reconciliation_required
     )
     OR NOT EXISTS (
       SELECT 1 FROM media.session_lifecycle AS lifecycle
        WHERE lifecycle.deployment_id=current_setting('app.fixture_deployment_id')::uuid
          AND lifecycle.tenant_id=current_setting('app.fixture_tenant_id')::uuid
          AND lifecycle.session_id=current_setting('app.fixture_session_id')::uuid
          AND lifecycle.confirmed_state='active'
          AND lifecycle.site_id=current_setting('app.fixture_site_id')
          AND lifecycle.deployment_epoch=current_setting('app.fixture_deployment_epoch')::bigint
     ) THEN
    RAISE EXCEPTION 'reviewed active media session authority is absent';
  END IF;

  IF EXISTS (
       SELECT 1 FROM objectstore.objects
        WHERE id=current_setting('app.fixture_object_id')::uuid
     )
     OR EXISTS (
       SELECT 1 FROM objectstore.scan_results
        WHERE id=current_setting('app.fixture_scan_result_id')::uuid
     )
     OR EXISTS (
       SELECT 1 FROM media.assets
        WHERE id=current_setting('app.fixture_asset_id')::uuid
     )
     OR EXISTS (
       SELECT 1 FROM media.playback_actions
        WHERE id=current_setting('app.fixture_playback_action_id')::uuid
           OR request_event_id=current_setting('app.fixture_action_request_event_id')::uuid
     )
     OR EXISTS (
       SELECT 1 FROM media.playback_operations
        WHERE id=current_setting('app.fixture_operation_id')::uuid
           OR request_event_id=current_setting('app.fixture_operation_request_event_id')::uuid
           OR result_event_id=current_setting('app.fixture_operation_result_event_id')::uuid
     )
     OR EXISTS (
       SELECT 1 FROM media.asset_grants
        WHERE id=current_setting('app.fixture_grant_id')::uuid
     )
     OR EXISTS (
       SELECT 1 FROM media.asset_accesses
        WHERE id=current_setting('app.fixture_access_id')::uuid
           OR grant_id=current_setting('app.fixture_grant_id')::uuid
     )
     OR EXISTS (
       SELECT 1 FROM media.protected_object_fetches
        WHERE operation_id=current_setting('app.fixture_operation_id')::uuid
           OR access_id=current_setting('app.fixture_access_id')::uuid
           OR grant_id=current_setting('app.fixture_grant_id')::uuid
     )
     OR EXISTS (
       SELECT 1 FROM media.identity_registry
        WHERE deployment_id=current_setting('app.fixture_deployment_id')::uuid
          AND tenant_id=current_setting('app.fixture_tenant_id')::uuid
          AND identity_id=ANY(ARRAY[
            current_setting('app.fixture_asset_id')::uuid,
            current_setting('app.fixture_playback_action_id')::uuid,
            current_setting('app.fixture_action_request_event_id')::uuid,
            current_setting('app.fixture_operation_id')::uuid,
            current_setting('app.fixture_operation_request_event_id')::uuid,
            current_setting('app.fixture_operation_result_event_id')::uuid,
            current_setting('app.fixture_grant_id')::uuid
          ])
     )
     OR EXISTS (
       SELECT 1 FROM messaging.outbox
        WHERE deployment_id=current_setting('app.fixture_deployment_id')::uuid
          AND id=ANY(ARRAY[
            current_setting('app.fixture_asset_id')::uuid,
            current_setting('app.fixture_action_request_event_id')::uuid,
            current_setting('app.fixture_operation_request_event_id')::uuid,
            current_setting('app.fixture_operation_result_event_id')::uuid,
            current_setting('app.fixture_grant_id')::uuid
          ])
     ) THEN
    RAISE EXCEPTION 'protected object gateway fixture target state is not empty';
  END IF;

  -- The first matrix case may activate version 1. Later cases must observe
  -- exactly that same deployment-wide active metadata; ordering is irrelevant.
  IF (SELECT pg_catalog.count(*)
        FROM media.playback_grant_key_versions
       WHERE deployment_id=current_setting('app.fixture_deployment_id')::uuid
         AND purpose='xms_playback_fetch')>1
     OR EXISTS (
       SELECT 1 FROM media.playback_grant_key_versions
        WHERE deployment_id=current_setting('app.fixture_deployment_id')::uuid
          AND purpose='xms_playback_fetch'
          AND (hmac_key_version IS DISTINCT FROM
                 current_setting('app.fixture_hmac_key_version')::integer
            OR state IS DISTINCT FROM 'active')
     ) THEN
    RAISE EXCEPTION 'protected object gateway key metadata drift';
  END IF;
END
$preflight$;

SELECT set_config('app.deployment_id', current_setting('app.fixture_deployment_id'), true),
       set_config('app.tenant_id', current_setting('app.fixture_tenant_id'), true),
       set_config('app.actor_id', current_setting('app.fixture_media_gateway_actor_id'), true),
       set_config('app.request_id', current_setting('app.fixture_registration_context_id'), true),
       set_config(
         'app.fixture_at',
         pg_catalog.date_trunc('microseconds',pg_catalog.clock_timestamp())::text,
         true
       ),
       set_config(
         'app.fixture_action_request_hash',
         pg_catalog.encode(extensions.digest(pg_catalog.convert_to(
           'protected-object-gateway-action:'||
             current_setting('app.fixture_playback_action_id'),
           'UTF8'
         ),'sha256'),'hex'),
         true
       )
\g /dev/null

-- This is the sole trusted local/CI replica boundary. Production upload and
-- scanner integrations are outside this fixture; no other media state below
-- bypasses triggers or production RPC authorization.
SET LOCAL session_replication_role = replica;
INSERT INTO objectstore.objects(
  id,deployment_id,tenant_id,bucket,category,declared_mime,detected_mime,
  byte_size,content_sha256,state,scan_status,created_by,retention_until,
  legal_hold,created_at,updated_at
) VALUES (
  current_setting('app.fixture_object_id')::uuid,
  current_setting('app.fixture_deployment_id')::uuid,
  current_setting('app.fixture_tenant_id')::uuid,
  'media-assets','media_asset',
  current_setting('app.fixture_detected_mime'),
  current_setting('app.fixture_detected_mime'),
  current_setting('app.fixture_byte_size')::bigint,
  pg_catalog.decode(current_setting('app.fixture_content_sha256'),'hex'),
  'available','clean',
  current_setting('app.fixture_media_gateway_actor_id')::uuid,
  current_setting('app.fixture_at')::timestamptz+interval '1 day',
  false,current_setting('app.fixture_at')::timestamptz,
  current_setting('app.fixture_at')::timestamptz
);
INSERT INTO objectstore.scan_results(
  id,deployment_id,tenant_id,object_id,engine,engine_version,
  signature_version,result,result_code,scanned_at
) VALUES (
  current_setting('app.fixture_scan_result_id')::uuid,
  current_setting('app.fixture_deployment_id')::uuid,
  current_setting('app.fixture_tenant_id')::uuid,
  current_setting('app.fixture_object_id')::uuid,
  'fixture-scanner','071b-local-ci','trusted-local-ci',
  'clean','clean',current_setting('app.fixture_at')::timestamptz
);
SET LOCAL session_replication_role = origin;

SET LOCAL ROLE svc_control_api;
DO $register_asset$
DECLARE
  stored_decision text;
BEGIN
  SELECT result.decision INTO STRICT stored_decision
    FROM media.register_media_asset_v1(
      current_setting('app.fixture_tenant_id')::uuid,
      current_setting('app.fixture_site_id'),
      current_setting('app.fixture_deployment_epoch')::bigint,
      current_setting('app.fixture_asset_id')::uuid,
      current_setting('app.fixture_object_id')::uuid,
      current_setting('app.fixture_scan_result_id')::uuid,
      current_setting('app.fixture_media_kind'),
      current_setting('app.fixture_policy_snapshot_id')::uuid,
      current_setting('app.fixture_at')::timestamptz
    ) AS result;
  IF stored_decision<>'registered' THEN
    RAISE EXCEPTION 'protected object gateway asset registration returned %',
      stored_decision;
  END IF;
END
$register_asset$;
RESET ROLE;

SELECT set_config('app.tenant_id','',true),
       set_config('app.request_id',current_setting('app.fixture_key_activation_context_id'),true)
\g /dev/null
SET LOCAL ROLE owner_media;
DO $activate_key$
DECLARE
  stored_decision text;
  active_version integer;
  active_state text;
  metadata_count bigint;
BEGIN
  SELECT pg_catalog.count(*),pg_catalog.min(hmac_key_version),
         pg_catalog.min(state)
    INTO STRICT metadata_count,active_version,active_state
    FROM media.playback_grant_key_versions
   WHERE deployment_id=current_setting('app.fixture_deployment_id')::uuid
     AND purpose='xms_playback_fetch';

  IF metadata_count=0 THEN
    SELECT result.decision,result.active_hmac_key_version
      INTO STRICT stored_decision,active_version
      FROM media.rotate_playback_grant_key_v1(
        NULL::integer,current_setting('app.fixture_hmac_key_version')::integer
      ) AS result;
    active_state:='active';
    IF stored_decision<>'activated' THEN
      RAISE EXCEPTION 'protected object gateway key activation failed';
    END IF;
  END IF;

  IF metadata_count>1
     OR active_version IS DISTINCT FROM
          current_setting('app.fixture_hmac_key_version')::integer
     OR active_state IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'protected object gateway key activation failed';
  END IF;
END
$activate_key$;
RESET ROLE;

SELECT set_config('app.tenant_id',current_setting('app.fixture_tenant_id'),true),
       set_config('app.request_id',current_setting('app.fixture_action_accept_context_id'),true)
\g /dev/null
SET LOCAL ROLE svc_media_gateway;
DO $accept_action$
DECLARE
  stored_decision text;
BEGIN
  SELECT result.decision INTO STRICT stored_decision
    FROM media.accept_playback_action_v1(
      current_setting('app.fixture_tenant_id')::uuid,
      current_setting('app.fixture_site_id'),
      current_setting('app.fixture_deployment_epoch')::bigint,
      current_setting('app.fixture_playback_action_id')::uuid,
      current_setting('app.fixture_source_session_action_id')::uuid,
      current_setting('app.fixture_session_id')::uuid,
      current_setting('app.fixture_asset_id')::uuid,
      current_setting('app.fixture_action_request_event_id')::uuid,
      'idem_object_gateway_action_'||
        replace(current_setting('app.fixture_playback_action_id'),'-',''),
      pg_catalog.decode(current_setting('app.fixture_action_request_hash'),'hex'),
      pg_catalog.jsonb_build_object(
        'schema_version',1,
        'playback_action_id',current_setting('app.fixture_playback_action_id')::uuid,
        'source_session_action_id',current_setting('app.fixture_source_session_action_id')::uuid,
        'session_id',current_setting('app.fixture_session_id')::uuid,
        'asset_id',current_setting('app.fixture_asset_id')::uuid,
        'media_kind',current_setting('app.fixture_media_kind'),
        'policy_snapshot_id',current_setting('app.fixture_policy_snapshot_id')::uuid,
        'authorization_evidence_id',current_setting('app.fixture_authorization_evidence_id')::uuid
      ),
      current_setting('app.fixture_at')::timestamptz
    ) AS result;
  IF stored_decision<>'accepted' THEN
    RAISE EXCEPTION 'protected object gateway action acceptance returned %',
      stored_decision;
  END IF;
END
$accept_action$;

SELECT set_config('app.request_id',current_setting('app.fixture_operation_request_context_id'),true)
\g /dev/null
DO $request_operation$
DECLARE
  stored_decision text;
BEGIN
  SELECT result.decision INTO STRICT stored_decision
    FROM media.request_playback_operation_v1(
      current_setting('app.fixture_tenant_id')::uuid,
      current_setting('app.fixture_site_id'),
      current_setting('app.fixture_deployment_epoch')::bigint,
      current_setting('app.fixture_operation_id')::uuid,
      current_setting('app.fixture_playback_action_id')::uuid,
      current_setting('app.fixture_operation_request_event_id')::uuid,
      current_setting('app.fixture_operation_result_event_id')::uuid,
      'play',
      current_setting('app.fixture_operation_idempotency_key'),
      pg_catalog.decode(current_setting('app.fixture_operation_request_hash'),'hex'),
      pg_catalog.decode(current_setting('app.fixture_operation_claim_hash'),'hex'),
      pg_catalog.jsonb_build_object(
        'schema_version',1,
        'operation_id',current_setting('app.fixture_operation_id')::uuid,
        'playback_action_id',current_setting('app.fixture_playback_action_id')::uuid,
        'asset_id',current_setting('app.fixture_asset_id')::uuid,
        'operation','play',
        'grant_id',current_setting('app.fixture_grant_id')::uuid,
        'expected_action_version',1
      ),
      current_setting('app.fixture_at')::timestamptz
    ) AS result;
  IF stored_decision<>'requested' THEN
    RAISE EXCEPTION 'protected object gateway operation request returned %',
      stored_decision;
  END IF;
END
$request_operation$;

SELECT set_config('app.request_id',current_setting('app.fixture_operation_claim_context_id'),true)
\g /dev/null
DO $pin_and_claim$
DECLARE
  pin_decision text;
  pinned_version integer;
  claim_decision text;
  claim_work jsonb;
  claim_result jsonb;
  claim_completed_at timestamptz;
BEGIN
  SELECT result.decision,result.pinned_hmac_key_version
    INTO STRICT pin_decision,pinned_version
    FROM media.pin_playback_grant_key_version_v1(
      current_setting('app.fixture_tenant_id')::uuid,
      current_setting('app.fixture_site_id'),
      current_setting('app.fixture_deployment_epoch')::bigint,
      current_setting('app.fixture_operation_id')::uuid,
      current_setting('app.fixture_playback_action_id')::uuid,
      current_setting('app.fixture_asset_id')::uuid,
      current_setting('app.fixture_operation_request_event_id')::uuid,
      pg_catalog.decode(current_setting('app.fixture_operation_claim_hash'),'hex'),
      current_setting('app.fixture_grant_id')::uuid
    ) AS result;
  IF pin_decision<>'pinned'
     OR pinned_version IS DISTINCT FROM
          current_setting('app.fixture_hmac_key_version')::integer THEN
    RAISE EXCEPTION 'protected object gateway key pin failed';
  END IF;

  SELECT result.decision,result.work_document,result.result_document,
         result.completed_at
    INTO STRICT claim_decision,claim_work,claim_result,claim_completed_at
    FROM media.claim_playback_operation_with_jit_grant_v3(
      current_setting('app.fixture_tenant_id')::uuid,
      current_setting('app.fixture_site_id'),
      current_setting('app.fixture_deployment_epoch')::bigint,
      current_setting('app.fixture_operation_id')::uuid,
      current_setting('app.fixture_playback_action_id')::uuid,
      current_setting('app.fixture_asset_id')::uuid,
      current_setting('app.fixture_operation_request_event_id')::uuid,
      pg_catalog.decode(current_setting('app.fixture_operation_claim_hash'),'hex'),
      current_setting('app.fixture_grant_id')::uuid,
      pg_catalog.decode(
        current_setting('app.fixture_grant_secret_digest_sha256'),'hex'
      ),
      'v1',current_setting('app.fixture_hmac_key_version')::integer,
      pg_catalog.decode(current_setting('app.fixture_grant_request_hash'),'hex'),
      current_setting('app.fixture_grant_idempotency_key')
    ) AS result;
  IF claim_decision<>'claimed' OR claim_work IS NULL
     OR claim_result IS NOT NULL OR claim_completed_at IS NOT NULL THEN
    RAISE EXCEPTION 'protected object gateway JIT claim returned %',
      claim_decision;
  END IF;
END
$pin_and_claim$;
RESET ROLE;

-- Resolve is deliberately exercised before the network starts without
-- redeeming the grant. The hash helper remains owner-only; the runtime role
-- receives only its one-way result and the identifier-only resolver input.
SELECT set_config(
         'app.actor_id',
         current_setting('app.fixture_media_gateway_actor_id'),
         true
       ),
       set_config(
         'app.request_id',
         current_setting('app.fixture_resolver_preflight_context_id'),
         true
       )
\g /dev/null
SET LOCAL ROLE owner_media;
SELECT set_config(
         'app.fixture_resolver_request_hash',
         pg_catalog.encode(media.object_gateway_request_hash_v1(
           current_setting('app.fixture_deployment_id')::uuid,
           current_setting('app.fixture_tenant_id')::uuid,
           current_setting('app.fixture_media_gateway_actor_id')::uuid,
           current_setting('app.fixture_resolver_preflight_context_id')::uuid,
           current_setting('app.fixture_site_id'),
           current_setting('app.fixture_deployment_epoch')::bigint,
           current_setting('app.fixture_operation_id')::uuid,
           current_setting('app.fixture_access_id')::uuid,
           current_setting('app.fixture_grant_id')::uuid,
           current_setting('app.fixture_asset_id')::uuid,
           current_setting('app.fixture_playback_action_id')::uuid,
           current_setting('app.fixture_session_id')::uuid,
           current_setting('app.fixture_source_session_action_id')::uuid
         ),'hex'),
         true
       )
\g /dev/null
RESET ROLE;

SET LOCAL ROLE svc_media_object_gateway;
DO $resolver_preflight$
DECLARE
  resolved record;
  binding jsonb;
  issued_at timestamptz;
  expires_at timestamptz;
  retention_until timestamptz;
  checked_at timestamptz;
  canonical_time_pattern constant text:=
    '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:'||
    '[0-9]{2}(\.[0-9]{1,6})?\+00:00$';
BEGIN
  BEGIN
    SELECT result.* INTO STRICT resolved
      FROM media.resolve_protected_object_fetch_v1(
        current_setting('app.fixture_tenant_id')::uuid,
        current_setting('app.fixture_site_id'),
        current_setting('app.fixture_deployment_epoch')::bigint,
        current_setting('app.fixture_operation_id')::uuid,
        current_setting('app.fixture_access_id')::uuid,
        current_setting('app.fixture_grant_id')::uuid,
        current_setting('app.fixture_asset_id')::uuid,
        current_setting('app.fixture_playback_action_id')::uuid,
        current_setting('app.fixture_session_id')::uuid,
        current_setting('app.fixture_source_session_action_id')::uuid,
        pg_catalog.decode(
          current_setting('app.fixture_resolver_request_hash'),'hex'
        )
      ) AS result;
    binding:=resolved.binding_document;
    issued_at:=(binding->>'issued_at')::timestamptz;
    expires_at:=(binding->>'expires_at')::timestamptz;
    retention_until:=(binding->>'retention_until')::timestamptz;
    checked_at:=pg_catalog.date_trunc(
      'microseconds',pg_catalog.clock_timestamp()
    );

    IF resolved.decision IS DISTINCT FROM 'ready'
       OR pg_catalog.jsonb_typeof(binding) IS DISTINCT FROM 'object'
       OR (SELECT pg_catalog.count(*)
             FROM pg_catalog.jsonb_each(binding))<>26
       OR (binding->>'schema_version')::integer IS DISTINCT FROM 1
       OR (binding->>'deployment_id')::uuid IS DISTINCT FROM
            current_setting('app.fixture_deployment_id')::uuid
       OR (binding->>'tenant_id')::uuid IS DISTINCT FROM
            current_setting('app.fixture_tenant_id')::uuid
       OR (binding->>'actor_id')::uuid IS DISTINCT FROM
            current_setting('app.fixture_media_gateway_actor_id')::uuid
       OR (binding->>'request_id')::uuid IS DISTINCT FROM
            current_setting('app.fixture_resolver_preflight_context_id')::uuid
       OR (binding->>'operation_id')::uuid IS DISTINCT FROM
            current_setting('app.fixture_operation_id')::uuid
       OR (binding->>'access_id')::uuid IS DISTINCT FROM
            current_setting('app.fixture_access_id')::uuid
       OR (binding->>'grant_id')::uuid IS DISTINCT FROM
            current_setting('app.fixture_grant_id')::uuid
       OR (binding->>'asset_id')::uuid IS DISTINCT FROM
            current_setting('app.fixture_asset_id')::uuid
       OR (binding->>'playback_action_id')::uuid IS DISTINCT FROM
            current_setting('app.fixture_playback_action_id')::uuid
       OR (binding->>'session_id')::uuid IS DISTINCT FROM
            current_setting('app.fixture_session_id')::uuid
       OR (binding->>'source_session_action_id')::uuid IS DISTINCT FROM
            current_setting('app.fixture_source_session_action_id')::uuid
       OR (binding->>'object_id')::uuid IS DISTINCT FROM
            current_setting('app.fixture_object_id')::uuid
       OR (binding->>'clean_scan_result_id')::uuid IS DISTINCT FROM
            current_setting('app.fixture_scan_result_id')::uuid
       OR (binding->>'policy_snapshot_id')::uuid IS DISTINCT FROM
            current_setting('app.fixture_policy_snapshot_id')::uuid
       OR binding->>'provider_id' IS DISTINCT FROM 'dialogic_xms'
       OR binding->>'profile_id' IS DISTINCT FROM
            'dialogic_xms_2_public_call_resource'
       OR binding->>'media_kind' IS DISTINCT FROM
            current_setting('app.fixture_media_kind')
       OR binding->>'detected_mime' IS DISTINCT FROM
            current_setting('app.fixture_detected_mime')
       OR (binding->>'byte_size')::bigint IS DISTINCT FROM
            current_setting('app.fixture_byte_size')::bigint
       OR binding->>'content_sha256' IS DISTINCT FROM
            current_setting('app.fixture_content_sha256')
       OR binding->>'site_id' IS DISTINCT FROM
            current_setting('app.fixture_site_id')
       OR (binding->>'deployment_epoch')::bigint IS DISTINCT FROM
            current_setting('app.fixture_deployment_epoch')::bigint
       OR resolved.token_version IS DISTINCT FROM 1::smallint
       OR resolved.hmac_key_version IS DISTINCT FROM
            current_setting('app.fixture_hmac_key_version')::integer
       OR resolved.secret_digest_sha256 IS NULL
       OR pg_catalog.octet_length(resolved.secret_digest_sha256)<>32
       OR resolved.secret_digest_sha256=
            pg_catalog.decode(pg_catalog.repeat('00',32),'hex')
       OR resolved.secret_digest_sha256<>pg_catalog.decode(
            current_setting('app.fixture_grant_secret_digest_sha256'),'hex'
          )
       OR resolved.result_document IS NOT NULL
       OR binding->>'issued_at'!~canonical_time_pattern
       OR binding->>'expires_at'!~canonical_time_pattern
       OR binding->>'retention_until'!~canonical_time_pattern
       OR pg_catalog.isfinite(issued_at) IS NOT TRUE
       OR pg_catalog.isfinite(expires_at) IS NOT TRUE
       OR pg_catalog.isfinite(retention_until) IS NOT TRUE
       OR issued_at<>pg_catalog.date_trunc('microseconds',issued_at)
       OR expires_at<>pg_catalog.date_trunc('microseconds',expires_at)
       OR retention_until<>
            pg_catalog.date_trunc('microseconds',retention_until)
       OR expires_at<>issued_at+interval '15 minutes'
       OR retention_until<expires_at
       OR issued_at>checked_at OR checked_at>=expires_at
       OR checked_at>=retention_until THEN
      RAISE EXCEPTION USING ERRCODE='P0001',
        MESSAGE='protected object gateway resolver preflight failed';
    END IF;
  EXCEPTION WHEN OTHERS THEN
    RAISE EXCEPTION USING ERRCODE='P0001',
      MESSAGE='protected object gateway resolver preflight failed';
  END;
END
$resolver_preflight$;
RESET ROLE;

DO $postcondition$
BEGIN
  IF NOT EXISTS (
       SELECT 1 FROM media.assets AS asset
        WHERE asset.deployment_id=current_setting('app.fixture_deployment_id')::uuid
          AND asset.tenant_id=current_setting('app.fixture_tenant_id')::uuid
          AND asset.id=current_setting('app.fixture_asset_id')::uuid
          AND asset.object_id=current_setting('app.fixture_object_id')::uuid
          AND asset.clean_scan_result_id=current_setting('app.fixture_scan_result_id')::uuid
          AND asset.media_kind=current_setting('app.fixture_media_kind')
          AND asset.detected_mime=current_setting('app.fixture_detected_mime')
          AND asset.byte_size=current_setting('app.fixture_byte_size')::bigint
          AND asset.content_sha256=pg_catalog.decode(
                current_setting('app.fixture_content_sha256'),'hex'
              )
          AND asset.policy_snapshot_id=current_setting('app.fixture_policy_snapshot_id')::uuid
          AND asset.state='active'
     )
     OR NOT EXISTS (
       SELECT 1 FROM media.playback_actions AS action
        WHERE action.deployment_id=current_setting('app.fixture_deployment_id')::uuid
          AND action.tenant_id=current_setting('app.fixture_tenant_id')::uuid
          AND action.id=current_setting('app.fixture_playback_action_id')::uuid
          AND action.asset_id=current_setting('app.fixture_asset_id')::uuid
          AND action.request_event_id=current_setting('app.fixture_action_request_event_id')::uuid
          AND action.last_operation_id=current_setting('app.fixture_operation_id')::uuid
          AND action.state='play_executing'
          AND action.version=3
          AND NOT action.reconciliation_required
     )
     OR NOT EXISTS (
       SELECT 1 FROM media.playback_operations AS operation
        WHERE operation.deployment_id=current_setting('app.fixture_deployment_id')::uuid
          AND operation.tenant_id=current_setting('app.fixture_tenant_id')::uuid
          AND operation.id=current_setting('app.fixture_operation_id')::uuid
          AND operation.playback_action_id=current_setting('app.fixture_playback_action_id')::uuid
          AND operation.asset_id=current_setting('app.fixture_asset_id')::uuid
          AND operation.grant_id=current_setting('app.fixture_grant_id')::uuid
          AND operation.request_event_id=current_setting('app.fixture_operation_request_event_id')::uuid
          AND operation.result_event_id=current_setting('app.fixture_operation_result_event_id')::uuid
          AND operation.operation_kind='play'
          AND operation.pinned_hmac_key_version=
                current_setting('app.fixture_hmac_key_version')::integer
          AND operation.state='executing'
          AND operation.action_fence_version=3
          AND operation.claimed_at IS NOT NULL
          AND operation.completed_at IS NULL
          AND operation.result_document IS NULL
     )
     OR NOT EXISTS (
       SELECT 1 FROM media.asset_grants AS grant_row
        WHERE grant_row.deployment_id=current_setting('app.fixture_deployment_id')::uuid
          AND grant_row.tenant_id=current_setting('app.fixture_tenant_id')::uuid
          AND grant_row.id=current_setting('app.fixture_grant_id')::uuid
          AND grant_row.asset_id=current_setting('app.fixture_asset_id')::uuid
          AND grant_row.playback_action_id=current_setting('app.fixture_playback_action_id')::uuid
          AND grant_row.purpose='xms_playback_fetch'
          AND grant_row.secret_digest_sha256=pg_catalog.decode(
                current_setting('app.fixture_grant_secret_digest_sha256'),'hex'
              )
          AND grant_row.secret_format_version='v1'
          AND grant_row.hmac_key_version=
                current_setting('app.fixture_hmac_key_version')::integer
          AND grant_row.request_hash=pg_catalog.decode(
                current_setting('app.fixture_grant_request_hash'),'hex'
              )
          AND grant_row.idempotency_key=
                current_setting('app.fixture_grant_idempotency_key')
          AND grant_row.issuer_actor_id=
                current_setting('app.fixture_media_gateway_actor_id')::uuid
          AND grant_row.issuer_request_id=
                current_setting('app.fixture_operation_claim_context_id')::uuid
          AND grant_row.max_accesses=1
          AND grant_row.expires_at=grant_row.issued_at+interval '15 minutes'
          AND grant_row.revoked_at IS NULL
     )
     OR NOT EXISTS (
       SELECT 1 FROM media.playback_grant_key_versions AS key_metadata
        WHERE key_metadata.deployment_id=current_setting('app.fixture_deployment_id')::uuid
          AND key_metadata.purpose='xms_playback_fetch'
          AND key_metadata.hmac_key_version=
                current_setting('app.fixture_hmac_key_version')::integer
          AND key_metadata.state='active'
     )
     OR (SELECT pg_catalog.count(*) FROM messaging.outbox
          WHERE deployment_id=current_setting('app.fixture_deployment_id')::uuid
            AND id=ANY(ARRAY[
              current_setting('app.fixture_asset_id')::uuid,
              current_setting('app.fixture_action_request_event_id')::uuid,
              current_setting('app.fixture_operation_request_event_id')::uuid,
              current_setting('app.fixture_grant_id')::uuid
            ]))<>4
     OR EXISTS (
       SELECT 1 FROM messaging.outbox
        WHERE deployment_id=current_setting('app.fixture_deployment_id')::uuid
          AND id=current_setting('app.fixture_operation_result_event_id')::uuid
     )
     OR EXISTS (
       SELECT 1 FROM media.asset_accesses
        WHERE deployment_id=current_setting('app.fixture_deployment_id')::uuid
          AND tenant_id=current_setting('app.fixture_tenant_id')::uuid
          AND (id=current_setting('app.fixture_access_id')::uuid
            OR grant_id=current_setting('app.fixture_grant_id')::uuid)
     )
     OR EXISTS (
       SELECT 1 FROM media.protected_object_fetches
        WHERE deployment_id=current_setting('app.fixture_deployment_id')::uuid
          AND tenant_id=current_setting('app.fixture_tenant_id')::uuid
          AND (operation_id=current_setting('app.fixture_operation_id')::uuid
            OR access_id=current_setting('app.fixture_access_id')::uuid
            OR grant_id=current_setting('app.fixture_grant_id')::uuid)
     ) THEN
    RAISE EXCEPTION 'protected object gateway fixture postcondition failed';
  END IF;
END
$postcondition$;

-- The committed grant remains unredeemed. Only the separately authenticated
-- runtime gateway may create media.asset_accesses and the 071 protected fetch
-- journal during the network proof.
COMMIT;
