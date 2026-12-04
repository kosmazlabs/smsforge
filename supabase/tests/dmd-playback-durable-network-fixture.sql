\set ON_ERROR_STOP on

-- Trusted local/CI-only setup for the durable playback network fixture. The
-- reviewed 066-069 active audio authority chain must already have been
-- installed by media-cdr-finality-upgrade-fixture.sql. Video and audio-video
-- cases use the separate active audio-video authority installed by the runner.
-- This file stores only metadata and digests; bearer material and storage
-- locations are forbidden.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
SET LOCAL TimeZone = 'UTC';

-- psql does not substitute variables inside dollar-quoted PL/pgSQL bodies.
-- Snapshot every caller variable into transaction-local settings first; all
-- DO blocks and later statements read only this immutable fixture namespace.
SELECT set_config('app.fixture_deployment_id', :'deployment_id', true),
       set_config('app.fixture_tenant_id', :'tenant_id', true),
       set_config('app.fixture_actor_id', :'actor_id', true),
       set_config('app.fixture_source_session_action_id', :'source_session_action_id', true),
       set_config('app.fixture_session_id', :'session_id', true),
       set_config('app.fixture_av_source_session_action_id', :'av_source_session_action_id', true),
       set_config('app.fixture_av_session_id', :'av_session_id', true),
       set_config('app.fixture_site_id', :'site_id', true),
       set_config('app.fixture_deployment_epoch', :'deployment_epoch', true),
       set_config('app.fixture_hmac_key_version', :'hmac_key_version', true),
       set_config('app.fixture_media_kind', :'media_kind', true),
       set_config('app.fixture_object_id', :'object_id', true),
       set_config('app.fixture_scan_result_id', :'scan_result_id', true),
       set_config('app.fixture_asset_id', :'asset_id', true),
       set_config('app.fixture_policy_snapshot_id', :'policy_snapshot_id', true),
       set_config('app.fixture_registration_request_id', :'registration_request_id', true),
       set_config('app.fixture_playback_action_id', :'playback_action_id', true),
       set_config('app.fixture_playback_request_event_id', :'playback_request_event_id', true),
       set_config('app.fixture_playback_context_request_id', :'playback_context_request_id', true),
       set_config('app.fixture_authorization_evidence_id', :'authorization_evidence_id', true)
\g /dev/null

-- Migration 075 rejects privileged migration sessions that merely SET ROLE.
-- Model the two production pools with one exact, constrained membership each;
-- both roles are dropped again before this fixture commits.
CREATE ROLE sms_fixture_dmd_control_login
  LOGIN INHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
CREATE ROLE sms_fixture_dmd_gateway_login
  LOGIN INHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
GRANT svc_control_api TO sms_fixture_dmd_control_login
  WITH ADMIN FALSE, INHERIT TRUE, SET TRUE;
GRANT svc_media_gateway TO sms_fixture_dmd_gateway_login
  WITH ADMIN FALSE, INHERIT TRUE, SET TRUE;

DO $preflight$
DECLARE
  candidate uuid;
BEGIN
  IF current_setting('app.fixture_deployment_id')::uuid IS DISTINCT FROM
       '30000000-0000-4000-8000-000000000001'::uuid
     OR current_setting('app.fixture_tenant_id')::uuid IS DISTINCT FROM
       '40000000-0000-4000-8000-00000000000a'::uuid
     OR current_setting('app.fixture_actor_id')::uuid IS DISTINCT FROM
       '70000000-0000-4000-8000-000000000004'::uuid
     OR current_setting('app.fixture_site_id') IS DISTINCT FROM 'site-primary'
     OR current_setting('app.fixture_deployment_epoch')::bigint IS DISTINCT FROM 7
     OR current_setting('app.fixture_hmac_key_version')::integer IS DISTINCT FROM 1
     OR current_setting('app.fixture_media_kind') NOT IN (
       'audio','video','audio_video'
     )
     OR current_setting('app.fixture_av_source_session_action_id')::uuid=
          current_setting('app.fixture_av_session_id')::uuid
     OR current_setting('app.fixture_av_source_session_action_id')::uuid IN (
          'a6680000-0000-4000-8000-000000000012'::uuid,
          'a6680000-0000-4000-8000-000000000013'::uuid
        )
     OR current_setting('app.fixture_av_session_id')::uuid IN (
          'a6680000-0000-4000-8000-000000000012'::uuid,
          'a6680000-0000-4000-8000-000000000013'::uuid
        )
     OR NOT (
       (current_setting('app.fixture_media_kind')='audio'
        AND current_setting('app.fixture_source_session_action_id')::uuid=
              'a6680000-0000-4000-8000-000000000012'::uuid
        AND current_setting('app.fixture_session_id')::uuid=
              'a6680000-0000-4000-8000-000000000013'::uuid)
       OR (current_setting('app.fixture_media_kind') IN ('video','audio_video')
        AND current_setting('app.fixture_source_session_action_id')::uuid=
              current_setting('app.fixture_av_source_session_action_id')::uuid
        AND current_setting('app.fixture_session_id')::uuid=
              current_setting('app.fixture_av_session_id')::uuid)
     ) THEN
    RAISE EXCEPTION 'durable playback fixture identity is invalid';
  END IF;
  IF to_regclass('media.playback_grant_key_versions') IS NULL
     OR to_regprocedure(
       'media.register_media_asset_v1(uuid,text,bigint,uuid,uuid,uuid,text,uuid,timestamp with time zone)'
     ) IS NULL
     OR to_regprocedure(
       'media.accept_playback_action_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,text,bytea,jsonb,timestamp with time zone)'
     ) IS NULL THEN
    RAISE EXCEPTION 'durable playback fixture requires migration 070';
  END IF;
  IF NOT EXISTS (
       SELECT 1 FROM media.session_actions AS action
        WHERE action.deployment_id=current_setting('app.fixture_deployment_id')::uuid
          AND action.tenant_id=current_setting('app.fixture_tenant_id')::uuid
          AND action.id=current_setting('app.fixture_source_session_action_id')::uuid
          AND action.session_id=current_setting('app.fixture_session_id')::uuid
          AND action.media_kind=CASE current_setting('app.fixture_media_kind')
            WHEN 'audio' THEN 'audio'
            WHEN 'video' THEN 'audio_video'
            WHEN 'audio_video' THEN 'audio_video'
            ELSE NULL
          END
          AND action.action_document->>'media_kind'=
            CASE current_setting('app.fixture_media_kind')
              WHEN 'audio' THEN 'audio'
              WHEN 'video' THEN 'audio_video'
              WHEN 'audio_video' THEN 'audio_video'
              ELSE NULL
            END
          AND action.state='completed'
          AND action.result_document->>'outcome'='accepted'
     )
     OR NOT EXISTS (
       SELECT 1 FROM media.sessions AS session_row
        WHERE session_row.deployment_id=current_setting('app.fixture_deployment_id')::uuid
          AND session_row.tenant_id=current_setting('app.fixture_tenant_id')::uuid
          AND session_row.id=current_setting('app.fixture_session_id')::uuid
          AND session_row.source_action_id=current_setting('app.fixture_source_session_action_id')::uuid
          AND session_row.media_kind=
            CASE current_setting('app.fixture_media_kind')
              WHEN 'audio' THEN 'audio'
              WHEN 'video' THEN 'audio_video'
              WHEN 'audio_video' THEN 'audio_video'
              ELSE NULL
            END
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
    RAISE EXCEPTION 'reviewed active session authority is absent';
  END IF;
  FOREACH candidate IN ARRAY ARRAY[
    current_setting('app.fixture_object_id')::uuid, current_setting('app.fixture_scan_result_id')::uuid, current_setting('app.fixture_asset_id')::uuid,
    current_setting('app.fixture_policy_snapshot_id')::uuid, current_setting('app.fixture_registration_request_id')::uuid,
    current_setting('app.fixture_playback_action_id')::uuid, current_setting('app.fixture_playback_request_event_id')::uuid,
    current_setting('app.fixture_playback_context_request_id')::uuid,
    current_setting('app.fixture_authorization_evidence_id')::uuid
  ] LOOP
    IF candidate IS NULL THEN
      RAISE EXCEPTION 'durable playback fixture UUID is null';
    END IF;
  END LOOP;
  IF (SELECT count(DISTINCT identity_uuid) FROM unnest(ARRAY[
       current_setting('app.fixture_object_id')::uuid, current_setting('app.fixture_scan_result_id')::uuid, current_setting('app.fixture_asset_id')::uuid,
       current_setting('app.fixture_policy_snapshot_id')::uuid, current_setting('app.fixture_registration_request_id')::uuid,
       current_setting('app.fixture_playback_action_id')::uuid, current_setting('app.fixture_playback_request_event_id')::uuid,
       current_setting('app.fixture_playback_context_request_id')::uuid,
       current_setting('app.fixture_authorization_evidence_id')::uuid
     ]) AS identities(identity_uuid))<>9 THEN
    RAISE EXCEPTION 'durable playback fixture UUIDs are not distinct';
  END IF;
  IF EXISTS (
       SELECT 1 FROM media.playback_grant_key_versions
        WHERE deployment_id=current_setting('app.fixture_deployment_id')::uuid
          AND purpose='xms_playback_fetch'
     ) THEN
    RAISE EXCEPTION 'durable playback fixture key registry is not empty';
  END IF;
END
$preflight$;

SELECT set_config('app.deployment_id', current_setting('app.fixture_deployment_id'), true),
       set_config('app.tenant_id', current_setting('app.fixture_tenant_id'), true),
       set_config('app.actor_id', current_setting('app.fixture_actor_id'), true),
       set_config('app.request_id', current_setting('app.fixture_registration_request_id'), true),
       set_config(
         'app.fixture_detected_mime',
         CASE current_setting('app.fixture_media_kind')
           WHEN 'audio' THEN 'audio/wav'
           WHEN 'video' THEN 'video/mp4'
           WHEN 'audio_video' THEN 'video/mp4'
           ELSE NULL
         END,
         true
       ),
       set_config(
         'app.durable_fixture_at',
         date_trunc('microseconds', clock_timestamp())::text,
         true
       )
\g /dev/null

-- Production upload and scan integrations are outside this local slice. These
-- two rows are trusted clean-object fixture inputs; replica mode is scoped to
-- this transaction and reset before any runtime RPC is invoked.
SET LOCAL session_replication_role = replica;
INSERT INTO objectstore.objects(
  id,deployment_id,tenant_id,bucket,category,declared_mime,detected_mime,
  byte_size,content_sha256,state,scan_status,created_by,retention_until,
  legal_hold
) VALUES (
  current_setting('app.fixture_object_id')::uuid, current_setting('app.fixture_deployment_id')::uuid, current_setting('app.fixture_tenant_id')::uuid,
  'media-assets','media_asset',
  current_setting('app.fixture_detected_mime'),
  current_setting('app.fixture_detected_mime'),
  32,decode(repeat('10',32),'hex'),
  'available','clean',current_setting('app.fixture_actor_id')::uuid,
  current_setting('app.durable_fixture_at')::timestamptz+interval '1 day',
  false
);
INSERT INTO objectstore.scan_results(
  id,deployment_id,tenant_id,object_id,engine,engine_version,
  signature_version,result,result_code,scanned_at
) VALUES (
  current_setting('app.fixture_scan_result_id')::uuid, current_setting('app.fixture_deployment_id')::uuid, current_setting('app.fixture_tenant_id')::uuid,
  current_setting('app.fixture_object_id')::uuid, 'clamav','fixture-1','2026-08-29','clean','clean',
  current_setting('app.durable_fixture_at')::timestamptz-interval '1 second'
);
SET LOCAL session_replication_role = origin;

SET SESSION AUTHORIZATION sms_fixture_dmd_control_login;
SET LOCAL ROLE svc_control_api;
DO $register_asset$
DECLARE
  asset_decision text;
  registered_asset_document jsonb;
BEGIN
  SELECT result.decision,result.asset_document
    INTO STRICT asset_decision,registered_asset_document
    FROM media.register_media_asset_v1(
      current_setting('app.fixture_tenant_id')::uuid, current_setting('app.fixture_site_id'), current_setting('app.fixture_deployment_epoch')::bigint,
      current_setting('app.fixture_asset_id')::uuid, current_setting('app.fixture_object_id')::uuid, current_setting('app.fixture_scan_result_id')::uuid,
      current_setting('app.fixture_media_kind'), current_setting('app.fixture_policy_snapshot_id')::uuid,
      current_setting('app.durable_fixture_at')::timestamptz
    ) AS result;
  IF asset_decision<>'registered'
     OR registered_asset_document->>'media_kind' IS DISTINCT FROM
          current_setting('app.fixture_media_kind')
     OR registered_asset_document->>'detected_mime' IS DISTINCT FROM
          current_setting('app.fixture_detected_mime') THEN
    RAISE EXCEPTION 'durable playback asset registration returned %',
      asset_decision;
  END IF;
END
$register_asset$;
RESET ROLE;
RESET SESSION AUTHORIZATION;

SELECT set_config('app.tenant_id','',true),
       set_config('app.request_id', current_setting('app.fixture_playback_context_request_id'), true)
\g /dev/null
SET LOCAL ROLE owner_media;
DO $activate_key$
DECLARE
  key_decision text;
  active_version integer;
BEGIN
  SELECT result.decision,result.active_hmac_key_version
    INTO STRICT key_decision,active_version
    FROM media.rotate_playback_grant_key_v1(
      NULL::integer, current_setting('app.fixture_hmac_key_version')::integer
    ) AS result;
  IF key_decision<>'activated'
     OR active_version IS DISTINCT FROM current_setting('app.fixture_hmac_key_version')::integer THEN
    RAISE EXCEPTION 'durable playback key activation failed';
  END IF;
END
$activate_key$;
RESET ROLE;

SELECT set_config('app.tenant_id', current_setting('app.fixture_tenant_id'), true),
       set_config('app.request_id', current_setting('app.fixture_playback_context_request_id'), true),
       set_config(
         'app.fixture_playback_request_hash',
         pg_catalog.encode(
           extensions.digest(
             pg_catalog.convert_to('durable-playback-action:'||current_setting('app.fixture_playback_action_id'),'UTF8'),
             'sha256'
           ),
           'hex'
         ),
         true
       )
\g /dev/null
SET SESSION AUTHORIZATION sms_fixture_dmd_gateway_login;
SET LOCAL ROLE svc_media_gateway;
DO $accept_playback$
DECLARE
  action_decision text;
  accepted_playback_document jsonb;
  accepted_at timestamptz:=current_setting(
    'app.durable_fixture_at'
  )::timestamptz;
BEGIN
  SELECT result.decision,result.playback_document
    INTO STRICT action_decision,accepted_playback_document
    FROM media.accept_playback_action_v1(
      current_setting('app.fixture_tenant_id')::uuid, current_setting('app.fixture_site_id'), current_setting('app.fixture_deployment_epoch')::bigint,
      current_setting('app.fixture_playback_action_id')::uuid, current_setting('app.fixture_source_session_action_id')::uuid,
      current_setting('app.fixture_session_id')::uuid, current_setting('app.fixture_asset_id')::uuid,
      current_setting('app.fixture_playback_request_event_id')::uuid,
      'idem_durable_playback_'||replace(current_setting('app.fixture_playback_action_id'),'-',''),
      pg_catalog.decode(
        current_setting('app.fixture_playback_request_hash'),
        'hex'
      ),
      jsonb_build_object(
        'schema_version',1,
        'playback_action_id',current_setting('app.fixture_playback_action_id')::uuid,
        'source_session_action_id',current_setting('app.fixture_source_session_action_id')::uuid,
        'session_id',current_setting('app.fixture_session_id')::uuid,
        'asset_id',current_setting('app.fixture_asset_id')::uuid,
        'media_kind',current_setting('app.fixture_media_kind'),
        'policy_snapshot_id',current_setting('app.fixture_policy_snapshot_id')::uuid,
        'authorization_evidence_id',current_setting('app.fixture_authorization_evidence_id')::uuid
      ),
      accepted_at
    ) AS result;
  IF action_decision<>'accepted'
     OR accepted_playback_document->>'media_kind' IS DISTINCT FROM
          current_setting('app.fixture_media_kind') THEN
    RAISE EXCEPTION 'durable playback action acceptance returned %',
      action_decision;
  END IF;
END
$accept_playback$;
RESET ROLE;
RESET SESSION AUTHORIZATION;

DO $postcondition$
BEGIN
  IF NOT EXISTS (
       SELECT 1 FROM media.assets AS asset
        WHERE asset.deployment_id=current_setting('app.fixture_deployment_id')::uuid
          AND asset.tenant_id=current_setting('app.fixture_tenant_id')::uuid
          AND asset.id=current_setting('app.fixture_asset_id')::uuid
          AND asset.media_kind=current_setting('app.fixture_media_kind')
          AND asset.detected_mime=current_setting('app.fixture_detected_mime')
          AND media.asset_document_v1(asset)->>'media_kind'=
                current_setting('app.fixture_media_kind')
          AND media.asset_document_v1(asset)->>'detected_mime'=
                current_setting('app.fixture_detected_mime')
          AND asset.state='active'
     )
     OR NOT EXISTS (
       SELECT 1 FROM media.playback_actions AS action
        WHERE action.deployment_id=current_setting('app.fixture_deployment_id')::uuid
          AND action.tenant_id=current_setting('app.fixture_tenant_id')::uuid
          AND action.id=current_setting('app.fixture_playback_action_id')::uuid
          AND action.request_event_id=current_setting('app.fixture_playback_request_event_id')::uuid
          AND action.source_session_action_id=
                current_setting('app.fixture_source_session_action_id')::uuid
          AND action.session_id=current_setting('app.fixture_session_id')::uuid
          AND action.asset_id=current_setting('app.fixture_asset_id')::uuid
          AND action.media_kind=current_setting('app.fixture_media_kind')
          AND action.action_document->>'media_kind'=
                current_setting('app.fixture_media_kind')
          AND media.playback_action_document_v1(action)->>'media_kind'=
                current_setting('app.fixture_media_kind')
          AND action.state='accepted'
          AND action.version=1
     )
     OR NOT EXISTS (
       SELECT 1 FROM media.playback_grant_key_versions AS key_metadata
        WHERE key_metadata.deployment_id=current_setting('app.fixture_deployment_id')::uuid
          AND key_metadata.purpose='xms_playback_fetch'
          AND key_metadata.hmac_key_version=current_setting('app.fixture_hmac_key_version')::integer
          AND key_metadata.state='active'
     )
     OR NOT EXISTS (
       SELECT 1 FROM messaging.outbox AS event
        WHERE event.deployment_id=current_setting('app.fixture_deployment_id')::uuid
          AND event.tenant_id=current_setting('app.fixture_tenant_id')::uuid
          AND event.id=current_setting('app.fixture_asset_id')::uuid
          AND event.topic='media.asset_registered.v1'
          AND pg_catalog.convert_from(event.payload,'UTF8')::jsonb
                #>> '{payload,media_kind}'=
                current_setting('app.fixture_media_kind')
          AND pg_catalog.convert_from(event.payload,'UTF8')::jsonb
                #>> '{payload,detected_mime}'=
                current_setting('app.fixture_detected_mime')
     )
     OR NOT EXISTS (
       SELECT 1 FROM messaging.outbox AS event
        WHERE event.deployment_id=current_setting('app.fixture_deployment_id')::uuid
          AND event.tenant_id=current_setting('app.fixture_tenant_id')::uuid
          AND event.id=current_setting('app.fixture_playback_request_event_id')::uuid
          AND event.topic='media.playback_requested.v1'
          AND pg_catalog.convert_from(event.payload,'UTF8')::jsonb
                #>> '{payload,media_kind}'=
                current_setting('app.fixture_media_kind')
     )
     OR EXISTS (
       SELECT 1 FROM media.playback_operations AS operation
        WHERE operation.deployment_id=current_setting('app.fixture_deployment_id')::uuid
          AND operation.tenant_id=current_setting('app.fixture_tenant_id')::uuid
          AND operation.playback_action_id=current_setting('app.fixture_playback_action_id')::uuid
     )
     OR EXISTS (
       SELECT 1 FROM media.asset_grants AS grant_row
        WHERE grant_row.deployment_id=current_setting('app.fixture_deployment_id')::uuid
          AND grant_row.tenant_id=current_setting('app.fixture_tenant_id')::uuid
          AND grant_row.playback_action_id=current_setting('app.fixture_playback_action_id')::uuid
     ) THEN
    RAISE EXCEPTION 'durable playback fixture postcondition failed';
  END IF;
END
$postcondition$;

DROP ROLE sms_fixture_dmd_control_login,sms_fixture_dmd_gateway_login;

COMMIT;
