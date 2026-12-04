\set ON_ERROR_STOP on
\pset tuples_only on
\pset format unaligned

-- Final durable database evidence for the local/CI protected object gateway
-- network proof. This is intentionally separate from Go probe output.
BEGIN TRANSACTION READ ONLY;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '30s';
SET LOCAL TimeZone = 'UTC';

SELECT set_config('app.fixture_deployment_id', :'deployment_id', true),
       set_config('app.fixture_tenant_id', :'tenant_id', true),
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
       set_config('app.fixture_request_id', :'request_id', true),
       set_config('app.fixture_operation_id', :'operation_id', true),
       set_config('app.fixture_grant_id', :'grant_id', true),
       set_config('app.fixture_access_id', :'access_id', true),
       set_config('app.fixture_media_kind', :'media_kind', true),
       set_config('app.fixture_detected_mime', :'detected_mime', true),
       set_config('app.fixture_byte_size', :'byte_size', true),
       set_config('app.fixture_content_sha256', :'content_sha256', true),
       set_config('app.fixture_expected_prebody_attempt_count', :'expected_prebody_attempt_count', true)
\g /dev/null

SELECT set_config('app.deployment_id',current_setting('app.fixture_deployment_id'),true),
       set_config('app.tenant_id',current_setting('app.fixture_tenant_id'),true),
       set_config('app.actor_id',current_setting('app.fixture_fake_xms_actor_id'),true),
       set_config('app.request_id',current_setting('app.fixture_request_id'),true)
\g /dev/null

DO $preflight$
BEGIN
  IF current_setting('transaction_read_only') IS DISTINCT FROM 'on'
     OR current_setting('app.fixture_deployment_id')::uuid IS DISTINCT FROM
          '30000000-0000-4000-8000-000000000001'::uuid
     OR current_setting('app.fixture_tenant_id')::uuid IS DISTINCT FROM
          '40000000-0000-4000-8000-00000000000a'::uuid
     OR current_setting('app.fixture_fake_xms_actor_id')::uuid IS DISTINCT FROM
          '95000000-0000-4000-8000-00000000000b'::uuid
     OR current_setting('app.fixture_site_id') IS DISTINCT FROM 'site-primary'
     OR current_setting('app.fixture_deployment_epoch')::bigint IS DISTINCT FROM 7
     OR current_setting('app.fixture_request_id')::uuid IS DISTINCT FROM
          current_setting('app.request_id')::uuid
     OR current_setting('app.fixture_av_source_session_action_id')::uuid=
          current_setting('app.fixture_av_session_id')::uuid
     OR current_setting('app.fixture_expected_prebody_attempt_count')::smallint
          NOT IN (1,2)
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
     OR pg_catalog.to_regrole('owner_media') IS NULL
     OR pg_catalog.to_regclass('media.asset_accesses') IS NULL
     OR pg_catalog.to_regclass('media.protected_object_fetches') IS NULL
     OR NOT pg_catalog.has_table_privilege(
          'owner_media','media.asset_accesses','SELECT'
        )
     OR NOT pg_catalog.has_table_privilege(
          'owner_media','media.protected_object_fetches','SELECT'
        ) THEN
    RAISE EXCEPTION 'protected object gateway read-back preflight failed';
  END IF;
END
$preflight$;

-- owner_media is the table-owner evidence role selected for this local/CI
-- proof. FORCE RLS still binds it to app.deployment_id/app.tenant_id, while
-- READ ONLY makes every accidental INSERT/UPDATE/DELETE fail at transaction
-- level. No runtime role receives direct table SELECT.
SET LOCAL ROLE owner_media;

DO $assert_durable_result$
DECLARE
  durable_access_count bigint;
  protected_fetch_count bigint;
  body_attempt_count bigint;
  terminal_outcome text;
BEGIN
  IF current_user IS DISTINCT FROM 'owner_media'
     OR current_setting('transaction_read_only') IS DISTINCT FROM 'on'
     OR private.current_deployment_id() IS DISTINCT FROM
          current_setting('app.fixture_deployment_id')::uuid
     OR private.current_tenant_id() IS DISTINCT FROM
          current_setting('app.fixture_tenant_id')::uuid THEN
    RAISE EXCEPTION 'protected object gateway read-back role/context failed';
  END IF;

  SELECT pg_catalog.count(*) INTO STRICT durable_access_count
    FROM media.asset_accesses AS access_row
   WHERE access_row.deployment_id=
           current_setting('app.fixture_deployment_id')::uuid
     AND access_row.tenant_id=current_setting('app.fixture_tenant_id')::uuid
     AND access_row.id=current_setting('app.fixture_access_id')::uuid
     AND access_row.grant_id=current_setting('app.fixture_grant_id')::uuid;

  SELECT pg_catalog.count(*),
         pg_catalog.count(*) FILTER (
           WHERE fetch_row.body_attempt_id IS NOT NULL
             AND fetch_row.stream_started_at IS NOT NULL
         ),
         pg_catalog.min(
           media.protected_object_result_document_v1(fetch_row)->>'outcome'
         )
    INTO STRICT protected_fetch_count,body_attempt_count,terminal_outcome
    FROM media.protected_object_fetches AS fetch_row
   WHERE fetch_row.deployment_id=current_setting('app.fixture_deployment_id')::uuid
     AND fetch_row.tenant_id=current_setting('app.fixture_tenant_id')::uuid
     AND fetch_row.operation_id=current_setting('app.fixture_operation_id')::uuid
     AND fetch_row.access_id=current_setting('app.fixture_access_id')::uuid
     AND fetch_row.grant_id=current_setting('app.fixture_grant_id')::uuid;

  IF durable_access_count<>1 OR protected_fetch_count<>1
     OR body_attempt_count<>1 OR terminal_outcome IS DISTINCT FROM 'succeeded'
     OR NOT EXISTS (
       SELECT 1
         FROM media.asset_accesses AS access_row
         JOIN media.protected_object_fetches AS fetch_row
           ON (fetch_row.deployment_id,fetch_row.tenant_id,fetch_row.access_id)=
              (access_row.deployment_id,access_row.tenant_id,access_row.id)
        WHERE access_row.deployment_id=
                current_setting('app.fixture_deployment_id')::uuid
          AND access_row.tenant_id=current_setting('app.fixture_tenant_id')::uuid
          AND access_row.id=current_setting('app.fixture_access_id')::uuid
          AND access_row.grant_id=current_setting('app.fixture_grant_id')::uuid
          AND access_row.asset_id=current_setting('app.fixture_asset_id')::uuid
          AND access_row.purpose='xms_playback_fetch'
          AND access_row.actor_id=
                current_setting('app.fixture_fake_xms_actor_id')::uuid
          AND access_row.request_id=
                current_setting('app.fixture_request_id')::uuid
          AND access_row.site_id=current_setting('app.fixture_site_id')
          AND access_row.deployment_epoch=
                current_setting('app.fixture_deployment_epoch')::bigint
          AND access_row.request_hash=media.object_gateway_request_hash_v1(
                current_setting('app.fixture_deployment_id')::uuid,
                current_setting('app.fixture_tenant_id')::uuid,
                current_setting('app.fixture_fake_xms_actor_id')::uuid,
                current_setting('app.fixture_request_id')::uuid,
                current_setting('app.fixture_site_id'),
                current_setting('app.fixture_deployment_epoch')::bigint,
                current_setting('app.fixture_operation_id')::uuid,
                current_setting('app.fixture_access_id')::uuid,
                current_setting('app.fixture_grant_id')::uuid,
                current_setting('app.fixture_asset_id')::uuid,
                current_setting('app.fixture_playback_action_id')::uuid,
                current_setting('app.fixture_session_id')::uuid,
                current_setting('app.fixture_source_session_action_id')::uuid
              )
          AND fetch_row.request_hash=access_row.request_hash
          AND fetch_row.operation_id=current_setting('app.fixture_operation_id')::uuid
          AND fetch_row.grant_id=current_setting('app.fixture_grant_id')::uuid
          AND fetch_row.asset_id=current_setting('app.fixture_asset_id')::uuid
          AND fetch_row.playback_action_id=
                current_setting('app.fixture_playback_action_id')::uuid
          AND fetch_row.session_id=current_setting('app.fixture_session_id')::uuid
          AND fetch_row.source_session_action_id=
                current_setting('app.fixture_source_session_action_id')::uuid
          AND fetch_row.object_id=current_setting('app.fixture_object_id')::uuid
          AND fetch_row.clean_scan_result_id=
                current_setting('app.fixture_scan_result_id')::uuid
          AND fetch_row.policy_snapshot_id=
                current_setting('app.fixture_policy_snapshot_id')::uuid
          AND fetch_row.media_kind=current_setting('app.fixture_media_kind')
          AND fetch_row.detected_mime=current_setting('app.fixture_detected_mime')
          AND fetch_row.byte_size=current_setting('app.fixture_byte_size')::bigint
          AND fetch_row.content_sha256=pg_catalog.decode(
                current_setting('app.fixture_content_sha256'),'hex'
              )
          AND fetch_row.prepared_by=
                current_setting('app.fixture_fake_xms_actor_id')::uuid
          AND fetch_row.prepare_request_id=
                current_setting('app.fixture_request_id')::uuid
          AND fetch_row.fetch_actor_id=
                current_setting('app.fixture_fake_xms_actor_id')::uuid
          AND fetch_row.fetch_request_id=
                current_setting('app.fixture_request_id')::uuid
          AND fetch_row.stream_started_by=
                current_setting('app.fixture_fake_xms_actor_id')::uuid
          AND fetch_row.stream_request_hash=fetch_row.request_hash
          AND fetch_row.stream_request_id=
                current_setting('app.fixture_request_id')::uuid
          AND fetch_row.terminal_by=
                current_setting('app.fixture_fake_xms_actor_id')::uuid
          AND fetch_row.terminal_request_hash=fetch_row.request_hash
          AND fetch_row.terminal_request_id=
                current_setting('app.fixture_request_id')::uuid
          AND fetch_row.state='served'
          AND fetch_row.version=
                2*current_setting(
                  'app.fixture_expected_prebody_attempt_count'
                )::smallint+1
          AND fetch_row.prebody_attempt_count=current_setting(
                'app.fixture_expected_prebody_attempt_count'
              )::smallint
          AND fetch_row.owner_id IS NOT NULL
          AND fetch_row.body_attempt_id=fetch_row.owner_id
          AND fetch_row.claim_hash IS NOT NULL
          AND fetch_row.stream_fence_hash IS NOT NULL
          AND fetch_row.stream_started_at IS NOT NULL
          AND fetch_row.terminal_at IS NOT NULL
          AND fetch_row.terminal_at>=fetch_row.stream_started_at
          AND (
            (current_setting(
               'app.fixture_expected_prebody_attempt_count'
             )::smallint=1
             AND fetch_row.last_released_owner_id IS NULL
             AND fetch_row.last_released_claim_hash IS NULL
             AND fetch_row.last_release_request_hash IS NULL
             AND fetch_row.last_released_by IS NULL
             AND fetch_row.last_release_request_id IS NULL
             AND fetch_row.last_released_at IS NULL
             AND fetch_row.last_release_error IS NULL)
            OR
            (current_setting(
               'app.fixture_expected_prebody_attempt_count'
             )::smallint=2
             AND fetch_row.last_released_owner_id IS NOT NULL
             AND fetch_row.last_released_owner_id<>fetch_row.owner_id
             AND fetch_row.last_released_claim_hash IS NOT NULL
             AND fetch_row.last_released_claim_hash=fetch_row.claim_hash
             AND fetch_row.last_release_request_hash=fetch_row.request_hash
             AND fetch_row.last_released_by=
                   current_setting('app.fixture_fake_xms_actor_id')::uuid
             AND fetch_row.last_release_request_id=
                   current_setting('app.fixture_request_id')::uuid
             AND fetch_row.last_released_at IS NOT NULL
             AND fetch_row.last_release_error='object_unavailable')
          )
          AND NOT fetch_row.reconciliation_required
          AND fetch_row.canonical_error IS NULL
     ) THEN
    RAISE EXCEPTION
      'protected object gateway durable read-back assertion failed';
  END IF;
END
$assert_durable_result$;

-- These key=value lines are derived from committed PostgreSQL rows after the
-- fail-closed assertion above. "succeeded" proves that the gateway writer
-- accepted the full verified body; it is not an XMS playback/read receipt.
WITH durable AS (
  SELECT
    (SELECT pg_catalog.count(*)::text
       FROM media.asset_accesses AS access_row
      WHERE access_row.deployment_id=
              current_setting('app.fixture_deployment_id')::uuid
        AND access_row.tenant_id=current_setting('app.fixture_tenant_id')::uuid
        AND access_row.id=current_setting('app.fixture_access_id')::uuid
        AND access_row.grant_id=current_setting('app.fixture_grant_id')::uuid
    ) AS access_count,
    pg_catalog.count(*) FILTER (
      WHERE fetch_row.body_attempt_id IS NOT NULL
        AND fetch_row.stream_started_at IS NOT NULL
    )::text AS body_attempt_count,
    pg_catalog.min(fetch_row.prebody_attempt_count)::text
      AS prebody_attempt_count,
    pg_catalog.min(fetch_row.state) AS terminal_state,
    pg_catalog.min(
      media.protected_object_result_document_v1(fetch_row)->>'outcome'
    ) AS terminal_outcome,
    pg_catalog.bool_or(fetch_row.reconciliation_required)::text
      AS reconciliation_required,
    COALESCE(pg_catalog.min(fetch_row.canonical_error),'none')
      AS canonical_error,
    pg_catalog.bool_and(fetch_row.terminal_at IS NOT NULL)::text
      AS terminal_at_present
  FROM media.protected_object_fetches AS fetch_row
  WHERE fetch_row.deployment_id=current_setting('app.fixture_deployment_id')::uuid
    AND fetch_row.tenant_id=current_setting('app.fixture_tenant_id')::uuid
    AND fetch_row.operation_id=current_setting('app.fixture_operation_id')::uuid
    AND fetch_row.access_id=current_setting('app.fixture_access_id')::uuid
    AND fetch_row.grant_id=current_setting('app.fixture_grant_id')::uuid
), observations(ordinal,key,value) AS (
  SELECT * FROM (VALUES
    (1,'observed_readback_role',current_user),
    (2,'observed_transaction_read_only',current_setting('transaction_read_only')),
    (3,'observed_media_case',current_setting('app.fixture_media_case'))
  ) AS fixed(ordinal,key,value)
  UNION ALL
  SELECT 4,'observed_durable_access_count',access_count FROM durable
  UNION ALL
  SELECT 5,'observed_body_attempt_count',body_attempt_count FROM durable
  UNION ALL
  SELECT 6,'observed_prebody_attempt_count',prebody_attempt_count FROM durable
  UNION ALL
  SELECT 7,'observed_terminal_state',terminal_state FROM durable
  UNION ALL
  SELECT 8,'observed_terminal_outcome',terminal_outcome FROM durable
  UNION ALL
  SELECT 9,'observed_reconciliation_required',reconciliation_required
    FROM durable
  UNION ALL
  SELECT 10,'observed_canonical_error',canonical_error FROM durable
  UNION ALL
  SELECT 11,'observed_terminal_at_present',terminal_at_present FROM durable
)
SELECT key||'='||value
  FROM observations
 ORDER BY ordinal;

RESET ROLE;
COMMIT;
