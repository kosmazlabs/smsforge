BEGIN;

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '180s';

DO $preflight$
BEGIN
  IF pg_catalog.to_regclass('supabase_migrations.sms_project_migrations') IS NULL
     OR pg_catalog.to_regrole('owner_media') IS NULL
     OR pg_catalog.to_regrole('svc_media_gateway') IS NULL
     OR pg_catalog.to_regrole('svc_control_api') IS NULL
     OR pg_catalog.to_regrole('svc_media_object_gateway') IS NOT NULL
     OR pg_catalog.to_regclass('media.assets') IS NULL
     OR pg_catalog.to_regclass('media.asset_grants') IS NULL
     OR pg_catalog.to_regclass('media.asset_accesses') IS NULL
     OR pg_catalog.to_regclass('media.playback_actions') IS NULL
     OR pg_catalog.to_regclass('media.playback_operations') IS NULL
     OR pg_catalog.to_regclass('media.protected_object_fetches') IS NOT NULL
     OR pg_catalog.to_regprocedure(
          'media.resolve_protected_object_fetch_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea)'
        ) IS NOT NULL THEN
    RAISE EXCEPTION '071 requires an exact, unused migration 070 predecessor';
  END IF;

  IF (SELECT pg_catalog.max(version)
        FROM supabase_migrations.sms_project_migrations)
       IS DISTINCT FROM '20260824007000'
     OR NOT EXISTS (
       SELECT 1 FROM supabase_migrations.sms_project_migrations
        WHERE version='20260824007000'
          AND migration_name='20260824007000_media_assets_grants_playback.sql'
          AND checksum='274086379ab7f7178cd2fd82d95982406284cdfc00fdf01806678ff07c30be02'
     ) THEN
    RAISE EXCEPTION '071 requires exact migration 070 predecessor';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles
     WHERE rolname=session_user AND (rolsuper OR rolbypassrls)
  ) THEN
    RAISE EXCEPTION '071 catalog changes require elevated migration session_user';
  END IF;

  IF NOT pg_catalog.has_function_privilege(
       'svc_media_gateway',
       'media.redeem_media_asset_grant_v1(uuid,text,bigint,uuid,uuid,bytea,text,integer,bytea,timestamp with time zone)',
       'EXECUTE'
     )
     OR NOT pg_catalog.has_function_privilege(
       'svc_control_api',
       'media.redeem_media_asset_grant_v1(uuid,text,bigint,uuid,uuid,bytea,text,integer,bytea,timestamp with time zone)',
       'EXECUTE'
     ) THEN
    RAISE EXCEPTION '071 predecessor redemption ACL drift';
  END IF;
END
$preflight$;

CREATE ROLE svc_media_object_gateway
NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
NOREPLICATION NOBYPASSRLS;

GRANT USAGE ON SCHEMA private TO svc_media_object_gateway;
GRANT EXECUTE ON FUNCTION
  private.current_deployment_id(),
  private.current_tenant_id(),
  private.current_actor_id(),
  private.current_request_id()
TO svc_media_object_gateway;

-- 070 deliberately removed these migration-only capabilities after creating
-- its tables. Reopen only REFERENCES for this additive FK definition and
-- close it again immediately after the owner_media DDL block.
GRANT REFERENCES ON TABLE platform.tenants TO owner_media;
GRANT REFERENCES ON TABLE objectstore.objects,objectstore.scan_results
TO owner_media;

SET LOCAL ROLE owner_media;

CREATE FUNCTION media.object_gateway_timestamp_v1(value timestamptz)
RETURNS text
LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER
SET search_path='' SET TimeZone='UTC'
AS $function$
  SELECT pg_catalog.to_char(value,'YYYY-MM-DD"T"HH24:MI:SS')||
    CASE WHEN pg_catalog.to_char(value,'US')='000000' THEN 'Z'
      ELSE '.'||pg_catalog.rtrim(pg_catalog.to_char(value,'US'),'0')||'Z'
    END
$function$;

CREATE FUNCTION media.object_gateway_canonical_hash_v1(
  VARIADIC fields text[]
) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER SET search_path=''
AS $function$
  SELECT extensions.digest(pg_catalog.convert_to(
    pg_catalog.string_agg(
      pg_catalog.octet_length(pg_catalog.convert_to(field_value,'UTF8'))::text
        ||':'||field_value,'' ORDER BY ordinal_position
    ),'UTF8'),'sha256')
  FROM pg_catalog.unnest(fields) WITH ORDINALITY
       AS input(field_value,ordinal_position)
$function$;

CREATE FUNCTION media.object_gateway_request_hash_v1(
  p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
  p_site_id text,p_deployment_epoch bigint,p_operation_id uuid,
  p_access_id uuid,p_grant_id uuid,p_asset_id uuid,p_playback_action_id uuid,
  p_session_id uuid,p_source_session_action_id uuid
) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER SET search_path=''
AS $function$
  SELECT media.object_gateway_canonical_hash_v1(VARIADIC ARRAY[
    'media_object_fetch_request_v1',p_deployment_id::text,p_tenant_id::text,
    p_actor_id::text,p_request_id::text,p_site_id,p_deployment_epoch::text,
    p_operation_id::text,p_access_id::text,p_grant_id::text,p_asset_id::text,
    p_playback_action_id::text,p_session_id::text,
    p_source_session_action_id::text
  ]::text[])
$function$;

-- This journal contains only identifiers, digests and reviewed immutable
-- metadata. No bearer, storage locator, URL/path/object key, credential,
-- cryptographic key material, response body or raw media byte is persisted.
CREATE TABLE media.protected_object_fetches(
  deployment_id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  operation_id uuid NOT NULL,
  access_id uuid NOT NULL,
  grant_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  playback_action_id uuid NOT NULL,
  session_id uuid NOT NULL,
  source_session_action_id uuid NOT NULL,
  object_id uuid NOT NULL,
  clean_scan_result_id uuid NOT NULL,
  policy_snapshot_id uuid NOT NULL,
  provider_id text NOT NULL,
  profile_id text NOT NULL,
  media_kind text NOT NULL,
  detected_mime text NOT NULL,
  byte_size bigint NOT NULL,
  content_sha256 bytea NOT NULL,
  grant_issued_at timestamptz NOT NULL,
  grant_expires_at timestamptz NOT NULL,
  retention_until_snapshot timestamptz NOT NULL,
  legal_hold_snapshot boolean NOT NULL,
  token_version smallint NOT NULL,
  hmac_key_version integer NOT NULL,
  secret_digest_sha256 bytea NOT NULL,
  request_hash bytea NOT NULL,
  prepared_by uuid NOT NULL,
  prepare_request_id uuid NOT NULL,
  site_id text NOT NULL,
  deployment_epoch bigint NOT NULL,
  accessed_at timestamptz NOT NULL,
  prepared_at timestamptz NOT NULL,
  state text NOT NULL,
  version bigint NOT NULL,
  prebody_attempt_count smallint NOT NULL,
  owner_id uuid,
  claim_hash bytea,
  fetch_actor_id uuid,
  fetch_request_id uuid,
  fetch_claimed_at timestamptz,
  last_released_owner_id uuid,
  last_released_claim_hash bytea,
  last_release_request_hash bytea,
  last_released_by uuid,
  last_release_request_id uuid,
  last_released_at timestamptz,
  last_release_error text,
  stream_fence_hash bytea,
  body_attempt_id uuid,
  stream_request_hash bytea,
  stream_started_by uuid,
  stream_request_id uuid,
  stream_started_at timestamptz,
  terminal_request_hash bytea,
  terminal_by uuid,
  terminal_request_id uuid,
  terminal_at timestamptz,
  reconciliation_required boolean NOT NULL,
  canonical_error text,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY(deployment_id,operation_id),
  UNIQUE(deployment_id,tenant_id,operation_id),
  UNIQUE(deployment_id,tenant_id,access_id),
  UNIQUE(deployment_id,tenant_id,grant_id),
  UNIQUE(deployment_id,tenant_id,body_attempt_id),
  FOREIGN KEY(deployment_id,tenant_id)
    REFERENCES platform.tenants(deployment_id,id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY(deployment_id,tenant_id,access_id)
    REFERENCES media.asset_accesses(deployment_id,tenant_id,id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY(deployment_id,tenant_id,grant_id,asset_id,playback_action_id)
    REFERENCES media.asset_grants(
      deployment_id,tenant_id,id,asset_id,playback_action_id
    ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY(deployment_id,tenant_id,playback_action_id,asset_id)
    REFERENCES media.playback_actions(deployment_id,tenant_id,id,asset_id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY(deployment_id,tenant_id,operation_id,playback_action_id)
    REFERENCES media.playback_operations(
      deployment_id,tenant_id,id,playback_action_id
    ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY(deployment_id,tenant_id,session_id,source_session_action_id)
    REFERENCES media.sessions(deployment_id,tenant_id,id,source_action_id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY(deployment_id,tenant_id,object_id)
    REFERENCES objectstore.objects(deployment_id,tenant_id,id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY(deployment_id,tenant_id,clean_scan_result_id)
    REFERENCES objectstore.scan_results(deployment_id,tenant_id,id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  CONSTRAINT protected_object_fetches_identity CHECK(COALESCE(
    media.valid_opaque_token(provider_id)
    AND media.valid_opaque_token(profile_id)
    AND ((media_kind='audio' AND detected_mime IN (
      'audio/wav','audio/mpeg','audio/mp4','audio/ogg'
    )) OR (media_kind='video' AND detected_mime IN (
      'video/mp4','video/webm'
    )) OR (media_kind='audio_video' AND detected_mime='video/mp4'))
    AND byte_size BETWEEN 1 AND CASE WHEN media_kind='audio'
      THEN 104857600 ELSE 1073741824 END
    AND media.valid_sha256(content_sha256)
    AND media.valid_sha256(secret_digest_sha256)
    AND media.valid_sha256(request_hash)
    AND token_version=1
    AND hmac_key_version BETWEEN 1 AND 2147483647
    AND site_id~'^[a-z][a-z0-9-]{2,62}$'
    AND deployment_epoch>=1 AND version BETWEEN 1 AND 7
    AND prebody_attempt_count BETWEEN 1 AND 3,false)),
  CONSTRAINT protected_object_fetches_distinct_ids CHECK(
    operation_id<>access_id AND operation_id<>grant_id
    AND operation_id<>asset_id AND operation_id<>playback_action_id
    AND operation_id<>session_id AND operation_id<>source_session_action_id
    AND access_id<>grant_id AND access_id<>asset_id
    AND grant_id<>asset_id AND playback_action_id<>session_id
    AND playback_action_id<>source_session_action_id
    AND session_id<>source_session_action_id
    AND body_attempt_id IS DISTINCT FROM operation_id
  ),
  CONSTRAINT protected_object_fetches_release_shape CHECK(COALESCE(
    (last_released_owner_id IS NULL AND last_released_claim_hash IS NULL
      AND last_release_request_hash IS NULL AND last_released_by IS NULL
      AND last_release_request_id IS NULL AND last_released_at IS NULL
      AND last_release_error IS NULL)
    OR (last_released_owner_id IS NOT NULL
      AND media.valid_sha256(last_released_claim_hash)
      AND media.valid_sha256(last_release_request_hash)
      AND last_released_by IS NOT NULL AND last_release_request_id IS NOT NULL
      AND last_released_at IS NOT NULL
      AND last_release_error='object_unavailable'),false)),
  CONSTRAINT protected_object_fetches_state CHECK(COALESCE(
    (state='fetching'
      AND owner_id IS NOT NULL AND media.valid_sha256(claim_hash)
      AND fetch_actor_id IS NOT NULL AND fetch_request_id IS NOT NULL
      AND fetch_claimed_at IS NOT NULL
      AND stream_fence_hash IS NULL AND body_attempt_id IS NULL
      AND stream_request_hash IS NULL AND stream_started_by IS NULL
      AND stream_request_id IS NULL AND stream_started_at IS NULL
      AND terminal_request_hash IS NULL AND terminal_by IS NULL
      AND terminal_request_id IS NULL AND terminal_at IS NULL
      AND NOT reconciliation_required AND canonical_error IS NULL)
    OR (state='retryable'
      AND owner_id IS NULL AND claim_hash IS NULL
      AND fetch_actor_id IS NULL AND fetch_request_id IS NULL
      AND fetch_claimed_at IS NULL AND last_released_at IS NOT NULL
      AND stream_fence_hash IS NULL AND body_attempt_id IS NULL
      AND stream_request_hash IS NULL AND stream_started_by IS NULL
      AND stream_request_id IS NULL AND stream_started_at IS NULL
      AND terminal_request_hash IS NULL AND terminal_by IS NULL
      AND terminal_request_id IS NULL AND terminal_at IS NULL
      AND NOT reconciliation_required AND canonical_error IS NULL)
    OR (state='streaming'
      AND owner_id IS NOT NULL AND media.valid_sha256(claim_hash)
      AND fetch_actor_id IS NOT NULL AND fetch_request_id IS NOT NULL
      AND fetch_claimed_at IS NOT NULL
      AND media.valid_sha256(stream_fence_hash)
      AND body_attempt_id=owner_id
      AND media.valid_sha256(stream_request_hash)
      AND stream_started_by IS NOT NULL AND stream_request_id IS NOT NULL
      AND stream_started_at IS NOT NULL
      AND terminal_request_hash IS NULL AND terminal_by IS NULL
      AND terminal_request_id IS NULL AND terminal_at IS NULL
      AND NOT reconciliation_required AND canonical_error IS NULL)
    OR (state='served'
      AND owner_id IS NOT NULL AND media.valid_sha256(claim_hash)
      AND fetch_actor_id IS NOT NULL AND fetch_request_id IS NOT NULL
      AND fetch_claimed_at IS NOT NULL
      AND media.valid_sha256(stream_fence_hash)
      AND body_attempt_id=owner_id
      AND media.valid_sha256(stream_request_hash)
      AND stream_started_by IS NOT NULL AND stream_request_id IS NOT NULL
      AND stream_started_at IS NOT NULL
      AND media.valid_sha256(terminal_request_hash)
      AND terminal_by IS NOT NULL AND terminal_request_id IS NOT NULL
      AND terminal_at IS NOT NULL
      AND NOT reconciliation_required AND canonical_error IS NULL)
    OR (state='unknown'
      AND owner_id IS NOT NULL AND media.valid_sha256(claim_hash)
      AND fetch_actor_id IS NOT NULL AND fetch_request_id IS NOT NULL
      AND fetch_claimed_at IS NOT NULL
      AND media.valid_sha256(stream_fence_hash)
      AND body_attempt_id=owner_id
      AND media.valid_sha256(stream_request_hash)
      AND stream_started_by IS NOT NULL AND stream_request_id IS NOT NULL
      AND stream_started_at IS NOT NULL
      AND media.valid_sha256(terminal_request_hash)
      AND terminal_by IS NOT NULL AND terminal_request_id IS NOT NULL
      AND terminal_at IS NOT NULL AND reconciliation_required
      AND canonical_error='media_object_delivery_unknown')
    OR (state='failed'
      AND owner_id IS NOT NULL AND media.valid_sha256(claim_hash)
      AND fetch_actor_id IS NOT NULL AND fetch_request_id IS NOT NULL
      AND fetch_claimed_at IS NOT NULL
      AND stream_fence_hash IS NULL AND body_attempt_id IS NULL
      AND stream_request_hash IS NULL AND stream_started_by IS NULL
      AND stream_request_id IS NULL AND stream_started_at IS NULL
      AND media.valid_sha256(terminal_request_hash)
      AND terminal_by IS NOT NULL AND terminal_request_id IS NOT NULL
      AND terminal_at IS NOT NULL AND NOT reconciliation_required
      AND canonical_error IN (
        'object_integrity_failed','delivery_authority_denied'
      )),false)),
  CONSTRAINT protected_object_fetches_time CHECK(COALESCE(
    pg_catalog.isfinite(grant_issued_at)
    AND pg_catalog.isfinite(grant_expires_at)
    AND pg_catalog.isfinite(retention_until_snapshot)
    AND grant_expires_at>=grant_issued_at+interval '30 seconds'
    AND grant_expires_at<=grant_issued_at+interval '15 minutes'
    AND grant_expires_at<=retention_until_snapshot
    AND pg_catalog.isfinite(accessed_at) AND pg_catalog.isfinite(prepared_at)
    AND accessed_at>=grant_issued_at AND accessed_at<grant_expires_at
    AND accessed_at<retention_until_snapshot
    AND prepared_at>=grant_issued_at AND prepared_at<grant_expires_at
    AND prepared_at<retention_until_snapshot
    AND pg_catalog.isfinite(updated_at) AND updated_at>=accessed_at
    AND (fetch_claimed_at IS NULL OR (
      pg_catalog.isfinite(fetch_claimed_at)
      AND fetch_claimed_at>=accessed_at AND updated_at>=fetch_claimed_at
    )) AND (last_released_at IS NULL OR (
      pg_catalog.isfinite(last_released_at)
      AND last_released_at>=accessed_at AND updated_at>=last_released_at
    )) AND (fetch_claimed_at IS NULL OR last_released_at IS NULL
      OR state='retryable' OR fetch_claimed_at>=last_released_at)
    AND (stream_started_at IS NULL OR (
      pg_catalog.isfinite(stream_started_at)
      AND stream_started_at>=fetch_claimed_at
      AND updated_at>=stream_started_at
    )) AND (terminal_at IS NULL OR (
      pg_catalog.isfinite(terminal_at)
      AND terminal_at>=COALESCE(stream_started_at,fetch_claimed_at,prepared_at)
      AND updated_at>=terminal_at
    )),false))
);

CREATE INDEX protected_object_fetches_state_idx
  ON media.protected_object_fetches(
    deployment_id,tenant_id,state,updated_at,operation_id
  );

ALTER TABLE media.protected_object_fetches ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.protected_object_fetches FORCE ROW LEVEL SECURITY;
CREATE POLICY protected_object_fetches_owner_context
ON media.protected_object_fetches FOR ALL TO owner_media
USING(media.context_matches(deployment_id,tenant_id))
WITH CHECK(media.context_matches(deployment_id,tenant_id));
CREATE FUNCTION media.protected_object_binding_document_v1(
  value media.protected_object_fetches
) RETURNS jsonb
LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path='' SET TimeZone='UTC'
AS $function$
  SELECT pg_catalog.jsonb_build_object(
    'schema_version',1,'deployment_id',value.deployment_id,
    'tenant_id',value.tenant_id,'actor_id',value.prepared_by,
    'request_id',value.prepare_request_id,'operation_id',value.operation_id,
    'access_id',value.access_id,'grant_id',value.grant_id,
    'asset_id',value.asset_id,'playback_action_id',value.playback_action_id,
    'session_id',value.session_id,
    'source_session_action_id',value.source_session_action_id,
    'object_id',value.object_id,
    'clean_scan_result_id',value.clean_scan_result_id,
    'policy_snapshot_id',value.policy_snapshot_id,
    'provider_id',value.provider_id,'profile_id',value.profile_id,
    'media_kind',value.media_kind,'detected_mime',value.detected_mime,
    'byte_size',value.byte_size,
    'content_sha256',pg_catalog.encode(value.content_sha256,'hex'),
    'issued_at',value.grant_issued_at,'expires_at',value.grant_expires_at,
    'retention_until',value.retention_until_snapshot,
    'site_id',value.site_id,'deployment_epoch',value.deployment_epoch
  )
$function$;

CREATE FUNCTION media.protected_object_access_document_v1(
  value media.protected_object_fetches
) RETURNS jsonb
LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path='' SET TimeZone='UTC'
AS $function$
  SELECT pg_catalog.jsonb_build_object(
    'schema_version',1,'deployment_id',value.deployment_id,
    'tenant_id',value.tenant_id,'access_id',value.access_id,
    'grant_id',value.grant_id,'asset_id',value.asset_id,
    'purpose','xms_playback_fetch','site_id',value.site_id,
    'deployment_epoch',value.deployment_epoch,'accessed_at',value.accessed_at
  )
$function$;

CREATE FUNCTION media.protected_object_result_document_v1(
  value media.protected_object_fetches
) RETURNS jsonb
LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path='' SET TimeZone='UTC'
AS $function$
  SELECT CASE
    WHEN value.state='served' THEN pg_catalog.jsonb_build_object(
      'schema_version',1,'deployment_id',value.deployment_id,
      'tenant_id',value.tenant_id,'operation_id',value.operation_id,
      'access_id',value.access_id,'grant_id',value.grant_id,
      'asset_id',value.asset_id,'playback_action_id',value.playback_action_id,
      'session_id',value.session_id,
      'source_session_action_id',value.source_session_action_id,
      'site_id',value.site_id,'deployment_epoch',value.deployment_epoch,
      'outcome','succeeded','reconciliation_required',false,
      'canonical_error','','media_kind',value.media_kind,
      'detected_mime',value.detected_mime,'byte_size',value.byte_size,
      'content_sha256',pg_catalog.encode(value.content_sha256,'hex'),
      'completed_at',value.terminal_at
    )
    WHEN value.state='unknown' THEN pg_catalog.jsonb_build_object(
      'schema_version',1,'deployment_id',value.deployment_id,
      'tenant_id',value.tenant_id,'operation_id',value.operation_id,
      'access_id',value.access_id,'grant_id',value.grant_id,
      'asset_id',value.asset_id,'playback_action_id',value.playback_action_id,
      'session_id',value.session_id,
      'source_session_action_id',value.source_session_action_id,
      'site_id',value.site_id,'deployment_epoch',value.deployment_epoch,
      'outcome','unknown','reconciliation_required',true,
      'canonical_error','media_object_delivery_unknown',
      'media_kind','','detected_mime','','byte_size',0,
      'content_sha256',pg_catalog.repeat('0',64),
      'completed_at',value.terminal_at
    )
    ELSE NULL::jsonb
  END
$function$;

CREATE FUNCTION media.protected_object_claim_hash_v1(
  value media.protected_object_fetches
) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER
SET search_path='' SET TimeZone='UTC'
AS $function$
  SELECT media.object_gateway_canonical_hash_v1(VARIADIC ARRAY[
    'media_object_fetch_claim_v1',value.deployment_id::text,
    value.tenant_id::text,value.operation_id::text,value.access_id::text,
    value.grant_id::text,value.asset_id::text,value.playback_action_id::text,
    value.session_id::text,value.source_session_action_id::text,
    value.object_id::text,value.clean_scan_result_id::text,
    value.policy_snapshot_id::text,value.provider_id,value.profile_id,
    value.media_kind,value.detected_mime,value.byte_size::text,
    pg_catalog.encode(value.content_sha256,'hex'),
    media.object_gateway_timestamp_v1(value.grant_issued_at),
    media.object_gateway_timestamp_v1(value.grant_expires_at),
    media.object_gateway_timestamp_v1(value.retention_until_snapshot),
    value.token_version::text,value.hmac_key_version::text,
    pg_catalog.encode(value.secret_digest_sha256,'hex'),
    pg_catalog.encode(value.request_hash,'hex')
  ]::text[])
$function$;

CREATE FUNCTION media.protected_object_final_fence_hash_v1(
  value media.protected_object_fetches
) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER SET search_path=''
AS $function$
  SELECT media.object_gateway_canonical_hash_v1(VARIADIC ARRAY[
    'media_object_final_fence_v1',value.deployment_id::text,
    value.tenant_id::text,value.site_id,value.deployment_epoch::text,
    value.operation_id::text,value.access_id::text,value.grant_id::text,
    value.asset_id::text,value.playback_action_id::text,value.session_id::text,
    value.source_session_action_id::text,value.owner_id::text,
    value.object_id::text,value.policy_snapshot_id::text,value.byte_size::text,
    pg_catalog.encode(value.content_sha256,'hex'),
    pg_catalog.encode(value.request_hash,'hex'),
    pg_catalog.encode(value.claim_hash,'hex')
  ]::text[])
$function$;

CREATE FUNCTION media.guard_protected_object_fetch_v1()
RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=''
AS $function$
BEGIN
  IF TG_OP='DELETE' THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='protected object fetch evidence is permanent';
  END IF;
  IF pg_catalog.current_setting('app.media_object_gateway_writer',true)
       IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='direct protected object fetch write is forbidden';
  END IF;
  IF TG_OP='INSERT' AND (
    NEW.state<>'fetching' OR NEW.version<>1
    OR NEW.prebody_attempt_count<>1
    OR NEW.claim_hash<>media.protected_object_claim_hash_v1(NEW)
  ) THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='protected object fetch must enter canonical fetching state';
  END IF;
  IF TG_OP='UPDATE' AND (
    NEW.deployment_id IS DISTINCT FROM OLD.deployment_id
    OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
    OR NEW.operation_id IS DISTINCT FROM OLD.operation_id
    OR NEW.access_id IS DISTINCT FROM OLD.access_id
    OR NEW.grant_id IS DISTINCT FROM OLD.grant_id
    OR NEW.asset_id IS DISTINCT FROM OLD.asset_id
    OR NEW.playback_action_id IS DISTINCT FROM OLD.playback_action_id
    OR NEW.session_id IS DISTINCT FROM OLD.session_id
    OR NEW.source_session_action_id IS DISTINCT FROM OLD.source_session_action_id
    OR NEW.object_id IS DISTINCT FROM OLD.object_id
    OR NEW.clean_scan_result_id IS DISTINCT FROM OLD.clean_scan_result_id
    OR NEW.policy_snapshot_id IS DISTINCT FROM OLD.policy_snapshot_id
    OR NEW.provider_id IS DISTINCT FROM OLD.provider_id
    OR NEW.profile_id IS DISTINCT FROM OLD.profile_id
    OR NEW.media_kind IS DISTINCT FROM OLD.media_kind
    OR NEW.detected_mime IS DISTINCT FROM OLD.detected_mime
    OR NEW.byte_size IS DISTINCT FROM OLD.byte_size
    OR NEW.content_sha256 IS DISTINCT FROM OLD.content_sha256
    OR NEW.grant_issued_at IS DISTINCT FROM OLD.grant_issued_at
    OR NEW.grant_expires_at IS DISTINCT FROM OLD.grant_expires_at
    OR NEW.retention_until_snapshot IS DISTINCT FROM OLD.retention_until_snapshot
    OR NEW.legal_hold_snapshot IS DISTINCT FROM OLD.legal_hold_snapshot
    OR NEW.token_version IS DISTINCT FROM OLD.token_version
    OR NEW.hmac_key_version IS DISTINCT FROM OLD.hmac_key_version
    OR NEW.secret_digest_sha256 IS DISTINCT FROM OLD.secret_digest_sha256
    OR NEW.request_hash IS DISTINCT FROM OLD.request_hash
    OR NEW.prepared_by IS DISTINCT FROM OLD.prepared_by
    OR NEW.prepare_request_id IS DISTINCT FROM OLD.prepare_request_id
    OR NEW.site_id IS DISTINCT FROM OLD.site_id
    OR NEW.deployment_epoch IS DISTINCT FROM OLD.deployment_epoch
    OR NEW.accessed_at IS DISTINCT FROM OLD.accessed_at
    OR NEW.prepared_at IS DISTINCT FROM OLD.prepared_at
    OR NEW.version<>OLD.version+1
    OR NOT (
      (OLD.state='fetching' AND NEW.state IN (
        'retryable','streaming','failed'
      )) OR (OLD.state='retryable' AND NEW.state='fetching')
      OR (OLD.state='streaming' AND NEW.state IN ('served','unknown'))
    )
    OR (OLD.state='retryable' AND NEW.state='fetching'
      AND NEW.prebody_attempt_count<>OLD.prebody_attempt_count+1)
    OR (NOT (OLD.state='retryable' AND NEW.state='fetching')
      AND NEW.prebody_attempt_count<>OLD.prebody_attempt_count)
    OR (NEW.claim_hash IS NOT NULL
      AND NEW.claim_hash<>media.protected_object_claim_hash_v1(NEW))
    OR OLD.terminal_at IS NOT NULL
  ) THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='invalid protected object fetch transition';
  END IF;
  RETURN NEW;
END
$function$;

CREATE TRIGGER protected_object_fetches_guard
BEFORE INSERT OR UPDATE OR DELETE ON media.protected_object_fetches
FOR EACH ROW EXECUTE FUNCTION media.guard_protected_object_fetch_v1();
CREATE FUNCTION media.resolve_protected_object_fetch_v1(
  p_tenant_id uuid,p_site_id text,p_deployment_epoch bigint,
  p_operation_id uuid,p_access_id uuid,p_grant_id uuid,p_asset_id uuid,
  p_playback_action_id uuid,p_session_id uuid,
  p_source_session_action_id uuid,p_request_hash bytea
) RETURNS TABLE(
  decision text,binding_document jsonb,token_version smallint,
  hmac_key_version integer,secret_digest_sha256 bytea,result_document jsonb
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path='' SET TimeZone='UTC'
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  context_actor uuid:=private.current_actor_id();
  context_request uuid:=private.current_request_id();
  stored media.protected_object_fetches%ROWTYPE;
  operation_row media.playback_operations%ROWTYPE;
  action_row media.playback_actions%ROWTYPE;
  grant_row media.asset_grants%ROWTYPE;
  asset_row media.assets%ROWTYPE;
  authority record;
  session_authority record;
  authorization_time timestamptz;
  snapshot_retention timestamptz;
  current_binding jsonb;
  locked_selector text;
BEGIN
  IF media.runtime_caller_allowed_v1(
       ARRAY['svc_media_object_gateway']
     ) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='protected object resolver caller denied';
  END IF;
  IF context_deployment IS NULL
     OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
     OR context_actor IS NULL OR context_request IS NULL
     OR p_site_id!~'^[a-z][a-z0-9-]{2,62}$' OR p_deployment_epoch<1
     OR p_operation_id IS NULL OR p_access_id IS NULL OR p_grant_id IS NULL
     OR p_asset_id IS NULL OR p_playback_action_id IS NULL
     OR p_session_id IS NULL OR p_source_session_action_id IS NULL
     OR media.valid_sha256(p_request_hash) IS NOT TRUE
     OR p_request_hash<>media.object_gateway_request_hash_v1(
       context_deployment,p_tenant_id,context_actor,context_request,p_site_id,
       p_deployment_epoch,p_operation_id,p_access_id,p_grant_id,p_asset_id,
       p_playback_action_id,p_session_id,p_source_session_action_id
     ) THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid protected object resolution';
  END IF;

  FOR locked_selector IN SELECT selector FROM (VALUES
    ('access:'||p_access_id::text),('grant:'||p_grant_id::text),
    ('operation:'||p_operation_id::text)
  ) AS selectors(selector) ORDER BY selector LOOP
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
      context_deployment::text||':'||p_tenant_id::text||':'||locked_selector,
      491889588020710001::bigint
    ));
  END LOOP;

  SELECT candidate.* INTO stored
    FROM media.protected_object_fetches AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND (candidate.operation_id=p_operation_id
       OR candidate.access_id=p_access_id OR candidate.grant_id=p_grant_id)
   ORDER BY candidate.operation_id LIMIT 1 FOR UPDATE;
  IF FOUND THEN
    IF stored.operation_id<>p_operation_id OR stored.access_id<>p_access_id
       OR stored.grant_id<>p_grant_id OR stored.asset_id<>p_asset_id
       OR stored.playback_action_id<>p_playback_action_id
       OR stored.session_id<>p_session_id
       OR stored.source_session_action_id<>p_source_session_action_id
       OR stored.site_id<>p_site_id
       OR stored.deployment_epoch<>p_deployment_epoch
       OR stored.request_hash<>p_request_hash
       OR stored.prepared_by<>context_actor
       OR stored.prepare_request_id<>context_request THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='protected object resolution identity conflict';
    END IF;
    IF stored.state IN ('served','unknown') THEN
      RETURN QUERY SELECT 'completed_replay'::text,NULL::jsonb,
        NULL::smallint,NULL::integer,NULL::bytea,
        media.protected_object_result_document_v1(stored);
      RETURN;
    ELSIF stored.state IN ('fetching','streaming') THEN
      RETURN QUERY SELECT 'in_flight_unknown'::text,NULL::jsonb,
        NULL::smallint,NULL::integer,NULL::bytea,NULL::jsonb;
      RETURN;
    ELSIF stored.state='failed' OR stored.prebody_attempt_count>=3 THEN
      RETURN QUERY SELECT 'denied'::text,NULL::jsonb,
        NULL::smallint,NULL::integer,NULL::bytea,NULL::jsonb;
      RETURN;
    ELSIF stored.state<>'retryable' THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='invalid protected object resolution state';
    END IF;
  END IF;

  SELECT candidate.* INTO operation_row
    FROM media.playback_operations AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_operation_id
   FOR UPDATE;
  SELECT candidate.* INTO action_row
    FROM media.playback_actions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_playback_action_id
   FOR UPDATE;
  SELECT candidate.* INTO grant_row
    FROM media.asset_grants AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_grant_id
   FOR UPDATE;
  SELECT candidate.* INTO asset_row
    FROM media.assets AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_asset_id
   FOR KEY SHARE;
  IF operation_row.id IS NULL OR action_row.id IS NULL
     OR grant_row.id IS NULL OR asset_row.id IS NULL THEN
    RETURN QUERY SELECT 'denied'::text,NULL::jsonb,
      NULL::smallint,NULL::integer,NULL::bytea,NULL::jsonb;
    RETURN;
  END IF;

  BEGIN
    SELECT * INTO STRICT session_authority
      FROM media.assert_playback_session_authority_v1(
        p_tenant_id,p_source_session_action_id,p_session_id,
        p_site_id,p_deployment_epoch
      );
    SELECT * INTO STRICT authority
      FROM objectstore.media_object_authority_v1(
        p_tenant_id,asset_row.object_id,asset_row.clean_scan_result_id
      );
  EXCEPTION WHEN OTHERS THEN
    RETURN QUERY SELECT 'denied'::text,NULL::jsonb,
      NULL::smallint,NULL::integer,NULL::bytea,NULL::jsonb;
    RETURN;
  END;
  authorization_time:=pg_catalog.date_trunc(
    'microseconds',pg_catalog.clock_timestamp()
  );
  snapshot_retention:=LEAST(
    asset_row.retention_until_snapshot,authority.retention_until,
    grant_row.retention_until_snapshot
  );
  IF operation_row.playback_action_id<>p_playback_action_id
     OR operation_row.asset_id<>p_asset_id
     OR operation_row.grant_id<>p_grant_id
     OR operation_row.operation_kind<>'play'
     OR operation_row.state<>'executing'
     OR operation_row.site_id<>p_site_id
     OR operation_row.deployment_epoch<>p_deployment_epoch
     OR action_row.session_id<>p_session_id
     OR action_row.source_session_action_id<>p_source_session_action_id
     OR action_row.asset_id<>p_asset_id
     OR action_row.state<>'play_executing'
     OR action_row.site_id<>p_site_id
     OR action_row.deployment_epoch<>p_deployment_epoch
     OR action_row.provider_id<>session_authority.provider_id
     OR action_row.profile_id<>session_authority.profile_id
     OR (asset_row.media_kind='audio'
       AND session_authority.session_media_kind NOT IN ('audio','audio_video'))
     OR (asset_row.media_kind='video'
       AND session_authority.session_media_kind NOT IN ('video','audio_video'))
     OR (asset_row.media_kind='audio_video'
       AND session_authority.session_media_kind<>'audio_video')
     OR asset_row.state<>'active' OR asset_row.object_id IS NULL
     OR asset_row.detected_mime<>authority.detected_mime
     OR asset_row.byte_size<>authority.byte_size
     OR asset_row.content_sha256<>authority.content_sha256
     OR grant_row.purpose<>'xms_playback_fetch'
     OR grant_row.asset_id<>p_asset_id
     OR grant_row.playback_action_id<>p_playback_action_id
     OR grant_row.site_id<>p_site_id
     OR grant_row.deployment_epoch<>p_deployment_epoch
     OR grant_row.secret_format_version<>'v1'
     OR grant_row.revoked_at IS NOT NULL
     OR authorization_time>=grant_row.expires_at
     OR snapshot_retention IS NULL
     OR authorization_time>=snapshot_retention THEN
    RETURN QUERY SELECT 'denied'::text,NULL::jsonb,
      NULL::smallint,NULL::integer,NULL::bytea,NULL::jsonb;
    RETURN;
  END IF;

  current_binding:=pg_catalog.jsonb_build_object(
    'schema_version',1,'deployment_id',context_deployment,
    'tenant_id',p_tenant_id,'actor_id',context_actor,
    'request_id',context_request,'operation_id',p_operation_id,
    'access_id',p_access_id,'grant_id',p_grant_id,'asset_id',p_asset_id,
    'playback_action_id',p_playback_action_id,'session_id',p_session_id,
    'source_session_action_id',p_source_session_action_id,
    'object_id',asset_row.object_id,
    'clean_scan_result_id',asset_row.clean_scan_result_id,
    'policy_snapshot_id',asset_row.policy_snapshot_id,
    'provider_id',action_row.provider_id,'profile_id',action_row.profile_id,
    'media_kind',asset_row.media_kind,'detected_mime',asset_row.detected_mime,
    'byte_size',asset_row.byte_size,
    'content_sha256',pg_catalog.encode(asset_row.content_sha256,'hex'),
    'issued_at',grant_row.issued_at,'expires_at',grant_row.expires_at,
    'retention_until',snapshot_retention,'site_id',p_site_id,
    'deployment_epoch',p_deployment_epoch
  );
  IF stored.operation_id IS NOT NULL THEN
    IF media.protected_object_binding_document_v1(stored)<>current_binding
       OR stored.token_version<>1
       OR stored.hmac_key_version<>grant_row.hmac_key_version
       OR stored.secret_digest_sha256<>grant_row.secret_digest_sha256 THEN
      RETURN QUERY SELECT 'denied'::text,NULL::jsonb,
        NULL::smallint,NULL::integer,NULL::bytea,NULL::jsonb;
      RETURN;
    END IF;
    current_binding:=media.protected_object_binding_document_v1(stored);
  END IF;
  RETURN QUERY SELECT 'ready'::text,current_binding,1::smallint,
    grant_row.hmac_key_version,grant_row.secret_digest_sha256,NULL::jsonb;
END
$function$;

CREATE FUNCTION media.prepare_protected_object_fetch_v1(
  p_tenant_id uuid,p_site_id text,p_deployment_epoch bigint,
  p_operation_id uuid,p_access_id uuid,p_grant_id uuid,p_asset_id uuid,
  p_playback_action_id uuid,p_session_id uuid,
  p_source_session_action_id uuid,p_owner_id uuid,
  p_expected_claim_hash bytea,p_token_version smallint,
  p_hmac_key_version integer,p_secret_digest_sha256 bytea,
  p_request_hash bytea,p_prepared_at timestamptz
) RETURNS TABLE(
  decision text,claim_hash bytea,owner_id uuid,binding_document jsonb,
  access_document jsonb,result_document jsonb
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path='' SET TimeZone='UTC'
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  context_actor uuid:=private.current_actor_id();
  context_request uuid:=private.current_request_id();
  stored media.protected_object_fetches%ROWTYPE;
  asset_row media.assets%ROWTYPE;
  resolution record;
  computed_claim_hash bytea;
  payload bytea;
  payload_hash bytea;
  authorization_time timestamptz;
  locked_selector text;
BEGIN
  IF media.runtime_caller_allowed_v1(
       ARRAY['svc_media_object_gateway']
     ) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='protected object prepare caller denied';
  END IF;
  IF context_deployment IS NULL
     OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
     OR context_actor IS NULL OR context_request IS NULL
     OR p_site_id!~'^[a-z][a-z0-9-]{2,62}$' OR p_deployment_epoch<1
     OR p_operation_id IS NULL OR p_access_id IS NULL OR p_grant_id IS NULL
     OR p_asset_id IS NULL OR p_playback_action_id IS NULL
     OR p_session_id IS NULL OR p_source_session_action_id IS NULL
     OR p_owner_id IS NULL
     OR p_owner_id IN (p_operation_id,p_access_id,p_grant_id,p_asset_id,
       p_playback_action_id,p_session_id,p_source_session_action_id)
     OR media.valid_sha256(p_expected_claim_hash) IS NOT TRUE
     OR p_token_version<>1
     OR p_hmac_key_version NOT BETWEEN 1 AND 2147483647
     OR media.valid_sha256(p_secret_digest_sha256) IS NOT TRUE
     OR media.valid_sha256(p_request_hash) IS NOT TRUE
     OR p_request_hash<>media.object_gateway_request_hash_v1(
       context_deployment,p_tenant_id,context_actor,context_request,p_site_id,
       p_deployment_epoch,p_operation_id,p_access_id,p_grant_id,p_asset_id,
       p_playback_action_id,p_session_id,p_source_session_action_id
     ) OR NOT pg_catalog.isfinite(p_prepared_at) THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid protected object preparation';
  END IF;

  FOR locked_selector IN SELECT selector FROM (VALUES
    ('access:'||p_access_id::text),('grant:'||p_grant_id::text),
    ('operation:'||p_operation_id::text)
  ) AS selectors(selector) ORDER BY selector LOOP
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
      context_deployment::text||':'||p_tenant_id::text||':'||locked_selector,
      491889588020710001::bigint
    ));
  END LOOP;

  SELECT candidate.* INTO stored
    FROM media.protected_object_fetches AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND (candidate.operation_id=p_operation_id
       OR candidate.access_id=p_access_id OR candidate.grant_id=p_grant_id)
   ORDER BY candidate.operation_id LIMIT 1 FOR UPDATE;
  IF FOUND THEN
    IF stored.operation_id<>p_operation_id OR stored.access_id<>p_access_id
       OR stored.grant_id<>p_grant_id OR stored.asset_id<>p_asset_id
       OR stored.playback_action_id<>p_playback_action_id
       OR stored.session_id<>p_session_id
       OR stored.source_session_action_id<>p_source_session_action_id
       OR stored.site_id<>p_site_id
       OR stored.deployment_epoch<>p_deployment_epoch
       OR stored.request_hash<>p_request_hash
       OR stored.prepared_by<>context_actor
       OR stored.prepare_request_id<>context_request
       OR stored.token_version<>p_token_version
       OR stored.hmac_key_version<>p_hmac_key_version
       OR stored.secret_digest_sha256<>p_secret_digest_sha256
       OR COALESCE(stored.claim_hash,stored.last_released_claim_hash)
            <>p_expected_claim_hash THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='protected object preparation identity conflict';
    END IF;
    IF stored.state IN ('served','unknown') THEN
      RETURN QUERY SELECT 'completed_replay'::text,p_expected_claim_hash,
        NULL::uuid,NULL::jsonb,NULL::jsonb,
        media.protected_object_result_document_v1(stored);
      RETURN;
    ELSIF stored.state IN ('fetching','streaming') THEN
      RETURN QUERY SELECT 'in_flight_unknown'::text,p_expected_claim_hash,
        NULL::uuid,NULL::jsonb,NULL::jsonb,NULL::jsonb;
      RETURN;
    ELSIF stored.state='failed' OR stored.prebody_attempt_count>=3 THEN
      RETURN QUERY SELECT 'denied'::text,NULL::bytea,NULL::uuid,
        NULL::jsonb,NULL::jsonb,NULL::jsonb;
      RETURN;
    ELSIF stored.state<>'retryable' THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='invalid protected object retry state';
    ELSIF stored.last_released_owner_id=p_owner_id THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='protected object retry requires a new owner';
    END IF;
  END IF;

  SELECT * INTO STRICT resolution
    FROM media.resolve_protected_object_fetch_v1(
      p_tenant_id,p_site_id,p_deployment_epoch,p_operation_id,p_access_id,
      p_grant_id,p_asset_id,p_playback_action_id,p_session_id,
      p_source_session_action_id,p_request_hash
    );
  IF resolution.decision<>'ready' THEN
    RETURN QUERY SELECT CASE WHEN resolution.decision='denied' THEN 'denied'
      ELSE 'in_flight_unknown' END,NULL::bytea,NULL::uuid,
      NULL::jsonb,NULL::jsonb,resolution.result_document;
    RETURN;
  END IF;
  computed_claim_hash:=media.object_gateway_canonical_hash_v1(VARIADIC ARRAY[
    'media_object_fetch_claim_v1',context_deployment::text,p_tenant_id::text,
    p_operation_id::text,p_access_id::text,p_grant_id::text,p_asset_id::text,
    p_playback_action_id::text,p_session_id::text,
    p_source_session_action_id::text,
    resolution.binding_document->>'object_id',
    resolution.binding_document->>'clean_scan_result_id',
    resolution.binding_document->>'policy_snapshot_id',
    resolution.binding_document->>'provider_id',
    resolution.binding_document->>'profile_id',
    resolution.binding_document->>'media_kind',
    resolution.binding_document->>'detected_mime',
    resolution.binding_document->>'byte_size',
    resolution.binding_document->>'content_sha256',
    media.object_gateway_timestamp_v1(
      (resolution.binding_document->>'issued_at')::timestamptz
    ),media.object_gateway_timestamp_v1(
      (resolution.binding_document->>'expires_at')::timestamptz
    ),media.object_gateway_timestamp_v1(
      (resolution.binding_document->>'retention_until')::timestamptz
    ),p_token_version::text,p_hmac_key_version::text,
    pg_catalog.encode(p_secret_digest_sha256,'hex'),
    pg_catalog.encode(p_request_hash,'hex')
  ]::text[]);
  IF computed_claim_hash<>p_expected_claim_hash
     OR resolution.token_version<>p_token_version
     OR resolution.hmac_key_version<>p_hmac_key_version
     OR resolution.secret_digest_sha256<>p_secret_digest_sha256 THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='protected object binding or grant material mismatch';
  END IF;
  IF media.xms_valid_write_time(p_prepared_at) IS NOT TRUE
     OR p_prepared_at<(resolution.binding_document->>'issued_at')::timestamptz
     OR p_prepared_at>=(resolution.binding_document->>'expires_at')::timestamptz
     OR p_prepared_at>=(resolution.binding_document->>'retention_until')::timestamptz THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid protected object preparation time';
  END IF;
  authorization_time:=pg_catalog.date_trunc(
    'microseconds',pg_catalog.clock_timestamp()
  );

  IF stored.operation_id IS NOT NULL THEN
    IF authorization_time>=stored.grant_expires_at
       OR authorization_time>=stored.retention_until_snapshot
       OR authorization_time<stored.last_released_at THEN
      RETURN QUERY SELECT 'denied'::text,NULL::bytea,NULL::uuid,
        NULL::jsonb,NULL::jsonb,NULL::jsonb;
      RETURN;
    END IF;
    PERFORM pg_catalog.set_config('app.media_object_gateway_writer','on',true);
    UPDATE media.protected_object_fetches
       SET state='fetching',version=version+1,
           prebody_attempt_count=prebody_attempt_count+1,
           owner_id=p_owner_id,claim_hash=p_expected_claim_hash,
           fetch_actor_id=context_actor,fetch_request_id=context_request,
           fetch_claimed_at=authorization_time,updated_at=authorization_time
     WHERE deployment_id=context_deployment AND tenant_id=p_tenant_id
       AND operation_id=p_operation_id;
    PERFORM pg_catalog.set_config('app.media_object_gateway_writer','',true);
    SELECT candidate.* INTO STRICT stored
      FROM media.protected_object_fetches AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id
       AND candidate.operation_id=p_operation_id;
    RETURN QUERY SELECT 'retry_acquired'::text,stored.claim_hash,
      stored.owner_id,media.protected_object_binding_document_v1(stored),
      media.protected_object_access_document_v1(stored),NULL::jsonb;
    RETURN;
  END IF;

  SELECT candidate.* INTO STRICT asset_row
    FROM media.assets AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_asset_id;
  payload:=media.safe_media_outbox_envelope_v1(
    p_access_id,'media.asset_accessed',context_deployment,p_tenant_id,
    p_access_id,p_grant_id,p_playback_action_id,authorization_time,
    pg_catalog.jsonb_build_object(
      'access_id',p_access_id,'grant_id',p_grant_id,'asset_id',p_asset_id,
      'purpose','xms_playback_fetch','site_id',p_site_id,
      'deployment_epoch',p_deployment_epoch
    )
  );
  payload_hash:=extensions.digest(payload,'sha256');
  PERFORM pg_catalog.set_config('app.media_playback_writer','on',true);
  INSERT INTO media.asset_accesses(
    deployment_id,tenant_id,id,grant_id,asset_id,purpose,request_hash,
    request_id,actor_id,site_id,deployment_epoch,accessed_at,
    outbox_payload_sha256
  ) VALUES(
    context_deployment,p_tenant_id,p_access_id,p_grant_id,p_asset_id,
    'xms_playback_fetch',p_request_hash,context_request,context_actor,
    p_site_id,p_deployment_epoch,authorization_time,payload_hash
  );
  PERFORM media.insert_media_identity_v1(
    p_tenant_id,p_access_id,'asset_access',p_source_session_action_id,
    authorization_time
  );
  PERFORM media.insert_media_outbox_v1(
    p_tenant_id,p_access_id,'media_asset_access',p_access_id,
    'media.asset_accessed.v1',payload,p_deployment_epoch,authorization_time
  );
  PERFORM pg_catalog.set_config('app.media_playback_writer','',true);

  PERFORM pg_catalog.set_config('app.media_object_gateway_writer','on',true);
  INSERT INTO media.protected_object_fetches(
    deployment_id,tenant_id,operation_id,access_id,grant_id,asset_id,
    playback_action_id,session_id,source_session_action_id,object_id,
    clean_scan_result_id,policy_snapshot_id,provider_id,profile_id,media_kind,
    detected_mime,byte_size,content_sha256,grant_issued_at,grant_expires_at,
    retention_until_snapshot,legal_hold_snapshot,token_version,
    hmac_key_version,secret_digest_sha256,request_hash,prepared_by,
    prepare_request_id,site_id,deployment_epoch,accessed_at,prepared_at,state,
    version,prebody_attempt_count,owner_id,claim_hash,fetch_actor_id,
    fetch_request_id,fetch_claimed_at,reconciliation_required,updated_at
  ) VALUES(
    context_deployment,p_tenant_id,p_operation_id,p_access_id,p_grant_id,
    p_asset_id,p_playback_action_id,p_session_id,p_source_session_action_id,
    (resolution.binding_document->>'object_id')::uuid,
    (resolution.binding_document->>'clean_scan_result_id')::uuid,
    (resolution.binding_document->>'policy_snapshot_id')::uuid,
    resolution.binding_document->>'provider_id',
    resolution.binding_document->>'profile_id',
    resolution.binding_document->>'media_kind',
    resolution.binding_document->>'detected_mime',
    (resolution.binding_document->>'byte_size')::bigint,
    pg_catalog.decode(resolution.binding_document->>'content_sha256','hex'),
    (resolution.binding_document->>'issued_at')::timestamptz,
    (resolution.binding_document->>'expires_at')::timestamptz,
    (resolution.binding_document->>'retention_until')::timestamptz,
    asset_row.legal_hold_snapshot,p_token_version,p_hmac_key_version,
    p_secret_digest_sha256,p_request_hash,context_actor,context_request,
    p_site_id,p_deployment_epoch,authorization_time,p_prepared_at,'fetching',
    1,1,p_owner_id,p_expected_claim_hash,context_actor,context_request,
    authorization_time,false,authorization_time
  );
  PERFORM pg_catalog.set_config('app.media_object_gateway_writer','',true);
  SELECT candidate.* INTO STRICT stored
    FROM media.protected_object_fetches AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.operation_id=p_operation_id;
  RETURN QUERY SELECT 'prepared'::text,stored.claim_hash,stored.owner_id,
    media.protected_object_binding_document_v1(stored),
    media.protected_object_access_document_v1(stored),NULL::jsonb;
END
$function$;

CREATE FUNCTION media.release_prepared_object_fetch_v1(
  p_tenant_id uuid,p_site_id text,p_deployment_epoch bigint,
  p_operation_id uuid,p_access_id uuid,p_grant_id uuid,p_asset_id uuid,
  p_playback_action_id uuid,p_session_id uuid,
  p_source_session_action_id uuid,p_request_hash bytea,p_owner_id uuid,
  p_claim_hash bytea,p_released_at timestamptz
) RETURNS TABLE(decision text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path='' SET TimeZone='UTC'
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  context_actor uuid:=private.current_actor_id();
  context_request uuid:=private.current_request_id();
  stored media.protected_object_fetches%ROWTYPE;
BEGIN
  IF media.runtime_caller_allowed_v1(
       ARRAY['svc_media_object_gateway']
     ) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='protected object release caller denied';
  END IF;
  IF context_deployment IS NULL
     OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
     OR context_actor IS NULL OR context_request IS NULL
     OR p_site_id!~'^[a-z][a-z0-9-]{2,62}$' OR p_deployment_epoch<1
     OR p_operation_id IS NULL OR p_access_id IS NULL OR p_grant_id IS NULL
     OR p_asset_id IS NULL OR p_playback_action_id IS NULL
     OR p_session_id IS NULL OR p_source_session_action_id IS NULL
     OR p_owner_id IS NULL OR media.valid_sha256(p_claim_hash) IS NOT TRUE
     OR media.valid_sha256(p_request_hash) IS NOT TRUE
     OR p_request_hash<>media.object_gateway_request_hash_v1(
       context_deployment,p_tenant_id,context_actor,context_request,p_site_id,
       p_deployment_epoch,p_operation_id,p_access_id,p_grant_id,p_asset_id,
       p_playback_action_id,p_session_id,p_source_session_action_id
     ) OR NOT pg_catalog.isfinite(p_released_at) THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid protected object release';
  END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
    context_deployment::text||':'||p_tenant_id::text
      ||':operation:'||p_operation_id::text,
    491889588020710001::bigint
  ));
  SELECT candidate.* INTO stored
    FROM media.protected_object_fetches AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.operation_id=p_operation_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P0002',
      MESSAGE='protected object fetch not found';
  END IF;
  IF stored.access_id<>p_access_id OR stored.grant_id<>p_grant_id
     OR stored.asset_id<>p_asset_id
     OR stored.playback_action_id<>p_playback_action_id
     OR stored.session_id<>p_session_id
     OR stored.source_session_action_id<>p_source_session_action_id
     OR stored.site_id<>p_site_id
     OR stored.deployment_epoch<>p_deployment_epoch
     OR stored.request_hash<>p_request_hash
     OR stored.prepared_by<>context_actor
     OR stored.prepare_request_id<>context_request THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='protected object release authority mismatch';
  END IF;
  IF stored.state='retryable'
     AND stored.last_released_owner_id=p_owner_id
     AND stored.last_released_claim_hash=p_claim_hash
     AND stored.last_release_request_hash=p_request_hash
     AND stored.last_released_by=context_actor
     AND stored.last_release_request_id=context_request
     AND stored.last_released_at=p_released_at THEN
    RETURN QUERY SELECT 'release_replay'::text;
    RETURN;
  END IF;
  IF stored.state<>'fetching' THEN
    RAISE EXCEPTION USING ERRCODE='40001',
      MESSAGE='protected object release state conflict';
  END IF;
  IF stored.owner_id IS DISTINCT FROM p_owner_id
     OR stored.claim_hash IS DISTINCT FROM p_claim_hash THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='protected object release owner mismatch';
  END IF;
  IF media.xms_valid_write_time(p_released_at) IS NOT TRUE
     OR p_released_at<stored.fetch_claimed_at THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid protected object release time';
  END IF;
  PERFORM pg_catalog.set_config('app.media_object_gateway_writer','on',true);
  UPDATE media.protected_object_fetches
     SET state='retryable',version=version+1,
         last_released_owner_id=owner_id,last_released_claim_hash=claim_hash,
         last_release_request_hash=p_request_hash,
         last_released_by=context_actor,last_release_request_id=context_request,
         last_released_at=p_released_at,last_release_error='object_unavailable',
         owner_id=NULL,claim_hash=NULL,fetch_actor_id=NULL,
         fetch_request_id=NULL,fetch_claimed_at=NULL,updated_at=p_released_at
   WHERE deployment_id=context_deployment AND tenant_id=p_tenant_id
     AND operation_id=p_operation_id;
  PERFORM pg_catalog.set_config('app.media_object_gateway_writer','',true);
  RETURN QUERY SELECT 'released'::text;
END
$function$;

CREATE FUNCTION media.fail_prepared_object_fetch_v1(
  p_tenant_id uuid,p_site_id text,p_deployment_epoch bigint,
  p_operation_id uuid,p_access_id uuid,p_grant_id uuid,p_asset_id uuid,
  p_playback_action_id uuid,p_session_id uuid,
  p_source_session_action_id uuid,p_request_hash bytea,p_owner_id uuid,
  p_claim_hash bytea,p_failure_code text,p_failed_at timestamptz
) RETURNS TABLE(decision text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path='' SET TimeZone='UTC'
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  context_actor uuid:=private.current_actor_id();
  context_request uuid:=private.current_request_id();
  stored media.protected_object_fetches%ROWTYPE;
BEGIN
  IF media.runtime_caller_allowed_v1(
       ARRAY['svc_media_object_gateway']
     ) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='protected object failure caller denied';
  END IF;
  IF context_deployment IS NULL
     OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
     OR context_actor IS NULL OR context_request IS NULL
     OR p_site_id!~'^[a-z][a-z0-9-]{2,62}$' OR p_deployment_epoch<1
     OR p_operation_id IS NULL OR p_access_id IS NULL OR p_grant_id IS NULL
     OR p_asset_id IS NULL OR p_playback_action_id IS NULL
     OR p_session_id IS NULL OR p_source_session_action_id IS NULL
     OR p_owner_id IS NULL OR media.valid_sha256(p_claim_hash) IS NOT TRUE
     OR media.valid_sha256(p_request_hash) IS NOT TRUE
     OR p_failure_code NOT IN (
       'object_integrity_failed','delivery_authority_denied'
     ) OR p_request_hash<>media.object_gateway_request_hash_v1(
       context_deployment,p_tenant_id,context_actor,context_request,p_site_id,
       p_deployment_epoch,p_operation_id,p_access_id,p_grant_id,p_asset_id,
       p_playback_action_id,p_session_id,p_source_session_action_id
     ) OR NOT pg_catalog.isfinite(p_failed_at) THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid protected object failure';
  END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
    context_deployment::text||':'||p_tenant_id::text
      ||':operation:'||p_operation_id::text,
    491889588020710001::bigint
  ));
  SELECT candidate.* INTO stored
    FROM media.protected_object_fetches AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.operation_id=p_operation_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P0002',
      MESSAGE='protected object fetch not found';
  END IF;
  IF stored.access_id<>p_access_id OR stored.grant_id<>p_grant_id
     OR stored.asset_id<>p_asset_id
     OR stored.playback_action_id<>p_playback_action_id
     OR stored.session_id<>p_session_id
     OR stored.source_session_action_id<>p_source_session_action_id
     OR stored.site_id<>p_site_id
     OR stored.deployment_epoch<>p_deployment_epoch
     OR stored.request_hash<>p_request_hash
     OR stored.prepared_by<>context_actor
     OR stored.prepare_request_id<>context_request THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='protected object failure authority mismatch';
  END IF;
  IF stored.state='failed'
     AND stored.owner_id=p_owner_id AND stored.claim_hash=p_claim_hash
     AND stored.terminal_request_hash=p_request_hash
     AND stored.terminal_by=context_actor
     AND stored.terminal_request_id=context_request
     AND stored.canonical_error=p_failure_code
     AND stored.terminal_at=p_failed_at THEN
    RETURN QUERY SELECT 'failure_replay'::text;
    RETURN;
  END IF;
  IF stored.state<>'fetching' THEN
    RAISE EXCEPTION USING ERRCODE='40001',
      MESSAGE='protected object failure state conflict';
  END IF;
  IF stored.owner_id IS DISTINCT FROM p_owner_id
     OR stored.claim_hash IS DISTINCT FROM p_claim_hash THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='protected object failure owner mismatch';
  END IF;
  IF media.xms_valid_write_time(p_failed_at) IS NOT TRUE
     OR p_failed_at<stored.fetch_claimed_at THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid protected object failure time';
  END IF;
  PERFORM pg_catalog.set_config('app.media_object_gateway_writer','on',true);
  UPDATE media.protected_object_fetches
     SET state='failed',version=version+1,
         terminal_request_hash=p_request_hash,terminal_by=context_actor,
         terminal_request_id=context_request,terminal_at=p_failed_at,
         canonical_error=p_failure_code,updated_at=p_failed_at
   WHERE deployment_id=context_deployment AND tenant_id=p_tenant_id
     AND operation_id=p_operation_id;
  PERFORM pg_catalog.set_config('app.media_object_gateway_writer','',true);
  RETURN QUERY SELECT 'failed'::text;
END
$function$;

CREATE FUNCTION media.claim_protected_object_fetch_v1(
  p_tenant_id uuid,p_site_id text,p_deployment_epoch bigint,
  p_operation_id uuid,p_access_id uuid,p_grant_id uuid,p_asset_id uuid,
  p_playback_action_id uuid,p_session_id uuid,
  p_source_session_action_id uuid,p_request_hash bytea,p_owner_id uuid,
  p_claim_hash bytea,p_final_fence_hash bytea,p_claimed_at timestamptz
) RETURNS TABLE(decision text,claim_hash bytea,result_document jsonb)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path='' SET TimeZone='UTC'
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  context_actor uuid:=private.current_actor_id();
  context_request uuid:=private.current_request_id();
  stored media.protected_object_fetches%ROWTYPE;
  operation_row media.playback_operations%ROWTYPE;
  action_row media.playback_actions%ROWTYPE;
  grant_row media.asset_grants%ROWTYPE;
  asset_row media.assets%ROWTYPE;
  authority record;
  session_authority record;
  authorization_time timestamptz;
  authority_valid boolean:=true;
BEGIN
  IF media.runtime_caller_allowed_v1(
       ARRAY['svc_media_object_gateway']
     ) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='protected object claim caller denied';
  END IF;
  IF context_deployment IS NULL
     OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
     OR context_actor IS NULL OR context_request IS NULL
     OR p_site_id!~'^[a-z][a-z0-9-]{2,62}$' OR p_deployment_epoch<1
     OR p_operation_id IS NULL OR p_access_id IS NULL OR p_grant_id IS NULL
     OR p_asset_id IS NULL OR p_playback_action_id IS NULL
     OR p_session_id IS NULL OR p_source_session_action_id IS NULL
     OR p_owner_id IS NULL OR media.valid_sha256(p_claim_hash) IS NOT TRUE
     OR media.valid_sha256(p_final_fence_hash) IS NOT TRUE
     OR media.valid_sha256(p_request_hash) IS NOT TRUE
     OR p_request_hash<>media.object_gateway_request_hash_v1(
       context_deployment,p_tenant_id,context_actor,context_request,p_site_id,
       p_deployment_epoch,p_operation_id,p_access_id,p_grant_id,p_asset_id,
       p_playback_action_id,p_session_id,p_source_session_action_id
     ) OR NOT pg_catalog.isfinite(p_claimed_at) THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid protected object claim';
  END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
    context_deployment::text||':'||p_tenant_id::text
      ||':operation:'||p_operation_id::text,
    491889588020710001::bigint
  ));
  SELECT candidate.* INTO stored
    FROM media.protected_object_fetches AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.operation_id=p_operation_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P0002',
      MESSAGE='protected object fetch not found';
  END IF;
  IF stored.access_id<>p_access_id OR stored.grant_id<>p_grant_id
     OR stored.asset_id<>p_asset_id
     OR stored.playback_action_id<>p_playback_action_id
     OR stored.session_id<>p_session_id
     OR stored.source_session_action_id<>p_source_session_action_id
     OR stored.site_id<>p_site_id
     OR stored.deployment_epoch<>p_deployment_epoch
     OR stored.request_hash<>p_request_hash
     OR stored.prepared_by<>context_actor
     OR stored.prepare_request_id<>context_request THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='protected object claim authority mismatch';
  END IF;
  IF stored.state IN ('served','unknown') THEN
    RETURN QUERY SELECT 'completed_replay'::text,stored.claim_hash,
      media.protected_object_result_document_v1(stored);
    RETURN;
  ELSIF stored.state='failed' THEN
    RETURN QUERY SELECT 'denied'::text,stored.claim_hash,NULL::jsonb;
    RETURN;
  ELSIF stored.state IN ('streaming','retryable') THEN
    RETURN QUERY SELECT 'in_flight_unknown'::text,
      COALESCE(stored.claim_hash,stored.last_released_claim_hash),NULL::jsonb;
    RETURN;
  ELSIF stored.state<>'fetching'
     OR stored.owner_id IS DISTINCT FROM p_owner_id
     OR stored.claim_hash IS DISTINCT FROM p_claim_hash THEN
    RETURN QUERY SELECT 'in_flight_unknown'::text,p_claim_hash,NULL::jsonb;
    RETURN;
  END IF;
  IF media.xms_valid_write_time(p_claimed_at) IS NOT TRUE
     OR p_claimed_at<stored.fetch_claimed_at THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid protected object claim time';
  END IF;

  SELECT candidate.* INTO operation_row
    FROM media.playback_operations AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_operation_id
   FOR UPDATE;
  SELECT candidate.* INTO action_row
    FROM media.playback_actions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_playback_action_id
   FOR UPDATE;
  SELECT candidate.* INTO grant_row
    FROM media.asset_grants AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_grant_id
   FOR UPDATE;
  SELECT candidate.* INTO asset_row
    FROM media.assets AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_asset_id
   FOR KEY SHARE;
  BEGIN
    SELECT * INTO STRICT session_authority
      FROM media.assert_playback_session_authority_v1(
      p_tenant_id,p_source_session_action_id,p_session_id,
      p_site_id,p_deployment_epoch
    );
    SELECT * INTO STRICT authority
      FROM objectstore.media_object_authority_v1(
        p_tenant_id,stored.object_id,stored.clean_scan_result_id
      );
  EXCEPTION WHEN OTHERS THEN
    authority_valid:=false;
  END;
  authorization_time:=pg_catalog.date_trunc(
    'microseconds',pg_catalog.clock_timestamp()
  );
  authority_valid:=authority_valid
    AND operation_row.id IS NOT NULL AND action_row.id IS NOT NULL
    AND grant_row.id IS NOT NULL AND asset_row.id IS NOT NULL
    AND operation_row.playback_action_id=p_playback_action_id
    AND operation_row.asset_id=p_asset_id
    AND operation_row.grant_id=p_grant_id
    AND operation_row.operation_kind='play'
    AND operation_row.state='executing'
    AND operation_row.site_id=p_site_id
    AND operation_row.deployment_epoch=p_deployment_epoch
    AND action_row.session_id=p_session_id
    AND action_row.source_session_action_id=p_source_session_action_id
    AND action_row.asset_id=p_asset_id
    AND action_row.state='play_executing'
    AND action_row.site_id=p_site_id
    AND action_row.deployment_epoch=p_deployment_epoch
    AND action_row.provider_id=stored.provider_id
    AND action_row.profile_id=stored.profile_id
    AND action_row.policy_snapshot_id=stored.policy_snapshot_id
    AND asset_row.state='active' AND asset_row.object_id=stored.object_id
    AND asset_row.clean_scan_result_id=stored.clean_scan_result_id
    AND asset_row.policy_snapshot_id=stored.policy_snapshot_id
    AND asset_row.media_kind=stored.media_kind
    AND asset_row.detected_mime=stored.detected_mime
    AND asset_row.byte_size=stored.byte_size
    AND asset_row.content_sha256=stored.content_sha256
    AND grant_row.purpose='xms_playback_fetch'
    AND grant_row.asset_id=p_asset_id
    AND grant_row.playback_action_id=p_playback_action_id
    AND grant_row.secret_digest_sha256=stored.secret_digest_sha256
    AND grant_row.secret_format_version='v1'
    AND grant_row.hmac_key_version=stored.hmac_key_version
    AND grant_row.issued_at=stored.grant_issued_at
    AND grant_row.expires_at=stored.grant_expires_at
    AND grant_row.site_id=p_site_id
    AND grant_row.deployment_epoch=p_deployment_epoch
    AND grant_row.revoked_at IS NULL
    AND authorization_time<grant_row.expires_at
    AND authorization_time<stored.retention_until_snapshot;
  IF authority_valid THEN
    authority_valid:=action_row.provider_id=session_authority.provider_id
      AND action_row.profile_id=session_authority.profile_id
      AND ((asset_row.media_kind='audio'
          AND session_authority.session_media_kind IN ('audio','audio_video'))
        OR (asset_row.media_kind='video'
          AND session_authority.session_media_kind IN ('video','audio_video'))
        OR (asset_row.media_kind='audio_video'
          AND session_authority.session_media_kind='audio_video'))
      AND authority.detected_mime=stored.detected_mime
      AND authority.byte_size=stored.byte_size
      AND authority.content_sha256=stored.content_sha256
      AND authorization_time<authority.retention_until;
  END IF;
  IF p_final_fence_hash<>media.protected_object_final_fence_hash_v1(stored) THEN
    authority_valid:=false;
  END IF;
  IF NOT authority_valid THEN
    PERFORM pg_catalog.set_config('app.media_object_gateway_writer','on',true);
    UPDATE media.protected_object_fetches
       SET state='failed',version=version+1,
           terminal_request_hash=p_request_hash,terminal_by=context_actor,
           terminal_request_id=context_request,terminal_at=p_claimed_at,
           canonical_error='delivery_authority_denied',updated_at=p_claimed_at
     WHERE deployment_id=context_deployment AND tenant_id=p_tenant_id
       AND operation_id=p_operation_id;
    PERFORM pg_catalog.set_config('app.media_object_gateway_writer','',true);
    RETURN QUERY SELECT 'denied'::text,p_claim_hash,NULL::jsonb;
    RETURN;
  END IF;
  PERFORM pg_catalog.set_config('app.media_object_gateway_writer','on',true);
  UPDATE media.protected_object_fetches
     SET state='streaming',version=version+1,
         stream_fence_hash=p_final_fence_hash,body_attempt_id=p_owner_id,
         stream_request_hash=p_request_hash,stream_started_by=context_actor,
         stream_request_id=context_request,stream_started_at=p_claimed_at,
         updated_at=p_claimed_at
   WHERE deployment_id=context_deployment AND tenant_id=p_tenant_id
     AND operation_id=p_operation_id;
  PERFORM pg_catalog.set_config('app.media_object_gateway_writer','',true);
  RETURN QUERY SELECT 'claimed'::text,p_claim_hash,NULL::jsonb;
END
$function$;

CREATE FUNCTION media.complete_protected_object_fetch_v1(
  p_tenant_id uuid,p_site_id text,p_deployment_epoch bigint,
  p_operation_id uuid,p_access_id uuid,p_grant_id uuid,p_asset_id uuid,
  p_playback_action_id uuid,p_session_id uuid,
  p_source_session_action_id uuid,p_request_hash bytea,p_owner_id uuid,
  p_claim_hash bytea,p_final_fence_hash bytea,p_outcome text,
  p_reconciliation_required boolean,p_canonical_error text,
  p_media_kind text,p_detected_mime text,p_byte_size bigint,
  p_content_sha256 bytea,p_completed_at timestamptz
) RETURNS TABLE(decision text,result_document jsonb)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path='' SET TimeZone='UTC'
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  context_actor uuid:=private.current_actor_id();
  context_request uuid:=private.current_request_id();
  stored media.protected_object_fetches%ROWTYPE;
  next_state text;
BEGIN
  IF media.runtime_caller_allowed_v1(
       ARRAY['svc_media_object_gateway']
     ) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='protected object completion caller denied';
  END IF;
  IF context_deployment IS NULL
     OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
     OR context_actor IS NULL OR context_request IS NULL
     OR p_site_id!~'^[a-z][a-z0-9-]{2,62}$' OR p_deployment_epoch<1
     OR p_operation_id IS NULL OR p_access_id IS NULL OR p_grant_id IS NULL
     OR p_asset_id IS NULL OR p_playback_action_id IS NULL
     OR p_session_id IS NULL OR p_source_session_action_id IS NULL
     OR p_owner_id IS NULL OR media.valid_sha256(p_claim_hash) IS NOT TRUE
     OR media.valid_sha256(p_final_fence_hash) IS NOT TRUE
     OR media.valid_sha256(p_request_hash) IS NOT TRUE
     OR p_request_hash<>media.object_gateway_request_hash_v1(
       context_deployment,p_tenant_id,context_actor,context_request,p_site_id,
       p_deployment_epoch,p_operation_id,p_access_id,p_grant_id,p_asset_id,
       p_playback_action_id,p_session_id,p_source_session_action_id
     ) OR NOT pg_catalog.isfinite(p_completed_at)
     OR NOT (
       (p_outcome='succeeded' AND NOT p_reconciliation_required
         AND p_canonical_error='' AND p_media_kind IS NOT NULL
         AND p_detected_mime IS NOT NULL AND p_byte_size>=1
         AND media.valid_sha256(p_content_sha256))
       OR (p_outcome='unknown' AND p_reconciliation_required
         AND p_canonical_error='media_object_delivery_unknown'
         AND p_media_kind='' AND p_detected_mime='' AND p_byte_size=0
         AND p_content_sha256=pg_catalog.decode(pg_catalog.repeat('00',32),'hex'))
     ) THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid protected object completion';
  END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
    context_deployment::text||':'||p_tenant_id::text
      ||':operation:'||p_operation_id::text,
    491889588020710001::bigint
  ));
  SELECT candidate.* INTO stored
    FROM media.protected_object_fetches AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.operation_id=p_operation_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P0002',
      MESSAGE='protected object fetch not found';
  END IF;
  IF stored.access_id<>p_access_id OR stored.grant_id<>p_grant_id
     OR stored.asset_id<>p_asset_id
     OR stored.playback_action_id<>p_playback_action_id
     OR stored.session_id<>p_session_id
     OR stored.source_session_action_id<>p_source_session_action_id
     OR stored.site_id<>p_site_id
     OR stored.deployment_epoch<>p_deployment_epoch
     OR stored.request_hash<>p_request_hash
     OR stored.prepared_by<>context_actor
     OR stored.prepare_request_id<>context_request
     OR stored.owner_id IS DISTINCT FROM p_owner_id
     OR stored.claim_hash IS DISTINCT FROM p_claim_hash
     OR stored.stream_fence_hash IS DISTINCT FROM p_final_fence_hash
     OR stored.body_attempt_id IS DISTINCT FROM p_owner_id THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='protected object completion fence mismatch';
  END IF;
  IF stored.state IN ('served','unknown') THEN
    IF stored.terminal_request_hash=p_request_hash
       AND stored.terminal_by=context_actor
       AND stored.terminal_request_id=context_request
       AND stored.terminal_at=p_completed_at
       AND ((stored.state='served' AND p_outcome='succeeded'
         AND NOT p_reconciliation_required AND p_canonical_error=''
         AND p_media_kind=stored.media_kind
         AND p_detected_mime=stored.detected_mime
         AND p_byte_size=stored.byte_size
         AND p_content_sha256=stored.content_sha256)
       OR (stored.state='unknown' AND p_outcome='unknown'
         AND p_reconciliation_required
         AND p_canonical_error='media_object_delivery_unknown'
         AND p_media_kind='' AND p_detected_mime='' AND p_byte_size=0
         AND p_content_sha256=
           pg_catalog.decode(pg_catalog.repeat('00',32),'hex'))) THEN
      RETURN QUERY SELECT 'replay'::text,
        media.protected_object_result_document_v1(stored);
      RETURN;
    END IF;
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='protected object terminal completion conflict';
  END IF;
  IF stored.state<>'streaming' THEN
    RAISE EXCEPTION USING ERRCODE='40001',
      MESSAGE='protected object completion state conflict';
  END IF;
  IF media.xms_valid_write_time(p_completed_at) IS NOT TRUE
     OR p_completed_at<stored.stream_started_at THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid protected object completion time';
  END IF;
  IF p_outcome='succeeded' AND (
    p_media_kind<>stored.media_kind OR p_detected_mime<>stored.detected_mime
    OR p_byte_size<>stored.byte_size
    OR p_content_sha256<>stored.content_sha256
  ) THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='protected object success metadata mismatch';
  END IF;
  next_state:=CASE WHEN p_outcome='succeeded' THEN 'served' ELSE 'unknown' END;
  PERFORM pg_catalog.set_config('app.media_object_gateway_writer','on',true);
  UPDATE media.protected_object_fetches
     SET state=next_state,version=version+1,
         terminal_request_hash=p_request_hash,terminal_by=context_actor,
         terminal_request_id=context_request,terminal_at=p_completed_at,
         reconciliation_required=p_reconciliation_required,
         canonical_error=CASE WHEN p_canonical_error='' THEN NULL
           ELSE p_canonical_error END,updated_at=p_completed_at
   WHERE deployment_id=context_deployment AND tenant_id=p_tenant_id
     AND operation_id=p_operation_id;
  PERFORM pg_catalog.set_config('app.media_object_gateway_writer','',true);
  SELECT candidate.* INTO STRICT stored
    FROM media.protected_object_fetches AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.operation_id=p_operation_id;
  RETURN QUERY SELECT 'applied'::text,
    media.protected_object_result_document_v1(stored);
END
$function$;

RESET ROLE;

REVOKE REFERENCES ON TABLE platform.tenants FROM owner_media;
REVOKE REFERENCES ON TABLE objectstore.objects,objectstore.scan_results
FROM owner_media;

-- SMS downloads retain their control-api redemption path. XMS redemption is
-- reachable only through the object gateway's atomic Prepare RPC.
REVOKE EXECUTE ON FUNCTION media.redeem_media_asset_grant_v1(
  uuid,text,bigint,uuid,uuid,bytea,text,integer,bytea,timestamptz
) FROM svc_media_gateway,svc_media_object_gateway;

REVOKE ALL ON FUNCTION
  media.object_gateway_timestamp_v1(timestamptz),
  media.object_gateway_canonical_hash_v1(text[]),
  media.object_gateway_request_hash_v1(
    uuid,uuid,uuid,uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid
  ),
  media.protected_object_binding_document_v1(media.protected_object_fetches),
  media.protected_object_access_document_v1(media.protected_object_fetches),
  media.protected_object_result_document_v1(media.protected_object_fetches),
  media.protected_object_claim_hash_v1(media.protected_object_fetches),
  media.protected_object_final_fence_hash_v1(media.protected_object_fetches),
  media.guard_protected_object_fetch_v1()
FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,
  svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,svc_archive,
  svc_audit_writer,svc_media_gateway,svc_media_object_gateway;

REVOKE ALL ON FUNCTION
  media.resolve_protected_object_fetch_v1(
    uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea
  ),
  media.prepare_protected_object_fetch_v1(
    uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea,
    smallint,integer,bytea,bytea,timestamptz
  ),
  media.release_prepared_object_fetch_v1(
    uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea,uuid,bytea,
    timestamptz
  ),
  media.fail_prepared_object_fetch_v1(
    uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea,uuid,bytea,
    text,timestamptz
  ),
  media.claim_protected_object_fetch_v1(
    uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea,uuid,bytea,
    bytea,timestamptz
  ),
  media.complete_protected_object_fetch_v1(
    uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea,uuid,bytea,
    bytea,text,boolean,text,text,text,bigint,bytea,timestamptz
  )
FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,
  svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,svc_archive,
  svc_audit_writer,svc_media_gateway,svc_media_object_gateway;

GRANT USAGE ON SCHEMA media TO svc_media_object_gateway;
GRANT EXECUTE ON FUNCTION
  media.resolve_protected_object_fetch_v1(
    uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea
  ),
  media.prepare_protected_object_fetch_v1(
    uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea,
    smallint,integer,bytea,bytea,timestamptz
  ),
  media.release_prepared_object_fetch_v1(
    uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea,uuid,bytea,
    timestamptz
  ),
  media.fail_prepared_object_fetch_v1(
    uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea,uuid,bytea,
    text,timestamptz
  ),
  media.claim_protected_object_fetch_v1(
    uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea,uuid,bytea,
    bytea,timestamptz
  ),
  media.complete_protected_object_fetch_v1(
    uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea,uuid,bytea,
    bytea,text,boolean,text,text,text,bigint,bytea,timestamptz
  )
TO svc_media_object_gateway;

COMMENT ON TABLE media.protected_object_fetches IS
'RPC-only protected media-object delivery journal. It contains safe identifiers, digests and reviewed metadata; never a bearer, locator, credential, key material, body or raw media byte.';
COMMENT ON FUNCTION media.prepare_protected_object_fetch_v1(
  uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea,
  smallint,integer,bytea,bytea,timestamptz
) IS
'Atomically rechecks XMS authority, redeems one access, snapshots binding/material and acquires one exclusive pre-body owner.';
COMMENT ON FUNCTION media.release_prepared_object_fetch_v1(
  uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea,uuid,bytea,
  timestamptz
) IS
'Exact current-owner pre-body release to bounded retryable state; it never grants body authority.';
COMMENT ON FUNCTION media.claim_protected_object_fetch_v1(
  uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea,uuid,bytea,
  bytea,timestamptz
) IS
'Final DB authority recheck and single-body CAS. Only decision claimed authorizes one response body.';

DO $postflight$
DECLARE
  role_name text;
  privilege_name text;
  function_signature text;
  runtime_roles text[]:=ARRAY[
    'anon','authenticated','service_role','svc_control_api','svc_ingest',
    'svc_compliance','svc_billing','svc_routing','svc_scheduler','svc_dlr',
    'svc_archive','svc_audit_writer','svc_media_gateway',
    'svc_media_object_gateway'
  ]::text[];
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles
     WHERE rolname='svc_media_object_gateway' AND NOT rolcanlogin
       AND NOT rolinherit AND NOT rolsuper AND NOT rolcreatedb
       AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls
  ) OR NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_class AS relation
    JOIN pg_catalog.pg_roles AS owner_role ON owner_role.oid=relation.relowner
     WHERE relation.oid='media.protected_object_fetches'::pg_catalog.regclass
       AND relation.relkind='r' AND relation.relrowsecurity
       AND relation.relforcerowsecurity AND owner_role.rolname='owner_media'
  ) OR (
    SELECT pg_catalog.count(*) FROM pg_catalog.pg_policies AS policy
     WHERE policy.schemaname='media'
       AND policy.tablename='protected_object_fetches'
       AND policy.cmd='ALL' AND policy.roles=ARRAY['owner_media']::name[]
       AND policy.qual LIKE '%context_matches%'
       AND policy.with_check LIKE '%context_matches%'
  )<>1 OR (
    SELECT pg_catalog.count(*) FROM pg_catalog.pg_policies AS policy
     WHERE policy.schemaname='media'
       AND policy.tablename='protected_object_fetches'
  )<>1 THEN
    RAISE EXCEPTION '071 object-gateway role or FORCE-RLS contract failed';
  END IF;

  FOREACH role_name IN ARRAY runtime_roles LOOP
    FOREACH privilege_name IN ARRAY ARRAY[
      'SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
    ] LOOP
      IF pg_catalog.has_table_privilege(
        role_name,'media.protected_object_fetches',privilege_name
      ) THEN
        RAISE EXCEPTION '071 direct protected fetch % leaked to %',
          privilege_name,role_name;
      END IF;
    END LOOP;
  END LOOP;

  IF EXISTS (
    SELECT 1 FROM information_schema.columns AS column_row
     WHERE column_row.table_schema='media'
       AND column_row.table_name='protected_object_fetches'
       AND (column_row.column_name~
         '(^raw|bearer|url|uri|path|object_key|locator|credential|password|body_bytes|body_payload|media_bytes)'
         OR (column_row.column_name LIKE '%secret%'
           AND column_row.column_name<>'secret_digest_sha256')
         OR (column_row.column_name~'(^|_)key($|_)'
           AND column_row.column_name<>'hmac_key_version'))
  ) THEN
    RAISE EXCEPTION '071 forbidden sensitive protected-fetch column detected';
  END IF;

  IF pg_catalog.has_function_privilege(
       'svc_media_gateway',
       'media.redeem_media_asset_grant_v1(uuid,text,bigint,uuid,uuid,bytea,text,integer,bytea,timestamp with time zone)',
       'EXECUTE'
     ) OR pg_catalog.has_function_privilege(
       'svc_media_object_gateway',
       'media.redeem_media_asset_grant_v1(uuid,text,bigint,uuid,uuid,bytea,text,integer,bytea,timestamp with time zone)',
       'EXECUTE'
     ) OR NOT pg_catalog.has_function_privilege(
       'svc_control_api',
       'media.redeem_media_asset_grant_v1(uuid,text,bigint,uuid,uuid,bytea,text,integer,bytea,timestamp with time zone)',
       'EXECUTE'
     ) THEN
    RAISE EXCEPTION '071 legacy redemption ACL is not SMS-only';
  END IF;

  FOREACH function_signature IN ARRAY ARRAY[
    'media.resolve_protected_object_fetch_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea)',
    'media.prepare_protected_object_fetch_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea,smallint,integer,bytea,bytea,timestamp with time zone)',
    'media.release_prepared_object_fetch_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea,uuid,bytea,timestamp with time zone)',
    'media.fail_prepared_object_fetch_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,timestamp with time zone)',
    'media.claim_protected_object_fetch_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea,uuid,bytea,bytea,timestamp with time zone)',
    'media.complete_protected_object_fetch_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea,uuid,bytea,bytea,text,boolean,text,text,text,bigint,bytea,timestamp with time zone)'
  ] LOOP
    IF NOT pg_catalog.has_function_privilege(
      'svc_media_object_gateway',function_signature,'EXECUTE'
    ) OR EXISTS (
      SELECT 1 FROM pg_catalog.unnest(runtime_roles) AS denied(role_name)
       WHERE denied.role_name<>'svc_media_object_gateway'
         AND pg_catalog.has_function_privilege(
           denied.role_name,function_signature,'EXECUTE'
         )
    ) THEN
      RAISE EXCEPTION '071 protected fetch RPC ACL widened: %',
        function_signature;
    END IF;
  END LOOP;

  IF pg_catalog.strpos(pg_catalog.pg_get_functiondef(
       'media.claim_protected_object_fetch_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea,uuid,bytea,bytea,timestamp with time zone)'::pg_catalog.regprocedure
     ),'''claimed''')=0
     OR pg_catalog.strpos(pg_catalog.pg_get_functiondef(
       'media.claim_protected_object_fetch_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea,uuid,bytea,bytea,timestamp with time zone)'::pg_catalog.regprocedure
     ),'media_object_authority_v1')=0
     OR pg_catalog.strpos(pg_catalog.pg_get_functiondef(
       'media.resolve_protected_object_fetch_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea)'::pg_catalog.regprocedure
     ),'''in_flight_unknown''')=0
     OR pg_catalog.strpos(pg_catalog.pg_get_functiondef(
       'media.release_prepared_object_fetch_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bytea,uuid,bytea,timestamp with time zone)'::pg_catalog.regprocedure
     ),'''retryable''')=0 THEN
    RAISE EXCEPTION '071 single-body crash/retry contract missing';
  END IF;
END
$postflight$;

COMMIT;
