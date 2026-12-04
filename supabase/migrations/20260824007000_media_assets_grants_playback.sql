BEGIN;

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '180s';

DO $preflight$
BEGIN
  IF pg_catalog.to_regclass('supabase_migrations.sms_project_migrations') IS NULL
     OR pg_catalog.to_regrole('owner_media') IS NULL
     OR pg_catalog.to_regrole('owner_messaging') IS NULL
     OR pg_catalog.to_regrole('owner_objectstore') IS NULL
     OR pg_catalog.to_regrole('svc_media_gateway') IS NULL
     OR pg_catalog.to_regrole('svc_control_api') IS NULL
     OR pg_catalog.to_regrole('svc_archive') IS NULL
     OR pg_catalog.to_regrole('app_workflow_definer') IS NULL
     OR pg_catalog.to_regclass('objectstore.objects') IS NULL
     OR pg_catalog.to_regclass('objectstore.scan_results') IS NULL
     OR pg_catalog.to_regclass('objectstore.scan_jobs') IS NULL
     OR pg_catalog.to_regclass('media.session_actions') IS NULL
     OR pg_catalog.to_regclass('media.sessions') IS NULL
     OR pg_catalog.to_regclass('media.session_lifecycle') IS NULL
     OR pg_catalog.to_regclass('media.identity_registry') IS NULL
     OR pg_catalog.to_regclass('messaging.outbox') IS NULL
     OR pg_catalog.to_regclass('media.assets') IS NOT NULL
     OR pg_catalog.to_regclass('media.asset_grants') IS NOT NULL
     OR pg_catalog.to_regclass('media.asset_accesses') IS NOT NULL
     OR pg_catalog.to_regclass('media.playback_actions') IS NOT NULL
     OR pg_catalog.to_regclass('media.playback_operations') IS NOT NULL
     OR pg_catalog.to_regclass('media.playback_events') IS NOT NULL
     OR pg_catalog.to_regclass('media.playback_grant_key_versions') IS NOT NULL
     OR pg_catalog.to_regclass('messaging.dead_letters') IS NULL
     OR pg_catalog.to_regprocedure(
          'messaging.store_media_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)'
        ) IS NULL
     OR pg_catalog.to_regprocedure(
          'messaging.store_media_playback_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)'
        ) IS NOT NULL
     OR pg_catalog.to_regprocedure(
          'messaging.store_media_playback_orchestration_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)'
        ) IS NOT NULL
     OR pg_catalog.to_regprocedure(
          'messaging.valid_media_playback_dead_letter_redaction_v1(bytea)'
        ) IS NOT NULL
     OR pg_catalog.to_regprocedure(
          'media.lookup_playback_orchestration_authority_v1(uuid,uuid)'
        ) IS NOT NULL
     OR NOT EXISTS (
       SELECT 1
         FROM pg_catalog.pg_class AS relation
         JOIN pg_catalog.pg_roles AS owner_role
           ON owner_role.oid=relation.relowner
        WHERE relation.oid='messaging.dead_letters'::pg_catalog.regclass
          AND relation.relkind IN ('r','p')
          AND relation.relrowsecurity
          AND relation.relforcerowsecurity
          AND owner_role.rolname='owner_messaging'
     )
     OR NOT EXISTS (
       SELECT 1
         FROM pg_catalog.pg_policies AS policy
        WHERE policy.schemaname='messaging'
          AND policy.tablename='dead_letters'
          AND policy.policyname='dead_letters_owner_deployment'
          AND policy.roles=ARRAY['owner_messaging']::name[]
     )
     OR pg_catalog.to_regprocedure(
          'media.register_media_asset_v1(uuid,text,bigint,uuid,uuid,uuid,text,uuid,timestamp with time zone)'
        ) IS NOT NULL THEN
    RAISE EXCEPTION '070 requires an exact, unused migration 069 predecessor';
  END IF;

  IF (SELECT pg_catalog.max(version)
        FROM supabase_migrations.sms_project_migrations)
       IS DISTINCT FROM '20260824006900'
     OR NOT EXISTS (
       SELECT 1
         FROM supabase_migrations.sms_project_migrations
        WHERE version = '20260824006900'
          AND migration_name =
                '20260824006900_media_cdr_finality_handoff.sql'
          AND checksum =
                '3019e9522b7353c85fa94da755cefcc7793662038f6f4dff1f361c5b11cdfffb'
     ) THEN
    RAISE EXCEPTION '070 requires exact migration 069 predecessor';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles
     WHERE rolname = session_user AND (rolsuper OR rolbypassrls)
  ) THEN
    RAISE EXCEPTION '070 catalog changes require elevated migration session_user';
  END IF;
END
$preflight$;

DO $preflight_drift$
DECLARE
  aggregate_values text[];
  topic_values text[];
  identity_values text[];
BEGIN
  SELECT pg_catalog.array_agg(capture[1] ORDER BY capture[1])
    INTO aggregate_values
    FROM pg_catalog.pg_constraint AS constraint_row
    CROSS JOIN LATERAL pg_catalog.regexp_matches(
      pg_catalog.pg_get_constraintdef(constraint_row.oid),
      '''([^'']+)''', 'g'
    ) AS capture
   WHERE constraint_row.conrelid='messaging.outbox'::pg_catalog.regclass
     AND constraint_row.conname='outbox_aggregate'
     AND constraint_row.contype='c' AND constraint_row.convalidated;

  SELECT pg_catalog.array_agg(capture[1] ORDER BY capture[1])
    INTO topic_values
    FROM pg_catalog.pg_constraint AS constraint_row
    CROSS JOIN LATERAL pg_catalog.regexp_matches(
      pg_catalog.pg_get_constraintdef(constraint_row.oid),
      '''([^'']+)''', 'g'
    ) AS capture
   WHERE constraint_row.conrelid='messaging.outbox'::pg_catalog.regclass
     AND constraint_row.conname='outbox_topic'
     AND constraint_row.contype='c' AND constraint_row.convalidated;

  SELECT pg_catalog.array_agg(capture[1] ORDER BY capture[1])
    INTO identity_values
    FROM pg_catalog.pg_constraint AS constraint_row
    CROSS JOIN LATERAL pg_catalog.regexp_matches(
      pg_catalog.pg_get_constraintdef(constraint_row.oid),
      '''([^'']+)''', 'g'
    ) AS capture
   WHERE constraint_row.conrelid='media.identity_registry'::pg_catalog.regclass
     AND constraint_row.conname='media_identity_kind'
     AND constraint_row.contype='c' AND constraint_row.convalidated;

  IF aggregate_values IS DISTINCT FROM ARRAY[
       'attempt','campaign','delivery','evidence','export','inbound',
       'media_action','media_cdr','message','provider_ingest','webhook'
     ]::text[]
     OR topic_values IS DISTINCT FROM ARRAY[
       'audit.events.v1','audit.evidence.archived.v1',
       'campaigns.run.requested.v1','consents.changed.v1',
       'deliveries.received.v1','exports.completed.v1',
       'inbound.received.v1','media.action_completed.v1',
       'media.action_requested.v1','media.cdr_received.v1',
       'messages.accepted.v1','messages.cleared.v1',
       'messages.dispatch.v1','messages.funded.v1',
       'messages.priority.otp.v1','messages.quoted.v1',
       'provider.ingest.quarantined.v1','webhooks.pending.v1'
     ]::text[]
     OR identity_values IS DISTINCT FROM ARRAY[
       'action_event','cdr_event','cdr_event_record','cdr_record',
       'delivery_intent','media_attempt','media_session',
       'reconciliation_item','result_event','semantic_quarantine',
       'session_action','trigger_receipt'
     ]::text[]
     OR NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_constraint
        WHERE conrelid='messaging.outbox'::pg_catalog.regclass
          AND conname='outbox_media_cdr_shape' AND contype='c'
          AND convalidated
          AND pg_catalog.pg_get_constraintdef(oid)
                LIKE '%media.cdr_received.v1%'
     ) THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='070 outbox or media identity predecessor drift';
  END IF;
END
$preflight_drift$;

DO $objectstore_preflight$
DECLARE bucket_values text[];
BEGIN
  SELECT pg_catalog.array_agg(capture[1] ORDER BY capture[1])
    INTO bucket_values
    FROM pg_catalog.pg_constraint AS constraint_row
    CROSS JOIN LATERAL pg_catalog.regexp_matches(
      pg_catalog.pg_get_constraintdef(constraint_row.oid),
      '''([^'']+)''','g'
    ) AS capture
   WHERE constraint_row.conrelid='objectstore.objects'::pg_catalog.regclass
     AND constraint_row.conname='objects_bucket_allowlist'
     AND constraint_row.contype='c' AND constraint_row.convalidated;
  IF bucket_values IS DISTINCT FROM ARRAY[
       'audit-evidence','branding','exports','imports-quarantine',
       'kep-evidence','tenant-documents'
     ]::text[]
     OR NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_constraint
        WHERE conrelid='objectstore.objects'::pg_catalog.regclass
          AND conname='objects_tenant_id_uidx' AND contype='u'
          AND convalidated
          AND pg_catalog.pg_get_constraintdef(oid)='UNIQUE (tenant_id, id)'
     )
     OR NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_constraint
        WHERE conrelid='objectstore.scan_results'::pg_catalog.regclass
          AND conname='scan_results_tenant_id_uidx' AND contype='u'
          AND convalidated
          AND pg_catalog.pg_get_constraintdef(oid)='UNIQUE (tenant_id, id)'
     )
     OR EXISTS (
       SELECT 1 FROM pg_catalog.pg_constraint
        WHERE conname IN (
          'objects_deployment_tenant_id_uidx',
          'scan_results_deployment_tenant_id_uidx'
        )
     ) THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='070 object bucket predecessor drift';
  END IF;
END
$objectstore_preflight$;

-- 063-era paths used both registry->outbox and outbox->registry. Never wait
-- while holding just one rollout lock; a failed subtransaction releases both.
DO $rollout_locks$
DECLARE
  attempt integer:=0;
BEGIN
  LOOP
    attempt:=attempt+1;
    BEGIN
      LOCK TABLE messaging.outbox IN ACCESS EXCLUSIVE MODE NOWAIT;
      LOCK TABLE media.identity_registry
        IN SHARE ROW EXCLUSIVE MODE NOWAIT;
      LOCK TABLE objectstore.objects IN ACCESS EXCLUSIVE MODE NOWAIT;
      LOCK TABLE objectstore.scan_jobs IN ACCESS EXCLUSIVE MODE NOWAIT;
      LOCK TABLE objectstore.scan_results IN ACCESS EXCLUSIVE MODE NOWAIT;
      EXIT;
    EXCEPTION WHEN lock_not_available THEN
      IF attempt>=80 THEN
        RAISE EXCEPTION USING ERRCODE='55P03',
          MESSAGE='070 could not quiesce outbox, identity, object or scan writers';
      END IF;
      PERFORM pg_catalog.pg_sleep(0.05);
    END;
  END LOOP;
END
$rollout_locks$;

SET LOCAL ROLE owner_messaging;

ALTER TABLE messaging.outbox
  DROP CONSTRAINT outbox_aggregate,
  DROP CONSTRAINT outbox_topic,
  DROP CONSTRAINT outbox_dispatch_epoch_shape,
  ADD CONSTRAINT outbox_aggregate CHECK (aggregate_type IN (
    'message','attempt','delivery','inbound','webhook','export','evidence',
    'campaign','provider_ingest','media_action','media_cdr','media_asset',
    'media_asset_grant','media_asset_access','media_playback'
  )),
  ADD CONSTRAINT outbox_topic CHECK (topic IN (
    'messages.accepted.v1','messages.cleared.v1','messages.quoted.v1',
    'messages.funded.v1','messages.dispatch.v1','messages.priority.otp.v1',
    'deliveries.received.v1','inbound.received.v1','consents.changed.v1',
    'audit.events.v1','webhooks.pending.v1','exports.completed.v1',
    'audit.evidence.archived.v1','campaigns.run.requested.v1',
    'provider.ingest.quarantined.v1','media.action_requested.v1',
    'media.action_completed.v1','media.cdr_received.v1',
    'media.asset_registered.v1','media.asset_retired.v1',
    'media.asset_grant_issued.v1','media.asset_grant_revoked.v1',
    'media.asset_accessed.v1','media.playback_requested.v1',
    'media.playback_operation_requested.v1',
    'media.playback_operation_completed.v1',
    'media.playback_event_received.v1'
  )),
  ADD CONSTRAINT outbox_dispatch_epoch_shape CHECK (
    (topic IN (
      'messages.dispatch.v1','messages.priority.otp.v1',
      'campaigns.run.requested.v1','media.action_requested.v1',
      'media.action_completed.v1','media.cdr_received.v1',
      'media.asset_registered.v1','media.asset_retired.v1',
      'media.asset_grant_issued.v1','media.asset_grant_revoked.v1',
      'media.asset_accessed.v1','media.playback_requested.v1',
      'media.playback_operation_requested.v1',
      'media.playback_operation_completed.v1',
      'media.playback_event_received.v1'
    ) AND deployment_epoch IS NOT NULL AND deployment_epoch>=1)
    OR
    (topic NOT IN (
      'messages.dispatch.v1','messages.priority.otp.v1',
      'campaigns.run.requested.v1','media.action_requested.v1',
      'media.action_completed.v1','media.cdr_received.v1',
      'media.asset_registered.v1','media.asset_retired.v1',
      'media.asset_grant_issued.v1','media.asset_grant_revoked.v1',
      'media.asset_accessed.v1','media.playback_requested.v1',
      'media.playback_operation_requested.v1',
      'media.playback_operation_completed.v1',
      'media.playback_event_received.v1'
    ) AND deployment_epoch IS NULL)
  ),
  ADD CONSTRAINT outbox_media_asset_shape CHECK (
    (aggregate_type='media_asset'
      AND topic IN ('media.asset_registered.v1','media.asset_retired.v1')
      AND deployment_epoch IS NOT NULL AND deployment_epoch>=1)
    OR (aggregate_type<>'media_asset'
      AND topic NOT IN ('media.asset_registered.v1','media.asset_retired.v1'))
  ),
  ADD CONSTRAINT outbox_media_asset_grant_shape CHECK (
    (aggregate_type='media_asset_grant'
      AND topic IN (
        'media.asset_grant_issued.v1','media.asset_grant_revoked.v1'
      ) AND deployment_epoch IS NOT NULL AND deployment_epoch>=1)
    OR (aggregate_type<>'media_asset_grant'
      AND topic NOT IN (
        'media.asset_grant_issued.v1','media.asset_grant_revoked.v1'
      ))
  ),
  ADD CONSTRAINT outbox_media_asset_access_shape CHECK (
    (aggregate_type='media_asset_access'
      AND topic='media.asset_accessed.v1'
      AND deployment_epoch IS NOT NULL AND deployment_epoch>=1)
    OR (aggregate_type<>'media_asset_access'
      AND topic<>'media.asset_accessed.v1')
  ),
  ADD CONSTRAINT outbox_media_playback_shape CHECK (
    (aggregate_type='media_playback' AND topic IN (
       'media.playback_requested.v1',
       'media.playback_operation_requested.v1',
       'media.playback_operation_completed.v1',
       'media.playback_event_received.v1'
     ) AND deployment_epoch IS NOT NULL AND deployment_epoch>=1)
    OR (aggregate_type<>'media_playback' AND topic NOT IN (
       'media.playback_requested.v1',
       'media.playback_operation_requested.v1',
       'media.playback_operation_completed.v1',
       'media.playback_event_received.v1'
    ))
  );

CREATE POLICY outbox_media_assets_playback_owner_context
ON messaging.outbox FOR ALL TO owner_media
USING (
  messaging.context_matches(deployment_id,tenant_id)
  AND aggregate_type IN (
    'media_asset','media_asset_grant','media_asset_access','media_playback'
  )
)
WITH CHECK (
  messaging.context_matches(deployment_id,tenant_id)
  AND aggregate_type IN (
    'media_asset','media_asset_grant','media_asset_access','media_playback'
  )
);

CREATE FUNCTION messaging.valid_media_playback_dead_letter_redaction_v1(
  p_redaction bytea
) RETURNS boolean
LANGUAGE plpgsql
IMMUTABLE
STRICT
SECURITY DEFINER
SET search_path=''
AS $function$
DECLARE
  raw_text text;
  value jsonb;
BEGIN
  IF pg_catalog.octet_length(p_redaction) NOT BETWEEN 128 AND 256 THEN
    RETURN false;
  END IF;
  raw_text:=pg_catalog.convert_from(p_redaction,'UTF8');
  IF raw_text !~
    '^\{"schema_version":1,"redaction":"sha256_only","original_event_bytes":[1-9][0-9]{0,6},"original_event_sha256":"[0-9a-f]{64}"\}$' THEN
    RETURN false;
  END IF;
  value:=raw_text::jsonb;
  RETURN pg_catalog.jsonb_typeof(value)='object'
    AND (SELECT pg_catalog.array_agg(key ORDER BY key)=ARRAY[
      'original_event_bytes','original_event_sha256','redaction','schema_version'
    ]::text[] FROM pg_catalog.jsonb_object_keys(value) AS keys(key))
    AND pg_catalog.jsonb_typeof(value->'schema_version')='number'
    AND (value->>'schema_version')::integer=1
    AND pg_catalog.jsonb_typeof(value->'redaction')='string'
    AND value->>'redaction'='sha256_only'
    AND pg_catalog.jsonb_typeof(value->'original_event_bytes')='number'
    AND (value->>'original_event_bytes')::bigint BETWEEN 2 AND 1048576
    AND pg_catalog.jsonb_typeof(value->'original_event_sha256')='string'
    AND value->>'original_event_sha256'~'^[0-9a-f]{64}$';
EXCEPTION WHEN OTHERS THEN
  RETURN false;
END
$function$;

REVOKE ALL ON FUNCTION
  messaging.valid_media_playback_dead_letter_redaction_v1(bytea)
FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,
  svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,svc_archive,
  svc_audit_writer,svc_media_gateway;

COMMENT ON FUNCTION
  messaging.valid_media_playback_dead_letter_redaction_v1(bytea)
IS
'Internal exact canonical validator for playback DLQ SHA-256/size summaries; raw broker events and capability fragments are rejected';


CREATE FUNCTION messaging.store_media_playback_dead_letter_v1(
  p_tenant_id uuid,
  p_dead_letter_id uuid,
  p_consumer text,
  p_event_id uuid,
  p_event_type text,
  p_schema_version integer,
  p_failure_class text,
  p_original_event bytea,
  p_failed_at timestamptz
) RETURNS text
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path=''
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  context_tenant uuid:=private.current_tenant_id();
  context_actor uuid:=private.current_actor_id();
  context_request uuid:=private.current_request_id();
  stored messaging.dead_letters%ROWTYPE;
BEGIN
  IF context_deployment IS NULL OR context_tenant IS NULL
     OR context_actor IS NULL OR context_request IS NULL
     OR p_tenant_id IS NULL
     OR context_tenant IS DISTINCT FROM p_tenant_id
     OR NOT pg_catalog.pg_has_role(
       session_user,'svc_media_gateway','USAGE'
     ) THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='invalid media playback dead-letter context';
  END IF;

  IF p_dead_letter_id IS NULL OR p_event_id IS NULL
     OR p_tenant_id=p_dead_letter_id
     OR p_tenant_id=p_event_id
     OR p_dead_letter_id=p_event_id
     OR p_consumer IS DISTINCT FROM 'media-gateway.playback.v1'
     OR p_event_type IS DISTINCT FROM 'media.playback_operation_requested'
     OR p_schema_version IS NULL
     OR p_schema_version NOT BETWEEN 1 AND 32767
     OR p_failure_class IS NULL
     OR p_failure_class NOT IN ('UNKNOWN_SCHEMA_MAJOR','INVALID_V1')
     OR p_original_event IS NULL
     OR messaging.valid_media_playback_dead_letter_redaction_v1(p_original_event) IS NOT TRUE
     OR p_failed_at IS NULL
     OR NOT pg_catalog.isfinite(p_failed_at)
     OR p_failed_at<pg_catalog.statement_timestamp()-interval '5 minutes'
     OR p_failed_at>pg_catalog.statement_timestamp()+interval '30 seconds' THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid media playback dead-letter input';
  END IF;

  -- Reuse the 064 identity lock domains so action and playback consumers
  -- cannot reserve the same deployment-global dead-letter UUID concurrently.
  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended(
      context_deployment::text||':'||p_dead_letter_id::text,
      491889588020640001::bigint
    )
  );
  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended(
      context_deployment::text||':'||context_tenant::text
        ||':'||p_dead_letter_id::text,
      491889588020640002::bigint
    )
  );

  SELECT candidate.* INTO stored
    FROM messaging.dead_letters AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.id=p_dead_letter_id
   FOR UPDATE;

  IF FOUND THEN
    IF stored.tenant_id IS DISTINCT FROM p_tenant_id
       OR stored.consumer IS DISTINCT FROM p_consumer
       OR stored.event_id IS DISTINCT FROM p_event_id
       OR stored.event_type IS DISTINCT FROM p_event_type
       OR stored.schema_version IS DISTINCT FROM p_schema_version
       OR stored.failure_class IS DISTINCT FROM p_failure_class
       OR stored.original_event IS DISTINCT FROM p_original_event
       OR stored.attempt_count IS DISTINCT FROM 1
       OR stored.stack_fingerprint IS NOT NULL
       OR stored.replayed_at IS NOT NULL
       OR stored.first_failed_at IS DISTINCT FROM stored.last_failed_at THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='media playback dead-letter identity conflict';
    END IF;
    RETURN 'replay';
  END IF;

  INSERT INTO messaging.dead_letters(
    deployment_id,tenant_id,id,consumer,event_id,event_type,
    schema_version,failure_class,attempt_count,stack_fingerprint,
    original_event,first_failed_at,last_failed_at,replayed_at
  ) VALUES(
    context_deployment,p_tenant_id,p_dead_letter_id,p_consumer,p_event_id,
    p_event_type,p_schema_version,p_failure_class,1,NULL,p_original_event,
    p_failed_at,p_failed_at,NULL
  );

  RETURN 'new';
END
$function$;

REVOKE ALL ON FUNCTION messaging.store_media_playback_dead_letter_v1(
  uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz
) FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,
  svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,svc_archive,
  svc_audit_writer,svc_media_gateway;
GRANT EXECUTE ON FUNCTION messaging.store_media_playback_dead_letter_v1(
  uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz
) TO svc_media_gateway;

COMMENT ON FUNCTION messaging.store_media_playback_dead_letter_v1(
  uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz
) IS
'Bounded insert-once playback operation broker DLQ writer; exact replays never mutate failure timestamps or attempt state';

CREATE FUNCTION messaging.store_media_playback_orchestration_dead_letter_v1(
  p_tenant_id uuid,
  p_dead_letter_id uuid,
  p_consumer text,
  p_event_id uuid,
  p_event_type text,
  p_schema_version integer,
  p_failure_class text,
  p_original_event bytea,
  p_failed_at timestamptz
) RETURNS text
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path=''
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  context_tenant uuid:=private.current_tenant_id();
  context_actor uuid:=private.current_actor_id();
  context_request uuid:=private.current_request_id();
  stored messaging.dead_letters%ROWTYPE;
BEGIN
  IF context_deployment IS NULL OR context_tenant IS NULL
     OR context_actor IS NULL OR context_request IS NULL
     OR p_tenant_id IS NULL
     OR context_tenant IS DISTINCT FROM p_tenant_id
     OR NOT pg_catalog.pg_has_role(
       session_user,'svc_media_gateway','USAGE'
     ) THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='invalid media playback orchestration dead-letter context';
  END IF;

  IF p_dead_letter_id IS NULL OR p_event_id IS NULL
     OR p_tenant_id=p_dead_letter_id
     OR p_tenant_id=p_event_id
     OR p_dead_letter_id=p_event_id
     OR p_consumer IS DISTINCT FROM
          'media-gateway.playback-orchestration.v1'
     OR p_event_type IS DISTINCT FROM 'media.playback_requested'
     OR p_schema_version IS NULL
     OR p_schema_version NOT BETWEEN 1 AND 32767
     OR p_failure_class IS NULL
     OR p_failure_class NOT IN ('UNKNOWN_SCHEMA_MAJOR','INVALID_V1')
     OR p_original_event IS NULL
     OR messaging.valid_media_playback_dead_letter_redaction_v1(p_original_event) IS NOT TRUE
     OR p_failed_at IS NULL
     OR NOT pg_catalog.isfinite(p_failed_at)
     OR p_failed_at<pg_catalog.statement_timestamp()-interval '5 minutes'
     OR p_failed_at>pg_catalog.statement_timestamp()+interval '30 seconds' THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid media playback orchestration dead-letter input';
  END IF;

  -- Share the 064 deployment-global and deployment/tenant identity locks
  -- with every media DLQ writer. A UUID cannot be raced into another tenant
  -- or consumer boundary.
  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended(
      context_deployment::text||':'||p_dead_letter_id::text,
      491889588020640001::bigint
    )
  );
  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended(
      context_deployment::text||':'||context_tenant::text
        ||':'||p_dead_letter_id::text,
      491889588020640002::bigint
    )
  );

  SELECT candidate.* INTO stored
    FROM messaging.dead_letters AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.id=p_dead_letter_id
   FOR UPDATE;

  IF FOUND THEN
    IF stored.tenant_id IS DISTINCT FROM p_tenant_id
       OR stored.consumer IS DISTINCT FROM p_consumer
       OR stored.event_id IS DISTINCT FROM p_event_id
       OR stored.event_type IS DISTINCT FROM p_event_type
       OR stored.schema_version IS DISTINCT FROM p_schema_version
       OR stored.failure_class IS DISTINCT FROM p_failure_class
       OR stored.original_event IS DISTINCT FROM p_original_event
       OR stored.attempt_count IS DISTINCT FROM 1
       OR stored.stack_fingerprint IS NOT NULL
       OR stored.replayed_at IS NOT NULL
       OR stored.first_failed_at IS DISTINCT FROM stored.last_failed_at THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='media playback orchestration dead-letter identity conflict';
    END IF;
    RETURN 'replay';
  END IF;

  INSERT INTO messaging.dead_letters(
    deployment_id,tenant_id,id,consumer,event_id,event_type,
    schema_version,failure_class,attempt_count,stack_fingerprint,
    original_event,first_failed_at,last_failed_at,replayed_at
  ) VALUES(
    context_deployment,p_tenant_id,p_dead_letter_id,p_consumer,p_event_id,
    p_event_type,p_schema_version,p_failure_class,1,NULL,p_original_event,
    p_failed_at,p_failed_at,NULL
  );

  RETURN 'new';
END
$function$;

REVOKE ALL ON FUNCTION
  messaging.store_media_playback_orchestration_dead_letter_v1(
    uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz
  )
FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,
  svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,svc_archive,
  svc_audit_writer,svc_media_gateway;
GRANT EXECUTE ON FUNCTION
  messaging.store_media_playback_orchestration_dead_letter_v1(
    uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz
  )
TO svc_media_gateway;

COMMENT ON FUNCTION
  messaging.store_media_playback_orchestration_dead_letter_v1(
    uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz
  ) IS
'Bounded insert-once media.playback_requested orchestration broker DLQ writer for the exact media-gateway.playback-orchestration.v1 consumer; exact replays never mutate failure timestamps or attempt state';

RESET ROLE;
SET LOCAL ROLE owner_media;

ALTER TABLE media.identity_registry
  DROP CONSTRAINT media_identity_kind,
  ADD CONSTRAINT media_identity_kind CHECK (identity_kind IN (
    'trigger_receipt','delivery_intent','session_action','media_session',
    'media_attempt','action_event','result_event','semantic_quarantine',
    'reconciliation_item','cdr_event','cdr_record','cdr_event_record',
    'media_asset','asset_grant','asset_access','playback_action',
    'playback_operation','playback_event'
  ));

RESET ROLE;
GRANT USAGE ON SCHEMA media TO owner_objectstore;
GRANT EXECUTE ON FUNCTION media.valid_sha256(bytea) TO owner_objectstore;

-- Media upload wrappers keep the generic upload RPC MIME allowlist unchanged.
-- No raw object key, URL, storage credential, or upload authorization is
-- returned. Actual upload authorization remains an external adapter boundary.
SET LOCAL ROLE owner_objectstore;

ALTER TABLE objectstore.objects
  DROP CONSTRAINT objects_bucket_allowlist,
  ADD CONSTRAINT objects_bucket_allowlist CHECK(bucket IN (
    'tenant-documents','imports-quarantine','exports','kep-evidence',
    'audit-evidence','branding','media-assets'
  )),
  ADD CONSTRAINT objects_deployment_tenant_id_uidx
    UNIQUE(deployment_id,tenant_id,id);
ALTER TABLE objectstore.scan_results
  ADD CONSTRAINT scan_results_deployment_tenant_id_uidx
    UNIQUE(deployment_id,tenant_id,id);

CREATE POLICY scan_results_owner_media_authority
ON objectstore.scan_results FOR SELECT TO owner_objectstore
USING (
  deployment_id=private.current_deployment_id()
  AND tenant_id=private.current_tenant_id()
);

CREATE FUNCTION objectstore.create_media_upload_v1(
  p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
  p_object_id uuid,p_declared_mime text,p_byte_size bigint,
  p_content_sha256 bytea
) RETURNS TABLE(
  object_id uuid,state text,scan_status text,declared_mime text,
  byte_size bigint,content_sha256 bytea
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=''
AS $function$
DECLARE
  caller_role text:=COALESCE(pg_catalog.current_setting('role',true),'none');
BEGIN
  IF (caller_role<>'none' AND caller_role<>'svc_control_api')
     OR (caller_role='none' AND (
       session_user IN ('postgres','supabase_admin','service_role')
       OR NOT pg_catalog.pg_has_role(session_user,'svc_control_api','USAGE')
       OR EXISTS (
         SELECT 1 FROM pg_catalog.pg_roles AS forbidden
          WHERE (forbidden.rolname LIKE 'owner\_%' ESCAPE '\'
             OR forbidden.rolname IN (
               'app_migrator','app_authz_definer','app_audit_definer',
               'app_workflow_definer'
             ))
            AND pg_catalog.pg_has_role(session_user,forbidden.oid,'MEMBER')
       )
     )) THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='unauthorized media upload caller';
  END IF;
  IF p_deployment_id IS NULL OR p_tenant_id IS NULL OR p_actor_id IS NULL
     OR p_request_id IS NULL OR p_object_id IS NULL
     OR p_deployment_id IS DISTINCT FROM private.current_deployment_id()
     OR p_tenant_id IS DISTINCT FROM private.current_tenant_id()
     OR p_actor_id IS DISTINCT FROM private.current_actor_id()
     OR p_request_id IS DISTINCT FROM private.current_request_id()
     OR p_declared_mime NOT IN (
       'audio/wav','audio/mpeg','audio/mp4','audio/ogg',
       'video/mp4','video/webm'
     )
     OR p_byte_size NOT BETWEEN 1 AND (CASE
       WHEN p_declared_mime LIKE 'audio/%' THEN 104857600
       ELSE 1073741824 END)
     OR media.valid_sha256(p_content_sha256) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid media upload metadata';
  END IF;
  RETURN QUERY
  INSERT INTO objectstore.objects AS object(
    id,deployment_id,tenant_id,bucket,category,declared_mime,
    byte_size,content_sha256,created_by
  ) VALUES (
    p_object_id,p_deployment_id,p_tenant_id,'media-assets','media_asset',
    p_declared_mime,p_byte_size,p_content_sha256,p_actor_id
  ) RETURNING object.id,object.state,object.scan_status,
    object.declared_mime,object.byte_size,object.content_sha256;
END
$function$;

CREATE FUNCTION objectstore.complete_media_upload_v1(
  p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
  p_object_id uuid,p_detected_mime text,p_byte_size bigint,
  p_content_sha256 bytea
) RETURNS TABLE(
  object_id uuid,state text,scan_status text,detected_mime text,
  byte_size bigint,content_sha256 bytea
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=''
AS $function$
DECLARE
  caller_role text:=COALESCE(pg_catalog.current_setting('role',true),'none');
  stored objectstore.objects%ROWTYPE;
BEGIN
  IF (caller_role<>'none' AND caller_role<>'svc_control_api')
     OR (caller_role='none' AND (
       session_user IN ('postgres','supabase_admin','service_role')
       OR NOT pg_catalog.pg_has_role(session_user,'svc_control_api','USAGE')
       OR EXISTS (
         SELECT 1 FROM pg_catalog.pg_roles AS forbidden
          WHERE (forbidden.rolname LIKE 'owner\_%' ESCAPE '\'
             OR forbidden.rolname IN (
               'app_migrator','app_authz_definer','app_audit_definer',
               'app_workflow_definer'
             ))
            AND pg_catalog.pg_has_role(session_user,forbidden.oid,'MEMBER')
       )
     )) THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='unauthorized media upload completion caller';
  END IF;
  IF p_deployment_id IS NULL OR p_tenant_id IS NULL OR p_actor_id IS NULL
     OR p_request_id IS NULL OR p_object_id IS NULL
     OR p_deployment_id IS DISTINCT FROM private.current_deployment_id()
     OR p_tenant_id IS DISTINCT FROM private.current_tenant_id()
     OR p_actor_id IS DISTINCT FROM private.current_actor_id()
     OR p_request_id IS DISTINCT FROM private.current_request_id()
     OR p_detected_mime NOT IN (
       'audio/wav','audio/mpeg','audio/mp4','audio/ogg',
       'video/mp4','video/webm'
     )
     OR p_byte_size NOT BETWEEN 1 AND (CASE
       WHEN p_detected_mime LIKE 'audio/%' THEN 104857600
       ELSE 1073741824 END)
     OR media.valid_sha256(p_content_sha256) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid media upload completion';
  END IF;
  SELECT object.* INTO stored FROM objectstore.objects AS object
   WHERE object.deployment_id=p_deployment_id
     AND object.tenant_id=p_tenant_id AND object.id=p_object_id
   FOR UPDATE;
  IF NOT FOUND OR stored.bucket<>'media-assets'
     OR stored.category<>'media_asset'
     OR stored.state<>'upload_pending' OR stored.scan_status<>'pending'
     OR stored.declared_mime IS DISTINCT FROM p_detected_mime
     OR stored.byte_size IS DISTINCT FROM p_byte_size
     OR stored.content_sha256 IS DISTINCT FROM p_content_sha256 THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='media upload metadata mismatch';
  END IF;
  UPDATE objectstore.objects
     SET detected_mime=p_detected_mime,state='quarantined'
   WHERE deployment_id=p_deployment_id AND tenant_id=p_tenant_id
     AND id=p_object_id;
  INSERT INTO objectstore.scan_jobs(deployment_id,tenant_id,object_id)
  VALUES(p_deployment_id,p_tenant_id,p_object_id)
  ON CONFLICT ON CONSTRAINT scan_jobs_pkey DO NOTHING;
  RETURN QUERY SELECT object.id,object.state,object.scan_status,
    object.detected_mime,object.byte_size,object.content_sha256
  FROM objectstore.objects AS object
  WHERE object.deployment_id=p_deployment_id
    AND object.tenant_id=p_tenant_id AND object.id=p_object_id;
END
$function$;

CREATE FUNCTION objectstore.media_object_authority_v1(
  p_tenant_id uuid,p_object_id uuid,p_scan_result_id uuid
) RETURNS TABLE(
  detected_mime text,byte_size bigint,content_sha256 bytea,
  retention_until timestamptz,legal_hold boolean,scanned_at timestamptz
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=''
AS $function$
DECLARE
  object_row objectstore.objects%ROWTYPE;
  scan_row objectstore.scan_results%ROWTYPE;
BEGIN
  IF private.current_deployment_id() IS NULL
     OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
     OR p_tenant_id IS NULL OR p_object_id IS NULL
     OR p_scan_result_id IS NULL THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='invalid media object authority context';
  END IF;
  SELECT candidate.* INTO object_row
    FROM objectstore.objects AS candidate
   WHERE candidate.deployment_id=private.current_deployment_id()
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_object_id
   FOR UPDATE;
  SELECT candidate.* INTO scan_row
    FROM objectstore.scan_results AS candidate
   WHERE candidate.deployment_id=private.current_deployment_id()
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_scan_result_id;
  IF object_row.id IS NULL OR scan_row.id IS NULL
     OR object_row.bucket<>'media-assets'
     OR object_row.category<>'media_asset'
     OR object_row.state<>'available' OR object_row.scan_status<>'clean'
     OR object_row.detected_mime NOT IN (
       'audio/wav','audio/mpeg','audio/mp4','audio/ogg',
       'video/mp4','video/webm'
     )
     OR object_row.byte_size IS NULL OR object_row.byte_size<1
     OR media.valid_sha256(object_row.content_sha256) IS NOT TRUE
     OR scan_row.object_id<>object_row.id OR scan_row.result<>'clean'
     OR NOT pg_catalog.isfinite(scan_row.scanned_at)
     OR EXISTS (
       SELECT 1 FROM objectstore.scan_results AS newer
        WHERE newer.deployment_id=scan_row.deployment_id
          AND newer.tenant_id=scan_row.tenant_id
          AND newer.object_id=scan_row.object_id
          AND (newer.scanned_at,newer.id)>(scan_row.scanned_at,scan_row.id)
     ) THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='media object lacks current clean authority';
  END IF;
  RETURN QUERY SELECT object_row.detected_mime,object_row.byte_size,
    object_row.content_sha256,object_row.retention_until,
    object_row.legal_hold,scan_row.scanned_at;
END
$function$;

RESET ROLE;
GRANT USAGE ON SCHEMA objectstore TO owner_media;
GRANT EXECUTE ON FUNCTION
  objectstore.media_object_authority_v1(uuid,uuid,uuid)
TO owner_media;
GRANT USAGE ON SCHEMA platform TO owner_media;
GRANT REFERENCES ON TABLE platform.deployments,platform.tenants TO owner_media;
GRANT REFERENCES ON TABLE objectstore.objects,objectstore.scan_results
TO owner_media;

SET LOCAL ROLE owner_media;

-- Deployment-wide, purpose-scoped key metadata. This table never contains
-- key bytes, wrapped keys or key locators. An active row selects only the
-- version that a pending operation may pin; retiring rows remain readable
-- until the database proves that no pending pin or live grant depends on it.
CREATE TABLE media.playback_grant_key_versions(
  deployment_id uuid NOT NULL,
  purpose text NOT NULL,
  hmac_key_version integer NOT NULL,
  state text NOT NULL,
  activated_at timestamptz NOT NULL,
  activated_by uuid NOT NULL,
  activation_request_id uuid NOT NULL,
  retiring_at timestamptz,
  retiring_by uuid,
  retiring_request_id uuid,
  retired_at timestamptz,
  retired_by uuid,
  retirement_request_id uuid,
  PRIMARY KEY(deployment_id,purpose,hmac_key_version),
  UNIQUE(deployment_id,activation_request_id),
  UNIQUE(deployment_id,retiring_request_id),
  UNIQUE(deployment_id,retirement_request_id),
  FOREIGN KEY(deployment_id) REFERENCES platform.deployments(id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  CONSTRAINT playback_grant_key_versions_identity CHECK(COALESCE(
    purpose='xms_playback_fetch'
    AND hmac_key_version BETWEEN 1 AND 2147483647
    AND pg_catalog.isfinite(activated_at),false)),
  CONSTRAINT playback_grant_key_versions_state CHECK(COALESCE(
    (state='active' AND retiring_at IS NULL AND retiring_by IS NULL
      AND retiring_request_id IS NULL AND retired_at IS NULL
      AND retired_by IS NULL AND retirement_request_id IS NULL)
    OR (state='retiring' AND retiring_at IS NOT NULL
      AND pg_catalog.isfinite(retiring_at) AND retiring_at>=activated_at
      AND retiring_by IS NOT NULL AND retiring_request_id IS NOT NULL
      AND retired_at IS NULL AND retired_by IS NULL
      AND retirement_request_id IS NULL)
    OR (state='retired' AND retiring_at IS NOT NULL
      AND pg_catalog.isfinite(retiring_at) AND retiring_at>=activated_at
      AND retiring_by IS NOT NULL AND retiring_request_id IS NOT NULL
      AND retired_at IS NOT NULL AND pg_catalog.isfinite(retired_at)
      AND retired_at>=retiring_at AND retired_by IS NOT NULL
      AND retirement_request_id IS NOT NULL),false))
);

CREATE UNIQUE INDEX playback_grant_key_versions_one_active_idx
  ON media.playback_grant_key_versions(deployment_id,purpose)
  WHERE state='active';

CREATE TABLE media.assets(
  deployment_id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  object_id uuid NOT NULL,
  clean_scan_result_id uuid NOT NULL,
  media_kind text NOT NULL,
  detected_mime text NOT NULL,
  byte_size bigint NOT NULL,
  content_sha256 bytea NOT NULL,
  policy_snapshot_id uuid NOT NULL,
  registered_by uuid NOT NULL,
  registration_request_id uuid NOT NULL,
  origin_site_id text NOT NULL,
  origin_deployment_epoch bigint NOT NULL,
  retention_until_snapshot timestamptz,
  legal_hold_snapshot boolean NOT NULL,
  state text NOT NULL,
  registered_at timestamptz NOT NULL,
  retired_at timestamptz,
  retired_by uuid,
  retirement_request_id uuid,
  retirement_event_id uuid,
  retirement_request_hash bytea,
  retirement_reason_code text,
  registration_outbox_payload_sha256 bytea NOT NULL,
  retirement_outbox_payload_sha256 bytea,
  PRIMARY KEY(deployment_id,id),
  UNIQUE(deployment_id,tenant_id,id),
  UNIQUE(deployment_id,tenant_id,object_id),
  FOREIGN KEY(deployment_id,tenant_id)
    REFERENCES platform.tenants(deployment_id,id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY(deployment_id,tenant_id,object_id)
    REFERENCES objectstore.objects(deployment_id,tenant_id,id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY(deployment_id,tenant_id,clean_scan_result_id)
    REFERENCES objectstore.scan_results(deployment_id,tenant_id,id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  CONSTRAINT media_assets_kind CHECK(COALESCE(
    (media_kind='audio' AND detected_mime IN (
      'audio/wav','audio/mpeg','audio/mp4','audio/ogg'
    )) OR (media_kind='video' AND detected_mime IN (
      'video/mp4','video/webm'
    )) OR (media_kind='audio_video' AND detected_mime='video/mp4'),false)),
  CONSTRAINT media_assets_safe_metadata CHECK(COALESCE(
    byte_size BETWEEN 1 AND CASE WHEN media_kind='audio'
      THEN 104857600 ELSE 1073741824 END
    AND media.valid_sha256(content_sha256)
    AND origin_site_id~'^[a-z][a-z0-9-]{2,62}$'
    AND origin_deployment_epoch>=1
    AND media.valid_sha256(registration_outbox_payload_sha256),false)),
  CONSTRAINT media_assets_state CHECK(COALESCE(
    (state='active' AND retired_at IS NULL AND retired_by IS NULL
      AND retirement_request_id IS NULL AND retirement_event_id IS NULL
      AND retirement_request_hash IS NULL
      AND retirement_reason_code IS NULL
      AND retirement_outbox_payload_sha256 IS NULL)
    OR (state='retired' AND retired_at IS NOT NULL AND retired_by IS NOT NULL
      AND retirement_request_id IS NOT NULL AND retirement_event_id IS NOT NULL
      AND media.valid_sha256(retirement_request_hash)
      AND retirement_reason_code~'^[a-z][a-z0-9_]{1,62}$'
      AND media.valid_sha256(retirement_outbox_payload_sha256)),false)),
  CONSTRAINT media_assets_time CHECK(COALESCE(
    pg_catalog.isfinite(registered_at)
    AND (retention_until_snapshot IS NULL
      OR (pg_catalog.isfinite(retention_until_snapshot)
        AND retention_until_snapshot>registered_at))
    AND (retired_at IS NULL OR (
      pg_catalog.isfinite(retired_at) AND retired_at>=registered_at
    )),false))
);

CREATE TABLE media.playback_actions(
  deployment_id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  source_session_action_id uuid NOT NULL,
  session_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  request_event_id uuid NOT NULL,
  idempotency_key text NOT NULL,
  request_hash bytea NOT NULL,
  action_document jsonb NOT NULL,
  provider_id text NOT NULL,
  profile_id text NOT NULL,
  media_kind text NOT NULL,
  policy_snapshot_id uuid NOT NULL,
  site_id text NOT NULL,
  deployment_epoch bigint NOT NULL,
  state text NOT NULL,
  version bigint NOT NULL,
  last_operation_id uuid,
  last_event_id uuid,
  reconciliation_required boolean NOT NULL,
  canonical_error text,
  request_outbox_payload_sha256 bytea NOT NULL,
  accepted_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY(deployment_id,id),
  UNIQUE(deployment_id,tenant_id,id),
  UNIQUE(deployment_id,tenant_id,id,asset_id),
  UNIQUE(deployment_id,tenant_id,idempotency_key),
  UNIQUE(deployment_id,tenant_id,request_event_id),
  FOREIGN KEY(deployment_id,tenant_id,session_id,source_session_action_id)
    REFERENCES media.sessions(deployment_id,tenant_id,id,source_action_id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY(deployment_id,tenant_id,asset_id)
    REFERENCES media.assets(deployment_id,tenant_id,id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  CONSTRAINT playback_actions_identity CHECK(COALESCE(
    media.valid_opaque_token(provider_id)
    AND media.valid_opaque_token(profile_id)
    AND media_kind IN ('audio','video','audio_video')
    AND site_id~'^[a-z][a-z0-9-]{2,62}$' AND deployment_epoch>=1
    AND idempotency_key~'^idem_[A-Za-z0-9_-]{15,123}$'
    AND pg_catalog.octet_length(idempotency_key) BETWEEN 20 AND 128
    AND media.valid_sha256(request_hash)
    AND media.valid_sha256(request_outbox_payload_sha256)
    AND version>=1,false)),
  CONSTRAINT playback_actions_state CHECK(COALESCE(
    state IN ('accepted','play_pending','play_executing','playing',
      'stop_pending','stop_executing','stopped','unknown','failed')
    AND ((state='unknown' AND reconciliation_required
      AND canonical_error='playback_outcome_unknown')
      OR (state='failed' AND NOT reconciliation_required
        AND canonical_error IN (
          'invalid_request','integration_timeout',
          'integration_temporarily_unavailable',
          'integration_permanently_rejected','media_state_conflict'
        ))
      OR (state NOT IN ('unknown','failed')
        AND NOT reconciliation_required AND canonical_error IS NULL)),false)),
  CONSTRAINT playback_actions_time CHECK(COALESCE(
    pg_catalog.isfinite(accepted_at) AND pg_catalog.isfinite(updated_at)
    AND updated_at>=accepted_at,false)),
  CONSTRAINT playback_actions_distinct_ids CHECK(
    id<>source_session_action_id AND id<>session_id AND id<>asset_id
    AND id<>request_event_id AND request_event_id<>asset_id
  )
);

CREATE TABLE media.asset_grants(
  deployment_id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  asset_id uuid NOT NULL,
  purpose text NOT NULL,
  playback_action_id uuid,
  secret_digest_sha256 bytea NOT NULL,
  secret_format_version text NOT NULL,
  hmac_key_version integer NOT NULL,
  idempotency_key text NOT NULL,
  request_hash bytea NOT NULL,
  issuer_actor_id uuid NOT NULL,
  issuer_request_id uuid NOT NULL,
  site_id text NOT NULL,
  deployment_epoch bigint NOT NULL,
  max_accesses smallint NOT NULL,
  expires_at timestamptz NOT NULL,
  retention_until_snapshot timestamptz NOT NULL,
  legal_hold_snapshot boolean NOT NULL,
  issued_at timestamptz NOT NULL,
  revoked_at timestamptz,
  revoked_by uuid,
  revocation_request_id uuid,
  revocation_event_id uuid,
  revocation_request_hash bytea,
  revocation_reason_code text,
  issued_outbox_payload_sha256 bytea NOT NULL,
  revoked_outbox_payload_sha256 bytea,
  PRIMARY KEY(deployment_id,id),
  UNIQUE(deployment_id,tenant_id,id),
  UNIQUE(deployment_id,tenant_id,id,asset_id,purpose),
  UNIQUE(deployment_id,tenant_id,id,asset_id,playback_action_id),
  UNIQUE(deployment_id,tenant_id,purpose,idempotency_key),
  UNIQUE(deployment_id,secret_digest_sha256),
  FOREIGN KEY(deployment_id,tenant_id,asset_id)
    REFERENCES media.assets(deployment_id,tenant_id,id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY(deployment_id,tenant_id,playback_action_id,asset_id)
    REFERENCES media.playback_actions(deployment_id,tenant_id,id,asset_id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  CONSTRAINT asset_grants_purpose CHECK(COALESCE(
    (purpose='sms_download' AND playback_action_id IS NULL)
    OR (purpose='xms_playback_fetch' AND playback_action_id IS NOT NULL),false)),
  CONSTRAINT asset_grants_identity CHECK(COALESCE(
    media.valid_sha256(secret_digest_sha256)
    AND secret_format_version='v1'
    AND hmac_key_version BETWEEN 1 AND 2147483647
    AND media.valid_sha256(request_hash)
    AND idempotency_key~'^idem_[A-Za-z0-9_-]{15,123}$'
    AND pg_catalog.octet_length(idempotency_key) BETWEEN 20 AND 128
    AND site_id~'^[a-z][a-z0-9-]{2,62}$' AND deployment_epoch>=1
    AND max_accesses=1 AND media.valid_sha256(issued_outbox_payload_sha256),
    false)),
  CONSTRAINT asset_grants_revocation CHECK(COALESCE(
    (revoked_at IS NULL AND revoked_by IS NULL
      AND revocation_request_id IS NULL AND revocation_event_id IS NULL
      AND revocation_request_hash IS NULL
      AND revocation_reason_code IS NULL
      AND revoked_outbox_payload_sha256 IS NULL)
    OR (revoked_at IS NOT NULL AND revoked_by IS NOT NULL
      AND revocation_request_id IS NOT NULL AND revocation_event_id IS NOT NULL
      AND media.valid_sha256(revocation_request_hash)
      AND revocation_reason_code~'^[a-z][a-z0-9_]{1,62}$'
      AND media.valid_sha256(revoked_outbox_payload_sha256)),false)),
  CONSTRAINT asset_grants_time CHECK(COALESCE(
    pg_catalog.isfinite(issued_at) AND pg_catalog.isfinite(expires_at)
    AND expires_at>=issued_at+interval '30 seconds'
    AND expires_at<=issued_at+interval '15 minutes'
    AND pg_catalog.isfinite(retention_until_snapshot)
    AND expires_at<=retention_until_snapshot
    AND (revoked_at IS NULL OR (
      pg_catalog.isfinite(revoked_at) AND revoked_at>=issued_at
    )),false))
);

CREATE TABLE media.asset_accesses(
  deployment_id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  grant_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  purpose text NOT NULL,
  request_hash bytea NOT NULL,
  request_id uuid NOT NULL,
  actor_id uuid NOT NULL,
  site_id text NOT NULL,
  deployment_epoch bigint NOT NULL,
  accessed_at timestamptz NOT NULL,
  outbox_payload_sha256 bytea NOT NULL,
  PRIMARY KEY(deployment_id,id),
  UNIQUE(deployment_id,tenant_id,id),
  UNIQUE(deployment_id,tenant_id,grant_id),
  FOREIGN KEY(deployment_id,tenant_id,grant_id,asset_id,purpose)
    REFERENCES media.asset_grants(
      deployment_id,tenant_id,id,asset_id,purpose
    ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  CONSTRAINT asset_accesses_shape CHECK(COALESCE(
    purpose IN ('sms_download','xms_playback_fetch')
    AND media.valid_sha256(request_hash)
    AND site_id~'^[a-z][a-z0-9-]{2,62}$' AND deployment_epoch>=1
    AND media.valid_sha256(outbox_payload_sha256)
    AND pg_catalog.isfinite(accessed_at),false))
);

CREATE TABLE media.playback_operations(
  deployment_id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  playback_action_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  grant_id uuid,
  request_event_id uuid NOT NULL,
  result_event_id uuid NOT NULL,
  operation_kind text NOT NULL,
  idempotency_key text NOT NULL,
  request_hash bytea NOT NULL,
  claim_hash bytea NOT NULL,
  request_document jsonb NOT NULL,
  site_id text NOT NULL,
  deployment_epoch bigint NOT NULL,
  action_fence_version bigint NOT NULL,
  pinned_hmac_key_version integer,
  state text NOT NULL,
  result_hash bytea,
  result_document jsonb,
  request_outbox_payload_sha256 bytea NOT NULL,
  result_outbox_payload_sha256 bytea,
  requested_at timestamptz NOT NULL,
  claimed_at timestamptz,
  completed_at timestamptz,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY(deployment_id,id),
  UNIQUE(deployment_id,tenant_id,id),
  UNIQUE(deployment_id,tenant_id,id,playback_action_id),
  UNIQUE(deployment_id,tenant_id,playback_action_id,idempotency_key),
  UNIQUE(deployment_id,tenant_id,request_event_id),
  UNIQUE(deployment_id,tenant_id,result_event_id),
  FOREIGN KEY(deployment_id,tenant_id,playback_action_id,asset_id)
    REFERENCES media.playback_actions(deployment_id,tenant_id,id,asset_id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY(deployment_id,tenant_id,grant_id,asset_id,playback_action_id)
    REFERENCES media.asset_grants(
      deployment_id,tenant_id,id,asset_id,playback_action_id
    ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  -- A new play request persists only the planned grant UUID in its exact
  -- request document. The database column remains NULL until the v2 claim
  -- issues and binds the one-use grant in the same transaction. Legacy
  -- pre-bound pending plays remain readable/claimable through v1.
  CONSTRAINT playback_operations_kind CHECK(COALESCE(
    operation_kind IN ('play','query','stop')
    AND ((operation_kind='play'
          AND (state='pending' OR grant_id IS NOT NULL
            -- A definitive session/asset conflict discovered by claim v2
            -- completes without issuing any fetch capability.
            OR (state='completed' AND grant_id IS NULL
              AND result_document->>'outcome'='failed'
              AND result_document->>'playback_state'='failed'
              AND result_document->>'canonical_error'=
                    'media_state_conflict'
              AND result_document->>'reconciliation_required'='false'
            )
          ))
      OR (operation_kind IN ('query','stop') AND grant_id IS NULL)),false)),
  CONSTRAINT playback_operations_identity CHECK(COALESCE(
    idempotency_key~'^idem_[A-Za-z0-9_-]{15,123}$'
    AND pg_catalog.octet_length(idempotency_key) BETWEEN 20 AND 128
    AND media.valid_sha256(request_hash) AND media.valid_sha256(claim_hash)
    AND site_id~'^[a-z][a-z0-9-]{2,62}$' AND deployment_epoch>=1
    AND action_fence_version>=1
    AND (pinned_hmac_key_version IS NULL
      OR pinned_hmac_key_version BETWEEN 1 AND 2147483647)
    AND (operation_kind='play' OR pinned_hmac_key_version IS NULL)
    AND (grant_id IS NULL OR pinned_hmac_key_version IS NOT NULL)
    AND media.valid_sha256(request_outbox_payload_sha256),false)),
  CONSTRAINT playback_operations_state CHECK(COALESCE(
    (state='pending' AND claimed_at IS NULL AND completed_at IS NULL
      AND result_hash IS NULL AND result_document IS NULL
      AND result_outbox_payload_sha256 IS NULL)
    OR (state IN ('executing','unknown') AND claimed_at IS NOT NULL
      AND completed_at IS NULL AND result_hash IS NULL
      AND result_document IS NULL
      AND result_outbox_payload_sha256 IS NULL)
    OR (state='completed' AND claimed_at IS NOT NULL
      AND completed_at IS NOT NULL AND media.valid_sha256(result_hash)
      AND result_document IS NOT NULL
      AND media.valid_sha256(result_outbox_payload_sha256)),false)),
  CONSTRAINT playback_operations_time CHECK(COALESCE(
    pg_catalog.isfinite(requested_at) AND pg_catalog.isfinite(updated_at)
    AND updated_at>=requested_at
    AND (claimed_at IS NULL OR (
      pg_catalog.isfinite(claimed_at) AND claimed_at>=requested_at
    )) AND (completed_at IS NULL OR (
      pg_catalog.isfinite(completed_at) AND completed_at>=claimed_at
    )),false)),
  CONSTRAINT playback_operations_distinct_ids CHECK(
    id<>playback_action_id AND id<>asset_id AND id<>request_event_id
    AND id<>result_event_id AND request_event_id<>result_event_id
  )
);

CREATE TABLE media.playback_events(
  deployment_id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  playback_action_id uuid NOT NULL,
  operation_id uuid,
  event_type text NOT NULL,
  source_event_digest_sha256 bytea NOT NULL,
  event_document jsonb NOT NULL,
  authentication_evidence_id uuid NOT NULL,
  evidence_id uuid NOT NULL,
  site_id text NOT NULL,
  deployment_epoch bigint NOT NULL,
  occurred_at timestamptz NOT NULL,
  applied_at timestamptz NOT NULL,
  outbox_payload_sha256 bytea NOT NULL,
  PRIMARY KEY(deployment_id,id),
  UNIQUE(deployment_id,tenant_id,id),
  UNIQUE(deployment_id,tenant_id,source_event_digest_sha256),
  FOREIGN KEY(deployment_id,tenant_id,playback_action_id)
    REFERENCES media.playback_actions(deployment_id,tenant_id,id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY(deployment_id,tenant_id,operation_id,playback_action_id)
    REFERENCES media.playback_operations(
      deployment_id,tenant_id,id,playback_action_id
    ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  CONSTRAINT playback_events_shape CHECK(COALESCE(
    event_type IN ('playback_started','playback_completed','playback_failed')
    AND media.valid_sha256(source_event_digest_sha256)
    AND authentication_evidence_id<>evidence_id
    AND site_id~'^[a-z][a-z0-9-]{2,62}$' AND deployment_epoch>=1
    AND pg_catalog.isfinite(occurred_at) AND pg_catalog.isfinite(applied_at)
    AND occurred_at<=applied_at
    AND media.valid_sha256(outbox_payload_sha256),false))
);

CREATE INDEX media_assets_state_idx
  ON media.assets(deployment_id,tenant_id,state,registered_at,id);
CREATE INDEX media_grants_expiry_idx
  ON media.asset_grants(deployment_id,tenant_id,expires_at,id)
  WHERE revoked_at IS NULL;
CREATE INDEX media_accesses_grant_idx
  ON media.asset_accesses(deployment_id,tenant_id,grant_id,accessed_at,id);
CREATE INDEX playback_actions_session_idx
  ON media.playback_actions(
    deployment_id,tenant_id,session_id,state,updated_at,id
  );
CREATE INDEX playback_operations_action_idx
  ON media.playback_operations(
    deployment_id,tenant_id,playback_action_id,requested_at,id
  );
CREATE UNIQUE INDEX playback_operations_one_nonterminal_action_idx
  ON media.playback_operations(deployment_id,tenant_id,playback_action_id)
  WHERE state IN ('pending','executing','unknown');
CREATE INDEX playback_events_action_idx
  ON media.playback_events(
    deployment_id,tenant_id,playback_action_id,occurred_at,id
  );

ALTER TABLE media.assets ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.assets FORCE ROW LEVEL SECURITY;
ALTER TABLE media.asset_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.asset_grants FORCE ROW LEVEL SECURITY;
ALTER TABLE media.asset_accesses ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.asset_accesses FORCE ROW LEVEL SECURITY;
ALTER TABLE media.playback_actions ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.playback_actions FORCE ROW LEVEL SECURITY;
ALTER TABLE media.playback_operations ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.playback_operations FORCE ROW LEVEL SECURITY;
ALTER TABLE media.playback_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.playback_events FORCE ROW LEVEL SECURITY;

CREATE POLICY media_assets_owner_context ON media.assets
FOR ALL TO owner_media USING(media.context_matches(deployment_id,tenant_id))
WITH CHECK(media.context_matches(deployment_id,tenant_id));
CREATE POLICY media_asset_grants_owner_context ON media.asset_grants
FOR ALL TO owner_media USING(media.context_matches(deployment_id,tenant_id))
WITH CHECK(media.context_matches(deployment_id,tenant_id));
ALTER TABLE media.playback_grant_key_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.playback_grant_key_versions FORCE ROW LEVEL SECURITY;
CREATE POLICY media_asset_accesses_owner_context ON media.asset_accesses
FOR ALL TO owner_media USING(media.context_matches(deployment_id,tenant_id))
WITH CHECK(media.context_matches(deployment_id,tenant_id));
CREATE POLICY playback_actions_owner_context ON media.playback_actions
FOR ALL TO owner_media USING(media.context_matches(deployment_id,tenant_id))
WITH CHECK(media.context_matches(deployment_id,tenant_id));
CREATE POLICY playback_operations_owner_context ON media.playback_operations
FOR ALL TO owner_media USING(media.context_matches(deployment_id,tenant_id))
WITH CHECK(media.context_matches(deployment_id,tenant_id));
CREATE POLICY playback_events_owner_context ON media.playback_events
FOR ALL TO owner_media USING(media.context_matches(deployment_id,tenant_id))
WITH CHECK(media.context_matches(deployment_id,tenant_id));

CREATE POLICY playback_grant_key_versions_owner_deployment
ON media.playback_grant_key_versions FOR ALL TO owner_media
USING(deployment_id=private.current_deployment_id())
WITH CHECK(deployment_id=private.current_deployment_id());

CREATE FUNCTION media.guard_asset_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=''
AS $function$
BEGIN
  IF TG_OP='DELETE' THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='media asset evidence is permanent';
  END IF;
  IF pg_catalog.current_setting('app.media_asset_writer',true)
       IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='direct media asset write is forbidden';
  END IF;
  IF TG_OP='UPDATE' AND (
    NEW.deployment_id IS DISTINCT FROM OLD.deployment_id
    OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
    OR NEW.id IS DISTINCT FROM OLD.id
    OR NEW.object_id IS DISTINCT FROM OLD.object_id
    OR NEW.clean_scan_result_id IS DISTINCT FROM OLD.clean_scan_result_id
    OR NEW.media_kind IS DISTINCT FROM OLD.media_kind
    OR NEW.detected_mime IS DISTINCT FROM OLD.detected_mime
    OR NEW.byte_size IS DISTINCT FROM OLD.byte_size
    OR NEW.content_sha256 IS DISTINCT FROM OLD.content_sha256
    OR NEW.policy_snapshot_id IS DISTINCT FROM OLD.policy_snapshot_id
    OR NEW.registered_by IS DISTINCT FROM OLD.registered_by
    OR NEW.registration_request_id IS DISTINCT FROM OLD.registration_request_id
    OR NEW.origin_site_id IS DISTINCT FROM OLD.origin_site_id
    OR NEW.origin_deployment_epoch IS DISTINCT FROM OLD.origin_deployment_epoch
    OR NEW.retention_until_snapshot IS DISTINCT FROM OLD.retention_until_snapshot
    OR NEW.legal_hold_snapshot IS DISTINCT FROM OLD.legal_hold_snapshot
    OR NEW.registered_at IS DISTINCT FROM OLD.registered_at
    OR NEW.registration_outbox_payload_sha256
         IS DISTINCT FROM OLD.registration_outbox_payload_sha256
    OR OLD.state<>'active' OR NEW.state<>'retired'
  ) THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='invalid media asset transition';
  END IF;
  RETURN NEW;
END
$function$;

CREATE FUNCTION media.guard_asset_grant_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=''
AS $function$
BEGIN
  IF TG_OP='DELETE' THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='media asset grant evidence is permanent';
  END IF;
  IF pg_catalog.current_setting('app.media_asset_writer',true)
       IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='direct media asset grant write is forbidden';
  END IF;
  IF TG_OP='UPDATE' AND (
    NEW.deployment_id IS DISTINCT FROM OLD.deployment_id
    OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
    OR NEW.id IS DISTINCT FROM OLD.id
    OR NEW.asset_id IS DISTINCT FROM OLD.asset_id
    OR NEW.purpose IS DISTINCT FROM OLD.purpose
    OR NEW.playback_action_id IS DISTINCT FROM OLD.playback_action_id
    OR NEW.secret_digest_sha256 IS DISTINCT FROM OLD.secret_digest_sha256
    OR NEW.secret_format_version IS DISTINCT FROM OLD.secret_format_version
    OR NEW.hmac_key_version IS DISTINCT FROM OLD.hmac_key_version
    OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key
    OR NEW.request_hash IS DISTINCT FROM OLD.request_hash
    OR NEW.issuer_actor_id IS DISTINCT FROM OLD.issuer_actor_id
    OR NEW.issuer_request_id IS DISTINCT FROM OLD.issuer_request_id
    OR NEW.site_id IS DISTINCT FROM OLD.site_id
    OR NEW.deployment_epoch IS DISTINCT FROM OLD.deployment_epoch
    OR NEW.max_accesses IS DISTINCT FROM OLD.max_accesses
    OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
    OR NEW.retention_until_snapshot IS DISTINCT FROM OLD.retention_until_snapshot
    OR NEW.legal_hold_snapshot IS DISTINCT FROM OLD.legal_hold_snapshot
    OR NEW.issued_at IS DISTINCT FROM OLD.issued_at
    OR NEW.issued_outbox_payload_sha256
         IS DISTINCT FROM OLD.issued_outbox_payload_sha256
    OR OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL
  ) THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='invalid media asset grant transition';
  END IF;
  RETURN NEW;
END
$function$;

CREATE FUNCTION media.guard_playback_projection_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=''
AS $function$
BEGIN
  IF TG_OP='DELETE' THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='media playback evidence is permanent';
  END IF;
  IF pg_catalog.current_setting('app.media_playback_writer',true)
       IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='direct media playback write is forbidden';
  END IF;
  -- Dynamic trigger records expose only the current table's columns, so the
  -- playback-operation-only pin fields must be referenced inside this branch.
  IF TG_TABLE_NAME='playback_operations' AND TG_OP='UPDATE' THEN
    IF NEW.pinned_hmac_key_version IS DISTINCT FROM
         OLD.pinned_hmac_key_version
       AND NOT (
         OLD.pinned_hmac_key_version IS NULL
         AND NEW.pinned_hmac_key_version BETWEEN 1 AND 2147483647
         AND OLD.operation_kind='play' AND NEW.operation_kind='play'
         AND OLD.state='pending' AND NEW.state='pending'
         AND OLD.grant_id IS NULL AND NEW.grant_id IS NULL
       ) THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='playback grant key pin is immutable';
    END IF;
  END IF;
  RETURN NEW;
END
$function$;

CREATE FUNCTION media.guard_playback_grant_key_registry_v1()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=''
AS $function$
BEGIN
  IF TG_OP='DELETE' THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='playback grant key registry history is permanent';
  END IF;
  IF pg_catalog.current_setting('app.media_key_registry_writer',true)
       IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='direct playback grant key registry write is forbidden';
  END IF;
  IF TG_OP='INSERT' AND NEW.state<>'active' THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback grant key must enter as active';
  END IF;
  IF TG_OP='UPDATE' AND (
    NEW.deployment_id IS DISTINCT FROM OLD.deployment_id
    OR NEW.purpose IS DISTINCT FROM OLD.purpose
    OR NEW.hmac_key_version IS DISTINCT FROM OLD.hmac_key_version
    OR NEW.activated_at IS DISTINCT FROM OLD.activated_at
    OR NEW.activated_by IS DISTINCT FROM OLD.activated_by
    OR NEW.activation_request_id IS DISTINCT FROM OLD.activation_request_id
    OR NOT ((OLD.state='active' AND NEW.state='retiring')
      OR (OLD.state='retiring' AND NEW.state='retired'))
    OR (OLD.state='retiring' AND (
      NEW.retiring_at IS DISTINCT FROM OLD.retiring_at
      OR NEW.retiring_by IS DISTINCT FROM OLD.retiring_by
      OR NEW.retiring_request_id IS DISTINCT FROM OLD.retiring_request_id
    ))
  ) THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='invalid playback grant key lifecycle transition';
  END IF;
  RETURN NEW;
END
$function$;

CREATE TRIGGER media_assets_guard
BEFORE INSERT OR UPDATE OR DELETE ON media.assets
FOR EACH ROW EXECUTE FUNCTION media.guard_asset_v1();
CREATE TRIGGER playback_grant_key_versions_guard
BEFORE INSERT OR UPDATE OR DELETE ON media.playback_grant_key_versions
FOR EACH ROW EXECUTE FUNCTION media.guard_playback_grant_key_registry_v1();
CREATE TRIGGER media_asset_grants_guard
BEFORE INSERT OR UPDATE OR DELETE ON media.asset_grants
FOR EACH ROW EXECUTE FUNCTION media.guard_asset_grant_v1();
CREATE TRIGGER media_asset_accesses_guard
BEFORE INSERT OR UPDATE OR DELETE ON media.asset_accesses
FOR EACH ROW EXECUTE FUNCTION media.guard_playback_projection_v1();
CREATE TRIGGER playback_actions_guard
BEFORE INSERT OR UPDATE OR DELETE ON media.playback_actions
FOR EACH ROW EXECUTE FUNCTION media.guard_playback_projection_v1();
CREATE TRIGGER playback_operations_guard
BEFORE INSERT OR UPDATE OR DELETE ON media.playback_operations
FOR EACH ROW EXECUTE FUNCTION media.guard_playback_projection_v1();
CREATE TRIGGER playback_events_guard
BEFORE INSERT OR UPDATE OR DELETE ON media.playback_events
FOR EACH ROW EXECUTE FUNCTION media.guard_playback_projection_v1();

CREATE FUNCTION media.runtime_caller_allowed_v1(allowed_roles text[])
RETURNS boolean LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=''
AS $function$

DECLARE
  caller_role text:=COALESCE(pg_catalog.current_setting('role',true),'none');
BEGIN
  IF allowed_roles IS NULL OR pg_catalog.cardinality(allowed_roles)=0 THEN
    RETURN false;
  END IF;
  IF caller_role<>'none' THEN
    RETURN caller_role=ANY(allowed_roles);
  END IF;
  IF session_user IN ('postgres','supabase_admin','service_role')
     OR EXISTS (
       SELECT 1 FROM pg_catalog.pg_roles AS forbidden
        WHERE (forbidden.rolname LIKE 'owner\_%' ESCAPE '\'
          OR forbidden.rolname IN (
            'app_migrator','app_authz_definer','app_audit_definer',
            'app_workflow_definer'
          ))
          AND pg_catalog.pg_has_role(session_user,forbidden.oid,'MEMBER')
     ) THEN
    RETURN false;
  END IF;
  RETURN EXISTS (
    SELECT 1 FROM pg_catalog.unnest(allowed_roles) AS allowed(role_name)
     WHERE pg_catalog.pg_has_role(session_user,allowed.role_name,'USAGE')
  );
END
$function$;

-- Retirement is deployment-wide while operation/grant RLS is tenant-scoped.
-- Reuse the reviewed workflow BYPASSRLS definer for one count-only helper;
-- it receives no write privilege and no runtime role may execute it.
RESET ROLE;
GRANT USAGE ON SCHEMA media,private TO app_workflow_definer;
GRANT EXECUTE ON FUNCTION private.current_deployment_id()
TO app_workflow_definer;
GRANT SELECT(
  deployment_id,operation_kind,state,pinned_hmac_key_version
) ON media.playback_operations TO app_workflow_definer;
GRANT SELECT(
  deployment_id,purpose,hmac_key_version,expires_at,revoked_at
) ON media.asset_grants TO app_workflow_definer;
GRANT CREATE ON SCHEMA media TO app_workflow_definer;

SET LOCAL ROLE app_workflow_definer;
CREATE FUNCTION media.playback_grant_key_dependencies_v1(
  p_deployment_id uuid,p_purpose text,p_hmac_key_version integer
) RETURNS TABLE(pending_pin_count bigint,live_grant_count bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path='' SET TimeZone='UTC'
AS $function$
BEGIN
  IF p_deployment_id IS NULL
     OR private.current_deployment_id() IS DISTINCT FROM p_deployment_id
     OR p_purpose IS DISTINCT FROM 'xms_playback_fetch'
     OR p_hmac_key_version NOT BETWEEN 1 AND 2147483647 THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='invalid playback grant key dependency scope';
  END IF;
  RETURN QUERY SELECT
    (SELECT pg_catalog.count(*)
       FROM media.playback_operations AS operation_row
      WHERE operation_row.deployment_id=p_deployment_id
        AND operation_row.operation_kind='play'
        AND operation_row.state='pending'
        AND operation_row.pinned_hmac_key_version=p_hmac_key_version),
    (SELECT pg_catalog.count(*)
       FROM media.asset_grants AS grant_row
      WHERE grant_row.deployment_id=p_deployment_id
        AND grant_row.purpose=p_purpose
        AND grant_row.hmac_key_version=p_hmac_key_version
        AND grant_row.revoked_at IS NULL
        AND grant_row.expires_at>
          pg_catalog.date_trunc('microseconds',pg_catalog.clock_timestamp()));
END
$function$;

RESET ROLE;
REVOKE CREATE ON SCHEMA media FROM app_workflow_definer;
REVOKE ALL ON FUNCTION media.playback_grant_key_dependencies_v1(
  uuid,text,integer
) FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,
  svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,svc_archive,
  svc_audit_writer,svc_media_gateway;
GRANT EXECUTE ON FUNCTION media.playback_grant_key_dependencies_v1(
  uuid,text,integer
) TO owner_media;

SET LOCAL ROLE owner_media;

-- Operational precondition: every media-gateway worker must load and verify
-- p_new_hmac_key_version before this flip. PostgreSQL proves selection and
-- durable dependencies; it deliberately does not pretend to attest KMS/ring
-- readiness outside the database.
-- Therefore 070 exposes this only to the NOLOGIN owner maintenance identity;
-- production rotation remains blocked until 071 supplies a dedicated key
-- management identity and durable exact-version readiness quorum.
CREATE FUNCTION media.rotate_playback_grant_key_v1(
  p_expected_active_version integer,p_new_hmac_key_version integer
) RETURNS TABLE(
  decision text,active_hmac_key_version integer,
  retiring_hmac_key_version integer
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path='' SET TimeZone='UTC'
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  context_actor uuid:=private.current_actor_id();
  context_request uuid:=private.current_request_id();
  active_row media.playback_grant_key_versions%ROWTYPE;
  replay_row media.playback_grant_key_versions%ROWTYPE;
  expected_row media.playback_grant_key_versions%ROWTYPE;
  changed_at timestamptz;
BEGIN
  IF context_deployment IS NULL OR private.current_tenant_id() IS NOT NULL
     OR context_actor IS NULL OR context_request IS NULL
     OR COALESCE(pg_catalog.current_setting('role',true),'none')<>'owner_media'
     OR p_new_hmac_key_version NOT BETWEEN 1 AND 2147483647
     OR (p_expected_active_version IS NOT NULL
       AND p_expected_active_version NOT BETWEEN 1 AND 2147483647) THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='invalid playback grant key rotation authority';
  END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
    context_deployment::text||':xms_playback_fetch:key-lifecycle',
    491889588020700013::bigint
  ));
  SELECT candidate.* INTO replay_row
    FROM media.playback_grant_key_versions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.purpose='xms_playback_fetch'
     AND candidate.hmac_key_version=p_new_hmac_key_version
     AND candidate.activation_request_id=context_request
   FOR UPDATE;
  IF FOUND THEN
    SELECT candidate.* INTO active_row
      FROM media.playback_grant_key_versions AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.purpose='xms_playback_fetch'
       AND candidate.state='active'
     FOR UPDATE;
    IF active_row.hmac_key_version IS DISTINCT FROM p_new_hmac_key_version
       OR replay_row.state<>'active' THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='stale playback grant key rotation replay';
    END IF;
    IF p_expected_active_version IS NOT NULL THEN
      SELECT candidate.* INTO expected_row
        FROM media.playback_grant_key_versions AS candidate
       WHERE candidate.deployment_id=context_deployment
         AND candidate.purpose='xms_playback_fetch'
         AND candidate.hmac_key_version=p_expected_active_version
         AND candidate.state='retiring'
         AND candidate.retiring_request_id=context_request
       FOR UPDATE;
      IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE='23514',
          MESSAGE='playback grant key rotation replay fence conflict';
      END IF;
    END IF;
    RETURN QUERY SELECT 'same_rotation_replay'::text,
      p_new_hmac_key_version,p_expected_active_version;
    RETURN;
  END IF;
  SELECT candidate.* INTO active_row
    FROM media.playback_grant_key_versions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.purpose='xms_playback_fetch'
     AND candidate.state='active'
   FOR UPDATE;
  changed_at:=pg_catalog.date_trunc(
    'microseconds',pg_catalog.clock_timestamp()
  );
  IF NOT FOUND THEN
    IF p_expected_active_version IS NOT NULL OR EXISTS (
      SELECT 1 FROM media.playback_grant_key_versions AS candidate
       WHERE candidate.deployment_id=context_deployment
         AND candidate.purpose='xms_playback_fetch'
    ) THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='playback grant key initial activation fence conflict';
    END IF;
    PERFORM pg_catalog.set_config('app.media_key_registry_writer','on',true);
    INSERT INTO media.playback_grant_key_versions(
      deployment_id,purpose,hmac_key_version,state,activated_at,
      activated_by,activation_request_id
    ) VALUES(
      context_deployment,'xms_playback_fetch',p_new_hmac_key_version,
      'active',changed_at,context_actor,context_request
    );
    PERFORM pg_catalog.set_config('app.media_key_registry_writer','',true);
    RETURN QUERY SELECT 'activated'::text,p_new_hmac_key_version,NULL::integer;
    RETURN;
  END IF;
  IF active_row.hmac_key_version IS DISTINCT FROM p_expected_active_version
     OR p_new_hmac_key_version=active_row.hmac_key_version
     OR EXISTS (
       SELECT 1 FROM media.playback_grant_key_versions AS candidate
        WHERE candidate.deployment_id=context_deployment
          AND candidate.purpose='xms_playback_fetch'
          AND candidate.hmac_key_version=p_new_hmac_key_version
     ) THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback grant key rotation fence conflict';
  END IF;
  PERFORM pg_catalog.set_config('app.media_key_registry_writer','on',true);
  UPDATE media.playback_grant_key_versions SET state='retiring',
    retiring_at=changed_at,retiring_by=context_actor,
    retiring_request_id=context_request
   WHERE deployment_id=context_deployment
     AND purpose='xms_playback_fetch'
     AND hmac_key_version=active_row.hmac_key_version AND state='active';
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback grant key rotation lost active fence';
  END IF;
  INSERT INTO media.playback_grant_key_versions(
    deployment_id,purpose,hmac_key_version,state,activated_at,
    activated_by,activation_request_id
  ) VALUES(
    context_deployment,'xms_playback_fetch',p_new_hmac_key_version,
    'active',changed_at,context_actor,context_request
  );
  PERFORM pg_catalog.set_config('app.media_key_registry_writer','',true);
  RETURN QUERY SELECT 'rotated'::text,p_new_hmac_key_version,
    active_row.hmac_key_version;
END
$function$;

CREATE FUNCTION media.retire_playback_grant_key_v1(
  p_hmac_key_version integer
) RETURNS TABLE(decision text,retired_hmac_key_version integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path='' SET TimeZone='UTC'
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  context_actor uuid:=private.current_actor_id();
  context_request uuid:=private.current_request_id();
  key_row media.playback_grant_key_versions%ROWTYPE;
  dependencies record;
  changed_at timestamptz;
BEGIN
  IF context_deployment IS NULL OR private.current_tenant_id() IS NOT NULL
     OR context_actor IS NULL OR context_request IS NULL
     OR COALESCE(pg_catalog.current_setting('role',true),'none')<>'owner_media'
     OR p_hmac_key_version NOT BETWEEN 1 AND 2147483647 THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='invalid playback grant key retirement authority';
  END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
    context_deployment::text||':xms_playback_fetch:key-lifecycle',
    491889588020700013::bigint
  ));
  SELECT candidate.* INTO key_row
    FROM media.playback_grant_key_versions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.purpose='xms_playback_fetch'
     AND candidate.hmac_key_version=p_hmac_key_version
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P0002',
      MESSAGE='playback grant key version not found';
  END IF;
  IF key_row.state='retired'
     AND key_row.retirement_request_id=context_request THEN
    RETURN QUERY SELECT 'same_retirement_replay'::text,p_hmac_key_version;
    RETURN;
  ELSIF key_row.state<>'retiring' THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback grant key is not retiring';
  END IF;
  SELECT * INTO STRICT dependencies
    FROM media.playback_grant_key_dependencies_v1(
      context_deployment,'xms_playback_fetch',p_hmac_key_version
    );
  IF dependencies.pending_pin_count<>0
     OR dependencies.live_grant_count<>0 THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='playback grant key still has durable dependencies';
  END IF;
  changed_at:=pg_catalog.date_trunc(
    'microseconds',pg_catalog.clock_timestamp()
  );
  PERFORM pg_catalog.set_config('app.media_key_registry_writer','on',true);
  UPDATE media.playback_grant_key_versions SET state='retired',
    retired_at=changed_at,retired_by=context_actor,
    retirement_request_id=context_request
   WHERE deployment_id=context_deployment
     AND purpose='xms_playback_fetch'
     AND hmac_key_version=p_hmac_key_version AND state='retiring';
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback grant key retirement lost lifecycle fence';
  END IF;
  PERFORM pg_catalog.set_config('app.media_key_registry_writer','',true);
  RETURN QUERY SELECT 'retired'::text,p_hmac_key_version;
END
$function$;

CREATE FUNCTION media.pin_playback_grant_key_version_v1(
  p_tenant_id uuid,p_site_id text,p_deployment_epoch bigint,
  p_operation_id uuid,p_playback_action_id uuid,p_asset_id uuid,
  p_request_event_id uuid,p_claim_hash bytea,p_planned_grant_id uuid
) RETURNS TABLE(decision text,pinned_hmac_key_version integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path='' SET TimeZone='UTC'
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  operation_row media.playback_operations%ROWTYPE;
  key_row media.playback_grant_key_versions%ROWTYPE;
BEGIN
  IF context_deployment IS NULL
     OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
     OR private.current_actor_id() IS NULL OR private.current_request_id() IS NULL
     OR media.runtime_caller_allowed_v1(ARRAY['svc_media_gateway']) IS NOT TRUE
     OR p_site_id!~'^[a-z][a-z0-9-]{2,62}$' OR p_deployment_epoch<1
     OR p_operation_id IS NULL OR p_playback_action_id IS NULL
     OR p_asset_id IS NULL OR p_request_event_id IS NULL
     OR p_planned_grant_id IS NULL
     OR media.valid_sha256(p_claim_hash) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='invalid playback grant key pin authority';
  END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
    context_deployment::text||':'||p_tenant_id::text
      ||':operation-id:'||p_operation_id::text,
    491889588020700003::bigint
  ));
  SELECT candidate.* INTO operation_row
    FROM media.playback_operations AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_operation_id
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P0002',
      MESSAGE='playback operation not found';
  END IF;
  IF operation_row.playback_action_id<>p_playback_action_id
     OR operation_row.asset_id<>p_asset_id
     OR operation_row.request_event_id<>p_request_event_id
     OR operation_row.claim_hash<>p_claim_hash
     OR operation_row.site_id<>p_site_id
     OR operation_row.deployment_epoch<>p_deployment_epoch
     OR operation_row.operation_kind<>'play'
     OR operation_row.request_document->>'operation_id'
          IS DISTINCT FROM p_operation_id::text
     OR operation_row.request_document->>'playback_action_id'
          IS DISTINCT FROM p_playback_action_id::text
     OR operation_row.request_document->>'asset_id'
          IS DISTINCT FROM p_asset_id::text
     OR operation_row.request_document->>'operation' IS DISTINCT FROM 'play'
     OR operation_row.request_document->>'grant_id'
          IS DISTINCT FROM p_planned_grant_id::text THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback grant key pin identity fence conflict';
  END IF;
  IF operation_row.state<>'pending' OR operation_row.grant_id IS NOT NULL THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback grant key pin requires a pending operation';
  END IF;
  IF operation_row.pinned_hmac_key_version IS NOT NULL THEN
    SELECT candidate.* INTO key_row
      FROM media.playback_grant_key_versions AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.purpose='xms_playback_fetch'
       AND candidate.hmac_key_version=operation_row.pinned_hmac_key_version
       AND candidate.state IN ('active','retiring')
     FOR KEY SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='pinned playback grant key is not readable';
    END IF;
    RETURN QUERY SELECT 'existing_pin'::text,
      operation_row.pinned_hmac_key_version;
    RETURN;
  END IF;
  SELECT candidate.* INTO key_row
    FROM media.playback_grant_key_versions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.purpose='xms_playback_fetch'
     AND candidate.state='active'
   FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='no active playback grant key is configured';
  END IF;
  PERFORM pg_catalog.set_config('app.media_playback_writer','on',true);
  UPDATE media.playback_operations AS operation_target
     SET pinned_hmac_key_version=key_row.hmac_key_version
   WHERE operation_target.deployment_id=context_deployment
     AND operation_target.tenant_id=p_tenant_id
     AND operation_target.id=p_operation_id AND operation_target.state='pending'
     AND operation_target.grant_id IS NULL
     AND operation_target.pinned_hmac_key_version IS NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback grant key pin lost pending fence';
  END IF;
  PERFORM pg_catalog.set_config('app.media_playback_writer','',true);
  RETURN QUERY SELECT 'pinned'::text,key_row.hmac_key_version;
END
$function$;

CREATE FUNCTION media.asset_document_v1(value media.assets)
RETURNS jsonb LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path='' SET TimeZone='UTC'
AS $function$
  SELECT pg_catalog.jsonb_build_object(
    'schema_version',1,'deployment_id',value.deployment_id,
    'tenant_id',value.tenant_id,'asset_id',value.id,
    'object_id',value.object_id,'clean_scan_result_id',value.clean_scan_result_id,
    'media_kind',value.media_kind,'detected_mime',value.detected_mime,
    'byte_size',value.byte_size,
    'content_sha256',pg_catalog.encode(value.content_sha256,'hex'),
    'policy_snapshot_id',value.policy_snapshot_id,
    'origin_site_id',value.origin_site_id,
    'origin_deployment_epoch',value.origin_deployment_epoch,
    'retention_until_snapshot',value.retention_until_snapshot,
    'legal_hold_snapshot',value.legal_hold_snapshot,'state',value.state,
    'registered_at',value.registered_at,'retired_at',value.retired_at,
    'retirement_reason_code',value.retirement_reason_code
  )
$function$;

CREATE FUNCTION media.asset_grant_document_v1(value media.asset_grants)
RETURNS jsonb LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path='' SET TimeZone='UTC'
AS $function$
  SELECT pg_catalog.jsonb_build_object(
    'schema_version',1,'deployment_id',value.deployment_id,
    'tenant_id',value.tenant_id,'grant_id',value.id,
    'asset_id',value.asset_id,'purpose',value.purpose,
    'playback_action_id',value.playback_action_id,
    'secret_format_version',value.secret_format_version,
    'hmac_key_version',value.hmac_key_version,
    'site_id',value.site_id,'deployment_epoch',value.deployment_epoch,
    'max_accesses',value.max_accesses,'expires_at',value.expires_at,
    'retention_until_snapshot',value.retention_until_snapshot,
    'legal_hold_snapshot',value.legal_hold_snapshot,
    'issued_at',value.issued_at,'revoked_at',value.revoked_at,
    'revocation_reason_code',value.revocation_reason_code
  )
$function$;

CREATE FUNCTION media.asset_access_document_v1(value media.asset_accesses)
RETURNS jsonb LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path='' SET TimeZone='UTC'
AS $function$
  SELECT pg_catalog.jsonb_build_object(
    'schema_version',1,'deployment_id',value.deployment_id,
    'tenant_id',value.tenant_id,'access_id',value.id,
    'grant_id',value.grant_id,'asset_id',value.asset_id,
    'purpose',value.purpose,'site_id',value.site_id,
    'deployment_epoch',value.deployment_epoch,'accessed_at',value.accessed_at
  )
$function$;

CREATE FUNCTION media.valid_playback_action_document_v1(document jsonb)
RETURNS boolean LANGUAGE sql IMMUTABLE SECURITY INVOKER SET search_path=''
AS $function$
  SELECT COALESCE(
    media.xms_json_keys_exact(document,ARRAY[
      'schema_version','playback_action_id','source_session_action_id',
      'session_id','asset_id','media_kind','policy_snapshot_id',
      'authorization_evidence_id'
    ]::text[])
    -- This exact contract deliberately names an authorization evidence UUID.
    -- Validate every other key recursively with the inherited denylist and
    -- validate this sole exception as a UUID; the generic helper is unchanged.
    AND media.xms_document_keys_safe(
      document-'authorization_evidence_id'
    )
    AND document->>'schema_version'='1'
    AND pg_catalog.jsonb_typeof(document->'schema_version')='number'
    AND media.valid_uuid_token(document->>'playback_action_id')
    AND media.valid_uuid_token(document->>'source_session_action_id')
    AND media.valid_uuid_token(document->>'session_id')
    AND media.valid_uuid_token(document->>'asset_id')
    AND media.valid_uuid_token(document->>'policy_snapshot_id')
    AND media.valid_uuid_token(document->>'authorization_evidence_id')
    AND document->>'media_kind' IN ('audio','video','audio_video')
    AND pg_catalog.octet_length(
      pg_catalog.convert_to(document::text,'UTF8')
    )<=4096,false)
$function$;

CREATE FUNCTION media.valid_playback_operation_document_v1(document jsonb)
RETURNS boolean LANGUAGE sql IMMUTABLE SECURITY INVOKER SET search_path=''
AS $function$
  SELECT COALESCE(
    media.xms_json_keys_exact(document,ARRAY[
      'schema_version','operation_id','playback_action_id','operation',
      'asset_id','grant_id','expected_action_version'
    ]::text[])
    AND media.xms_document_keys_safe(document)
    AND document->>'schema_version'='1'
    AND pg_catalog.jsonb_typeof(document->'schema_version')='number'
    AND media.valid_uuid_token(document->>'operation_id')
    AND media.valid_uuid_token(document->>'playback_action_id')
    AND media.valid_uuid_token(document->>'asset_id')
    AND document->>'operation' IN ('play','query','stop')
    AND media.xms_json_uint_between(
      document->'expected_action_version',1,9223372036854775807
    )
    AND ((document->>'operation'='play'
      AND pg_catalog.jsonb_typeof(document->'grant_id')='string'
      AND media.valid_uuid_token(document->>'grant_id'))
      OR (document->>'operation' IN ('query','stop')
        AND pg_catalog.jsonb_typeof(document->'grant_id')='null'))
    AND pg_catalog.octet_length(
      pg_catalog.convert_to(document::text,'UTF8')
    )<=4096,false)
$function$;

CREATE FUNCTION media.valid_playback_result_document_v1(
  document jsonb,operation_kind text
) RETURNS boolean LANGUAGE sql IMMUTABLE SECURITY INVOKER SET search_path=''
AS $function$
  SELECT COALESCE(
    media.xms_json_keys_exact(document,ARRAY[
      'schema_version','operation_id','outcome','playback_state',
      'canonical_error','reconciliation_required'
    ]::text[])
    AND media.xms_document_keys_safe(document)
    AND document->>'schema_version'='1'
    AND pg_catalog.jsonb_typeof(document->'schema_version')='number'
    AND media.valid_uuid_token(document->>'operation_id')
    AND pg_catalog.jsonb_typeof(document->'reconciliation_required')='boolean'
    AND (
      (document->>'outcome'='succeeded'
        AND pg_catalog.jsonb_typeof(document->'canonical_error')='null'
        AND (document->>'reconciliation_required')::boolean=false
        AND ((operation_kind='play' AND document->>'playback_state'='playing')
          OR (operation_kind='stop'
            AND document->>'playback_state'='stopped')
          OR (operation_kind='query'
            AND document->>'playback_state' IN ('playing','stopped'))))
      OR (document->>'outcome'='failed'
        AND document->>'playback_state'='failed'
        AND document->>'canonical_error' IN (
          'invalid_request','integration_timeout',
          'integration_temporarily_unavailable',
          'integration_permanently_rejected','media_state_conflict'
        ) AND (document->>'reconciliation_required')::boolean=false)
      OR (document->>'outcome'='unknown'
        AND document->>'playback_state'='unknown'
        AND document->>'canonical_error'='playback_outcome_unknown'
        AND (document->>'reconciliation_required')::boolean=true)
    ) AND pg_catalog.octet_length(
      pg_catalog.convert_to(document::text,'UTF8')
    )<=4096,false)
$function$;

-- Cross-language canonical result digest. Each ASCII field is prefixed by its
-- UTF-8 octet length, so callers can independently verify emitted hashes
-- without reproducing PostgreSQL jsonb rendering. Completion computes this
-- server-side; no caller-supplied result digest is accepted.
CREATE FUNCTION media.playback_result_hash_v1(
  document jsonb,operation_kind text
) RETURNS bytea LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER
SET search_path=''
AS $function$
  SELECT extensions.digest(
    pg_catalog.convert_to(
      pg_catalog.octet_length(
        pg_catalog.convert_to(source.domain_tag,'UTF8')
      )::text||':'||source.domain_tag||
      pg_catalog.octet_length(
        pg_catalog.convert_to(source.schema_version,'UTF8')
      )::text||':'||source.schema_version||
      pg_catalog.octet_length(
        pg_catalog.convert_to(source.operation_kind_value,'UTF8')
      )::text||':'||source.operation_kind_value||
      pg_catalog.octet_length(
        pg_catalog.convert_to(source.operation_id,'UTF8')
      )::text||':'||source.operation_id||
      pg_catalog.octet_length(
        pg_catalog.convert_to(source.outcome,'UTF8')
      )::text||':'||source.outcome||
      pg_catalog.octet_length(
        pg_catalog.convert_to(source.playback_state,'UTF8')
      )::text||':'||source.playback_state||
      pg_catalog.octet_length(
        pg_catalog.convert_to(source.canonical_error,'UTF8')
      )::text||':'||source.canonical_error||
      pg_catalog.octet_length(
        pg_catalog.convert_to(source.reconciliation_required,'UTF8')
      )::text||':'||source.reconciliation_required,
      'UTF8'
    ),
    'sha256'
  )
  FROM (VALUES (
    'media_playback_result_v1'::text,
    '1'::text,
    operation_kind,
    document->>'operation_id',
    document->>'outcome',
    document->>'playback_state',
    COALESCE(document->>'canonical_error',''),
    ((document->>'reconciliation_required')::boolean)::text
  )) AS source(
    domain_tag,schema_version,operation_kind_value,operation_id,outcome,
    playback_state,canonical_error,reconciliation_required
  )
$function$;

CREATE FUNCTION media.valid_playback_event_document_v1(document jsonb)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=''
AS $function$
  SELECT COALESCE(
    media.xms_json_keys_exact(document,ARRAY[
      'schema_version','event_id','playback_action_id','event_type',
      'occurred_at','authentication_evidence_id','evidence_id'
    ]::text[])
    AND media.xms_document_keys_safe(document)
    AND document->>'schema_version'='1'
    AND pg_catalog.jsonb_typeof(document->'schema_version')='number'
    AND media.valid_uuid_token(document->>'event_id')
    AND media.valid_uuid_token(document->>'playback_action_id')
    AND document->>'event_type' IN (
      'playback_started','playback_completed','playback_failed'
    )
    AND media.valid_timestamp_token(document->>'occurred_at')
    AND media.valid_uuid_token(document->>'authentication_evidence_id')
    AND media.valid_uuid_token(document->>'evidence_id')
    AND document->>'authentication_evidence_id'
          IS DISTINCT FROM document->>'evidence_id'
    AND pg_catalog.octet_length(
      pg_catalog.convert_to(document::text,'UTF8')
    )<=4096,false)
$function$;

CREATE FUNCTION media.playback_action_document_v1(value media.playback_actions)
RETURNS jsonb LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path='' SET TimeZone='UTC'
AS $function$
  SELECT pg_catalog.jsonb_build_object(
    'schema_version',1,'deployment_id',value.deployment_id,
    'tenant_id',value.tenant_id,'playback_action_id',value.id,
    'source_session_action_id',value.source_session_action_id,
    'session_id',value.session_id,'asset_id',value.asset_id,
    'request_event_id',value.request_event_id,
    'provider_id',value.provider_id,'profile_id',value.profile_id,
    'media_kind',value.media_kind,'policy_snapshot_id',value.policy_snapshot_id,
    'site_id',value.site_id,'deployment_epoch',value.deployment_epoch,
    'state',value.state,'version',value.version,
    'last_operation_id',value.last_operation_id,
    'last_event_id',value.last_event_id,
    'reconciliation_required',value.reconciliation_required,
    'canonical_error',value.canonical_error,
    'accepted_at',value.accepted_at,'updated_at',value.updated_at
  )
$function$;

CREATE FUNCTION media.playback_operation_document_v1(
  value media.playback_operations
) RETURNS jsonb LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path='' SET TimeZone='UTC'
AS $function$
  SELECT pg_catalog.jsonb_build_object(
    'schema_version',1,'deployment_id',value.deployment_id,
    'tenant_id',value.tenant_id,'operation_id',value.id,
    'playback_action_id',value.playback_action_id,'asset_id',value.asset_id,
    -- Pending JIT plays expose the immutable planned UUID from the already
    -- validated request. A pre-effect rejection also has no durable grant.
    'grant_id',CASE
      WHEN value.operation_kind='play' AND value.grant_id IS NULL
      THEN (value.request_document->>'grant_id')::uuid
      ELSE value.grant_id
    END,
    'request_event_id',value.request_event_id,
    'result_event_id',value.result_event_id,
    'operation',value.operation_kind,'site_id',value.site_id,
    'deployment_epoch',value.deployment_epoch,'state',value.state,
    'result_hash',pg_catalog.encode(value.result_hash,'hex'),
    'result',value.result_document,'requested_at',value.requested_at,
    'claimed_at',value.claimed_at,'completed_at',value.completed_at,
    'updated_at',value.updated_at
  )
$function$;

CREATE FUNCTION media.playback_work_document_v1(
  operation_value media.playback_operations,
  action_value media.playback_actions
) RETURNS jsonb
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER
SET search_path='' SET TimeZone='UTC'
AS $function$
DECLARE result jsonb;
BEGIN
  IF operation_value.playback_action_id<>action_value.id
     OR operation_value.asset_id<>action_value.asset_id
     OR operation_value.deployment_id<>action_value.deployment_id
     OR operation_value.tenant_id<>action_value.tenant_id THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback work document binding conflict';
  END IF;
  result:=pg_catalog.jsonb_build_object(
    'operation',pg_catalog.jsonb_build_object(
      'schema_version',1,
      'deployment_id',operation_value.deployment_id,
      'tenant_id',operation_value.tenant_id,
      'operation_id',operation_value.id,
      'playback_action_id',operation_value.playback_action_id,
      'asset_id',operation_value.asset_id,
      'grant_id',CASE
        WHEN operation_value.operation_kind='play'
             AND operation_value.grant_id IS NULL
        THEN (operation_value.request_document->>'grant_id')::uuid
        ELSE operation_value.grant_id
      END,
      'request_event_id',operation_value.request_event_id,
      'result_event_id',operation_value.result_event_id,
      'operation',operation_value.operation_kind,
      'idempotency_key',operation_value.idempotency_key,
      'request_hash',pg_catalog.encode(operation_value.request_hash,'hex'),
      'claim_hash',pg_catalog.encode(operation_value.claim_hash,'hex'),
      'request_document',operation_value.request_document,
      'site_id',operation_value.site_id,
      'deployment_epoch',operation_value.deployment_epoch,
      'requested_at',operation_value.requested_at,
      'claimed_at',operation_value.claimed_at
    ),
    'action',pg_catalog.jsonb_build_object(
      'schema_version',1,
      'playback_action_id',action_value.id,
      'source_session_action_id',action_value.source_session_action_id,
      'request_event_id',action_value.request_event_id,
      'session_id',action_value.session_id,'asset_id',action_value.asset_id,
      'provider_id',action_value.provider_id,'profile_id',action_value.profile_id,
      'media_kind',action_value.media_kind,
      'policy_snapshot_id',action_value.policy_snapshot_id,
      'authorization_evidence_id',
        action_value.action_document->>'authorization_evidence_id',
      'action_document',action_value.action_document,
      'site_id',action_value.site_id,
      'deployment_epoch',action_value.deployment_epoch,
      'accepted_at',action_value.accepted_at
    )
  );
  IF pg_catalog.octet_length(
       pg_catalog.convert_to(result::text,'UTF8')
     )>16384 THEN
    RAISE EXCEPTION USING ERRCODE='54000',
      MESSAGE='playback work document limit exceeded';
  END IF;
  RETURN result;
END
$function$;

CREATE FUNCTION media.playback_event_document_v1(value media.playback_events)
RETURNS jsonb LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path='' SET TimeZone='UTC'
AS $function$
  SELECT value.event_document || pg_catalog.jsonb_build_object(
    'deployment_id',value.deployment_id,'tenant_id',value.tenant_id,
    'operation_id',value.operation_id,'site_id',value.site_id,
    'deployment_epoch',value.deployment_epoch,'applied_at',value.applied_at
  )
$function$;

CREATE FUNCTION media.safe_media_outbox_envelope_v1(
  p_event_id uuid,p_event_type text,p_deployment_id uuid,p_tenant_id uuid,
  p_aggregate_id uuid,p_correlation_id uuid,p_causation_id uuid,
  p_occurred_at timestamptz,p_payload jsonb
) RETURNS bytea
LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path='' SET TimeZone='UTC'
AS $function$
DECLARE result bytea;
BEGIN
  IF p_event_type IS NULL OR p_event_type NOT IN (
       'media.asset_registered','media.asset_retired',
       'media.asset_grant_issued','media.asset_grant_revoked',
       'media.asset_accessed','media.playback_requested',
       'media.playback_operation_requested',
       'media.playback_operation_completed','media.playback_event_received'
     )
     OR pg_catalog.jsonb_typeof(p_payload)<>'object'
     OR (
       p_event_type='media.playback_requested'
       AND (
         media.xms_json_keys_exact(p_payload,ARRAY[
           'playback_action_id','source_session_action_id','session_id',
           'asset_id','media_kind','policy_snapshot_id',
           'authorization_evidence_id','site_id','deployment_epoch'
         ]::text[]) IS NOT TRUE
         OR media.xms_document_keys_safe(
           p_payload-'authorization_evidence_id'
         ) IS NOT TRUE
         OR media.valid_uuid_token(
           p_payload->>'authorization_evidence_id'
         ) IS NOT TRUE
       )
     )
     OR (
       p_event_type<>'media.playback_requested'
       AND media.xms_document_keys_safe(p_payload) IS NOT TRUE
     )
     OR NOT pg_catalog.isfinite(p_occurred_at) THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid media outbox envelope';
  END IF;
  result:=pg_catalog.convert_to(pg_catalog.jsonb_build_object(
    'event_id',p_event_id,'event_type',p_event_type,'schema_version',1,
    'deployment_id',p_deployment_id,'tenant_id',p_tenant_id,
    'aggregate_id',p_aggregate_id,'correlation_id',p_correlation_id,
    'causation_id',p_causation_id,'occurred_at',p_occurred_at,
    'traceparent',NULL,'payload',p_payload
  )::text,'UTF8');
  IF pg_catalog.octet_length(result)>16384 THEN
    RAISE EXCEPTION USING ERRCODE='54000',
      MESSAGE='media outbox envelope limit exceeded';
  END IF;
  RETURN result;
END
$function$;

CREATE FUNCTION media.assert_playback_session_authority_v1(
  p_tenant_id uuid,p_source_action_id uuid,p_session_id uuid,
  p_site_id text,p_deployment_epoch bigint
) RETURNS TABLE(
  provider_id text,profile_id text,session_media_kind text
)
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=''
AS $function$
DECLARE
  source_action media.session_actions%ROWTYPE;
  session_row media.sessions%ROWTYPE;
  lifecycle_row media.session_lifecycle%ROWTYPE;
BEGIN
  -- Canonical runtime order begins action -> session -> lifecycle.
  SELECT candidate.* INTO source_action
    FROM media.session_actions AS candidate
   WHERE candidate.deployment_id=private.current_deployment_id()
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_source_action_id
   FOR KEY SHARE;
  SELECT candidate.* INTO session_row
    FROM media.sessions AS candidate
   WHERE candidate.deployment_id=private.current_deployment_id()
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_session_id
   FOR KEY SHARE;
  SELECT candidate.* INTO lifecycle_row
    FROM media.session_lifecycle AS candidate
   WHERE candidate.deployment_id=private.current_deployment_id()
     AND candidate.tenant_id=p_tenant_id AND candidate.session_id=p_session_id
   FOR KEY SHARE;
  IF source_action.id IS NULL OR session_row.id IS NULL
     OR lifecycle_row.session_id IS NULL
     OR source_action.session_id<>p_session_id
     OR session_row.source_action_id<>p_source_action_id
     OR source_action.state<>'completed'
     OR source_action.result_document->>'outcome'<>'accepted'
     OR session_row.state<>'active'
     OR session_row.reconciliation_required
     OR lifecycle_row.confirmed_state<>'active'
     OR lifecycle_row.site_id<>p_site_id
     OR lifecycle_row.deployment_epoch<>p_deployment_epoch
     OR lifecycle_row.provider_id<>session_row.provider_id
     OR lifecycle_row.profile_id<>session_row.profile_id THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback session authority fence conflict';
  END IF;
  RETURN QUERY SELECT session_row.provider_id,session_row.profile_id,
    session_row.media_kind;
END
$function$;

CREATE FUNCTION media.insert_media_identity_v1(
  p_tenant_id uuid,p_identity_id uuid,p_identity_kind text,
  p_action_id uuid,p_created_at timestamptz
) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=''
AS $function$
BEGIN
  -- All callers acquire domain rows before this registry table lock.
  LOCK TABLE media.identity_registry IN SHARE ROW EXCLUSIVE MODE;
  BEGIN
    INSERT INTO media.identity_registry(
      deployment_id,tenant_id,identity_id,identity_kind,action_id,created_at
    ) VALUES(
      private.current_deployment_id(),p_tenant_id,p_identity_id,
      p_identity_kind,p_action_id,p_created_at
    );
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='media asset or playback global UUID collision';
  END;
END
$function$;

CREATE FUNCTION media.insert_media_outbox_v1(
  p_tenant_id uuid,p_event_id uuid,p_aggregate_type text,
  p_aggregate_id uuid,p_topic text,p_payload bytea,
  p_deployment_epoch bigint,p_at timestamptz
) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=''
AS $function$
BEGIN
  BEGIN
    INSERT INTO messaging.outbox(
      deployment_id,tenant_id,id,aggregate_type,aggregate_id,topic,
      partition_key,payload,deployment_epoch,created_at,available_at
    ) VALUES(
      private.current_deployment_id(),p_tenant_id,p_event_id,
      p_aggregate_type,p_aggregate_id,p_topic,
      p_tenant_id::text||':'||p_aggregate_id::text,p_payload,
      p_deployment_epoch,p_at,p_at
    );
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='media asset or playback outbox UUID collision';
  END;
END
$function$;

-- The remaining RPCs are added below in the same transaction.
CREATE FUNCTION media.register_media_asset_v1(
  p_tenant_id uuid,p_site_id text,p_deployment_epoch bigint,
  p_asset_id uuid,p_object_id uuid,p_clean_scan_result_id uuid,
  p_media_kind text,p_policy_snapshot_id uuid,p_registered_at timestamptz
) RETURNS TABLE(decision text,asset_document jsonb)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=''
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  context_actor uuid:=private.current_actor_id();
  context_request uuid:=private.current_request_id();
  authority record;
  stored media.assets%ROWTYPE;
  payload bytea;
  payload_hash bytea;
  locked_uuid uuid;
BEGIN
  IF context_deployment IS NULL
     OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
     OR context_actor IS NULL OR context_request IS NULL
     OR media.runtime_caller_allowed_v1(ARRAY['svc_control_api']) IS NOT TRUE
     OR p_site_id!~'^[a-z][a-z0-9-]{2,62}$'
     OR p_deployment_epoch<1 OR p_asset_id IS NULL OR p_object_id IS NULL
     OR p_clean_scan_result_id IS NULL OR p_policy_snapshot_id IS NULL
     OR p_media_kind NOT IN ('audio','video','audio_video')
     OR NOT pg_catalog.isfinite(p_registered_at)
     OR (SELECT pg_catalog.count(DISTINCT value)
           FROM pg_catalog.unnest(ARRAY[
             p_asset_id,p_object_id,p_clean_scan_result_id,
             p_policy_snapshot_id,context_request
           ]) AS value)<5 THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid media asset registration';
  END IF;
  -- Lock both table-unique selectors before mutable object authority.
  FOR locked_uuid IN
    SELECT candidate FROM (
      SELECT DISTINCT candidate
        FROM (VALUES(p_asset_id),(p_object_id)) AS ids(candidate)
    ) AS ordered ORDER BY candidate
  LOOP
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
      context_deployment::text||':'||p_tenant_id::text||
        ':media-asset-registration:'||locked_uuid::text,
      491889588020700004::bigint
    ));
  END LOOP;
  SELECT candidate.* INTO stored FROM media.assets AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND (candidate.id=p_asset_id OR candidate.object_id=p_object_id)
   ORDER BY candidate.id LIMIT 1 FOR UPDATE;
  IF FOUND THEN
    IF stored.id=p_asset_id AND stored.object_id=p_object_id
       AND stored.clean_scan_result_id=p_clean_scan_result_id
       AND stored.media_kind=p_media_kind
       AND stored.policy_snapshot_id=p_policy_snapshot_id
       AND stored.registered_by=context_actor
       AND stored.registration_request_id=context_request
       AND stored.origin_site_id=p_site_id
       AND stored.origin_deployment_epoch=p_deployment_epoch
       AND stored.registered_at=p_registered_at THEN
      RETURN QUERY SELECT 'same_request_replay'::text,
        media.asset_document_v1(stored);
      RETURN;
    END IF;
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='media asset registration idempotency conflict';
  END IF;
  IF media.xms_valid_write_time(p_registered_at) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid media asset registration time';
  END IF;
  SELECT * INTO STRICT authority
    FROM objectstore.media_object_authority_v1(
      p_tenant_id,p_object_id,p_clean_scan_result_id
    );
  IF (p_media_kind='audio' AND authority.detected_mime NOT LIKE 'audio/%')
     OR (p_media_kind='video' AND authority.detected_mime NOT LIKE 'video/%')
     OR (authority.retention_until IS NOT NULL
       AND authority.retention_until<=p_registered_at) THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='media asset kind or retention authority conflict';
  END IF;
  payload:=media.safe_media_outbox_envelope_v1(
    p_asset_id,'media.asset_registered',context_deployment,p_tenant_id,
    p_asset_id,NULL,NULL,p_registered_at,pg_catalog.jsonb_build_object(
      'asset_id',p_asset_id,'media_kind',p_media_kind,
      'detected_mime',authority.detected_mime,'byte_size',authority.byte_size,
      'content_sha256',pg_catalog.encode(authority.content_sha256,'hex'),
      'policy_snapshot_id',p_policy_snapshot_id,
      'clean_scan_result_id',p_clean_scan_result_id,
      'legal_hold_snapshot',authority.legal_hold,
      'retention_until_snapshot',authority.retention_until,
      'site_id',p_site_id,'deployment_epoch',p_deployment_epoch
    )
  );
  payload_hash:=extensions.digest(payload,'sha256');
  PERFORM pg_catalog.set_config('app.media_asset_writer','on',true);
  INSERT INTO media.assets(
    deployment_id,tenant_id,id,object_id,clean_scan_result_id,media_kind,
    detected_mime,byte_size,content_sha256,policy_snapshot_id,registered_by,
    registration_request_id,origin_site_id,origin_deployment_epoch,
    retention_until_snapshot,legal_hold_snapshot,state,registered_at,
    registration_outbox_payload_sha256
  ) VALUES(
    context_deployment,p_tenant_id,p_asset_id,p_object_id,
    p_clean_scan_result_id,p_media_kind,authority.detected_mime,
    authority.byte_size,authority.content_sha256,p_policy_snapshot_id,
    context_actor,context_request,p_site_id,p_deployment_epoch,
    authority.retention_until,authority.legal_hold,'active',p_registered_at,
    payload_hash
  );
  PERFORM media.insert_media_identity_v1(
    p_tenant_id,p_asset_id,'media_asset',p_asset_id,p_registered_at
  );
  PERFORM media.insert_media_outbox_v1(
    p_tenant_id,p_asset_id,'media_asset',p_asset_id,
    'media.asset_registered.v1',payload,p_deployment_epoch,p_registered_at
  );
  PERFORM pg_catalog.set_config('app.media_asset_writer','',true);
  SELECT candidate.* INTO STRICT stored FROM media.assets AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_asset_id;
  RETURN QUERY SELECT 'registered'::text,media.asset_document_v1(stored);
END
$function$;

CREATE FUNCTION media.lookup_media_asset_v1(
  p_tenant_id uuid,p_asset_id uuid
) RETURNS TABLE(asset_document jsonb)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=''
AS $function$
DECLARE stored media.assets%ROWTYPE;
BEGIN
  IF private.current_deployment_id() IS NULL
     OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
     OR private.current_actor_id() IS NULL OR private.current_request_id() IS NULL
     OR p_asset_id IS NULL
     OR media.runtime_caller_allowed_v1(ARRAY[
       'svc_control_api','svc_media_gateway','svc_archive'
     ]) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='invalid media asset lookup context';
  END IF;
  SELECT candidate.* INTO stored FROM media.assets AS candidate
   WHERE candidate.deployment_id=private.current_deployment_id()
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_asset_id;
  IF NOT FOUND THEN RETURN; END IF;
  RETURN QUERY SELECT media.asset_document_v1(stored);
END
$function$;

CREATE FUNCTION media.issue_asset_grant_internal_v1(
  p_tenant_id uuid,p_site_id text,p_deployment_epoch bigint,p_grant_id uuid,
  p_asset_id uuid,p_playback_action_id uuid,p_purpose text,
  p_secret_digest_sha256 bytea,p_secret_format_version text,
  p_hmac_key_version integer,p_request_hash bytea,p_idempotency_key text,
  p_expires_at timestamptz,p_issued_at timestamptz
) RETURNS TABLE(decision text,grant_document jsonb)
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=''
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  context_actor uuid:=private.current_actor_id();
  context_request uuid:=private.current_request_id();
  asset_row media.assets%ROWTYPE;
  action_row media.playback_actions%ROWTYPE;
  authority record;
  stored media.asset_grants%ROWTYPE;
  payload bytea;
  payload_hash bytea;
  action_identity uuid;
  locked_selector text;
  authorization_time timestamptz;
BEGIN
  IF p_purpose NOT IN ('sms_download','xms_playback_fetch')
     OR p_site_id!~'^[a-z][a-z0-9-]{2,62}$' OR p_deployment_epoch<1
     OR p_grant_id IS NULL OR p_asset_id IS NULL
     OR media.valid_sha256(p_secret_digest_sha256) IS NOT TRUE
     OR p_secret_format_version<>'v1'
     OR p_hmac_key_version NOT BETWEEN 1 AND 2147483647
     OR media.valid_sha256(p_request_hash) IS NOT TRUE
     OR p_idempotency_key!~'^idem_[A-Za-z0-9_-]{15,123}$'
     OR pg_catalog.octet_length(p_idempotency_key) NOT BETWEEN 20 AND 128
     OR NOT pg_catalog.isfinite(p_issued_at)
     OR p_expires_at<p_issued_at+interval '30 seconds'
     OR p_expires_at>p_issued_at+interval '15 minutes'
     OR (p_purpose='sms_download' AND p_playback_action_id IS NOT NULL)
     OR (p_purpose='xms_playback_fetch' AND p_playback_action_id IS NULL) THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid media asset grant request';
  END IF;
  -- Lock every durable unique selector in lexical order. Exact issue replays
  -- are decided before mutable lifecycle/object authority is consulted.
  FOR locked_selector IN
    SELECT selector FROM (VALUES
      ('grant-id:'||p_grant_id::text),
      ('grant-idempotency:'||p_purpose||':'||p_idempotency_key),
      ('grant-digest:'||pg_catalog.encode(p_secret_digest_sha256,'hex'))
    ) AS selectors(selector) ORDER BY selector
  LOOP
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
      context_deployment::text||':'||p_tenant_id::text||':'||locked_selector,
      491889588020700001::bigint
    ));
  END LOOP;
  SELECT candidate.* INTO stored FROM media.asset_grants AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND (candidate.id=p_grant_id
       OR (candidate.purpose=p_purpose
         AND candidate.idempotency_key=p_idempotency_key)
       OR candidate.secret_digest_sha256=p_secret_digest_sha256)
   ORDER BY candidate.id LIMIT 1 FOR UPDATE;
  IF FOUND THEN
    IF stored.id=p_grant_id AND stored.asset_id=p_asset_id
       AND stored.purpose=p_purpose
       AND stored.playback_action_id IS NOT DISTINCT FROM p_playback_action_id
       AND stored.secret_digest_sha256=p_secret_digest_sha256
       AND stored.secret_format_version=p_secret_format_version
       AND stored.hmac_key_version=p_hmac_key_version
       AND stored.idempotency_key=p_idempotency_key
       AND stored.request_hash=p_request_hash
       AND stored.expires_at=p_expires_at AND stored.issued_at=p_issued_at
       AND stored.issuer_actor_id=context_actor
       AND stored.issuer_request_id=context_request
       AND stored.site_id=p_site_id
       AND stored.deployment_epoch=p_deployment_epoch THEN
      RETURN QUERY SELECT 'same_request_replay'::text,
        media.asset_grant_document_v1(stored);
      RETURN;
    END IF;
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='media asset grant idempotency conflict';
  END IF;
  IF media.xms_valid_write_time(p_issued_at) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid media asset grant request time';
  END IF;
  IF p_purpose='xms_playback_fetch' THEN
    SELECT candidate.* INTO action_row FROM media.playback_actions AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id
       AND candidate.id=p_playback_action_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='playback action not found';
    END IF;
    PERFORM 1 FROM media.assert_playback_session_authority_v1(
      p_tenant_id,action_row.source_session_action_id,action_row.session_id,
      p_site_id,p_deployment_epoch
    );
  END IF;
  SELECT candidate.* INTO asset_row FROM media.assets AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_asset_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='media asset not found';
  END IF;
  SELECT * INTO STRICT authority
    FROM objectstore.media_object_authority_v1(
      p_tenant_id,asset_row.object_id,asset_row.clean_scan_result_id
    );
  SELECT candidate.* INTO STRICT asset_row FROM media.assets AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_asset_id
   FOR UPDATE;
  -- Caller timestamps are event metadata only. Sample the database wall clock
  -- after every blocking authority lock so an already-expired capability can
  -- never be created, including after a long lock wait.
  authorization_time:=pg_catalog.date_trunc(
    'microseconds',pg_catalog.clock_timestamp()
  );
  IF asset_row.state<>'active'
     OR asset_row.content_sha256<>authority.content_sha256
     OR asset_row.detected_mime<>authority.detected_mime
     OR authority.retention_until IS NULL
     OR p_expires_at>authority.retention_until
     OR p_expires_at<=authorization_time THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='media asset grant authority conflict';
  END IF;
  IF p_purpose='xms_playback_fetch' THEN
    SELECT candidate.* INTO action_row FROM media.playback_actions AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id
       AND candidate.id=p_playback_action_id FOR UPDATE;
    IF action_row.asset_id<>p_asset_id
       OR action_row.state NOT IN ('accepted','play_pending')
       OR action_row.site_id<>p_site_id
       OR action_row.deployment_epoch<>p_deployment_epoch THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='playback asset grant action conflict';
    END IF;
    action_identity:=action_row.source_session_action_id;
  ELSE action_identity:=p_asset_id;
  END IF;
  payload:=media.safe_media_outbox_envelope_v1(
    p_grant_id,'media.asset_grant_issued',context_deployment,p_tenant_id,
    p_grant_id,p_asset_id,p_playback_action_id,p_issued_at,
    pg_catalog.jsonb_build_object(
      'grant_id',p_grant_id,'asset_id',p_asset_id,'purpose',p_purpose,
      'playback_action_id',p_playback_action_id,
      'secret_format_version',p_secret_format_version,
      'hmac_key_version',p_hmac_key_version,'max_accesses',1,
      'expires_at',p_expires_at,'legal_hold_snapshot',authority.legal_hold,
      'retention_until_snapshot',authority.retention_until,
      'site_id',p_site_id,'deployment_epoch',p_deployment_epoch
    )
  );
  payload_hash:=extensions.digest(payload,'sha256');
  PERFORM pg_catalog.set_config('app.media_asset_writer','on',true);
  INSERT INTO media.asset_grants(
    deployment_id,tenant_id,id,asset_id,purpose,playback_action_id,
    secret_digest_sha256,secret_format_version,hmac_key_version,
    idempotency_key,request_hash,issuer_actor_id,
    issuer_request_id,site_id,deployment_epoch,max_accesses,expires_at,
    retention_until_snapshot,legal_hold_snapshot,issued_at,
    issued_outbox_payload_sha256
  ) VALUES(
    context_deployment,p_tenant_id,p_grant_id,p_asset_id,p_purpose,
    p_playback_action_id,p_secret_digest_sha256,p_secret_format_version,
    p_hmac_key_version,p_idempotency_key,p_request_hash,context_actor,context_request,p_site_id,p_deployment_epoch,
    1,p_expires_at,authority.retention_until,authority.legal_hold,p_issued_at,
    payload_hash
  );
  PERFORM media.insert_media_identity_v1(
    p_tenant_id,p_grant_id,'asset_grant',action_identity,p_issued_at
  );
  PERFORM media.insert_media_outbox_v1(
    p_tenant_id,p_grant_id,'media_asset_grant',p_grant_id,
    'media.asset_grant_issued.v1',payload,p_deployment_epoch,p_issued_at
  );
  PERFORM pg_catalog.set_config('app.media_asset_writer','',true);
  SELECT candidate.* INTO STRICT stored FROM media.asset_grants AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_grant_id;
  RETURN QUERY SELECT 'issued'::text,media.asset_grant_document_v1(stored);
END
$function$;

CREATE FUNCTION media.issue_sms_asset_grant_v1(
  p_tenant_id uuid,p_site_id text,p_deployment_epoch bigint,p_grant_id uuid,
  p_asset_id uuid,p_secret_digest_sha256 bytea,p_secret_format_version text,
  p_hmac_key_version integer,p_request_hash bytea,p_idempotency_key text,
  p_expires_at timestamptz,p_issued_at timestamptz
) RETURNS TABLE(decision text,grant_document jsonb)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=''
AS $function$
BEGIN
  IF private.current_deployment_id() IS NULL
     OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
     OR private.current_actor_id() IS NULL OR private.current_request_id() IS NULL
     OR media.runtime_caller_allowed_v1(ARRAY['svc_control_api']) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='invalid SMS asset grant context';
  END IF;
  RETURN QUERY SELECT * FROM media.issue_asset_grant_internal_v1(
    p_tenant_id,p_site_id,p_deployment_epoch,p_grant_id,p_asset_id,NULL,
    'sms_download',p_secret_digest_sha256,p_secret_format_version,
    p_hmac_key_version,p_request_hash,p_idempotency_key,
    p_expires_at,p_issued_at
  );
END
$function$;

CREATE FUNCTION media.issue_playback_asset_grant_v1(
  p_tenant_id uuid,p_site_id text,p_deployment_epoch bigint,p_grant_id uuid,
  p_asset_id uuid,p_playback_action_id uuid,p_secret_digest_sha256 bytea,
  p_secret_format_version text,p_hmac_key_version integer,
  p_request_hash bytea,p_idempotency_key text,p_expires_at timestamptz,
  p_issued_at timestamptz
) RETURNS TABLE(decision text,grant_document jsonb)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=''
AS $function$
BEGIN
  -- Compatibility tombstone: PLAY grants have exactly one minting authority,
  -- claim_playback_operation_with_jit_grant_v2, which binds grant issuance to
  -- the operation claim and effect fence in one transaction.
  RAISE EXCEPTION USING ERRCODE='42501',
    MESSAGE='standalone playback asset grant issuance is disabled';
END
$function$;

CREATE FUNCTION media.redeem_media_asset_grant_v1(
  p_tenant_id uuid,p_site_id text,p_deployment_epoch bigint,p_grant_id uuid,
  p_access_id uuid,p_secret_digest_sha256 bytea,p_secret_format_version text,
  p_hmac_key_version integer,p_request_hash bytea,p_accessed_at timestamptz
) RETURNS TABLE(decision text,access_document jsonb)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=''
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  context_actor uuid:=private.current_actor_id();
  context_request uuid:=private.current_request_id();
  grant_row media.asset_grants%ROWTYPE;
  asset_row media.assets%ROWTYPE;
  action_row media.playback_actions%ROWTYPE;
  stored media.asset_accesses%ROWTYPE;
  authority record;
  payload bytea;
  payload_hash bytea;
  access_count integer;
  action_identity uuid;
  authorization_time timestamptz;
BEGIN
  IF context_deployment IS NULL
     OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
     OR context_actor IS NULL OR context_request IS NULL
     OR p_site_id!~'^[a-z][a-z0-9-]{2,62}$' OR p_deployment_epoch<1
     OR p_grant_id IS NULL OR p_access_id IS NULL OR p_grant_id=p_access_id
     OR media.valid_sha256(p_secret_digest_sha256) IS NOT TRUE
     OR p_secret_format_version<>'v1'
     OR p_hmac_key_version NOT BETWEEN 1 AND 2147483647
     OR media.valid_sha256(p_request_hash) IS NOT TRUE
     OR NOT pg_catalog.isfinite(p_accessed_at) THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid media asset grant redemption';
  END IF;
  SELECT candidate.* INTO grant_row FROM media.asset_grants AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_grant_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='media asset grant not found';
  END IF;
  IF (grant_row.purpose='sms_download'
        AND media.runtime_caller_allowed_v1(ARRAY['svc_control_api']) IS NOT TRUE)
     OR (grant_row.purpose='xms_playback_fetch'
        AND media.runtime_caller_allowed_v1(
          ARRAY['svc_media_gateway']
        ) IS NOT TRUE) THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='media asset grant purpose caller mismatch';
  END IF;
  -- Successful redemption evidence is immutable. Return an exact replay
  -- before consulting current expiry, asset, object, or playback state.
  SELECT candidate.* INTO stored FROM media.asset_accesses AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_access_id;
  IF FOUND THEN
    IF stored.grant_id=p_grant_id AND stored.asset_id=grant_row.asset_id
       AND stored.purpose=grant_row.purpose
       AND stored.request_hash=p_request_hash
       AND stored.request_id=context_request AND stored.actor_id=context_actor
       AND stored.site_id=p_site_id
       AND stored.deployment_epoch=p_deployment_epoch
       AND stored.accessed_at=p_accessed_at
       AND grant_row.secret_digest_sha256=p_secret_digest_sha256
       AND grant_row.secret_format_version=p_secret_format_version
       AND grant_row.hmac_key_version=p_hmac_key_version THEN
      RETURN QUERY SELECT 'same_request_replay'::text,
        media.asset_access_document_v1(stored);
      RETURN;
    END IF;
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='media asset access idempotency conflict';
  END IF;
  IF media.xms_valid_write_time(p_accessed_at) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid media asset grant redemption time';
  END IF;
  IF grant_row.purpose='xms_playback_fetch' THEN
    SELECT candidate.* INTO STRICT action_row
      FROM media.playback_actions AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id
       AND candidate.id=grant_row.playback_action_id;
    PERFORM 1 FROM media.assert_playback_session_authority_v1(
      p_tenant_id,action_row.source_session_action_id,action_row.session_id,
      p_site_id,p_deployment_epoch
    );
  END IF;
  SELECT candidate.* INTO STRICT asset_row FROM media.assets AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=grant_row.asset_id;
  SELECT * INTO STRICT authority FROM objectstore.media_object_authority_v1(
    p_tenant_id,asset_row.object_id,asset_row.clean_scan_result_id
  );
  SELECT candidate.* INTO STRICT asset_row FROM media.assets AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=grant_row.asset_id
   FOR KEY SHARE;
  IF grant_row.purpose='xms_playback_fetch' THEN
    SELECT candidate.* INTO STRICT action_row
      FROM media.playback_actions AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id
       AND candidate.id=grant_row.playback_action_id FOR UPDATE;
    IF action_row.asset_id<>grant_row.asset_id
       OR action_row.state NOT IN ('accepted','play_pending','play_executing')
       OR action_row.site_id<>p_site_id
       OR action_row.deployment_epoch<>p_deployment_epoch THEN
      RAISE EXCEPTION USING ERRCODE='42501',
        MESSAGE='playback asset grant action is not redeemable';
    END IF;
    action_identity:=action_row.source_session_action_id;
  ELSE action_identity:=asset_row.id;
  END IF;
  SELECT candidate.* INTO STRICT grant_row FROM media.asset_grants AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_grant_id
   FOR UPDATE;
  SELECT candidate.* INTO stored FROM media.asset_accesses AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_access_id;
  IF FOUND THEN
    IF stored.grant_id=p_grant_id AND stored.asset_id=grant_row.asset_id
       AND stored.purpose=grant_row.purpose
       AND stored.request_hash=p_request_hash
       AND stored.request_id=context_request AND stored.actor_id=context_actor
       AND stored.site_id=p_site_id
       AND stored.deployment_epoch=p_deployment_epoch
       AND stored.accessed_at=p_accessed_at THEN
      RETURN QUERY SELECT 'same_request_replay'::text,
        media.asset_access_document_v1(stored);
      RETURN;
    END IF;
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='media asset access idempotency conflict';
  END IF;
  SELECT pg_catalog.count(*)::integer INTO access_count
    FROM media.asset_accesses AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.grant_id=p_grant_id;
  -- This sample must occur after the final grant/action locks. A statement
  -- started before expiry but released from a lock wait after expiry must fail.
  -- p_accessed_at remains bounded event metadata, never access authority.
  authorization_time:=pg_catalog.date_trunc(
    'microseconds',pg_catalog.clock_timestamp()
  );
  IF asset_row.state<>'active'
     OR asset_row.content_sha256<>authority.content_sha256
     OR grant_row.secret_digest_sha256<>p_secret_digest_sha256
     OR grant_row.secret_format_version<>p_secret_format_version
     OR grant_row.hmac_key_version<>p_hmac_key_version
     OR grant_row.revoked_at IS NOT NULL OR authorization_time>=grant_row.expires_at
     OR grant_row.site_id<>p_site_id
     OR grant_row.deployment_epoch<>p_deployment_epoch
     OR access_count>=grant_row.max_accesses THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='media asset grant is not redeemable';
  END IF;
  payload:=media.safe_media_outbox_envelope_v1(
    p_access_id,'media.asset_accessed',context_deployment,p_tenant_id,
    p_access_id,p_grant_id,grant_row.playback_action_id,p_accessed_at,
    pg_catalog.jsonb_build_object(
      'access_id',p_access_id,'grant_id',p_grant_id,
      'asset_id',grant_row.asset_id,'purpose',grant_row.purpose,
      'site_id',p_site_id,'deployment_epoch',p_deployment_epoch
    )
  );
  payload_hash:=extensions.digest(payload,'sha256');
  PERFORM pg_catalog.set_config('app.media_playback_writer','on',true);
  INSERT INTO media.asset_accesses(
    deployment_id,tenant_id,id,grant_id,asset_id,purpose,request_hash,
    request_id,actor_id,site_id,deployment_epoch,accessed_at,
    outbox_payload_sha256
  ) VALUES(
    context_deployment,p_tenant_id,p_access_id,p_grant_id,grant_row.asset_id,
    grant_row.purpose,p_request_hash,context_request,context_actor,p_site_id,
    p_deployment_epoch,p_accessed_at,payload_hash
  );
  PERFORM media.insert_media_identity_v1(
    p_tenant_id,p_access_id,'asset_access',action_identity,p_accessed_at
  );
  PERFORM media.insert_media_outbox_v1(
    p_tenant_id,p_access_id,'media_asset_access',p_access_id,
    'media.asset_accessed.v1',payload,p_deployment_epoch,p_accessed_at
  );
  PERFORM pg_catalog.set_config('app.media_playback_writer','',true);
  SELECT candidate.* INTO STRICT stored FROM media.asset_accesses AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_access_id;
  RETURN QUERY SELECT 'redeemed'::text,media.asset_access_document_v1(stored);
END
$function$;

CREATE FUNCTION media.revoke_media_asset_grant_v1(
  p_tenant_id uuid,p_site_id text,p_deployment_epoch bigint,p_grant_id uuid,
  p_revocation_event_id uuid,p_revocation_request_hash bytea,
  p_reason_code text,p_revoked_at timestamptz
) RETURNS TABLE(decision text,grant_document jsonb)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=''
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  context_actor uuid:=private.current_actor_id();
  context_request uuid:=private.current_request_id();
  grant_row media.asset_grants%ROWTYPE;
  asset_row media.assets%ROWTYPE;
  action_row media.playback_actions%ROWTYPE;
  authority record;
  payload bytea;
  payload_hash bytea;
  action_identity uuid;
BEGIN
  IF context_deployment IS NULL
     OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
     OR context_actor IS NULL OR context_request IS NULL
     OR p_site_id!~'^[a-z][a-z0-9-]{2,62}$' OR p_deployment_epoch<1
     OR p_grant_id IS NULL OR p_revocation_event_id IS NULL
     OR p_grant_id=p_revocation_event_id
     OR media.valid_sha256(p_revocation_request_hash) IS NOT TRUE
     OR p_reason_code!~'^[a-z][a-z0-9_]{1,62}$'
     OR NOT pg_catalog.isfinite(p_revoked_at) THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid media asset grant revocation';
  END IF;
  SELECT candidate.* INTO grant_row FROM media.asset_grants AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_grant_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='media asset grant not found';
  END IF;
  IF (grant_row.purpose='sms_download'
        AND media.runtime_caller_allowed_v1(ARRAY['svc_control_api']) IS NOT TRUE)
     OR (grant_row.purpose='xms_playback_fetch'
        AND media.runtime_caller_allowed_v1(
          ARRAY['svc_media_gateway']
        ) IS NOT TRUE) THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='media asset grant purpose caller mismatch';
  END IF;
  IF grant_row.revoked_at IS NOT NULL THEN
    payload:=media.safe_media_outbox_envelope_v1(
      p_revocation_event_id,'media.asset_grant_revoked',context_deployment,
      p_tenant_id,p_grant_id,grant_row.asset_id,p_grant_id,p_revoked_at,
      pg_catalog.jsonb_build_object(
        'grant_id',p_grant_id,'asset_id',grant_row.asset_id,
        'purpose',grant_row.purpose,'reason_code',p_reason_code,
        'site_id',p_site_id,'deployment_epoch',p_deployment_epoch
      )
    );
    payload_hash:=extensions.digest(payload,'sha256');
    IF grant_row.revocation_event_id=p_revocation_event_id
       AND grant_row.revocation_request_hash=p_revocation_request_hash
       AND grant_row.revocation_reason_code=p_reason_code
       AND grant_row.revoked_at=p_revoked_at
       AND grant_row.revoked_by=context_actor
       AND grant_row.revocation_request_id=context_request
       AND grant_row.revoked_outbox_payload_sha256=payload_hash THEN
      RETURN QUERY SELECT 'same_request_replay'::text,
        media.asset_grant_document_v1(grant_row);
      RETURN;
    END IF;
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='media asset grant revocation conflict';
  END IF;
  IF media.xms_valid_write_time(p_revoked_at) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid media asset grant revocation time';
  END IF;
  IF grant_row.purpose='xms_playback_fetch' THEN
    SELECT candidate.* INTO STRICT action_row
      FROM media.playback_actions AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id
       AND candidate.id=grant_row.playback_action_id;
    PERFORM 1 FROM media.assert_playback_session_authority_v1(
      p_tenant_id,action_row.source_session_action_id,action_row.session_id,
      p_site_id,p_deployment_epoch
    );
  END IF;
  SELECT candidate.* INTO STRICT asset_row FROM media.assets AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=grant_row.asset_id;
  SELECT * INTO STRICT authority FROM objectstore.media_object_authority_v1(
    p_tenant_id,asset_row.object_id,asset_row.clean_scan_result_id
  );
  SELECT candidate.* INTO STRICT asset_row FROM media.assets AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=grant_row.asset_id
   FOR KEY SHARE;
  IF grant_row.purpose='xms_playback_fetch' THEN
    SELECT candidate.* INTO STRICT action_row
      FROM media.playback_actions AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id
       AND candidate.id=grant_row.playback_action_id FOR UPDATE;
    action_identity:=action_row.source_session_action_id;
  ELSE action_identity:=asset_row.id;
  END IF;
  SELECT candidate.* INTO STRICT grant_row FROM media.asset_grants AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_grant_id
   FOR UPDATE;
  IF grant_row.revoked_at IS NOT NULL THEN
    payload:=media.safe_media_outbox_envelope_v1(
      p_revocation_event_id,'media.asset_grant_revoked',context_deployment,
      p_tenant_id,p_grant_id,grant_row.asset_id,p_grant_id,p_revoked_at,
      pg_catalog.jsonb_build_object(
        'grant_id',p_grant_id,'asset_id',grant_row.asset_id,
        'purpose',grant_row.purpose,'reason_code',p_reason_code,
        'site_id',p_site_id,'deployment_epoch',p_deployment_epoch
      )
    );
    payload_hash:=extensions.digest(payload,'sha256');
    IF grant_row.revocation_event_id=p_revocation_event_id
       AND grant_row.revocation_request_hash=p_revocation_request_hash
       AND grant_row.revocation_reason_code=p_reason_code
       AND grant_row.revoked_at=p_revoked_at
       AND grant_row.revoked_by=context_actor
       AND grant_row.revocation_request_id=context_request
       AND grant_row.revoked_outbox_payload_sha256=payload_hash THEN
      RETURN QUERY SELECT 'same_request_replay'::text,
        media.asset_grant_document_v1(grant_row);
      RETURN;
    END IF;
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='media asset grant revocation conflict';
  END IF;
  IF p_revoked_at<grant_row.issued_at THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='media asset grant revocation precedes issuance';
  END IF;
  payload:=media.safe_media_outbox_envelope_v1(
    p_revocation_event_id,'media.asset_grant_revoked',context_deployment,
    p_tenant_id,p_grant_id,grant_row.asset_id,p_grant_id,p_revoked_at,
    pg_catalog.jsonb_build_object(
      'grant_id',p_grant_id,'asset_id',grant_row.asset_id,
      'purpose',grant_row.purpose,'reason_code',p_reason_code,
      'site_id',p_site_id,'deployment_epoch',p_deployment_epoch
    )
  );
  payload_hash:=extensions.digest(payload,'sha256');
  PERFORM pg_catalog.set_config('app.media_asset_writer','on',true);
  UPDATE media.asset_grants SET revoked_at=p_revoked_at,
    revoked_by=context_actor,revocation_request_id=context_request,
    revocation_event_id=p_revocation_event_id,
    revocation_request_hash=p_revocation_request_hash,
    revocation_reason_code=p_reason_code,
    revoked_outbox_payload_sha256=payload_hash
  WHERE deployment_id=context_deployment AND tenant_id=p_tenant_id
    AND id=p_grant_id AND revoked_at IS NULL;
  PERFORM media.insert_media_identity_v1(
    p_tenant_id,p_revocation_event_id,'asset_grant',action_identity,p_revoked_at
  );
  PERFORM media.insert_media_outbox_v1(
    p_tenant_id,p_revocation_event_id,'media_asset_grant',p_grant_id,
    'media.asset_grant_revoked.v1',payload,p_deployment_epoch,p_revoked_at
  );
  PERFORM pg_catalog.set_config('app.media_asset_writer','',true);
  SELECT candidate.* INTO STRICT grant_row FROM media.asset_grants AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_grant_id;
  RETURN QUERY SELECT 'revoked'::text,media.asset_grant_document_v1(grant_row);
END
$function$;

CREATE FUNCTION media.retire_media_asset_v1(
  p_tenant_id uuid,p_site_id text,p_deployment_epoch bigint,p_asset_id uuid,
  p_retirement_event_id uuid,p_retirement_request_hash bytea,
  p_reason_code text,p_retired_at timestamptz
) RETURNS TABLE(decision text,asset_document jsonb)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=''
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  context_actor uuid:=private.current_actor_id();
  context_request uuid:=private.current_request_id();
  asset_row media.assets%ROWTYPE;
  authority record;
  payload bytea;
  payload_hash bytea;
BEGIN
  IF context_deployment IS NULL
     OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
     OR context_actor IS NULL OR context_request IS NULL
     OR media.runtime_caller_allowed_v1(ARRAY['svc_archive']) IS NOT TRUE
     OR p_site_id!~'^[a-z][a-z0-9-]{2,62}$' OR p_deployment_epoch<1
     OR p_asset_id IS NULL OR p_retirement_event_id IS NULL
     OR p_asset_id=p_retirement_event_id
     OR media.valid_sha256(p_retirement_request_hash) IS NOT TRUE
     OR p_reason_code!~'^[a-z][a-z0-9_]{1,62}$'
     OR NOT pg_catalog.isfinite(p_retired_at) THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid media asset retirement';
  END IF;
  SELECT candidate.* INTO asset_row FROM media.assets AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_asset_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='media asset not found';
  END IF;
  IF asset_row.state='retired' THEN
    payload:=media.safe_media_outbox_envelope_v1(
      p_retirement_event_id,'media.asset_retired',context_deployment,
      p_tenant_id,p_asset_id,NULL,p_asset_id,p_retired_at,
      pg_catalog.jsonb_build_object(
        'asset_id',p_asset_id,'reason_code',p_reason_code,
        'site_id',p_site_id,'deployment_epoch',p_deployment_epoch
      )
    );
    payload_hash:=extensions.digest(payload,'sha256');
    IF asset_row.retirement_event_id=p_retirement_event_id
       AND asset_row.retirement_request_hash=p_retirement_request_hash
       AND asset_row.retirement_reason_code=p_reason_code
       AND asset_row.retired_at=p_retired_at
       AND asset_row.retired_by=context_actor
       AND asset_row.retirement_request_id=context_request
       AND asset_row.retirement_outbox_payload_sha256=payload_hash THEN
      RETURN QUERY SELECT 'same_request_replay'::text,
        media.asset_document_v1(asset_row);
      RETURN;
    END IF;
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='media asset retirement conflict';
  END IF;
  IF media.xms_valid_write_time(p_retired_at) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid media asset retirement time';
  END IF;
  SELECT * INTO STRICT authority FROM objectstore.media_object_authority_v1(
    p_tenant_id,asset_row.object_id,asset_row.clean_scan_result_id
  );
  SELECT candidate.* INTO STRICT asset_row FROM media.assets AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_asset_id
   FOR UPDATE;
  IF asset_row.state='retired' THEN
    payload:=media.safe_media_outbox_envelope_v1(
      p_retirement_event_id,'media.asset_retired',context_deployment,
      p_tenant_id,p_asset_id,NULL,p_asset_id,p_retired_at,
      pg_catalog.jsonb_build_object(
        'asset_id',p_asset_id,'reason_code',p_reason_code,
        'site_id',p_site_id,'deployment_epoch',p_deployment_epoch
      )
    );
    payload_hash:=extensions.digest(payload,'sha256');
    IF asset_row.retirement_event_id=p_retirement_event_id
       AND asset_row.retirement_request_hash=p_retirement_request_hash
       AND asset_row.retirement_reason_code=p_reason_code
       AND asset_row.retired_at=p_retired_at
       AND asset_row.retired_by=context_actor
       AND asset_row.retirement_request_id=context_request
       AND asset_row.retirement_outbox_payload_sha256=payload_hash THEN
      RETURN QUERY SELECT 'same_request_replay'::text,
        media.asset_document_v1(asset_row);
      RETURN;
    END IF;
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='media asset retirement conflict';
  END IF;
  IF authority.legal_hold
     OR (authority.retention_until IS NOT NULL
       AND authority.retention_until>p_retired_at)
     OR EXISTS (
       SELECT 1 FROM media.asset_grants AS grant_row
        WHERE grant_row.deployment_id=context_deployment
          AND grant_row.tenant_id=p_tenant_id
          AND grant_row.asset_id=p_asset_id
          AND grant_row.revoked_at IS NULL
          AND grant_row.expires_at>p_retired_at
     ) THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='retention, legal hold, or active grant forbids retirement';
  END IF;
  payload:=media.safe_media_outbox_envelope_v1(
    p_retirement_event_id,'media.asset_retired',context_deployment,
    p_tenant_id,p_asset_id,NULL,p_asset_id,p_retired_at,
    pg_catalog.jsonb_build_object(
      'asset_id',p_asset_id,'reason_code',p_reason_code,
      'site_id',p_site_id,'deployment_epoch',p_deployment_epoch
    )
  );
  payload_hash:=extensions.digest(payload,'sha256');
  PERFORM pg_catalog.set_config('app.media_asset_writer','on',true);
  UPDATE media.assets SET state='retired',retired_at=p_retired_at,
    retired_by=context_actor,retirement_request_id=context_request,
    retirement_event_id=p_retirement_event_id,
    retirement_request_hash=p_retirement_request_hash,
    retirement_reason_code=p_reason_code,
    retirement_outbox_payload_sha256=payload_hash
  WHERE deployment_id=context_deployment AND tenant_id=p_tenant_id
    AND id=p_asset_id AND state='active';
  PERFORM media.insert_media_identity_v1(
    p_tenant_id,p_retirement_event_id,'media_asset',p_asset_id,p_retired_at
  );
  PERFORM media.insert_media_outbox_v1(
    p_tenant_id,p_retirement_event_id,'media_asset',p_asset_id,
    'media.asset_retired.v1',payload,p_deployment_epoch,p_retired_at
  );
  PERFORM pg_catalog.set_config('app.media_asset_writer','',true);
  SELECT candidate.* INTO STRICT asset_row FROM media.assets AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_asset_id;
  RETURN QUERY SELECT 'retired'::text,media.asset_document_v1(asset_row);
END
$function$;


CREATE FUNCTION media.accept_playback_action_v1(
  p_tenant_id uuid,p_site_id text,p_deployment_epoch bigint,
  p_playback_action_id uuid,p_source_session_action_id uuid,p_session_id uuid,
  p_asset_id uuid,p_request_event_id uuid,p_idempotency_key text,
  p_request_hash bytea,p_action_document jsonb,p_accepted_at timestamptz
) RETURNS TABLE(decision text,playback_document jsonb)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=''
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  authority record;
  session_authority record;
  asset_row media.assets%ROWTYPE;
  stored media.playback_actions%ROWTYPE;
  payload bytea;
  payload_hash bytea;
  locked_selector text;
BEGIN
  IF context_deployment IS NULL
     OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
     OR private.current_actor_id() IS NULL OR private.current_request_id() IS NULL
     OR media.runtime_caller_allowed_v1(ARRAY['svc_media_gateway']) IS NOT TRUE
     OR p_site_id!~'^[a-z][a-z0-9-]{2,62}$' OR p_deployment_epoch<1
     OR p_playback_action_id IS NULL OR p_source_session_action_id IS NULL
     OR p_session_id IS NULL OR p_asset_id IS NULL OR p_request_event_id IS NULL
     OR (SELECT pg_catalog.count(DISTINCT value)
           FROM pg_catalog.unnest(ARRAY[
             p_playback_action_id,p_source_session_action_id,p_session_id,
             p_asset_id,p_request_event_id
           ]) AS value)<>5
     OR p_idempotency_key!~'^idem_[A-Za-z0-9_-]{15,123}$'
     OR pg_catalog.octet_length(p_idempotency_key) NOT BETWEEN 20 AND 128
     OR media.valid_sha256(p_request_hash) IS NOT TRUE
     OR media.valid_playback_action_document_v1(p_action_document) IS NOT TRUE
     OR NOT pg_catalog.isfinite(p_accepted_at)
     OR p_action_document->>'playback_action_id'
          IS DISTINCT FROM p_playback_action_id::text
     OR p_action_document->>'source_session_action_id'
          IS DISTINCT FROM p_source_session_action_id::text
     OR p_action_document->>'session_id' IS DISTINCT FROM p_session_id::text
     OR p_action_document->>'asset_id' IS DISTINCT FROM p_asset_id::text THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid playback action acceptance';
  END IF;

  FOR locked_selector IN
    SELECT selector FROM (VALUES
      ('action-id:'||p_playback_action_id::text),
      ('action-idempotency:'||p_idempotency_key),
      ('event-id:'||p_request_event_id::text)
    ) AS selectors(selector) ORDER BY selector
  LOOP
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
      context_deployment::text||':'||p_tenant_id::text||':'||locked_selector,
      491889588020700002::bigint
    ));
  END LOOP;
  SELECT candidate.* INTO stored FROM media.playback_actions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND (candidate.id=p_playback_action_id
       OR candidate.idempotency_key=p_idempotency_key
       OR candidate.request_event_id=p_request_event_id)
   ORDER BY candidate.id LIMIT 1 FOR UPDATE;
  IF FOUND THEN
    IF stored.id=p_playback_action_id
       AND stored.source_session_action_id=p_source_session_action_id
       AND stored.session_id=p_session_id AND stored.asset_id=p_asset_id
       AND stored.request_event_id=p_request_event_id
       AND stored.idempotency_key=p_idempotency_key
       AND stored.request_hash=p_request_hash
       AND stored.action_document=p_action_document
       AND stored.site_id=p_site_id
       AND stored.deployment_epoch=p_deployment_epoch
       AND stored.accepted_at=p_accepted_at THEN
      RETURN QUERY SELECT 'same_request_replay'::text,
        media.playback_action_document_v1(stored);
      RETURN;
    END IF;
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback action idempotency conflict';
  END IF;
  IF media.xms_valid_write_time(p_accepted_at) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid playback action acceptance time';
  END IF;

  SELECT * INTO STRICT session_authority
    FROM media.assert_playback_session_authority_v1(
      p_tenant_id,p_source_session_action_id,p_session_id,p_site_id,
      p_deployment_epoch
    );
  SELECT candidate.* INTO asset_row FROM media.assets AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_asset_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='media asset not found';
  END IF;
  SELECT * INTO STRICT authority FROM objectstore.media_object_authority_v1(
    p_tenant_id,asset_row.object_id,asset_row.clean_scan_result_id
  );
  SELECT candidate.* INTO STRICT asset_row FROM media.assets AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_asset_id
   FOR KEY SHARE;
  IF asset_row.state<>'active'
     OR asset_row.content_sha256<>authority.content_sha256
     OR asset_row.detected_mime<>authority.detected_mime
     OR asset_row.media_kind<>p_action_document->>'media_kind'
     OR asset_row.policy_snapshot_id<>
          (p_action_document->>'policy_snapshot_id')::uuid
     OR (asset_row.media_kind='audio'
       AND session_authority.session_media_kind NOT IN ('audio','audio_video'))
     OR (asset_row.media_kind='video'
       AND session_authority.session_media_kind NOT IN ('video','audio_video'))
     OR (asset_row.media_kind='audio_video'
       AND session_authority.session_media_kind<>'audio_video') THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback asset compatibility conflict';
  END IF;

  payload:=media.safe_media_outbox_envelope_v1(
    p_request_event_id,'media.playback_requested',context_deployment,
    p_tenant_id,p_playback_action_id,p_session_id,p_source_session_action_id,
    p_accepted_at,pg_catalog.jsonb_build_object(
      'playback_action_id',p_playback_action_id,
      'source_session_action_id',p_source_session_action_id,
      'session_id',p_session_id,'asset_id',p_asset_id,
      'media_kind',asset_row.media_kind,
      'policy_snapshot_id',asset_row.policy_snapshot_id,
      'authorization_evidence_id',
        p_action_document->>'authorization_evidence_id',
      'site_id',p_site_id,'deployment_epoch',p_deployment_epoch
    )
  );
  payload_hash:=extensions.digest(payload,'sha256');
  PERFORM pg_catalog.set_config('app.media_playback_writer','on',true);
  INSERT INTO media.playback_actions(
    deployment_id,tenant_id,id,source_session_action_id,session_id,asset_id,
    request_event_id,idempotency_key,request_hash,action_document,provider_id,
    profile_id,media_kind,policy_snapshot_id,site_id,deployment_epoch,state,
    version,reconciliation_required,request_outbox_payload_sha256,
    accepted_at,updated_at
  ) VALUES(
    context_deployment,p_tenant_id,p_playback_action_id,
    p_source_session_action_id,p_session_id,p_asset_id,p_request_event_id,
    p_idempotency_key,p_request_hash,p_action_document,
    session_authority.provider_id,session_authority.profile_id,
    asset_row.media_kind,asset_row.policy_snapshot_id,p_site_id,
    p_deployment_epoch,'accepted',1,false,payload_hash,
    p_accepted_at,p_accepted_at
  );
  PERFORM media.insert_media_identity_v1(
    p_tenant_id,p_playback_action_id,'playback_action',
    p_source_session_action_id,p_accepted_at
  );
  PERFORM media.insert_media_identity_v1(
    p_tenant_id,p_request_event_id,'playback_event',
    p_source_session_action_id,p_accepted_at
  );
  PERFORM media.insert_media_outbox_v1(
    p_tenant_id,p_request_event_id,'media_playback',p_playback_action_id,
    'media.playback_requested.v1',payload,p_deployment_epoch,p_accepted_at
  );
  PERFORM pg_catalog.set_config('app.media_playback_writer','',true);
  SELECT candidate.* INTO STRICT stored FROM media.playback_actions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_playback_action_id;
  RETURN QUERY SELECT 'accepted'::text,
    media.playback_action_document_v1(stored);
END
$function$;

CREATE FUNCTION media.request_playback_operation_v1(
  p_tenant_id uuid,p_site_id text,p_deployment_epoch bigint,
  p_operation_id uuid,p_playback_action_id uuid,p_request_event_id uuid,
  p_result_event_id uuid,p_operation_kind text,p_idempotency_key text,
  p_request_hash bytea,p_claim_hash bytea,p_request_document jsonb,
  p_requested_at timestamptz
) RETURNS TABLE(decision text,operation_document jsonb)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=''
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  action_row media.playback_actions%ROWTYPE;
  asset_row media.assets%ROWTYPE;
  stored media.playback_operations%ROWTYPE;
  authority record;
  payload bytea;
  payload_hash bytea;
  grant_id_value uuid;
  next_state text;
  locked_selector text;
BEGIN
  IF context_deployment IS NULL
     OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
     OR private.current_actor_id() IS NULL OR private.current_request_id() IS NULL
     OR media.runtime_caller_allowed_v1(ARRAY['svc_media_gateway']) IS NOT TRUE
     OR p_site_id!~'^[a-z][a-z0-9-]{2,62}$' OR p_deployment_epoch<1
     OR p_operation_id IS NULL OR p_playback_action_id IS NULL
     OR p_request_event_id IS NULL OR p_result_event_id IS NULL
     OR (SELECT pg_catalog.count(DISTINCT value)
           FROM pg_catalog.unnest(ARRAY[
             p_operation_id,p_playback_action_id,p_request_event_id,
             p_result_event_id
           ]) AS value)<>4
     OR p_operation_kind NOT IN ('play','query','stop')
     OR p_idempotency_key!~'^idem_[A-Za-z0-9_-]{15,123}$'
     OR pg_catalog.octet_length(p_idempotency_key) NOT BETWEEN 20 AND 128
     OR media.valid_sha256(p_request_hash) IS NOT TRUE
     OR media.valid_sha256(p_claim_hash) IS NOT TRUE
     OR media.valid_playback_operation_document_v1(p_request_document)
          IS NOT TRUE
     OR p_request_document->>'operation_id' IS DISTINCT FROM p_operation_id::text
     OR p_request_document->>'playback_action_id'
          IS DISTINCT FROM p_playback_action_id::text
     OR p_request_document->>'asset_id' IS NULL
     OR p_request_document->>'operation' IS DISTINCT FROM p_operation_kind
     OR NOT pg_catalog.isfinite(p_requested_at) THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid playback operation request';
  END IF;
  -- Validate canonical write time before consulting a stored row. Exact
  -- response-loss replay relaxes immutability only for a later, still-bounded
  -- enqueue timestamp; it must never become a far-future validation bypass.
  IF media.xms_valid_write_time(p_requested_at) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid playback operation request time';
  END IF;
  grant_id_value:=NULLIF(p_request_document->>'grant_id','')::uuid;
  -- Serialize every durable operation/event selector before mutable effect
  -- authority, making exact broker replays independent of current state.
  FOR locked_selector IN
    SELECT selector FROM (VALUES
      ('operation-id:'||p_operation_id::text),
      ('operation-idempotency:'||p_playback_action_id::text||':'||p_idempotency_key),
      ('event-id:'||p_request_event_id::text),
      ('event-id:'||p_result_event_id::text)
    ) AS selectors(selector) ORDER BY selector
  LOOP
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
      context_deployment::text||':'||p_tenant_id::text||':'||locked_selector,
      491889588020700003::bigint
    ));
  END LOOP;
  SELECT candidate.* INTO stored FROM media.playback_operations AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND (candidate.id=p_operation_id
       OR candidate.request_event_id=p_request_event_id
       OR candidate.result_event_id=p_result_event_id
       OR (candidate.playback_action_id=p_playback_action_id
         AND candidate.idempotency_key=p_idempotency_key))
   ORDER BY candidate.id LIMIT 1 FOR UPDATE;
  IF FOUND THEN
    IF stored.id=p_operation_id
       AND stored.playback_action_id=p_playback_action_id
       AND stored.request_event_id=p_request_event_id
       AND stored.result_event_id=p_result_event_id
       AND stored.operation_kind=p_operation_kind
       AND stored.idempotency_key=p_idempotency_key
       AND stored.request_hash=p_request_hash AND stored.claim_hash=p_claim_hash
       AND stored.request_document=p_request_document
       AND stored.site_id=p_site_id
       AND stored.deployment_epoch=p_deployment_epoch
       -- OccurredAt is enqueue metadata, not part of the immutable request
       -- hash. After a committed response is lost, a later orchestration
       -- retry must recover the original row without mutating its timestamp;
       -- an earlier caller timestamp is still a rollback/conflict attempt.
       AND stored.requested_at<=p_requested_at THEN
      RETURN QUERY SELECT 'same_request_replay'::text,
        media.playback_operation_document_v1(stored);
      RETURN;
    END IF;
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback operation idempotency conflict';
  END IF;
  SELECT candidate.* INTO action_row FROM media.playback_actions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_playback_action_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='playback action not found';
  END IF;
  PERFORM 1 FROM media.assert_playback_session_authority_v1(
    p_tenant_id,action_row.source_session_action_id,action_row.session_id,
    p_site_id,p_deployment_epoch
  );
  SELECT candidate.* INTO STRICT asset_row FROM media.assets AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=action_row.asset_id;
  SELECT * INTO STRICT authority FROM objectstore.media_object_authority_v1(
    p_tenant_id,asset_row.object_id,asset_row.clean_scan_result_id
  );
  SELECT candidate.* INTO STRICT asset_row FROM media.assets AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=action_row.asset_id
   FOR KEY SHARE;
  SELECT candidate.* INTO STRICT action_row
    FROM media.playback_actions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_playback_action_id
   FOR UPDATE;
  IF asset_row.state<>'active'
     OR asset_row.content_sha256<>authority.content_sha256
     OR action_row.site_id<>p_site_id
     OR action_row.deployment_epoch<>p_deployment_epoch
     OR p_request_document->>'asset_id'
          IS DISTINCT FROM action_row.asset_id::text
     OR action_row.version<>(p_request_document->>'expected_action_version')::bigint
     OR (p_operation_kind='play' AND action_row.state<>'accepted')
     OR (p_operation_kind='query'
       AND action_row.state NOT IN (
         'play_executing','playing','stop_executing','unknown'
       ))
     OR (p_operation_kind='stop' AND action_row.state<>'playing') THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback operation action fence conflict';
  END IF;
  IF p_operation_kind IN ('query','stop') AND grant_id_value IS NOT NULL THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='query or stop cannot carry a grant';
  ELSIF p_operation_kind='play' AND (
    grant_id_value=p_tenant_id OR grant_id_value=p_operation_id
    OR grant_id_value=p_playback_action_id
    OR grant_id_value=p_request_event_id OR grant_id_value=p_result_event_id
    OR grant_id_value=action_row.asset_id
    OR grant_id_value=action_row.source_session_action_id
    OR grant_id_value=action_row.session_id
  ) THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='planned playback grant identity conflicts';
  END IF;
  IF EXISTS (
    SELECT 1 FROM media.playback_operations AS unresolved
     WHERE unresolved.deployment_id=context_deployment
       AND unresolved.tenant_id=p_tenant_id
       AND unresolved.playback_action_id=p_playback_action_id
       AND unresolved.state IN ('pending','executing','unknown')
  ) THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback action has an unresolved operation';
  END IF;

  payload:=media.safe_media_outbox_envelope_v1(
    p_request_event_id,'media.playback_operation_requested',
    context_deployment,p_tenant_id,p_playback_action_id,action_row.session_id,
    action_row.request_event_id,p_requested_at,pg_catalog.jsonb_build_object(
      'operation_id',p_operation_id,
      'playback_action_id',p_playback_action_id,
      'asset_id',action_row.asset_id,
      'operation',p_operation_kind,'grant_id',grant_id_value,
      'expected_action_version',action_row.version,
      'site_id',p_site_id,'deployment_epoch',p_deployment_epoch
    )
  );
  payload_hash:=extensions.digest(payload,'sha256');
  next_state:=CASE p_operation_kind WHEN 'play' THEN 'play_pending'
    WHEN 'stop' THEN 'stop_pending' ELSE action_row.state END;
  PERFORM pg_catalog.set_config('app.media_playback_writer','on',true);
  INSERT INTO media.playback_operations(
    deployment_id,tenant_id,id,playback_action_id,asset_id,grant_id,
    request_event_id,result_event_id,operation_kind,idempotency_key,
    request_hash,claim_hash,request_document,site_id,deployment_epoch,
    action_fence_version,state,request_outbox_payload_sha256,
    requested_at,updated_at
  ) VALUES(
    -- A play grant is deliberately not required or created here. Its planned
    -- UUID remains in request_document and the outbox; claim v2 binds it JIT.
    context_deployment,p_tenant_id,p_operation_id,p_playback_action_id,
    action_row.asset_id,NULL,p_request_event_id,p_result_event_id,p_operation_kind,
    p_idempotency_key,p_request_hash,p_claim_hash,p_request_document,p_site_id,
    p_deployment_epoch,action_row.version+1,'pending',payload_hash,
    p_requested_at,p_requested_at
  );
  UPDATE media.playback_actions SET state=next_state,version=version+1,
    last_operation_id=p_operation_id,updated_at=p_requested_at
  WHERE deployment_id=context_deployment AND tenant_id=p_tenant_id
    AND id=p_playback_action_id;
  PERFORM media.insert_media_identity_v1(
    p_tenant_id,p_operation_id,'playback_operation',
    action_row.source_session_action_id,p_requested_at
  );
  PERFORM media.insert_media_identity_v1(
    p_tenant_id,p_request_event_id,'playback_event',
    action_row.source_session_action_id,p_requested_at
  );
  PERFORM media.insert_media_identity_v1(
    p_tenant_id,p_result_event_id,'playback_event',
    action_row.source_session_action_id,p_requested_at
  );
  PERFORM media.insert_media_outbox_v1(
    p_tenant_id,p_request_event_id,'media_playback',p_playback_action_id,
    'media.playback_operation_requested.v1',payload,p_deployment_epoch,
    p_requested_at
  );
  PERFORM pg_catalog.set_config('app.media_playback_writer','',true);
  SELECT candidate.* INTO STRICT stored FROM media.playback_operations AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_operation_id;
  RETURN QUERY SELECT 'requested'::text,
    media.playback_operation_document_v1(stored);
END
$function$;

CREATE FUNCTION media.claim_playback_operation_v1(
  p_tenant_id uuid,p_site_id text,p_deployment_epoch bigint,
  p_operation_id uuid,p_request_event_id uuid,p_claim_hash bytea,
  p_claimed_at timestamptz
) RETURNS TABLE(
  decision text,work_document jsonb,result_document jsonb,
  completed_at timestamptz
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=''
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  operation_row media.playback_operations%ROWTYPE;
  action_row media.playback_actions%ROWTYPE;
  asset_row media.assets%ROWTYPE;
  grant_row media.asset_grants%ROWTYPE;
  authority record;
BEGIN
  IF context_deployment IS NULL
     OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
     OR private.current_actor_id() IS NULL OR private.current_request_id() IS NULL
     OR media.runtime_caller_allowed_v1(ARRAY['svc_media_gateway']) IS NOT TRUE
     OR p_site_id!~'^[a-z][a-z0-9-]{2,62}$' OR p_deployment_epoch<1
     OR p_operation_id IS NULL OR p_request_event_id IS NULL
     OR p_operation_id=p_request_event_id
     OR media.valid_sha256(p_claim_hash) IS NOT TRUE
     OR NOT pg_catalog.isfinite(p_claimed_at) THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid playback operation claim';
  END IF;
  SELECT candidate.* INTO operation_row FROM media.playback_operations AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_operation_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='playback operation not found';
  END IF;
  IF operation_row.site_id<>p_site_id
     OR operation_row.deployment_epoch<>p_deployment_epoch
     OR operation_row.request_event_id<>p_request_event_id
     OR operation_row.claim_hash<>p_claim_hash THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback operation claim fence conflict';
  END IF;
  -- These outcomes cannot cause another provider effect and must remain
  -- replayable even after asset, grant, or session authority changes.
  IF operation_row.state IN ('completed','unknown') THEN
    SELECT candidate.* INTO STRICT action_row
      FROM media.playback_actions AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id
       AND candidate.id=operation_row.playback_action_id;
  END IF;
  IF operation_row.state='completed' THEN
    RETURN QUERY SELECT 'completed_replay'::text,
      media.playback_work_document_v1(operation_row,action_row),
      operation_row.result_document,operation_row.completed_at;
    RETURN;
  ELSIF operation_row.state='unknown' THEN
    RETURN QUERY SELECT 'in_flight_unknown'::text,
      media.playback_work_document_v1(operation_row,action_row),NULL::jsonb,
      NULL::timestamptz;
    RETURN;
  END IF;
  IF operation_row.state NOT IN ('pending','executing') THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback operation is not claimable';
  END IF;

  -- A duplicate claim after an effect may have escaped serial response
  -- delivery. Mark it unknown without re-authorizing or repeating the effect.
  IF operation_row.state='executing' THEN
    SELECT candidate.* INTO STRICT action_row
      FROM media.playback_actions AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id
       AND candidate.id=operation_row.playback_action_id FOR UPDATE;
    SELECT candidate.* INTO STRICT operation_row
      FROM media.playback_operations AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id AND candidate.id=p_operation_id
     FOR UPDATE;
    IF operation_row.site_id<>p_site_id
       OR operation_row.deployment_epoch<>p_deployment_epoch
       OR operation_row.request_event_id<>p_request_event_id
       OR operation_row.claim_hash<>p_claim_hash THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='playback operation claim fence conflict';
    END IF;
    IF operation_row.state='completed' THEN
      RETURN QUERY SELECT 'completed_replay'::text,
        media.playback_work_document_v1(operation_row,action_row),
        operation_row.result_document,operation_row.completed_at;
      RETURN;
    ELSIF operation_row.state='unknown' THEN
      RETURN QUERY SELECT 'in_flight_unknown'::text,
        media.playback_work_document_v1(operation_row,action_row),NULL::jsonb,
        NULL::timestamptz;
      RETURN;
    END IF;
    IF operation_row.state<>'executing'
       OR action_row.last_operation_id IS DISTINCT FROM operation_row.id
       OR action_row.version<>operation_row.action_fence_version
       OR p_claimed_at<operation_row.updated_at
       OR media.xms_valid_write_time(p_claimed_at) IS NOT TRUE THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='playback duplicate claim causal fence conflict';
    END IF;
    PERFORM pg_catalog.set_config('app.media_playback_writer','on',true);
    UPDATE media.playback_operations SET state='unknown',
      action_fence_version=action_fence_version+1,updated_at=p_claimed_at
     WHERE deployment_id=context_deployment AND tenant_id=p_tenant_id
       AND id=p_operation_id AND state='executing';
    UPDATE media.playback_actions SET state='unknown',version=version+1,
      reconciliation_required=true,canonical_error='playback_outcome_unknown',
      updated_at=p_claimed_at
     WHERE deployment_id=context_deployment AND tenant_id=p_tenant_id
       AND id=operation_row.playback_action_id
       AND last_operation_id=operation_row.id
       AND version=operation_row.action_fence_version;
    IF NOT FOUND THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='playback duplicate claim lost causal fence';
    END IF;
    PERFORM pg_catalog.set_config('app.media_playback_writer','',true);
    SELECT candidate.* INTO STRICT operation_row
      FROM media.playback_operations AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id AND candidate.id=p_operation_id;
    RETURN QUERY SELECT 'in_flight_unknown'::text,
      media.playback_work_document_v1(operation_row,action_row),NULL::jsonb,
      NULL::timestamptz;
    RETURN;
  END IF;

  IF media.xms_valid_write_time(p_claimed_at) IS NOT TRUE
     OR p_claimed_at<operation_row.requested_at THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid playback operation claim time';
  END IF;
  SELECT candidate.* INTO STRICT action_row FROM media.playback_actions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.id=operation_row.playback_action_id;
  PERFORM 1 FROM media.assert_playback_session_authority_v1(
    p_tenant_id,action_row.source_session_action_id,action_row.session_id,
    p_site_id,p_deployment_epoch
  );
  SELECT candidate.* INTO STRICT asset_row FROM media.assets AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=action_row.asset_id;
  SELECT * INTO STRICT authority FROM objectstore.media_object_authority_v1(
    p_tenant_id,asset_row.object_id,asset_row.clean_scan_result_id
  );
  SELECT candidate.* INTO STRICT asset_row FROM media.assets AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=action_row.asset_id
   FOR KEY SHARE;
  SELECT candidate.* INTO STRICT action_row FROM media.playback_actions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.id=operation_row.playback_action_id FOR UPDATE;
  IF operation_row.operation_kind='play'
     AND operation_row.grant_id IS NULL THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='playback operation requires the JIT grant claim';
  END IF;
  IF operation_row.grant_id IS NOT NULL THEN
    SELECT candidate.* INTO STRICT grant_row FROM media.asset_grants AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id AND candidate.id=operation_row.grant_id
     FOR KEY SHARE;
    IF grant_row.asset_id<>operation_row.asset_id
       OR grant_row.playback_action_id<>operation_row.playback_action_id
       OR grant_row.purpose<>'xms_playback_fetch'
       OR grant_row.revoked_at IS NOT NULL OR grant_row.expires_at<=p_claimed_at THEN
      RAISE EXCEPTION USING ERRCODE='42501',
        MESSAGE='playback operation grant expired, revoked, or conflicting';
    END IF;
  END IF;
  SELECT candidate.* INTO STRICT operation_row
    FROM media.playback_operations AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_operation_id
   FOR UPDATE;
  IF operation_row.site_id<>p_site_id
     OR operation_row.deployment_epoch<>p_deployment_epoch
     OR operation_row.request_event_id<>p_request_event_id
     OR operation_row.claim_hash<>p_claim_hash
     OR operation_row.state<>'pending'
     OR action_row.last_operation_id IS DISTINCT FROM operation_row.id
     OR action_row.version<>operation_row.action_fence_version THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback operation claim causal fence conflict';
  END IF;
  PERFORM pg_catalog.set_config('app.media_playback_writer','on',true);
  UPDATE media.playback_operations SET state='executing',
    action_fence_version=action_fence_version+1,
    claimed_at=p_claimed_at,updated_at=p_claimed_at
  WHERE deployment_id=context_deployment AND tenant_id=p_tenant_id
    AND id=p_operation_id AND state='pending'
    AND action_fence_version=action_row.version;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback operation claim lost causal fence';
  END IF;
  UPDATE media.playback_actions SET
    state=CASE operation_row.operation_kind WHEN 'play' THEN 'play_executing'
      WHEN 'stop' THEN 'stop_executing' ELSE state END,
    version=version+1,updated_at=p_claimed_at
  WHERE deployment_id=context_deployment AND tenant_id=p_tenant_id
    AND id=operation_row.playback_action_id
    AND last_operation_id=operation_row.id
    AND version=operation_row.action_fence_version;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback action claim lost causal fence';
  END IF;
  PERFORM pg_catalog.set_config('app.media_playback_writer','',true);
  SELECT candidate.* INTO STRICT operation_row
    FROM media.playback_operations AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_operation_id;
  RETURN QUERY SELECT 'claimed'::text,
    media.playback_work_document_v1(operation_row,action_row),NULL::jsonb,
    NULL::timestamptz;
END
$function$;

-- P1 recovery correction for an unreleased migration: playback grants are
-- issued just in time, not from the broker event timestamp. This RPC accepts
-- only digest-only persistence material. Raw bearer material and caller-owned
-- grant/claim timestamps are deliberately absent from the signature.
CREATE FUNCTION media.claim_playback_operation_with_jit_grant_v2(
  p_tenant_id uuid,p_site_id text,p_deployment_epoch bigint,
  p_operation_id uuid,p_playback_action_id uuid,p_asset_id uuid,
  p_request_event_id uuid,p_claim_hash bytea,p_planned_grant_id uuid,
  p_secret_digest_sha256 bytea,p_secret_format_version text,
  p_hmac_key_version integer,p_grant_request_hash bytea,
  p_grant_idempotency_key text
) RETURNS TABLE(
  decision text,work_document jsonb,result_document jsonb,
  completed_at timestamptz
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path='' SET TimeZone='UTC'
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  context_actor uuid:=private.current_actor_id();
  context_request uuid:=private.current_request_id();
  operation_row media.playback_operations%ROWTYPE;
  action_row media.playback_actions%ROWTYPE;
  grant_row media.asset_grants%ROWTYPE;
  source_action_row media.session_actions%ROWTYPE;
  session_row media.sessions%ROWTYPE;
  lifecycle_row media.session_lifecycle%ROWTYPE;
  asset_row media.assets%ROWTYPE;
  issue_decision text;
  issue_document jsonb;
  definitive_conflict boolean;
  claim_time timestamptz:=pg_catalog.date_trunc(
    'microseconds',pg_catalog.statement_timestamp()
  );
  grant_expires_at timestamptz;
  requested_payload bytea;
  pre_effect_result jsonb;
  pre_effect_result_hash bytea;
  pre_effect_result_payload bytea;
  pre_effect_result_payload_hash bytea;
  revocation_payload bytea;
  revocation_payload_hash bytea;
  unknown_revocation_request_hash bytea;
  revocation_seed bytea;
  revocation_hex text;
  unknown_revocation_event_id uuid;
BEGIN
  grant_expires_at:=claim_time+interval '15 minutes';
  IF context_deployment IS NULL
     OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
     OR context_actor IS NULL OR context_request IS NULL
     OR media.runtime_caller_allowed_v1(ARRAY['svc_media_gateway']) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='invalid JIT playback operation claim authority';
  END IF;
  IF p_site_id!~'^[a-z][a-z0-9-]{2,62}$' OR p_deployment_epoch<1
     OR p_operation_id IS NULL OR p_playback_action_id IS NULL
     OR p_asset_id IS NULL OR p_request_event_id IS NULL
     OR p_planned_grant_id IS NULL
     OR p_operation_id IN (
       p_playback_action_id,p_asset_id,p_request_event_id,p_planned_grant_id
     )
     OR p_planned_grant_id IN (
       p_tenant_id,p_playback_action_id,p_asset_id,p_request_event_id
     )
     OR media.valid_sha256(p_claim_hash) IS NOT TRUE
     OR media.valid_sha256(p_secret_digest_sha256) IS NOT TRUE
     OR p_secret_format_version<>'v1'
     OR p_hmac_key_version NOT BETWEEN 1 AND 2147483647
     OR media.valid_sha256(p_grant_request_hash) IS NOT TRUE
     OR p_grant_idempotency_key!~'^idem_[A-Za-z0-9_-]{15,123}$'
     OR pg_catalog.octet_length(p_grant_idempotency_key)
          NOT BETWEEN 20 AND 128
     OR NOT pg_catalog.isfinite(claim_time) THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid JIT playback operation claim';
  END IF;

  -- Share the request RPC's exact operation selector. This closes the
  -- response-loss race before any grant is issued and keeps concurrent v2
  -- callers from minting more than one durable capability.
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
    context_deployment::text||':'||p_tenant_id::text
      ||':operation-id:'||p_operation_id::text,
    491889588020700003::bigint
  ));
  SELECT candidate.* INTO operation_row
    FROM media.playback_operations AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_operation_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P0002',
      MESSAGE='playback operation not found';
  END IF;
  IF operation_row.playback_action_id<>p_playback_action_id
     OR operation_row.asset_id<>p_asset_id
     OR operation_row.request_event_id<>p_request_event_id
     OR operation_row.claim_hash<>p_claim_hash
     OR operation_row.site_id<>p_site_id
     OR operation_row.deployment_epoch<>p_deployment_epoch
     OR operation_row.operation_kind<>'play'
     OR media.valid_playback_operation_document_v1(
          operation_row.request_document
        ) IS NOT TRUE
     OR operation_row.request_document->>'operation_id'
          IS DISTINCT FROM p_operation_id::text
     OR operation_row.request_document->>'playback_action_id'
          IS DISTINCT FROM p_playback_action_id::text
     OR operation_row.request_document->>'asset_id'
          IS DISTINCT FROM p_asset_id::text
     OR operation_row.request_document->>'operation' IS DISTINCT FROM 'play'
     OR operation_row.request_document->>'grant_id'
          IS DISTINCT FROM p_planned_grant_id::text
     OR (operation_row.state='pending'
       AND (operation_row.request_document->>'expected_action_version')::bigint
            <>operation_row.action_fence_version-1)
     OR (operation_row.state='pending'
       AND operation_row.pinned_hmac_key_version
             IS DISTINCT FROM p_hmac_key_version)
     OR (operation_row.grant_id IS NOT NULL
       AND operation_row.grant_id<>p_planned_grant_id) THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='JIT playback operation identity fence conflict';
  END IF;

  -- A non-pending v2 operation must already own the exact digest-only grant
  -- material. Validate it before returning any terminal or in-flight replay.
  IF operation_row.state<>'pending' AND operation_row.grant_id IS NOT NULL THEN
    SELECT candidate.* INTO grant_row FROM media.asset_grants AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id
       AND candidate.id=p_planned_grant_id;
    IF NOT FOUND OR operation_row.grant_id IS NULL
       OR grant_row.asset_id<>p_asset_id
       OR grant_row.playback_action_id<>p_playback_action_id
       OR grant_row.purpose<>'xms_playback_fetch'
       OR grant_row.secret_digest_sha256<>p_secret_digest_sha256
       OR grant_row.secret_format_version<>p_secret_format_version
       OR grant_row.hmac_key_version<>p_hmac_key_version
       OR grant_row.request_hash<>p_grant_request_hash
       OR grant_row.idempotency_key<>p_grant_idempotency_key
       OR grant_row.site_id<>p_site_id
       OR grant_row.deployment_epoch<>p_deployment_epoch
       OR grant_row.max_accesses<>1
       OR grant_row.expires_at<>grant_row.issued_at+interval '15 minutes' THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='JIT playback grant material fence conflict';
    END IF;
  END IF;
  IF operation_row.state<>'pending' AND operation_row.grant_id IS NULL
     AND NOT (
       operation_row.state='completed'
       AND operation_row.result_document->>'outcome'='failed'
       AND operation_row.result_document->>'playback_state'='failed'
       AND operation_row.result_document->>'canonical_error'=
             'media_state_conflict'
       AND operation_row.result_document->>'reconciliation_required'='false'
     ) THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='JIT playback operation is missing its durable grant';
  END IF;

  IF operation_row.state IN ('completed','unknown') THEN
    SELECT candidate.* INTO STRICT action_row
      FROM media.playback_actions AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id
       AND candidate.id=p_playback_action_id;
    IF operation_row.state='completed' THEN
      RETURN QUERY SELECT 'completed_replay'::text,
        media.playback_work_document_v1(operation_row,action_row),
        operation_row.result_document,operation_row.completed_at;
    ELSE
      RETURN QUERY SELECT 'in_flight_unknown'::text,
        media.playback_work_document_v1(operation_row,action_row),
        NULL::jsonb,NULL::timestamptz;
    END IF;
    RETURN;
  END IF;
  IF operation_row.state NOT IN ('pending','executing') THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='JIT playback operation is not claimable';
  END IF;

  -- A committed executing row means a provider effect may already have
  -- escaped response delivery. Never issue or repeat an effect. Move both
  -- projections to unknown and revoke the one-use fetch grant atomically.
  IF operation_row.state='executing' THEN
    SELECT candidate.* INTO STRICT action_row
      FROM media.playback_actions AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id
       AND candidate.id=p_playback_action_id FOR UPDATE;
    SELECT candidate.* INTO STRICT operation_row
      FROM media.playback_operations AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id AND candidate.id=p_operation_id
     FOR UPDATE;
    IF operation_row.state IN ('completed','unknown') THEN
      IF operation_row.state='completed' THEN
        RETURN QUERY SELECT 'completed_replay'::text,
          media.playback_work_document_v1(operation_row,action_row),
          operation_row.result_document,operation_row.completed_at;
      ELSE
        RETURN QUERY SELECT 'in_flight_unknown'::text,
          media.playback_work_document_v1(operation_row,action_row),
          NULL::jsonb,NULL::timestamptz;
      END IF;
      RETURN;
    END IF;
    IF operation_row.state<>'executing'
       OR operation_row.grant_id<>p_planned_grant_id
       OR action_row.id<>p_playback_action_id
       OR action_row.asset_id<>p_asset_id
       OR action_row.last_operation_id IS DISTINCT FROM operation_row.id
       OR action_row.version<>operation_row.action_fence_version
       OR claim_time<operation_row.updated_at
       OR claim_time<action_row.updated_at THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='JIT playback duplicate claim causal fence conflict';
    END IF;
    SELECT candidate.* INTO STRICT grant_row
      FROM media.asset_grants AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id
       AND candidate.id=p_planned_grant_id FOR UPDATE;
    IF grant_row.asset_id<>p_asset_id
       OR grant_row.playback_action_id<>p_playback_action_id
       OR grant_row.purpose<>'xms_playback_fetch'
       OR grant_row.secret_digest_sha256<>p_secret_digest_sha256
       OR grant_row.secret_format_version<>p_secret_format_version
       OR grant_row.hmac_key_version<>p_hmac_key_version
       OR grant_row.request_hash<>p_grant_request_hash
       OR grant_row.idempotency_key<>p_grant_idempotency_key
       OR grant_row.site_id<>p_site_id
       OR grant_row.deployment_epoch<>p_deployment_epoch
       OR grant_row.max_accesses<>1
       OR grant_row.expires_at<>grant_row.issued_at+interval '15 minutes' THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='JIT playback duplicate grant material conflict';
    END IF;

    IF grant_row.revoked_at IS NULL THEN
      revocation_seed:=extensions.digest(pg_catalog.convert_to(
        'media_playback_jit_unknown_revoke_event_v1:'
          ||context_deployment::text||':'||p_tenant_id::text||':'
          ||p_operation_id::text||':'||p_planned_grant_id::text,
        'UTF8'
      ),'sha256');
      revocation_seed:=pg_catalog.set_byte(
        revocation_seed,6,
        (pg_catalog.get_byte(revocation_seed,6)&15)|128
      );
      revocation_seed:=pg_catalog.set_byte(
        revocation_seed,8,
        (pg_catalog.get_byte(revocation_seed,8)&63)|128
      );
      revocation_hex:=pg_catalog.encode(
        pg_catalog.substring(revocation_seed,1,16),'hex'
      );
      unknown_revocation_event_id:=(
        pg_catalog.substr(revocation_hex,1,8)||'-'
        ||pg_catalog.substr(revocation_hex,9,4)||'-'
        ||pg_catalog.substr(revocation_hex,13,4)||'-'
        ||pg_catalog.substr(revocation_hex,17,4)||'-'
        ||pg_catalog.substr(revocation_hex,21,12)
      )::uuid;
      IF unknown_revocation_event_id IN (
        p_tenant_id,p_operation_id,p_playback_action_id,p_asset_id,
        p_request_event_id,p_planned_grant_id
      ) THEN
        RAISE EXCEPTION USING ERRCODE='23514',
          MESSAGE='JIT playback revocation identity collision';
      END IF;
      unknown_revocation_request_hash:=extensions.digest(pg_catalog.convert_to(
        'media_playback_jit_unknown_revoke_request_v1:'
          ||context_deployment::text||':'||p_tenant_id::text||':'
          ||p_operation_id::text||':'||p_planned_grant_id::text,
        'UTF8'
      ),'sha256');
      revocation_payload:=media.safe_media_outbox_envelope_v1(
        unknown_revocation_event_id,'media.asset_grant_revoked',context_deployment,
        p_tenant_id,p_planned_grant_id,p_asset_id,p_planned_grant_id,
        claim_time,pg_catalog.jsonb_build_object(
          'grant_id',p_planned_grant_id,'asset_id',p_asset_id,
          'purpose','xms_playback_fetch',
          'reason_code','playback_outcome_unknown',
          'site_id',p_site_id,'deployment_epoch',p_deployment_epoch
        )
      );
      revocation_payload_hash:=extensions.digest(
        revocation_payload,'sha256'
      );
      PERFORM pg_catalog.set_config('app.media_asset_writer','on',true);
      UPDATE media.asset_grants SET revoked_at=claim_time,
        revoked_by=context_actor,revocation_request_id=context_request,
        revocation_event_id=unknown_revocation_event_id,
        revocation_request_hash=unknown_revocation_request_hash,
        revocation_reason_code='playback_outcome_unknown',
        revoked_outbox_payload_sha256=revocation_payload_hash
       WHERE deployment_id=context_deployment AND tenant_id=p_tenant_id
         AND id=p_planned_grant_id AND revoked_at IS NULL;
      IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE='23514',
          MESSAGE='JIT playback grant revocation lost fence';
      END IF;
      PERFORM media.insert_media_identity_v1(
        p_tenant_id,unknown_revocation_event_id,'asset_grant',
        action_row.source_session_action_id,claim_time
      );
      PERFORM media.insert_media_outbox_v1(
        p_tenant_id,unknown_revocation_event_id,'media_asset_grant',
        p_planned_grant_id,'media.asset_grant_revoked.v1',
        revocation_payload,p_deployment_epoch,claim_time
      );
      PERFORM pg_catalog.set_config('app.media_asset_writer','',true);
    END IF;

    PERFORM pg_catalog.set_config('app.media_playback_writer','on',true);
    UPDATE media.playback_operations SET state='unknown',
      action_fence_version=action_fence_version+1,updated_at=claim_time
     WHERE deployment_id=context_deployment AND tenant_id=p_tenant_id
       AND id=p_operation_id AND state='executing'
       AND action_fence_version=action_row.version;
    IF NOT FOUND THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='JIT playback duplicate claim lost operation fence';
    END IF;
    UPDATE media.playback_actions SET state='unknown',version=version+1,
      reconciliation_required=true,canonical_error='playback_outcome_unknown',
      updated_at=claim_time
     WHERE deployment_id=context_deployment AND tenant_id=p_tenant_id
       AND id=p_playback_action_id
       AND last_operation_id=operation_row.id
       AND version=operation_row.action_fence_version;
    IF NOT FOUND THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='JIT playback duplicate claim lost action fence';
    END IF;
    PERFORM pg_catalog.set_config('app.media_playback_writer','',true);
    SELECT candidate.* INTO STRICT operation_row
      FROM media.playback_operations AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id AND candidate.id=p_operation_id;
    RETURN QUERY SELECT 'in_flight_unknown'::text,
      media.playback_work_document_v1(operation_row,action_row),
      NULL::jsonb,NULL::timestamptz;
    RETURN;
  END IF;

  IF operation_row.grant_id IS NOT NULL
     OR claim_time<operation_row.requested_at THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='JIT playback pending claim fence conflict';
  END IF;
  SELECT candidate.* INTO action_row
    FROM media.playback_actions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.id=p_playback_action_id;
  IF NOT FOUND OR action_row.asset_id<>p_asset_id
     OR action_row.last_operation_id IS DISTINCT FROM operation_row.id
     OR action_row.state<>'play_pending'
     OR action_row.version<>operation_row.action_fence_version
     OR action_row.site_id<>p_site_id
     OR action_row.deployment_epoch<>p_deployment_epoch THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='JIT playback pending action fence conflict';
  END IF;
  SELECT candidate.* INTO source_action_row
    FROM media.session_actions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.id=action_row.source_session_action_id;
  SELECT candidate.* INTO session_row
    FROM media.sessions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.id=action_row.session_id;
  SELECT candidate.* INTO lifecycle_row
    FROM media.session_lifecycle AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.session_id=action_row.session_id;
  SELECT candidate.* INTO asset_row
    FROM media.assets AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_asset_id;
  definitive_conflict:=(
    source_action_row.id IS NULL OR session_row.id IS NULL
    OR lifecycle_row.session_id IS NULL OR asset_row.id IS NULL
    OR source_action_row.session_id<>action_row.session_id
    OR session_row.source_action_id<>action_row.source_session_action_id
    OR source_action_row.state<>'completed'
    OR source_action_row.result_document->>'outcome'<>'accepted'
    OR session_row.state<>'active' OR session_row.reconciliation_required
    OR lifecycle_row.confirmed_state<>'active'
    OR lifecycle_row.site_id<>p_site_id
    OR lifecycle_row.deployment_epoch<>p_deployment_epoch
    OR lifecycle_row.provider_id<>session_row.provider_id
    OR lifecycle_row.profile_id<>session_row.profile_id
    OR action_row.provider_id<>session_row.provider_id
    OR action_row.profile_id<>session_row.profile_id
    OR asset_row.state<>'active'
  );
  requested_payload:=media.safe_media_outbox_envelope_v1(
    operation_row.request_event_id,'media.playback_operation_requested',
    context_deployment,p_tenant_id,p_playback_action_id,
    action_row.session_id,action_row.request_event_id,
    operation_row.requested_at,pg_catalog.jsonb_build_object(
      'operation_id',p_operation_id,
      'playback_action_id',p_playback_action_id,'asset_id',p_asset_id,
      'operation','play','grant_id',p_planned_grant_id,
      'expected_action_version',
        (operation_row.request_document->>'expected_action_version')::bigint,
      'site_id',p_site_id,'deployment_epoch',p_deployment_epoch
    )
  );
  IF extensions.digest(requested_payload,'sha256') IS DISTINCT FROM
       operation_row.request_outbox_payload_sha256 THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='JIT playback request outbox authority conflict';
  END IF;

  IF definitive_conflict THEN
    -- Re-read and lock the definitive authority rows in the established
    -- session -> asset -> action -> operation order. A transient query,
    -- serialization, object-authority or lock error is never converted into
    -- a terminal business result.
    SELECT candidate.* INTO source_action_row
      FROM media.session_actions AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id
       AND candidate.id=action_row.source_session_action_id FOR KEY SHARE;
    SELECT candidate.* INTO session_row
      FROM media.sessions AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id
       AND candidate.id=action_row.session_id FOR KEY SHARE;
    SELECT candidate.* INTO lifecycle_row
      FROM media.session_lifecycle AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id
       AND candidate.session_id=action_row.session_id FOR KEY SHARE;
    SELECT candidate.* INTO asset_row
      FROM media.assets AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id AND candidate.id=p_asset_id
     FOR KEY SHARE;
    SELECT candidate.* INTO STRICT action_row
      FROM media.playback_actions AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id
       AND candidate.id=p_playback_action_id FOR UPDATE;
    SELECT candidate.* INTO STRICT operation_row
      FROM media.playback_operations AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id AND candidate.id=p_operation_id
     FOR UPDATE;
    IF operation_row.state<>'pending' OR operation_row.grant_id IS NOT NULL
       OR operation_row.playback_action_id<>p_playback_action_id
       OR operation_row.asset_id<>p_asset_id
       OR operation_row.request_event_id<>p_request_event_id
       OR operation_row.claim_hash<>p_claim_hash
       OR operation_row.site_id<>p_site_id
       OR operation_row.deployment_epoch<>p_deployment_epoch
       OR action_row.asset_id<>p_asset_id
       OR action_row.state<>'play_pending'
       OR action_row.last_operation_id IS DISTINCT FROM operation_row.id
       OR action_row.version<>operation_row.action_fence_version
       OR claim_time<operation_row.updated_at
       OR claim_time<action_row.updated_at THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='JIT playback pre-effect rejection causal fence conflict';
    END IF;
    definitive_conflict:=(
      source_action_row.id IS NULL OR session_row.id IS NULL
      OR lifecycle_row.session_id IS NULL OR asset_row.id IS NULL
      OR source_action_row.session_id<>action_row.session_id
      OR session_row.source_action_id<>action_row.source_session_action_id
      OR source_action_row.state<>'completed'
      OR source_action_row.result_document->>'outcome'<>'accepted'
      OR session_row.state<>'active' OR session_row.reconciliation_required
      OR lifecycle_row.confirmed_state<>'active'
      OR lifecycle_row.site_id<>p_site_id
      OR lifecycle_row.deployment_epoch<>p_deployment_epoch
      OR lifecycle_row.provider_id<>session_row.provider_id
      OR lifecycle_row.profile_id<>session_row.profile_id
      OR action_row.provider_id<>session_row.provider_id
      OR action_row.profile_id<>session_row.profile_id
      OR asset_row.state<>'active'
    );
    IF NOT definitive_conflict THEN
      RAISE EXCEPTION USING ERRCODE='40001',
        MESSAGE='JIT playback authority changed during terminal precheck';
    END IF;

    pre_effect_result:=pg_catalog.jsonb_build_object(
      'schema_version',1,'operation_id',p_operation_id,
      'outcome','failed','playback_state','failed',
      'canonical_error','media_state_conflict',
      'reconciliation_required',false
    );
    IF media.valid_playback_result_document_v1(
         pre_effect_result,'play'
       ) IS NOT TRUE THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='JIT playback pre-effect result construction failed';
    END IF;
    pre_effect_result_hash:=media.playback_result_hash_v1(
      pre_effect_result,'play'
    );
    IF media.valid_sha256(pre_effect_result_hash) IS NOT TRUE THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='JIT playback pre-effect result digest failed';
    END IF;
    PERFORM 1 FROM media.identity_registry AS reservation
     WHERE reservation.deployment_id=context_deployment
       AND reservation.tenant_id=p_tenant_id
       AND reservation.identity_id=operation_row.result_event_id
       AND reservation.identity_kind='playback_event'
       AND reservation.action_id=action_row.source_session_action_id
     FOR KEY SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='JIT playback pre-effect result reservation conflict';
    END IF;
    pre_effect_result_payload:=media.safe_media_outbox_envelope_v1(
      operation_row.result_event_id,
      'media.playback_operation_completed',context_deployment,p_tenant_id,
      p_playback_action_id,action_row.session_id,p_request_event_id,
      claim_time,pg_catalog.jsonb_build_object(
        'operation_id',p_operation_id,
        'playback_action_id',p_playback_action_id,'operation','play',
        'result_sha256',pg_catalog.encode(pre_effect_result_hash,'hex'),
        'outcome','failed','playback_state','failed',
        'canonical_error',pre_effect_result->'canonical_error',
        'reconciliation_required',false,
        'site_id',p_site_id,'deployment_epoch',p_deployment_epoch
      )
    );
    pre_effect_result_payload_hash:=extensions.digest(
      pre_effect_result_payload,'sha256'
    );
    PERFORM pg_catalog.set_config('app.media_playback_writer','on',true);
    UPDATE media.playback_operations SET state='completed',
      action_fence_version=action_fence_version+1,
      result_hash=pre_effect_result_hash,
      result_document=pre_effect_result,
      result_outbox_payload_sha256=pre_effect_result_payload_hash,
      claimed_at=claim_time,completed_at=claim_time,updated_at=claim_time
     WHERE deployment_id=context_deployment AND tenant_id=p_tenant_id
       AND id=p_operation_id AND state='pending' AND grant_id IS NULL
       AND action_fence_version=action_row.version;
    IF NOT FOUND THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='JIT playback pre-effect operation lost causal fence';
    END IF;
    UPDATE media.playback_actions SET state='failed',version=version+1,
      reconciliation_required=false,canonical_error='media_state_conflict',
      updated_at=claim_time
     WHERE deployment_id=context_deployment AND tenant_id=p_tenant_id
       AND id=p_playback_action_id AND state='play_pending'
       AND last_operation_id=operation_row.id
       AND version=operation_row.action_fence_version;
    IF NOT FOUND THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='JIT playback pre-effect action lost causal fence';
    END IF;
    PERFORM media.insert_media_outbox_v1(
      p_tenant_id,operation_row.result_event_id,'media_playback',
      p_playback_action_id,'media.playback_operation_completed.v1',
      pre_effect_result_payload,p_deployment_epoch,claim_time
    );
    PERFORM pg_catalog.set_config('app.media_playback_writer','',true);
    SELECT candidate.* INTO STRICT operation_row
      FROM media.playback_operations AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id AND candidate.id=p_operation_id;
    RETURN QUERY SELECT 'pre_effect_rejected'::text,
      media.playback_work_document_v1(operation_row,action_row),
      operation_row.result_document,operation_row.completed_at;
    RETURN;
  END IF;

  -- A pending claim may use its immutable version while that version is
  -- active or retiring. FOR KEY SHARE serializes issue/transition with
  -- retirement; a retired or missing version is never accepted.
  PERFORM 1 FROM media.playback_grant_key_versions AS key_row
   WHERE key_row.deployment_id=context_deployment
     AND key_row.purpose='xms_playback_fetch'
     AND key_row.hmac_key_version=p_hmac_key_version
     AND key_row.hmac_key_version=operation_row.pinned_hmac_key_version
     AND key_row.state IN ('active','retiring')
   FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='pinned playback grant key is not readable';
  END IF;

  -- The internal issuer rechecks the active session, action, asset, current
  -- clean object/scan authority and retention fence. Its insert, grant event,
  -- identity reservation and the operation transition share this transaction.
  SELECT issued.decision,issued.grant_document
    INTO STRICT issue_decision,issue_document
    FROM media.issue_asset_grant_internal_v1(
      p_tenant_id,p_site_id,p_deployment_epoch,p_planned_grant_id,
      p_asset_id,p_playback_action_id,'xms_playback_fetch',
      p_secret_digest_sha256,p_secret_format_version,p_hmac_key_version,
      p_grant_request_hash,p_grant_idempotency_key,
      grant_expires_at,claim_time
    ) AS issued;
  IF issue_decision<>'issued' OR issue_document->>'grant_id'
       IS DISTINCT FROM p_planned_grant_id::text
     OR issue_document->>'asset_id' IS DISTINCT FROM p_asset_id::text
     OR issue_document->>'playback_action_id'
          IS DISTINCT FROM p_playback_action_id::text
     OR (issue_document->>'issued_at')::timestamptz
          IS DISTINCT FROM claim_time
     OR (issue_document->>'expires_at')::timestamptz
          IS DISTINCT FROM grant_expires_at THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='JIT playback grant issue result conflict';
  END IF;

  SELECT candidate.* INTO STRICT action_row
    FROM media.playback_actions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.id=p_playback_action_id FOR UPDATE;
  SELECT candidate.* INTO STRICT operation_row
    FROM media.playback_operations AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_operation_id
   FOR UPDATE;
  SELECT candidate.* INTO STRICT grant_row
    FROM media.asset_grants AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.id=p_planned_grant_id FOR KEY SHARE;
  IF operation_row.state<>'pending' OR operation_row.grant_id IS NOT NULL
     OR operation_row.playback_action_id<>p_playback_action_id
     OR operation_row.asset_id<>p_asset_id
     OR operation_row.pinned_hmac_key_version
          IS DISTINCT FROM p_hmac_key_version
     OR action_row.asset_id<>p_asset_id
     OR action_row.state<>'play_pending'
     OR action_row.last_operation_id IS DISTINCT FROM operation_row.id
     OR action_row.version<>operation_row.action_fence_version
     OR grant_row.asset_id<>p_asset_id
     OR grant_row.playback_action_id<>p_playback_action_id
     OR grant_row.secret_digest_sha256<>p_secret_digest_sha256
     OR grant_row.secret_format_version<>p_secret_format_version
     OR grant_row.hmac_key_version<>p_hmac_key_version
     OR grant_row.request_hash<>p_grant_request_hash
     OR grant_row.idempotency_key<>p_grant_idempotency_key
     OR grant_row.issued_at<>claim_time
     OR grant_row.expires_at<>grant_expires_at
     OR grant_row.revoked_at IS NOT NULL THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='JIT playback atomic grant claim fence conflict';
  END IF;
  PERFORM pg_catalog.set_config('app.media_playback_writer','on',true);
  UPDATE media.playback_operations SET grant_id=p_planned_grant_id,
    state='executing',action_fence_version=action_fence_version+1,
    claimed_at=claim_time,updated_at=claim_time
   WHERE deployment_id=context_deployment AND tenant_id=p_tenant_id
     AND id=p_operation_id AND state='pending' AND grant_id IS NULL
     AND pinned_hmac_key_version=p_hmac_key_version
     AND action_fence_version=action_row.version;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='JIT playback operation claim lost causal fence';
  END IF;
  UPDATE media.playback_actions SET state='play_executing',
    version=version+1,updated_at=claim_time
   WHERE deployment_id=context_deployment AND tenant_id=p_tenant_id
     AND id=p_playback_action_id AND state='play_pending'
     AND last_operation_id=operation_row.id
     AND version=operation_row.action_fence_version;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='JIT playback action claim lost causal fence';
  END IF;
  PERFORM pg_catalog.set_config('app.media_playback_writer','',true);
  SELECT candidate.* INTO STRICT operation_row
    FROM media.playback_operations AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_operation_id;
  RETURN QUERY SELECT 'claimed'::text,
    media.playback_work_document_v1(operation_row,action_row),
    NULL::jsonb,NULL::timestamptz;
END
$function$;

-- Identity-only first phase. Pending decisions expose only the durable key
-- version selector; completed/unknown/executing recovery neither accepts nor
-- reads caller crypto material and never touches the key registry.
CREATE FUNCTION media.resolve_playback_operation_v3(
  p_tenant_id uuid,p_site_id text,p_deployment_epoch bigint,
  p_operation_id uuid,p_playback_action_id uuid,p_asset_id uuid,
  p_request_event_id uuid,p_claim_hash bytea,p_planned_grant_id uuid
) RETURNS TABLE(
  decision text,pinned_hmac_key_version integer,work_document jsonb,
  result_document jsonb,completed_at timestamptz
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path='' SET TimeZone='UTC'
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  operation_row media.playback_operations%ROWTYPE;
  action_row media.playback_actions%ROWTYPE;
  grant_row media.asset_grants%ROWTYPE;
  stored_decision text;
  stored_work jsonb;
  stored_result jsonb;
  stored_completed_at timestamptz;
BEGIN
  IF context_deployment IS NULL
     OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
     OR private.current_actor_id() IS NULL OR private.current_request_id() IS NULL
     OR media.runtime_caller_allowed_v1(ARRAY['svc_media_gateway']) IS NOT TRUE
     OR p_site_id!~'^[a-z][a-z0-9-]{2,62}$' OR p_deployment_epoch<1
     OR p_operation_id IS NULL OR p_playback_action_id IS NULL
     OR p_asset_id IS NULL OR p_request_event_id IS NULL
     OR p_planned_grant_id IS NULL
     OR media.valid_sha256(p_claim_hash) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='invalid playback operation resolution authority';
  END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
    context_deployment::text||':'||p_tenant_id::text
      ||':operation-id:'||p_operation_id::text,
    491889588020700003::bigint
  ));
  SELECT candidate.* INTO operation_row
    FROM media.playback_operations AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_operation_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P0002',
      MESSAGE='playback operation not found';
  END IF;
  IF operation_row.playback_action_id<>p_playback_action_id
     OR operation_row.asset_id<>p_asset_id
     OR operation_row.request_event_id<>p_request_event_id
     OR operation_row.claim_hash<>p_claim_hash
     OR operation_row.site_id<>p_site_id
     OR operation_row.deployment_epoch<>p_deployment_epoch
     OR operation_row.operation_kind<>'play'
     OR media.valid_playback_operation_document_v1(
          operation_row.request_document
        ) IS NOT TRUE
     OR operation_row.request_document->>'operation_id'
          IS DISTINCT FROM p_operation_id::text
     OR operation_row.request_document->>'playback_action_id'
          IS DISTINCT FROM p_playback_action_id::text
     OR operation_row.request_document->>'asset_id'
          IS DISTINCT FROM p_asset_id::text
     OR operation_row.request_document->>'operation' IS DISTINCT FROM 'play'
     OR operation_row.request_document->>'grant_id'
          IS DISTINCT FROM p_planned_grant_id::text
     OR (operation_row.state='pending'
       AND (operation_row.request_document->>'expected_action_version')::bigint
            <>operation_row.action_fence_version-1)
     OR (operation_row.grant_id IS NOT NULL
       AND operation_row.grant_id<>p_planned_grant_id) THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback operation resolution identity fence conflict';
  END IF;

  IF operation_row.state='pending' THEN
    IF operation_row.grant_id IS NOT NULL THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='pending playback operation already has a grant';
    END IF;
    IF operation_row.pinned_hmac_key_version IS NULL THEN
      RETURN QUERY SELECT 'key_version_required'::text,NULL::integer,
        NULL::jsonb,NULL::jsonb,NULL::timestamptz;
    ELSE
      RETURN QUERY SELECT 'grant_material_required'::text,
        operation_row.pinned_hmac_key_version,
        NULL::jsonb,NULL::jsonb,NULL::timestamptz;
    END IF;
    RETURN;
  END IF;

  SELECT candidate.* INTO STRICT action_row
    FROM media.playback_actions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.id=p_playback_action_id;

  IF operation_row.state='completed' THEN
    IF operation_row.grant_id IS NULL
       AND operation_row.result_document->>'outcome'='failed'
       AND operation_row.result_document->>'playback_state'='failed'
       AND operation_row.result_document->>'canonical_error'=
             'media_state_conflict'
       AND operation_row.result_document->>'reconciliation_required'='false'
    THEN
      RETURN QUERY SELECT 'pre_effect_rejected'::text,NULL::integer,
        media.playback_work_document_v1(operation_row,action_row),
        operation_row.result_document,operation_row.completed_at;
    ELSE
      RETURN QUERY SELECT 'completed_replay'::text,NULL::integer,
        media.playback_work_document_v1(operation_row,action_row),
        operation_row.result_document,operation_row.completed_at;
    END IF;
    RETURN;
  ELSIF operation_row.state='unknown' THEN
    RETURN QUERY SELECT 'in_flight_unknown'::text,NULL::integer,
      media.playback_work_document_v1(operation_row,action_row),
      NULL::jsonb,NULL::timestamptz;
    RETURN;
  ELSIF operation_row.state<>'executing' THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback operation is not resolvable';
  END IF;

  -- Stored-only response-loss recovery. The internal v2 helper receives the
  -- digest metadata already committed with the grant; no KMS/key-ring lookup
  -- or caller material is needed to revoke and mark the effect unknown.
  SELECT candidate.* INTO grant_row
    FROM media.asset_grants AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.id=operation_row.grant_id;
  IF NOT FOUND
     OR grant_row.id<>p_planned_grant_id
     OR grant_row.asset_id<>p_asset_id
     OR grant_row.playback_action_id<>p_playback_action_id
     OR grant_row.purpose<>'xms_playback_fetch'
     OR grant_row.hmac_key_version IS DISTINCT FROM
          operation_row.pinned_hmac_key_version
     OR grant_row.site_id<>p_site_id
     OR grant_row.deployment_epoch<>p_deployment_epoch
     OR grant_row.max_accesses<>1
     OR grant_row.expires_at<>grant_row.issued_at+interval '15 minutes' THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='stored playback grant recovery fence conflict';
  END IF;
  SELECT claimed.decision,claimed.work_document,claimed.result_document,
         claimed.completed_at
    INTO STRICT stored_decision,stored_work,stored_result,stored_completed_at
    FROM media.claim_playback_operation_with_jit_grant_v2(
      p_tenant_id,p_site_id,p_deployment_epoch,p_operation_id,
      p_playback_action_id,p_asset_id,p_request_event_id,p_claim_hash,
      p_planned_grant_id,grant_row.secret_digest_sha256,
      grant_row.secret_format_version,grant_row.hmac_key_version,
      grant_row.request_hash,grant_row.idempotency_key
    ) AS claimed;
  IF stored_decision IS DISTINCT FROM 'in_flight_unknown' THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='stored playback response-loss recovery decision conflict';
  END IF;
  RETURN QUERY SELECT stored_decision,NULL::integer,stored_work,
    stored_result,stored_completed_at;
END
$function$;

CREATE FUNCTION media.claim_playback_operation_with_jit_grant_v3(
  p_tenant_id uuid,p_site_id text,p_deployment_epoch bigint,
  p_operation_id uuid,p_playback_action_id uuid,p_asset_id uuid,
  p_request_event_id uuid,p_claim_hash bytea,p_planned_grant_id uuid,
  p_secret_digest_sha256 bytea,p_secret_format_version text,
  p_hmac_key_version integer,p_grant_request_hash bytea,
  p_grant_idempotency_key text
) RETURNS TABLE(
  decision text,work_document jsonb,result_document jsonb,
  completed_at timestamptz
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path='' SET TimeZone='UTC'
AS $function$
DECLARE
  resolution record;
BEGIN
  SELECT * INTO STRICT resolution
    FROM media.resolve_playback_operation_v3(
      p_tenant_id,p_site_id,p_deployment_epoch,p_operation_id,
      p_playback_action_id,p_asset_id,p_request_event_id,p_claim_hash,
      p_planned_grant_id
    );
  IF resolution.decision='key_version_required' THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback grant key version must be pinned before claim';
  ELSIF resolution.decision<>'grant_material_required' THEN
    RETURN QUERY SELECT resolution.decision::text,
      resolution.work_document::jsonb,resolution.result_document::jsonb,
      resolution.completed_at::timestamptz;
    RETURN;
  END IF;
  IF media.valid_sha256(p_secret_digest_sha256) IS NOT TRUE
     OR p_secret_format_version<>'v1'
     OR p_hmac_key_version NOT BETWEEN 1 AND 2147483647
     OR media.valid_sha256(p_grant_request_hash) IS NOT TRUE
     OR p_grant_idempotency_key!~'^idem_[A-Za-z0-9_-]{15,123}$'
     OR pg_catalog.octet_length(p_grant_idempotency_key)
          NOT BETWEEN 20 AND 128 THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid JIT playback grant material';
  END IF;
  IF resolution.pinned_hmac_key_version IS DISTINCT FROM p_hmac_key_version THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='JIT playback grant material does not match durable pin';
  END IF;
  RETURN QUERY SELECT claimed.decision,claimed.work_document,
    claimed.result_document,claimed.completed_at
  FROM media.claim_playback_operation_with_jit_grant_v2(
    p_tenant_id,p_site_id,p_deployment_epoch,p_operation_id,
    p_playback_action_id,p_asset_id,p_request_event_id,p_claim_hash,
    p_planned_grant_id,p_secret_digest_sha256,p_secret_format_version,
    p_hmac_key_version,p_grant_request_hash,p_grant_idempotency_key
  ) AS claimed;
END
$function$;

CREATE FUNCTION media.complete_playback_operation_v1(
  p_tenant_id uuid,p_site_id text,p_deployment_epoch bigint,
  p_operation_id uuid,p_request_event_id uuid,p_result_event_id uuid,
  p_claim_hash bytea,p_result_document jsonb,p_completed_at timestamptz
) RETURNS TABLE(decision text,operation_document jsonb)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=''
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  operation_row media.playback_operations%ROWTYPE;
  action_row media.playback_actions%ROWTYPE;
  payload bytea;
  payload_hash bytea;
  computed_result_hash bytea;
  next_state text;
  next_reconciliation boolean;
  next_error text;
BEGIN
  IF context_deployment IS NULL
     OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
     OR private.current_actor_id() IS NULL OR private.current_request_id() IS NULL
     OR media.runtime_caller_allowed_v1(ARRAY['svc_media_gateway']) IS NOT TRUE
     OR p_site_id!~'^[a-z][a-z0-9-]{2,62}$' OR p_deployment_epoch<1
     OR p_operation_id IS NULL OR p_request_event_id IS NULL
     OR p_result_event_id IS NULL
     OR media.valid_sha256(p_claim_hash) IS NOT TRUE
     OR NOT pg_catalog.isfinite(p_completed_at) THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid playback operation completion';
  END IF;
  SELECT candidate.* INTO operation_row FROM media.playback_operations AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_operation_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='playback operation not found';
  END IF;
  -- Validate the bounded typed document before the canonical helper casts
  -- its boolean field. Malformed caller JSON therefore fails with one stable
  -- contract error and can never influence the stored/emitted result digest.
  IF media.valid_playback_result_document_v1(
       p_result_document,operation_row.operation_kind
     ) IS NOT TRUE
     OR p_result_document->>'operation_id' IS DISTINCT FROM p_operation_id::text
     OR operation_row.request_event_id<>p_request_event_id
     OR operation_row.result_event_id<>p_result_event_id
     OR operation_row.claim_hash<>p_claim_hash
     OR operation_row.site_id<>p_site_id
     OR operation_row.deployment_epoch<>p_deployment_epoch
     OR p_completed_at<COALESCE(
       operation_row.claimed_at,operation_row.requested_at
     ) THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback completion document or identity conflict';
  END IF;
  computed_result_hash:=media.playback_result_hash_v1(
    p_result_document,operation_row.operation_kind
  );
  IF media.valid_sha256(computed_result_hash) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback canonical result digest failure';
  END IF;
  IF operation_row.state='completed' THEN
    IF operation_row.result_hash=computed_result_hash
       AND operation_row.result_document=p_result_document
       AND operation_row.completed_at=p_completed_at THEN
      RETURN QUERY SELECT 'same_result_replay'::text,
        media.playback_operation_document_v1(operation_row);
      RETURN;
    END IF;
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback operation result conflict';
  END IF;
  IF media.xms_valid_write_time(p_completed_at) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid playback operation completion time';
  END IF;

  -- Completion records an already claimed outcome; it does not authorize a
  -- new provider effect. Causal action/operation locks replace mutable object
  -- or grant checks, so late durable outcomes cannot poison broker replay.
  SELECT candidate.* INTO STRICT action_row FROM media.playback_actions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.id=operation_row.playback_action_id FOR UPDATE;
  SELECT candidate.* INTO STRICT operation_row
    FROM media.playback_operations AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_operation_id
   FOR UPDATE;
  IF operation_row.site_id<>p_site_id
     OR operation_row.deployment_epoch<>p_deployment_epoch
     OR operation_row.request_event_id<>p_request_event_id
     OR operation_row.result_event_id<>p_result_event_id
     OR operation_row.claim_hash<>p_claim_hash
     OR p_completed_at<COALESCE(
       operation_row.claimed_at,operation_row.requested_at
     ) THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback operation completion fence conflict';
  END IF;
  IF operation_row.state='completed' THEN
    IF operation_row.result_hash=computed_result_hash
       AND operation_row.result_document=p_result_document
       AND operation_row.completed_at=p_completed_at THEN
      RETURN QUERY SELECT 'same_result_replay'::text,
        media.playback_operation_document_v1(operation_row);
      RETURN;
    END IF;
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback operation result conflict';
  END IF;
  IF operation_row.state NOT IN ('executing','unknown')
     OR operation_row.claimed_at IS NULL
     OR action_row.last_operation_id IS DISTINCT FROM operation_row.id
     OR action_row.version<>operation_row.action_fence_version
     OR p_completed_at<operation_row.updated_at
     OR p_completed_at<action_row.updated_at THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback completion causal fence conflict';
  END IF;
  PERFORM 1 FROM media.identity_registry AS reservation
   WHERE reservation.deployment_id=context_deployment
     AND reservation.tenant_id=p_tenant_id
     AND reservation.identity_id=p_result_event_id
     AND reservation.identity_kind='playback_event'
     AND reservation.action_id=action_row.source_session_action_id
   FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback result event reservation missing or conflicting';
  END IF;

  payload:=media.safe_media_outbox_envelope_v1(
    p_result_event_id,'media.playback_operation_completed',
    context_deployment,p_tenant_id,operation_row.playback_action_id,
    action_row.session_id,p_request_event_id,p_completed_at,
    pg_catalog.jsonb_build_object(
      'operation_id',p_operation_id,
      'playback_action_id',operation_row.playback_action_id,
      'operation',operation_row.operation_kind,
      'result_sha256',pg_catalog.encode(computed_result_hash,'hex'),
      'outcome',p_result_document->>'outcome',
      'playback_state',p_result_document->>'playback_state',
      'canonical_error',p_result_document->'canonical_error',
      'reconciliation_required',
        (p_result_document->>'reconciliation_required')::boolean,
      'site_id',p_site_id,'deployment_epoch',p_deployment_epoch
    )
  );
  payload_hash:=extensions.digest(payload,'sha256');
  next_state:=p_result_document->>'playback_state';
  next_reconciliation:=
    (p_result_document->>'reconciliation_required')::boolean;
  next_error:=NULLIF(p_result_document->>'canonical_error','');
  PERFORM pg_catalog.set_config('app.media_playback_writer','on',true);
  UPDATE media.playback_operations SET state='completed',
    action_fence_version=action_fence_version+1,
    result_hash=computed_result_hash,result_document=p_result_document,
    result_outbox_payload_sha256=payload_hash,completed_at=p_completed_at,
    updated_at=p_completed_at
  WHERE deployment_id=context_deployment AND tenant_id=p_tenant_id
    AND id=p_operation_id AND state IN ('executing','unknown')
    AND action_fence_version=action_row.version;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback completion lost operation fence';
  END IF;
  UPDATE media.playback_actions SET state=next_state,version=version+1,
    reconciliation_required=next_reconciliation,canonical_error=next_error,
    updated_at=p_completed_at
  WHERE deployment_id=context_deployment AND tenant_id=p_tenant_id
    AND id=operation_row.playback_action_id
    AND last_operation_id=operation_row.id
    AND version=operation_row.action_fence_version;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback completion lost action fence';
  END IF;
  PERFORM media.insert_media_outbox_v1(
    p_tenant_id,p_result_event_id,'media_playback',
    operation_row.playback_action_id,
    'media.playback_operation_completed.v1',payload,p_deployment_epoch,
    p_completed_at
  );
  PERFORM pg_catalog.set_config('app.media_playback_writer','',true);
  SELECT candidate.* INTO STRICT operation_row
    FROM media.playback_operations AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_operation_id;
  RETURN QUERY SELECT 'completed'::text,
    media.playback_operation_document_v1(operation_row);
END
$function$;

CREATE FUNCTION media.assert_playback_event_authority_v1(
  p_tenant_id uuid,p_source_action_id uuid,p_session_id uuid,
  p_site_id text,p_deployment_epoch bigint,p_event_type text
) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=''
AS $function$
DECLARE
  source_action media.session_actions%ROWTYPE;
  session_row media.sessions%ROWTYPE;
  lifecycle_row media.session_lifecycle%ROWTYPE;
BEGIN
  SELECT candidate.* INTO source_action FROM media.session_actions AS candidate
   WHERE candidate.deployment_id=private.current_deployment_id()
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_source_action_id
   FOR KEY SHARE;
  SELECT candidate.* INTO session_row FROM media.sessions AS candidate
   WHERE candidate.deployment_id=private.current_deployment_id()
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_session_id
   FOR KEY SHARE;
  SELECT candidate.* INTO lifecycle_row FROM media.session_lifecycle AS candidate
   WHERE candidate.deployment_id=private.current_deployment_id()
     AND candidate.tenant_id=p_tenant_id AND candidate.session_id=p_session_id
   FOR KEY SHARE;
  IF source_action.id IS NULL OR session_row.id IS NULL
     OR lifecycle_row.session_id IS NULL
     OR source_action.session_id<>p_session_id
     OR session_row.source_action_id<>p_source_action_id
     OR source_action.state<>'completed'
     OR source_action.result_document->>'outcome'<>'accepted'
     OR session_row.state<>'active' OR session_row.reconciliation_required
     OR lifecycle_row.site_id<>p_site_id
     OR lifecycle_row.deployment_epoch<>p_deployment_epoch
     OR (p_event_type='playback_started'
       AND lifecycle_row.confirmed_state<>'active')
     OR (p_event_type IN ('playback_completed','playback_failed')
       AND lifecycle_row.confirmed_state NOT IN ('active','ended')) THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback event session authority fence conflict';
  END IF;
END
$function$;

CREATE FUNCTION media.apply_playback_event_v1(
  p_tenant_id uuid,p_site_id text,p_deployment_epoch bigint,p_event_id uuid,
  p_playback_action_id uuid,p_operation_id uuid,
  p_source_event_digest_sha256 bytea,p_event_document jsonb,
  p_applied_at timestamptz
) RETURNS TABLE(decision text,event_document jsonb,playback_document jsonb)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=''
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  action_row media.playback_actions%ROWTYPE;
  operation_row media.playback_operations%ROWTYPE;
  stored media.playback_events%ROWTYPE;
  latest_event media.playback_events%ROWTYPE;
  occurred_time timestamptz;
  payload bytea;
  payload_hash bytea;
  next_state text;
  next_error text;
  reconcile_unknown boolean:=false;
  reconcile_result jsonb;
  reconcile_result_hash bytea;
  reconcile_payload bytea;
  reconcile_payload_hash bytea;
BEGIN
  IF context_deployment IS NULL
     OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
     OR private.current_actor_id() IS NULL OR private.current_request_id() IS NULL
     OR media.runtime_caller_allowed_v1(ARRAY['svc_media_gateway']) IS NOT TRUE
     OR p_site_id!~'^[a-z][a-z0-9-]{2,62}$' OR p_deployment_epoch<1
     OR p_event_id IS NULL OR p_playback_action_id IS NULL
     OR p_event_id=p_playback_action_id
     OR media.valid_sha256(p_source_event_digest_sha256) IS NOT TRUE
     OR media.valid_playback_event_document_v1(p_event_document) IS NOT TRUE
     OR p_event_document->>'event_id' IS DISTINCT FROM p_event_id::text
     OR p_event_document->>'playback_action_id'
          IS DISTINCT FROM p_playback_action_id::text
     OR NOT pg_catalog.isfinite(p_applied_at) THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid playback event';
  END IF;
  BEGIN occurred_time:=(p_event_document->>'occurred_at')::timestamptz;
  EXCEPTION WHEN OTHERS THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid playback event time';
  END;
  IF NOT pg_catalog.isfinite(occurred_time) THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid playback event occurred time';
  END IF;

  -- Append-only evidence is its own replay authority. Exact replays do not
  -- depend on mutable session, object, asset, or action state.
  SELECT candidate.* INTO stored FROM media.playback_events AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND (candidate.id=p_event_id
       OR candidate.source_event_digest_sha256=p_source_event_digest_sha256)
   ORDER BY candidate.id LIMIT 1;
  IF FOUND THEN
    IF stored.id=p_event_id AND stored.playback_action_id=p_playback_action_id
       AND stored.operation_id IS NOT DISTINCT FROM p_operation_id
       AND stored.source_event_digest_sha256=p_source_event_digest_sha256
       AND stored.event_document=p_event_document
       AND stored.site_id=p_site_id
       AND stored.deployment_epoch=p_deployment_epoch
       AND stored.occurred_at=occurred_time THEN
      SELECT candidate.* INTO STRICT action_row
        FROM media.playback_actions AS candidate
       WHERE candidate.deployment_id=context_deployment
         AND candidate.tenant_id=p_tenant_id
         AND candidate.id=p_playback_action_id;
      RETURN QUERY SELECT 'same_event_replay'::text,
        media.playback_event_document_v1(stored),
        media.playback_action_document_v1(action_row);
      RETURN;
    END IF;
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback event identity conflict';
  END IF;
  IF occurred_time>p_applied_at
     OR occurred_time<p_applied_at-interval '7 days' THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='playback event time outside accepted window';
  END IF;
  IF media.xms_valid_write_time(p_applied_at) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid playback event apply time';
  END IF;

  SELECT candidate.* INTO action_row FROM media.playback_actions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_playback_action_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='playback action not found';
  END IF;
  -- This policy intentionally permits authenticated terminal evidence after
  -- lifecycle end, while playback_started still requires an active lifecycle.
  PERFORM media.assert_playback_event_authority_v1(
    p_tenant_id,action_row.source_session_action_id,action_row.session_id,
    p_site_id,p_deployment_epoch,p_event_document->>'event_type'
  );
  SELECT candidate.* INTO STRICT action_row FROM media.playback_actions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_playback_action_id
   FOR UPDATE;
  SELECT candidate.* INTO latest_event FROM media.playback_events AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.playback_action_id=p_playback_action_id
   ORDER BY candidate.occurred_at DESC,candidate.id DESC LIMIT 1;
  IF latest_event.id IS NOT NULL AND (
       (occurred_time,p_event_id)<=(latest_event.occurred_at,latest_event.id)
       OR p_applied_at<latest_event.applied_at
     ) THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='stale or out-of-order playback event';
  END IF;
  IF occurred_time<action_row.accepted_at
     OR p_applied_at<action_row.updated_at THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback event precedes action watermark';
  END IF;

  IF p_operation_id IS NOT NULL THEN
    SELECT candidate.* INTO operation_row FROM media.playback_operations AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id AND candidate.id=p_operation_id
     FOR UPDATE;
    IF NOT FOUND OR operation_row.playback_action_id<>p_playback_action_id
       OR p_event_id IN (
         operation_row.id,operation_row.request_event_id,
         operation_row.result_event_id
       ) THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='playback event operation conflict';
    END IF;
  END IF;

  IF action_row.state='unknown' THEN
    IF p_operation_id IS NULL
       OR action_row.last_operation_id IS DISTINCT FROM p_operation_id
       OR operation_row.operation_kind<>'play'
       OR operation_row.state<>'unknown'
       OR operation_row.claimed_at IS NULL
       OR action_row.version<>operation_row.action_fence_version
       OR p_applied_at<operation_row.updated_at THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='unknown playback event lacks causal play operation';
    END IF;
    reconcile_unknown:=true;
  ELSIF p_operation_id IS NOT NULL
        AND operation_row.state<>'completed' THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback event operation is not durably completed';
  END IF;

  IF (p_event_document->>'event_type'='playback_started'
       AND action_row.state NOT IN (
         'play_pending','play_executing','playing','unknown'
       ))
     OR (p_event_document->>'event_type'='playback_completed'
       AND action_row.state NOT IN (
         'play_executing','playing','stop_pending','stop_executing','unknown'
       ))
     OR (p_event_document->>'event_type'='playback_failed'
       AND action_row.state='stopped') THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback event state conflict';
  END IF;
  next_state:=CASE p_event_document->>'event_type'
    WHEN 'playback_started' THEN 'playing'
    WHEN 'playback_completed' THEN 'stopped' ELSE 'failed' END;
  next_error:=CASE WHEN next_state='failed'
    THEN 'integration_permanently_rejected' END;

  IF reconcile_unknown THEN
    reconcile_result:=CASE
      WHEN p_event_document->>'event_type'='playback_failed' THEN
        pg_catalog.jsonb_build_object(
          'schema_version',1,'operation_id',operation_row.id,
          'outcome','failed','playback_state','failed',
          'canonical_error','integration_permanently_rejected',
          'reconciliation_required',false
        )
      ELSE pg_catalog.jsonb_build_object(
        'schema_version',1,'operation_id',operation_row.id,
        'outcome','succeeded','playback_state','playing',
        'canonical_error',NULL,'reconciliation_required',false
      )
    END;
    reconcile_result_hash:=media.playback_result_hash_v1(
      reconcile_result,operation_row.operation_kind
    );
    reconcile_payload:=media.safe_media_outbox_envelope_v1(
      operation_row.result_event_id,'media.playback_operation_completed',
      context_deployment,p_tenant_id,p_playback_action_id,
      action_row.session_id,operation_row.request_event_id,p_applied_at,
      pg_catalog.jsonb_build_object(
        'operation_id',operation_row.id,
        'playback_action_id',p_playback_action_id,
        'operation',operation_row.operation_kind,
        'result_sha256',pg_catalog.encode(reconcile_result_hash,'hex'),
        'outcome',reconcile_result->>'outcome',
        'playback_state',reconcile_result->>'playback_state',
        'canonical_error',reconcile_result->'canonical_error',
        'reconciliation_required',false,
        'site_id',p_site_id,'deployment_epoch',p_deployment_epoch
      )
    );
    reconcile_payload_hash:=extensions.digest(reconcile_payload,'sha256');
    PERFORM 1 FROM media.identity_registry AS reservation
     WHERE reservation.deployment_id=context_deployment
       AND reservation.tenant_id=p_tenant_id
       AND reservation.identity_id=operation_row.result_event_id
       AND reservation.identity_kind='playback_event'
       AND reservation.action_id=action_row.source_session_action_id
     FOR KEY SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='playback reconciliation result reservation missing';
    END IF;
  END IF;

  payload:=media.safe_media_outbox_envelope_v1(
    p_event_id,'media.playback_event_received',context_deployment,p_tenant_id,
    p_playback_action_id,action_row.session_id,p_operation_id,p_applied_at,
    pg_catalog.jsonb_build_object(
      'event_id',p_event_id,'playback_action_id',p_playback_action_id,
      'operation_id',p_operation_id,
      'event_type',p_event_document->>'event_type',
      'occurred_at',p_event_document->>'occurred_at',
      'authentication_evidence_id',
        p_event_document->>'authentication_evidence_id',
      'evidence_id',p_event_document->>'evidence_id',
      'site_id',p_site_id,'deployment_epoch',p_deployment_epoch
    )
  );
  payload_hash:=extensions.digest(payload,'sha256');
  PERFORM pg_catalog.set_config('app.media_playback_writer','on',true);
  IF reconcile_unknown THEN
    UPDATE media.playback_operations SET state='completed',
      action_fence_version=action_fence_version+1,
      result_hash=reconcile_result_hash,result_document=reconcile_result,
      result_outbox_payload_sha256=reconcile_payload_hash,
      completed_at=p_applied_at,updated_at=p_applied_at
     WHERE deployment_id=context_deployment AND tenant_id=p_tenant_id
       AND id=operation_row.id AND state='unknown'
       AND action_fence_version=action_row.version;
    IF NOT FOUND THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='playback reconciliation lost operation fence';
    END IF;
  END IF;
  INSERT INTO media.playback_events(
    deployment_id,tenant_id,id,playback_action_id,operation_id,event_type,
    source_event_digest_sha256,event_document,authentication_evidence_id,
    evidence_id,site_id,deployment_epoch,occurred_at,applied_at,
    outbox_payload_sha256
  ) VALUES(
    context_deployment,p_tenant_id,p_event_id,p_playback_action_id,
    p_operation_id,p_event_document->>'event_type',
    p_source_event_digest_sha256,p_event_document,
    (p_event_document->>'authentication_evidence_id')::uuid,
    (p_event_document->>'evidence_id')::uuid,p_site_id,p_deployment_epoch,
    occurred_time,p_applied_at,payload_hash
  );
  UPDATE media.playback_actions SET state=next_state,version=version+1,
    last_event_id=p_event_id,reconciliation_required=false,
    canonical_error=next_error,updated_at=p_applied_at
  WHERE deployment_id=context_deployment AND tenant_id=p_tenant_id
    AND id=p_playback_action_id AND version=action_row.version;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback event lost action fence';
  END IF;
  PERFORM media.insert_media_identity_v1(
    p_tenant_id,p_event_id,'playback_event',
    action_row.source_session_action_id,p_applied_at
  );
  IF reconcile_unknown THEN
    PERFORM media.insert_media_outbox_v1(
      p_tenant_id,operation_row.result_event_id,'media_playback',
      p_playback_action_id,'media.playback_operation_completed.v1',
      reconcile_payload,p_deployment_epoch,p_applied_at
    );
  END IF;
  PERFORM media.insert_media_outbox_v1(
    p_tenant_id,p_event_id,'media_playback',p_playback_action_id,
    'media.playback_event_received.v1',payload,p_deployment_epoch,p_applied_at
  );
  PERFORM pg_catalog.set_config('app.media_playback_writer','',true);
  SELECT candidate.* INTO STRICT stored FROM media.playback_events AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_event_id;
  SELECT candidate.* INTO STRICT action_row FROM media.playback_actions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_playback_action_id;
  RETURN QUERY SELECT 'applied'::text,
    media.playback_event_document_v1(stored),
    media.playback_action_document_v1(action_row);
END
$function$;

CREATE FUNCTION media.lookup_playback_action_v1(
  p_tenant_id uuid,p_playback_action_id uuid
) RETURNS TABLE(
  playback_document jsonb,operations_document jsonb,events_document jsonb
)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path='' SET TimeZone='UTC'
AS $function$
DECLARE
  action_row media.playback_actions%ROWTYPE;
  operation_count integer;
  event_count integer;
  operations_value jsonb;
  events_value jsonb;
  total_bytes bigint;
BEGIN
  IF private.current_deployment_id() IS NULL
     OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
     OR private.current_actor_id() IS NULL OR private.current_request_id() IS NULL
     OR p_playback_action_id IS NULL
     OR media.runtime_caller_allowed_v1(ARRAY[
       'svc_media_gateway','svc_archive'
     ]) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='invalid playback lookup context';
  END IF;
  SELECT candidate.* INTO action_row FROM media.playback_actions AS candidate
   WHERE candidate.deployment_id=private.current_deployment_id()
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_playback_action_id;
  IF NOT FOUND THEN RETURN; END IF;
  SELECT pg_catalog.count(*)::integer INTO operation_count FROM (
    SELECT 1 FROM media.playback_operations AS candidate
     WHERE candidate.deployment_id=action_row.deployment_id
       AND candidate.tenant_id=action_row.tenant_id
       AND candidate.playback_action_id=action_row.id LIMIT 65
  ) AS bounded;
  SELECT pg_catalog.count(*)::integer INTO event_count FROM (
    SELECT 1 FROM media.playback_events AS candidate
     WHERE candidate.deployment_id=action_row.deployment_id
       AND candidate.tenant_id=action_row.tenant_id
       AND candidate.playback_action_id=action_row.id LIMIT 65
  ) AS bounded;
  IF operation_count>64 OR event_count>64 THEN
    RAISE EXCEPTION USING ERRCODE='54000',
      MESSAGE='playback lookup collection limit exceeded';
  END IF;
  SELECT COALESCE(pg_catalog.jsonb_agg(
    media.playback_operation_document_v1(candidate)
    ORDER BY candidate.requested_at,candidate.id
  ),'[]'::jsonb) INTO operations_value
  FROM media.playback_operations AS candidate
  WHERE candidate.deployment_id=action_row.deployment_id
    AND candidate.tenant_id=action_row.tenant_id
    AND candidate.playback_action_id=action_row.id;
  SELECT COALESCE(pg_catalog.jsonb_agg(
    media.playback_event_document_v1(candidate)
    ORDER BY candidate.occurred_at,candidate.id
  ),'[]'::jsonb) INTO events_value
  FROM media.playback_events AS candidate
  WHERE candidate.deployment_id=action_row.deployment_id
    AND candidate.tenant_id=action_row.tenant_id
    AND candidate.playback_action_id=action_row.id;
  total_bytes:=pg_catalog.octet_length(pg_catalog.convert_to(
    media.playback_action_document_v1(action_row)::text,'UTF8'
  ))+pg_catalog.octet_length(pg_catalog.convert_to(
    operations_value::text,'UTF8'
  ))+pg_catalog.octet_length(pg_catalog.convert_to(
    events_value::text,'UTF8'
  ));
  IF total_bytes>1048576 THEN
    RAISE EXCEPTION USING ERRCODE='54000',
      MESSAGE='playback lookup byte limit exceeded';
  END IF;
  RETURN QUERY SELECT media.playback_action_document_v1(action_row),
    operations_value,events_value;
END
$function$;

CREATE FUNCTION media.lookup_playback_orchestration_authority_v1(
  p_tenant_id uuid,p_playback_action_id uuid
) RETURNS TABLE(
  playback_document jsonb,authorization_evidence_id uuid
)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path='' SET TimeZone='UTC'
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  context_tenant uuid:=private.current_tenant_id();
  context_actor uuid:=private.current_actor_id();
  context_request uuid:=private.current_request_id();
  action_row media.playback_actions%ROWTYPE;
  playback_value jsonb;
  authorization_evidence_value text;
  authority_payload bytea;
BEGIN
  IF context_deployment IS NULL OR context_tenant IS NULL
     OR context_actor IS NULL OR context_request IS NULL
     OR p_tenant_id IS NULL
     OR context_tenant IS DISTINCT FROM p_tenant_id
     OR media.runtime_caller_allowed_v1(
          ARRAY['svc_media_gateway']
        ) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='invalid playback orchestration authority context';
  END IF;
  IF p_playback_action_id IS NULL THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid playback orchestration authority input';
  END IF;

  SELECT candidate.* INTO action_row
    FROM media.playback_actions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.id=p_playback_action_id;
  IF NOT FOUND THEN RETURN; END IF;

  authorization_evidence_value:=
    action_row.action_document->>'authorization_evidence_id';
  IF action_row.deployment_id IS DISTINCT FROM context_deployment
     OR action_row.tenant_id IS DISTINCT FROM context_tenant
     OR media.valid_playback_action_document_v1(
          action_row.action_document
        ) IS NOT TRUE
     OR action_row.action_document->>'playback_action_id'
          IS DISTINCT FROM action_row.id::text
     OR action_row.action_document->>'source_session_action_id'
          IS DISTINCT FROM action_row.source_session_action_id::text
     OR action_row.action_document->>'session_id'
          IS DISTINCT FROM action_row.session_id::text
     OR action_row.action_document->>'asset_id'
          IS DISTINCT FROM action_row.asset_id::text
     OR action_row.action_document->>'media_kind'
          IS DISTINCT FROM action_row.media_kind
     OR action_row.action_document->>'policy_snapshot_id'
          IS DISTINCT FROM action_row.policy_snapshot_id::text
     OR media.valid_uuid_token(
          authorization_evidence_value
        ) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback orchestration authority invariant conflict';
  END IF;

  -- Rebuild the immutable request envelope. This binds the separately
  -- returned evidence UUID to the hash committed when the action and its
  -- outbox event were accepted, instead of trusting mutable broker input.
  authority_payload:=media.safe_media_outbox_envelope_v1(
    action_row.request_event_id,'media.playback_requested',
    action_row.deployment_id,action_row.tenant_id,action_row.id,
    action_row.session_id,action_row.source_session_action_id,
    action_row.accepted_at,pg_catalog.jsonb_build_object(
      'playback_action_id',action_row.id,
      'source_session_action_id',action_row.source_session_action_id,
      'session_id',action_row.session_id,'asset_id',action_row.asset_id,
      'media_kind',action_row.media_kind,
      'policy_snapshot_id',action_row.policy_snapshot_id,
      'authorization_evidence_id',authorization_evidence_value,
      'site_id',action_row.site_id,
      'deployment_epoch',action_row.deployment_epoch
    )
  );
  IF extensions.digest(authority_payload,'sha256') IS DISTINCT FROM
       action_row.request_outbox_payload_sha256 THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback orchestration authority evidence hash conflict';
  END IF;

  playback_value:=media.playback_action_document_v1(action_row);
  IF playback_value IS NULL OR pg_catalog.octet_length(
       pg_catalog.convert_to(playback_value::text,'UTF8')
     )>16384 THEN
    RAISE EXCEPTION USING ERRCODE='54000',
      MESSAGE='playback orchestration authority document limit exceeded';
  END IF;
  RETURN QUERY SELECT playback_value,authorization_evidence_value::uuid;
END
$function$;

COMMENT ON FUNCTION media.lookup_playback_orchestration_authority_v1(
  uuid,uuid
) IS
'Bounded media-gateway-only durable playback action authority lookup; returns the exact playback projection plus the validated authorization evidence UUID stored in the immutable action document';

RESET ROLE;
SET LOCAL ROLE owner_messaging;
REVOKE REFERENCES ON TABLE messaging.outbox FROM owner_media;
RESET ROLE;
REVOKE REFERENCES ON TABLE platform.deployments,platform.tenants FROM owner_media;
REVOKE REFERENCES ON TABLE objectstore.objects,objectstore.scan_results
FROM owner_media;

REVOKE ALL ON TABLE
  media.playback_grant_key_versions,
  media.assets,media.asset_grants,media.asset_accesses,
  media.playback_actions,media.playback_operations,media.playback_events
FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,
  svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,svc_archive,
  svc_audit_writer,svc_media_gateway;

REVOKE ALL ON FUNCTION
  objectstore.media_object_authority_v1(uuid,uuid,uuid),
  objectstore.create_media_upload_v1(
    uuid,uuid,uuid,uuid,uuid,text,bigint,bytea
  ),
  objectstore.complete_media_upload_v1(
    uuid,uuid,uuid,uuid,uuid,text,bigint,bytea
  )
FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,
  svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,svc_archive,
  svc_audit_writer,svc_media_gateway;

GRANT USAGE ON SCHEMA objectstore TO svc_control_api;
GRANT EXECUTE ON FUNCTION
  objectstore.create_media_upload_v1(
    uuid,uuid,uuid,uuid,uuid,text,bigint,bytea
  ),
  objectstore.complete_media_upload_v1(
    uuid,uuid,uuid,uuid,uuid,text,bigint,bytea
  )
TO svc_control_api;

REVOKE ALL ON FUNCTION
  messaging.valid_media_playback_dead_letter_redaction_v1(bytea),
  media.guard_asset_v1(),media.guard_asset_grant_v1(),
  media.guard_playback_projection_v1(),
  media.guard_playback_grant_key_registry_v1(),
  media.runtime_caller_allowed_v1(text[]),
  media.asset_document_v1(media.assets),
  media.asset_grant_document_v1(media.asset_grants),
  media.asset_access_document_v1(media.asset_accesses),
  media.valid_playback_action_document_v1(jsonb),
  media.valid_playback_operation_document_v1(jsonb),
  media.valid_playback_result_document_v1(jsonb,text),
  media.playback_result_hash_v1(jsonb,text),
  media.valid_playback_event_document_v1(jsonb),
  media.playback_action_document_v1(media.playback_actions),
  media.playback_operation_document_v1(media.playback_operations),
  media.playback_work_document_v1(
    media.playback_operations,media.playback_actions
  ),
  media.playback_event_document_v1(media.playback_events),
  media.safe_media_outbox_envelope_v1(
    uuid,text,uuid,uuid,uuid,uuid,uuid,timestamptz,jsonb
  ),
  media.assert_playback_session_authority_v1(uuid,uuid,uuid,text,bigint),
  media.insert_media_identity_v1(uuid,uuid,text,uuid,timestamptz),
  media.insert_media_outbox_v1(
    uuid,uuid,text,uuid,text,bytea,bigint,timestamptz
  ),
  media.issue_asset_grant_internal_v1(
    uuid,text,bigint,uuid,uuid,uuid,text,bytea,text,integer,bytea,text,
    timestamptz,timestamptz
  ),
  media.assert_playback_event_authority_v1(uuid,uuid,uuid,text,bigint,text)
FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,
  svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,svc_archive,
  svc_audit_writer,svc_media_gateway;

REVOKE ALL ON FUNCTION
  media.register_media_asset_v1(
    uuid,text,bigint,uuid,uuid,uuid,text,uuid,timestamptz
  ),
  media.lookup_media_asset_v1(uuid,uuid),
  media.issue_sms_asset_grant_v1(
    uuid,text,bigint,uuid,uuid,bytea,text,integer,bytea,text,timestamptz,timestamptz
  ),
  media.issue_playback_asset_grant_v1(
    uuid,text,bigint,uuid,uuid,uuid,bytea,text,integer,bytea,text,timestamptz,timestamptz
  ),
  media.redeem_media_asset_grant_v1(
    uuid,text,bigint,uuid,uuid,bytea,text,integer,bytea,timestamptz
  ),
  media.revoke_media_asset_grant_v1(
    uuid,text,bigint,uuid,uuid,bytea,text,timestamptz
  ),
  media.retire_media_asset_v1(
    uuid,text,bigint,uuid,uuid,bytea,text,timestamptz
  ),
  media.accept_playback_action_v1(
    uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,text,bytea,jsonb,timestamptz
  ),
  media.request_playback_operation_v1(
    uuid,text,bigint,uuid,uuid,uuid,uuid,text,text,bytea,bytea,jsonb,timestamptz
  ),
  media.claim_playback_operation_v1(
    uuid,text,bigint,uuid,uuid,bytea,timestamptz
  ),
  media.rotate_playback_grant_key_v1(integer,integer),
  media.retire_playback_grant_key_v1(integer),
  media.pin_playback_grant_key_version_v1(
    uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid
  ),
  media.resolve_playback_operation_v3(
    uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid
  ),
  media.claim_playback_operation_with_jit_grant_v2(
    uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text
  ),
  media.claim_playback_operation_with_jit_grant_v3(
    uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text
  ),
  media.complete_playback_operation_v1(
    uuid,text,bigint,uuid,uuid,uuid,bytea,jsonb,timestamptz
  ),
  media.apply_playback_event_v1(
    uuid,text,bigint,uuid,uuid,uuid,bytea,jsonb,timestamptz
  ),
  media.lookup_playback_action_v1(uuid,uuid),
  media.lookup_playback_orchestration_authority_v1(uuid,uuid)
FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,
  svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,svc_archive,
  svc_audit_writer,svc_media_gateway;

GRANT USAGE ON SCHEMA media TO svc_control_api,svc_media_gateway,svc_archive;
GRANT EXECUTE ON FUNCTION
  media.register_media_asset_v1(
    uuid,text,bigint,uuid,uuid,uuid,text,uuid,timestamptz
  ),
  media.lookup_media_asset_v1(uuid,uuid),
  media.issue_sms_asset_grant_v1(
    uuid,text,bigint,uuid,uuid,bytea,text,integer,bytea,text,timestamptz,timestamptz
  ),
  media.redeem_media_asset_grant_v1(
    uuid,text,bigint,uuid,uuid,bytea,text,integer,bytea,timestamptz
  ),
  media.revoke_media_asset_grant_v1(
    uuid,text,bigint,uuid,uuid,bytea,text,timestamptz
  )
TO svc_control_api;
GRANT EXECUTE ON FUNCTION
  media.lookup_media_asset_v1(uuid,uuid),
  media.redeem_media_asset_grant_v1(
    uuid,text,bigint,uuid,uuid,bytea,text,integer,bytea,timestamptz
  ),
  media.revoke_media_asset_grant_v1(
    uuid,text,bigint,uuid,uuid,bytea,text,timestamptz
  ),
  media.accept_playback_action_v1(
    uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,text,bytea,jsonb,timestamptz
  ),
  media.request_playback_operation_v1(
    uuid,text,bigint,uuid,uuid,uuid,uuid,text,text,bytea,bytea,jsonb,timestamptz
  ),
  media.claim_playback_operation_v1(
    uuid,text,bigint,uuid,uuid,bytea,timestamptz
  ),
  media.pin_playback_grant_key_version_v1(
    uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid
  ),
  media.resolve_playback_operation_v3(
    uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid
  ),
  media.claim_playback_operation_with_jit_grant_v3(
    uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text
  ),
  media.complete_playback_operation_v1(
    uuid,text,bigint,uuid,uuid,uuid,bytea,jsonb,timestamptz
  ),
  media.apply_playback_event_v1(
    uuid,text,bigint,uuid,uuid,uuid,bytea,jsonb,timestamptz
  ),
  media.lookup_playback_action_v1(uuid,uuid),
  media.lookup_playback_orchestration_authority_v1(uuid,uuid)
TO svc_media_gateway;
GRANT EXECUTE ON FUNCTION
  media.lookup_media_asset_v1(uuid,uuid),
  media.retire_media_asset_v1(
    uuid,text,bigint,uuid,uuid,bytea,text,timestamptz
  ),
  media.lookup_playback_action_v1(uuid,uuid)
TO svc_archive;

COMMENT ON TABLE media.playback_grant_key_versions IS
  'Append-only deployment/purpose HMAC version lifecycle metadata; contains no key material. Runtime rotation/retirement is disabled until a dedicated 071 key-management identity and readiness quorum exist.';
COMMENT ON TABLE media.assets IS
  'RPC-only clean media asset registrations bound to current object and scan evidence. No object key, URL, credential, raw media, codec claim, billing fact or synthetic CDR is stored.';
COMMENT ON TABLE media.asset_grants IS
  'Purpose-separated short-lived SMS download or XMS playback-fetch grants. Only a nonzero digest and key/format versions are stored; raw bearer secrets and URLs never enter PostgreSQL.';
COMMENT ON TABLE media.asset_accesses IS
  'Append-only evidence for successful single-use grant redemption; denied attempts and raw bearer material are not persisted here.';
COMMENT ON TABLE media.playback_actions IS
  'Durable session/lifecycle-fenced in-call playback action projection without endpoint, object key, URL, SDP, RTP bytes, vendor payload, duration or financial data.';
COMMENT ON TABLE media.playback_operations IS
  'Idempotent play/query/stop operation journal with claim, unknown and reconciliation semantics. Actual Dialogic calls and token minting are external boundaries.';
COMMENT ON TABLE media.playback_events IS
  'Append-only canonical playback events with digest/evidence binding. A concrete authenticated Dialogic event source is not established by this migration.';

COMMENT ON FUNCTION media.claim_playback_operation_with_jit_grant_v2(
  uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text
) IS
'Internal atomic pending play helper; runtime EXECUTE is revoked and state-first v3 is the sole media-gateway JIT boundary';
COMMENT ON FUNCTION media.claim_playback_operation_with_jit_grant_v3(
  uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text
) IS
'Media-gateway state-first JIT claim: terminal/executing recovery is caller-crypto-free; only a pending operation with an immutable readable key pin may issue and bind one database-timed 15-minute fetch grant';

DO $postflight$
DECLARE
  table_name text;
  role_name text;
  privilege_name text;
  function_signature text;
  function_oid pg_catalog.regprocedure;
  function_contract record;
  helper_contract record;
  contract_ok boolean;
  runtime_roles text[]:=ARRAY[
    'anon','authenticated','service_role','svc_control_api','svc_ingest',
    'svc_compliance','svc_billing','svc_routing','svc_scheduler','svc_dlr',
    'svc_archive','svc_audit_writer','svc_media_gateway'
  ]::text[];
BEGIN
  FOREACH table_name IN ARRAY ARRAY[
    'assets','asset_grants','asset_accesses','playback_actions',
    'playback_operations','playback_events'
  ] LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_class AS relation
      JOIN pg_catalog.pg_namespace AS namespace
        ON namespace.oid=relation.relnamespace
      JOIN pg_catalog.pg_roles AS owner_role
        ON owner_role.oid=relation.relowner
       WHERE namespace.nspname='media' AND relation.relname=table_name
         AND relation.relkind='r' AND relation.relrowsecurity
         AND relation.relforcerowsecurity AND owner_role.rolname='owner_media'
    ) THEN
      RAISE EXCEPTION 'media.% owner or FORCE RLS contract failed',table_name;
    END IF;
    IF (
      SELECT pg_catalog.count(*)
        FROM pg_catalog.pg_policies AS policy
       WHERE policy.schemaname='media' AND policy.tablename=table_name
         AND policy.cmd='ALL'
         AND policy.roles=ARRAY['owner_media']::name[]
         AND policy.qual LIKE '%context_matches%'
         AND policy.with_check LIKE '%context_matches%'
    )<>1 OR (
      SELECT pg_catalog.count(*) FROM pg_catalog.pg_policies AS policy
       WHERE policy.schemaname='media' AND policy.tablename=table_name
    )<>1 THEN
      RAISE EXCEPTION 'media.% RPC-only policy contract failed',table_name;
    END IF;
    FOREACH role_name IN ARRAY runtime_roles LOOP
      FOREACH privilege_name IN ARRAY ARRAY[
        'SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
      ] LOOP
        IF pg_catalog.has_table_privilege(
             role_name,pg_catalog.to_regclass('media.'||table_name),
             privilege_name
           ) THEN
          RAISE EXCEPTION '070 direct %.% privilege leaked to %',
            table_name,privilege_name,role_name;
        END IF;
      END LOOP;
    END LOOP;
  END LOOP;

  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_class AS relation
    JOIN pg_catalog.pg_namespace AS namespace
      ON namespace.oid=relation.relnamespace
    JOIN pg_catalog.pg_roles AS owner_role
      ON owner_role.oid=relation.relowner
     WHERE namespace.nspname='media'
       AND relation.relname='playback_grant_key_versions'
       AND relation.relkind='r' AND relation.relrowsecurity
       AND relation.relforcerowsecurity AND owner_role.rolname='owner_media'
  ) OR (
    SELECT pg_catalog.count(*) FROM pg_catalog.pg_policies AS policy
     WHERE policy.schemaname='media'
       AND policy.tablename='playback_grant_key_versions'
       AND policy.policyname='playback_grant_key_versions_owner_deployment'
       AND policy.cmd='ALL'
       AND policy.roles=ARRAY['owner_media']::name[]
       AND policy.qual LIKE '%current_deployment_id%'
       AND policy.with_check LIKE '%current_deployment_id%'
  )<>1 OR (
    SELECT pg_catalog.count(*) FROM pg_catalog.pg_policies AS policy
     WHERE policy.schemaname='media'
       AND policy.tablename='playback_grant_key_versions'
  )<>1 OR NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_indexes AS catalog_index
     WHERE catalog_index.schemaname='media'
       AND catalog_index.indexname=
             'playback_grant_key_versions_one_active_idx'
       AND catalog_index.indexdef LIKE 'CREATE UNIQUE INDEX%'
       AND catalog_index.indexdef LIKE '%WHERE (state = ''active''%'
  ) THEN
    RAISE EXCEPTION
      '070 playback grant key registry owner/RLS/active invariant failed';
  END IF;
  FOREACH role_name IN ARRAY runtime_roles LOOP
    FOREACH privilege_name IN ARRAY ARRAY[
      'SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
    ] LOOP
      IF pg_catalog.has_table_privilege(
           role_name,'media.playback_grant_key_versions'::pg_catalog.regclass,
           privilege_name
         ) THEN
        RAISE EXCEPTION '070 key registry direct % leaked to %',
          privilege_name,role_name;
      END IF;
    END LOOP;
  END LOOP;

  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_constraint
     WHERE conrelid='objectstore.objects'::pg_catalog.regclass
       AND conname='objects_bucket_allowlist' AND contype='c' AND convalidated
       AND pg_catalog.pg_get_constraintdef(oid) LIKE '%media-assets%'
  ) OR NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_constraint
     WHERE conrelid='objectstore.objects'::pg_catalog.regclass
       AND conname='objects_deployment_tenant_id_uidx'
       AND contype='u' AND convalidated
       AND pg_catalog.pg_get_constraintdef(oid)=
           'UNIQUE (deployment_id, tenant_id, id)'
  ) OR NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_constraint
     WHERE conrelid='objectstore.scan_results'::pg_catalog.regclass
       AND conname='scan_results_deployment_tenant_id_uidx'
       AND contype='u' AND convalidated
       AND pg_catalog.pg_get_constraintdef(oid)=
           'UNIQUE (deployment_id, tenant_id, id)'
  ) THEN
    RAISE EXCEPTION '070 objectstore bucket or deployment scope missing';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_constraint
     WHERE conrelid='media.asset_accesses'::pg_catalog.regclass
       AND contype='u' AND convalidated
       AND pg_catalog.pg_get_constraintdef(oid)=
           'UNIQUE (deployment_id, tenant_id, grant_id)'
  ) OR NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_constraint
     WHERE conrelid='media.playback_operations'::pg_catalog.regclass
       AND contype='u' AND convalidated
       AND pg_catalog.pg_get_constraintdef(oid)=
           'UNIQUE (deployment_id, tenant_id, id, playback_action_id)'
  ) OR NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_constraint
     WHERE conrelid='media.playback_events'::pg_catalog.regclass
       AND contype='f' AND convalidated
       AND pg_catalog.pg_get_constraintdef(oid) LIKE
           '%FOREIGN KEY (deployment_id, tenant_id, operation_id, playback_action_id)%'
       AND pg_catalog.pg_get_constraintdef(oid) LIKE
           '%playback_operations(deployment_id, tenant_id, id, playback_action_id)%'
  ) OR NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_indexes
     WHERE schemaname='media'
       AND indexname='playback_operations_one_nonterminal_action_idx'
       AND indexdef LIKE 'CREATE UNIQUE INDEX%'
       AND indexdef LIKE '%WHERE (state = ANY%'
       AND indexdef LIKE '%pending%'
       AND indexdef LIKE '%executing%'
       AND indexdef LIKE '%unknown%'
  ) OR NOT EXISTS (
    SELECT 1 FROM information_schema.columns AS catalog_column
     WHERE catalog_column.table_schema='media'
       AND catalog_column.table_name='asset_grants'
       AND catalog_column.column_name='retention_until_snapshot'
       AND catalog_column.is_nullable='NO'
  ) OR NOT EXISTS (
    SELECT 1 FROM information_schema.columns AS catalog_column
     WHERE catalog_column.table_schema='media'
       AND catalog_column.table_name='playback_operations'
       AND catalog_column.column_name='action_fence_version'
       AND catalog_column.is_nullable='NO'
  ) OR NOT EXISTS (
    SELECT 1 FROM information_schema.columns AS catalog_column
     WHERE catalog_column.table_schema='media'
       AND catalog_column.table_name='playback_operations'
       AND catalog_column.column_name='pinned_hmac_key_version'
       AND catalog_column.is_nullable='YES'
  ) THEN
    RAISE EXCEPTION '070 physical grant/playback invariant missing';
  END IF;

  IF EXISTS (
    SELECT 1 FROM information_schema.columns AS catalog_column
     WHERE catalog_column.table_schema='media'
       AND catalog_column.table_name IN (
         'assets','asset_grants','asset_accesses','playback_actions',
         'playback_operations','playback_events',
         'playback_grant_key_versions'
       ) AND catalog_column.column_name~
         '(^raw|url|object_key|credential|password|secret_value|sdp|rtp_packet|vendor_payload|billing|ledger|duration|price|amount|currency)'
  ) THEN
    RAISE EXCEPTION '070 forbidden sensitive or financial column detected';
  END IF;

  FOR function_contract IN
    SELECT * FROM (VALUES
      ('messaging.store_media_playback_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)',
       'owner_messaging',ARRAY['svc_media_gateway']::text[]),
      ('messaging.store_media_playback_orchestration_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)',
       'owner_messaging',ARRAY['svc_media_gateway']::text[]),
      ('objectstore.create_media_upload_v1(uuid,uuid,uuid,uuid,uuid,text,bigint,bytea)',
       'owner_objectstore',ARRAY['svc_control_api']::text[]),
      ('objectstore.complete_media_upload_v1(uuid,uuid,uuid,uuid,uuid,text,bigint,bytea)',
       'owner_objectstore',ARRAY['svc_control_api']::text[]),
      ('media.register_media_asset_v1(uuid,text,bigint,uuid,uuid,uuid,text,uuid,timestamptz)',
       'owner_media',ARRAY['svc_control_api']::text[]),
      ('media.lookup_media_asset_v1(uuid,uuid)',
       'owner_media',ARRAY['svc_control_api','svc_media_gateway','svc_archive']::text[]),
      ('media.issue_sms_asset_grant_v1(uuid,text,bigint,uuid,uuid,bytea,text,integer,bytea,text,timestamptz,timestamptz)',
       'owner_media',ARRAY['svc_control_api']::text[]),
      ('media.issue_playback_asset_grant_v1(uuid,text,bigint,uuid,uuid,uuid,bytea,text,integer,bytea,text,timestamptz,timestamptz)',
       'owner_media',ARRAY[]::text[]),
      ('media.redeem_media_asset_grant_v1(uuid,text,bigint,uuid,uuid,bytea,text,integer,bytea,timestamptz)',
       'owner_media',ARRAY['svc_control_api','svc_media_gateway']::text[]),
      ('media.revoke_media_asset_grant_v1(uuid,text,bigint,uuid,uuid,bytea,text,timestamptz)',
       'owner_media',ARRAY['svc_control_api','svc_media_gateway']::text[]),
      ('media.retire_media_asset_v1(uuid,text,bigint,uuid,uuid,bytea,text,timestamptz)',
       'owner_media',ARRAY['svc_archive']::text[]),
      ('media.accept_playback_action_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,text,bytea,jsonb,timestamptz)',
       'owner_media',ARRAY['svc_media_gateway']::text[]),
      ('media.request_playback_operation_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,text,text,bytea,bytea,jsonb,timestamptz)',
       'owner_media',ARRAY['svc_media_gateway']::text[]),
      ('media.claim_playback_operation_v1(uuid,text,bigint,uuid,uuid,bytea,timestamptz)',
       'owner_media',ARRAY['svc_media_gateway']::text[]),
      ('media.rotate_playback_grant_key_v1(integer,integer)',
       'owner_media',ARRAY[]::text[]),
      ('media.retire_playback_grant_key_v1(integer)',
       'owner_media',ARRAY[]::text[]),
      ('media.pin_playback_grant_key_version_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid)',
       'owner_media',ARRAY['svc_media_gateway']::text[]),
      ('media.resolve_playback_operation_v3(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid)',
       'owner_media',ARRAY['svc_media_gateway']::text[]),
      ('media.claim_playback_operation_with_jit_grant_v2(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text)',
       'owner_media',ARRAY[]::text[]),
      ('media.claim_playback_operation_with_jit_grant_v3(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text)',
       'owner_media',ARRAY['svc_media_gateway']::text[]),
      ('media.complete_playback_operation_v1(uuid,text,bigint,uuid,uuid,uuid,bytea,jsonb,timestamptz)',
       'owner_media',ARRAY['svc_media_gateway']::text[]),
      ('media.apply_playback_event_v1(uuid,text,bigint,uuid,uuid,uuid,bytea,jsonb,timestamptz)',
       'owner_media',ARRAY['svc_media_gateway']::text[]),
      ('media.lookup_playback_action_v1(uuid,uuid)',
       'owner_media',ARRAY['svc_media_gateway','svc_archive']::text[]),
      ('media.lookup_playback_orchestration_authority_v1(uuid,uuid)',
       'owner_media',ARRAY['svc_media_gateway']::text[])
    ) AS expected(signature,owner_name,allowed_roles)
  LOOP
    function_oid:=pg_catalog.to_regprocedure(function_contract.signature);
    IF function_oid IS NULL THEN
      RAISE EXCEPTION '070 public RPC missing: %',function_contract.signature;
    END IF;
    SELECT procedure.prokind='f' AND procedure.prosecdef
       AND owner_role.rolname=function_contract.owner_name
       AND EXISTS (
         SELECT 1 FROM pg_catalog.unnest(procedure.proconfig) AS setting
          WHERE setting LIKE 'search_path=%'
            AND setting NOT LIKE '%public%' AND setting NOT LIKE '%$user%'
       )
      INTO contract_ok
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_roles AS owner_role ON owner_role.oid=procedure.proowner
     WHERE procedure.oid=function_oid::oid;
    IF contract_ok IS DISTINCT FROM true THEN
      RAISE EXCEPTION '070 public RPC hardening failed: %',
        function_contract.signature;
    END IF;
    FOREACH role_name IN ARRAY runtime_roles LOOP
      IF pg_catalog.has_function_privilege(
           role_name,function_oid,'EXECUTE'
         ) IS DISTINCT FROM (
           role_name=ANY(function_contract.allowed_roles)
         ) THEN
        RAISE EXCEPTION '070 RPC ACL mismatch for % on %',
          role_name,function_contract.signature;
      END IF;
    END LOOP;
    IF EXISTS (
      SELECT 1 FROM pg_catalog.pg_proc AS procedure
      CROSS JOIN LATERAL pg_catalog.aclexplode(
        COALESCE(
          procedure.proacl,
          pg_catalog.acldefault('f',procedure.proowner)
        )
      ) AS privilege
       WHERE procedure.oid=function_oid::oid AND privilege.grantee=0
         AND privilege.privilege_type='EXECUTE'
    ) THEN
      RAISE EXCEPTION '070 PUBLIC execute leaked for %',
        function_contract.signature;
    END IF;
  END LOOP;

  FOR helper_contract IN
    SELECT * FROM (VALUES
      ('messaging.valid_media_playback_dead_letter_redaction_v1(bytea)',
       'owner_messaging'),
      ('objectstore.media_object_authority_v1(uuid,uuid,uuid)','owner_objectstore'),
      ('media.guard_asset_v1()','owner_media'),
      ('media.guard_asset_grant_v1()','owner_media'),
      ('media.guard_playback_projection_v1()','owner_media'),
      ('media.guard_playback_grant_key_registry_v1()','owner_media'),
      ('media.runtime_caller_allowed_v1(text[])','owner_media'),
      ('media.playback_grant_key_dependencies_v1(uuid,text,integer)',
       'app_workflow_definer'),
      ('media.asset_document_v1(media.assets)','owner_media'),
      ('media.asset_grant_document_v1(media.asset_grants)','owner_media'),
      ('media.asset_access_document_v1(media.asset_accesses)','owner_media'),
      ('media.valid_playback_action_document_v1(jsonb)','owner_media'),
      ('media.valid_playback_operation_document_v1(jsonb)','owner_media'),
      ('media.valid_playback_result_document_v1(jsonb,text)','owner_media'),
      ('media.playback_result_hash_v1(jsonb,text)','owner_media'),
      ('media.valid_playback_event_document_v1(jsonb)','owner_media'),
      ('media.playback_action_document_v1(media.playback_actions)','owner_media'),
      ('media.playback_operation_document_v1(media.playback_operations)','owner_media'),
      ('media.playback_work_document_v1(media.playback_operations,media.playback_actions)','owner_media'),
      ('media.playback_event_document_v1(media.playback_events)','owner_media'),
      ('media.safe_media_outbox_envelope_v1(uuid,text,uuid,uuid,uuid,uuid,uuid,timestamptz,jsonb)','owner_media'),
      ('media.assert_playback_session_authority_v1(uuid,uuid,uuid,text,bigint)','owner_media'),
      ('media.insert_media_identity_v1(uuid,uuid,text,uuid,timestamptz)','owner_media'),
      ('media.insert_media_outbox_v1(uuid,uuid,text,uuid,text,bytea,bigint,timestamptz)','owner_media'),
      ('media.issue_asset_grant_internal_v1(uuid,text,bigint,uuid,uuid,uuid,text,bytea,text,integer,bytea,text,timestamptz,timestamptz)','owner_media'),
      ('media.assert_playback_event_authority_v1(uuid,uuid,uuid,text,bigint,text)','owner_media')
    ) AS expected(signature,owner_name)
  LOOP
    function_oid:=pg_catalog.to_regprocedure(helper_contract.signature);
    IF function_oid IS NULL THEN
      RAISE EXCEPTION '070 internal helper missing: %',helper_contract.signature;
    END IF;
    SELECT owner_role.rolname=helper_contract.owner_name
       AND EXISTS (
         SELECT 1 FROM pg_catalog.unnest(procedure.proconfig) AS setting
          WHERE setting LIKE 'search_path=%'
            AND setting NOT LIKE '%public%' AND setting NOT LIKE '%$user%'
       )
      INTO contract_ok
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_roles AS owner_role ON owner_role.oid=procedure.proowner
     WHERE procedure.oid=function_oid::oid;
    IF contract_ok IS DISTINCT FROM true THEN
      RAISE EXCEPTION '070 internal helper hardening failed: %',
        helper_contract.signature;
    END IF;
    FOREACH role_name IN ARRAY runtime_roles LOOP
      IF pg_catalog.has_function_privilege(role_name,function_oid,'EXECUTE') THEN
        RAISE EXCEPTION '070 internal helper execute leaked to % on %',
          role_name,helper_contract.signature;
      END IF;
    END LOOP;
  END LOOP;

  IF pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'media.playback_work_document_v1(media.playback_operations,media.playback_actions)'::pg_catalog.regprocedure
       ),'''claimed_at'',operation_value.claimed_at'
     )=0
     OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'media.playback_work_document_v1(media.playback_operations,media.playback_actions)'::pg_catalog.regprocedure
       ),'''request_event_id'',action_value.request_event_id'
     )=0
     OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'media.playback_work_document_v1(media.playback_operations,media.playback_actions)'::pg_catalog.regprocedure
       ),'>16384'
     )=0
     OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'media.playback_operation_document_v1(media.playback_operations)'::pg_catalog.regprocedure
       ),'''result_hash'',pg_catalog.encode(value.result_hash,''hex'')'
     )=0 THEN
    RAISE EXCEPTION '070 durable playback proof document contract missing';
  END IF;

  IF pg_catalog.strpos(
       pg_catalog.pg_get_constraintdef((
         SELECT constraint_row.oid
           FROM pg_catalog.pg_constraint AS constraint_row
          WHERE constraint_row.conrelid=
                  'media.playback_operations'::pg_catalog.regclass
            AND constraint_row.conname='playback_operations_kind'
       )),'''pending'''
     )=0
     OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'media.valid_playback_operation_document_v1(jsonb)'::pg_catalog.regprocedure
       ),'''asset_id'''
     )=0
     OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'media.request_playback_operation_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,text,text,bytea,bytea,jsonb,timestamptz)'::pg_catalog.regprocedure
       ),'''asset_id'',action_row.asset_id'
     )=0 THEN
    RAISE EXCEPTION
      '070 planned playback grant request/asset projection contract missing';
  END IF;

  IF NOT EXISTS (
    SELECT 1
      FROM pg_catalog.pg_proc AS procedure
     WHERE procedure.oid=
       'media.claim_playback_operation_with_jit_grant_v2(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text)'::pg_catalog.regprocedure
       AND procedure.provolatile='v' AND procedure.prosecdef
       AND procedure.proretset
       AND procedure.prorettype='pg_catalog.record'::pg_catalog.regtype
       AND pg_catalog.pg_get_function_result(procedure.oid)=
         'TABLE(decision text, work_document jsonb, result_document jsonb, completed_at timestamp with time zone)'
       AND procedure.proconfig @>
         ARRAY['search_path=""','TimeZone=UTC']::text[]
       AND pg_catalog.pg_get_function_identity_arguments(procedure.oid)
             NOT LIKE '%timestamp%'
  )
     OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'media.claim_playback_operation_with_jit_grant_v2(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text)'::pg_catalog.regprocedure
       ),'pg_catalog.statement_timestamp()'
     )=0
     OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'media.claim_playback_operation_with_jit_grant_v2(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text)'::pg_catalog.regprocedure
       ),'interval ''15 minutes'''
     )=0
     OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'media.claim_playback_operation_with_jit_grant_v2(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text)'::pg_catalog.regprocedure
       ),'media.issue_asset_grant_internal_v1('
     )=0
     OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'media.claim_playback_operation_with_jit_grant_v2(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text)'::pg_catalog.regprocedure
       ),'grant_id=p_planned_grant_id'
     )=0 THEN
    RAISE EXCEPTION
      '070 database-timed atomic JIT playback grant claim contract missing';
  END IF;

  IF NOT EXISTS (
    SELECT 1
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_roles AS owner_role
        ON owner_role.oid=procedure.proowner
     WHERE procedure.oid=
       'media.lookup_playback_orchestration_authority_v1(uuid,uuid)'::pg_catalog.regprocedure
       AND procedure.prokind='f' AND procedure.proretset
       AND procedure.prorettype='pg_catalog.record'::pg_catalog.regtype
       AND procedure.provolatile='s' AND procedure.prosecdef
       AND owner_role.rolname='owner_media'
       AND pg_catalog.pg_get_function_result(procedure.oid)=
         'TABLE(playback_document jsonb, authorization_evidence_id uuid)'
  )
     OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'media.lookup_playback_orchestration_authority_v1(uuid,uuid)'::pg_catalog.regprocedure
       ),'media.valid_playback_action_document_v1('
     )=0
     OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'media.lookup_playback_orchestration_authority_v1(uuid,uuid)'::pg_catalog.regprocedure
       ),'authorization_evidence_value::uuid'
     )=0
     OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'media.lookup_playback_orchestration_authority_v1(uuid,uuid)'::pg_catalog.regprocedure
       ),'action_row.request_outbox_payload_sha256'
     )=0
     OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'media.lookup_playback_orchestration_authority_v1(uuid,uuid)'::pg_catalog.regprocedure
       ),'ARRAY[''svc_media_gateway'']'
     )=0
     OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'media.lookup_playback_orchestration_authority_v1(uuid,uuid)'::pg_catalog.regprocedure
       ),'>16384'
     )=0 THEN
    RAISE EXCEPTION
      '070 playback orchestration durable authority boundary missing or widened';
  END IF;

  IF NOT EXISTS (
    SELECT 1
      FROM pg_catalog.pg_proc AS procedure
     WHERE procedure.oid=
       'messaging.store_media_playback_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)'::pg_catalog.regprocedure
       AND procedure.prokind='f'
       AND NOT procedure.proretset
       AND procedure.prorettype='pg_catalog.text'::pg_catalog.regtype
       AND procedure.provolatile='v'
  )
     OR pg_catalog.has_table_privilege(
       'svc_media_gateway','messaging.dead_letters','SELECT'
     )
     OR pg_catalog.has_table_privilege(
       'svc_media_gateway','messaging.dead_letters','INSERT'
     )
     OR pg_catalog.has_table_privilege(
       'svc_media_gateway','messaging.dead_letters','UPDATE'
     )
     OR pg_catalog.has_table_privilege(
       'svc_media_gateway','messaging.dead_letters','DELETE'
     )
     OR pg_catalog.has_table_privilege(
       'svc_media_gateway','messaging.dead_letters','REFERENCES'
     )
     OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'messaging.store_media_playback_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)'::pg_catalog.regprocedure
       ),'''media-gateway.playback.v1'''
     )=0
     OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'messaging.store_media_playback_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)'::pg_catalog.regprocedure
       ),'''media.playback_operation_requested'''
     )=0
     OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'messaging.store_media_playback_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)'::pg_catalog.regprocedure
       ),'''UNKNOWN_SCHEMA_MAJOR'''
     )=0
     OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'messaging.store_media_playback_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)'::pg_catalog.regprocedure
       ),'''INVALID_V1'''
     )=0 THEN
    RAISE EXCEPTION '070 playback dead-letter boundary missing or widened';
  END IF;

  IF NOT EXISTS (
    SELECT 1
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_roles AS owner_role
        ON owner_role.oid=procedure.proowner
     WHERE procedure.oid=
       'messaging.store_media_playback_orchestration_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)'::pg_catalog.regprocedure
       AND procedure.prokind='f' AND NOT procedure.proretset
       AND procedure.prorettype='pg_catalog.text'::pg_catalog.regtype
       AND procedure.provolatile='v' AND procedure.prosecdef
       AND owner_role.rolname='owner_messaging'
  )
     OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'messaging.store_media_playback_orchestration_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)'::pg_catalog.regprocedure
       ),'''media-gateway.playback-orchestration.v1'''
     )=0
     OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'messaging.store_media_playback_orchestration_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)'::pg_catalog.regprocedure
       ),'''media.playback_requested'''
     )=0
     OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'messaging.store_media_playback_orchestration_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)'::pg_catalog.regprocedure
       ),'''UNKNOWN_SCHEMA_MAJOR'''
     )=0
     OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'messaging.store_media_playback_orchestration_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)'::pg_catalog.regprocedure
       ),'''INVALID_V1'''
     )=0
     OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'messaging.store_media_playback_orchestration_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)'::pg_catalog.regprocedure
       ),'''media-gateway.playback.v1'''
     )<>0
     OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'messaging.store_media_playback_orchestration_dead_letter_v1(uuid,uuid,text,uuid,text,integer,text,bytea,timestamptz)'::pg_catalog.regprocedure
       ),'''media.playback_operation_requested'''
     )<>0 THEN
    RAISE EXCEPTION
      '070 playback orchestration dead-letter boundary missing or widened';
  END IF;

  IF pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'media.guard_asset_grant_v1()'::pg_catalog.regprocedure
       ),'NEW.secret_format_version IS DISTINCT FROM OLD.secret_format_version'
     )=0 OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'media.guard_asset_grant_v1()'::pg_catalog.regprocedure
       ),'NEW.hmac_key_version IS DISTINCT FROM OLD.hmac_key_version'
     )=0 OR pg_catalog.strpos(
       pg_catalog.pg_get_functiondef(
         'objectstore.media_object_authority_v1(uuid,uuid,uuid)'::pg_catalog.regprocedure
       ),'FOR UPDATE'
     )=0 THEN
    RAISE EXCEPTION '070 immutable grant or object authority guard missing';
  END IF;
END
$postflight$;

COMMIT;
