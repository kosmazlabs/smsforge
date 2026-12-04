BEGIN;

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '120s';

DO $preflight$
BEGIN
  IF pg_catalog.to_regclass('supabase_migrations.sms_project_migrations') IS NULL
     OR pg_catalog.to_regrole('owner_media') IS NULL
     OR pg_catalog.to_regrole('owner_messaging') IS NULL
     OR pg_catalog.to_regrole('svc_media_gateway') IS NULL
     OR pg_catalog.to_regrole('svc_billing') IS NULL
     OR pg_catalog.to_regrole('svc_archive') IS NULL
     OR pg_catalog.to_regclass('media.sessions') IS NULL
     OR pg_catalog.to_regclass('media.session_attempts') IS NULL
     OR pg_catalog.to_regclass('media.session_actions') IS NULL
     OR pg_catalog.to_regclass('media.xms_session_bindings') IS NULL
     OR pg_catalog.to_regclass('media.identity_registry') IS NULL
     OR pg_catalog.to_regclass('messaging.outbox') IS NULL
     OR pg_catalog.to_regclass('media.cdr_records') IS NOT NULL
     OR pg_catalog.to_regclass('media.cdr_lineage_heads') IS NOT NULL
     OR pg_catalog.to_regprocedure(
          'media.apply_session_cdr_v1(uuid,text,bigint,uuid,uuid,uuid,jsonb)'
        ) IS NOT NULL THEN
    RAISE EXCEPTION '069 requires an exact, unused migration 068 predecessor';
  END IF;

  IF (SELECT pg_catalog.max(version)
        FROM supabase_migrations.sms_project_migrations)
       IS DISTINCT FROM '20260824006800'
     OR NOT EXISTS (
       SELECT 1
         FROM supabase_migrations.sms_project_migrations
        WHERE version = '20260824006800'
          AND migration_name =
                '20260824006800_media_session_legs_quality_rtcp.sql'
          AND checksum =
                'af0843b2459941c7dd258d9dcbc1df75a10984cc78a4c219a2bc48c9b700b295'
     ) THEN
    RAISE EXCEPTION '069 requires exact migration 068 predecessor';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles
     WHERE rolname = session_user AND (rolsuper OR rolbypassrls)
  ) THEN
    RAISE EXCEPTION '069 catalog changes require elevated migration session_user';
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
       'media_action','message','provider_ingest','webhook'
     ]::text[]
     OR topic_values IS DISTINCT FROM ARRAY[
       'audit.events.v1','audit.evidence.archived.v1',
       'campaigns.run.requested.v1','consents.changed.v1',
       'deliveries.received.v1','exports.completed.v1',
       'inbound.received.v1','media.action_completed.v1',
       'media.action_requested.v1','messages.accepted.v1',
       'messages.cleared.v1','messages.dispatch.v1','messages.funded.v1',
       'messages.priority.otp.v1','messages.quoted.v1',
       'provider.ingest.quarantined.v1','webhooks.pending.v1'
     ]::text[]
     OR identity_values IS DISTINCT FROM ARRAY[
       'action_event','delivery_intent','media_attempt','media_session',
       'reconciliation_item','result_event','semantic_quarantine',
       'session_action','trigger_receipt'
     ]::text[]
     OR NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_constraint
        WHERE conrelid='messaging.outbox'::pg_catalog.regclass
          AND conname='outbox_dispatch_epoch_shape'
          AND contype='c' AND convalidated
          AND pg_catalog.pg_get_constraintdef(oid)
                LIKE '%media.action_requested.v1%'
          AND pg_catalog.pg_get_constraintdef(oid)
                NOT LIKE '%media.cdr_received.v1%'
     )
     OR NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_constraint
        WHERE conrelid='messaging.outbox'::pg_catalog.regclass
          AND conname='outbox_media_action_shape'
          AND contype='c' AND convalidated
          AND pg_catalog.pg_get_constraintdef(oid)
                LIKE '%aggregate_type = ''media_action''%'
          AND pg_catalog.pg_get_constraintdef(oid)
                NOT LIKE '%media_cdr%'
     )
     OR NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_policy
        WHERE polrelid='messaging.outbox'::pg_catalog.regclass
          AND polname='outbox_media_owner_context'
          AND polroles=ARRAY['owner_media'::pg_catalog.regrole]::oid[]
          AND pg_catalog.pg_get_expr(polqual,polrelid)
                LIKE '%aggregate_type%media_action%'
     ) THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='069 outbox or media identity predecessor drift';
  END IF;
END
$preflight_drift$;

-- Acquire both rollout locks without ever waiting while holding only one.
-- Legacy 063 paths use both registry->outbox and outbox->registry ordering, so
-- a sequential blocking acquisition can deadlock. A failed inner attempt rolls
-- back its partial locks before the bounded retry.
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
      EXIT;
    EXCEPTION WHEN lock_not_available THEN
      IF attempt>=80 THEN
        RAISE EXCEPTION USING ERRCODE='55P03',
          MESSAGE='069 could not quiesce outbox and media identity writers';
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
  DROP CONSTRAINT outbox_media_action_shape,
  ADD CONSTRAINT outbox_aggregate CHECK (
    aggregate_type IN (
      'message','attempt','delivery','inbound','webhook','export','evidence',
      'campaign','provider_ingest','media_action','media_cdr'
    )
  ),
  ADD CONSTRAINT outbox_topic CHECK (topic IN (
    'messages.accepted.v1','messages.cleared.v1','messages.quoted.v1',
    'messages.funded.v1','messages.dispatch.v1','messages.priority.otp.v1',
    'deliveries.received.v1','inbound.received.v1','consents.changed.v1',
    'audit.events.v1','webhooks.pending.v1','exports.completed.v1',
    'audit.evidence.archived.v1','campaigns.run.requested.v1',
    'provider.ingest.quarantined.v1','media.action_requested.v1',
    'media.action_completed.v1','media.cdr_received.v1'
  )),
  ADD CONSTRAINT outbox_dispatch_epoch_shape CHECK (
    (
      topic IN (
        'messages.dispatch.v1','messages.priority.otp.v1',
        'campaigns.run.requested.v1','media.action_requested.v1',
        'media.action_completed.v1','media.cdr_received.v1'
      )
      AND deployment_epoch IS NOT NULL AND deployment_epoch >= 1
    ) OR (
      topic NOT IN (
        'messages.dispatch.v1','messages.priority.otp.v1',
        'campaigns.run.requested.v1','media.action_requested.v1',
        'media.action_completed.v1','media.cdr_received.v1'
      )
      AND deployment_epoch IS NULL
    )
  ),
  ADD CONSTRAINT outbox_media_action_shape CHECK (
    (
      aggregate_type = 'media_action'
      AND topic IN ('media.action_requested.v1','media.action_completed.v1')
      AND deployment_epoch IS NOT NULL AND deployment_epoch >= 1
    ) OR (
      aggregate_type <> 'media_action'
      AND topic NOT IN ('media.action_requested.v1','media.action_completed.v1')
    )
  ),
  ADD CONSTRAINT outbox_media_cdr_shape CHECK (
    (
      aggregate_type = 'media_cdr'
      AND topic = 'media.cdr_received.v1'
      AND deployment_epoch IS NOT NULL AND deployment_epoch >= 1
    ) OR (
      aggregate_type <> 'media_cdr'
      AND topic <> 'media.cdr_received.v1'
    )
  );

CREATE POLICY outbox_media_cdr_owner_context
ON messaging.outbox FOR ALL TO owner_media
USING (
  messaging.context_matches(deployment_id,tenant_id)
  AND aggregate_type = 'media_cdr'
)
WITH CHECK (
  messaging.context_matches(deployment_id,tenant_id)
  AND aggregate_type = 'media_cdr'
);

GRANT SELECT,INSERT,REFERENCES ON TABLE messaging.outbox TO owner_media;

RESET ROLE;
GRANT USAGE ON SCHEMA platform TO owner_media;
GRANT REFERENCES ON TABLE platform.tenants TO owner_media;
SET LOCAL ROLE owner_media;

ALTER TABLE media.identity_registry
  DROP CONSTRAINT media_identity_kind,
  ADD CONSTRAINT media_identity_kind CHECK (
    identity_kind IN (
      'trigger_receipt','delivery_intent','session_action','media_session',
      'media_attempt','action_event','result_event','semantic_quarantine',
      'reconciliation_item','cdr_event','cdr_record','cdr_event_record'
    )
  );

CREATE TABLE media.cdr_records (
  deployment_id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  event_id uuid NOT NULL,
  cdr_record_id uuid NOT NULL,
  delivery_intent_id uuid NOT NULL,
  session_id uuid NOT NULL,
  attempt_id uuid NOT NULL,
  profile_snapshot_id uuid NOT NULL,
  provider_id text NOT NULL,
  provider_record_identity_token text NOT NULL,
  vendor_semantic_sha256 text NOT NULL,
  source_artifact_sha256 text NOT NULL,
  finality text NOT NULL,
  correction_of uuid,
  root_final_record_id uuid,
  correction_sequence integer,
  provider_occurred_at timestamptz NOT NULL,
  received_at timestamptz NOT NULL,
  authentication_evidence_id uuid NOT NULL,
  cdr_evidence_id uuid NOT NULL,
  ingestion_site_id text NOT NULL,
  ingestion_epoch bigint NOT NULL,
  source_action_id uuid NOT NULL,
  causation_event_id uuid NOT NULL,
  outbox_payload_sha256 bytea NOT NULL,
  PRIMARY KEY (deployment_id,cdr_record_id),
  UNIQUE (deployment_id,tenant_id,cdr_record_id),
  UNIQUE (deployment_id,tenant_id,session_id,cdr_record_id),
  UNIQUE (deployment_id,tenant_id,event_id),
  UNIQUE (
    deployment_id,tenant_id,provider_id,provider_record_identity_token
  ),
  UNIQUE (deployment_id,tenant_id,session_id,cdr_record_id,
          root_final_record_id,correction_sequence),
  FOREIGN KEY (deployment_id,tenant_id)
    REFERENCES platform.tenants (deployment_id,id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY (deployment_id,tenant_id,session_id)
    REFERENCES media.sessions (deployment_id,tenant_id,id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY (deployment_id,tenant_id,attempt_id)
    REFERENCES media.session_attempts (deployment_id,tenant_id,id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY (
    deployment_id,tenant_id,source_action_id,delivery_intent_id,session_id
  ) REFERENCES media.session_actions (
    deployment_id,tenant_id,id,parent_intent_id,session_id
  ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY (
    deployment_id,tenant_id,source_action_id,session_id,attempt_id
  ) REFERENCES media.session_actions (
    deployment_id,tenant_id,id,session_id,attempt_id
  ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY (deployment_id,tenant_id,event_id)
    REFERENCES messaging.outbox (deployment_id,tenant_id,id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY (deployment_id,tenant_id,session_id,correction_of)
    REFERENCES media.cdr_records (
      deployment_id,tenant_id,session_id,cdr_record_id
    ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY (deployment_id,tenant_id,session_id,root_final_record_id)
    REFERENCES media.cdr_records (
      deployment_id,tenant_id,session_id,cdr_record_id
    ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  CONSTRAINT media_cdr_provider_identity CHECK (COALESCE(
    provider_id ~ '^[a-z][a-z0-9_-]{2,63}$'
    AND provider_record_identity_token ~ '^tok_[A-Za-z0-9_-]{16,124}$'
    AND pg_catalog.octet_length(provider_record_identity_token)
          BETWEEN 20 AND 128,
    false
  )),
  CONSTRAINT media_cdr_hashes CHECK (COALESCE(
    media.xms_valid_sha256_text(vendor_semantic_sha256)
    AND media.xms_valid_sha256_text(source_artifact_sha256)
    AND pg_catalog.octet_length(outbox_payload_sha256) = 32,
    false
  )),
  CONSTRAINT media_cdr_finality CHECK (COALESCE(
    (finality = 'provisional' AND correction_of IS NULL
      AND root_final_record_id IS NULL AND correction_sequence IS NULL)
    OR (finality = 'final' AND correction_of IS NULL
      AND root_final_record_id = cdr_record_id AND correction_sequence = 0)
    OR (finality = 'correction' AND correction_of IS NOT NULL
      AND correction_of <> cdr_record_id AND root_final_record_id IS NOT NULL
      AND correction_sequence BETWEEN 1 AND 255),
    false
  )),
  CONSTRAINT media_cdr_ingress CHECK (COALESCE(
    ingestion_site_id ~ '^[a-z][a-z0-9-]{2,62}$'
    AND ingestion_epoch >= 1,
    false
  )),
  CONSTRAINT media_cdr_time CHECK (COALESCE(
    pg_catalog.isfinite(provider_occurred_at)
    AND pg_catalog.isfinite(received_at)
    AND provider_occurred_at <= received_at,
    false
  ))
);

CREATE TABLE media.cdr_lineage_heads (
  deployment_id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  session_id uuid NOT NULL,
  root_final_record_id uuid NOT NULL,
  branch_id uuid NOT NULL,
  head_record_id uuid NOT NULL,
  head_correction_sequence integer NOT NULL,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (
    deployment_id,tenant_id,session_id,root_final_record_id,branch_id
  ),
  UNIQUE (deployment_id,tenant_id,session_id,head_record_id),
  FOREIGN KEY (deployment_id,tenant_id,session_id,root_final_record_id)
    REFERENCES media.cdr_records (
      deployment_id,tenant_id,session_id,cdr_record_id
    ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY (deployment_id,tenant_id,session_id,branch_id)
    REFERENCES media.cdr_records (
      deployment_id,tenant_id,session_id,cdr_record_id
    ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY (
    deployment_id,tenant_id,session_id,head_record_id,
    root_final_record_id,head_correction_sequence
  ) REFERENCES media.cdr_records (
    deployment_id,tenant_id,session_id,cdr_record_id,
    root_final_record_id,correction_sequence
  ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  CONSTRAINT media_cdr_lineage_sequence CHECK (
    head_correction_sequence BETWEEN 0 AND 255
  ),
  CONSTRAINT media_cdr_lineage_time CHECK (COALESCE(
    pg_catalog.isfinite(created_at) AND pg_catalog.isfinite(updated_at)
    AND updated_at >= created_at,
    false
  ))
);

CREATE INDEX media_cdr_session_order_idx
  ON media.cdr_records (
    deployment_id,tenant_id,session_id,
    provider_occurred_at,received_at,cdr_record_id,event_id
  );
CREATE INDEX media_cdr_provider_semantic_idx
  ON media.cdr_records (
    deployment_id,tenant_id,provider_id,vendor_semantic_sha256,
    provider_record_identity_token
  );
CREATE INDEX media_cdr_correction_parent_idx
  ON media.cdr_records (
    deployment_id,tenant_id,session_id,correction_of,cdr_record_id
  ) WHERE correction_of IS NOT NULL;

ALTER TABLE media.cdr_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.cdr_records FORCE ROW LEVEL SECURITY;
ALTER TABLE media.cdr_lineage_heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.cdr_lineage_heads FORCE ROW LEVEL SECURITY;

CREATE POLICY media_cdr_records_owner_context
ON media.cdr_records FOR ALL TO owner_media
USING (media.context_matches(deployment_id,tenant_id))
WITH CHECK (media.context_matches(deployment_id,tenant_id));

CREATE POLICY media_cdr_lineage_owner_context
ON media.cdr_lineage_heads FOR ALL TO owner_media
USING (media.context_matches(deployment_id,tenant_id))
WITH CHECK (media.context_matches(deployment_id,tenant_id));

CREATE FUNCTION media.guard_cdr_record_v1()
RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = ''
AS $function$
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='media CDR records are append-only permanent evidence';
  END IF;
  IF pg_catalog.current_setting('app.media_cdr_writer',true)
       IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='direct media CDR record write is forbidden';
  END IF;
  RETURN NEW;
END
$function$;

CREATE FUNCTION media.guard_cdr_lineage_v1()
RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = ''
AS $function$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='media CDR lineage is permanent';
  END IF;
  IF pg_catalog.current_setting('app.media_cdr_writer',true)
       IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='direct media CDR lineage write is forbidden';
  END IF;
  IF TG_OP = 'UPDATE' AND (
       NEW.deployment_id IS DISTINCT FROM OLD.deployment_id
       OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.session_id IS DISTINCT FROM OLD.session_id
       OR NEW.root_final_record_id IS DISTINCT FROM OLD.root_final_record_id
       OR NEW.branch_id IS DISTINCT FROM OLD.branch_id
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.head_record_id IS NOT DISTINCT FROM OLD.head_record_id
       OR NEW.head_correction_sequence <= OLD.head_correction_sequence
       OR NEW.updated_at < OLD.updated_at
  ) THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='invalid media CDR lineage transition';
  END IF;
  RETURN NEW;
END
$function$;

CREATE TRIGGER media_cdr_records_guard
BEFORE INSERT OR UPDATE OR DELETE ON media.cdr_records
FOR EACH ROW EXECUTE FUNCTION media.guard_cdr_record_v1();
CREATE TRIGGER media_cdr_lineage_guard
BEFORE INSERT OR UPDATE OR DELETE ON media.cdr_lineage_heads
FOR EACH ROW EXECUTE FUNCTION media.guard_cdr_lineage_v1();

CREATE FUNCTION media.cdr_timestamp_v1(value timestamptz)
RETURNS text
LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
  SELECT pg_catalog.to_char(value,'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
$function$;

CREATE FUNCTION media.valid_cdr_input_document_v1(document jsonb)
RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = ''
AS $function$
DECLARE
  parsed_time timestamptz;
BEGIN
  IF COALESCE(
       media.xms_json_keys_exact(document,ARRAY[
         'schema_version','deployment_id','tenant_id','session_id','event_id',
         'cdr_record_id','provider_record_identity_token',
         'vendor_semantic_sha256','source_artifact_sha256','finality',
         'correction_of','provider_occurred_at','authentication_evidence_id',
         'cdr_evidence_id'
       ]::text[]) IS NOT TRUE
       OR media.xms_document_keys_safe(document) IS NOT TRUE
       OR pg_catalog.jsonb_typeof(document -> 'schema_version')
            IS DISTINCT FROM 'number'
       OR document ->> 'schema_version' IS DISTINCT FROM '1'
       OR pg_catalog.jsonb_typeof(document -> 'deployment_id')
            IS DISTINCT FROM 'string'
       OR pg_catalog.jsonb_typeof(document -> 'tenant_id')
            IS DISTINCT FROM 'string'
       OR pg_catalog.jsonb_typeof(document -> 'session_id')
            IS DISTINCT FROM 'string'
       OR pg_catalog.jsonb_typeof(document -> 'event_id')
            IS DISTINCT FROM 'string'
       OR pg_catalog.jsonb_typeof(document -> 'cdr_record_id')
            IS DISTINCT FROM 'string'
       OR pg_catalog.jsonb_typeof(
            document -> 'provider_record_identity_token'
          ) IS DISTINCT FROM 'string'
       OR pg_catalog.jsonb_typeof(document -> 'vendor_semantic_sha256')
            IS DISTINCT FROM 'string'
       OR pg_catalog.jsonb_typeof(document -> 'source_artifact_sha256')
            IS DISTINCT FROM 'string'
       OR pg_catalog.jsonb_typeof(document -> 'finality')
            IS DISTINCT FROM 'string'
       OR pg_catalog.jsonb_typeof(document -> 'provider_occurred_at')
            IS DISTINCT FROM 'string'
       OR pg_catalog.jsonb_typeof(document -> 'authentication_evidence_id')
            IS DISTINCT FROM 'string'
       OR pg_catalog.jsonb_typeof(document -> 'cdr_evidence_id')
            IS DISTINCT FROM 'string'
       OR media.valid_uuid_token(document ->> 'deployment_id') IS NOT TRUE
       OR media.valid_uuid_token(document ->> 'tenant_id') IS NOT TRUE
       OR media.valid_uuid_token(document ->> 'session_id') IS NOT TRUE
       OR media.valid_uuid_token(document ->> 'event_id') IS NOT TRUE
       OR media.valid_uuid_token(document ->> 'cdr_record_id') IS NOT TRUE
       OR media.valid_uuid_token(document ->> 'authentication_evidence_id')
            IS NOT TRUE
       OR media.valid_uuid_token(document ->> 'cdr_evidence_id') IS NOT TRUE
       OR document ->> 'authentication_evidence_id'
            IS NOT DISTINCT FROM document ->> 'cdr_evidence_id'
       OR document ->> 'provider_record_identity_token'
            !~ '^tok_[A-Za-z0-9_-]{16,124}$'
       OR pg_catalog.octet_length(
            document ->> 'provider_record_identity_token'
          ) NOT BETWEEN 20 AND 128
       OR media.xms_valid_sha256_text(document ->> 'vendor_semantic_sha256')
            IS NOT TRUE
       OR media.xms_valid_sha256_text(document ->> 'source_artifact_sha256')
            IS NOT TRUE
       OR document ->> 'finality' NOT IN ('provisional','final','correction')
       OR document ->> 'provider_occurred_at'
            !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z$'
       OR media.xms_timestamp_nanos(document ->> 'provider_occurred_at') IS NULL
       OR (
         document ->> 'finality' = 'correction'
         AND (
           pg_catalog.jsonb_typeof(document -> 'correction_of')
             IS DISTINCT FROM 'string'
           OR media.valid_uuid_token(document ->> 'correction_of') IS NOT TRUE
         )
       )
       OR (
         document ->> 'finality' <> 'correction'
         AND pg_catalog.jsonb_typeof(document -> 'correction_of')
               IS DISTINCT FROM 'null'
       ),
       true
     ) THEN
    RETURN false;
  END IF;
  BEGIN
    parsed_time := (document ->> 'provider_occurred_at')::timestamptz;
  EXCEPTION WHEN OTHERS THEN
    RETURN false;
  END;
  RETURN pg_catalog.isfinite(parsed_time)
    AND media.cdr_timestamp_v1(parsed_time)
          = document ->> 'provider_occurred_at';
END
$function$;

CREATE FUNCTION media.cdr_record_document_v1(value media.cdr_records)
RETURNS jsonb
LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
  SELECT pg_catalog.jsonb_build_object(
    'schema_version',1,
    'deployment_id',value.deployment_id,
    'tenant_id',value.tenant_id,
    'event_id',value.event_id,
    'cdr_record_id',value.cdr_record_id,
    'delivery_intent_id',value.delivery_intent_id,
    'session_id',value.session_id,
    'attempt_id',value.attempt_id,
    'profile_snapshot_id',value.profile_snapshot_id,
    'provider_id',value.provider_id,
    'provider_record_identity_token',value.provider_record_identity_token,
    'vendor_semantic_sha256',value.vendor_semantic_sha256,
    'source_artifact_sha256',value.source_artifact_sha256,
    'finality',value.finality,
    'correction_of',pg_catalog.to_jsonb(value.correction_of),
    'provider_occurred_at',media.cdr_timestamp_v1(value.provider_occurred_at),
    'received_at',media.cdr_timestamp_v1(value.received_at),
    'authentication_evidence_id',value.authentication_evidence_id,
    'cdr_evidence_id',value.cdr_evidence_id,
    'ingestion_site_id',value.ingestion_site_id,
    'ingestion_epoch',value.ingestion_epoch,
    'root_final_record_id',pg_catalog.to_jsonb(value.root_final_record_id),
    'correction_sequence',pg_catalog.to_jsonb(value.correction_sequence)
  )
$function$;

CREATE FUNCTION media.cdr_received_envelope_v1(value media.cdr_records)
RETURNS bytea
LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
  SELECT pg_catalog.convert_to(pg_catalog.jsonb_build_object(
    'event_id',value.event_id,
    'event_type','media.cdr_received',
    'schema_version',1,
    'deployment_id',value.deployment_id,
    'tenant_id',value.tenant_id,
    'aggregate_id',value.session_id,
    'correlation_id',value.delivery_intent_id,
    'causation_id',value.causation_event_id,
    'occurred_at',media.cdr_timestamp_v1(value.received_at),
    'traceparent',NULL,
    'payload',pg_catalog.jsonb_build_object(
      'cdr_record_id',value.cdr_record_id,
      'delivery_intent_id',value.delivery_intent_id,
      'session_id',value.session_id,
      'attempt_id',value.attempt_id,
      'profile_snapshot_id',value.profile_snapshot_id,
      'provider_id',value.provider_id,
      'provider_record_identity_token',value.provider_record_identity_token,
      'vendor_semantic_sha256',value.vendor_semantic_sha256,
      'source_artifact_sha256',value.source_artifact_sha256,
      'finality',value.finality,
      'correction_of',pg_catalog.to_jsonb(value.correction_of),
      'provider_occurred_at',media.cdr_timestamp_v1(value.provider_occurred_at),
      'received_at',media.cdr_timestamp_v1(value.received_at),
      'authentication_evidence_id',value.authentication_evidence_id,
      'cdr_evidence_id',value.cdr_evidence_id,
      'ingestion_site_id',value.ingestion_site_id,
      'ingestion_epoch',value.ingestion_epoch
    )
  )::text,'UTF8')
$function$;

CREATE FUNCTION media.cdr_collection_document_v1(
  p_deployment_id uuid,p_tenant_id uuid,p_session_id uuid
) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
DECLARE
  record_count_value integer;
  record_bytes_value bigint;
  root_count_value integer;
  head_count_value integer;
  records_value jsonb;
  lineages_value jsonb;
  result_value jsonb;
BEGIN
  SELECT pg_catalog.count(*)::integer,
         COALESCE(pg_catalog.sum(pg_catalog.octet_length(
           pg_catalog.convert_to(
             media.cdr_record_document_v1(candidate)::text,'UTF8'
           )
         )),0)::bigint
    INTO record_count_value,record_bytes_value
    FROM (
      SELECT record.*
        FROM media.cdr_records AS record
       WHERE record.deployment_id=p_deployment_id
         AND record.tenant_id=p_tenant_id
         AND record.session_id=p_session_id
       ORDER BY record.provider_occurred_at,record.received_at,
                record.cdr_record_id,record.event_id
       LIMIT 257
    ) AS candidate;

  IF record_count_value > 256 OR record_bytes_value > 1048576 THEN
    RAISE EXCEPTION USING ERRCODE='54000',
      MESSAGE='media CDR collection pre-aggregation limit exceeded';
  END IF;

  SELECT COALESCE(pg_catalog.jsonb_agg(
           media.cdr_record_document_v1(candidate)
           ORDER BY candidate.provider_occurred_at,candidate.received_at,
                    candidate.cdr_record_id,candidate.event_id
         ),'[]'::jsonb)
    INTO records_value
    FROM media.cdr_records AS candidate
   WHERE candidate.deployment_id=p_deployment_id
     AND candidate.tenant_id=p_tenant_id
     AND candidate.session_id=p_session_id;

  IF EXISTS (
    SELECT 1 FROM media.cdr_records AS record
     WHERE record.deployment_id=p_deployment_id
       AND record.tenant_id=p_tenant_id AND record.session_id=p_session_id
       AND (
         (record.finality='final' AND NOT EXISTS (
           SELECT 1 FROM media.cdr_lineage_heads AS head
            WHERE head.deployment_id=record.deployment_id
              AND head.tenant_id=record.tenant_id
              AND head.session_id=record.session_id
              AND head.root_final_record_id=record.cdr_record_id
         ))
         OR (record.finality='provisional'
             AND record.root_final_record_id IS NOT NULL)
         OR (record.finality='correction' AND NOT EXISTS (
           SELECT 1 FROM media.cdr_records AS root
            WHERE root.deployment_id=record.deployment_id
              AND root.tenant_id=record.tenant_id
              AND root.session_id=record.session_id
              AND root.cdr_record_id=record.root_final_record_id
              AND root.finality='final' AND root.correction_sequence=0
         ))
       )
  ) OR EXISTS (
    SELECT 1 FROM media.cdr_lineage_heads AS head
    JOIN media.cdr_records AS root
      ON (root.deployment_id,root.tenant_id,root.session_id,root.cdr_record_id)
       =(head.deployment_id,head.tenant_id,head.session_id,
         head.root_final_record_id)
    JOIN media.cdr_records AS tip
      ON (tip.deployment_id,tip.tenant_id,tip.session_id,tip.cdr_record_id)
       =(head.deployment_id,head.tenant_id,head.session_id,
         head.head_record_id)
   WHERE head.deployment_id=p_deployment_id
     AND head.tenant_id=p_tenant_id AND head.session_id=p_session_id
     AND (root.finality<>'final' OR root.root_final_record_id<>root.cdr_record_id
       OR root.correction_sequence<>0
       OR tip.finality NOT IN ('final','correction')
       OR tip.root_final_record_id<>head.root_final_record_id
       OR tip.correction_sequence<>head.head_correction_sequence)
  ) OR EXISTS (
    SELECT 1 FROM media.cdr_lineage_heads AS head
    JOIN media.cdr_records AS child
      ON (child.deployment_id,child.tenant_id,child.session_id,
          child.correction_of)
       =(head.deployment_id,head.tenant_id,head.session_id,
         head.head_record_id)
   WHERE head.deployment_id=p_deployment_id
     AND head.tenant_id=p_tenant_id AND head.session_id=p_session_id
  ) OR EXISTS (
    SELECT 1 FROM media.cdr_records AS leaf
     WHERE leaf.deployment_id=p_deployment_id
       AND leaf.tenant_id=p_tenant_id AND leaf.session_id=p_session_id
       AND leaf.finality IN ('final','correction')
       AND NOT EXISTS (
         SELECT 1 FROM media.cdr_records AS child
          WHERE (child.deployment_id,child.tenant_id,child.session_id,
                 child.correction_of)
             =(leaf.deployment_id,leaf.tenant_id,leaf.session_id,
               leaf.cdr_record_id)
       )
       AND (
         SELECT pg_catalog.count(*) FROM media.cdr_lineage_heads AS head
          WHERE (head.deployment_id,head.tenant_id,head.session_id,
                 head.head_record_id)
             =(leaf.deployment_id,leaf.tenant_id,leaf.session_id,
               leaf.cdr_record_id)
       )<>1
  ) THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='media CDR collection lineage conflict';
  END IF;

  SELECT pg_catalog.count(DISTINCT head.root_final_record_id)::integer,
         pg_catalog.count(*)::integer
    INTO root_count_value,head_count_value
    FROM media.cdr_lineage_heads AS head
   WHERE head.deployment_id=p_deployment_id
     AND head.tenant_id=p_tenant_id AND head.session_id=p_session_id;

  SELECT COALESCE(pg_catalog.jsonb_agg(lineage.document
                  ORDER BY lineage.root_final_record_id),'[]'::jsonb)
    INTO lineages_value
    FROM (
      SELECT head.root_final_record_id,
             pg_catalog.jsonb_build_object(
               'root_final_record_id',head.root_final_record_id,
               'head_record_ids',pg_catalog.jsonb_agg(head.head_record_id
                 ORDER BY head.head_record_id)
             ) AS document
        FROM media.cdr_lineage_heads AS head
       WHERE head.deployment_id=p_deployment_id
         AND head.tenant_id=p_tenant_id AND head.session_id=p_session_id
       GROUP BY head.root_final_record_id
    ) AS lineage;

  result_value:=pg_catalog.jsonb_build_object(
    'schema_version',1,'deployment_id',p_deployment_id,
    'tenant_id',p_tenant_id,'session_id',p_session_id,
    'record_count',record_count_value,'root_count',root_count_value,
    'head_count',head_count_value,'records',records_value,
    'lineages',lineages_value
  );
  IF pg_catalog.octet_length(
       pg_catalog.convert_to(result_value::text,'UTF8')
     )>1048576 THEN
    RAISE EXCEPTION USING ERRCODE='54000',
      MESSAGE='media CDR collection document limit exceeded';
  END IF;
  RETURN result_value;
END
$function$;

CREATE FUNCTION media.cdr_registry_matches_v1(value media.cdr_records)
RETURNS boolean
LANGUAGE sql STABLE STRICT SECURITY INVOKER SET search_path = ''
AS $function$
  SELECT CASE WHEN value.event_id=value.cdr_record_id THEN
    EXISTS (
      SELECT 1 FROM media.identity_registry AS identity
       WHERE identity.deployment_id=value.deployment_id
         AND identity.tenant_id=value.tenant_id
         AND identity.identity_id=value.event_id
         AND identity.identity_kind='cdr_event_record'
         AND identity.action_id=value.source_action_id
    )
  ELSE
    EXISTS (
      SELECT 1 FROM media.identity_registry AS identity
       WHERE identity.deployment_id=value.deployment_id
         AND identity.tenant_id=value.tenant_id
         AND identity.identity_id=value.event_id
         AND identity.identity_kind='cdr_event'
         AND identity.action_id=value.source_action_id
    ) AND EXISTS (
      SELECT 1 FROM media.identity_registry AS identity
       WHERE identity.deployment_id=value.deployment_id
         AND identity.tenant_id=value.tenant_id
         AND identity.identity_id=value.cdr_record_id
         AND identity.identity_kind='cdr_record'
         AND identity.action_id=value.source_action_id
    ) END
$function$;

CREATE FUNCTION media.verify_cdr_replay_v1(value media.cdr_records)
RETURNS boolean
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
DECLARE
  outbox_row messaging.outbox%ROWTYPE;
  core media.sessions%ROWTYPE;
  action media.session_actions%ROWTYPE;
  attempt media.session_attempts%ROWTYPE;
  lifecycle media.session_lifecycle%ROWTYPE;
  parent media.cdr_records%ROWTYPE;
  root media.cdr_records%ROWTYPE;
  expected_payload bytea;
BEGIN
  SELECT candidate.* INTO core FROM media.sessions AS candidate
   WHERE candidate.deployment_id=value.deployment_id
     AND candidate.tenant_id=value.tenant_id
     AND candidate.id=value.session_id;
  IF NOT FOUND THEN RETURN false; END IF;

  SELECT candidate.* INTO action FROM media.session_actions AS candidate
   WHERE candidate.deployment_id=value.deployment_id
     AND candidate.tenant_id=value.tenant_id
     AND candidate.id=value.source_action_id;
  IF NOT FOUND THEN RETURN false; END IF;

  SELECT candidate.* INTO attempt FROM media.session_attempts AS candidate
   WHERE candidate.deployment_id=value.deployment_id
     AND candidate.tenant_id=value.tenant_id
     AND candidate.id=value.attempt_id;
  IF NOT FOUND THEN RETURN false; END IF;

  SELECT candidate.* INTO lifecycle FROM media.session_lifecycle AS candidate
   WHERE candidate.deployment_id=value.deployment_id
     AND candidate.tenant_id=value.tenant_id
     AND candidate.session_id=value.session_id;
  IF NOT FOUND THEN RETURN false; END IF;

  BEGIN
    PERFORM media.verify_session_action_projection_v1(action);
    IF media.session_lifecycle_document_v1(lifecycle) IS DISTINCT FROM
       media.expected_session_lifecycle_v1(
         value.deployment_id,value.tenant_id,value.session_id
       ) THEN
      RETURN false;
    END IF;
  EXCEPTION WHEN OTHERS THEN
    RETURN false;
  END;

  IF value.finality='correction' THEN
    SELECT candidate.* INTO parent FROM media.cdr_records AS candidate
     WHERE candidate.deployment_id=value.deployment_id
       AND candidate.tenant_id=value.tenant_id
       AND candidate.session_id=value.session_id
       AND candidate.cdr_record_id=value.correction_of;
    IF NOT FOUND OR parent.finality NOT IN ('final','correction')
       OR parent.delivery_intent_id IS DISTINCT FROM value.delivery_intent_id
       OR parent.attempt_id IS DISTINCT FROM value.attempt_id
       OR parent.profile_snapshot_id IS DISTINCT FROM value.profile_snapshot_id
       OR parent.provider_id IS DISTINCT FROM value.provider_id
       OR parent.source_action_id IS DISTINCT FROM value.source_action_id
       OR parent.authentication_evidence_id IS DISTINCT FROM
            value.authentication_evidence_id
       OR parent.root_final_record_id IS DISTINCT FROM
            value.root_final_record_id
       OR parent.correction_sequence IS NULL
       OR value.correction_sequence IS DISTINCT FROM
            parent.correction_sequence+1
       OR value.causation_event_id IS DISTINCT FROM parent.event_id THEN
      RETURN false;
    END IF;

    SELECT candidate.* INTO root FROM media.cdr_records AS candidate
     WHERE candidate.deployment_id=value.deployment_id
       AND candidate.tenant_id=value.tenant_id
       AND candidate.session_id=value.session_id
       AND candidate.cdr_record_id=value.root_final_record_id;
    IF NOT FOUND OR root.finality IS DISTINCT FROM 'final'
       OR root.correction_of IS NOT NULL
       OR root.root_final_record_id IS DISTINCT FROM root.cdr_record_id
       OR root.correction_sequence IS DISTINCT FROM 0
       OR root.delivery_intent_id IS DISTINCT FROM value.delivery_intent_id
       OR root.attempt_id IS DISTINCT FROM value.attempt_id
       OR root.profile_snapshot_id IS DISTINCT FROM value.profile_snapshot_id
       OR root.provider_id IS DISTINCT FROM value.provider_id
       OR root.source_action_id IS DISTINCT FROM value.source_action_id
       OR root.authentication_evidence_id IS DISTINCT FROM
            value.authentication_evidence_id THEN
      RETURN false;
    END IF;
  ELSIF value.finality='final' THEN
    IF value.correction_of IS NOT NULL
       OR value.root_final_record_id IS DISTINCT FROM value.cdr_record_id
       OR value.correction_sequence IS DISTINCT FROM 0
       OR value.causation_event_id IS DISTINCT FROM action.result_event_id THEN
      RETURN false;
    END IF;
  ELSIF value.finality='provisional' THEN
    IF value.correction_of IS NOT NULL OR value.root_final_record_id IS NOT NULL
       OR value.correction_sequence IS NOT NULL
       OR value.causation_event_id IS DISTINCT FROM action.result_event_id THEN
      RETURN false;
    END IF;
  ELSE
    RETURN false;
  END IF;

  expected_payload:=media.cdr_received_envelope_v1(value);
  SELECT candidate.* INTO outbox_row
    FROM messaging.outbox AS candidate
   WHERE candidate.deployment_id=value.deployment_id
     AND candidate.tenant_id=value.tenant_id
     AND candidate.id=value.event_id;
  RETURN FOUND
    AND media.cdr_registry_matches_v1(value)
    AND value.delivery_intent_id IS NOT DISTINCT FROM core.delivery_intent_id
    AND value.source_action_id IS NOT DISTINCT FROM action.id
    AND value.session_id IS NOT DISTINCT FROM action.session_id
    AND value.attempt_id IS NOT DISTINCT FROM action.attempt_id
    AND value.attempt_id IS NOT DISTINCT FROM attempt.id
    AND attempt.session_id IS NOT DISTINCT FROM value.session_id
    AND attempt.source_action_id IS NOT DISTINCT FROM action.id
    AND value.profile_snapshot_id IS NOT DISTINCT FROM core.profile_snapshot_id
    AND value.profile_snapshot_id IS NOT DISTINCT FROM
          (action.effect_binding ->> 'profile_snapshot_id')::uuid
    AND value.provider_id IS NOT DISTINCT FROM core.provider_id
    AND value.provider_id IS NOT DISTINCT FROM
          action.action_document #>> '{request,provider_id}'
    AND value.provider_id IS NOT DISTINCT FROM lifecycle.provider_id
    AND core.profile_id IS NOT DISTINCT FROM lifecycle.profile_id
    AND value.authentication_evidence_id IS NOT DISTINCT FROM
          (action.action_document ->> 'authentication_evidence_id')::uuid
    AND action.state='completed'
    AND action.result_document ->> 'outcome'='accepted'
    AND action.result_outbox_id IS NOT DISTINCT FROM action.result_event_id
    AND attempt.state='completed' AND attempt.outcome='accepted'
    AND lifecycle.confirmed_state IN ('active','ended')
    AND outbox_row.aggregate_type='media_cdr'
    AND outbox_row.aggregate_id=value.session_id
    AND outbox_row.topic='media.cdr_received.v1'
    AND outbox_row.partition_key=
          value.tenant_id::text||':'||value.session_id::text
    AND outbox_row.payload=expected_payload
    AND outbox_row.deployment_epoch=value.ingestion_epoch
    AND outbox_row.created_at=value.received_at
    AND extensions.digest(expected_payload,'sha256')=
          value.outbox_payload_sha256;
END
$function$;

CREATE FUNCTION media.apply_session_cdr_v1(
  p_tenant_id uuid,
  p_ingestion_site_id text,
  p_ingestion_epoch bigint,
  p_session_id uuid,
  p_event_id uuid,
  p_cdr_record_id uuid,
  p_cdr_document jsonb
) RETURNS TABLE(
  decision text,record_document jsonb,collection_document jsonb
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  context_tenant uuid:=private.current_tenant_id();
  context_actor uuid:=private.current_actor_id();
  context_request uuid:=private.current_request_id();
  core media.sessions%ROWTYPE;
  action media.session_actions%ROWTYPE;
  attempt media.session_attempts%ROWTYPE;
  binding media.xms_session_bindings%ROWTYPE;
  lifecycle media.session_lifecycle%ROWTYPE;
  stored_by_event media.cdr_records%ROWTYPE;
  stored_by_record media.cdr_records%ROWTYPE;
  stored_semantic media.cdr_records%ROWTYPE;
  stored media.cdr_records%ROWTYPE;
  parent media.cdr_records%ROWTYPE;
  candidate_provider text;
  provider_time timestamptz;
  received_time timestamptz:=pg_catalog.statement_timestamp();
  root_id uuid;
  sequence_value integer;
  causation_id uuid;
  current_site text;
  current_epoch bigint;
  payload bytea;
  payload_hash bytea;
  identity_row record;
  locked_uuid uuid;
  updated_heads integer;
  output_collection jsonb;
BEGIN
  IF context_deployment IS NULL OR context_tenant IS NULL
     OR context_actor IS NULL OR context_request IS NULL
     OR p_tenant_id IS NULL OR context_tenant IS DISTINCT FROM p_tenant_id
     OR NOT pg_catalog.pg_has_role(
          session_user,'svc_media_gateway','USAGE'
        ) THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='invalid media CDR write context';
  END IF;
  IF p_session_id IS NULL OR p_event_id IS NULL OR p_cdr_record_id IS NULL
     OR p_ingestion_site_id IS NULL OR p_ingestion_epoch IS NULL
     OR p_ingestion_epoch<1
     OR p_ingestion_site_id!~'^[a-z][a-z0-9-]{2,62}$'
     OR media.valid_cdr_input_document_v1(p_cdr_document) IS NOT TRUE
     OR p_cdr_document->>'deployment_id'<>context_deployment::text
     OR p_cdr_document->>'tenant_id'<>p_tenant_id::text
     OR p_cdr_document->>'session_id'<>p_session_id::text
     OR p_cdr_document->>'event_id'<>p_event_id::text
     OR p_cdr_document->>'cdr_record_id'<>p_cdr_record_id::text THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid media CDR write input';
  END IF;
  BEGIN
    provider_time:=(p_cdr_document->>'provider_occurred_at')::timestamptz;
  EXCEPTION WHEN OTHERS THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid media CDR provider time';
  END;
  IF NOT pg_catalog.isfinite(provider_time)
     OR provider_time>received_time THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid media CDR provider time';
  END IF;

  -- A common namespace and canonical UUID order prevents event/record UUID
  -- swaps from deadlocking at the global identity registry unique index.
  FOR locked_uuid IN
    SELECT candidate FROM (
      SELECT DISTINCT candidate
        FROM (VALUES(p_event_id),(p_cdr_record_id)) AS ids(candidate)
    ) AS ordered ORDER BY candidate
  LOOP
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
      context_deployment::text||':media-global-uuid:'||locked_uuid::text,
      491889588020690001::bigint
    ));
  END LOOP;

  SELECT candidate.* INTO core FROM media.sessions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_session_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='media CDR session authority missing';
  END IF;
  candidate_provider:=core.provider_id;

  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
    context_deployment::text||':'||p_tenant_id::text||
    ':media-cdr-session:'||p_session_id::text,
    491889588020690002::bigint
  ));
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
    context_deployment::text||':'||p_tenant_id::text||':media-cdr-provider:'||
    candidate_provider||':'||
    (p_cdr_document->>'provider_record_identity_token'),
    491889588020690003::bigint
  ));

  SELECT candidate.* INTO stored_by_event FROM media.cdr_records AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.event_id=p_event_id;
  SELECT candidate.* INTO stored_by_record FROM media.cdr_records AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.cdr_record_id=p_cdr_record_id;

  IF stored_by_event.cdr_record_id IS NOT NULL
     OR stored_by_record.cdr_record_id IS NOT NULL THEN
    IF stored_by_event.cdr_record_id IS NULL
       OR stored_by_record.cdr_record_id IS NULL
       OR stored_by_event.cdr_record_id<>stored_by_record.cdr_record_id THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='media CDR event or record identity collision';
    END IF;
    stored:=stored_by_record;
    IF stored.session_id<>p_session_id
       OR stored.event_id<>p_event_id
       OR stored.provider_record_identity_token<>
            p_cdr_document->>'provider_record_identity_token'
       OR stored.vendor_semantic_sha256<>
            p_cdr_document->>'vendor_semantic_sha256'
       OR stored.source_artifact_sha256<>
            p_cdr_document->>'source_artifact_sha256'
       OR stored.finality<>p_cdr_document->>'finality'
       OR stored.correction_of IS DISTINCT FROM
            NULLIF(p_cdr_document->>'correction_of','')::uuid
       OR stored.provider_occurred_at<>provider_time
       OR stored.authentication_evidence_id<>
            (p_cdr_document->>'authentication_evidence_id')::uuid
       OR stored.cdr_evidence_id<>
            (p_cdr_document->>'cdr_evidence_id')::uuid
       OR media.verify_cdr_replay_v1(stored) IS NOT TRUE THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='media CDR exact replay conflict';
    END IF;
    output_collection:=media.cdr_collection_document_v1(
      context_deployment,p_tenant_id,stored.session_id
    );
    RETURN QUERY SELECT 'replay'::text,
      media.cdr_record_document_v1(stored),output_collection;
    RETURN;
  END IF;

  IF EXISTS (
    SELECT 1 FROM media.identity_registry AS identity
     WHERE identity.deployment_id=context_deployment
       AND identity.identity_id IN (p_event_id,p_cdr_record_id)
  ) THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='media CDR global UUID collision';
  END IF;

  SELECT candidate.* INTO stored_semantic FROM media.cdr_records AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.provider_id=candidate_provider
     AND candidate.provider_record_identity_token=
           p_cdr_document->>'provider_record_identity_token';
  IF FOUND THEN
    IF stored_semantic.vendor_semantic_sha256<>
         p_cdr_document->>'vendor_semantic_sha256'
       OR stored_semantic.session_id<>p_session_id
       OR stored_semantic.finality<>p_cdr_document->>'finality'
       OR stored_semantic.correction_of IS DISTINCT FROM
            NULLIF(p_cdr_document->>'correction_of','')::uuid
       OR stored_semantic.provider_occurred_at<>provider_time
       OR media.verify_cdr_replay_v1(stored_semantic) IS NOT TRUE THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='media CDR provider semantic identity conflict';
    END IF;
    output_collection:=media.cdr_collection_document_v1(
      context_deployment,p_tenant_id,stored_semantic.session_id
    );
    RETURN QUERY SELECT 'replay'::text,
      media.cdr_record_document_v1(stored_semantic),output_collection;
    RETURN;
  END IF;

  -- New writes, unlike historical replays, must pass the current binding fence.
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
    context_deployment::text||':'||p_tenant_id::text||':xms-binding:'||
      p_session_id::text,
    491889588020650004::bigint
  ));
  SELECT candidate.* INTO binding
    FROM media.xms_session_bindings AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.session_id=p_session_id
   FOR UPDATE;
  SELECT candidate.* INTO core FROM media.sessions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_session_id
   FOR SHARE;
  SELECT candidate.* INTO action FROM media.session_actions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=core.source_action_id
   FOR SHARE;
  SELECT candidate.* INTO attempt FROM media.session_attempts AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id AND candidate.id=action.attempt_id
   FOR SHARE;
  SELECT candidate.* INTO lifecycle FROM media.session_lifecycle AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.session_id=p_session_id
   FOR SHARE;

  IF binding.session_id IS NULL OR action.id IS NULL OR attempt.id IS NULL
     OR lifecycle.session_id IS NULL THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='media CDR durable authority missing';
  END IF;
  BEGIN
    PERFORM media.verify_session_action_projection_v1(action);
    IF media.session_lifecycle_document_v1(lifecycle) IS DISTINCT FROM
       media.expected_session_lifecycle_v1(
         context_deployment,p_tenant_id,p_session_id
       ) THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='media CDR lifecycle authority conflict';
    END IF;
  EXCEPTION WHEN OTHERS THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='media CDR durable projection conflict';
  END;

  IF binding.version<1 OR binding.binding_document IS NULL
     OR binding.provider_id IS DISTINCT FROM core.provider_id
     OR binding.profile_id IS DISTINCT FROM core.profile_id
     OR binding.binding_document#>>'{session,session_id}'
          IS DISTINCT FROM p_session_id::text
     OR binding.binding_document#>>'{session,provider_id}'
          IS DISTINCT FROM core.provider_id
     OR binding.binding_document#>>'{session,profile_id}'
          IS DISTINCT FROM core.profile_id
     OR action.parent_intent_id IS DISTINCT FROM core.delivery_intent_id
     OR action.session_id IS DISTINCT FROM core.id
     OR action.attempt_id IS DISTINCT FROM attempt.id
     OR attempt.session_id IS DISTINCT FROM core.id
     OR attempt.source_action_id IS DISTINCT FROM action.id
     OR action.state IS DISTINCT FROM 'completed'
     OR action.result_document ->> 'outcome' IS DISTINCT FROM 'accepted'
     OR action.result_outbox_id IS DISTINCT FROM action.result_event_id
     OR attempt.state IS DISTINCT FROM 'completed'
     OR attempt.outcome IS DISTINCT FROM 'accepted'
     OR action.action_document->>'authentication_evidence_id'
          IS DISTINCT FROM p_cdr_document->>'authentication_evidence_id'
     OR core.profile_snapshot_id IS DISTINCT FROM
          (action.effect_binding->>'profile_snapshot_id')::uuid
     OR lifecycle.provider_id IS DISTINCT FROM core.provider_id
     OR lifecycle.profile_id IS DISTINCT FROM core.profile_id
     OR lifecycle.confirmed_state NOT IN ('active','ended')
     OR provider_time<core.created_at-interval '5 minutes' THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='media CDR durable authority conflict';
  END IF;
  current_site:=binding.binding_document#>>'{session,site_id}';
  current_epoch:=(binding.binding_document#>>'{session,deployment_epoch}')::bigint;
  IF current_site IS NULL OR current_epoch IS NULL
     OR current_site<>p_ingestion_site_id
     OR current_epoch<>p_ingestion_epoch THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='media CDR current binding fence conflict';
  END IF;

  IF (SELECT pg_catalog.count(*) FROM media.cdr_records AS candidate
       WHERE candidate.deployment_id=context_deployment
         AND candidate.tenant_id=p_tenant_id
         AND candidate.session_id=p_session_id)>=256 THEN
    RAISE EXCEPTION USING ERRCODE='54000',
      MESSAGE='media CDR collection record limit exceeded';
  END IF;

  IF p_cdr_document->>'finality'='correction' THEN
    IF (p_cdr_document->>'correction_of')::uuid=p_cdr_record_id THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='media CDR correction self reference';
    END IF;
    SELECT candidate.* INTO parent FROM media.cdr_records AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id
       AND candidate.cdr_record_id=
             (p_cdr_document->>'correction_of')::uuid
     FOR SHARE;
    IF parent.cdr_record_id IS NULL OR parent.session_id<>p_session_id
       OR parent.delivery_intent_id<>core.delivery_intent_id
       OR parent.attempt_id<>attempt.id OR parent.provider_id<>core.provider_id
       OR parent.finality NOT IN ('final','correction')
       OR parent.root_final_record_id IS NULL
       OR parent.correction_sequence IS NULL
       OR parent.correction_sequence>=255 THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='media CDR correction lineage conflict';
    END IF;
    root_id:=parent.root_final_record_id;
    sequence_value:=parent.correction_sequence+1;
    causation_id:=parent.event_id;
  ELSIF p_cdr_document->>'finality'='final' THEN
    root_id:=p_cdr_record_id;
    sequence_value:=0;
    causation_id:=action.result_event_id;
  ELSE
    root_id:=NULL;
    sequence_value:=NULL;
    causation_id:=action.result_event_id;
  END IF;

  -- Only after every legacy action/binding/lifecycle row lock is acquired,
  -- serialize identity registration with older registry writers. Acquiring this
  -- earlier would deadlock with a legacy writer that holds the action row and
  -- is waiting for its identity_registry RowExclusive lock.
  LOCK TABLE media.identity_registry IN SHARE ROW EXCLUSIVE MODE;

  stored.deployment_id:=context_deployment;
  stored.tenant_id:=p_tenant_id;
  stored.event_id:=p_event_id;
  stored.cdr_record_id:=p_cdr_record_id;
  stored.delivery_intent_id:=core.delivery_intent_id;
  stored.session_id:=p_session_id;
  stored.attempt_id:=attempt.id;
  stored.profile_snapshot_id:=core.profile_snapshot_id;
  stored.provider_id:=core.provider_id;
  stored.provider_record_identity_token:=
    p_cdr_document->>'provider_record_identity_token';
  stored.vendor_semantic_sha256:=p_cdr_document->>'vendor_semantic_sha256';
  stored.source_artifact_sha256:=p_cdr_document->>'source_artifact_sha256';
  stored.finality:=p_cdr_document->>'finality';
  stored.correction_of:=NULLIF(p_cdr_document->>'correction_of','')::uuid;
  stored.root_final_record_id:=root_id;
  stored.correction_sequence:=sequence_value;
  stored.provider_occurred_at:=provider_time;
  stored.received_at:=received_time;
  stored.authentication_evidence_id:=
    (p_cdr_document->>'authentication_evidence_id')::uuid;
  stored.cdr_evidence_id:=(p_cdr_document->>'cdr_evidence_id')::uuid;
  stored.ingestion_site_id:=current_site;
  stored.ingestion_epoch:=current_epoch;
  stored.source_action_id:=action.id;
  stored.causation_event_id:=causation_id;
  payload:=media.cdr_received_envelope_v1(stored);
  payload_hash:=extensions.digest(payload,'sha256');
  stored.outbox_payload_sha256:=payload_hash;

  PERFORM pg_catalog.set_config('app.media_cdr_writer','on',true);
  BEGIN
    IF p_event_id=p_cdr_record_id THEN
      INSERT INTO media.identity_registry (
        deployment_id,tenant_id,identity_id,identity_kind,action_id,created_at
      ) VALUES (
        context_deployment,p_tenant_id,p_event_id,'cdr_event_record',
        action.id,received_time
      );
    ELSE
      INSERT INTO media.identity_registry (
        deployment_id,tenant_id,identity_id,identity_kind,action_id,created_at
      )
      SELECT context_deployment,p_tenant_id,identity.identity_id,
             identity.identity_kind,action.id,received_time
        FROM (VALUES
          (p_event_id,'cdr_event'::text),
          (p_cdr_record_id,'cdr_record'::text)
        ) AS identity(identity_id,identity_kind)
       ORDER BY identity.identity_id;
    END IF;
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='media CDR global UUID collision';
  END;

  BEGIN
    INSERT INTO messaging.outbox (
      deployment_id,tenant_id,id,aggregate_type,aggregate_id,topic,
      partition_key,payload,deployment_epoch,created_at,available_at
    ) VALUES (
      context_deployment,p_tenant_id,p_event_id,'media_cdr',p_session_id,
      'media.cdr_received.v1',p_tenant_id::text||':'||p_session_id::text,
      payload,current_epoch,received_time,received_time
    );
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='media CDR outbox UUID collision';
  END;

  INSERT INTO media.cdr_records SELECT stored.*;

  IF stored.finality='final' THEN
    INSERT INTO media.cdr_lineage_heads (
      deployment_id,tenant_id,session_id,root_final_record_id,branch_id,
      head_record_id,head_correction_sequence,created_at,updated_at
    ) VALUES (
      context_deployment,p_tenant_id,p_session_id,p_cdr_record_id,
      p_cdr_record_id,p_cdr_record_id,0,received_time,received_time
    );
  ELSIF stored.finality='correction' THEN
    UPDATE media.cdr_lineage_heads
       SET head_record_id=p_cdr_record_id,
           head_correction_sequence=sequence_value,
           updated_at=received_time
     WHERE deployment_id=context_deployment AND tenant_id=p_tenant_id
       AND session_id=p_session_id AND root_final_record_id=root_id
       AND head_record_id=parent.cdr_record_id;
    GET DIAGNOSTICS updated_heads=ROW_COUNT;
    IF updated_heads=0 THEN
      INSERT INTO media.cdr_lineage_heads (
        deployment_id,tenant_id,session_id,root_final_record_id,branch_id,
        head_record_id,head_correction_sequence,created_at,updated_at
      ) VALUES (
        context_deployment,p_tenant_id,p_session_id,root_id,p_cdr_record_id,
        p_cdr_record_id,sequence_value,received_time,received_time
      );
    ELSIF updated_heads<>1 THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='media CDR correction head cardinality conflict';
    END IF;
  END IF;

  -- The trigger bypass is scoped to the mutation above; do not leak it to
  -- another owner-security-definer call in the caller's transaction.
  PERFORM pg_catalog.set_config('app.media_cdr_writer','',true);

  SELECT candidate.* INTO stored FROM media.cdr_records AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.cdr_record_id=p_cdr_record_id;
  IF media.verify_cdr_replay_v1(stored) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='media CDR write postcondition conflict';
  END IF;
  output_collection:=media.cdr_collection_document_v1(
    context_deployment,p_tenant_id,p_session_id
  );
  RETURN QUERY SELECT 'applied'::text,
    media.cdr_record_document_v1(stored),output_collection;
END
$function$;

CREATE FUNCTION media.lookup_session_cdr_v1(
  p_tenant_id uuid,p_session_id uuid,p_cdr_record_id uuid
) RETURNS TABLE(record_document jsonb)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  context_tenant uuid:=private.current_tenant_id();
  stored media.cdr_records%ROWTYPE;
BEGIN
  IF context_deployment IS NULL OR context_tenant IS NULL
     OR private.current_actor_id() IS NULL OR private.current_request_id() IS NULL
     OR p_tenant_id IS NULL OR context_tenant<>p_tenant_id
     OR NOT (
       pg_catalog.pg_has_role(session_user,'svc_media_gateway','USAGE')
       OR pg_catalog.pg_has_role(session_user,'svc_billing','USAGE')
       OR pg_catalog.pg_has_role(session_user,'svc_archive','USAGE')
     ) THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='invalid media CDR lookup context';
  END IF;
  SELECT candidate.* INTO stored FROM media.cdr_records AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.session_id=p_session_id
     AND candidate.cdr_record_id=p_cdr_record_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P0002',
      MESSAGE='media CDR record not found';
  END IF;
  IF media.verify_cdr_replay_v1(stored) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='media CDR lookup integrity conflict';
  END IF;
  RETURN QUERY SELECT media.cdr_record_document_v1(stored);
END
$function$;

CREATE FUNCTION media.lookup_session_cdrs_v1(
  p_tenant_id uuid,p_session_id uuid
) RETURNS TABLE(collection_document jsonb)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  context_tenant uuid:=private.current_tenant_id();
  candidate media.cdr_records%ROWTYPE;
  output_collection jsonb;
BEGIN
  IF context_deployment IS NULL OR context_tenant IS NULL
     OR private.current_actor_id() IS NULL OR private.current_request_id() IS NULL
     OR p_tenant_id IS NULL OR context_tenant<>p_tenant_id
     OR NOT (
       pg_catalog.pg_has_role(session_user,'svc_media_gateway','USAGE')
       OR pg_catalog.pg_has_role(session_user,'svc_billing','USAGE')
       OR pg_catalog.pg_has_role(session_user,'svc_archive','USAGE')
     ) THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='invalid media CDR collection lookup context';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM media.sessions AS session
     WHERE session.deployment_id=context_deployment
       AND session.tenant_id=p_tenant_id AND session.id=p_session_id
  ) THEN
    RAISE EXCEPTION USING ERRCODE='P0002',
      MESSAGE='media CDR session not found';
  END IF;
  output_collection:=media.cdr_collection_document_v1(
    context_deployment,p_tenant_id,p_session_id
  );
  FOR candidate IN SELECT record.* FROM media.cdr_records AS record
    WHERE record.deployment_id=context_deployment
      AND record.tenant_id=p_tenant_id AND record.session_id=p_session_id
  LOOP
    IF media.verify_cdr_replay_v1(candidate) IS NOT TRUE THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='media CDR collection integrity conflict';
    END IF;
  END LOOP;
  RETURN QUERY SELECT output_collection;
END
$function$;

RESET ROLE;
SET LOCAL ROLE owner_messaging;
REVOKE REFERENCES ON TABLE messaging.outbox FROM owner_media;
RESET ROLE;
REVOKE REFERENCES ON TABLE platform.tenants FROM owner_media;
REVOKE USAGE ON SCHEMA platform FROM owner_media;

REVOKE ALL ON TABLE media.cdr_records,media.cdr_lineage_heads
FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,
  svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,svc_archive,
  svc_audit_writer,svc_media_gateway;

REVOKE ALL ON FUNCTION
  media.guard_cdr_record_v1(),media.guard_cdr_lineage_v1(),
  media.cdr_timestamp_v1(timestamptz),
  media.valid_cdr_input_document_v1(jsonb),
  media.cdr_record_document_v1(media.cdr_records),
  media.cdr_received_envelope_v1(media.cdr_records),
  media.cdr_collection_document_v1(uuid,uuid,uuid),
  media.cdr_registry_matches_v1(media.cdr_records),
  media.verify_cdr_replay_v1(media.cdr_records),
  media.apply_session_cdr_v1(uuid,text,bigint,uuid,uuid,uuid,jsonb),
  media.lookup_session_cdr_v1(uuid,uuid,uuid),
  media.lookup_session_cdrs_v1(uuid,uuid)
FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,
  svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,svc_archive,
  svc_audit_writer,svc_media_gateway;

GRANT USAGE ON SCHEMA media TO svc_media_gateway,svc_billing,svc_archive;
GRANT EXECUTE ON FUNCTION
  media.apply_session_cdr_v1(uuid,text,bigint,uuid,uuid,uuid,jsonb)
TO svc_media_gateway;
GRANT EXECUTE ON FUNCTION
  media.lookup_session_cdr_v1(uuid,uuid,uuid),
  media.lookup_session_cdrs_v1(uuid,uuid)
TO svc_media_gateway,svc_billing,svc_archive;

COMMENT ON TABLE media.cdr_records IS
  'Append-only authority-bound CDR receipt/finality claims and first-receipt provenance. Concrete Dialogic CDR source authentication is not established here; no duration, billable flag, price, amount, raw payload, endpoint, SDP, RTP packet or credential is stored.';
COMMENT ON TABLE media.cdr_lineage_heads IS
  'Guarded branch-preserving final/correction heads. It records every current branch and deliberately elects no winner.';
COMMENT ON FUNCTION media.apply_session_cdr_v1(
  uuid,text,bigint,uuid,uuid,uuid,jsonb
) IS
  'Atomically persists one authority-bound CDR receipt claim, branch-safe lineage and exact media.cdr_received.v1 outbox, or returns first-provenance replay; it grants no billing authority.';

DO $postflight$
DECLARE
  table_name text;
BEGIN
  FOREACH table_name IN ARRAY ARRAY['cdr_records','cdr_lineage_heads'] LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_class AS relation
      JOIN pg_catalog.pg_namespace AS namespace
        ON namespace.oid=relation.relnamespace
       WHERE namespace.nspname='media' AND relation.relname=table_name
         AND relation.relrowsecurity AND relation.relforcerowsecurity
    ) THEN
      RAISE EXCEPTION 'media.% is not FORCE RLS',table_name;
    END IF;
    IF pg_catalog.has_table_privilege(
         'svc_media_gateway','media.'||table_name,'SELECT'
       ) OR pg_catalog.has_table_privilege(
         'svc_billing','media.'||table_name,'SELECT'
       ) OR pg_catalog.has_table_privilege(
         'svc_archive','media.'||table_name,'SELECT'
       ) OR pg_catalog.has_table_privilege(
         'service_role','media.'||table_name,'SELECT'
       ) THEN
      RAISE EXCEPTION '069 direct table privilege leaked for %',table_name;
    END IF;
  END LOOP;

  IF EXISTS (
    SELECT 1 FROM information_schema.columns AS catalog_column
     WHERE catalog_column.table_schema='media'
       AND catalog_column.table_name IN ('cdr_records','cdr_lineage_heads')
       AND (
         catalog_column.column_name~'(duration|billable|price|amount|currency|raw|payload|sdp|rtp_packet|credential|password|secret)'
         AND catalog_column.column_name<>'outbox_payload_sha256'
       )
  ) THEN
    RAISE EXCEPTION '069 forbidden financial or sensitive column detected';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_constraint
     WHERE conrelid='messaging.outbox'::regclass
       AND conname='outbox_media_cdr_shape'
       AND pg_catalog.pg_get_constraintdef(oid) LIKE '%media.cdr_received.v1%'
  ) OR NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_policy
     WHERE polrelid='messaging.outbox'::regclass
       AND polname='outbox_media_cdr_owner_context'
  ) THEN
    RAISE EXCEPTION '069 media CDR outbox constraint or policy missing';
  END IF;

  IF pg_catalog.has_function_privilege(
       'service_role',
       'media.apply_session_cdr_v1(uuid,text,bigint,uuid,uuid,uuid,jsonb)',
       'EXECUTE'
     ) OR pg_catalog.has_function_privilege(
       'authenticated',
       'media.lookup_session_cdrs_v1(uuid,uuid)','EXECUTE'
     ) OR pg_catalog.has_function_privilege(
       'svc_billing',
       'media.apply_session_cdr_v1(uuid,text,bigint,uuid,uuid,uuid,jsonb)',
       'EXECUTE'
     ) THEN
    RAISE EXCEPTION '069 RPC execute privilege leaked';
  END IF;
END
$postflight$;

COMMIT;


