BEGIN;

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '120s';

DO $preflight$
BEGIN
  IF pg_catalog.to_regclass(
       'supabase_migrations.sms_project_migrations'
     ) IS NULL
     OR pg_catalog.to_regrole('owner_media') IS NULL
     OR pg_catalog.to_regrole('svc_media_gateway') IS NULL
     OR pg_catalog.to_regrole('svc_billing') IS NULL
     OR pg_catalog.to_regrole('svc_archive') IS NULL
     OR pg_catalog.to_regclass('media.playback_actions') IS NULL
     OR pg_catalog.to_regclass('media.playback_operations') IS NULL
     OR pg_catalog.to_regclass('media.session_lifecycle') IS NULL
     OR pg_catalog.to_regclass('media.xms_session_bindings') IS NULL
     OR pg_catalog.to_regclass('media.cdr_records') IS NULL
     OR pg_catalog.to_regclass('messaging.outbox') IS NULL
     OR pg_catalog.to_regprocedure(
          'media.apply_session_cdr_v1(uuid,text,bigint,uuid,uuid,uuid,jsonb)'
        ) IS NULL
     OR pg_catalog.to_regprocedure(
          'media.complete_playback_operation_v1(uuid,text,bigint,uuid,uuid,uuid,bytea,jsonb,timestamptz)'
        ) IS NULL
     OR pg_catalog.to_regclass(
          'media.playback_final_cdr_authorizations'
        ) IS NOT NULL
     OR pg_catalog.to_regprocedure(
          'media.apply_completed_playback_final_cdr_v1(uuid,uuid,uuid,uuid,jsonb)'
        ) IS NOT NULL THEN
    RAISE EXCEPTION '075 requires an exact, unused migration 074 predecessor';
  END IF;

  IF (SELECT pg_catalog.max(version)
        FROM supabase_migrations.sms_project_migrations)
       IS DISTINCT FROM '20260824007400'
     OR NOT EXISTS (
       SELECT 1
         FROM supabase_migrations.sms_project_migrations
        WHERE version='20260824007400'
          AND migration_name=
            '20260824007400_pg_net_runtime_privilege_boundary.sql'
          AND checksum=
            'aa3307b4fb18ee7029fe17ac55490785c055d950dc7e4b14d811fbf0c5b56437'
     ) THEN
    RAISE EXCEPTION '075 requires exact migration 074 predecessor';
  END IF;

  IF NOT EXISTS (
    SELECT 1
      FROM pg_catalog.pg_roles
     WHERE rolname=session_user AND (rolsuper OR rolbypassrls)
  ) THEN
    RAISE EXCEPTION '075 catalog changes require elevated migration session_user';
  END IF;

  IF NOT EXISTS (
    SELECT 1
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_roles AS owner_role
        ON owner_role.oid=procedure.proowner
     WHERE procedure.oid=
       'media.apply_session_cdr_v1(uuid,text,bigint,uuid,uuid,uuid,jsonb)'::pg_catalog.regprocedure
       AND owner_role.rolname='owner_media'
       AND procedure.prosecdef
       AND procedure.proconfig @> ARRAY[
         'search_path=""',
         'TimeZone=UTC'
       ]::text[]
  ) THEN
    RAISE EXCEPTION '075 refuses drifted 069 CDR primitive';
  END IF;
END
$preflight$;

-- Row locks require UPDATE privilege in PostgreSQL even when no mutation is
-- performed. Do not widen owner_media's outbox privileges. A bounded helper
-- owned by the outbox owner locks only 1..5 exact UUIDs inside the caller's
-- already established deployment/tenant context and returns only cardinality.
SET LOCAL ROLE owner_messaging;

CREATE FUNCTION messaging.lock_media_outbox_rows_v1(
  p_deployment_id uuid,p_tenant_id uuid,p_event_ids uuid[]
) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=''
AS $function$
DECLARE
  locked_count integer;
BEGIN
  IF p_deployment_id IS NULL OR p_tenant_id IS NULL
     OR messaging.context_matches(
          p_deployment_id,p_tenant_id
        ) IS NOT TRUE
     OR p_event_ids IS NULL
     OR pg_catalog.cardinality(p_event_ids) NOT BETWEEN 1 AND 5
     OR EXISTS (
       SELECT 1 FROM pg_catalog.unnest(p_event_ids) AS event_id
        WHERE event_id IS NULL
     )
     OR (SELECT pg_catalog.count(DISTINCT event_id)
           FROM pg_catalog.unnest(p_event_ids) AS event_id)<>
          pg_catalog.cardinality(p_event_ids) THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid bounded media outbox lock request';
  END IF;
  SELECT pg_catalog.count(*)::integer INTO locked_count
    FROM (
      SELECT candidate.id
        FROM messaging.outbox AS candidate
       WHERE candidate.deployment_id=p_deployment_id
         AND candidate.tenant_id=p_tenant_id
         AND candidate.id=ANY(p_event_ids)
       ORDER BY candidate.id
       FOR UPDATE
    ) AS locked;
  RETURN locked_count;
END
$function$;

RESET ROLE;
REVOKE ALL ON FUNCTION messaging.lock_media_outbox_rows_v1(
  uuid,uuid,uuid[]
) FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,
  svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,
  svc_archive,svc_audit_writer,svc_media_gateway;
GRANT EXECUTE ON FUNCTION messaging.lock_media_outbox_rows_v1(
  uuid,uuid,uuid[]
) TO owner_media;

SET LOCAL ROLE owner_media;

-- Migration 070's first caller helper trusted an explicit SET ROLE before it
-- rejected privileged session users. Harden the shared helper additively: a
-- migration/admin/definer session can never impersonate a runtime role, and a
-- real pool login using SET ROLE must have one exact direct runtime membership.
CREATE OR REPLACE FUNCTION media.runtime_caller_allowed_v1(
  allowed_roles text[]
) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=''
AS $function$
DECLARE
  caller_role text:=COALESCE(
    pg_catalog.current_setting('role',true),'none'
  );
  session_role pg_catalog.pg_roles%ROWTYPE;
BEGIN
  IF allowed_roles IS NULL
     OR pg_catalog.cardinality(allowed_roles) NOT BETWEEN 1 AND 3
     OR EXISTS (
       SELECT 1 FROM pg_catalog.unnest(allowed_roles) AS allowed(role_name)
        WHERE allowed.role_name IS NULL
           OR allowed.role_name NOT IN (
             'svc_control_api','svc_media_gateway',
             'svc_media_object_gateway','svc_archive','svc_billing'
           )
     )
     OR (SELECT pg_catalog.count(DISTINCT allowed.role_name)
           FROM pg_catalog.unnest(allowed_roles) AS allowed(role_name))<>
          pg_catalog.cardinality(allowed_roles)
     OR EXISTS (
       SELECT 1 FROM pg_catalog.unnest(allowed_roles) AS allowed(role_name)
        LEFT JOIN pg_catalog.pg_roles AS runtime_role
          ON runtime_role.rolname=allowed.role_name
        WHERE runtime_role.oid IS NULL
           OR runtime_role.rolcanlogin
           OR runtime_role.rolinherit
           OR runtime_role.rolsuper
           OR runtime_role.rolbypassrls
           OR runtime_role.rolcreaterole
           OR runtime_role.rolcreatedb
           OR runtime_role.rolreplication
           OR EXISTS (
             SELECT 1
               FROM pg_catalog.pg_auth_members AS nested_membership
              WHERE nested_membership.member=runtime_role.oid
           )
     ) THEN
    RETURN false;
  END IF;

  SELECT role_row.* INTO session_role
    FROM pg_catalog.pg_roles AS role_row
   WHERE role_row.rolname=session_user;
  IF session_role.oid IS NULL
     OR NOT session_role.rolcanlogin
     OR NOT session_role.rolinherit
     OR session_role.rolsuper
     OR session_role.rolbypassrls
     OR session_role.rolcreaterole
     OR session_role.rolcreatedb
     OR session_role.rolreplication
     OR session_user IN ('postgres','supabase_admin','service_role')
     OR EXISTS (
       SELECT 1 FROM pg_catalog.pg_roles AS forbidden
        WHERE (
          forbidden.rolname LIKE 'owner\_%' ESCAPE '\'
          OR forbidden.rolname LIKE 'app\_%\_definer' ESCAPE '\'
          OR forbidden.rolname='app_migrator'
        )
          AND pg_catalog.pg_has_role(
            session_role.oid,forbidden.oid,'MEMBER'
          )
     ) THEN
    RETURN false;
  END IF;

  -- Both inherited-role and explicit SET ROLE paths require the same pool
  -- identity: one direct, non-admin, inheritable/settable membership, whose
  -- granted role is in this call's exact allow-list.
  IF (SELECT pg_catalog.count(*)
        FROM pg_catalog.pg_auth_members AS membership
       WHERE membership.member=session_role.oid)<>1
     OR NOT EXISTS (
       SELECT 1
         FROM pg_catalog.pg_auth_members AS membership
         JOIN pg_catalog.pg_roles AS granted_role
           ON granted_role.oid=membership.roleid
        WHERE membership.member=session_role.oid
          AND granted_role.rolname=ANY(allowed_roles)
          AND NOT membership.admin_option
          AND membership.inherit_option
          AND membership.set_option
     ) THEN
    RETURN false;
  END IF;

  IF caller_role<>'none' THEN
    IF caller_role<>ALL(allowed_roles)
       OR NOT pg_catalog.pg_has_role(
         session_role.oid,caller_role,'MEMBER'
       )
       OR NOT EXISTS (
         SELECT 1
           FROM pg_catalog.pg_auth_members AS membership
           JOIN pg_catalog.pg_roles AS granted_role
             ON granted_role.oid=membership.roleid
          WHERE membership.member=session_role.oid
            AND granted_role.rolname=caller_role
            AND NOT membership.admin_option
            AND membership.inherit_option
            AND membership.set_option
       ) THEN
      RETURN false;
    END IF;
    RETURN true;
  END IF;

  RETURN EXISTS (
    SELECT 1 FROM pg_catalog.unnest(allowed_roles) AS allowed(role_name)
     WHERE pg_catalog.pg_has_role(
       session_role.oid,allowed.role_name,'USAGE'
     )
  );
END
$function$;

CREATE TABLE media.playback_final_cdr_authorizations (
  deployment_id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  operation_id uuid NOT NULL,
  playback_action_id uuid NOT NULL,
  source_session_action_id uuid NOT NULL,
  session_id uuid NOT NULL,
  operation_request_event_id uuid NOT NULL,
  operation_result_event_id uuid NOT NULL,
  cdr_event_id uuid NOT NULL,
  cdr_record_id uuid NOT NULL,
  site_id text NOT NULL,
  deployment_epoch bigint NOT NULL,
  media_kind text NOT NULL,
  operation_result_sha256 bytea NOT NULL,
  source_action_request_outbox_sha256 bytea NOT NULL,
  source_action_result_outbox_sha256 bytea NOT NULL,
  playback_action_request_outbox_sha256 bytea NOT NULL,
  playback_operation_request_outbox_sha256 bytea NOT NULL,
  playback_operation_result_outbox_sha256 bytea NOT NULL,
  cdr_outbox_sha256 bytea NOT NULL,
  cdr_evidence_document_sha256 bytea NOT NULL,
  lifecycle_source_event_id text NOT NULL,
  lifecycle_source_request_sha256 text NOT NULL,
  lifecycle_source_applied_version bigint NOT NULL,
  action_fence_version bigint NOT NULL,
  operation_completed_at timestamptz NOT NULL,
  session_ended_at text NOT NULL,
  authorized_at timestamptz NOT NULL,
  PRIMARY KEY (deployment_id,operation_id),
  UNIQUE (deployment_id,tenant_id,operation_id),
  UNIQUE (deployment_id,tenant_id,cdr_event_id),
  UNIQUE (deployment_id,tenant_id,cdr_record_id),
  FOREIGN KEY (deployment_id,tenant_id,operation_id,playback_action_id)
    REFERENCES media.playback_operations (
      deployment_id,tenant_id,id,playback_action_id
    ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY (deployment_id,tenant_id,playback_action_id)
    REFERENCES media.playback_actions (deployment_id,tenant_id,id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY (deployment_id,tenant_id,session_id,source_session_action_id)
    REFERENCES media.sessions (
      deployment_id,tenant_id,id,source_action_id
    ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY (deployment_id,tenant_id,session_id,cdr_record_id)
    REFERENCES media.cdr_records (
      deployment_id,tenant_id,session_id,cdr_record_id
    ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  CONSTRAINT playback_final_cdr_identity CHECK (COALESCE(
    operation_id<>playback_action_id
    AND operation_id<>source_session_action_id
    AND operation_id<>session_id
    AND operation_id<>operation_request_event_id
    AND operation_id<>operation_result_event_id
    AND operation_id<>cdr_event_id
    AND operation_id<>cdr_record_id
    AND operation_request_event_id<>operation_result_event_id
    AND cdr_event_id<>operation_request_event_id
    AND cdr_event_id<>operation_result_event_id
    AND cdr_record_id<>operation_request_event_id
    AND cdr_record_id<>operation_result_event_id
    AND cdr_event_id<>cdr_record_id,
    false
  )),
  CONSTRAINT playback_final_cdr_fence CHECK (COALESCE(
    site_id~'^[a-z][a-z0-9-]{2,62}$'
    AND deployment_epoch>=1
    AND media_kind IN ('audio','video','audio_video')
    AND lifecycle_source_applied_version>=2
    AND media.xms_valid_opaque_text(lifecycle_source_event_id)
    AND media.xms_valid_sha256_text(lifecycle_source_request_sha256)
    AND action_fence_version>=1
    AND media.xms_timestamp_nanos(session_ended_at) IS NOT NULL
    AND pg_catalog.isfinite(operation_completed_at)
    AND pg_catalog.isfinite(authorized_at),
    false
  )),
  CONSTRAINT playback_final_cdr_time_order CHECK (COALESCE(
    operation_completed_at<=session_ended_at::timestamptz
    AND session_ended_at::timestamptz<=authorized_at,
    false
  )),
  CONSTRAINT playback_final_cdr_hashes CHECK (COALESCE(
    media.valid_sha256(operation_result_sha256)
    AND media.valid_sha256(source_action_request_outbox_sha256)
    AND media.valid_sha256(source_action_result_outbox_sha256)
    AND media.valid_sha256(playback_action_request_outbox_sha256)
    AND media.valid_sha256(playback_operation_request_outbox_sha256)
    AND media.valid_sha256(playback_operation_result_outbox_sha256)
    AND media.valid_sha256(cdr_outbox_sha256)
    AND media.valid_sha256(cdr_evidence_document_sha256),
    false
  ))
);

ALTER TABLE media.playback_final_cdr_authorizations
  ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.playback_final_cdr_authorizations
  FORCE ROW LEVEL SECURITY;

CREATE POLICY playback_final_cdr_authorizations_owner_context
ON media.playback_final_cdr_authorizations FOR ALL TO owner_media
USING (media.context_matches(deployment_id,tenant_id))
WITH CHECK (media.context_matches(deployment_id,tenant_id));

CREATE FUNCTION media.guard_playback_final_cdr_authorization_v1()
RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=''
AS $function$
BEGIN
  IF TG_OP<>'INSERT' THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='playback final CDR authorization is append-only';
  END IF;
  IF pg_catalog.current_setting(
       'app.playback_final_cdr_writer',true
     ) IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='direct playback final CDR authorization write is forbidden';
  END IF;
  RETURN NEW;
END
$function$;

CREATE TRIGGER playback_final_cdr_authorizations_guard
BEFORE INSERT OR UPDATE OR DELETE
ON media.playback_final_cdr_authorizations
FOR EACH ROW
EXECUTE FUNCTION media.guard_playback_final_cdr_authorization_v1();

CREATE FUNCTION media.valid_playback_final_cdr_evidence_v1(document jsonb)
RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=''
AS $function$
DECLARE
  provider_time timestamptz;
BEGIN
  IF COALESCE(
       media.xms_json_keys_exact(document,ARRAY[
         'schema_version','provider_record_identity_token',
         'vendor_semantic_sha256','source_artifact_sha256',
         'provider_occurred_at','authentication_evidence_id',
         'cdr_evidence_id'
       ]::text[]) IS NOT TRUE
       OR media.xms_document_keys_safe(document) IS NOT TRUE
       OR pg_catalog.jsonb_typeof(document->'schema_version')
            IS DISTINCT FROM 'number'
       OR document->>'schema_version' IS DISTINCT FROM '1'
       OR pg_catalog.jsonb_typeof(
            document->'provider_record_identity_token'
          ) IS DISTINCT FROM 'string'
       OR document->>'provider_record_identity_token'
            !~ '^tok_[A-Za-z0-9_-]{16,124}$'
       OR pg_catalog.octet_length(
            document->>'provider_record_identity_token'
          ) NOT BETWEEN 20 AND 128
       OR media.xms_valid_sha256_text(
            document->>'vendor_semantic_sha256'
          ) IS NOT TRUE
       OR media.xms_valid_sha256_text(
            document->>'source_artifact_sha256'
          ) IS NOT TRUE
       OR pg_catalog.jsonb_typeof(document->'provider_occurred_at')
            IS DISTINCT FROM 'string'
       OR document->>'provider_occurred_at'
            !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z$'
       OR media.valid_uuid_token(
            document->>'authentication_evidence_id'
          ) IS NOT TRUE
       OR media.valid_uuid_token(
            document->>'cdr_evidence_id'
          ) IS NOT TRUE
       OR document->>'authentication_evidence_id'
            IS NOT DISTINCT FROM document->>'cdr_evidence_id'
       OR pg_catalog.octet_length(
            pg_catalog.convert_to(document::text,'UTF8')
          )>4096,
       true
     ) THEN
    RETURN false;
  END IF;
  BEGIN
    provider_time:=(document->>'provider_occurred_at')::timestamptz;
  EXCEPTION WHEN OTHERS THEN
    RETURN false;
  END;
  RETURN pg_catalog.isfinite(provider_time)
    AND media.cdr_timestamp_v1(provider_time)=
          document->>'provider_occurred_at';
END
$function$;

CREATE FUNCTION media.playback_final_cdr_evidence_hash_v1(document jsonb)
RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER SET search_path=''
AS $function$
  SELECT extensions.digest(pg_catalog.convert_to(
    pg_catalog.octet_length(pg_catalog.convert_to(value,'UTF8'))::text
      ||':'||value,
    'UTF8'
  ),'sha256')
  FROM (VALUES(
    'media_playback_final_cdr_evidence_v1'
      ||':1'
      ||':'||pg_catalog.octet_length(pg_catalog.convert_to(
        document->>'provider_record_identity_token','UTF8'
      ))::text||':'||(document->>'provider_record_identity_token')
      ||':'||pg_catalog.octet_length(pg_catalog.convert_to(
        document->>'vendor_semantic_sha256','UTF8'
      ))::text||':'||(document->>'vendor_semantic_sha256')
      ||':'||pg_catalog.octet_length(pg_catalog.convert_to(
        document->>'source_artifact_sha256','UTF8'
      ))::text||':'||(document->>'source_artifact_sha256')
      ||':'||pg_catalog.octet_length(pg_catalog.convert_to(
        document->>'provider_occurred_at','UTF8'
      ))::text||':'||(document->>'provider_occurred_at')
      ||':'||pg_catalog.octet_length(pg_catalog.convert_to(
        document->>'authentication_evidence_id','UTF8'
      ))::text||':'||(document->>'authentication_evidence_id')
      ||':'||pg_catalog.octet_length(pg_catalog.convert_to(
        document->>'cdr_evidence_id','UTF8'
      ))::text||':'||(document->>'cdr_evidence_id')
  )) AS source(value)
$function$;

CREATE FUNCTION media.playback_final_cdr_authorization_document_v1(
  value media.playback_final_cdr_authorizations
) RETURNS jsonb
LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path='' SET TimeZone='UTC'
AS $function$
  SELECT pg_catalog.jsonb_build_object(
    'schema_version',1,
    'deployment_id',value.deployment_id,
    'tenant_id',value.tenant_id,
    'operation_id',value.operation_id,
    'playback_action_id',value.playback_action_id,
    'source_session_action_id',value.source_session_action_id,
    'session_id',value.session_id,
    'operation_request_event_id',value.operation_request_event_id,
    'operation_result_event_id',value.operation_result_event_id,
    'cdr_event_id',value.cdr_event_id,
    'cdr_record_id',value.cdr_record_id,
    'site_id',value.site_id,
    'deployment_epoch',value.deployment_epoch,
    'media_kind',value.media_kind,
    'operation_result_sha256',
      pg_catalog.encode(value.operation_result_sha256,'hex'),
    'source_action_request_outbox_sha256',
      pg_catalog.encode(value.source_action_request_outbox_sha256,'hex'),
    'source_action_result_outbox_sha256',
      pg_catalog.encode(value.source_action_result_outbox_sha256,'hex'),
    'playback_action_request_outbox_sha256',
      pg_catalog.encode(value.playback_action_request_outbox_sha256,'hex'),
    'playback_operation_request_outbox_sha256',
      pg_catalog.encode(value.playback_operation_request_outbox_sha256,'hex'),
    'playback_operation_result_outbox_sha256',
      pg_catalog.encode(value.playback_operation_result_outbox_sha256,'hex'),
    'cdr_outbox_sha256',pg_catalog.encode(value.cdr_outbox_sha256,'hex'),
    'cdr_evidence_document_sha256',
      pg_catalog.encode(value.cdr_evidence_document_sha256,'hex'),
    'lifecycle_source_event_id',value.lifecycle_source_event_id,
    'lifecycle_source_request_sha256',
      value.lifecycle_source_request_sha256,
    'lifecycle_source_applied_version',
      value.lifecycle_source_applied_version,
    'action_fence_version',value.action_fence_version,
    'operation_completed_at',
      media.cdr_timestamp_v1(value.operation_completed_at),
    'session_ended_at',value.session_ended_at,
    'authorized_at',media.cdr_timestamp_v1(value.authorized_at)
  )
$function$;

CREATE FUNCTION media.verify_playback_final_cdr_authorization_v1(
  value media.playback_final_cdr_authorizations
) RETURNS boolean
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER
SET search_path='' SET TimeZone='UTC'
AS $function$
DECLARE
  action_row media.playback_actions%ROWTYPE;
  operation_row media.playback_operations%ROWTYPE;
  source_action media.session_actions%ROWTYPE;
  session_row media.sessions%ROWTYPE;
  attempt_row media.session_attempts%ROWTYPE;
  lifecycle_row media.session_lifecycle%ROWTYPE;
  binding_row media.xms_session_bindings%ROWTYPE;
  cdr_row media.cdr_records%ROWTYPE;
  source_request_outbox messaging.outbox%ROWTYPE;
  source_result_outbox messaging.outbox%ROWTYPE;
  action_request_outbox messaging.outbox%ROWTYPE;
  operation_request_outbox messaging.outbox%ROWTYPE;
  operation_result_outbox messaging.outbox%ROWTYPE;
  expected_payload bytea;
  evidence_document jsonb;
BEGIN
  SELECT candidate.* INTO action_row
    FROM media.playback_actions AS candidate
   WHERE candidate.deployment_id=value.deployment_id
     AND candidate.tenant_id=value.tenant_id
     AND candidate.id=value.playback_action_id;
  SELECT candidate.* INTO operation_row
    FROM media.playback_operations AS candidate
   WHERE candidate.deployment_id=value.deployment_id
     AND candidate.tenant_id=value.tenant_id
     AND candidate.id=value.operation_id;
  SELECT candidate.* INTO source_action
    FROM media.session_actions AS candidate
   WHERE candidate.deployment_id=value.deployment_id
     AND candidate.tenant_id=value.tenant_id
     AND candidate.id=value.source_session_action_id;
  SELECT candidate.* INTO session_row
    FROM media.sessions AS candidate
   WHERE candidate.deployment_id=value.deployment_id
     AND candidate.tenant_id=value.tenant_id
     AND candidate.id=value.session_id;
  SELECT candidate.* INTO attempt_row
    FROM media.session_attempts AS candidate
   WHERE candidate.deployment_id=value.deployment_id
     AND candidate.tenant_id=value.tenant_id
     AND candidate.id=source_action.attempt_id;
  SELECT candidate.* INTO lifecycle_row
    FROM media.session_lifecycle AS candidate
   WHERE candidate.deployment_id=value.deployment_id
     AND candidate.tenant_id=value.tenant_id
     AND candidate.session_id=value.session_id;
  SELECT candidate.* INTO binding_row
    FROM media.xms_session_bindings AS candidate
   WHERE candidate.deployment_id=value.deployment_id
     AND candidate.tenant_id=value.tenant_id
     AND candidate.session_id=value.session_id;
  SELECT candidate.* INTO cdr_row
    FROM media.cdr_records AS candidate
   WHERE candidate.deployment_id=value.deployment_id
     AND candidate.tenant_id=value.tenant_id
     AND candidate.cdr_record_id=value.cdr_record_id;
  IF action_row.id IS NULL OR operation_row.id IS NULL
     OR source_action.id IS NULL OR session_row.id IS NULL
     OR attempt_row.id IS NULL OR lifecycle_row.session_id IS NULL
     OR binding_row.session_id IS NULL OR cdr_row.cdr_record_id IS NULL THEN
    RETURN false;
  END IF;

  BEGIN
    PERFORM media.verify_session_action_projection_v1(source_action);
    IF media.session_lifecycle_document_v1(lifecycle_row)
         IS DISTINCT FROM media.expected_session_lifecycle_v1(
           value.deployment_id,value.tenant_id,value.session_id
         ) THEN
      RETURN false;
    END IF;
  EXCEPTION WHEN OTHERS THEN
    RETURN false;
  END;

  SELECT candidate.* INTO source_request_outbox
    FROM messaging.outbox AS candidate
   WHERE candidate.deployment_id=value.deployment_id
     AND candidate.tenant_id=value.tenant_id
     AND candidate.id=source_action.action_event_id;
  SELECT candidate.* INTO source_result_outbox
    FROM messaging.outbox AS candidate
   WHERE candidate.deployment_id=value.deployment_id
     AND candidate.tenant_id=value.tenant_id
     AND candidate.id=source_action.result_event_id;
  SELECT candidate.* INTO action_request_outbox
    FROM messaging.outbox AS candidate
   WHERE candidate.deployment_id=value.deployment_id
     AND candidate.tenant_id=value.tenant_id
     AND candidate.id=action_row.request_event_id;
  SELECT candidate.* INTO operation_request_outbox
    FROM messaging.outbox AS candidate
   WHERE candidate.deployment_id=value.deployment_id
     AND candidate.tenant_id=value.tenant_id
     AND candidate.id=operation_row.request_event_id;
  SELECT candidate.* INTO operation_result_outbox
    FROM messaging.outbox AS candidate
   WHERE candidate.deployment_id=value.deployment_id
     AND candidate.tenant_id=value.tenant_id
     AND candidate.id=operation_row.result_event_id;
  IF source_request_outbox.id IS NULL OR source_result_outbox.id IS NULL
     OR action_request_outbox.id IS NULL
     OR operation_request_outbox.id IS NULL
     OR operation_result_outbox.id IS NULL THEN
    RETURN false;
  END IF;

  expected_payload:=media.action_requested_envelope_v1(
    source_action.action_event_document,source_action.created_at
  );
  IF source_request_outbox.aggregate_type<>'media_action'
     OR source_request_outbox.aggregate_id<>source_action.id
     OR source_request_outbox.topic<>'media.action_requested.v1'
     OR source_request_outbox.partition_key<>
          value.tenant_id::text||':'||source_action.id::text
     OR source_request_outbox.deployment_epoch<>source_action.deployment_epoch
     OR source_request_outbox.created_at<>source_action.created_at
     OR source_request_outbox.payload<>expected_payload
     OR extensions.digest(expected_payload,'sha256')<>
          source_action.action_outbox_payload_hash THEN
    RETURN false;
  END IF;

  expected_payload:=media.action_completed_envelope_v1(
    source_action.action_event_document,source_action.result_hash,
    source_action.result_document,source_action.completed_at
  );
  IF source_result_outbox.aggregate_type<>'media_action'
     OR source_result_outbox.aggregate_id<>source_action.id
     OR source_result_outbox.topic<>'media.action_completed.v1'
     OR source_result_outbox.partition_key<>
          value.tenant_id::text||':'||source_action.id::text
     OR source_result_outbox.deployment_epoch<>source_action.deployment_epoch
     OR source_result_outbox.created_at<>source_action.completed_at
     OR source_result_outbox.payload<>expected_payload
     OR extensions.digest(expected_payload,'sha256')<>
          source_action.result_outbox_payload_hash THEN
    RETURN false;
  END IF;

  expected_payload:=media.safe_media_outbox_envelope_v1(
    action_row.request_event_id,'media.playback_requested',
    value.deployment_id,value.tenant_id,action_row.id,action_row.session_id,
    action_row.source_session_action_id,action_row.accepted_at,
    pg_catalog.jsonb_build_object(
      'playback_action_id',action_row.id,
      'source_session_action_id',action_row.source_session_action_id,
      'session_id',action_row.session_id,'asset_id',action_row.asset_id,
      'media_kind',action_row.media_kind,
      'policy_snapshot_id',action_row.policy_snapshot_id,
      'authorization_evidence_id',
        action_row.action_document->>'authorization_evidence_id',
      'site_id',action_row.site_id,
      'deployment_epoch',action_row.deployment_epoch
    )
  );
  IF action_request_outbox.aggregate_type<>'media_playback'
     OR action_request_outbox.aggregate_id<>action_row.id
     OR action_request_outbox.topic<>'media.playback_requested.v1'
     OR action_request_outbox.partition_key<>
          value.tenant_id::text||':'||action_row.id::text
     OR action_request_outbox.deployment_epoch<>action_row.deployment_epoch
     OR action_request_outbox.created_at<>action_row.accepted_at
     OR action_request_outbox.payload<>expected_payload
     OR extensions.digest(expected_payload,'sha256')<>
          action_row.request_outbox_payload_sha256 THEN
    RETURN false;
  END IF;

  expected_payload:=media.safe_media_outbox_envelope_v1(
    operation_row.request_event_id,'media.playback_operation_requested',
    value.deployment_id,value.tenant_id,action_row.id,action_row.session_id,
    action_row.request_event_id,operation_row.requested_at,
    pg_catalog.jsonb_build_object(
      'operation_id',operation_row.id,
      'playback_action_id',action_row.id,
      'asset_id',operation_row.asset_id,
      'operation',operation_row.operation_kind,
      'grant_id',NULLIF(operation_row.request_document->>'grant_id','')::uuid,
      'expected_action_version',
        (operation_row.request_document->>'expected_action_version')::bigint,
      'site_id',operation_row.site_id,
      'deployment_epoch',operation_row.deployment_epoch
    )
  );
  IF operation_request_outbox.aggregate_type<>'media_playback'
     OR operation_request_outbox.aggregate_id<>action_row.id
     OR operation_request_outbox.topic<>
          'media.playback_operation_requested.v1'
     OR operation_request_outbox.partition_key<>
          value.tenant_id::text||':'||action_row.id::text
     OR operation_request_outbox.deployment_epoch<>
          operation_row.deployment_epoch
     OR operation_request_outbox.created_at<>operation_row.requested_at
     OR operation_request_outbox.payload<>expected_payload
     OR extensions.digest(expected_payload,'sha256')<>
          operation_row.request_outbox_payload_sha256 THEN
    RETURN false;
  END IF;

  expected_payload:=media.safe_media_outbox_envelope_v1(
    operation_row.result_event_id,'media.playback_operation_completed',
    value.deployment_id,value.tenant_id,action_row.id,action_row.session_id,
    operation_row.request_event_id,operation_row.completed_at,
    pg_catalog.jsonb_build_object(
      'operation_id',operation_row.id,
      'playback_action_id',action_row.id,
      'operation',operation_row.operation_kind,
      'result_sha256',pg_catalog.encode(operation_row.result_hash,'hex'),
      'outcome',operation_row.result_document->>'outcome',
      'playback_state',operation_row.result_document->>'playback_state',
      'canonical_error',operation_row.result_document->'canonical_error',
      'reconciliation_required',
        (operation_row.result_document->>'reconciliation_required')::boolean,
      'site_id',operation_row.site_id,
      'deployment_epoch',operation_row.deployment_epoch
    )
  );
  IF operation_result_outbox.aggregate_type<>'media_playback'
     OR operation_result_outbox.aggregate_id<>action_row.id
     OR operation_result_outbox.topic<>
          'media.playback_operation_completed.v1'
     OR operation_result_outbox.partition_key<>
          value.tenant_id::text||':'||action_row.id::text
     OR operation_result_outbox.deployment_epoch<>
          operation_row.deployment_epoch
     OR operation_result_outbox.created_at<>operation_row.completed_at
     OR operation_result_outbox.payload<>expected_payload
     OR extensions.digest(expected_payload,'sha256')<>
          operation_row.result_outbox_payload_sha256 THEN
    RETURN false;
  END IF;

  evidence_document:=pg_catalog.jsonb_build_object(
    'schema_version',1,
    'provider_record_identity_token',
      cdr_row.provider_record_identity_token,
    'vendor_semantic_sha256',cdr_row.vendor_semantic_sha256,
    'source_artifact_sha256',cdr_row.source_artifact_sha256,
    'provider_occurred_at',
      media.cdr_timestamp_v1(cdr_row.provider_occurred_at),
    'authentication_evidence_id',cdr_row.authentication_evidence_id,
    'cdr_evidence_id',cdr_row.cdr_evidence_id
  );

  RETURN media.valid_playback_action_document_v1(
           action_row.action_document
         ) IS TRUE
    AND media.valid_playback_operation_document_v1(
          operation_row.request_document
        ) IS TRUE
    AND media.valid_playback_result_document_v1(
          operation_row.result_document,operation_row.operation_kind
        ) IS TRUE
    AND operation_row.result_hash=
          media.playback_result_hash_v1(
            operation_row.result_document,operation_row.operation_kind
          )
    AND EXISTS (
      SELECT 1 FROM media.identity_registry AS identity
       WHERE identity.deployment_id=value.deployment_id
         AND identity.tenant_id=value.tenant_id
         AND identity.identity_id=action_row.id
         AND identity.identity_kind='playback_action'
         AND identity.action_id=source_action.id
    )
    AND EXISTS (
      SELECT 1 FROM media.identity_registry AS identity
       WHERE identity.deployment_id=value.deployment_id
         AND identity.tenant_id=value.tenant_id
         AND identity.identity_id=action_row.request_event_id
         AND identity.identity_kind='playback_event'
         AND identity.action_id=source_action.id
    )
    AND EXISTS (
      SELECT 1 FROM media.identity_registry AS identity
       WHERE identity.deployment_id=value.deployment_id
         AND identity.tenant_id=value.tenant_id
         AND identity.identity_id=operation_row.id
         AND identity.identity_kind='playback_operation'
         AND identity.action_id=source_action.id
    )
    AND NOT EXISTS (
      SELECT required.identity_id
        FROM (VALUES
          (operation_row.request_event_id),
          (operation_row.result_event_id)
        ) AS required(identity_id)
       WHERE NOT EXISTS (
         SELECT 1 FROM media.identity_registry AS identity
          WHERE identity.deployment_id=value.deployment_id
            AND identity.tenant_id=value.tenant_id
            AND identity.identity_id=required.identity_id
            AND identity.identity_kind='playback_event'
            AND identity.action_id=source_action.id
       )
    )
    AND operation_row.playback_action_id=action_row.id
    AND operation_row.operation_kind='play'
    AND operation_row.state='completed'
    AND operation_row.result_document->>'outcome'='succeeded'
    AND operation_row.result_document->>'playback_state'='playing'
    AND operation_row.result_document->>'reconciliation_required'='false'
    AND pg_catalog.jsonb_typeof(
          operation_row.result_document->'canonical_error'
        )='null'
    AND action_row.source_session_action_id=source_action.id
    AND action_row.session_id=session_row.id
    AND action_row.site_id=operation_row.site_id
    AND action_row.deployment_epoch=operation_row.deployment_epoch
    -- The action's current state, version and last-operation watermark are
    -- intentionally absent here.  They are checked exactly on the first
    -- authorization write below, but can advance through a later legitimate
    -- query/stop/event.  Historical authorization remains bound to the
    -- immutable completed play operation and its stored fence instead.
    AND source_action.state='completed'
    AND source_action.result_document->>'outcome'='accepted'
    AND source_action.result_outbox_id=source_action.result_event_id
    AND source_action.session_id=session_row.id
    AND source_action.attempt_id=attempt_row.id
    AND attempt_row.session_id=session_row.id
    AND attempt_row.source_action_id=source_action.id
    AND attempt_row.state='completed'
    AND attempt_row.outcome='accepted'
    AND lifecycle_row.confirmed_state='ended'
    AND lifecycle_row.last_source_event_type='session_ended'
    AND lifecycle_row.provider_id=session_row.provider_id
    AND lifecycle_row.profile_id=session_row.profile_id
    AND lifecycle_row.site_id=operation_row.site_id
    AND lifecycle_row.deployment_epoch=operation_row.deployment_epoch
    AND binding_row.provider_id=session_row.provider_id
    AND binding_row.profile_id=session_row.profile_id
    AND binding_row.binding_document#>>'{session,session_id}'=
          session_row.id::text
    AND binding_row.binding_document#>>'{session,site_id}'=
          operation_row.site_id
    AND (binding_row.binding_document#>>'{session,deployment_epoch}')::bigint=
          operation_row.deployment_epoch
    AND media.verify_cdr_replay_v1(cdr_row) IS TRUE
    AND cdr_row.event_id=value.cdr_event_id
    AND cdr_row.cdr_record_id=value.cdr_record_id
    AND cdr_row.session_id=value.session_id
    AND cdr_row.source_action_id=value.source_session_action_id
    AND cdr_row.finality='final'
    AND cdr_row.correction_of IS NULL
    AND cdr_row.root_final_record_id=cdr_row.cdr_record_id
    AND cdr_row.correction_sequence=0
    AND cdr_row.ingestion_site_id=value.site_id
    AND cdr_row.ingestion_epoch=value.deployment_epoch
    AND value.operation_id=operation_row.id
    AND value.playback_action_id=action_row.id
    AND value.source_session_action_id=source_action.id
    AND value.session_id=session_row.id
    AND value.operation_request_event_id=operation_row.request_event_id
    AND value.operation_result_event_id=operation_row.result_event_id
    AND value.site_id=operation_row.site_id
    AND value.deployment_epoch=operation_row.deployment_epoch
    AND value.media_kind=action_row.media_kind
    AND value.operation_result_sha256=operation_row.result_hash
    AND value.source_action_request_outbox_sha256=
          source_action.action_outbox_payload_hash
    AND value.source_action_result_outbox_sha256=
          source_action.result_outbox_payload_hash
    AND value.playback_action_request_outbox_sha256=
          action_row.request_outbox_payload_sha256
    AND value.playback_operation_request_outbox_sha256=
          operation_row.request_outbox_payload_sha256
    AND value.playback_operation_result_outbox_sha256=
          operation_row.result_outbox_payload_sha256
    AND value.cdr_outbox_sha256=cdr_row.outbox_payload_sha256
    AND value.cdr_evidence_document_sha256=
          media.playback_final_cdr_evidence_hash_v1(evidence_document)
    AND value.lifecycle_source_event_id=
          lifecycle_row.last_source_event_id
    AND value.lifecycle_source_request_sha256=
          lifecycle_row.last_source_request_hash
    AND value.lifecycle_source_applied_version=
          lifecycle_row.last_source_applied_version
    AND value.action_fence_version=operation_row.action_fence_version
    AND value.operation_completed_at=operation_row.completed_at
    AND value.session_ended_at=lifecycle_row.ended_at
    AND operation_row.completed_at<=lifecycle_row.ended_at::timestamptz
    AND lifecycle_row.ended_at::timestamptz<=
          cdr_row.provider_occurred_at
    AND lifecycle_row.ended_at::timestamptz<=cdr_row.received_at
    AND operation_row.completed_at<=cdr_row.provider_occurred_at
    AND cdr_row.provider_occurred_at<=cdr_row.received_at
    AND value.authorized_at=cdr_row.received_at;
EXCEPTION WHEN OTHERS THEN
  RETURN false;
END
$function$;

CREATE FUNCTION media.apply_completed_playback_final_cdr_v1(
  p_tenant_id uuid,
  p_operation_id uuid,
  p_cdr_event_id uuid,
  p_cdr_record_id uuid,
  p_evidence_document jsonb
) RETURNS TABLE(
  decision text,
  authorization_document jsonb,
  record_document jsonb,
  collection_document jsonb
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path='' SET TimeZone='UTC'
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  context_tenant uuid:=private.current_tenant_id();
  discovered_action_id uuid;
  action_row media.playback_actions%ROWTYPE;
  operation_row media.playback_operations%ROWTYPE;
  source_action media.session_actions%ROWTYPE;
  lifecycle_row media.session_lifecycle%ROWTYPE;
  stored_authorization media.playback_final_cdr_authorizations%ROWTYPE;
  cdr_row media.cdr_records%ROWTYPE;
  cdr_input jsonb;
  evidence_hash bytea;
  primitive_decision text;
  primitive_record jsonb;
  primitive_collection jsonb;
  locked_selector text;
  locked_outbox_count integer;
BEGIN
  IF context_deployment IS NULL OR context_tenant IS NULL
     OR private.current_actor_id() IS NULL
     OR private.current_request_id() IS NULL
     OR p_tenant_id IS NULL
     OR context_tenant IS DISTINCT FROM p_tenant_id
     OR media.runtime_caller_allowed_v1(
          ARRAY['svc_media_gateway']
        ) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='invalid playback final CDR write context';
  END IF;
  IF p_operation_id IS NULL OR p_cdr_event_id IS NULL
     OR p_cdr_record_id IS NULL
     OR p_cdr_event_id=p_cdr_record_id
     OR p_operation_id IN (p_cdr_event_id,p_cdr_record_id)
     OR media.valid_playback_final_cdr_evidence_v1(
          p_evidence_document
        ) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid playback final CDR write input';
  END IF;
  evidence_hash:=media.playback_final_cdr_evidence_hash_v1(
    p_evidence_document
  );

  FOR locked_selector IN
    SELECT selector FROM (VALUES
      ('operation:'||p_operation_id::text),
      ('cdr-event:'||p_cdr_event_id::text),
      ('cdr-record:'||p_cdr_record_id::text)
    ) AS selectors(selector) ORDER BY selector
  LOOP
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
      context_deployment::text||':'||p_tenant_id::text||
        ':playback-final-cdr:'||locked_selector,
      491889588020750001::bigint
    ));
  END LOOP;

  SELECT candidate.playback_action_id INTO discovered_action_id
    FROM media.playback_operations AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.id=p_operation_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P0002',
      MESSAGE='playback final CDR operation not found';
  END IF;

  -- Match migration 070 completion order exactly: action, then operation.
  SELECT candidate.* INTO action_row
    FROM media.playback_actions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.id=discovered_action_id
   FOR UPDATE;
  SELECT candidate.* INTO operation_row
    FROM media.playback_operations AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.id=p_operation_id
   FOR UPDATE;
  IF action_row.id IS NULL OR operation_row.id IS NULL
     OR operation_row.playback_action_id<>action_row.id THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback final CDR action operation fence conflict';
  END IF;

  SELECT candidate.* INTO stored_authorization
    FROM media.playback_final_cdr_authorizations AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND (
       candidate.operation_id=p_operation_id
       OR candidate.cdr_event_id=p_cdr_event_id
       OR candidate.cdr_record_id=p_cdr_record_id
     )
   ORDER BY candidate.operation_id
   LIMIT 1 FOR UPDATE;
  IF FOUND THEN
    IF stored_authorization.operation_id<>p_operation_id
       OR stored_authorization.playback_action_id<>action_row.id
       OR stored_authorization.cdr_event_id<>p_cdr_event_id
       OR stored_authorization.cdr_record_id<>p_cdr_record_id
       OR stored_authorization.cdr_evidence_document_sha256<>
            evidence_hash
       OR media.verify_playback_final_cdr_authorization_v1(
            stored_authorization
          ) IS NOT TRUE THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='playback final CDR authorization replay conflict';
    END IF;
    SELECT candidate.* INTO STRICT cdr_row
      FROM media.cdr_records AS candidate
     WHERE candidate.deployment_id=context_deployment
       AND candidate.tenant_id=p_tenant_id
       AND candidate.cdr_record_id=p_cdr_record_id;
    RETURN QUERY SELECT 'replay'::text,
      media.playback_final_cdr_authorization_document_v1(
        stored_authorization
      ),media.cdr_record_document_v1(cdr_row),
      media.cdr_collection_document_v1(
        context_deployment,p_tenant_id,cdr_row.session_id
      );
    RETURN;
  END IF;

  SELECT candidate.* INTO source_action
    FROM media.session_actions AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.id=action_row.source_session_action_id;
  IF source_action.id IS NULL THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback final CDR source action missing';
  END IF;

  -- Lock all five immutable causal events in one globally UUID-sorted call.
  -- This is the structural order for any future bounded multi-row locker and
  -- prevents this wrapper from introducing a reverse order between source and
  -- playback groups. Relay lease/status updates cannot race the authority read.
  locked_outbox_count:=messaging.lock_media_outbox_rows_v1(
    context_deployment,p_tenant_id,ARRAY[
      action_row.request_event_id,
      operation_row.request_event_id,
      operation_row.result_event_id,
      source_action.action_event_id,
      source_action.result_event_id
    ]::uuid[]
  );
  IF locked_outbox_count<>5 THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback final CDR causal outbox authority missing';
  END IF;

  IF NOT EXISTS (
       SELECT 1 FROM messaging.outbox AS candidate
        WHERE candidate.deployment_id=context_deployment
          AND candidate.tenant_id=p_tenant_id
          AND candidate.id=action_row.request_event_id
          AND candidate.aggregate_type='media_playback'
          AND candidate.aggregate_id=action_row.id
          AND candidate.topic='media.playback_requested.v1'
          AND candidate.deployment_epoch=action_row.deployment_epoch
          AND extensions.digest(candidate.payload,'sha256')=
                action_row.request_outbox_payload_sha256
     ) OR NOT EXISTS (
       SELECT 1 FROM messaging.outbox AS candidate
        WHERE candidate.deployment_id=context_deployment
          AND candidate.tenant_id=p_tenant_id
          AND candidate.id=operation_row.request_event_id
          AND candidate.aggregate_type='media_playback'
          AND candidate.aggregate_id=action_row.id
          AND candidate.topic='media.playback_operation_requested.v1'
          AND candidate.deployment_epoch=operation_row.deployment_epoch
          AND extensions.digest(candidate.payload,'sha256')=
                operation_row.request_outbox_payload_sha256
     ) OR NOT EXISTS (
       SELECT 1 FROM messaging.outbox AS candidate
        WHERE candidate.deployment_id=context_deployment
          AND candidate.tenant_id=p_tenant_id
          AND candidate.id=operation_row.result_event_id
          AND candidate.aggregate_type='media_playback'
          AND candidate.aggregate_id=action_row.id
          AND candidate.topic='media.playback_operation_completed.v1'
          AND candidate.deployment_epoch=operation_row.deployment_epoch
          AND extensions.digest(candidate.payload,'sha256')=
                operation_row.result_outbox_payload_sha256
     ) OR NOT EXISTS (
       SELECT 1 FROM messaging.outbox AS candidate
        WHERE candidate.deployment_id=context_deployment
          AND candidate.tenant_id=p_tenant_id
          AND candidate.id=source_action.action_event_id
          AND candidate.aggregate_type='media_action'
          AND candidate.aggregate_id=source_action.id
          AND candidate.topic='media.action_requested.v1'
          AND candidate.deployment_epoch=source_action.deployment_epoch
          AND extensions.digest(candidate.payload,'sha256')=
                source_action.action_outbox_payload_hash
     ) OR NOT EXISTS (
       SELECT 1 FROM messaging.outbox AS candidate
        WHERE candidate.deployment_id=context_deployment
          AND candidate.tenant_id=p_tenant_id
          AND candidate.id=source_action.result_event_id
          AND candidate.aggregate_type='media_action'
          AND candidate.aggregate_id=source_action.id
          AND candidate.topic='media.action_completed.v1'
          AND candidate.deployment_epoch=source_action.deployment_epoch
          AND extensions.digest(candidate.payload,'sha256')=
                source_action.result_outbox_payload_hash
     ) THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback final CDR outbox hash authority conflict';
  END IF;

  SELECT candidate.* INTO lifecycle_row
    FROM media.session_lifecycle AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.session_id=action_row.session_id;
  IF lifecycle_row.session_id IS NULL
     OR lifecycle_row.confirmed_state<>'ended'
     OR lifecycle_row.last_source_event_type<>'session_ended'
     OR operation_row.operation_kind<>'play'
     OR operation_row.state<>'completed'
     OR operation_row.result_document->>'outcome'<>'succeeded'
     OR operation_row.result_document->>'playback_state'<>'playing'
     OR operation_row.result_document->>'reconciliation_required'<>'false'
     OR pg_catalog.jsonb_typeof(
          operation_row.result_document->'canonical_error'
        )<>'null'
     OR media.valid_playback_result_document_v1(
          operation_row.result_document,operation_row.operation_kind
        ) IS NOT TRUE
     OR operation_row.result_hash<>
          media.playback_result_hash_v1(
            operation_row.result_document,operation_row.operation_kind
          )
     OR action_row.last_operation_id<>operation_row.id
     OR action_row.version<>operation_row.action_fence_version
     OR action_row.state<>'playing'
     OR action_row.reconciliation_required
     OR action_row.canonical_error IS NOT NULL
     OR action_row.session_id<>source_action.session_id
     OR action_row.source_session_action_id<>source_action.id
     OR source_action.state<>'completed'
     OR source_action.result_document->>'outcome'<>'accepted'
     OR source_action.result_outbox_id<>source_action.result_event_id
     OR action_row.site_id<>operation_row.site_id
     OR action_row.deployment_epoch<>operation_row.deployment_epoch
     OR lifecycle_row.site_id<>operation_row.site_id
     OR lifecycle_row.deployment_epoch<>operation_row.deployment_epoch
     OR lifecycle_row.provider_id<>action_row.provider_id
     OR lifecycle_row.profile_id<>action_row.profile_id
     OR operation_row.completed_at>lifecycle_row.ended_at::timestamptz
     OR lifecycle_row.ended_at::timestamptz>
          (p_evidence_document->>'provider_occurred_at')::timestamptz
     OR operation_row.completed_at>
          (p_evidence_document->>'provider_occurred_at')::timestamptz THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback final CDR durable authority conflict';
  END IF;

  cdr_input:=pg_catalog.jsonb_build_object(
    'schema_version',1,
    'deployment_id',context_deployment,
    'tenant_id',p_tenant_id,
    'session_id',action_row.session_id,
    'event_id',p_cdr_event_id,
    'cdr_record_id',p_cdr_record_id,
    'provider_record_identity_token',
      p_evidence_document->>'provider_record_identity_token',
    'vendor_semantic_sha256',
      p_evidence_document->>'vendor_semantic_sha256',
    'source_artifact_sha256',
      p_evidence_document->>'source_artifact_sha256',
    'finality','final',
    'correction_of',NULL,
    'provider_occurred_at',
      p_evidence_document->>'provider_occurred_at',
    'authentication_evidence_id',
      p_evidence_document->>'authentication_evidence_id',
    'cdr_evidence_id',p_evidence_document->>'cdr_evidence_id'
  );

  SELECT result.decision,result.record_document,result.collection_document
    INTO STRICT primitive_decision,primitive_record,primitive_collection
    FROM media.apply_session_cdr_v1(
      p_tenant_id,operation_row.site_id,operation_row.deployment_epoch,
      action_row.session_id,p_cdr_event_id,p_cdr_record_id,cdr_input
    ) AS result;
  IF primitive_decision<>'applied' THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback final CDR pre-existing CDR is not authorizable';
  END IF;

  -- The 069 primitive now holds binding/session/source-action/attempt/
  -- lifecycle locks in its reviewed order. Re-read ended finality and every
  -- causal row under those locks before creating the sole authorization.
  SELECT candidate.* INTO STRICT lifecycle_row
    FROM media.session_lifecycle AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.session_id=action_row.session_id;
  SELECT candidate.* INTO STRICT cdr_row
    FROM media.cdr_records AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.cdr_record_id=p_cdr_record_id;
  IF lifecycle_row.confirmed_state<>'ended'
     OR lifecycle_row.last_source_event_type<>'session_ended'
     OR cdr_row.finality<>'final'
     OR cdr_row.event_id<>p_cdr_event_id
     OR cdr_row.session_id<>action_row.session_id
     OR cdr_row.source_action_id<>source_action.id
     OR cdr_row.ingestion_site_id<>operation_row.site_id
     OR cdr_row.ingestion_epoch<>operation_row.deployment_epoch
     OR operation_row.completed_at>cdr_row.provider_occurred_at
     OR lifecycle_row.ended_at::timestamptz>
          cdr_row.provider_occurred_at
     OR cdr_row.provider_occurred_at>cdr_row.received_at
     OR lifecycle_row.ended_at::timestamptz>cdr_row.received_at THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback final CDR post-apply authority conflict';
  END IF;

  PERFORM pg_catalog.set_config(
    'app.playback_final_cdr_writer','on',true
  );
  INSERT INTO media.playback_final_cdr_authorizations (
    deployment_id,tenant_id,operation_id,playback_action_id,
    source_session_action_id,session_id,operation_request_event_id,
    operation_result_event_id,cdr_event_id,cdr_record_id,site_id,
    deployment_epoch,media_kind,operation_result_sha256,
    source_action_request_outbox_sha256,
    source_action_result_outbox_sha256,
    playback_action_request_outbox_sha256,
    playback_operation_request_outbox_sha256,
    playback_operation_result_outbox_sha256,cdr_outbox_sha256,
    cdr_evidence_document_sha256,lifecycle_source_event_id,
    lifecycle_source_request_sha256,lifecycle_source_applied_version,
    action_fence_version,operation_completed_at,session_ended_at,
    authorized_at
  ) VALUES (
    context_deployment,p_tenant_id,operation_row.id,action_row.id,
    source_action.id,action_row.session_id,operation_row.request_event_id,
    operation_row.result_event_id,p_cdr_event_id,p_cdr_record_id,
    operation_row.site_id,operation_row.deployment_epoch,
    action_row.media_kind,operation_row.result_hash,
    source_action.action_outbox_payload_hash,
    source_action.result_outbox_payload_hash,
    action_row.request_outbox_payload_sha256,
    operation_row.request_outbox_payload_sha256,
    operation_row.result_outbox_payload_sha256,
    cdr_row.outbox_payload_sha256,evidence_hash,
    lifecycle_row.last_source_event_id,
    lifecycle_row.last_source_request_hash,
    lifecycle_row.last_source_applied_version,
    operation_row.action_fence_version,operation_row.completed_at,
    lifecycle_row.ended_at,
    cdr_row.received_at
  );
  PERFORM pg_catalog.set_config(
    'app.playback_final_cdr_writer','',true
  );

  SELECT candidate.* INTO STRICT stored_authorization
    FROM media.playback_final_cdr_authorizations AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.operation_id=p_operation_id;
  IF media.verify_playback_final_cdr_authorization_v1(
       stored_authorization
     ) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback final CDR authorization postcondition conflict';
  END IF;
  RETURN QUERY SELECT 'applied'::text,
    media.playback_final_cdr_authorization_document_v1(
      stored_authorization
    ),primitive_record,primitive_collection;
END
$function$;

CREATE FUNCTION media.lookup_playback_final_cdr_authorization_v1(
  p_tenant_id uuid,p_operation_id uuid,p_cdr_record_id uuid
) RETURNS TABLE(
  authorization_document jsonb,record_document jsonb
)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path='' SET TimeZone='UTC'
AS $function$
DECLARE
  context_deployment uuid:=private.current_deployment_id();
  context_tenant uuid:=private.current_tenant_id();
  stored media.playback_final_cdr_authorizations%ROWTYPE;
  cdr_row media.cdr_records%ROWTYPE;
BEGIN
  IF context_deployment IS NULL OR context_tenant IS NULL
     OR private.current_actor_id() IS NULL
     OR private.current_request_id() IS NULL
     OR p_tenant_id IS NULL
     OR context_tenant IS DISTINCT FROM p_tenant_id
     OR media.runtime_caller_allowed_v1(ARRAY[
          'svc_media_gateway','svc_billing','svc_archive'
        ]) IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='invalid playback final CDR lookup context';
  END IF;
  IF p_operation_id IS NULL OR p_cdr_record_id IS NULL THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid playback final CDR lookup input';
  END IF;
  SELECT candidate.* INTO stored
    FROM media.playback_final_cdr_authorizations AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.operation_id=p_operation_id
     AND candidate.cdr_record_id=p_cdr_record_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P0002',
      MESSAGE='playback final CDR authorization not found';
  END IF;
  IF media.verify_playback_final_cdr_authorization_v1(stored)
       IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback final CDR authorization integrity conflict';
  END IF;
  SELECT candidate.* INTO STRICT cdr_row
    FROM media.cdr_records AS candidate
   WHERE candidate.deployment_id=context_deployment
     AND candidate.tenant_id=p_tenant_id
     AND candidate.cdr_record_id=p_cdr_record_id;
  RETURN QUERY SELECT
    media.playback_final_cdr_authorization_document_v1(stored),
    media.cdr_record_document_v1(cdr_row);
END
$function$;

RESET ROLE;

REVOKE ALL ON TABLE media.playback_final_cdr_authorizations
FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,
  svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,
  svc_archive,svc_audit_writer,svc_media_gateway;

REVOKE ALL ON FUNCTION
  media.guard_playback_final_cdr_authorization_v1(),
  media.valid_playback_final_cdr_evidence_v1(jsonb),
  media.playback_final_cdr_evidence_hash_v1(jsonb),
  media.playback_final_cdr_authorization_document_v1(
    media.playback_final_cdr_authorizations
  ),
  media.verify_playback_final_cdr_authorization_v1(
    media.playback_final_cdr_authorizations
  ),
  media.apply_completed_playback_final_cdr_v1(
    uuid,uuid,uuid,uuid,jsonb
  ),
  media.lookup_playback_final_cdr_authorization_v1(uuid,uuid,uuid)
FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,
  svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,
  svc_archive,svc_audit_writer,svc_media_gateway;

-- Migration 069 remains the reviewed storage primitive, but it is no longer
-- a runtime API. Only owner_media can invoke it through the new causal wrapper.
REVOKE ALL ON FUNCTION
  media.apply_session_cdr_v1(uuid,text,bigint,uuid,uuid,uuid,jsonb)
FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,
  svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,
  svc_archive,svc_audit_writer,svc_media_gateway;

GRANT USAGE ON SCHEMA media
TO svc_media_gateway,svc_billing,svc_archive;
GRANT EXECUTE ON FUNCTION
  media.apply_completed_playback_final_cdr_v1(
    uuid,uuid,uuid,uuid,jsonb
  )
TO svc_media_gateway;
GRANT EXECUTE ON FUNCTION
  media.lookup_playback_final_cdr_authorization_v1(uuid,uuid,uuid)
TO svc_media_gateway,svc_billing,svc_archive;

COMMENT ON TABLE media.playback_final_cdr_authorizations IS
  'Append-only, FORCE-RLS, RPC-only proof that one exact successful durable play operation and ended session caused one final CDR storage call. It records no duration, billable flag, money, raw payload, endpoint, RTP packet or credential and does not treat playback completion as vendor CDR authentication.';
COMMENT ON FUNCTION media.apply_completed_playback_final_cdr_v1(
  uuid,uuid,uuid,uuid,jsonb
) IS
  'Derives session/action/site/epoch/finality from locked durable playback and lifecycle authority, applies exactly one final CDR through the owner-only 069 primitive, and persists exactly one causal authorization; pre-existing CDRs can never be retroactively authorized.';
COMMENT ON FUNCTION media.lookup_playback_final_cdr_authorization_v1(
  uuid,uuid,uuid
) IS
  'Narrow RPC-only readback that rebuilds and revalidates the playback, lifecycle, outbox, CDR and authorization chain before returning canonical documents.';

DO $postflight$
DECLARE
  procedure_name text;
BEGIN
  IF NOT EXISTS (
    SELECT 1
      FROM pg_catalog.pg_class AS relation
      JOIN pg_catalog.pg_namespace AS namespace
        ON namespace.oid=relation.relnamespace
     WHERE namespace.nspname='media'
       AND relation.relname='playback_final_cdr_authorizations'
       AND relation.relrowsecurity AND relation.relforcerowsecurity
  ) THEN
    RAISE EXCEPTION '075 authorization table is not FORCE RLS';
  END IF;

  IF EXISTS (
    SELECT role_name
      FROM pg_catalog.unnest(ARRAY[
        'anon','authenticated','service_role','svc_control_api',
        'svc_ingest','svc_compliance','svc_billing','svc_routing',
        'svc_scheduler','svc_dlr','svc_archive','svc_audit_writer',
        'svc_media_gateway'
      ]::text[]) AS role_name
     WHERE pg_catalog.has_table_privilege(
       role_name,'media.playback_final_cdr_authorizations',
       'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
     )
  ) THEN
    RAISE EXCEPTION '075 direct authorization table privilege leaked';
  END IF;

  IF pg_catalog.has_function_privilege(
       'svc_media_gateway',
       'media.apply_session_cdr_v1(uuid,text,bigint,uuid,uuid,uuid,jsonb)',
       'EXECUTE'
     )
     OR NOT pg_catalog.has_function_privilege(
       'svc_media_gateway',
       'media.apply_completed_playback_final_cdr_v1(uuid,uuid,uuid,uuid,jsonb)',
       'EXECUTE'
     )
     OR pg_catalog.has_function_privilege(
       'svc_billing',
       'media.apply_completed_playback_final_cdr_v1(uuid,uuid,uuid,uuid,jsonb)',
       'EXECUTE'
     )
     OR NOT pg_catalog.has_function_privilege(
       'svc_billing',
       'media.lookup_playback_final_cdr_authorization_v1(uuid,uuid,uuid)',
       'EXECUTE'
     )
     OR pg_catalog.has_function_privilege(
       'service_role',
       'media.lookup_playback_final_cdr_authorization_v1(uuid,uuid,uuid)',
       'EXECUTE'
     )
     OR pg_catalog.has_function_privilege(
       'svc_media_gateway',
       'messaging.lock_media_outbox_rows_v1(uuid,uuid,uuid[])',
       'EXECUTE'
     ) THEN
    RAISE EXCEPTION '075 RPC execute privilege contract failed';
  END IF;

  FOREACH procedure_name IN ARRAY ARRAY[
    'media.apply_completed_playback_final_cdr_v1(uuid,uuid,uuid,uuid,jsonb)',
    'media.lookup_playback_final_cdr_authorization_v1(uuid,uuid,uuid)'
  ] LOOP
    IF NOT EXISTS (
      SELECT 1
        FROM pg_catalog.pg_proc AS procedure
        JOIN pg_catalog.pg_roles AS owner_role
          ON owner_role.oid=procedure.proowner
       WHERE procedure.oid=procedure_name::pg_catalog.regprocedure
         AND owner_role.rolname='owner_media'
         AND procedure.prosecdef
         AND procedure.proconfig @> ARRAY[
           'search_path=""',
           'TimeZone=UTC'
         ]::text[]
    ) THEN
      RAISE EXCEPTION '075 RPC owner or hardening drift: %',procedure_name;
    END IF;
  END LOOP;

  IF NOT EXISTS (
    SELECT 1
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_roles AS owner_role
        ON owner_role.oid=procedure.proowner
     WHERE procedure.oid=
       'media.runtime_caller_allowed_v1(text[])'::pg_catalog.regprocedure
       AND owner_role.rolname='owner_media'
       AND NOT procedure.prosecdef
       AND procedure.provolatile='s'
       AND procedure.proconfig=ARRAY['search_path=""']::text[]
  ) OR media.runtime_caller_allowed_v1(
         ARRAY['svc_media_gateway']
       ) IS NOT FALSE
    OR media.runtime_caller_allowed_v1(
         ARRAY['svc_media_gateway','svc_media_gateway']
       ) IS NOT FALSE
    OR media.runtime_caller_allowed_v1(
         ARRAY['owner_media']
       ) IS NOT FALSE
    OR (SELECT pg_catalog.count(*)
          FROM pg_catalog.pg_roles AS runtime_role
         WHERE runtime_role.rolname IN (
           'svc_control_api','svc_media_gateway',
           'svc_media_object_gateway','svc_archive','svc_billing'
         )
           AND NOT runtime_role.rolcanlogin
           AND NOT runtime_role.rolinherit
           AND NOT runtime_role.rolsuper
           AND NOT runtime_role.rolbypassrls
           AND NOT runtime_role.rolcreaterole
           AND NOT runtime_role.rolcreatedb
           AND NOT runtime_role.rolreplication
           AND NOT EXISTS (
             SELECT 1
               FROM pg_catalog.pg_auth_members AS nested_membership
              WHERE nested_membership.member=runtime_role.oid
           ))<>5 THEN
    RAISE EXCEPTION '075 hardened runtime caller contract failed';
  END IF;

  IF NOT EXISTS (
    SELECT 1
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_roles AS owner_role
        ON owner_role.oid=procedure.proowner
     WHERE procedure.oid=
       'messaging.lock_media_outbox_rows_v1(uuid,uuid,uuid[])'::pg_catalog.regprocedure
       AND owner_role.rolname='owner_messaging'
       AND procedure.prosecdef
       AND procedure.proconfig=
           ARRAY['search_path=""']::text[]
  ) OR NOT pg_catalog.has_function_privilege(
       'owner_media',
       'messaging.lock_media_outbox_rows_v1(uuid,uuid,uuid[])','EXECUTE'
     ) OR pg_catalog.has_table_privilege(
       'owner_media','messaging.outbox','UPDATE'
     ) OR pg_catalog.has_table_privilege(
       'owner_media','messaging.outbox','DELETE'
     ) THEN
    RAISE EXCEPTION '075 bounded outbox lock privilege contract failed';
  END IF;

  IF EXISTS (
    SELECT 1
      FROM information_schema.columns AS catalog_column
     WHERE catalog_column.table_schema='media'
       AND catalog_column.table_name='playback_final_cdr_authorizations'
       AND catalog_column.column_name~
         '(duration|billable|price|amount|currency|raw|payload|sdp|rtp_packet|credential|password|secret)'
  ) THEN
    RAISE EXCEPTION '075 forbidden financial or sensitive column detected';
  END IF;
END
$postflight$;

COMMIT;
