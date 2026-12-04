BEGIN;

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

DO $preflight$
BEGIN
  IF to_regrole('owner_media') IS NULL OR to_regrole('svc_media_gateway') IS NULL
     OR to_regclass('media.session_actions') IS NULL
     OR to_regprocedure('media.claim_session_action_v1(uuid,text,bigint,uuid,uuid,bytea,uuid,uuid,timestamp with time zone)') IS NULL
     OR to_regprocedure('media.complete_session_action_v1(uuid,uuid,uuid,uuid,bytea,bytea,jsonb,timestamp with time zone,uuid,uuid)') IS NULL THEN
    RAISE EXCEPTION 'media session core requires migration 063';
  END IF;
END
$preflight$;

-- Held to COMMIT.  SHARE ROW EXCLUSIVE conflicts with every RowExclusive writer,
-- closing the trigger-install/backfill gap without blocking readers.
LOCK TABLE media.session_actions IN SHARE ROW EXCLUSIVE MODE;

DO $backfill_authority$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=session_user AND (rolsuper OR rolbypassrls)) THEN
  RAISE EXCEPTION '066 backfill requires an elevated migration role with BYPASSRLS';
 END IF;
END
$backfill_authority$;

GRANT USAGE ON SCHEMA platform TO owner_media;
GRANT REFERENCES ON TABLE platform.tenants TO owner_media;
SET LOCAL ROLE owner_media;

ALTER TABLE media.session_actions ADD CONSTRAINT media_action_projection_session_uidx
  UNIQUE (deployment_id, tenant_id, id, parent_intent_id, session_id);
ALTER TABLE media.session_actions ADD CONSTRAINT media_action_projection_attempt_uidx
  UNIQUE (deployment_id, tenant_id, id, session_id, attempt_id);

CREATE TABLE media.sessions (
  deployment_id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  delivery_intent_id uuid NOT NULL,
  source_action_id uuid NOT NULL,
  profile_snapshot_id uuid NOT NULL,
  provider_id text NOT NULL,
  profile_id text NOT NULL,
  origin_site_id text NOT NULL,
  origin_deployment_epoch bigint NOT NULL,
  media_kind text NOT NULL,
  signaling text NOT NULL,
  transport text NOT NULL,
  security_profile text NOT NULL,
  audio_codec text,
  video_codec text,
  codec_policy_snapshot_id uuid NOT NULL,
  consent_policy_snapshot_id uuid NOT NULL,
  route_policy_snapshot_id uuid NOT NULL,
  max_duration_seconds integer NOT NULL,
  answer_timeout_seconds integer NOT NULL,
  create_request_hash text NOT NULL,
  state text NOT NULL,
  reconciliation_required boolean NOT NULL,
  canonical_error text,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (deployment_id, id),
  UNIQUE (deployment_id, tenant_id, id),
  UNIQUE (deployment_id, tenant_id, id, source_action_id),
  UNIQUE (deployment_id, tenant_id, source_action_id),
  CONSTRAINT media_sessions_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
    REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
  CONSTRAINT media_sessions_action_identity_fk
    FOREIGN KEY (deployment_id, tenant_id, source_action_id, delivery_intent_id, id)
    REFERENCES media.session_actions (deployment_id, tenant_id, id, parent_intent_id, session_id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  CONSTRAINT media_sessions_identity CHECK (COALESCE(
    origin_site_id ~ '^[a-z][a-z0-9-]{2,62}$' AND origin_deployment_epoch >= 1
    AND media.valid_opaque_token(provider_id) AND media.valid_opaque_token(profile_id)
    AND create_request_hash ~ '^[0-9a-f]{64}$'
    AND create_request_hash <> repeat('0',64), false)),
  CONSTRAINT media_sessions_media CHECK (COALESCE(
    media_kind IN ('audio','video','audio_video')
    AND signaling IN ('sip_1pcc','sip_3pcc','webrtc') AND transport = 'rtp_rtcp'
    AND security_profile IN ('srtp_sdes','dtls_srtp')
    AND (signaling <> 'webrtc' OR security_profile = 'dtls_srtp')
    AND ((media_kind='audio' AND audio_codec IN ('pcmu','pcma','opus','g722') AND video_codec IS NULL)
      OR (media_kind='video' AND audio_codec IS NULL AND video_codec IN ('h264','vp8','vp9','av1'))
      OR (media_kind='audio_video' AND audio_codec IN ('pcmu','pcma','opus','g722') AND video_codec IN ('h264','vp8','vp9','av1')))
    AND max_duration_seconds BETWEEN 1 AND 604800
    AND answer_timeout_seconds BETWEEN 1 AND 600
    AND answer_timeout_seconds <= max_duration_seconds, false)),
  CONSTRAINT media_sessions_state CHECK (COALESCE(
    state IN ('pending','establishing','active','rejected','failed','unknown')
    AND ((state IN ('pending','establishing','active') AND canonical_error IS NULL AND reconciliation_required=false)
      OR (state IN ('rejected','failed') AND canonical_error IS NOT NULL AND canonical_error IN ('invalid_request','idempotency_conflict','integration_timeout','rate_limited','integration_temporarily_unavailable','integration_permanently_rejected','malformed_integration_response','integration_outcome_unknown','deployment_epoch_rejected','replay_detected','media_session_not_found','media_codec_mismatch','insecure_media_transport','unsafe_media_endpoint','media_session_outcome_unknown','media_pii_forbidden','media_state_conflict','dmd_profile_rejected','dmd_profile_authorization_unavailable') AND reconciliation_required=false)
      OR (state='unknown' AND canonical_error IS NOT NULL AND canonical_error IN ('invalid_request','idempotency_conflict','integration_timeout','rate_limited','integration_temporarily_unavailable','integration_permanently_rejected','malformed_integration_response','integration_outcome_unknown','deployment_epoch_rejected','replay_detected','media_session_not_found','media_codec_mismatch','insecure_media_transport','unsafe_media_endpoint','media_session_outcome_unknown','media_pii_forbidden','media_state_conflict','dmd_profile_rejected','dmd_profile_authorization_unavailable') AND reconciliation_required=true)), false)),
  CONSTRAINT media_sessions_time CHECK (COALESCE(
    pg_catalog.isfinite(created_at) AND pg_catalog.isfinite(updated_at) AND updated_at >= created_at, false))
);

CREATE TABLE media.session_attempts (
  deployment_id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  session_id uuid NOT NULL,
  source_action_id uuid NOT NULL,
  attempt_number integer NOT NULL,
  attempt_kind text NOT NULL,
  site_id text NOT NULL,
  deployment_epoch bigint NOT NULL,
  provider_id text NOT NULL,
  profile_id text NOT NULL,
  idempotency_key text NOT NULL,
  request_hash text NOT NULL,
  state text NOT NULL,
  outcome text,
  canonical_error text,
  reconciliation_required boolean NOT NULL,
  result_event_id uuid,
  result_hash bytea,
  claimed_at timestamptz,
  completed_at timestamptz,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (deployment_id, id),
  UNIQUE (deployment_id, tenant_id, id),
  UNIQUE (deployment_id, tenant_id, source_action_id),
  UNIQUE (deployment_id, tenant_id, session_id, attempt_number),
  UNIQUE (deployment_id, tenant_id, provider_id, profile_id, idempotency_key),
  CONSTRAINT media_attempt_session_fk FOREIGN KEY (deployment_id, tenant_id, session_id, source_action_id)
    REFERENCES media.sessions (deployment_id, tenant_id, id, source_action_id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  CONSTRAINT media_attempt_action_identity_fk
    FOREIGN KEY (deployment_id, tenant_id, source_action_id, session_id, id)
    REFERENCES media.session_actions (deployment_id, tenant_id, id, session_id, attempt_id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  CONSTRAINT media_attempt_identity CHECK (COALESCE(
    attempt_number = 1 AND attempt_kind='create_session'
    AND site_id ~ '^[a-z][a-z0-9-]{2,62}$' AND deployment_epoch >= 1
    AND media.valid_opaque_token(provider_id) AND media.valid_opaque_token(profile_id)
    AND media.valid_uuid_token(idempotency_key)
    AND request_hash ~ '^[0-9a-f]{64}$' AND request_hash <> repeat('0',64), false)),
  CONSTRAINT media_attempt_state CHECK (COALESCE(
    state IN ('pending','executing','reconciliation','completed') AND
    ((state='pending' AND claimed_at IS NULL AND outcome IS NULL AND canonical_error IS NULL
      AND reconciliation_required=false AND result_event_id IS NULL AND result_hash IS NULL AND completed_at IS NULL)
    OR (state='executing' AND claimed_at IS NOT NULL AND outcome IS NULL AND canonical_error IS NULL
      AND reconciliation_required=false AND result_event_id IS NULL AND result_hash IS NULL AND completed_at IS NULL)
    OR (state='reconciliation' AND claimed_at IS NOT NULL AND outcome IS NULL
      AND canonical_error='media_session_outcome_unknown' AND reconciliation_required=true
      AND result_event_id IS NULL AND result_hash IS NULL AND completed_at IS NULL)
    OR (state='completed' AND claimed_at IS NOT NULL AND outcome IS NOT NULL
      AND outcome IN ('accepted','rejected','retryable_failure','unknown','quarantined')
      AND result_event_id IS NOT NULL AND result_hash IS NOT NULL AND media.valid_sha256(result_hash)
      AND completed_at IS NOT NULL
      AND ((outcome='accepted' AND canonical_error IS NULL AND reconciliation_required=false)
        OR (outcome IN ('rejected','retryable_failure') AND canonical_error IS NOT NULL AND canonical_error IN ('invalid_request','idempotency_conflict','integration_timeout','rate_limited','integration_temporarily_unavailable','integration_permanently_rejected','malformed_integration_response','integration_outcome_unknown','deployment_epoch_rejected','replay_detected','media_session_not_found','media_codec_mismatch','insecure_media_transport','unsafe_media_endpoint','media_session_outcome_unknown','media_pii_forbidden','media_state_conflict','dmd_profile_rejected','dmd_profile_authorization_unavailable') AND reconciliation_required=false)
        OR (outcome='unknown' AND canonical_error IS NOT NULL AND canonical_error IN ('invalid_request','idempotency_conflict','integration_timeout','rate_limited','integration_temporarily_unavailable','integration_permanently_rejected','malformed_integration_response','integration_outcome_unknown','deployment_epoch_rejected','replay_detected','media_session_not_found','media_codec_mismatch','insecure_media_transport','unsafe_media_endpoint','media_session_outcome_unknown','media_pii_forbidden','media_state_conflict','dmd_profile_rejected','dmd_profile_authorization_unavailable') AND reconciliation_required=true)
        OR (outcome='quarantined' AND canonical_error='idempotency_conflict' AND reconciliation_required=true)))), false)),
  CONSTRAINT media_attempt_time CHECK (COALESCE(
    pg_catalog.isfinite(created_at) AND pg_catalog.isfinite(updated_at) AND updated_at >= created_at
    AND (claimed_at IS NULL OR (pg_catalog.isfinite(claimed_at) AND claimed_at >= created_at))
    AND (claimed_at IS NULL OR updated_at >= claimed_at)
    AND (completed_at IS NULL OR (pg_catalog.isfinite(completed_at) AND claimed_at IS NOT NULL
      AND completed_at >= claimed_at AND updated_at >= completed_at)), false))
);

CREATE INDEX media_sessions_intent_idx ON media.sessions (deployment_id,tenant_id,delivery_intent_id,id);
CREATE INDEX media_sessions_state_idx ON media.sessions (deployment_id,tenant_id,state,updated_at,id);
CREATE INDEX media_sessions_reconciliation_idx ON media.sessions (deployment_id,tenant_id,updated_at,id) WHERE reconciliation_required;
CREATE INDEX media_attempts_open_idx ON media.session_attempts (deployment_id,tenant_id,state,updated_at,id) WHERE state IN ('pending','executing','reconciliation');

ALTER TABLE media.sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.sessions FORCE ROW LEVEL SECURITY;
ALTER TABLE media.session_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.session_attempts FORCE ROW LEVEL SECURITY;
CREATE POLICY media_sessions_owner_context ON media.sessions FOR ALL TO owner_media
  USING (media.context_matches(deployment_id,tenant_id)) WITH CHECK (media.context_matches(deployment_id,tenant_id));
CREATE POLICY media_attempts_owner_context ON media.session_attempts FOR ALL TO owner_media
  USING (media.context_matches(deployment_id,tenant_id)) WITH CHECK (media.context_matches(deployment_id,tenant_id));

CREATE FUNCTION media.session_core_document_v1(v media.sessions) RETURNS jsonb
LANGUAGE sql STABLE STRICT SECURITY INVOKER SET search_path='' SET TimeZone='UTC' AS $f$
SELECT jsonb_build_object('schema_version',1,'deployment_id',v.deployment_id,'tenant_id',v.tenant_id,
 'session_id',v.id,'delivery_intent_id',v.delivery_intent_id,'source_action_id',v.source_action_id,
 'profile_snapshot_id',v.profile_snapshot_id,'provider_id',v.provider_id,'profile_id',v.profile_id,
 'origin_site_id',v.origin_site_id,'origin_deployment_epoch',v.origin_deployment_epoch,
 'media_kind',v.media_kind,'signaling',v.signaling,'transport',v.transport,'security_profile',v.security_profile,
 'audio_codec',to_jsonb(v.audio_codec),'video_codec',to_jsonb(v.video_codec),
 'codec_policy_snapshot_id',v.codec_policy_snapshot_id,'consent_policy_snapshot_id',v.consent_policy_snapshot_id,
 'route_policy_snapshot_id',v.route_policy_snapshot_id,'max_duration_seconds',v.max_duration_seconds,
 'answer_timeout_seconds',v.answer_timeout_seconds,'create_request_hash',v.create_request_hash,
 'state',v.state,'reconciliation_required',v.reconciliation_required,'canonical_error',to_jsonb(v.canonical_error),
 'created_at',v.created_at,'updated_at',v.updated_at)
$f$;

CREATE FUNCTION media.session_attempt_document_v1(v media.session_attempts) RETURNS jsonb
LANGUAGE sql STABLE STRICT SECURITY INVOKER SET search_path='' SET TimeZone='UTC' AS $f$
SELECT jsonb_build_object('schema_version',1,'deployment_id',v.deployment_id,'tenant_id',v.tenant_id,
 'attempt_id',v.id,'session_id',v.session_id,'source_action_id',v.source_action_id,
 'attempt_number',v.attempt_number,'attempt_kind',v.attempt_kind,'site_id',v.site_id,
 'deployment_epoch',v.deployment_epoch,'provider_id',v.provider_id,'profile_id',v.profile_id,
 'idempotency_key',v.idempotency_key,'request_hash',v.request_hash,'state',v.state,
 'outcome',to_jsonb(v.outcome),'canonical_error',to_jsonb(v.canonical_error),
 'reconciliation_required',v.reconciliation_required,'result_event_id',to_jsonb(v.result_event_id),
 'result_hash',CASE WHEN v.result_hash IS NULL THEN 'null'::jsonb ELSE to_jsonb(encode(v.result_hash,'hex')) END,
 'claimed_at',to_jsonb(v.claimed_at),'completed_at',to_jsonb(v.completed_at),
 'created_at',v.created_at,'updated_at',v.updated_at)
$f$;

CREATE FUNCTION media.expected_session_core_document_v1(a media.session_actions) RETURNS jsonb
LANGUAGE sql STABLE STRICT SECURITY INVOKER SET search_path='' SET TimeZone='UTC' AS $f$
SELECT jsonb_build_object('schema_version',1,'deployment_id',a.deployment_id,'tenant_id',a.tenant_id,
 'session_id',a.session_id,'delivery_intent_id',a.parent_intent_id,'source_action_id',a.id,
 'profile_snapshot_id',(a.effect_binding->>'profile_snapshot_id')::uuid,
 'provider_id',a.action_document#>>'{request,provider_id}','profile_id',a.action_document#>>'{request,profile_id}',
 'origin_site_id',a.site_id,'origin_deployment_epoch',a.deployment_epoch,'media_kind',a.media_kind,
 'signaling',a.action_document#>>'{request,signaling}','transport',a.action_document#>>'{request,transport}',
 'security_profile',a.action_document#>>'{request,security}',
 'audio_codec',to_jsonb(nullif(a.action_document#>>'{request,audio_codec}','')),
 'video_codec',to_jsonb(nullif(a.action_document#>>'{request,video_codec}','')),
 'codec_policy_snapshot_id',(a.action_document#>>'{request,codec_policy_snapshot_id}')::uuid,
 'consent_policy_snapshot_id',(a.action_document#>>'{request,consent_policy_snapshot_id}')::uuid,
 'route_policy_snapshot_id',(a.action_document#>>'{request,route_policy_snapshot_id}')::uuid,
 'max_duration_seconds',(a.action_document#>>'{request,max_duration_seconds}')::integer,
 'answer_timeout_seconds',(a.action_document#>>'{request,answer_timeout_seconds}')::integer,
 'create_request_hash',a.action_request_hash,
 'state',CASE WHEN a.state IN ('pending','executing') THEN 'pending' WHEN a.state='reconciliation' THEN 'unknown' ELSE a.result_document->>'session_state' END,
 'reconciliation_required',CASE WHEN a.state='reconciliation' THEN true WHEN a.state='completed' THEN (a.result_document->>'reconciliation_required')::boolean ELSE false END,
 'canonical_error',CASE WHEN a.state='reconciliation' THEN to_jsonb('media_session_outcome_unknown'::text) WHEN a.state='completed' THEN a.result_document->'canonical_error' ELSE 'null'::jsonb END,
 'created_at',a.created_at,'updated_at',GREATEST(a.updated_at,COALESCE(a.claimed_at,a.updated_at),COALESCE(a.completed_at,a.updated_at)))
$f$;

CREATE FUNCTION media.expected_session_attempt_document_v1(a media.session_actions) RETURNS jsonb
LANGUAGE sql STABLE STRICT SECURITY INVOKER SET search_path='' SET TimeZone='UTC' AS $f$
SELECT jsonb_build_object('schema_version',1,'deployment_id',a.deployment_id,'tenant_id',a.tenant_id,
 'attempt_id',a.attempt_id,'session_id',a.session_id,'source_action_id',a.id,'attempt_number',1,
 'attempt_kind','create_session','site_id',a.site_id,'deployment_epoch',a.deployment_epoch,
 'provider_id',a.action_document#>>'{request,provider_id}','profile_id',a.action_document#>>'{request,profile_id}',
 'idempotency_key',a.id::text,'request_hash',a.action_request_hash,'state',a.state,
 'outcome',CASE WHEN a.state='completed' THEN a.result_document->'outcome' ELSE 'null'::jsonb END,
 'canonical_error',CASE WHEN a.state='reconciliation' THEN to_jsonb('media_session_outcome_unknown'::text) WHEN a.state='completed' THEN a.result_document->'canonical_error' ELSE 'null'::jsonb END,
 'reconciliation_required',CASE WHEN a.state='reconciliation' THEN true WHEN a.state='completed' THEN (a.result_document->>'reconciliation_required')::boolean ELSE false END,
 'result_event_id',CASE WHEN a.state='completed' THEN to_jsonb(a.result_event_id) ELSE 'null'::jsonb END,
 'result_hash',CASE WHEN a.state='completed' THEN to_jsonb(encode(a.result_hash,'hex')) ELSE 'null'::jsonb END,
 'claimed_at',to_jsonb(a.claimed_at),'completed_at',to_jsonb(a.completed_at),
 'created_at',a.created_at,'updated_at',GREATEST(a.updated_at,COALESCE(a.claimed_at,a.updated_at),COALESCE(a.completed_at,a.updated_at)))
$f$;

CREATE FUNCTION media.apply_session_action_projection_v1(old_action media.session_actions, new_action media.session_actions)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path='' AS $f$
DECLARE s media.sessions%ROWTYPE; t media.session_attempts%ROWTYPE; d jsonb; e jsonb;
BEGIN
  IF old_action.id IS NOT NULL THEN
    SELECT * INTO STRICT s FROM media.sessions WHERE deployment_id=old_action.deployment_id AND tenant_id=old_action.tenant_id AND id=old_action.session_id;
    SELECT * INTO STRICT t FROM media.session_attempts WHERE deployment_id=old_action.deployment_id AND tenant_id=old_action.tenant_id AND id=old_action.attempt_id;
    IF media.session_core_document_v1(s) IS DISTINCT FROM media.expected_session_core_document_v1(old_action)
       OR media.session_attempt_document_v1(t) IS DISTINCT FROM media.expected_session_attempt_document_v1(old_action) THEN
      RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='media session projection precondition conflict';
    END IF;
  END IF;
  d:=media.expected_session_core_document_v1(new_action); e:=media.expected_session_attempt_document_v1(new_action);
  PERFORM set_config('app.media_session_projection_writer','on',true);
  IF old_action.id IS NULL THEN
    INSERT INTO media.sessions VALUES (
      new_action.deployment_id,new_action.tenant_id,new_action.session_id,new_action.parent_intent_id,new_action.id,
      (new_action.effect_binding->>'profile_snapshot_id')::uuid,new_action.action_document#>>'{request,provider_id}',new_action.action_document#>>'{request,profile_id}',
      new_action.site_id,new_action.deployment_epoch,new_action.media_kind,new_action.action_document#>>'{request,signaling}',new_action.action_document#>>'{request,transport}',new_action.action_document#>>'{request,security}',
      nullif(new_action.action_document#>>'{request,audio_codec}',''),nullif(new_action.action_document#>>'{request,video_codec}',''),
      (new_action.action_document#>>'{request,codec_policy_snapshot_id}')::uuid,(new_action.action_document#>>'{request,consent_policy_snapshot_id}')::uuid,(new_action.action_document#>>'{request,route_policy_snapshot_id}')::uuid,
      (new_action.action_document#>>'{request,max_duration_seconds}')::integer,(new_action.action_document#>>'{request,answer_timeout_seconds}')::integer,new_action.action_request_hash,
      d->>'state',(d->>'reconciliation_required')::boolean,d->>'canonical_error',new_action.created_at,(d->>'updated_at')::timestamptz);
    INSERT INTO media.session_attempts VALUES (
      new_action.deployment_id,new_action.tenant_id,new_action.attempt_id,new_action.session_id,new_action.id,1,'create_session',new_action.site_id,new_action.deployment_epoch,
      new_action.action_document#>>'{request,provider_id}',new_action.action_document#>>'{request,profile_id}',new_action.id::text,new_action.action_request_hash,e->>'state',e->>'outcome',e->>'canonical_error',
      (e->>'reconciliation_required')::boolean,(e->>'result_event_id')::uuid,CASE WHEN e->>'result_hash' IS NULL THEN NULL ELSE decode(e->>'result_hash','hex') END,
      new_action.claimed_at,new_action.completed_at,new_action.created_at,(e->>'updated_at')::timestamptz);
  ELSE
    UPDATE media.sessions SET state=d->>'state',reconciliation_required=(d->>'reconciliation_required')::boolean,
      canonical_error=d->>'canonical_error',updated_at=(d->>'updated_at')::timestamptz
      WHERE deployment_id=new_action.deployment_id AND tenant_id=new_action.tenant_id AND id=new_action.session_id;
    UPDATE media.session_attempts SET state=e->>'state',outcome=e->>'outcome',canonical_error=e->>'canonical_error',
      reconciliation_required=(e->>'reconciliation_required')::boolean,result_event_id=(e->>'result_event_id')::uuid,
      result_hash=CASE WHEN e->>'result_hash' IS NULL THEN NULL ELSE decode(e->>'result_hash','hex') END,
      claimed_at=new_action.claimed_at,completed_at=new_action.completed_at,updated_at=(e->>'updated_at')::timestamptz
      WHERE deployment_id=new_action.deployment_id AND tenant_id=new_action.tenant_id AND id=new_action.attempt_id;
  END IF;
  PERFORM set_config('app.media_session_projection_writer','',true);
  SELECT * INTO STRICT s FROM media.sessions WHERE deployment_id=new_action.deployment_id AND tenant_id=new_action.tenant_id AND id=new_action.session_id;
  SELECT * INTO STRICT t FROM media.session_attempts WHERE deployment_id=new_action.deployment_id AND tenant_id=new_action.tenant_id AND id=new_action.attempt_id;
  IF media.session_core_document_v1(s) IS DISTINCT FROM d OR media.session_attempt_document_v1(t) IS DISTINCT FROM e THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='media session projection postcondition conflict';
  END IF;
END
$f$;

CREATE FUNCTION media.project_session_action_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path='' AS $f$
BEGIN
  PERFORM media.apply_session_action_projection_v1(CASE WHEN TG_OP='UPDATE' THEN OLD ELSE NULL END,NEW);
  RETURN NULL;
END
$f$;

CREATE FUNCTION media.guard_session_projection_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path='' AS $f$
BEGIN
 IF current_setting('app.media_session_projection_writer',true) IS DISTINCT FROM 'on' THEN
   RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='media session projections are trigger-only';
 END IF;
 RETURN NEW;
END
$f$;
CREATE FUNCTION media.reject_session_projection_delete_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path='' AS $f$
BEGIN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='media session projections are permanent'; END
$f$;
CREATE TRIGGER media_sessions_guard BEFORE INSERT OR UPDATE ON media.sessions FOR EACH ROW EXECUTE FUNCTION media.guard_session_projection_v1();
CREATE TRIGGER media_attempts_guard BEFORE INSERT OR UPDATE ON media.session_attempts FOR EACH ROW EXECUTE FUNCTION media.guard_session_projection_v1();
CREATE TRIGGER media_sessions_no_delete BEFORE DELETE ON media.sessions FOR EACH ROW EXECUTE FUNCTION media.reject_session_projection_delete_v1();
CREATE TRIGGER media_attempts_no_delete BEFORE DELETE ON media.session_attempts FOR EACH ROW EXECUTE FUNCTION media.reject_session_projection_delete_v1();
CREATE TRIGGER media_action_project AFTER INSERT OR UPDATE ON media.session_actions FOR EACH ROW EXECUTE FUNCTION media.project_session_action_v1();

RESET ROLE;
REVOKE REFERENCES ON TABLE platform.tenants FROM owner_media;
REVOKE USAGE ON SCHEMA platform FROM owner_media;

-- The migration role deliberately performs this cross-tenant scan. owner_media is
-- FORCE-RLS constrained and cannot perform a context-free backfill.
DO $backfill$
DECLARE a media.session_actions%ROWTYPE; expected bigint; actual bigint;
BEGIN
 SELECT count(*) INTO expected FROM media.session_actions;
 FOR a IN SELECT * FROM media.session_actions ORDER BY deployment_id,tenant_id,id LOOP
   PERFORM media.apply_session_action_projection_v1(NULL,a);
 END LOOP;
 SELECT count(*) INTO actual FROM media.sessions;
 IF actual <> expected OR (SELECT count(*) FROM media.session_attempts) <> expected THEN
   RAISE EXCEPTION 'media session projection backfill count mismatch: expected %, got %',expected,actual;
 END IF;
 FOR a IN SELECT * FROM media.session_actions ORDER BY deployment_id,tenant_id,id LOOP
  IF (SELECT media.session_core_document_v1(s) FROM media.sessions s WHERE s.deployment_id=a.deployment_id AND s.tenant_id=a.tenant_id AND s.id=a.session_id) IS DISTINCT FROM media.expected_session_core_document_v1(a)
  OR (SELECT media.session_attempt_document_v1(t) FROM media.session_attempts t WHERE t.deployment_id=a.deployment_id AND t.tenant_id=a.tenant_id AND t.id=a.attempt_id) IS DISTINCT FROM media.expected_session_attempt_document_v1(a) THEN
   RAISE EXCEPTION 'media session projection backfill document mismatch for action %',a.id;
  END IF;
 END LOOP;
END
$backfill$;

SET LOCAL ROLE owner_media;

CREATE FUNCTION media.verify_session_action_projection_v1(a media.session_actions) RETURNS void
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path='' AS $f$
DECLARE s media.sessions%ROWTYPE; t media.session_attempts%ROWTYPE;
BEGIN
 SELECT * INTO STRICT s FROM media.sessions WHERE deployment_id=a.deployment_id AND tenant_id=a.tenant_id AND id=a.session_id;
 SELECT * INTO STRICT t FROM media.session_attempts WHERE deployment_id=a.deployment_id AND tenant_id=a.tenant_id AND id=a.attempt_id;
 IF media.session_core_document_v1(s) IS DISTINCT FROM media.expected_session_core_document_v1(a)
 OR media.session_attempt_document_v1(t) IS DISTINCT FROM media.expected_session_attempt_document_v1(a) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='media session projection verification conflict';
 END IF;
END
$f$;

CREATE FUNCTION media.claim_session_action_v2(p_tenant_id uuid,p_site_id text,p_deployment_epoch bigint,p_action_id uuid,p_action_event_id uuid,p_claim_hash bytea,p_quarantine_id uuid,p_reconciliation_id uuid,p_claimed_at timestamptz)
RETURNS TABLE(decision text,claim_hash bytea,work_document jsonb,result_document jsonb,completed_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path='' AS $f$
DECLARE r record; a media.session_actions%ROWTYPE;
BEGIN
 SELECT * INTO STRICT r FROM media.claim_session_action_v1(p_tenant_id,p_site_id,p_deployment_epoch,p_action_id,p_action_event_id,p_claim_hash,p_quarantine_id,p_reconciliation_id,p_claimed_at);
 IF r.decision NOT IN ('claimed','in_flight_unknown','completed_replay','different_hash_quarantined') THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='invalid media session claim decision'; END IF;
 SELECT * INTO STRICT a FROM media.session_actions WHERE deployment_id=private.current_deployment_id() AND tenant_id=p_tenant_id AND id=p_action_id;
 PERFORM media.verify_session_action_projection_v1(a);
 RETURN QUERY SELECT r.decision,r.claim_hash,r.work_document,r.result_document,r.completed_at;
END
$f$;

CREATE FUNCTION media.complete_session_action_v2(p_tenant_id uuid,p_action_id uuid,p_action_event_id uuid,p_result_event_id uuid,p_claim_hash bytea,p_result_hash bytea,p_result_document jsonb,p_completed_at timestamptz,p_quarantine_id uuid,p_reconciliation_id uuid)
RETURNS TABLE(decision text,result_document jsonb,completed_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path='' AS $f$
DECLARE r record; a media.session_actions%ROWTYPE;
BEGIN
 SELECT * INTO STRICT r FROM media.complete_session_action_v1(p_tenant_id,p_action_id,p_action_event_id,p_result_event_id,p_claim_hash,p_result_hash,p_result_document,p_completed_at,p_quarantine_id,p_reconciliation_id);
 IF r.decision NOT IN ('applied','replay','different_hash_quarantined') THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='invalid media session completion decision'; END IF;
 SELECT * INTO STRICT a FROM media.session_actions WHERE deployment_id=private.current_deployment_id() AND tenant_id=p_tenant_id AND id=p_action_id;
 PERFORM media.verify_session_action_projection_v1(a);
 RETURN QUERY SELECT r.decision,r.result_document,r.completed_at;
END
$f$;

CREATE FUNCTION media.lookup_media_session_core_v1(p_tenant_id uuid,p_session_id uuid)
RETURNS TABLE(session_document jsonb,attempt_document jsonb)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path='' AS $f$
DECLARE s media.sessions%ROWTYPE; t media.session_attempts%ROWTYPE; a media.session_actions%ROWTYPE;
BEGIN
 IF private.current_deployment_id() IS NULL OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
 OR private.current_actor_id() IS NULL OR private.current_request_id() IS NULL
 OR p_tenant_id IS NULL OR p_session_id IS NULL
 OR NOT pg_has_role(session_user,'svc_media_gateway','USAGE') THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='invalid media session lookup context';
 END IF;
 SELECT * INTO s FROM media.sessions WHERE deployment_id=private.current_deployment_id() AND tenant_id=p_tenant_id AND id=p_session_id;
 IF NOT FOUND THEN RETURN; END IF;
 SELECT * INTO STRICT t FROM media.session_attempts WHERE deployment_id=s.deployment_id AND tenant_id=s.tenant_id AND session_id=s.id AND attempt_number=1;
 IF t.source_action_id IS DISTINCT FROM s.source_action_id THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='media session lookup integrity conflict'; END IF;
 SELECT * INTO STRICT a FROM media.session_actions WHERE deployment_id=s.deployment_id AND tenant_id=s.tenant_id AND id=s.source_action_id;
 PERFORM media.verify_session_action_projection_v1(a);
 RETURN QUERY SELECT media.session_core_document_v1(s),media.session_attempt_document_v1(t);
END
$f$;

RESET ROLE;

REVOKE ALL ON media.sessions,media.session_attempts FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,svc_archive,svc_audit_writer,svc_media_gateway;
REVOKE ALL ON FUNCTION media.session_core_document_v1(media.sessions),media.session_attempt_document_v1(media.session_attempts),media.expected_session_core_document_v1(media.session_actions),media.expected_session_attempt_document_v1(media.session_actions),media.apply_session_action_projection_v1(media.session_actions,media.session_actions),media.project_session_action_v1(),media.guard_session_projection_v1(),media.reject_session_projection_delete_v1(),media.verify_session_action_projection_v1(media.session_actions) FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,svc_archive,svc_audit_writer,svc_media_gateway;
REVOKE ALL ON FUNCTION media.claim_session_action_v2(uuid,text,bigint,uuid,uuid,bytea,uuid,uuid,timestamptz),media.complete_session_action_v2(uuid,uuid,uuid,uuid,bytea,bytea,jsonb,timestamptz,uuid,uuid),media.lookup_media_session_core_v1(uuid,uuid) FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,svc_archive,svc_audit_writer,svc_media_gateway;
GRANT USAGE ON SCHEMA media TO svc_media_gateway;
GRANT EXECUTE ON FUNCTION media.claim_session_action_v2(uuid,text,bigint,uuid,uuid,bytea,uuid,uuid,timestamptz),media.complete_session_action_v2(uuid,uuid,uuid,uuid,bytea,bytea,jsonb,timestamptz,uuid,uuid),media.lookup_media_session_core_v1(uuid,uuid) TO svc_media_gateway;

COMMENT ON TABLE media.sessions IS 'RPC-only canonical create-session projection; no endpoint, vendor call ID, SDP, RTP payload, CDR, or billing data.';
COMMENT ON TABLE media.session_attempts IS 'RPC-only canonical create-attempt projection written solely from media.session_actions.';
COMMENT ON FUNCTION media.lookup_media_session_core_v1(uuid,uuid) IS 'Strict tenant/deployment-scoped canonical session and attempt documents; missing returns zero rows.';

DO $post$
DECLARE n text;
BEGIN
 FOREACH n IN ARRAY ARRAY['sessions','session_attempts'] LOOP
  IF NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace x ON x.oid=c.relnamespace WHERE x.nspname='media' AND c.relname=n AND c.relrowsecurity AND c.relforcerowsecurity) THEN RAISE EXCEPTION 'media.% is not FORCE RLS',n; END IF;
  IF pg_catalog.has_table_privilege('svc_media_gateway','media.'||n,'SELECT')
   OR pg_catalog.has_table_privilege('svc_media_gateway','media.'||n,'INSERT')
   OR pg_catalog.has_table_privilege('svc_media_gateway','media.'||n,'UPDATE')
   OR pg_catalog.has_table_privilege('svc_media_gateway','media.'||n,'DELETE') THEN RAISE EXCEPTION 'direct projection privilege leaked'; END IF;
 END LOOP;
END
$post$;

COMMIT;
