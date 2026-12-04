\set ON_ERROR_STOP on

-- Trusted local/CI-only source authority for the 072B protected-object matrix.
-- Session action acceptance/claim/completion and the lifecycle event use their
-- production RPCs. The one direct XMS effect/binding insertion below models
-- the unavailable external Dialogic create response; it is not vendor proof.
BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
SET LOCAL TimeZone = 'UTC';

SELECT set_config('app.av_deployment_id', :'deployment_id', true),
       set_config('app.av_tenant_id', :'tenant_id', true),
       set_config('app.av_media_gateway_actor_id', :'media_gateway_actor_id', true),
       set_config('app.av_site_id', :'site_id', true),
       set_config('app.av_deployment_epoch', :'deployment_epoch', true),
       set_config('app.av_source_session_action_id', :'av_source_session_action_id', true),
       set_config('app.av_session_id', :'av_session_id', true)
\g /dev/null

DO $preflight$
BEGIN
  IF current_setting('app.av_deployment_id')::uuid IS DISTINCT FROM
       '30000000-0000-4000-8000-000000000001'::uuid
     OR current_setting('app.av_tenant_id')::uuid IS DISTINCT FROM
       '40000000-0000-4000-8000-00000000000a'::uuid
     OR current_setting('app.av_media_gateway_actor_id')::uuid IS DISTINCT FROM
       '95000000-0000-4000-8000-00000000000a'::uuid
     OR current_setting('app.av_site_id') IS DISTINCT FROM 'site-primary'
     OR current_setting('app.av_deployment_epoch')::bigint IS DISTINCT FROM 7
     OR current_setting('app.av_source_session_action_id')::uuid=
          current_setting('app.av_session_id')::uuid
     OR current_setting('app.av_source_session_action_id')::uuid=
          'a6680000-0000-4000-8000-000000000012'::uuid
     OR current_setting('app.av_session_id')::uuid=
          'a6680000-0000-4000-8000-000000000013'::uuid
     OR pg_catalog.to_regprocedure(
          'media.accept_dmd_trigger_v1(uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,jsonb,jsonb,bytea,bytea,text,bytea,timestamp with time zone,uuid)'
        ) IS NULL
     OR pg_catalog.to_regprocedure(
          'media.claim_session_action_v2(uuid,text,bigint,uuid,uuid,bytea,uuid,uuid,timestamp with time zone)'
        ) IS NULL
     OR pg_catalog.to_regprocedure(
          'media.complete_session_action_v2(uuid,uuid,uuid,uuid,bytea,bytea,jsonb,timestamp with time zone,uuid,uuid)'
        ) IS NULL
     OR pg_catalog.to_regprocedure(
          'media.apply_xms_event_v1(uuid,text,bigint,text,text,uuid,text,text,text,bigint,jsonb,bigint,jsonb,jsonb,bigint)'
        ) IS NULL THEN
    RAISE EXCEPTION 'audio-video authority fixture preflight failed';
  END IF;

  IF EXISTS (
       SELECT 1 FROM media.session_actions
        WHERE deployment_id=current_setting('app.av_deployment_id')::uuid
          AND tenant_id=current_setting('app.av_tenant_id')::uuid
          AND (id=current_setting('app.av_source_session_action_id')::uuid
            OR session_id=current_setting('app.av_session_id')::uuid)
     )
     OR EXISTS (
       SELECT 1 FROM media.sessions
        WHERE deployment_id=current_setting('app.av_deployment_id')::uuid
          AND tenant_id=current_setting('app.av_tenant_id')::uuid
          AND (id=current_setting('app.av_session_id')::uuid
            OR source_action_id=
                 current_setting('app.av_source_session_action_id')::uuid)
     )
     OR EXISTS (
       SELECT 1 FROM media.xms_session_bindings
        WHERE deployment_id=current_setting('app.av_deployment_id')::uuid
          AND tenant_id=current_setting('app.av_tenant_id')::uuid
          AND session_id=current_setting('app.av_session_id')::uuid
     )
     OR EXISTS (
       SELECT 1 FROM media.session_lifecycle
        WHERE deployment_id=current_setting('app.av_deployment_id')::uuid
          AND tenant_id=current_setting('app.av_tenant_id')::uuid
          AND session_id=current_setting('app.av_session_id')::uuid
     ) THEN
    RAISE EXCEPTION 'audio-video authority fixture target state is not empty';
  END IF;
END
$preflight$;

WITH labels(label) AS (
  VALUES ('receipt'),('parent_intent'),('attempt'),('action_event'),
         ('result_event'),('accept_quarantine'),('claim_quarantine'),
         ('claim_reconciliation'),('completion_quarantine'),
         ('completion_reconciliation'),('accept_context'),('claim_context'),
         ('completion_context'),('xms_context'),('recipient'),
         ('consent_policy'),('codec_policy'),('route_policy'),
         ('authentication_evidence'),('evidence'),('profile_snapshot')
), digests AS (
  SELECT label,pg_catalog.encode(extensions.digest(pg_catalog.convert_to(
           'media-object-gateway-072b-av:'||label||':'||
             current_setting('app.av_source_session_action_id'),
           'UTF8'
         ),'sha256'),'hex') AS value
    FROM labels
)
SELECT set_config(
         'app.av_'||label||'_id',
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

SELECT set_config(
         'app.av_accepted_at',
         pg_catalog.date_trunc('microseconds',pg_catalog.clock_timestamp())::text,
         true
       ),
       set_config(
         'app.av_trigger_occurred_at',
         pg_catalog.to_char(
           pg_catalog.date_trunc('microseconds',pg_catalog.clock_timestamp())-
             interval '1 minute',
           'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
         ),
         true
       )
\g /dev/null

DO $identity_preflight$
DECLARE
  identity_count bigint;
BEGIN
  SELECT pg_catalog.count(DISTINCT candidate) INTO STRICT identity_count
    FROM pg_catalog.unnest(ARRAY[
      current_setting('app.av_source_session_action_id')::uuid,
      current_setting('app.av_session_id')::uuid,
      current_setting('app.av_receipt_id')::uuid,
      current_setting('app.av_parent_intent_id')::uuid,
      current_setting('app.av_attempt_id')::uuid,
      current_setting('app.av_action_event_id')::uuid,
      current_setting('app.av_result_event_id')::uuid,
      current_setting('app.av_accept_quarantine_id')::uuid,
      current_setting('app.av_claim_quarantine_id')::uuid,
      current_setting('app.av_claim_reconciliation_id')::uuid,
      current_setting('app.av_completion_quarantine_id')::uuid,
      current_setting('app.av_completion_reconciliation_id')::uuid,
      current_setting('app.av_accept_context_id')::uuid,
      current_setting('app.av_claim_context_id')::uuid,
      current_setting('app.av_completion_context_id')::uuid,
      current_setting('app.av_xms_context_id')::uuid,
      current_setting('app.av_recipient_id')::uuid,
      current_setting('app.av_consent_policy_id')::uuid,
      current_setting('app.av_codec_policy_id')::uuid,
      current_setting('app.av_route_policy_id')::uuid,
      current_setting('app.av_authentication_evidence_id')::uuid,
      current_setting('app.av_evidence_id')::uuid,
      current_setting('app.av_profile_snapshot_id')::uuid
    ]) AS ids(candidate);
  IF identity_count<>23 THEN
    RAISE EXCEPTION 'audio-video authority fixture UUIDs are not distinct';
  END IF;
END
$identity_preflight$;

SELECT set_config('app.deployment_id',current_setting('app.av_deployment_id'),true),
       set_config('app.tenant_id',current_setting('app.av_tenant_id'),true),
       set_config('app.actor_id',current_setting('app.av_media_gateway_actor_id'),true),
       set_config('app.request_id',current_setting('app.av_accept_context_id'),true)
\g /dev/null

SET LOCAL ROLE svc_media_gateway;
DO $accept_claim_complete$
DECLARE
  accept_decision text;
  claim_decision text;
  completion_decision text;
  claim_work jsonb;
  claim_result jsonb;
  completion_result jsonb;
  claim_completed_at timestamptz;
  completion_at timestamptz;
BEGIN
  SELECT result.decision INTO STRICT accept_decision
    FROM media.accept_dmd_trigger_v1(
      current_setting('app.av_tenant_id')::uuid,
      current_setting('app.av_site_id'),
      current_setting('app.av_deployment_epoch')::bigint,
      current_setting('app.av_receipt_id')::uuid,
      current_setting('app.av_parent_intent_id')::uuid,
      current_setting('app.av_source_session_action_id')::uuid,
      current_setting('app.av_session_id')::uuid,
      current_setting('app.av_attempt_id')::uuid,
      current_setting('app.av_action_event_id')::uuid,
      current_setting('app.av_result_event_id')::uuid,
      pg_catalog.jsonb_build_object(
        'trigger_id','tok_object_gateway_av_072b',
        'idempotency_key','idem_object_gateway_av_072b',
        'correlation_id','correlation_object_gateway_av_072b',
        'decision_id','decision-object-gateway-av-072b',
        'customer_profile_id','customer-profile',
        'trigger_contract_id','dmd-trigger-v1',
        'result_contract_id','dmd-result-v1',
        'media_kind','audio_video','delivery_mode','live_session',
        'recipient_ref',current_setting('app.av_recipient_id'),
        'asset_ref','',
        'consent_policy_snapshot_id',current_setting('app.av_consent_policy_id'),
        'codec_policy_snapshot_id',current_setting('app.av_codec_policy_id'),
        'route_policy_snapshot_id',current_setting('app.av_route_policy_id'),
        'authentication_evidence_id',
          current_setting('app.av_authentication_evidence_id'),
        'evidence_id',current_setting('app.av_evidence_id'),
        'occurred_at',current_setting('app.av_trigger_occurred_at'),
        'profile_snapshot_id',current_setting('app.av_profile_snapshot_id'),
        'live_acceptance_id','live-acceptance-object-gateway-av-072b'
      ),
      pg_catalog.jsonb_build_object(
        'action_kind','create_session','delivery_mode','live_session',
        'media_kind','audio_video','result_contract_id','dmd-result-v1',
        'effect_binding',pg_catalog.jsonb_build_object(
          'decision_id','decision-object-gateway-av-072b',
          'profile_snapshot_id',current_setting('app.av_profile_snapshot_id'),
          'customer_profile_id','customer-profile',
          'trigger_contract_id','dmd-trigger-v1',
          'result_contract_id','dmd-result-v1',
          'live_acceptance_id','live-acceptance-object-gateway-av-072b'
        ),
        'authentication_evidence_id',
          current_setting('app.av_authentication_evidence_id'),
        'evidence_id',current_setting('app.av_evidence_id'),
        'request',pg_catalog.jsonb_build_object(
          'provider_id','dialogic_xms',
          'profile_id','dialogic_xms_2_public_call_resource',
          'codec_policy_snapshot_id',current_setting('app.av_codec_policy_id'),
          'consent_policy_snapshot_id',current_setting('app.av_consent_policy_id'),
          'route_policy_snapshot_id',current_setting('app.av_route_policy_id'),
          'max_duration_seconds',300,'answer_timeout_seconds',30,
          'media_kind','audio_video','signaling','sip_1pcc',
          'transport','rtp_rtcp','security','srtp_sdes',
          'audio_codec','opus','video_codec','h264',
          'origin_endpoint_token','originTokenObjectGatewayAV072B',
          'destination_endpoint_token','destinationTokenObjectGatewayAV072B'
        )
      ),
      pg_catalog.decode(repeat('71',32),'hex'),
      pg_catalog.decode(repeat('72',32),'hex'),
      repeat('73',32),
      pg_catalog.decode(repeat('74',32),'hex'),
      current_setting('app.av_accepted_at')::timestamptz,
      current_setting('app.av_accept_quarantine_id')::uuid
    ) AS result;
  IF accept_decision<>'new' THEN
    RAISE EXCEPTION 'audio-video authority action acceptance failed';
  END IF;

  PERFORM set_config(
    'app.request_id',current_setting('app.av_claim_context_id'),true
  );
  SELECT result.decision,result.work_document,result.result_document,
         result.completed_at
    INTO STRICT claim_decision,claim_work,claim_result,claim_completed_at
    FROM media.claim_session_action_v2(
      current_setting('app.av_tenant_id')::uuid,
      current_setting('app.av_site_id'),
      current_setting('app.av_deployment_epoch')::bigint,
      current_setting('app.av_source_session_action_id')::uuid,
      current_setting('app.av_action_event_id')::uuid,
      pg_catalog.decode(repeat('74',32),'hex'),
      current_setting('app.av_claim_quarantine_id')::uuid,
      current_setting('app.av_claim_reconciliation_id')::uuid,
      current_setting('app.av_accepted_at')::timestamptz
    ) AS result;
  IF claim_decision<>'claimed' OR claim_work IS NULL
     OR claim_result IS NOT NULL OR claim_completed_at IS NOT NULL THEN
    RAISE EXCEPTION 'audio-video authority action claim failed';
  END IF;

  completion_at:=pg_catalog.date_trunc(
    'microseconds',pg_catalog.clock_timestamp()
  );
  PERFORM set_config(
    'app.request_id',current_setting('app.av_completion_context_id'),true
  );
  SELECT result.decision,result.result_document
    INTO STRICT completion_decision,completion_result
    FROM media.complete_session_action_v2(
      current_setting('app.av_tenant_id')::uuid,
      current_setting('app.av_source_session_action_id')::uuid,
      current_setting('app.av_action_event_id')::uuid,
      current_setting('app.av_result_event_id')::uuid,
      pg_catalog.decode(repeat('74',32),'hex'),
      pg_catalog.decode(repeat('75',32),'hex'),
      pg_catalog.jsonb_build_object(
        'outcome','accepted','session_state','active',
        'canonical_error',NULL,'reconciliation_required',false
      ),
      completion_at,
      current_setting('app.av_completion_quarantine_id')::uuid,
      current_setting('app.av_completion_reconciliation_id')::uuid
    ) AS result;
  IF completion_decision<>'applied'
     OR completion_result->>'outcome' IS DISTINCT FROM 'accepted' THEN
    RAISE EXCEPTION 'audio-video authority action completion failed';
  END IF;
END
$accept_claim_complete$;
RESET ROLE;

-- Trusted local/CI synthetic vendor-source boundary. These two rows stand in
-- only for the unavailable external Dialogic create reservation/binding.
-- No playback object, grant, access or protected-fetch table is written here.
SELECT set_config('app.request_id',current_setting('app.av_xms_context_id'),true)
\g /dev/null
SET LOCAL ROLE owner_media;
DO $seed_initial_xms_binding$
DECLARE
  created_at text;
  request_document jsonb;
  created_binding jsonb;
BEGIN
  created_at:=pg_catalog.to_char(
    pg_catalog.date_trunc('microseconds',pg_catalog.clock_timestamp())-
      interval '2 seconds',
    'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
  );
  PERFORM set_config('app.av_xms_created_at',created_at,true);
  request_document:=pg_catalog.jsonb_build_object(
    'schema_version',1,'tenant_id',current_setting('app.av_tenant_id'),
    'aggregate_id',current_setting('app.av_session_id'),
    'idempotency_key',current_setting('app.av_source_session_action_id'),
    'request_hash',repeat('76',32),
    'deployment_id',current_setting('app.av_deployment_id'),
    'deployment_epoch',current_setting('app.av_deployment_epoch')::bigint,
    'site_id',current_setting('app.av_site_id'),
    'provider_id','dialogic_xms',
    'profile_id','dialogic_xms_2_public_call_resource',
    'session_id',current_setting('app.av_session_id'),
    'attempt_id',current_setting('app.av_attempt_id'),
    'codec_policy_snapshot_id',current_setting('app.av_codec_policy_id'),
    'consent_policy_snapshot_id',current_setting('app.av_consent_policy_id'),
    'route_policy_snapshot_id',current_setting('app.av_route_policy_id'),
    'max_duration_seconds',300,'answer_timeout_seconds',30,
    'media_kind','audio_video','signaling','sip_1pcc',
    'transport','rtp_rtcp','security','srtp_sdes',
    'audio_codec','opus','video_codec','h264',
    'origin_endpoint_token_sha256',pg_catalog.encode(extensions.digest(
      pg_catalog.convert_to('originTokenObjectGatewayAV072B','UTF8'),
      'sha256'),'hex'),
    'destination_endpoint_token_sha256',pg_catalog.encode(extensions.digest(
      pg_catalog.convert_to('destinationTokenObjectGatewayAV072B','UTF8'),
      'sha256'),'hex')
  );
  created_binding:=pg_catalog.jsonb_build_object(
    'schema_version',1,
    'profile_id','dialogic_xms_2_public_call_resource',
    'profile_evidence_sha256',repeat('77',32),
    'video_only_3pcc_profile_id','',
    'video_only_3pcc_evidence_sha256','',
    'production_create_safety_profile_id','safety-profile',
    'production_create_safety_evidence_sha256',repeat('78',32),
    'control_route_sha256',repeat('79',32),
    'app_id','safe-app','request_hash',repeat('76',32),
    'vendor_call_id','call-object-gateway-av-072b',
    'version',1,'last_confirmed_state','establishing',
    'session',pg_catalog.jsonb_build_object(
      'tenant_id',current_setting('app.av_tenant_id'),
      'deployment_id',current_setting('app.av_deployment_id'),
      'deployment_epoch',current_setting('app.av_deployment_epoch')::bigint,
      'site_id',current_setting('app.av_site_id'),
      'provider_id','dialogic_xms',
      'profile_id','dialogic_xms_2_public_call_resource',
      'attempt_id',current_setting('app.av_attempt_id'),
      'max_duration_seconds',300,
      'session_id',current_setting('app.av_session_id'),
      'state','establishing','media_kind','audio_video',
      'signaling','sip_1pcc','transport','rtp_rtcp','security','srtp_sdes',
      'audio_codec','opus','video_codec','h264',
      'node_token','node-object-gateway-av-072b','failover_count',0,
      'created_at',created_at,'updated_at',created_at,
      'ended_at','0001-01-01T00:00:00Z',
      'observed_duration_seconds',0,'termination_code','',
      'reconciliation_required',false
    )
  );

  INSERT INTO media.xms_effect_operations(
    deployment_id,tenant_id,site_id,deployment_epoch,provider_id,profile_id,
    operation,session_id,idempotency_key,request_hash,request_document,
    effect_binding_document,completion_document,claimed_at,completed_at
  ) VALUES (
    current_setting('app.av_deployment_id')::uuid,
    current_setting('app.av_tenant_id')::uuid,
    current_setting('app.av_site_id'),
    current_setting('app.av_deployment_epoch')::bigint,
    'dialogic_xms','dialogic_xms_2_public_call_resource','create',
    current_setting('app.av_session_id')::uuid,
    current_setting('app.av_source_session_action_id'),
    repeat('76',32),request_document,NULL,NULL,
    pg_catalog.clock_timestamp(),NULL
  );
  INSERT INTO media.xms_session_bindings(
    deployment_id,tenant_id,session_id,provider_id,profile_id,
    reservation_site_id,reservation_epoch,idempotency_key,request_hash,
    reservation_document,created_binding_document,binding_document,version,
    created_at_nanos,lifecycle_watermark_nanos,quality_watermark_nanos,
    reserved_at,updated_at
  ) VALUES (
    current_setting('app.av_deployment_id')::uuid,
    current_setting('app.av_tenant_id')::uuid,
    current_setting('app.av_session_id')::uuid,
    'dialogic_xms','dialogic_xms_2_public_call_resource',
    current_setting('app.av_site_id'),
    current_setting('app.av_deployment_epoch')::bigint,
    current_setting('app.av_source_session_action_id'),
    repeat('76',32),request_document,created_binding,created_binding,1,
    media.xms_timestamp_nanos(created_at),
    media.xms_timestamp_nanos(created_at),NULL,
    pg_catalog.clock_timestamp(),pg_catalog.clock_timestamp()
  );
END
$seed_initial_xms_binding$;
RESET ROLE;

-- The normalized established event follows the production XMS event RPC.
SELECT set_config('app.request_id',current_setting('app.av_xms_context_id'),true)
\g /dev/null
SET LOCAL ROLE svc_media_gateway;
DO $apply_established_event$
DECLARE
  source_binding jsonb;
  active_binding jsonb;
  event_document jsonb;
  result_document jsonb;
  occurred_at text;
  occurred_nanos bigint;
  stored_decision text;
BEGIN
  occurred_at:=pg_catalog.to_char(
    current_setting('app.av_xms_created_at')::timestamptz+interval '1 second',
    'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
  );
  occurred_nanos:=(
    EXTRACT(epoch FROM occurred_at::timestamptz)*
      1000000000::numeric
  )::bigint;
  SELECT binding_document INTO STRICT source_binding
    FROM media.lookup_xms_binding_v1(
      current_setting('app.av_tenant_id')::uuid,
      current_setting('app.av_site_id'),
      current_setting('app.av_deployment_epoch')::bigint,
      'dialogic_xms','dialogic_xms_2_public_call_resource',
      current_setting('app.av_session_id')::uuid
    );
  active_binding:=pg_catalog.jsonb_set(
    pg_catalog.jsonb_set(
      pg_catalog.jsonb_set(
        source_binding,'{version}','2'::jsonb
      ),'{last_confirmed_state}','"active"'::jsonb
    ),'{session,state}','"active"'::jsonb
  );
  active_binding:=pg_catalog.jsonb_set(
    active_binding,'{session,updated_at}',pg_catalog.to_jsonb(occurred_at)
  );
  event_document:=pg_catalog.jsonb_build_object(
    'schema_version',1,'tenant_id',current_setting('app.av_tenant_id'),
    'aggregate_id',current_setting('app.av_session_id'),
    'idempotency_key','event-object-gateway-av-established-072b',
    'request_hash',repeat('80',32),
    'deployment_id',current_setting('app.av_deployment_id'),
    'deployment_epoch',current_setting('app.av_deployment_epoch')::bigint,
    'site_id',current_setting('app.av_site_id'),
    'provider_id','dialogic_xms',
    'profile_id','dialogic_xms_2_public_call_resource',
    'event_id','event-object-gateway-av-established-072b',
    'session_id',current_setting('app.av_session_id'),
    'type','session_established','occurred_at',occurred_at,
    'duration_seconds',0,'termination_code','','node_token','',
    'packet_loss_basis_points',0,'jitter_milliseconds',0,
    'round_trip_milliseconds',0
  );
  result_document:=pg_catalog.jsonb_build_object(
    'schema_version',1,
    'event_id','event-object-gateway-av-established-072b',
    'duplicate',false,
    'session',pg_catalog.jsonb_build_object(
      'tenant_id',current_setting('app.av_tenant_id'),
      'session_id',current_setting('app.av_session_id'),
      'event_id','event-object-gateway-av-established-072b',
      'type','session_established','state','active',
      'occurred_at',occurred_at,
      'node_token','node-object-gateway-av-072b'
    ),
    'cdr',NULL,'quality',NULL
  );
  SELECT result.decision INTO STRICT stored_decision
    FROM media.apply_xms_event_v1(
      current_setting('app.av_tenant_id')::uuid,
      current_setting('app.av_site_id'),
      current_setting('app.av_deployment_epoch')::bigint,
      'dialogic_xms','dialogic_xms_2_public_call_resource',
      current_setting('app.av_session_id')::uuid,
      'event-object-gateway-av-established-072b',
      repeat('80',32),'session_established',occurred_nanos,
      event_document,1,active_binding,result_document,NULL::bigint
    ) AS result;
  IF stored_decision<>'applied' THEN
    RAISE EXCEPTION 'audio-video authority lifecycle event failed';
  END IF;
END
$apply_established_event$;
RESET ROLE;

DO $postcondition$
BEGIN
  IF NOT EXISTS (
       SELECT 1 FROM media.session_actions AS action
        WHERE action.deployment_id=current_setting('app.av_deployment_id')::uuid
          AND action.tenant_id=current_setting('app.av_tenant_id')::uuid
          AND action.id=current_setting('app.av_source_session_action_id')::uuid
          AND action.session_id=current_setting('app.av_session_id')::uuid
          AND action.state='completed'
          AND action.result_document->>'outcome'='accepted'
     )
     OR NOT EXISTS (
       SELECT 1 FROM media.sessions AS session_row
        WHERE session_row.deployment_id=current_setting('app.av_deployment_id')::uuid
          AND session_row.tenant_id=current_setting('app.av_tenant_id')::uuid
          AND session_row.id=current_setting('app.av_session_id')::uuid
          AND session_row.source_action_id=
                current_setting('app.av_source_session_action_id')::uuid
          AND session_row.media_kind='audio_video'
          AND session_row.state='active'
          AND NOT session_row.reconciliation_required
     )
     OR NOT EXISTS (
       SELECT 1 FROM media.session_lifecycle AS lifecycle
        WHERE lifecycle.deployment_id=current_setting('app.av_deployment_id')::uuid
          AND lifecycle.tenant_id=current_setting('app.av_tenant_id')::uuid
          AND lifecycle.session_id=current_setting('app.av_session_id')::uuid
          AND lifecycle.confirmed_state='active'
          AND lifecycle.site_id=current_setting('app.av_site_id')
          AND lifecycle.deployment_epoch=
                current_setting('app.av_deployment_epoch')::bigint
          AND lifecycle.last_source_event_id=
                'event-object-gateway-av-established-072b'
     )
     OR NOT EXISTS (
       SELECT 1 FROM media.xms_session_bindings AS binding
        WHERE binding.deployment_id=current_setting('app.av_deployment_id')::uuid
          AND binding.tenant_id=current_setting('app.av_tenant_id')::uuid
          AND binding.session_id=current_setting('app.av_session_id')::uuid
          AND binding.version=2
          AND binding.binding_document#>>'{session,media_kind}'='audio_video'
          AND binding.binding_document#>>'{session,state}'='active'
     )
     OR (SELECT pg_catalog.count(*) FROM media.xms_provider_events
          WHERE deployment_id=current_setting('app.av_deployment_id')::uuid
            AND tenant_id=current_setting('app.av_tenant_id')::uuid
            AND session_id=current_setting('app.av_session_id')::uuid
            AND event_id='event-object-gateway-av-established-072b')<>1 THEN
    RAISE EXCEPTION 'audio-video authority fixture postcondition failed';
  END IF;
END
$postcondition$;

COMMIT;
