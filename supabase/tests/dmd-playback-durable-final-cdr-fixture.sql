\set ON_ERROR_STOP on

-- Local/CI-only causal final-CDR handoff for the durable playback restart
-- matrix. The fixture supplies synthetic evidence but never claims that it is
-- authentic Dialogic vendor evidence or billable usage. Migration 075 alone
-- decides whether the locked production playback/lifecycle chain authorizes a
-- final CDR and its append-only causal proof.
BEGIN;
SET TRANSACTION ISOLATION LEVEL SERIALIZABLE;

SELECT set_config('app.deployment_id', :'deployment_id', true)
         AS deployment_context,
       set_config('app.tenant_id', :'tenant_id', true) AS tenant_context,
       set_config('app.actor_id', :'actor_id', true) AS actor_context,
       set_config('app.request_id', :'request_id', true) AS request_context
\gset

CREATE FUNCTION pg_temp.expect_sqlstate_message(
  statement text, expected_state text, expected_message text DEFAULT NULL
) RETURNS boolean LANGUAGE plpgsql AS $function$
DECLARE actual_state text; actual_message text;
BEGIN
  BEGIN
    EXECUTE statement;
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS
      actual_state=RETURNED_SQLSTATE,actual_message=MESSAGE_TEXT;
  END;
  RETURN actual_state=expected_state
    AND (expected_message IS NULL OR actual_message=expected_message);
END
$function$;

CREATE FUNCTION pg_temp.assert_true(assertion boolean, assertion_message text)
RETURNS void LANGUAGE plpgsql AS $function$
BEGIN
  IF assertion IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE=assertion_message;
  END IF;
END
$function$;

SELECT pg_temp.assert_true(
  :'runtime_login'='sms_local_media_gateway',
  'final CDR fixture runtime login is not exact'
) AS runtime_login_assertion
\gset

CREATE FUNCTION pg_temp.try_completed_playback_final_cdr(
  tenant_id uuid,operation_id uuid,cdr_event_id uuid,cdr_record_id uuid,
  evidence_document jsonb
) RETURNS TABLE(
  attempt_state text,error_state text,error_message text,decision text,
  authorization_document jsonb,record_document jsonb,
  collection_document jsonb
) LANGUAGE plpgsql VOLATILE AS $function$
DECLARE actual_state text; actual_message text;
BEGIN
  RETURN QUERY
  SELECT 'success'::text,NULL::text,NULL::text,result.decision,
         result.authorization_document,result.record_document,
         result.collection_document
    FROM media.apply_completed_playback_final_cdr_v1(
      tenant_id,operation_id,cdr_event_id,cdr_record_id,evidence_document
    ) AS result;
EXCEPTION WHEN OTHERS THEN
  GET STACKED DIAGNOSTICS
    actual_state=RETURNED_SQLSTATE,actual_message=MESSAGE_TEXT;
  RETURN QUERY
  SELECT 'rejected'::text,actual_state,actual_message,NULL::text,
         NULL::jsonb,NULL::jsonb,NULL::jsonb;
END
$function$;

CREATE TEMP TABLE cdr_fixture_result(
  completed boolean NOT NULL,
  cdr_count bigint NOT NULL,
  authorization_count bigint NOT NULL,
  apply_decision text NOT NULL,
  replay_decision text NOT NULL,
  exact_authorization_readback boolean NOT NULL,
  exact_record_readback boolean NOT NULL,
  unauthenticated_rejected boolean NOT NULL,
  generic_bypass_rejected boolean NOT NULL,
  mismatched_context_rejected boolean NOT NULL
) ON COMMIT DROP;

-- This is a SELECT-only identity preflight, not a concurrency barrier or an
-- authority reconstruction. The completed-case runner proves only locks held
-- by migration 075 after its canonical RPC has returned `applied`.
SELECT operation_row.id AS locked_operation_id,
       operation_row.operation_kind AS locked_operation_kind,
       operation_row.state AS locked_operation_state,
       operation_row.claimed_at IS NOT NULL AS locked_operation_claimed,
       operation_row.completed_at IS NOT NULL AS locked_operation_completed,
       operation_row.result_hash IS NOT NULL AS locked_operation_result_hashed,
       operation_row.result_document IS NOT NULL AS locked_operation_result_present,
       operation_row.result_outbox_payload_sha256 IS NOT NULL
         AS locked_operation_result_outbox_hashed,
       COALESCE(operation_row.result_document->>'outcome','')
         AS locked_operation_result_outcome,
       action_row.id AS locked_playback_action_id,
       source_action.id AS locked_source_session_action_id,
       session_row.id AS locked_session_id,
       lifecycle.confirmed_state AS locked_lifecycle_state
  FROM media.playback_operations AS operation_row
  JOIN media.playback_actions AS action_row
    ON action_row.deployment_id=operation_row.deployment_id
   AND action_row.tenant_id=operation_row.tenant_id
   AND action_row.id=operation_row.playback_action_id
  JOIN media.session_actions AS source_action
    ON source_action.deployment_id=action_row.deployment_id
   AND source_action.tenant_id=action_row.tenant_id
   AND source_action.id=action_row.source_session_action_id
  JOIN media.sessions AS session_row
    ON session_row.deployment_id=action_row.deployment_id
   AND session_row.tenant_id=action_row.tenant_id
   AND session_row.id=action_row.session_id
   AND session_row.source_action_id=source_action.id
  JOIN media.session_lifecycle AS lifecycle
    ON lifecycle.deployment_id=session_row.deployment_id
   AND lifecycle.tenant_id=session_row.tenant_id
   AND lifecycle.session_id=session_row.id
  JOIN messaging.outbox AS action_outbox
    ON action_outbox.deployment_id=action_row.deployment_id
   AND action_outbox.tenant_id=action_row.tenant_id
   AND action_outbox.id=action_row.request_event_id
   AND action_outbox.aggregate_id=action_row.id
   AND action_outbox.topic='media.playback_requested.v1'
  JOIN messaging.outbox AS operation_outbox
    ON operation_outbox.deployment_id=operation_row.deployment_id
   AND operation_outbox.tenant_id=operation_row.tenant_id
   AND operation_outbox.id=operation_row.request_event_id
   AND operation_outbox.aggregate_id=action_row.id
   AND operation_outbox.topic='media.playback_operation_requested.v1'
 WHERE operation_row.deployment_id=:'deployment_id'::uuid
   AND operation_row.tenant_id=:'tenant_id'::uuid
   AND operation_row.id=:'operation_id'::uuid
   AND action_row.id=:'playback_action_id'::uuid
   AND source_action.id=:'source_session_action_id'::uuid
   AND session_row.id=:'session_id'::uuid
\gset

WITH locked_completed_outbox AS MATERIALIZED (
  SELECT completed_outbox.id
    FROM media.playback_operations AS operation_row
    JOIN messaging.outbox AS completed_outbox
      ON completed_outbox.deployment_id=operation_row.deployment_id
     AND completed_outbox.tenant_id=operation_row.tenant_id
     AND completed_outbox.id=operation_row.result_event_id
     AND completed_outbox.aggregate_id=operation_row.playback_action_id
     AND completed_outbox.topic='media.playback_operation_completed.v1'
   WHERE operation_row.deployment_id=:'deployment_id'::uuid
     AND operation_row.tenant_id=:'tenant_id'::uuid
     AND operation_row.id=:'operation_id'::uuid
)
SELECT count(*) AS locked_completed_outbox_count
  FROM locked_completed_outbox
\gset

-- Bind the result-event absence claim to the durable operation row, not to
-- the shell fault name. A succeeded completion owns exactly one immutable
-- completion outbox; migration 070's closed unknown shape owns none.
SELECT pg_temp.assert_true(
  (
    :'locked_operation_kind'='play'
    AND :'locked_operation_state'='completed'
    AND :'locked_operation_claimed'::boolean
    AND :'locked_operation_completed'::boolean
    AND :'locked_operation_result_hashed'::boolean
    AND :'locked_operation_result_present'::boolean
    AND :'locked_operation_result_outbox_hashed'::boolean
    AND :'locked_operation_result_outcome'='succeeded'
    AND :'locked_completed_outbox_count'::bigint=1
  ) OR (
    :'locked_operation_kind'='play'
    AND :'locked_operation_state'='unknown'
    AND :'locked_operation_claimed'::boolean
    AND NOT :'locked_operation_completed'::boolean
    AND NOT :'locked_operation_result_hashed'::boolean
    AND NOT :'locked_operation_result_present'::boolean
    AND NOT :'locked_operation_result_outbox_hashed'::boolean
    AND :'locked_operation_result_outcome'=''
    AND :'locked_completed_outbox_count'::bigint=0
  ),
  'durable playback operation result-outbox branch is invalid'
) AS operation_result_outbox_branch_assertion
\gset

-- A successful local matrix case closes its already-authenticated synthetic
-- XMS session through the production event RPC. The separate end_lifecycle
-- setup flag is intentionally not the expected assertion: changing it cannot
-- make migration 075 accept an unknown/failed operation.
\if :end_lifecycle
CREATE TEMP TABLE cdr_lifecycle_end_input ON COMMIT DROP AS
WITH authority AS (
  SELECT binding.provider_id,binding.profile_id,binding.version,
         binding.binding_document,operation_row.completed_at,
         action_row.site_id,action_row.deployment_epoch
    FROM media.xms_session_bindings AS binding
    JOIN media.playback_actions AS action_row
      ON action_row.deployment_id=binding.deployment_id
     AND action_row.tenant_id=binding.tenant_id
     AND action_row.session_id=binding.session_id
    JOIN media.playback_operations AS operation_row
      ON operation_row.deployment_id=action_row.deployment_id
     AND operation_row.tenant_id=action_row.tenant_id
     AND operation_row.id=action_row.last_operation_id
   WHERE binding.deployment_id=:'deployment_id'::uuid
     AND binding.tenant_id=:'tenant_id'::uuid
     AND binding.session_id=:'session_id'::uuid
     AND action_row.id=:'playback_action_id'::uuid
     AND operation_row.id=:'operation_id'::uuid
), timing AS (
  SELECT authority.*,
         media.cdr_timestamp_v1(
           GREATEST(
             authority.completed_at+interval '1 microsecond',
             pg_catalog.clock_timestamp()-interval '1 millisecond'
           )
         ) AS occurred_at
    FROM authority
), documents AS (
  SELECT timing.*,
         media.xms_timestamp_nanos(timing.occurred_at) AS occurred_at_nanos,
         pg_catalog.encode(extensions.digest(pg_catalog.convert_to(
           'local-synthetic-session-ended-v1:'||:'lifecycle_end_event_id',
           'UTF8'
         ),'sha256'),'hex') AS request_hash
    FROM timing
)
SELECT site_id,deployment_epoch,provider_id,profile_id,
       version AS expected_version,occurred_at,
       occurred_at_nanos,request_hash,
       pg_catalog.jsonb_build_object(
         'schema_version',1,'tenant_id',:'tenant_id',
         'aggregate_id',:'session_id',
         'idempotency_key',:'lifecycle_end_event_id',
         'request_hash',request_hash,'deployment_id',:'deployment_id',
         'deployment_epoch',deployment_epoch,'site_id',site_id,
         'provider_id',provider_id,'profile_id',profile_id,
         'event_id',:'lifecycle_end_event_id','session_id',:'session_id',
         'type','session_ended','occurred_at',occurred_at,
         'duration_seconds',0,'termination_code','normal','node_token','',
         'packet_loss_basis_points',0,'jitter_milliseconds',0,
         'round_trip_milliseconds',0
       ) AS event_document,
       pg_catalog.jsonb_set(
         pg_catalog.jsonb_set(
           pg_catalog.jsonb_set(
             pg_catalog.jsonb_set(
               pg_catalog.jsonb_set(
                 pg_catalog.jsonb_set(
                   pg_catalog.jsonb_set(
                     binding_document,'{version}',
                     pg_catalog.to_jsonb(version+1)
                   ),'{session,state}','"ended"'::jsonb
                 ),'{session,updated_at}',pg_catalog.to_jsonb(occurred_at)
               ),'{session,ended_at}',pg_catalog.to_jsonb(occurred_at)
             ),'{session,observed_duration_seconds}','0'::jsonb
           ),'{session,termination_code}','"normal"'::jsonb
         ),'{session,reconciliation_required}','false'::jsonb
       ) AS binding_document,
       pg_catalog.jsonb_build_object(
         'schema_version',1,'event_id',:'lifecycle_end_event_id',
         'duplicate',false,
         'session',pg_catalog.jsonb_build_object(
           'tenant_id',:'tenant_id','session_id',:'session_id',
           'event_id',:'lifecycle_end_event_id','type','session_ended',
           'state','ended','occurred_at',occurred_at,
           'node_token',binding_document#>>'{session,node_token}'
         ),'cdr',NULL,'quality',NULL
       ) AS result_document
  FROM documents;
GRANT SELECT ON cdr_lifecycle_end_input TO svc_media_gateway;

SET SESSION AUTHORIZATION :"runtime_login";
SET LOCAL ROLE svc_media_gateway;
CREATE TEMP TABLE cdr_lifecycle_end_result ON COMMIT DROP AS
SELECT result.*
  FROM cdr_lifecycle_end_input AS input,
       LATERAL media.apply_xms_event_v1(
         :'tenant_id'::uuid,input.site_id,input.deployment_epoch,
         input.provider_id,input.profile_id,:'session_id'::uuid,
         :'lifecycle_end_event_id',input.request_hash,'session_ended',
         input.occurred_at_nanos,input.event_document,
         input.expected_version,input.binding_document,input.result_document,
         NULL::bigint
       ) AS result;
RESET ROLE;
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
  (SELECT count(*)=1 AND bool_and(decision='applied')
     FROM cdr_lifecycle_end_result)
  AND (SELECT count(*)=1
         AND bool_and(confirmed_state='ended')
         AND bool_and(last_source_event_type='session_ended')
         AND bool_and(last_source_event_id=:'lifecycle_end_event_id')
         AND bool_and(ended_at::timestamptz>
              (SELECT completed_at FROM media.playback_operations
                WHERE deployment_id=:'deployment_id'::uuid
                  AND tenant_id=:'tenant_id'::uuid
                  AND id=:'operation_id'::uuid))
         FROM media.session_lifecycle
        WHERE deployment_id=:'deployment_id'::uuid
          AND tenant_id=:'tenant_id'::uuid
          AND session_id=:'session_id'::uuid),
  'local synthetic session-ended projection failed'
) AS lifecycle_end_assertion
\gset
\endif

-- This mode commits only the synthetic local session end. It intentionally
-- invokes no CDR RPC, allowing a later holder transaction to attribute every
-- observed row lock to migration 075 and its reviewed 069 primitive.
\if :lifecycle_setup_only
SELECT pg_temp.assert_true(
  :'end_lifecycle'::boolean,
  'lifecycle setup-only mode requires an exact session end'
) AS lifecycle_setup_only_assertion
\gset
COMMIT;
\else

CREATE TEMP TABLE cdr_evidence(value jsonb NOT NULL) ON COMMIT DROP;
INSERT INTO cdr_evidence
SELECT pg_catalog.jsonb_build_object(
  'schema_version',1,
  'provider_record_identity_token',
    'tok_durable_playback_'||pg_catalog.replace(:'playback_action_id','-',''),
  'vendor_semantic_sha256',pg_catalog.repeat('41',32),
  'source_artifact_sha256',pg_catalog.repeat('42',32),
  'provider_occurred_at',
    CASE WHEN lifecycle.confirmed_state='ended' THEN
           media.cdr_timestamp_v1(lifecycle.ended_at::timestamptz)
         ELSE media.cdr_timestamp_v1(
           pg_catalog.clock_timestamp()-interval '1 millisecond'
         ) END,
  'authentication_evidence_id',
    source_action.action_document->>'authentication_evidence_id',
  'cdr_evidence_id',:'cdr_evidence_id'
)
  FROM media.playback_actions AS action_row
  JOIN media.playback_operations AS operation_row
    ON operation_row.deployment_id=action_row.deployment_id
   AND operation_row.tenant_id=action_row.tenant_id
   AND operation_row.id=action_row.last_operation_id
  JOIN media.session_actions AS source_action
    ON source_action.deployment_id=action_row.deployment_id
   AND source_action.tenant_id=action_row.tenant_id
   AND source_action.id=action_row.source_session_action_id
  JOIN media.session_lifecycle AS lifecycle
    ON lifecycle.deployment_id=action_row.deployment_id
   AND lifecycle.tenant_id=action_row.tenant_id
   AND lifecycle.session_id=action_row.session_id
 WHERE action_row.deployment_id=:'deployment_id'::uuid
   AND action_row.tenant_id=:'tenant_id'::uuid
   AND action_row.id=:'playback_action_id'::uuid
   AND operation_row.id=:'operation_id'::uuid
   AND action_row.session_id=:'session_id'::uuid;
GRANT SELECT ON cdr_evidence TO authenticated,svc_media_gateway;

-- A caller cannot move provider evidence behind a completed operation while it
-- still predates the exact durable session end. Exercise that causal boundary
-- before the canonical write so statement rollback can be proven as 0 CDR,
-- 0 authorization and 0 CDR outbox residue. Applicability is derived only from
-- database state; neither shell expectation nor end_lifecycle grants authority.
SELECT EXISTS (
  SELECT 1
    FROM media.playback_operations AS operation_row
    JOIN media.playback_actions AS action_row
      ON action_row.deployment_id=operation_row.deployment_id
     AND action_row.tenant_id=operation_row.tenant_id
     AND action_row.id=operation_row.playback_action_id
    JOIN media.session_lifecycle AS lifecycle
      ON lifecycle.deployment_id=action_row.deployment_id
     AND lifecycle.tenant_id=action_row.tenant_id
     AND lifecycle.session_id=action_row.session_id
   WHERE operation_row.deployment_id=:'deployment_id'::uuid
     AND operation_row.tenant_id=:'tenant_id'::uuid
     AND operation_row.id=:'operation_id'::uuid
     AND operation_row.state='completed'
     AND operation_row.operation_kind='play'
     AND operation_row.result_document->>'outcome'='succeeded'
     AND action_row.id=:'playback_action_id'::uuid
     AND action_row.state='playing'
     AND lifecycle.confirmed_state='ended'
     AND operation_row.completed_at<lifecycle.ended_at::timestamptz
) AS pre_session_end_attack_applicable,
false AS pre_session_end_provider_time_rejected
\gset

\if :pre_session_end_attack_applicable
CREATE TEMP TABLE cdr_pre_session_end_candidate ON COMMIT DROP AS
SELECT operation_row.completed_at,
       lifecycle.ended_at::timestamptz AS session_ended_at,
       media.cdr_timestamp_v1(operation_row.completed_at) AS provider_occurred_at
  FROM media.playback_operations AS operation_row
  JOIN media.playback_actions AS action_row
    ON action_row.deployment_id=operation_row.deployment_id
   AND action_row.tenant_id=operation_row.tenant_id
   AND action_row.id=operation_row.playback_action_id
  JOIN media.session_lifecycle AS lifecycle
    ON lifecycle.deployment_id=action_row.deployment_id
   AND lifecycle.tenant_id=action_row.tenant_id
   AND lifecycle.session_id=action_row.session_id
 WHERE operation_row.deployment_id=:'deployment_id'::uuid
   AND operation_row.tenant_id=:'tenant_id'::uuid
   AND operation_row.id=:'operation_id'::uuid
   AND action_row.id=:'playback_action_id'::uuid;
SELECT pg_temp.assert_true(
  (SELECT count(*)=1
          AND bool_and(provider_occurred_at::timestamptz>=completed_at)
          AND bool_and(provider_occurred_at::timestamptz<session_ended_at)
     FROM cdr_pre_session_end_candidate),
  'pre-session-end provider time attack is not discriminating'
) AS pre_session_end_candidate_assertion
\gset
GRANT SELECT ON cdr_pre_session_end_candidate TO svc_media_gateway;
SET SESSION AUTHORIZATION :"runtime_login";
SET LOCAL ROLE svc_media_gateway;
CREATE TEMP TABLE cdr_pre_session_end_attempt ON COMMIT DROP AS
SELECT attempt.*
  FROM cdr_evidence,cdr_pre_session_end_candidate AS candidate,
       LATERAL pg_temp.try_completed_playback_final_cdr(
         :'tenant_id'::uuid,:'operation_id'::uuid,:'cdr_event_id'::uuid,
         :'cdr_record_id'::uuid,
         pg_catalog.jsonb_set(
           cdr_evidence.value,'{provider_occurred_at}',
           pg_catalog.to_jsonb(candidate.provider_occurred_at)
         )
       ) AS attempt;
RESET ROLE;
RESET SESSION AUTHORIZATION;
SELECT (
  (SELECT count(*)=1
          AND bool_and(attempt_state='rejected')
          AND bool_and(error_state='23514')
          AND bool_and(error_message=
                'playback final CDR durable authority conflict')
          AND bool_and(decision IS NULL)
     FROM cdr_pre_session_end_attempt)
  AND (SELECT count(*)=0
         FROM media.cdr_records
        WHERE deployment_id=:'deployment_id'::uuid
          AND tenant_id=:'tenant_id'::uuid
          AND cdr_record_id=:'cdr_record_id'::uuid)
  AND (SELECT count(*)=0
         FROM media.playback_final_cdr_authorizations
        WHERE deployment_id=:'deployment_id'::uuid
          AND tenant_id=:'tenant_id'::uuid
          AND operation_id=:'operation_id'::uuid)
  AND NOT EXISTS (
    SELECT 1 FROM messaging.outbox
     WHERE deployment_id=:'deployment_id'::uuid
       AND tenant_id=:'tenant_id'::uuid
       AND id=:'cdr_event_id'::uuid
  )
) AS pre_session_end_provider_time_rejected
\gset
\endif

SET LOCAL ROLE authenticated;
SELECT pg_temp.expect_sqlstate_message(
  pg_catalog.format(
    'SELECT * FROM media.apply_completed_playback_final_cdr_v1(%L::uuid,%L::uuid,%L::uuid,%L::uuid,(SELECT value FROM pg_temp.cdr_evidence))',
    :'tenant_id',:'operation_id',:'cdr_event_id',:'cdr_record_id'
  ),'42501'
) AS unauthenticated_rejected
\gset
RESET ROLE;

SET SESSION AUTHORIZATION :"runtime_login";
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.expect_sqlstate_message(
  'SELECT * FROM media.apply_session_cdr_v1(NULL::uuid,NULL::text,NULL::bigint,NULL::uuid,NULL::uuid,NULL::uuid,NULL::jsonb)',
  '42501'
) AS generic_bypass_rejected
\gset
SELECT pg_temp.expect_sqlstate_message(
  pg_catalog.format(
    'SELECT * FROM media.apply_completed_playback_final_cdr_v1(%L::uuid,%L::uuid,%L::uuid,%L::uuid,(SELECT value FROM pg_temp.cdr_evidence))',
    :'mismatched_session_id',:'operation_id',:'cdr_event_id',:'cdr_record_id'
  ),'42501','invalid playback final CDR write context'
) AS cross_tenant_rejected
\gset
SELECT pg_temp.expect_sqlstate_message(
  pg_catalog.format(
    'SELECT * FROM media.apply_completed_playback_final_cdr_v1(%L::uuid,%L::uuid,%L::uuid,%L::uuid,(SELECT value FROM pg_temp.cdr_evidence))',
    :'tenant_id',:'mismatched_session_id',:'cdr_event_id',:'cdr_record_id'
  ),'P0002','playback final CDR operation not found'
) AS wrong_operation_rejected
\gset

CREATE TEMP TABLE cdr_attempt ON COMMIT DROP AS
SELECT attempt.*
  FROM cdr_evidence,
       LATERAL pg_temp.try_completed_playback_final_cdr(
         :'tenant_id'::uuid,:'operation_id'::uuid,:'cdr_event_id'::uuid,
         :'cdr_record_id'::uuid,cdr_evidence.value
       ) AS attempt;
SELECT COALESCE(
         (SELECT attempt_state='success' AND decision='applied'
            FROM cdr_attempt),false
       ) AS authoritative_completed,
       COALESCE(
         (SELECT
            (attempt_state='success' AND decision='applied'
              AND error_state IS NULL AND error_message IS NULL)
            OR
            (attempt_state='rejected' AND decision IS NULL
              AND error_state='23514'
              AND error_message IN (
                    'playback final CDR durable authority conflict',
                    'playback final CDR causal outbox authority missing'
                  ))
            FROM cdr_attempt),false
       ) AS application_attempt_valid
\gset

RESET ROLE;
RESET SESSION AUTHORIZATION;

-- The runner uses this bounded local/CI-only pause after migration 075 has
-- decided. Its second session must not cross the transaction's exact locks.
SELECT pg_catalog.pg_sleep(:'lock_hold_seconds'::double precision)
 WHERE :'lock_hold_seconds'::double precision>0
   AND :'lock_hold_seconds'::double precision<=10
   AND :'authoritative_completed'::boolean;

SELECT pg_temp.assert_true(
  :'application_attempt_valid'::boolean
  AND :'expected_completed'::boolean=:'authoritative_completed'::boolean,
  'durable playback expected completion disagrees with migration 075'||
  COALESCE(
    (SELECT ' (attempt='||attempt_state||',sqlstate='||
            COALESCE(error_state,'')||',message='||
            COALESCE(error_message,'')||')'
       FROM cdr_attempt),
    ' (attempt=missing)'
  )
) AS authority_assertion
\gset

\if :authoritative_completed
SET SESSION AUTHORIZATION :"runtime_login";
SET LOCAL ROLE svc_media_gateway;
CREATE TEMP TABLE cdr_replayed ON COMMIT DROP AS
SELECT result.*
  FROM cdr_evidence,
       LATERAL media.apply_completed_playback_final_cdr_v1(
         :'tenant_id'::uuid,:'operation_id'::uuid,:'cdr_event_id'::uuid,
         :'cdr_record_id'::uuid,cdr_evidence.value
       ) AS result;
CREATE TEMP TABLE cdr_readback ON COMMIT DROP AS
SELECT result.*
  FROM media.lookup_playback_final_cdr_authorization_v1(
    :'tenant_id'::uuid,:'operation_id'::uuid,:'cdr_record_id'::uuid
  ) AS result;
CREATE TEMP TABLE cdr_wrong_evidence_attempt ON COMMIT DROP AS
SELECT attempt.*
  FROM cdr_evidence,
       LATERAL pg_temp.try_completed_playback_final_cdr(
         :'tenant_id'::uuid,:'operation_id'::uuid,:'cdr_event_id'::uuid,
         :'cdr_record_id'::uuid,
         pg_catalog.jsonb_set(
           cdr_evidence.value,'{vendor_semantic_sha256}',
           pg_catalog.to_jsonb(pg_catalog.repeat('ff'::text,32))
         )
       ) AS attempt;
SELECT COALESCE(
         (SELECT count(*)=1
                 AND bool_and(attempt_state='rejected')
                 AND bool_and(decision IS NULL)
                 AND bool_and(error_state='23514')
                 AND bool_and(error_message=
                       'playback final CDR authorization replay conflict')
            FROM cdr_wrong_evidence_attempt),false
       ) AS wrong_evidence_rejected
\gset
SELECT pg_temp.expect_sqlstate_message(
  pg_catalog.format(
    'SELECT * FROM media.apply_completed_playback_final_cdr_v1(%L::uuid,%L::uuid,%L::uuid,%L::uuid,(SELECT value FROM pg_temp.cdr_evidence))',
    :'tenant_id',:'operation_id',:'mismatched_session_id',:'cdr_record_id'
  ),'23514','playback final CDR authorization replay conflict'
) AS wrong_event_rejected
\gset
SELECT pg_temp.expect_sqlstate_message(
  pg_catalog.format(
    'SELECT * FROM media.lookup_playback_final_cdr_authorization_v1(%L::uuid,%L::uuid,%L::uuid)',
    :'tenant_id',:'mismatched_session_id',:'cdr_record_id'
  ),'P0002','playback final CDR authorization not found'
) AS wrong_readback_operation_rejected
\gset
SELECT pg_temp.expect_sqlstate_message(
  pg_catalog.format(
    'SELECT * FROM media.lookup_playback_final_cdr_authorization_v1(%L::uuid,%L::uuid,%L::uuid)',
    :'tenant_id',:'operation_id',:'mismatched_session_id'
  ),'P0002','playback final CDR authorization not found'
) AS wrong_readback_record_rejected
\gset
RESET ROLE;
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
  :'cross_tenant_rejected'::boolean,
  'completed CDR cross-tenant rejection failed'
) AS cross_tenant_assertion
\gset
SELECT pg_temp.assert_true(
  :'wrong_operation_rejected'::boolean,
  'completed CDR wrong-operation rejection failed'
) AS wrong_operation_assertion
\gset
SELECT pg_temp.assert_true(
  :'pre_session_end_provider_time_rejected'::boolean,
  'completed CDR pre-session-end rejection failed'
) AS pre_session_end_assertion
\gset
SELECT pg_temp.assert_true(
  :'wrong_evidence_rejected'::boolean,
  'completed CDR replay-evidence rejection failed'
) AS replay_evidence_assertion
\gset
SELECT pg_temp.assert_true(
  :'wrong_event_rejected'::boolean,
  'completed CDR replay-event rejection failed'
) AS replay_event_assertion
\gset
SELECT pg_temp.assert_true(
  :'wrong_readback_operation_rejected'::boolean,
  'completed CDR readback-operation rejection failed'
) AS readback_operation_assertion
\gset
SELECT pg_temp.assert_true(
  :'wrong_readback_record_rejected'::boolean,
  'completed CDR readback-record rejection failed'
) AS readback_record_assertion
\gset

INSERT INTO cdr_fixture_result
SELECT true,
       (SELECT count(*) FROM media.cdr_records
         WHERE deployment_id=:'deployment_id'::uuid
           AND tenant_id=:'tenant_id'::uuid
           AND session_id=:'session_id'::uuid),
       (SELECT count(*) FROM media.playback_final_cdr_authorizations
         WHERE deployment_id=:'deployment_id'::uuid
           AND tenant_id=:'tenant_id'::uuid
           AND operation_id=:'operation_id'::uuid),
       (SELECT decision FROM cdr_attempt),
       (SELECT decision FROM cdr_replayed),
       (SELECT authorization_document FROM cdr_attempt)=
         (SELECT authorization_document FROM cdr_replayed)
       AND (SELECT authorization_document FROM cdr_attempt)=
         (SELECT authorization_document FROM cdr_readback)
       AND (SELECT ARRAY(
              SELECT pg_catalog.jsonb_object_keys(authorization_document)
                FROM cdr_attempt ORDER BY 1
            ))=ARRAY[
              'action_fence_version','authorized_at','cdr_event_id',
              'cdr_evidence_document_sha256','cdr_outbox_sha256',
              'cdr_record_id','deployment_epoch','deployment_id',
              'lifecycle_source_applied_version','lifecycle_source_event_id',
              'lifecycle_source_request_sha256','media_kind',
              'operation_completed_at','operation_id',
              'operation_request_event_id','operation_result_event_id',
              'operation_result_sha256','playback_action_id',
              'playback_action_request_outbox_sha256',
              'playback_operation_request_outbox_sha256',
              'playback_operation_result_outbox_sha256','schema_version',
              'session_ended_at','session_id','site_id',
              'source_action_request_outbox_sha256',
              'source_action_result_outbox_sha256',
              'source_session_action_id','tenant_id'
            ]::text[]
       AND (SELECT authorization_document->>'operation_id' FROM cdr_attempt)=
             :'operation_id'
       AND (SELECT authorization_document->>'playback_action_id'
              FROM cdr_attempt)=:'playback_action_id'
       AND (SELECT authorization_document->>'session_id' FROM cdr_attempt)=
             :'session_id'
       AND (SELECT authorization_document->>'cdr_record_id' FROM cdr_attempt)=
             :'cdr_record_id',
       (SELECT record_document FROM cdr_attempt)=
         (SELECT record_document FROM cdr_replayed)
       AND (SELECT record_document FROM cdr_attempt)=
         (SELECT record_document FROM cdr_readback)
       AND (SELECT collection_document->>'record_count' FROM cdr_attempt)='1'
       AND (SELECT record_document->>'provider_occurred_at' FROM cdr_attempt)=
             media.cdr_timestamp_v1((SELECT
               (authorization_document->>'session_ended_at')::timestamptz
                 FROM cdr_attempt)),
       :'unauthenticated_rejected'::boolean,
       :'generic_bypass_rejected'::boolean,
       :'cross_tenant_rejected'::boolean
       AND :'wrong_operation_rejected'::boolean
       AND :'pre_session_end_provider_time_rejected'::boolean
       AND :'wrong_evidence_rejected'::boolean
       AND :'wrong_event_rejected'::boolean
       AND :'wrong_readback_operation_rejected'::boolean
       AND :'wrong_readback_record_rejected'::boolean;
\else
INSERT INTO cdr_fixture_result
SELECT false,
       (SELECT count(*) FROM media.cdr_records
         WHERE deployment_id=:'deployment_id'::uuid
           AND tenant_id=:'tenant_id'::uuid
           AND session_id=:'session_id'::uuid),
       (SELECT count(*) FROM media.playback_final_cdr_authorizations
         WHERE deployment_id=:'deployment_id'::uuid
           AND tenant_id=:'tenant_id'::uuid
           AND operation_id=:'operation_id'::uuid),
       'not-applied','not-replayed',false,false,
       :'unauthenticated_rejected'::boolean,
       :'generic_bypass_rejected'::boolean,
       :'cross_tenant_rejected'::boolean
       AND :'wrong_operation_rejected'::boolean
       AND :'application_attempt_valid'::boolean
       AND (SELECT confirmed_state='active'
              FROM media.session_lifecycle
             WHERE deployment_id=:'deployment_id'::uuid
               AND tenant_id=:'tenant_id'::uuid
               AND session_id=:'session_id'::uuid);
\endif

SELECT completed,cdr_count,authorization_count,apply_decision,replay_decision,
       exact_authorization_readback,exact_record_readback,
       unauthenticated_rejected,generic_bypass_rejected,
       mismatched_context_rejected
  FROM cdr_fixture_result;
COMMIT;
\endif
