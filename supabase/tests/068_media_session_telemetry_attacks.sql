\set ON_ERROR_STOP on
-- Persistent real-chain fixture: completed/accepted 063 action + exact 066 core,
-- authenticated 065 binding/provider events, active 067 lifecycle, and two
-- session-scope historical quality events. It deliberately contains no leg ID.
\ir media-session-telemetry-upgrade-fixture.sql
BEGIN;

CREATE FUNCTION pg_temp.assert_true(c boolean,d text) RETURNS void LANGUAGE plpgsql AS $body$
BEGIN IF c IS DISTINCT FROM true THEN RAISE EXCEPTION 'assertion failed: %',d; END IF; END
$body$;
CREATE FUNCTION pg_temp.assert_sqlstate(s text,e text,d text) RETURNS void LANGUAGE plpgsql AS $body$
DECLARE a text;
BEGIN
 BEGIN EXECUTE s; EXCEPTION WHEN OTHERS THEN GET STACKED DIAGNOSTICS a=RETURNED_SQLSTATE; END;
 IF a IS DISTINCT FROM e THEN RAISE EXCEPTION 'assertion failed: % expected %, got %',d,e,coalesce(a,'none'); END IF;
END
$body$;
CREATE FUNCTION pg_temp.assert_sqlstate_message(s text,e text,m text,d text) RETURNS void LANGUAGE plpgsql AS $body$
DECLARE a text;b text;
BEGIN
 BEGIN EXECUTE s; EXCEPTION WHEN OTHERS THEN GET STACKED DIAGNOSTICS a=RETURNED_SQLSTATE,b=MESSAGE_TEXT; END;
 IF a IS DISTINCT FROM e OR b IS DISTINCT FROM m THEN
  RAISE EXCEPTION 'assertion failed: % expected %/%, got %/%',d,e,m,coalesce(a,'none'),coalesce(b,'none');
 END IF;
END
$body$;

CREATE TEMP TABLE m68_tables(name text PRIMARY KEY) ON COMMIT DROP;
INSERT INTO m68_tables VALUES
 ('session_leg_authority_events'),('session_legs'),
 ('session_quality_observations'),('session_quality'),
 ('session_leg_rtcp_observations'),('session_leg_rtcp'),
 ('session_leg_quality_observations'),('session_leg_quality');

CREATE TEMP TABLE m68_finance_snapshot ON COMMIT DROP AS
SELECT
 (SELECT count(*)::bigint FROM billing.ledger_transactions)
   AS ledger_transactions,
 (SELECT count(*)::bigint FROM billing.wallet_holds) AS wallet_holds,
 (SELECT count(*)::bigint FROM billing.provider_cdrs) AS provider_cdrs;

SELECT pg_temp.assert_true(
 (SELECT count(*)=8 AND bool_and(c.relrowsecurity AND c.relforcerowsecurity AND r.rolname='owner_media')
    FROM m68_tables t JOIN pg_namespace n ON n.nspname='media'
    JOIN pg_class c ON c.relnamespace=n.oid AND c.relname=t.name
    JOIN pg_roles r ON r.oid=c.relowner),
 'all eight telemetry tables are owner_media FORCE RLS');

SELECT pg_temp.assert_true(
 (SELECT bool_and(
    NOT has_table_privilege('svc_media_gateway',format('media.%I',name),'SELECT')
    AND NOT has_table_privilege('svc_media_gateway',format('media.%I',name),'INSERT')
    AND NOT has_table_privilege('svc_media_gateway',format('media.%I',name),'UPDATE')
    AND NOT has_table_privilege('svc_media_gateway',format('media.%I',name),'DELETE')
    AND NOT has_table_privilege('service_role',format('media.%I',name),'SELECT')
  ) FROM m68_tables),
 'all eight telemetry tables are RPC-only');

SELECT pg_temp.assert_true(
 has_function_privilege('svc_media_gateway','media.apply_session_leg_authority_v1(uuid,uuid,text,text,text,jsonb,timestamptz)','EXECUTE')
 AND has_function_privilege('svc_media_gateway','media.apply_session_leg_rtcp_observation_v1(uuid,uuid,text,text,text,jsonb,jsonb,timestamptz)','EXECUTE')
 AND has_function_privilege('svc_media_gateway','media.apply_session_leg_quality_observation_v1(uuid,uuid,text,text,text,jsonb,timestamptz)','EXECUTE')
 AND has_function_privilege('svc_media_gateway','media.lookup_session_quality_v1(uuid,uuid)','EXECUTE')
 AND has_function_privilege('svc_media_gateway','media.lookup_session_legs_v1(uuid,uuid)','EXECUTE')
 AND has_function_privilege('svc_media_gateway','media.lookup_session_leg_telemetry_v1(uuid,uuid,text)','EXECUTE')
 AND NOT has_function_privilege('anon','media.lookup_session_quality_v1(uuid,uuid)','EXECUTE')
 AND NOT has_function_privilege('authenticated','media.lookup_session_legs_v1(uuid,uuid)','EXECUTE')
 AND NOT has_function_privilege('service_role','media.lookup_session_leg_telemetry_v1(uuid,uuid,text)','EXECUTE'),
 'only the media gateway owns the six bounded RPC surfaces');

SELECT pg_temp.assert_true(
 (SELECT count(*)=16 FROM pg_trigger g JOIN pg_class c ON c.oid=g.tgrelid
   JOIN pg_namespace n ON n.oid=c.relnamespace JOIN m68_tables t ON t.name=c.relname
   WHERE n.nspname='media' AND NOT g.tgisinternal
     AND (g.tgname LIKE '%_guard' OR g.tgname LIKE '%_no_delete')),
 'every telemetry table has both guard and permanent-evidence triggers');

SELECT pg_temp.assert_true(
 NOT EXISTS(
  SELECT 1 FROM information_schema.columns c JOIN m68_tables t ON t.name=c.table_name
  WHERE c.table_schema='media' AND c.column_name IN(
   'vendor_call_id','endpoint_token','origin_endpoint_token','destination_endpoint_token',
   'sdp','sdp_offer','sdp_answer','rtp_payload','rtcp_payload','packet_payload',
   'pcap','media_content','cdr','billing_amount'
  )),
 'telemetry persists identifiers and aggregates but no raw endpoint/SDP/RTP/CDR/billing columns');

DO $guard$
DECLARE t text; code text;
BEGIN
 FOR t IN SELECT name FROM m68_tables ORDER BY name LOOP
  code:=NULL;
  BEGIN EXECUTE format('INSERT INTO media.%I DEFAULT VALUES',t);
  EXCEPTION WHEN OTHERS THEN GET STACKED DIAGNOSTICS code=RETURNED_SQLSTATE; END;
  IF code IS DISTINCT FROM '42501' THEN
   RAISE EXCEPTION 'assertion failed: direct insert guard for % expected 42501 got %',t,coalesce(code,'none');
  END IF;
 END LOOP;
END
$guard$;

SELECT pg_temp.assert_sqlstate_message(
 $sql$DELETE FROM media.session_quality WHERE session_id='a6680000-0000-4000-8000-000000000013'$sql$,
 '55000','media leg and quality evidence is permanent',
 'session quality projection cannot be deleted');
SELECT pg_temp.assert_sqlstate_message(
 $sql$DELETE FROM media.session_quality_observations WHERE session_id='a6680000-0000-4000-8000-000000000013'$sql$,
 '55000','media leg and quality evidence is permanent',
 'historical quality evidence cannot be deleted');

SELECT pg_temp.assert_true(
 (SELECT count(*)=2 FROM media.xms_provider_events
   WHERE session_id='a6680000-0000-4000-8000-000000000013' AND event_type='media_quality')
 AND (SELECT count(*)=2 FROM media.session_quality_observations
   WHERE session_id='a6680000-0000-4000-8000-000000000013')
 AND (SELECT count(*)=1 AND bool_and(last_source_event_id='quality-b-068'
      AND last_source_applied_version=4 AND observation_count=2
      AND packet_loss_basis_points=40 AND jitter_milliseconds=50
      AND round_trip_milliseconds=60)
   FROM media.session_quality WHERE session_id='a6680000-0000-4000-8000-000000000013'),
 'two exact 065 session-quality sources backfill one latest session projection');

SELECT pg_temp.assert_true(
 NOT EXISTS(
  SELECT 1 FROM media.xms_provider_events x
  JOIN media.session_quality_observations o
    ON (o.deployment_id,o.tenant_id,o.provider_id,o.profile_id,o.source_event_id)
     =(x.deployment_id,x.tenant_id,x.provider_id,x.profile_id,x.event_id)
  WHERE x.session_id='a6680000-0000-4000-8000-000000000013'
    AND x.event_type='media_quality'
    AND (o.source_request_hash IS DISTINCT FROM x.request_hash
      OR o.source_applied_version IS DISTINCT FROM x.applied_version
      OR o.occurred_at_nanos IS DISTINCT FROM x.occurred_at_nanos
      OR o.occurred_at IS DISTINCT FROM media.lifecycle_nanos_rfc3339_v1(x.occurred_at_nanos)
      OR o.site_id IS DISTINCT FROM x.event_document->>'site_id'
      OR o.deployment_epoch IS DISTINCT FROM (x.event_document->>'deployment_epoch')::bigint
      OR o.packet_loss_basis_points IS DISTINCT FROM (x.event_document->>'packet_loss_basis_points')::integer
      OR o.jitter_milliseconds IS DISTINCT FROM (x.event_document->>'jitter_milliseconds')::integer
      OR o.round_trip_milliseconds IS DISTINCT FROM (x.event_document->>'round_trip_milliseconds')::integer
      OR o.received_at IS DISTINCT FROM x.applied_at)),
 'historical quality backfill preserves exact source identity, nanos, metrics, and receipt time');

SELECT pg_temp.assert_true(
 NOT EXISTS(SELECT 1 FROM information_schema.columns
   WHERE table_schema='media' AND table_name IN('session_quality_observations','session_quality')
     AND column_name IN('leg_id','direction','media_kind','codec','ssrc_token'))
 AND (SELECT count(*) FROM media.session_leg_authority_events
       WHERE session_id='a6680000-0000-4000-8000-000000000013')=0
 AND (SELECT count(*) FROM media.session_legs
       WHERE session_id='a6680000-0000-4000-8000-000000000013')=0
 AND (SELECT count(*) FROM media.session_leg_rtcp_observations
       WHERE session_id='a6680000-0000-4000-8000-000000000013')=0
 AND (SELECT count(*) FROM media.session_leg_quality_observations
       WHERE session_id='a6680000-0000-4000-8000-000000000013')=0,
 '065 quality remains session-only and never synthesizes a leg identity');

SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true);
SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true);
SELECT set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true);
SELECT set_config('app.request_id','a6800000-0000-4000-8000-000000000001',true);
SELECT set_config(
 'test.m68_session_quality_document',
 media.session_quality_document_v1(q)::text,true)
FROM media.session_quality q
WHERE q.session_id='a6680000-0000-4000-8000-000000000013';
SELECT set_config(
 'test.m68_session_quality_observation_document',
 media.session_quality_observation_document_v1(o)::text,true)
FROM media.session_quality q
JOIN media.session_quality_observations o
  ON (o.deployment_id,o.tenant_id,o.provider_id,o.profile_id,o.source_event_id)
   =(q.deployment_id,q.tenant_id,q.provider_id,q.profile_id,q.last_source_event_id)
WHERE q.session_id='a6680000-0000-4000-8000-000000000013';
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
 (SELECT quality_document IS NOT DISTINCT FROM
           current_setting('test.m68_session_quality_document')::jsonb
   AND latest_observation_document IS NOT DISTINCT FROM
           current_setting('test.m68_session_quality_observation_document')::jsonb
  FROM media.lookup_session_quality_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a6680000-0000-4000-8000-000000000013')),
 'strict session quality lookup returns exact projection and provenance');
RESET ROLE;
SAVEPOINT m68_no_quality;
SET LOCAL session_replication_role=replica;
DELETE FROM media.session_quality
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_quality_observations
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
SET LOCAL session_replication_role=origin;
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.lookup_session_quality_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013')
$sql$,'P0002','session quality not found',
 'strict quality lookup distinguishes an existing session without quality');
RESET ROLE;
ROLLBACK TO SAVEPOINT m68_no_quality;
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
 (SELECT legs_document='[]'::jsonb FROM media.lookup_session_legs_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013')),
 'existing session without authority-supplied legs returns an exact empty array');
SELECT pg_temp.assert_sqlstate_message(
 $sql$SELECT * FROM media.lookup_session_legs_v1(
  '40000000-0000-4000-8000-00000000000a','a6800000-0000-4000-8000-000000000099')$sql$,
 'P0002','media session core not found','leg lookup distinguishes missing core');
RESET ROLE;

SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000b',true);
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate(
 $sql$SELECT * FROM media.lookup_session_quality_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013')$sql$,
 '42501','cross-tenant session quality lookup is denied');
SELECT pg_temp.assert_sqlstate(
 $sql$SELECT * FROM media.lookup_session_legs_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013')$sql$,
 '42501','cross-tenant leg lookup is denied');
RESET ROLE;
SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true);

-- Runtime leg/RTCP/quality authority and its hostile mutations follow below.

-- Snapshot 067 authority. Leg/quality/RTCP writes must be byte-stable no-ops
-- for this independent lifecycle source and projection.
CREATE TEMP TABLE m68_lifecycle_snapshot ON COMMIT DROP AS
SELECT media.session_lifecycle_document_v1(l) AS lifecycle_document,
       media.session_lifecycle_event_document_v1(e) AS event_document
FROM media.session_lifecycle l
JOIN media.session_lifecycle_events e
  ON (e.deployment_id,e.tenant_id,e.provider_id,e.profile_id,e.event_id)
   =(l.deployment_id,l.tenant_id,l.provider_id,l.profile_id,l.last_source_event_id)
WHERE l.session_id='a6680000-0000-4000-8000-000000000013';

SELECT set_config('test.m68_leg_nanos',(
 SELECT (lifecycle_watermark_nanos+1)::text FROM media.session_lifecycle
 WHERE session_id='a6680000-0000-4000-8000-000000000013'),true);
SELECT set_config('test.m68_leg_time',
 media.lifecycle_nanos_rfc3339_v1(current_setting('test.m68_leg_nanos')::bigint),true);
SELECT set_config('test.m68_leg_received',clock_timestamp()::text,true);
SELECT set_config('test.m68_leg_started',jsonb_build_object(
 'schema_version',1,
 'deployment_id','30000000-0000-4000-8000-000000000001',
 'tenant_id','40000000-0000-4000-8000-00000000000a',
 'session_id','a6680000-0000-4000-8000-000000000013',
 'source_action_id','a6680000-0000-4000-8000-000000000012',
 'source_attempt_id','a6680000-0000-4000-8000-000000000014',
 'provider_id','dialogic_xms',
 'profile_id','dialogic_xms_2_public_call_resource',
 'profile_snapshot_id','a6680000-0000-4000-8000-000000000047',
 'codec_policy_snapshot_id','a6680000-0000-4000-8000-000000000043',
 'consent_policy_snapshot_id','a6680000-0000-4000-8000-000000000042',
 'route_policy_snapshot_id','a6680000-0000-4000-8000-000000000044',
 'create_request_hash',repeat('83',32),
 'authentication_evidence_id','a6680000-0000-4000-8000-000000000045',
 'evidence_id','a6680000-0000-4000-8000-000000000046',
 'authority_evidence_sha256',repeat('a1',32),
 'source_binding_version',5,'site_id','site-primary','deployment_epoch',7,
 'node_token','node-upgrade-b','event_id','leg-start-a-068',
 'request_hash',repeat('c1',32),'leg_id','leg-authority-a-068',
 'leg_version',1,'generation',1,'event_kind','leg_started',
 'direction','offerer_to_answerer','media_kind','audio','codec','opus',
 'rtp_clock_rate_hz',48000,'security_profile','srtp_sdes',
 'source_endpoint_role','offerer','ssrc_token',repeat('b1',32),
 'ssrc_key_version',1,
 'occurred_at_nanos',current_setting('test.m68_leg_nanos')::bigint,
 'occurred_at',current_setting('test.m68_leg_time'))::text,true);

SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000099',true);
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013','leg-authority-a-068',
  'leg-start-a-068',repeat('c1',32),
  current_setting('test.m68_leg_started')::jsonb,
  current_setting('test.m68_leg_received')::timestamptz)
$sql$,'22023','invalid media leg authority input',
 'cross-deployment authority is rejected');
RESET ROLE;
SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true);
SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000b',true);
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013','leg-authority-a-068',
  'leg-start-a-068',repeat('c1',32),
  current_setting('test.m68_leg_started')::jsonb,
  current_setting('test.m68_leg_received')::timestamptz)
$sql$,'42501','invalid media leg authority context',
 'cross-tenant authority is rejected');
RESET ROLE;
SELECT set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true);

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
 (SELECT decision='applied' AND leg_document->>'leg_id'='leg-authority-a-068'
   AND leg_document->>'state'='active' AND leg_document->>'generation'='1'
  FROM media.apply_session_leg_authority_v1(
   '40000000-0000-4000-8000-00000000000a',
   'a6680000-0000-4000-8000-000000000013','leg-authority-a-068',
   'leg-start-a-068',repeat('c1',32),
   current_setting('test.m68_leg_started')::jsonb,
   current_setting('test.m68_leg_received')::timestamptz)),
 'authority-supplied leg ID starts exactly once');
SELECT pg_temp.assert_true(
 (SELECT decision='replay' FROM media.apply_session_leg_authority_v1(
   '40000000-0000-4000-8000-00000000000a',
   'a6680000-0000-4000-8000-000000000013','leg-authority-a-068',
   'leg-start-a-068',repeat('c1',32),
   current_setting('test.m68_leg_started')::jsonb,
   current_setting('test.m68_leg_received')::timestamptz)),
 'exact leg authority replay is byte-stable');

SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013','leg-authority-a-068',
  'leg-start-a-068',repeat('c1',32),
  jsonb_set(current_setting('test.m68_leg_started')::jsonb,
    '{authority_evidence_sha256}',to_jsonb(repeat('d1',32))),
  current_setting('test.m68_leg_received')::timestamptz)
$sql$,'23514','media leg authority exact replay conflict',
 'same authority event ID with divergent document is rejected');

SELECT pg_temp.assert_sqlstate($sql$
 SELECT * FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013','leg-future-received-068',
  'leg-future-received-068',repeat('d3',32),
  jsonb_set(jsonb_set(jsonb_set(current_setting('test.m68_leg_started')::jsonb,
   '{leg_id}','"leg-future-received-068"'),'{event_id}','"leg-future-received-068"'),
   '{request_hash}',to_jsonb(repeat('d3',32))),
  statement_timestamp()+interval '31 seconds')
$sql$,'22023','authority received_at beyond the +30 second write window is rejected');
SELECT pg_temp.assert_sqlstate($sql$
 SELECT * FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013','leg-year-9999-068',
  'leg-year-9999-068',repeat('d4',32),
  jsonb_set(jsonb_set(jsonb_set(current_setting('test.m68_leg_started')::jsonb,
   '{leg_id}','"leg-year-9999-068"'),'{event_id}','"leg-year-9999-068"'),
   '{request_hash}',to_jsonb(repeat('d4',32))),
  '9999-01-01 00:00:00+00'::timestamptz)
$sql$,'22023','authority year-9999 received_at is rejected');
RESET ROLE;
SELECT pg_temp.assert_true(
 (SELECT count(*)=1 FROM media.session_leg_authority_events
   WHERE session_id='a6680000-0000-4000-8000-000000000013')
 AND (SELECT count(*)=1 FROM media.session_legs
   WHERE session_id='a6680000-0000-4000-8000-000000000013'),
 'invalid authority receipt times create no journal or projection rows');
SET LOCAL ROLE svc_media_gateway;

SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013','argument-leg-068',
  'leg-start-mismatch-068',repeat('c2',32),
  jsonb_set(jsonb_set(jsonb_set(current_setting('test.m68_leg_started')::jsonb,
    '{event_id}','"leg-start-mismatch-068"'),'{request_hash}',to_jsonb(repeat('c2',32))),
    '{leg_id}','"document-leg-068"'),
  current_setting('test.m68_leg_received')::timestamptz)
$sql$,'22023','invalid media leg authority input',
 'leg identity must be supplied by and exactly match the authority');

-- Exact core/action/attempt/policy/hash correlation.
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013','leg-cross-action-068',
  'leg-cross-action-068',repeat('c1',32),
  jsonb_set(jsonb_set(jsonb_set(current_setting('test.m68_leg_started')::jsonb,
   '{leg_id}','"leg-cross-action-068"'),'{event_id}','"leg-cross-action-068"'),
   '{source_action_id}','"a6680000-0000-4000-8000-000000000099"'),
  current_setting('test.m68_leg_received')::timestamptz)
$sql$,'23514','media leg authority core correlation conflict',
 'cross-action authority is rejected');
SELECT pg_temp.assert_sqlstate($sql$
 SELECT * FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013','leg-cross-attempt-068',
  'leg-cross-attempt-068',repeat('c1',32),
  jsonb_set(jsonb_set(jsonb_set(current_setting('test.m68_leg_started')::jsonb,
   '{leg_id}','"leg-cross-attempt-068"'),'{event_id}','"leg-cross-attempt-068"'),
   '{source_attempt_id}','"a6680000-0000-4000-8000-000000000099"'),
  current_setting('test.m68_leg_received')::timestamptz)
$sql$,'P0002','unknown/cross-attempt authority fails closed');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013','leg-cross-policy-068',
  'leg-cross-policy-068',repeat('c1',32),
  jsonb_set(jsonb_set(jsonb_set(current_setting('test.m68_leg_started')::jsonb,
   '{leg_id}','"leg-cross-policy-068"'),'{event_id}','"leg-cross-policy-068"'),
   '{codec_policy_snapshot_id}','"a6680000-0000-4000-8000-000000000099"'),
  current_setting('test.m68_leg_received')::timestamptz)
$sql$,'23514','media leg authority core correlation conflict',
 'cross-policy authority is rejected');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013','leg-cross-hash-068',
  'leg-cross-hash-068',repeat('c1',32),
  jsonb_set(jsonb_set(jsonb_set(current_setting('test.m68_leg_started')::jsonb,
   '{leg_id}','"leg-cross-hash-068"'),'{event_id}','"leg-cross-hash-068"'),
   '{create_request_hash}',to_jsonb(repeat('d2',32))),
  current_setting('test.m68_leg_received')::timestamptz)
$sql$,'23514','media leg authority core correlation conflict',
 'cross-create-request hash authority is rejected');

-- Runtime fence is current binding+lifecycle site/epoch/node/version, never
-- active-active. Same epoch at another site and lower epoch both fail closed.
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013','leg-wrong-site-068',
  'leg-wrong-site-068',repeat('c1',32),
  jsonb_set(jsonb_set(jsonb_set(current_setting('test.m68_leg_started')::jsonb,
   '{leg_id}','"leg-wrong-site-068"'),'{event_id}','"leg-wrong-site-068"'),
   '{site_id}','"site-warm"'),
  current_setting('test.m68_leg_received')::timestamptz)
$sql$,'23514','media leg authority fence conflict',
 'same epoch at a different site is fenced');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013','leg-lower-epoch-068',
  'leg-lower-epoch-068',repeat('c1',32),
  jsonb_set(jsonb_set(jsonb_set(current_setting('test.m68_leg_started')::jsonb,
   '{leg_id}','"leg-lower-epoch-068"'),'{event_id}','"leg-lower-epoch-068"'),
   '{deployment_epoch}','6'),
  current_setting('test.m68_leg_received')::timestamptz)
$sql$,'23514','media leg authority fence conflict',
 'lower deployment epoch is fenced');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013','leg-stale-binding-068',
  'leg-stale-binding-068',repeat('c1',32),
  jsonb_set(jsonb_set(jsonb_set(current_setting('test.m68_leg_started')::jsonb,
   '{leg_id}','"leg-stale-binding-068"'),'{event_id}','"leg-stale-binding-068"'),
   '{source_binding_version}','4'),
  current_setting('test.m68_leg_received')::timestamptz)
$sql$,'23514','media leg authority fence conflict',
 'stale binding version is fenced');

-- Closed media/direction/codec/security/clock grammar.
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013','leg-invalid-direction-068',
  'leg-invalid-direction-068',repeat('c1',32),
  jsonb_set(jsonb_set(jsonb_set(current_setting('test.m68_leg_started')::jsonb,
   '{leg_id}','"leg-invalid-direction-068"'),'{event_id}','"leg-invalid-direction-068"'),
   '{direction}','"sideways"'),
  current_setting('test.m68_leg_received')::timestamptz)
$sql$,'22023','invalid media leg authority input','invalid direction is rejected');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013','leg-invalid-codec-068',
  'leg-invalid-codec-068',repeat('c1',32),
  jsonb_set(jsonb_set(jsonb_set(current_setting('test.m68_leg_started')::jsonb,
   '{leg_id}','"leg-invalid-codec-068"'),'{event_id}','"leg-invalid-codec-068"'),
   '{codec}','"h264"'),
  current_setting('test.m68_leg_received')::timestamptz)
$sql$,'22023','invalid media leg authority input','audio/video codec mismatch is rejected');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013','leg-invalid-security-068',
  'leg-invalid-security-068',repeat('c1',32),
  jsonb_set(jsonb_set(jsonb_set(current_setting('test.m68_leg_started')::jsonb,
   '{leg_id}','"leg-invalid-security-068"'),'{event_id}','"leg-invalid-security-068"'),
   '{security_profile}','"rtp_clear"'),
  current_setting('test.m68_leg_received')::timestamptz)
$sql$,'22023','invalid media leg authority input','clear RTP security is rejected');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013','leg-invalid-clock-068',
  'leg-invalid-clock-068',repeat('c1',32),
  jsonb_set(jsonb_set(jsonb_set(current_setting('test.m68_leg_started')::jsonb,
   '{leg_id}','"leg-invalid-clock-068"'),'{event_id}','"leg-invalid-clock-068"'),
   '{rtp_clock_rate_hz}','90000'),
  current_setting('test.m68_leg_received')::timestamptz)
$sql$,'22023','invalid media leg authority input','codec clock mismatch is rejected');

-- A different authority leg cannot occupy the same active dimension.
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013','leg-dimension-b-068',
  'leg-dimension-b-068',repeat('ce',32),
  jsonb_set(jsonb_set(jsonb_set(current_setting('test.m68_leg_started')::jsonb,
   '{leg_id}','"leg-dimension-b-068"'),'{event_id}','"leg-dimension-b-068"'),
   '{request_hash}',to_jsonb(repeat('ce',32))),
  current_setting('test.m68_leg_received')::timestamptz)
$sql$,'23514','media leg authority generation conflict',
 'active direction/media dimension has exactly one winner');

-- Lower/equal leg watermark and invalid event version cannot close an active leg.
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013','leg-authority-a-068',
  'leg-end-regress-068',repeat('cf',32),
  jsonb_set(jsonb_set(jsonb_set(jsonb_set(
   current_setting('test.m68_leg_started')::jsonb,
   '{event_id}','"leg-end-regress-068"'),'{request_hash}',to_jsonb(repeat('cf',32))),
   '{event_kind}','"leg_ended"'),'{leg_version}','2'),
  current_setting('test.m68_leg_received')::timestamptz)
$sql$,'23514','media leg authority monotonicity conflict',
 'leg watermark regression is rejected');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013','leg-authority-a-068',
  'leg-end-version-068',repeat('d0',32),
  jsonb_set(jsonb_set(jsonb_set(jsonb_set(jsonb_set(
   current_setting('test.m68_leg_started')::jsonb,
   '{event_id}','"leg-end-version-068"'),'{request_hash}',to_jsonb(repeat('d0',32))),
   '{event_kind}','"leg_ended"'),'{leg_version}','1'),
   '{occurred_at_nanos}',to_jsonb(current_setting('test.m68_leg_nanos')::bigint+1)),
  current_setting('test.m68_leg_received')::timestamptz)
$sql$,'22023','invalid media leg authority input',
 'leg event version grammar is closed');

RESET ROLE;
SELECT pg_temp.assert_true(
 (SELECT count(*)=1 AND bool_and(leg_id='leg-authority-a-068' AND state='active')
    FROM media.session_legs WHERE session_id='a6680000-0000-4000-8000-000000000013')
 AND (SELECT count(*)=1 FROM media.session_leg_authority_events
    WHERE session_id='a6680000-0000-4000-8000-000000000013'),
 'failed authority attacks created no synthetic or divergent legs');

-- A session-scope 065 quality observation advances only the binding version.
-- It must not invalidate an already authenticated leg or rewrite leg provenance.
SELECT set_config('test.m68_quality_bump_nanos',
 (current_setting('test.m68_leg_nanos')::bigint+2)::text,true);
SELECT set_config('test.m68_quality_bump_time',
 media.lifecycle_nanos_rfc3339_v1(
  current_setting('test.m68_quality_bump_nanos')::bigint),true);
SELECT set_config('test.m68_quality_bump_source_event',event_document::text,true),
       set_config('test.m68_quality_bump_source_result',result_document::text,true)
FROM media.xms_provider_events WHERE event_id='quality-b-068';
SET LOCAL ROLE svc_media_gateway;
WITH binding AS (
 SELECT binding_document FROM media.lookup_xms_binding_v1(
  '40000000-0000-4000-8000-00000000000a','site-primary',7,
  'dialogic_xms','dialogic_xms_2_public_call_resource',
  'a6680000-0000-4000-8000-000000000013')
), next_binding AS (
 SELECT jsonb_set(binding_document,'{version}','6') document FROM binding
), documents AS (
 SELECT current_setting('test.m68_quality_bump_source_event')::jsonb
   ||jsonb_build_object(
     'event_id','quality-version-bump-068',
     'idempotency_key','quality-version-bump-068',
     'request_hash',repeat('d5',32),
     'occurred_at',current_setting('test.m68_quality_bump_time'))
    AS event_document,
  jsonb_set(jsonb_set(jsonb_set(
   current_setting('test.m68_quality_bump_source_result')::jsonb,
   '{event_id}','"quality-version-bump-068"'),
   '{quality,event_id}','"quality-version-bump-068"'),
   '{quality,occurred_at}',
   to_jsonb(current_setting('test.m68_quality_bump_time')))
    AS result_document
)
SELECT pg_temp.assert_true(
 (SELECT decision='applied' FROM next_binding,documents,
  media.apply_xms_event_v1(
   '40000000-0000-4000-8000-00000000000a','site-primary',7,
   'dialogic_xms','dialogic_xms_2_public_call_resource',
   'a6680000-0000-4000-8000-000000000013',
   'quality-version-bump-068',repeat('d5',32),'media_quality',
   current_setting('test.m68_quality_bump_nanos')::bigint,
   documents.event_document,5,next_binding.document,
   documents.result_document,
   current_setting('test.m68_quality_bump_nanos')::bigint)),
 'authenticated session quality bumps binding version without rotating leg authority');
RESET ROLE;
SELECT pg_temp.assert_true(
 (SELECT version=6
       AND lifecycle_watermark_nanos=
           current_setting('test.m68_leg_nanos')::bigint-1
       AND quality_watermark_nanos=
           current_setting('test.m68_quality_bump_nanos')::bigint
       AND binding_document#>>'{session,node_token}'='node-upgrade-b'
  FROM media.xms_session_bindings
  WHERE session_id='a6680000-0000-4000-8000-000000000013')
 AND (SELECT last_source_applied_version=5
       AND lifecycle_watermark_nanos=
           current_setting('test.m68_leg_nanos')::bigint-1
       AND node_token='node-upgrade-b'
      FROM media.session_lifecycle
      WHERE session_id='a6680000-0000-4000-8000-000000000013')
 AND (SELECT applied_version=6 FROM media.xms_provider_events
      WHERE event_id='quality-version-bump-068')
 AND (SELECT count(*)=3 FROM media.session_quality_observations
      WHERE session_id='a6680000-0000-4000-8000-000000000013'),
 'quality-only version bump preserves lifecycle and creates only session-scope quality');

-- Telemetry RPC, strict lookups, ended boundaries, and cleanup follow.

SELECT set_config('test.m68_rtcp_start_nanos',(current_setting('test.m68_leg_nanos')::bigint+1000)::text,true);
SELECT set_config('test.m68_rtcp_end_nanos',(current_setting('test.m68_leg_nanos')::bigint+1001000)::text,true);
SELECT set_config('test.m68_rtcp_received',clock_timestamp()::text,true);
SELECT set_config('test.m68_rtcp',jsonb_build_object(
 'schema_version',1,'deployment_id','30000000-0000-4000-8000-000000000001',
 'tenant_id','40000000-0000-4000-8000-00000000000a',
 'session_id','a6680000-0000-4000-8000-000000000013','leg_id','leg-authority-a-068',
 'leg_authority_event_id','leg-start-a-068','leg_authority_request_hash',repeat('c1',32),
 'source_binding_version',5,'site_id','site-primary','deployment_epoch',7,'node_token','node-upgrade-b',
 'observation_id','rtcp-a-068','request_hash',repeat('e1',32),
 'generation',1,'leg_version',1,'ssrc_token',repeat('b1',32),'ssrc_key_version',1,'sequence',1,
 'window_started_at_nanos',current_setting('test.m68_rtcp_start_nanos')::bigint,
 'window_started_at',media.lifecycle_nanos_rfc3339_v1(current_setting('test.m68_rtcp_start_nanos')::bigint),
 'window_ended_at_nanos',current_setting('test.m68_rtcp_end_nanos')::bigint,
 'window_ended_at',media.lifecycle_nanos_rfc3339_v1(current_setting('test.m68_rtcp_end_nanos')::bigint),
 'packets_sent',100,'packets_received',99,'packets_lost',1,
 'bytes_sent',12000,'bytes_received',10000,'fraction_lost_256',3,
 'cumulative_packets_lost',1,'highest_extended_sequence',100,
 'interarrival_jitter_timestamp_units',480,'round_trip_milliseconds',20,
 'authority_evidence_sha256',repeat('a1',32))::text,true);
SELECT set_config('test.m68_rtcp_quality',(
 current_setting('test.m68_rtcp')::jsonb
 - ARRAY['fraction_lost_256','cumulative_packets_lost','highest_extended_sequence','interarrival_jitter_timestamp_units']::text[]
 || jsonb_build_object('packet_loss_basis_points',100,'jitter_milliseconds',10,
    'bitrate_bits_per_second',80000000,'source_kind','authenticated_rtcp',
    'source_rtcp_observation_id','rtcp-a-068'))::text,true);
SELECT set_config('test.m68_rtcp_regress_start_time',
 media.lifecycle_nanos_rfc3339_v1(current_setting('test.m68_rtcp_start_nanos')::bigint+2000000),true);
SELECT set_config('test.m68_rtcp_regress_end_time',
 media.lifecycle_nanos_rfc3339_v1(current_setting('test.m68_rtcp_end_nanos')::bigint+2000000),true);
SELECT set_config('test.m68_provider_quality_start_time',
 media.lifecycle_nanos_rfc3339_v1(current_setting('test.m68_rtcp_start_nanos')::bigint+3000000),true);
SELECT set_config('test.m68_provider_quality_end_time',
 media.lifecycle_nanos_rfc3339_v1(current_setting('test.m68_rtcp_end_nanos')::bigint+3000000),true);
SELECT set_config('test.m68_quality_regress_start_time',
 media.lifecycle_nanos_rfc3339_v1(current_setting('test.m68_rtcp_start_nanos')::bigint+5000000),true);
SELECT set_config('test.m68_quality_regress_end_time',
 media.lifecycle_nanos_rfc3339_v1(current_setting('test.m68_rtcp_end_nanos')::bigint+5000000),true);
SELECT set_config('test.m68_early_end_nanos',
 (current_setting('test.m68_rtcp_end_nanos')::bigint+2999999)::text,true);
SELECT set_config('test.m68_early_end_time',
 media.lifecycle_nanos_rfc3339_v1(current_setting('test.m68_early_end_nanos')::bigint),true);

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
 (SELECT decision='applied' AND rtcp_document->>'last_sequence'='1'
   AND rtcp_document->>'source_binding_version'='5'
   AND quality_document->>'source_kind'='authenticated_rtcp'
   AND quality_document->>'source_binding_version'='5'
  FROM media.apply_session_leg_rtcp_observation_v1(
   '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
   'leg-authority-a-068','rtcp-a-068',repeat('e1',32),
   current_setting('test.m68_rtcp')::jsonb,current_setting('test.m68_rtcp_quality')::jsonb,
   current_setting('test.m68_rtcp_received')::timestamptz)),
 'RTCP atomically writes exact RTCP and derived-quality projections');
SELECT pg_temp.assert_true(
 (SELECT decision='replay' FROM media.apply_session_leg_rtcp_observation_v1(
   '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
   'leg-authority-a-068','rtcp-a-068',repeat('e1',32),
   current_setting('test.m68_rtcp')::jsonb,current_setting('test.m68_rtcp_quality')::jsonb,
   current_setting('test.m68_rtcp_received')::timestamptz)),
 'exact RTCP plus derived-quality replay is byte-stable');
SELECT set_config('test.m68_atomic_rtcp',(
 current_setting('test.m68_rtcp')::jsonb||jsonb_build_object(
  'observation_id','rtcp-atomic-068','request_hash',repeat('e5',32),'sequence',2,
  'window_started_at_nanos',current_setting('test.m68_rtcp_start_nanos')::bigint+2000000,
  'window_started_at',current_setting('test.m68_rtcp_regress_start_time'),
  'window_ended_at_nanos',current_setting('test.m68_rtcp_end_nanos')::bigint+2000000,
  'window_ended_at',current_setting('test.m68_rtcp_regress_end_time')))::text,true);
SELECT set_config('test.m68_atomic_quality',(
 current_setting('test.m68_rtcp_quality')::jsonb||jsonb_build_object(
  'observation_id','rtcp-atomic-068','request_hash',repeat('e5',32),
  'source_rtcp_observation_id','rtcp-atomic-068','sequence',2,
  'window_started_at_nanos',current_setting('test.m68_rtcp_start_nanos')::bigint+2000000,
  'window_started_at',current_setting('test.m68_rtcp_regress_start_time'),
  'window_ended_at_nanos',current_setting('test.m68_rtcp_end_nanos')::bigint+2000000,
  'window_ended_at',current_setting('test.m68_rtcp_regress_end_time')))::text,true);
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_rtcp_observation_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','rtcp-atomic-068',repeat('e5',32),
  current_setting('test.m68_atomic_rtcp')::jsonb,
  jsonb_set(current_setting('test.m68_atomic_quality')::jsonb,
   '{packet_loss_basis_points}','101'),
  clock_timestamp())
$sql$,'23514','media leg RTCP derived quality conflict',
 'RTCP rejects a mismatched derived packet-loss metric atomically');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_rtcp_observation_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','rtcp-atomic-068',repeat('e5',32),
  current_setting('test.m68_atomic_rtcp')::jsonb,
  jsonb_set(current_setting('test.m68_atomic_quality')::jsonb,
   '{jitter_milliseconds}','11'),clock_timestamp())
$sql$,'23514','media leg RTCP derived quality conflict',
 'RTCP rejects a mismatched derived jitter metric atomically');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_rtcp_observation_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','rtcp-atomic-068',repeat('e5',32),
  current_setting('test.m68_atomic_rtcp')::jsonb,
  jsonb_set(current_setting('test.m68_atomic_quality')::jsonb,
   '{bitrate_bits_per_second}','80000001'),clock_timestamp())
$sql$,'23514','media leg RTCP derived quality conflict',
 'RTCP rejects a mismatched derived bitrate metric atomically');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_rtcp_observation_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','rtcp-atomic-068',repeat('e5',32),
  current_setting('test.m68_atomic_rtcp')::jsonb,
  jsonb_set(current_setting('test.m68_atomic_quality')::jsonb,
   '{packets_received}','98'),clock_timestamp())
$sql$,'23514','media leg RTCP quality correlation conflict',
 'RTCP rejects a mismatched shared counter atomically');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_rtcp_observation_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','rtcp-atomic-068',repeat('e5',32),
  current_setting('test.m68_atomic_rtcp')::jsonb||jsonb_build_object('raw_ssrc','1234'),
  current_setting('test.m68_atomic_quality')::jsonb,clock_timestamp())
$sql$,'22023','invalid media leg RTCP input',
 'raw SSRC material is rejected rather than persisted');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_rtcp_observation_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','rtcp-atomic-068',repeat('e5',32),
  jsonb_set(current_setting('test.m68_atomic_rtcp')::jsonb,
   '{ssrc_token}','123456789'),
  jsonb_set(current_setting('test.m68_atomic_quality')::jsonb,
   '{ssrc_token}','123456789'),clock_timestamp())
$sql$,'22023','invalid media leg RTCP input',
 'numeric SSRC material is rejected rather than coerced');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_rtcp_observation_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','rtcp-atomic-068',repeat('e5',32),
  jsonb_set(current_setting('test.m68_atomic_rtcp')::jsonb,
   '{ssrc_token}',to_jsonb(repeat('bb',32))),
  jsonb_set(current_setting('test.m68_atomic_quality')::jsonb,
   '{ssrc_token}',to_jsonb(repeat('bb',32))),clock_timestamp())
$sql$,'23514','media leg telemetry fence conflict',
 'a valid but wrong keyed SSRC token fails the authority fence');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_rtcp_observation_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','rtcp-atomic-068',repeat('e5',32),
  current_setting('test.m68_atomic_rtcp')::jsonb,
  current_setting('test.m68_atomic_quality')::jsonb,
  statement_timestamp()+interval '31 seconds')
$sql$,'22023','invalid media leg RTCP input',
 'future receipt time outside the authenticated write window is rejected');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_rtcp_observation_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','rtcp-atomic-068',repeat('e5',32),
  current_setting('test.m68_atomic_rtcp')::jsonb,
  current_setting('test.m68_atomic_quality')::jsonb,
  (current_setting('test.m68_atomic_rtcp')::jsonb->>'window_ended_at')::timestamptz
   - interval '1 microsecond')
$sql$,'22023','invalid media leg RTCP input',
 'receipt time before the observation window is rejected');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_rtcp_observation_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','rtcp-a-068',repeat('e1',32),
  jsonb_set(current_setting('test.m68_rtcp')::jsonb,'{fraction_lost_256}','4'),
  current_setting('test.m68_rtcp_quality')::jsonb,
  current_setting('test.m68_rtcp_received')::timestamptz)
$sql$,'23514','media leg RTCP exact replay conflict',
 'same RTCP observation ID with divergent evidence is rejected');

SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_rtcp_observation_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','rtcp-regress-068',repeat('e2',32),
  current_setting('test.m68_rtcp')::jsonb||jsonb_build_object(
   'observation_id','rtcp-regress-068','request_hash',repeat('e2',32),
   'window_started_at_nanos',current_setting('test.m68_rtcp_start_nanos')::bigint+2000000,
   'window_started_at',current_setting('test.m68_rtcp_regress_start_time'),
   'window_ended_at_nanos',current_setting('test.m68_rtcp_end_nanos')::bigint+2000000,
   'window_ended_at',current_setting('test.m68_rtcp_regress_end_time')),
  current_setting('test.m68_rtcp_quality')::jsonb||jsonb_build_object(
   'observation_id','rtcp-regress-068','request_hash',repeat('e2',32),
   'source_rtcp_observation_id','rtcp-regress-068',
   'window_started_at_nanos',current_setting('test.m68_rtcp_start_nanos')::bigint+2000000,
   'window_started_at',current_setting('test.m68_rtcp_regress_start_time'),
   'window_ended_at_nanos',current_setting('test.m68_rtcp_end_nanos')::bigint+2000000,
   'window_ended_at',current_setting('test.m68_rtcp_regress_end_time')),
  clock_timestamp())
$sql$,'23514','media leg RTCP monotonicity conflict',
 'RTCP sequence regression is rejected even with a higher window');

SELECT set_config('test.m68_quality',(
 current_setting('test.m68_rtcp_quality')::jsonb||jsonb_build_object(
  'observation_id','quality-provider-a-068','request_hash',repeat('e3',32),
  'sequence',2,'window_started_at_nanos',current_setting('test.m68_rtcp_start_nanos')::bigint+3000000,
  'window_started_at',current_setting('test.m68_provider_quality_start_time'),
  'window_ended_at_nanos',current_setting('test.m68_rtcp_end_nanos')::bigint+3000000,
  'window_ended_at',current_setting('test.m68_provider_quality_end_time'),
  'packet_loss_basis_points',80,'jitter_milliseconds',12,'round_trip_milliseconds',22,
  'bitrate_bits_per_second',64000000,'source_kind','authenticated_provider_leg_quality',
  'source_rtcp_observation_id',NULL))::text,true);
SELECT set_config('test.m68_quality_received',clock_timestamp()::text,true);
SELECT pg_temp.assert_true(
 (SELECT decision='applied'
   AND quality_document->>'source_kind'='authenticated_provider_leg_quality'
   AND quality_document->>'source_binding_version'='5'
  FROM media.apply_session_leg_quality_observation_v1(
   '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
   'leg-authority-a-068','quality-provider-a-068',repeat('e3',32),
   current_setting('test.m68_quality')::jsonb,
   current_setting('test.m68_quality_received')::timestamptz)),
 'standalone quality accepts only authenticated provider-leg provenance');
SELECT pg_temp.assert_true(
 (SELECT decision='replay' FROM media.apply_session_leg_quality_observation_v1(
   '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
   'leg-authority-a-068','quality-provider-a-068',repeat('e3',32),
   current_setting('test.m68_quality')::jsonb,
   current_setting('test.m68_quality_received')::timestamptz)),
 'standalone provider quality exact replay is byte-stable');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_quality_observation_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','quality-source-kind-068',repeat('e6',32),
  current_setting('test.m68_quality')::jsonb||jsonb_build_object(
   'observation_id','quality-source-kind-068','request_hash',repeat('e6',32),
   'sequence',3,
   'window_started_at_nanos',current_setting('test.m68_rtcp_start_nanos')::bigint+5000000,
   'window_started_at',current_setting('test.m68_quality_regress_start_time'),
   'window_ended_at_nanos',current_setting('test.m68_rtcp_end_nanos')::bigint+5000000,
   'window_ended_at',current_setting('test.m68_quality_regress_end_time'),
   'source_kind','authenticated_rtcp',
   'source_rtcp_observation_id','quality-source-kind-068'),clock_timestamp())
$sql$,'22023','invalid media leg quality input',
 'standalone quality cannot claim RTCP-derived provenance');
SELECT set_config('test.m68_cross_kind_rtcp',(
 current_setting('test.m68_rtcp')::jsonb||jsonb_build_object(
  'observation_id','quality-provider-a-068','request_hash',repeat('e3',32),'sequence',2,
  'window_started_at_nanos',current_setting('test.m68_rtcp_start_nanos')::bigint+3000000,
  'window_started_at',current_setting('test.m68_provider_quality_start_time'),
  'window_ended_at_nanos',current_setting('test.m68_rtcp_end_nanos')::bigint+3000000,
  'window_ended_at',current_setting('test.m68_provider_quality_end_time')))::text,true);
SELECT set_config('test.m68_cross_kind_quality',(
 current_setting('test.m68_rtcp_quality')::jsonb||jsonb_build_object(
  'observation_id','quality-provider-a-068','request_hash',repeat('e3',32),'sequence',2,
  'window_started_at_nanos',current_setting('test.m68_rtcp_start_nanos')::bigint+3000000,
  'window_started_at',current_setting('test.m68_provider_quality_start_time'),
  'window_ended_at_nanos',current_setting('test.m68_rtcp_end_nanos')::bigint+3000000,
  'window_ended_at',current_setting('test.m68_provider_quality_end_time'),
  'source_kind','authenticated_rtcp',
  'source_rtcp_observation_id','quality-provider-a-068'))::text,true);
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_rtcp_observation_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','quality-provider-a-068',repeat('e3',32),
  current_setting('test.m68_cross_kind_rtcp')::jsonb,
  current_setting('test.m68_cross_kind_quality')::jsonb,
  current_setting('test.m68_quality_received')::timestamptz)
$sql$,'23514','media leg quality exact replay conflict',
 'cross-kind quality identity collision rolls back the paired RTCP write');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','leg-end-before-telemetry-068',repeat('ed',32),
  current_setting('test.m68_leg_started')::jsonb||jsonb_build_object(
   'source_binding_version',6,'node_token','node-upgrade-b',
   'event_id','leg-end-before-telemetry-068','request_hash',repeat('ed',32),
   'authority_evidence_sha256',repeat('a4',32),'leg_version',2,'event_kind','leg_ended',
   'occurred_at_nanos',current_setting('test.m68_early_end_nanos')::bigint,
   'occurred_at',current_setting('test.m68_early_end_time')),clock_timestamp())
$sql$,'23514','media leg authority monotonicity conflict',
 'leg end cannot precede the latest accepted RTCP or quality watermark');
SELECT pg_temp.assert_true(
 (SELECT leg_document->>'state'='active'
  FROM media.lookup_session_leg_telemetry_v1(
   '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
   'leg-authority-a-068')),
 'rejected early end leaves the leg active and telemetry readable');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_quality_observation_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','quality-provider-a-068',repeat('e3',32),
  jsonb_set(current_setting('test.m68_quality')::jsonb,'{jitter_milliseconds}','13'),
  current_setting('test.m68_quality_received')::timestamptz)
$sql$,'23514','media leg quality exact replay conflict',
 'same provider-quality observation ID with divergent evidence is rejected');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_quality_observation_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','quality-regress-068',repeat('e4',32),
  current_setting('test.m68_quality')::jsonb||jsonb_build_object(
   'observation_id','quality-regress-068','request_hash',repeat('e4',32),
   'sequence',1,'window_started_at_nanos',current_setting('test.m68_rtcp_start_nanos')::bigint+5000000,
   'window_started_at',current_setting('test.m68_quality_regress_start_time'),
   'window_ended_at_nanos',current_setting('test.m68_rtcp_end_nanos')::bigint+5000000,
   'window_ended_at',current_setting('test.m68_quality_regress_end_time')),
  clock_timestamp())
$sql$,'23514','media leg quality monotonicity conflict',
 'quality sequence regression is rejected even with a higher window');

RESET ROLE;
SELECT pg_temp.assert_true(
 (SELECT count(*)=1 FROM media.session_leg_rtcp_observations WHERE leg_id='leg-authority-a-068')
 AND (SELECT count(*)=1 FROM media.session_leg_rtcp WHERE leg_id='leg-authority-a-068')
 AND (SELECT count(*)=1 AND bool_and(state='active') FROM media.session_legs WHERE leg_id='leg-authority-a-068')
 AND (SELECT count(*)=1 AND count(*) FILTER(WHERE event_id='leg-end-before-telemetry-068')=0
      FROM media.session_leg_authority_events WHERE leg_id='leg-authority-a-068')
 AND (SELECT count(*)=2 FROM media.session_leg_quality_observations WHERE leg_id='leg-authority-a-068')
 AND (SELECT count(*)=1 AND bool_and(last_sequence=2 AND observation_count=2)
      FROM media.session_leg_quality WHERE leg_id='leg-authority-a-068'),
 'failed RTCP/quality attacks create no divergent rows');
SELECT pg_temp.assert_true(
 (SELECT md5(media.session_lifecycle_document_v1(l)::text)=
           md5(s.lifecycle_document::text)
       AND md5(media.session_lifecycle_event_document_v1(e)::text)=
           md5(s.event_document::text)
  FROM media.session_lifecycle l
  JOIN media.session_lifecycle_events e
    ON (e.deployment_id,e.tenant_id,e.provider_id,e.profile_id,e.event_id)
     =(l.deployment_id,l.tenant_id,l.provider_id,l.profile_id,
       l.last_source_event_id)
  CROSS JOIN m68_lifecycle_snapshot s
  WHERE l.session_id='a6680000-0000-4000-8000-000000000013'),
 'leg, RTCP, and quality writes do not mutate lifecycle source or projection');

-- Current-fence advancement, ended-leg boundary, strict telemetry lookup,
-- deterministic leg lookup, and cleanup follow.

SELECT set_config('test.m68_fail_nanos',(current_setting('test.m68_leg_nanos')::bigint+10000000)::text,true);
SELECT set_config('test.m68_fail_time',media.lifecycle_nanos_rfc3339_v1(current_setting('test.m68_fail_nanos')::bigint),true);
SELECT set_config('test.m68_fail_source_event',event_document::text,true),
       set_config('test.m68_fail_source_result',result_document::text,true)
FROM media.xms_provider_events
WHERE event_id='lifecycle-failover-068';
SET LOCAL ROLE svc_media_gateway;
WITH binding AS (
 SELECT binding_document FROM media.lookup_xms_binding_v1(
  '40000000-0000-4000-8000-00000000000a','site-primary',7,
  'dialogic_xms','dialogic_xms_2_public_call_resource',
  'a6680000-0000-4000-8000-000000000013')
), next_binding AS (
 SELECT jsonb_set(jsonb_set(jsonb_set(jsonb_set(binding_document,
  '{version}','7'),'{session,node_token}','"node-upgrade-c"'),
  '{session,failover_count}','2'),'{session,updated_at}',
  to_jsonb(current_setting('test.m68_fail_time'))) AS document FROM binding
), documents AS (
 SELECT
  current_setting('test.m68_fail_source_event')::jsonb||jsonb_build_object(
   'event_id','lifecycle-failover-current-068','idempotency_key','lifecycle-failover-current-068',
   'request_hash',repeat('f5',32),'occurred_at',current_setting('test.m68_fail_time'),
   'node_token','node-upgrade-c') AS event_document,
  jsonb_set(jsonb_set(jsonb_set(jsonb_set(
   current_setting('test.m68_fail_source_result')::jsonb,
   '{event_id}','"lifecycle-failover-current-068"'),
   '{session,event_id}','"lifecycle-failover-current-068"'),
   '{session,occurred_at}',to_jsonb(current_setting('test.m68_fail_time'))),
   '{session,node_token}','"node-upgrade-c"') AS result_document
)
SELECT decision FROM next_binding,documents,media.apply_xms_event_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'dialogic_xms','dialogic_xms_2_public_call_resource',
 'a6680000-0000-4000-8000-000000000013','lifecycle-failover-current-068',
 repeat('f5',32),'node_failover',current_setting('test.m68_fail_nanos')::bigint,
 documents.event_document,6,next_binding.document,documents.result_document,NULL);
RESET ROLE;
SELECT pg_temp.assert_true(
 (SELECT version=7 AND binding_document#>>'{session,node_token}'='node-upgrade-c'
  FROM media.xms_session_bindings WHERE session_id='a6680000-0000-4000-8000-000000000013')
 AND (SELECT confirmed_state='active' AND last_source_applied_version=7
       AND node_token='node-upgrade-c'
      FROM media.session_lifecycle WHERE session_id='a6680000-0000-4000-8000-000000000013'),
 'authenticated failover advances the current binding and lifecycle fence');

-- The current binding/lifecycle watermark is a hard lower bound for every
-- NEW authority or telemetry write, even when its other correlation is valid.
SELECT set_config('test.m68_before_fence_authority',(
 current_setting('test.m68_leg_started')::jsonb||jsonb_build_object(
  'source_binding_version',7,'node_token','node-upgrade-c',
  'event_id','leg-end-before-current-fence-068',
  'request_hash',repeat('d6',32),'authority_evidence_sha256',repeat('d7',32),
  'leg_version',2,'event_kind','leg_ended',
  'occurred_at_nanos',current_setting('test.m68_fail_nanos')::bigint-1,
  'occurred_at',media.lifecycle_nanos_rfc3339_v1(
    current_setting('test.m68_fail_nanos')::bigint-1)))::text,true);
SELECT set_config('test.m68_before_fence_rtcp',(
 current_setting('test.m68_rtcp')::jsonb||jsonb_build_object(
  'observation_id','rtcp-before-current-fence-068',
  'request_hash',repeat('d9',32),'sequence',3,
  'window_started_at_nanos',
    current_setting('test.m68_fail_nanos')::bigint-2000000,
  'window_started_at',media.lifecycle_nanos_rfc3339_v1(
    current_setting('test.m68_fail_nanos')::bigint-2000000),
  'window_ended_at_nanos',
    current_setting('test.m68_fail_nanos')::bigint-1000000,
  'window_ended_at',media.lifecycle_nanos_rfc3339_v1(
    current_setting('test.m68_fail_nanos')::bigint-1000000)))::text,true);
SELECT set_config('test.m68_before_fence_rtcp_quality',(
 current_setting('test.m68_rtcp_quality')::jsonb||jsonb_build_object(
  'observation_id','rtcp-before-current-fence-068',
  'request_hash',repeat('d9',32),
  'source_rtcp_observation_id','rtcp-before-current-fence-068','sequence',3,
  'window_started_at_nanos',
    current_setting('test.m68_fail_nanos')::bigint-2000000,
  'window_started_at',media.lifecycle_nanos_rfc3339_v1(
    current_setting('test.m68_fail_nanos')::bigint-2000000),
  'window_ended_at_nanos',
    current_setting('test.m68_fail_nanos')::bigint-1000000,
  'window_ended_at',media.lifecycle_nanos_rfc3339_v1(
    current_setting('test.m68_fail_nanos')::bigint-1000000)))::text,true);
SELECT set_config('test.m68_before_fence_quality',(
 current_setting('test.m68_quality')::jsonb||jsonb_build_object(
  'observation_id','quality-before-current-fence-068',
  'request_hash',repeat('da',32),'sequence',3,
  'window_started_at_nanos',
    current_setting('test.m68_fail_nanos')::bigint-2000000,
  'window_started_at',media.lifecycle_nanos_rfc3339_v1(
    current_setting('test.m68_fail_nanos')::bigint-2000000),
  'window_ended_at_nanos',
    current_setting('test.m68_fail_nanos')::bigint-1000000,
  'window_ended_at',media.lifecycle_nanos_rfc3339_v1(
    current_setting('test.m68_fail_nanos')::bigint-1000000)))::text,true);
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013','leg-authority-a-068',
  'leg-end-before-current-fence-068',repeat('d6',32),
  current_setting('test.m68_before_fence_authority')::jsonb,clock_timestamp())
$sql$,'23514','media leg authority fence conflict',
 'authority cannot predate the current binding/lifecycle watermark');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_rtcp_observation_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013','leg-authority-a-068',
  'rtcp-before-current-fence-068',repeat('d9',32),
  current_setting('test.m68_before_fence_rtcp')::jsonb,
  current_setting('test.m68_before_fence_rtcp_quality')::jsonb,
  clock_timestamp())
$sql$,'23514','media leg telemetry fence conflict',
 'RTCP window cannot predate the current binding/lifecycle watermark');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_quality_observation_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013','leg-authority-a-068',
  'quality-before-current-fence-068',repeat('da',32),
  current_setting('test.m68_before_fence_quality')::jsonb,clock_timestamp())
$sql$,'23514','media leg telemetry fence conflict',
 'provider-quality window cannot predate the current binding/lifecycle watermark');
RESET ROLE;
SELECT pg_temp.assert_true(
 NOT EXISTS(SELECT 1 FROM media.session_leg_authority_events
            WHERE event_id='leg-end-before-current-fence-068')
 AND NOT EXISTS(SELECT 1 FROM media.session_leg_rtcp_observations
                WHERE observation_id='rtcp-before-current-fence-068')
 AND NOT EXISTS(SELECT 1 FROM media.session_leg_quality_observations
                WHERE observation_id IN(
                 'rtcp-before-current-fence-068',
                 'quality-before-current-fence-068')),
 'pre-fence authority and telemetry attacks create no journal or projection rows');

SELECT set_config('test.m68_stale_rtcp',(
 current_setting('test.m68_rtcp')::jsonb||jsonb_build_object(
  'observation_id','rtcp-stale-leg-068','request_hash',repeat('f6',32),
  'source_binding_version',5,'node_token','node-upgrade-b','sequence',3,
  'window_started_at_nanos',current_setting('test.m68_fail_nanos')::bigint+1000,
  'window_started_at',media.lifecycle_nanos_rfc3339_v1(current_setting('test.m68_fail_nanos')::bigint+1000),
  'window_ended_at_nanos',current_setting('test.m68_fail_nanos')::bigint+1001000,
  'window_ended_at',media.lifecycle_nanos_rfc3339_v1(current_setting('test.m68_fail_nanos')::bigint+1001000)))::text,true);
SELECT set_config('test.m68_stale_quality',(
 current_setting('test.m68_stale_rtcp')::jsonb
 - ARRAY['fraction_lost_256','cumulative_packets_lost','highest_extended_sequence','interarrival_jitter_timestamp_units']::text[]
 ||jsonb_build_object('packet_loss_basis_points',100,'jitter_milliseconds',10,
  'bitrate_bits_per_second',80000000,'source_kind','authenticated_rtcp',
  'source_rtcp_observation_id','rtcp-stale-leg-068'))::text,true);
SELECT set_config('test.m68_stale_quality_start_time',
 media.lifecycle_nanos_rfc3339_v1(current_setting('test.m68_fail_nanos')::bigint+2000),true);
SELECT set_config('test.m68_stale_quality_end_time',
 media.lifecycle_nanos_rfc3339_v1(current_setting('test.m68_fail_nanos')::bigint+1002000),true);
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_rtcp_observation_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','rtcp-stale-leg-068',repeat('f6',32),
  current_setting('test.m68_stale_rtcp')::jsonb,current_setting('test.m68_stale_quality')::jsonb,
  clock_timestamp())
$sql$,'23514','media leg telemetry fence conflict',
 'new current fence cannot be paired with a stale authority event/hash leg');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_quality_observation_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','quality-stale-leg-068',repeat('f7',32),
  current_setting('test.m68_quality')::jsonb||jsonb_build_object(
   'observation_id','quality-stale-leg-068','request_hash',repeat('f7',32),
   'source_binding_version',5,'node_token','node-upgrade-b','sequence',3,
   'window_started_at_nanos',current_setting('test.m68_fail_nanos')::bigint+2000,
   'window_started_at',current_setting('test.m68_stale_quality_start_time'),
   'window_ended_at_nanos',current_setting('test.m68_fail_nanos')::bigint+1002000,
   'window_ended_at',current_setting('test.m68_stale_quality_end_time')),
  clock_timestamp())
$sql$,'23514','media leg telemetry fence conflict',
 'provider quality cannot bridge a stale leg to the new current fence');
RESET ROLE;
SELECT pg_temp.assert_true(
 (SELECT count(*)=1 FROM media.session_leg_rtcp_observations WHERE leg_id='leg-authority-a-068')
 AND (SELECT count(*)=2 FROM media.session_leg_quality_observations WHERE leg_id='leg-authority-a-068'),
 'stale-fence telemetry creates no journal rows');

SELECT set_config('test.m68_end_nanos',(current_setting('test.m68_fail_nanos')::bigint+2000000)::text,true);
SELECT set_config('test.m68_end_time',media.lifecycle_nanos_rfc3339_v1(current_setting('test.m68_end_nanos')::bigint),true);
SELECT set_config('test.m68_leg_ended',(
 current_setting('test.m68_leg_started')::jsonb||jsonb_build_object(
  'source_binding_version',7,'node_token','node-upgrade-c',
  'event_id','leg-end-a-068','request_hash',repeat('f8',32),
  'authority_evidence_sha256',repeat('a2',32),
  'leg_version',2,'event_kind','leg_ended',
  'occurred_at_nanos',current_setting('test.m68_end_nanos')::bigint,
  'occurred_at',current_setting('test.m68_end_time')))::text,true);
SELECT set_config('test.m68_end_received',clock_timestamp()::text,true);
SELECT set_config('test.m68_next_leg_time',
 media.lifecycle_nanos_rfc3339_v1(current_setting('test.m68_end_nanos')::bigint+1),true);
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
 (SELECT decision='applied' AND leg_document->>'state'='ended'
  FROM media.apply_session_leg_authority_v1(
   '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
   'leg-authority-a-068','leg-end-a-068',repeat('f8',32),
   current_setting('test.m68_leg_ended')::jsonb,
   current_setting('test.m68_end_received')::timestamptz)),
 'current-fence authority can close the stale pre-failover leg');

SELECT set_config('test.m68_leg_next',(
 current_setting('test.m68_leg_started')::jsonb||jsonb_build_object(
  'source_binding_version',7,'node_token','node-upgrade-c',
  'leg_id','leg-authority-next-068','event_id','leg-start-next-068',
  'request_hash',repeat('f9',32),'generation',2,'ssrc_token',repeat('ba',32),
  'occurred_at_nanos',current_setting('test.m68_end_nanos')::bigint+1,
  'occurred_at',current_setting('test.m68_next_leg_time')))::text,true);
SELECT pg_temp.assert_true(
 (SELECT decision='applied' AND leg_document->>'generation'='2'
  FROM media.apply_session_leg_authority_v1(
   '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
   'leg-authority-next-068','leg-start-next-068',repeat('f9',32),
   current_setting('test.m68_leg_next')::jsonb,clock_timestamp())),
 'ended generation one permits exactly the authority-supplied generation two leg');

SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_rtcp_observation_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','rtcp-after-leg-end-068',repeat('fa',32),
  current_setting('test.m68_stale_rtcp')::jsonb||jsonb_build_object(
   'observation_id','rtcp-after-leg-end-068','request_hash',repeat('fa',32),
   'source_binding_version',7,'node_token','node-upgrade-c',
   'leg_authority_event_id','leg-end-a-068','leg_authority_request_hash',repeat('f8',32),
   'leg_version',2,'authority_evidence_sha256',repeat('a2',32)),
  current_setting('test.m68_stale_quality')::jsonb||jsonb_build_object(
   'observation_id','rtcp-after-leg-end-068','request_hash',repeat('fa',32),
   'source_rtcp_observation_id','rtcp-after-leg-end-068',
   'source_binding_version',7,'node_token','node-upgrade-c',
   'leg_authority_event_id','leg-end-a-068','leg_authority_request_hash',repeat('f8',32),
   'leg_version',2,'authority_evidence_sha256',repeat('a2',32)),
  clock_timestamp())
$sql$,'23514','media leg telemetry fence conflict',
 'RTCP cannot be appended outside the ended leg lifetime');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_quality_observation_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','quality-after-leg-end-068',repeat('fb',32),
  current_setting('test.m68_quality')::jsonb||jsonb_build_object(
   'observation_id','quality-after-leg-end-068','request_hash',repeat('fb',32),
   'source_binding_version',7,'node_token','node-upgrade-c',
   'leg_authority_event_id','leg-end-a-068','leg_authority_request_hash',repeat('f8',32),
   'leg_version',2,'sequence',3,'authority_evidence_sha256',repeat('a2',32)),
  clock_timestamp())
$sql$,'23514','media leg telemetry fence conflict',
 'provider quality cannot be appended outside the ended leg lifetime');

RESET ROLE;
CREATE TEMP TABLE m68_post_end_replay_snapshot ON COMMIT DROP AS
SELECT md5(jsonb_build_object(
 'authority',(SELECT jsonb_agg(to_jsonb(e) ORDER BY event_id) FROM media.session_leg_authority_events e WHERE e.leg_id='leg-authority-a-068'),
 'leg',(SELECT to_jsonb(l) FROM media.session_legs l WHERE l.leg_id='leg-authority-a-068'),
 'rtcp_observations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY observation_id) FROM media.session_leg_rtcp_observations o WHERE o.leg_id='leg-authority-a-068'),
 'rtcp',(SELECT to_jsonb(r) FROM media.session_leg_rtcp r WHERE r.leg_id='leg-authority-a-068'),
 'quality_observations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY observation_id) FROM media.session_leg_quality_observations o WHERE o.leg_id='leg-authority-a-068'),
 'quality',(SELECT to_jsonb(q) FROM media.session_leg_quality q WHERE q.leg_id='leg-authority-a-068'))::text) digest;
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
 (SELECT decision='replay' FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','leg-start-a-068',repeat('c1',32),
  current_setting('test.m68_leg_started')::jsonb,
  current_setting('test.m68_leg_received')::timestamptz)),
 'historical start exact replay survives failover and end');
SELECT pg_temp.assert_true(
 (SELECT decision='replay' FROM media.apply_session_leg_rtcp_observation_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','rtcp-a-068',repeat('e1',32),
  current_setting('test.m68_rtcp')::jsonb,current_setting('test.m68_rtcp_quality')::jsonb,
  current_setting('test.m68_rtcp_received')::timestamptz)),
 'historical RTCP exact replay survives failover and end');
SELECT pg_temp.assert_true(
 (SELECT decision='replay' FROM media.apply_session_leg_quality_observation_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','quality-provider-a-068',repeat('e3',32),
  current_setting('test.m68_quality')::jsonb,
  current_setting('test.m68_quality_received')::timestamptz)),
 'historical provider quality exact replay survives failover and end');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','leg-start-a-068',repeat('c1',32),
  jsonb_set(current_setting('test.m68_leg_started')::jsonb,
   '{authority_evidence_sha256}',to_jsonb(repeat('d1',32))),
  current_setting('test.m68_leg_received')::timestamptz)
$sql$,'23514','media leg authority exact replay conflict',
 'post-ended divergent authority remains a conflict');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_rtcp_observation_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','rtcp-a-068',repeat('e1',32),
  jsonb_set(current_setting('test.m68_rtcp')::jsonb,'{fraction_lost_256}','4'),
  current_setting('test.m68_rtcp_quality')::jsonb,
  current_setting('test.m68_rtcp_received')::timestamptz)
$sql$,'23514','media leg RTCP exact replay conflict',
 'post-ended divergent RTCP remains a conflict');
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_quality_observation_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','quality-provider-a-068',repeat('e3',32),
  jsonb_set(current_setting('test.m68_quality')::jsonb,'{jitter_milliseconds}','13'),
  current_setting('test.m68_quality_received')::timestamptz)
$sql$,'23514','media leg quality exact replay conflict',
 'post-ended divergent quality remains a conflict');
RESET ROLE;
SELECT pg_temp.assert_true(
 (SELECT digest FROM m68_post_end_replay_snapshot)=md5(jsonb_build_object(
  'authority',(SELECT jsonb_agg(to_jsonb(e) ORDER BY event_id) FROM media.session_leg_authority_events e WHERE e.leg_id='leg-authority-a-068'),
  'leg',(SELECT to_jsonb(l) FROM media.session_legs l WHERE l.leg_id='leg-authority-a-068'),
  'rtcp_observations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY observation_id) FROM media.session_leg_rtcp_observations o WHERE o.leg_id='leg-authority-a-068'),
  'rtcp',(SELECT to_jsonb(r) FROM media.session_leg_rtcp r WHERE r.leg_id='leg-authority-a-068'),
  'quality_observations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY observation_id) FROM media.session_leg_quality_observations o WHERE o.leg_id='leg-authority-a-068'),
  'quality',(SELECT to_jsonb(q) FROM media.session_leg_quality q WHERE q.leg_id='leg-authority-a-068'))::text),
 'exact delayed replays and conflicts are byte-stable');
SET LOCAL ROLE svc_media_gateway;

SELECT pg_temp.assert_true(
 (SELECT jsonb_array_length(legs_document)=2
   AND legs_document->0->>'leg_id'='leg-authority-a-068'
   AND legs_document->0->>'state'='ended'
   AND legs_document->1->>'leg_id'='leg-authority-next-068'
   AND legs_document->1->>'generation'='2'
  FROM media.lookup_session_legs_v1(
   '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013')),
 'leg lookup is a deterministic direction/media/generation/leg-id JSON array');
SELECT pg_temp.assert_true(
 (SELECT leg_document->>'state'='ended'
   AND leg_document->>'authority_evidence_sha256'=repeat('a2',32)
   AND quality_document IS NOT NULL AND latest_quality_observation_document IS NOT NULL
   AND latest_quality_observation_document->>'authority_evidence_sha256'=repeat('a1',32)
   AND (latest_quality_observation_document->>'window_ended_at_nanos')::bigint
       <= (leg_document->>'leg_watermark_nanos')::bigint
   AND rtcp_document IS NOT NULL AND latest_rtcp_observation_document IS NOT NULL
   AND latest_rtcp_observation_document->>'authority_evidence_sha256'=repeat('a1',32)
   AND (latest_rtcp_observation_document->>'window_ended_at_nanos')::bigint
       <= (leg_document->>'leg_watermark_nanos')::bigint
  FROM media.lookup_session_leg_telemetry_v1(
   '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
   'leg-authority-a-068')),
 'strict leg telemetry lookup returns exact projection plus latest provenance pairs');
SELECT pg_temp.assert_true(
 (SELECT leg_document->>'state'='active' AND quality_document IS NULL
   AND latest_quality_observation_document IS NULL AND rtcp_document IS NULL
   AND latest_rtcp_observation_document IS NULL
  FROM media.lookup_session_leg_telemetry_v1(
   '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
   'leg-authority-next-068')),
 'telemetry lookup preserves SQL NULL pairs for a leg without observations');
SELECT pg_temp.assert_sqlstate($sql$
 SELECT * FROM media.lookup_session_leg_telemetry_v1(
  '40000000-0000-4000-8000-00000000000a','a6680000-0000-4000-8000-000000000013',
  'missing-leg-068')
$sql$,'P0002','strict telemetry lookup distinguishes a missing leg');
RESET ROLE;

-- More than 256 legs must fail before aggregation or integrity iteration.
-- Replica mode is scoped to this savepoint and only builds an owner attack
-- fixture; the whole fixture is rolled back immediately after the assertion.
SAVEPOINT m68_resource_limit;
SET LOCAL session_replication_role=replica;
WITH seed AS (
 SELECT e.* FROM media.session_leg_authority_events e
 WHERE e.event_id='leg-end-a-068'
)
INSERT INTO media.session_leg_authority_events
SELECT populated.*
FROM seed
CROSS JOIN pg_catalog.generate_series(1,255) AS series(g)
CROSS JOIN LATERAL pg_catalog.jsonb_populate_record(
 NULL::media.session_leg_authority_events,
 pg_catalog.to_jsonb(seed)||pg_catalog.jsonb_build_object(
  'event_id',pg_catalog.format('resource-event-%s',
    pg_catalog.lpad(g::text,3,'0')),
  'leg_id',pg_catalog.format('resource-leg-%s',
    pg_catalog.lpad(g::text,3,'0')),
  'request_hash',pg_catalog.lpad(pg_catalog.to_hex(g),64,'a'),
  'generation',1000+g)
) AS populated;
WITH seed AS (
 SELECT l.* FROM media.session_legs l
 WHERE l.leg_id='leg-authority-a-068'
)
INSERT INTO media.session_legs
SELECT populated.*
FROM seed
CROSS JOIN pg_catalog.generate_series(1,255) AS series(g)
CROSS JOIN LATERAL pg_catalog.jsonb_populate_record(
 NULL::media.session_legs,
 pg_catalog.to_jsonb(seed)||pg_catalog.jsonb_build_object(
  'leg_id',pg_catalog.format('resource-leg-%s',
    pg_catalog.lpad(g::text,3,'0')),
  'last_authority_event_id',pg_catalog.format('resource-event-%s',
    pg_catalog.lpad(g::text,3,'0')),
  'last_authority_request_hash',
    pg_catalog.lpad(pg_catalog.to_hex(g),64,'a'),
  'generation',1000+g)
) AS populated;
SET LOCAL session_replication_role=origin;
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.lookup_session_legs_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013')
$sql$,'54000','session legs lookup resource limit exceeded',
 '257-leg lookup fails before aggregate allocation');
RESET ROLE;
ROLLBACK TO SAVEPOINT m68_resource_limit;
SELECT pg_temp.assert_true(
 (SELECT count(*)=2 FROM media.session_legs
  WHERE session_id='a6680000-0000-4000-8000-000000000013')
 AND NOT EXISTS(
  SELECT 1 FROM media.session_leg_authority_events
   WHERE event_id LIKE 'resource-event-%'),
 'resource-limit attack rolls back every synthetic owner fixture row');

-- A durable authenticated 065 termination transition makes the binding ending
-- while the latest authenticated 067 lifecycle remains active. Fresh starts
-- must still fail closed, without invalidating historical exact replay.
SELECT set_config('test.m68_terminal_nanos',
 (current_setting('test.m68_end_nanos')::bigint+5000000)::text,true);
SELECT set_config('test.m68_terminal_time',
 media.lifecycle_nanos_rfc3339_v1(
  current_setting('test.m68_terminal_nanos')::bigint),true);
SELECT set_config('test.m68_terminal_binding',binding_document::text,true)
FROM media.xms_session_bindings
WHERE session_id='a6680000-0000-4000-8000-000000000013';
SELECT set_config('test.m68_terminal_end_target',(
 (current_setting('test.m68_terminal_binding')::jsonb
  - ARRAY['schema_version','version','last_confirmed_state']::text[])
 ||jsonb_build_object(
   'session',
   (current_setting('test.m68_terminal_binding')::jsonb->'session')
    - ARRAY[
       'deployment_epoch','site_id','state','node_token','failover_count',
       'updated_at','ended_at','observed_duration_seconds',
       'termination_code','reconciliation_required'
      ]::text[]))::text,true);
SELECT set_config('test.m68_terminal_end_request',jsonb_build_object(
 'schema_version',1,
 'tenant_id','40000000-0000-4000-8000-00000000000a',
 'aggregate_id','a6680000-0000-4000-8000-000000000013',
 'idempotency_key','termination-068','request_hash',repeat('db',32),
 'deployment_id','30000000-0000-4000-8000-000000000001',
 'deployment_epoch',7,'site_id','site-primary',
 'provider_id','dialogic_xms',
 'profile_id','dialogic_xms_2_public_call_resource',
 'session_id','a6680000-0000-4000-8000-000000000013',
 'termination_reason','normal',
 'binding',current_setting('test.m68_terminal_end_target')::jsonb)::text,true);
SELECT set_config('test.m68_terminal_ending_binding',
 jsonb_set(jsonb_set(jsonb_set(
  current_setting('test.m68_terminal_binding')::jsonb,
  '{version}','8'),'{session,state}','"ending"'),
  '{session,updated_at}',
  to_jsonb(current_setting('test.m68_terminal_time')))::text,true);
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
 (SELECT decision='execute'
       AND effect_binding_document=
           current_setting('test.m68_terminal_binding')::jsonb
  FROM media.claim_xms_effect_v1(
   '40000000-0000-4000-8000-00000000000a','site-primary',7,
   'dialogic_xms','dialogic_xms_2_public_call_resource','end',
   'a6680000-0000-4000-8000-000000000013',
   'termination-068',repeat('db',32),
   current_setting('test.m68_terminal_end_request')::jsonb,
   current_setting('test.m68_terminal_binding')::jsonb,
   clock_timestamp())),
 'durable End claim captures the exact current binding before termination');
SELECT pg_temp.assert_true(
 media.advance_xms_binding_v1(
  '40000000-0000-4000-8000-00000000000a','site-primary',7,
  'dialogic_xms','dialogic_xms_2_public_call_resource',
  'a6680000-0000-4000-8000-000000000013',7,
  'termination',repeat('db',32),
  current_setting('test.m68_terminal_ending_binding')::jsonb,
  current_setting('test.m68_terminal_nanos')::bigint,
  NULL,clock_timestamp()),
 'authenticated termination advances binding to ending with a newer watermark');
RESET ROLE;
SELECT pg_temp.assert_true(
 (SELECT version=8
       AND binding_document#>>'{session,state}'='ending'
       AND lifecycle_watermark_nanos=
           current_setting('test.m68_terminal_nanos')::bigint
  FROM media.xms_session_bindings
  WHERE session_id='a6680000-0000-4000-8000-000000000013')
 AND (SELECT confirmed_state='active' AND last_source_applied_version=7
       AND lifecycle_watermark_nanos=
           current_setting('test.m68_fail_nanos')::bigint
      FROM media.session_lifecycle
      WHERE session_id='a6680000-0000-4000-8000-000000000013'),
 'termination changes binding state/watermark without fabricating a lifecycle event');

SELECT set_config('test.m68_terminal_leg',(
 current_setting('test.m68_leg_started')::jsonb||jsonb_build_object(
  'source_binding_version',8,'node_token','node-upgrade-c',
  'leg_id','leg-start-terminal-068','event_id','leg-start-terminal-068',
  'request_hash',repeat('dc',32),
  'authority_evidence_sha256',repeat('dd',32),
  'generation',1,'direction','answerer_to_offerer',
  'source_endpoint_role','answerer','ssrc_token',repeat('de',32),
  'occurred_at_nanos',
    current_setting('test.m68_terminal_nanos')::bigint+1,
  'occurred_at',media.lifecycle_nanos_rfc3339_v1(
    current_setting('test.m68_terminal_nanos')::bigint+1)))::text,true);
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate_message($sql$
 SELECT * FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013',
  'leg-start-terminal-068','leg-start-terminal-068',repeat('dc',32),
  current_setting('test.m68_terminal_leg')::jsonb,clock_timestamp())
$sql$,'23514','media leg authority fence conflict',
 'fresh leg start is forbidden once the authenticated binding is ending');
SELECT pg_temp.assert_true(
 (SELECT decision='replay' FROM media.apply_session_leg_authority_v1(
  '40000000-0000-4000-8000-00000000000a',
  'a6680000-0000-4000-8000-000000000013',
  'leg-authority-a-068','leg-start-a-068',repeat('c1',32),
  current_setting('test.m68_leg_started')::jsonb,
  current_setting('test.m68_leg_received')::timestamptz)),
 'historical authority exact replay remains valid after termination');
SELECT pg_temp.assert_true(
 (SELECT decision='replay'
  FROM media.apply_session_leg_rtcp_observation_v1(
   '40000000-0000-4000-8000-00000000000a',
   'a6680000-0000-4000-8000-000000000013',
   'leg-authority-a-068','rtcp-a-068',repeat('e1',32),
   current_setting('test.m68_rtcp')::jsonb,
   current_setting('test.m68_rtcp_quality')::jsonb,
   current_setting('test.m68_rtcp_received')::timestamptz)),
 'historical RTCP exact replay remains valid after termination');
SELECT pg_temp.assert_true(
 (SELECT decision='replay'
  FROM media.apply_session_leg_quality_observation_v1(
   '40000000-0000-4000-8000-00000000000a',
   'a6680000-0000-4000-8000-000000000013',
   'leg-authority-a-068','quality-provider-a-068',repeat('e3',32),
   current_setting('test.m68_quality')::jsonb,
   current_setting('test.m68_quality_received')::timestamptz)),
 'historical provider quality exact replay remains valid after termination');
RESET ROLE;
SELECT pg_temp.assert_true(
 NOT EXISTS(
  SELECT 1 FROM media.session_leg_authority_events
   WHERE event_id='leg-start-terminal-068')
 AND NOT EXISTS(
  SELECT 1 FROM media.session_legs
   WHERE leg_id='leg-start-terminal-068'),
 'terminal fresh-start rejection creates no authority journal or leg projection');

SELECT pg_temp.assert_true(
 (SELECT count(*)=2 AND count(*) FILTER(WHERE state='active')=1
    AND max(generation)=2 FROM media.session_legs
    WHERE session_id='a6680000-0000-4000-8000-000000000013'
      AND direction='offerer_to_answerer' AND media_kind='audio'),
 'one active leg per dimension and monotonic replacement generation survive all attacks');
SELECT pg_temp.assert_true(
 (SELECT s.ledger_transactions=(SELECT count(*) FROM billing.ledger_transactions)
       AND s.wallet_holds=(SELECT count(*) FROM billing.wallet_holds)
       AND s.provider_cdrs=(SELECT count(*) FROM billing.provider_cdrs)
  FROM m68_finance_snapshot s)
 AND NOT EXISTS(
  SELECT 1 FROM messaging.outbox
   WHERE aggregate_id='a6680000-0000-4000-8000-000000000012'
     AND topic='media.cdr_received.v1'),
 'leg and RTP/RTCP telemetry creates no CDR, billing, wallet, or CDR-outbox side effect');
ROLLBACK;

BEGIN;
SET LOCAL session_replication_role=replica;
DELETE FROM media.session_leg_quality WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_leg_quality_observations WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_leg_rtcp WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_leg_rtcp_observations WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_legs WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_leg_authority_events WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_quality WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_quality_observations WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_lifecycle WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_lifecycle_events WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.xms_provider_events WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.xms_session_bindings WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.xms_effect_operations WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_attempts WHERE source_action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.sessions WHERE source_action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.reconciliation_items WHERE action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.semantic_quarantines WHERE action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.session_actions WHERE id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.delivery_intents WHERE id='a6680000-0000-4000-8000-000000000011';
DELETE FROM media.dmd_trigger_receipts WHERE id='a6680000-0000-4000-8000-000000000010';
DELETE FROM media.identity_registry WHERE action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM messaging.outbox WHERE aggregate_id='a6680000-0000-4000-8000-000000000012';
COMMIT;















