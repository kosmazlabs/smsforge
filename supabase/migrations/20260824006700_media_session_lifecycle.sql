BEGIN;
SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='60s';
DO $$ BEGIN
 IF to_regclass('media.xms_provider_events') IS NULL OR to_regclass('media.sessions') IS NULL
 OR to_regrole('owner_media') IS NULL OR to_regrole('svc_media_gateway') IS NULL THEN RAISE EXCEPTION '067 requires 065 and 066'; END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=session_user AND (rolsuper OR rolbypassrls)) THEN RAISE EXCEPTION '067 backfill requires elevated migration session_user'; END IF;
END; $$;
LOCK TABLE media.xms_provider_events IN SHARE ROW EXCLUSIVE MODE;
SET LOCAL ROLE owner_media;

CREATE TABLE media.session_lifecycle_events(
 deployment_id uuid NOT NULL,tenant_id uuid NOT NULL,provider_id text NOT NULL,profile_id text NOT NULL,event_id text NOT NULL,
 session_id uuid NOT NULL,request_hash text NOT NULL,applied_version bigint NOT NULL,event_type text NOT NULL,
 occurred_at_nanos bigint NOT NULL,occurred_at text NOT NULL,site_id text NOT NULL,deployment_epoch bigint NOT NULL,
 normalized_state text NOT NULL,node_token text,duration_seconds bigint,termination_code text,received_at timestamptz NOT NULL,
 PRIMARY KEY(deployment_id,tenant_id,provider_id,profile_id,event_id),
 UNIQUE(deployment_id,tenant_id,session_id,applied_version),
 FOREIGN KEY(deployment_id,tenant_id,session_id) REFERENCES media.sessions(deployment_id,tenant_id,id) ON UPDATE RESTRICT ON DELETE RESTRICT,
 FOREIGN KEY(deployment_id,tenant_id,provider_id,profile_id,event_id) REFERENCES media.xms_provider_events(deployment_id,tenant_id,provider_id,profile_id,event_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
 CHECK(COALESCE(media.xms_valid_opaque_text(provider_id) AND media.xms_valid_opaque_text(profile_id) AND media.xms_valid_opaque_text(event_id)
  AND media.xms_valid_sha256_text(request_hash) AND applied_version>=2 AND event_type IN('session_established','session_ended','node_failover')
  AND occurred_at_nanos>0 AND media.xms_timestamp_nanos(occurred_at)=occurred_at_nanos AND site_id~'^[a-z][a-z0-9-]{2,62}$' AND deployment_epoch>=1
  AND ((event_type='session_established' AND normalized_state='active' AND node_token IS NULL AND duration_seconds IS NULL AND termination_code IS NULL)
   OR(event_type='node_failover' AND normalized_state='active' AND node_token IS NOT NULL AND media.xms_valid_opaque_text(node_token) AND duration_seconds IS NULL AND termination_code IS NULL)
   OR(event_type='session_ended' AND normalized_state='ended' AND node_token IS NULL AND duration_seconds IS NOT NULL AND duration_seconds BETWEEN 0 AND 604800 AND termination_code IS NOT NULL AND termination_code IN('normal','remote_hangup','media_failure','node_failure')))
  AND pg_catalog.isfinite(received_at),false))
);
CREATE TABLE media.session_lifecycle(
 deployment_id uuid NOT NULL,tenant_id uuid NOT NULL,session_id uuid NOT NULL,provider_id text NOT NULL,profile_id text NOT NULL,
 confirmed_state text NOT NULL,confirmed_rank smallint NOT NULL,last_source_event_id text NOT NULL,last_source_event_type text NOT NULL,
 last_source_request_hash text NOT NULL,last_source_applied_version bigint NOT NULL,
 lifecycle_watermark_nanos bigint NOT NULL,lifecycle_confirmed_at text NOT NULL,site_id text NOT NULL,deployment_epoch bigint NOT NULL,
 node_token text,failover_count bigint NOT NULL,ended_at text,duration_seconds bigint,termination_code text,created_at timestamptz NOT NULL,updated_at timestamptz NOT NULL,
 PRIMARY KEY(deployment_id,tenant_id,session_id),
 FOREIGN KEY(deployment_id,tenant_id,session_id) REFERENCES media.sessions(deployment_id,tenant_id,id) ON UPDATE RESTRICT ON DELETE RESTRICT,
 FOREIGN KEY(deployment_id,tenant_id,provider_id,profile_id,last_source_event_id) REFERENCES media.session_lifecycle_events(deployment_id,tenant_id,provider_id,profile_id,event_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
 CHECK(COALESCE(media.xms_valid_opaque_text(provider_id) AND media.xms_valid_opaque_text(profile_id) AND confirmed_state IN('active','ended')
  AND ((confirmed_state='active' AND confirmed_rank=2 AND ended_at IS NULL AND duration_seconds IS NULL AND termination_code IS NULL)
   OR(confirmed_state='ended' AND confirmed_rank=3 AND ended_at IS NOT NULL AND media.xms_timestamp_nanos(ended_at)=lifecycle_watermark_nanos AND duration_seconds IS NOT NULL AND duration_seconds BETWEEN 0 AND 604800 AND termination_code IS NOT NULL AND termination_code IN('normal','remote_hangup','media_failure','node_failure')))
  AND ((confirmed_state='active' AND last_source_event_type IN('session_established','node_failover')) OR (confirmed_state='ended' AND last_source_event_type='session_ended'))
  AND media.xms_valid_opaque_text(last_source_event_id) AND last_source_event_type IN('session_established','session_ended','node_failover')
  AND media.xms_valid_sha256_text(last_source_request_hash) AND last_source_applied_version>=2
  AND lifecycle_watermark_nanos>0 AND media.xms_timestamp_nanos(lifecycle_confirmed_at)=lifecycle_watermark_nanos
  AND site_id~'^[a-z][a-z0-9-]{2,62}$' AND deployment_epoch>=1 AND (node_token IS NULL OR media.xms_valid_opaque_text(node_token))
  AND failover_count>=0 AND ((failover_count=0 AND node_token IS NULL) OR (failover_count>0 AND node_token IS NOT NULL))
  AND pg_catalog.isfinite(created_at) AND pg_catalog.isfinite(updated_at) AND updated_at>=created_at,false))
);
CREATE INDEX session_lifecycle_events_order_idx ON media.session_lifecycle_events(deployment_id,tenant_id,session_id,applied_version,event_id);
CREATE INDEX session_lifecycle_state_idx ON media.session_lifecycle(deployment_id,tenant_id,confirmed_state,updated_at,session_id);
ALTER TABLE media.session_lifecycle_events ENABLE ROW LEVEL SECURITY; ALTER TABLE media.session_lifecycle_events FORCE ROW LEVEL SECURITY;
ALTER TABLE media.session_lifecycle ENABLE ROW LEVEL SECURITY; ALTER TABLE media.session_lifecycle FORCE ROW LEVEL SECURITY;
CREATE POLICY lifecycle_events_owner ON media.session_lifecycle_events FOR ALL TO owner_media USING(media.context_matches(deployment_id,tenant_id)) WITH CHECK(media.context_matches(deployment_id,tenant_id));
CREATE POLICY lifecycle_owner ON media.session_lifecycle FOR ALL TO owner_media USING(media.context_matches(deployment_id,tenant_id)) WITH CHECK(media.context_matches(deployment_id,tenant_id));

CREATE FUNCTION media.lifecycle_nanos_rfc3339_v1(n bigint) RETURNS text LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER SET search_path='' SET TimeZone='UTC' AS $$
 SELECT to_char('1970-01-01 00:00:00+00'::timestamptz + ((n/1000000000)::text||' seconds')::interval,'YYYY-MM-DD"T"HH24:MI:SS')||'.'||lpad((n%1000000000)::text,9,'0')||'Z'
$$;
CREATE FUNCTION media.session_lifecycle_event_document_v1(v media.session_lifecycle_events) RETURNS jsonb LANGUAGE sql STABLE STRICT SECURITY INVOKER SET search_path='' SET TimeZone='UTC' AS $$
 SELECT jsonb_build_object('schema_version',1,'deployment_id',v.deployment_id,'tenant_id',v.tenant_id,'session_id',v.session_id,'provider_id',v.provider_id,'profile_id',v.profile_id,'source_event_id',v.event_id,'source_request_hash',v.request_hash,'source_applied_version',v.applied_version,'event_type',v.event_type,'occurred_at_nanos',v.occurred_at_nanos,'occurred_at',v.occurred_at,'observed_site_id',v.site_id,'observed_deployment_epoch',v.deployment_epoch,'session_state',v.normalized_state,'node_token',to_jsonb(v.node_token),'observed_duration_seconds',to_jsonb(v.duration_seconds),'termination_code',to_jsonb(v.termination_code),'received_at',v.received_at)
$$;
CREATE FUNCTION media.session_lifecycle_document_v1(v media.session_lifecycle) RETURNS jsonb LANGUAGE sql STABLE STRICT SECURITY INVOKER SET search_path='' SET TimeZone='UTC' AS $$
 SELECT jsonb_build_object('schema_version',1,'deployment_id',v.deployment_id,'tenant_id',v.tenant_id,'session_id',v.session_id,'provider_id',v.provider_id,'profile_id',v.profile_id,'confirmed_state',v.confirmed_state,'confirmed_rank',v.confirmed_rank,'last_event_type',v.last_source_event_type,'last_source_event_id',v.last_source_event_id,'last_source_request_hash',v.last_source_request_hash,'last_source_applied_version',v.last_source_applied_version,'lifecycle_watermark_nanos',v.lifecycle_watermark_nanos,'confirmed_at',v.lifecycle_confirmed_at,'observed_site_id',v.site_id,'observed_deployment_epoch',v.deployment_epoch,'node_token',to_jsonb(v.node_token),'failover_count',v.failover_count,'ended_at',to_jsonb(v.ended_at),'observed_duration_seconds',to_jsonb(v.duration_seconds),'termination_code',to_jsonb(v.termination_code),'created_at',v.created_at,'updated_at',v.updated_at)
$$;
CREATE FUNCTION media.expected_session_lifecycle_event_v1(src media.xms_provider_events) RETURNS jsonb LANGUAGE sql STABLE STRICT SECURITY INVOKER SET search_path='' SET TimeZone='UTC' AS $$
 SELECT jsonb_build_object('schema_version',1,'deployment_id',src.deployment_id,'tenant_id',src.tenant_id,'session_id',src.session_id,'provider_id',src.provider_id,'profile_id',src.profile_id,'source_event_id',src.event_id,'source_request_hash',src.request_hash,'source_applied_version',src.applied_version,'event_type',src.event_type,'occurred_at_nanos',src.occurred_at_nanos,'occurred_at',media.lifecycle_nanos_rfc3339_v1(src.occurred_at_nanos),'observed_site_id',src.event_document->>'site_id','observed_deployment_epoch',(src.event_document->>'deployment_epoch')::bigint,'session_state',CASE WHEN src.event_type='session_ended' THEN 'ended' ELSE 'active' END,'node_token',CASE WHEN src.event_type='node_failover' THEN to_jsonb(src.event_document->>'node_token') ELSE 'null'::jsonb END,'observed_duration_seconds',CASE WHEN src.event_type='session_ended' THEN to_jsonb((src.event_document->>'duration_seconds')::bigint) ELSE 'null'::jsonb END,'termination_code',CASE WHEN src.event_type='session_ended' THEN to_jsonb(src.event_document->>'termination_code') ELSE 'null'::jsonb END,'received_at',src.applied_at)
$$;
CREATE FUNCTION media.expected_session_lifecycle_v1(p_deployment uuid,p_tenant uuid,p_session uuid) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path='' SET TimeZone='UTC' AS $$
DECLARE e media.session_lifecycle_events%ROWTYPE; first_at timestamptz; last_at timestamptz; fail_count bigint; retained_node text;
BEGIN
 SELECT * INTO e FROM media.session_lifecycle_events WHERE deployment_id=p_deployment AND tenant_id=p_tenant AND session_id=p_session ORDER BY applied_version DESC,event_id DESC LIMIT 1;
 IF NOT FOUND THEN RETURN NULL; END IF;
 SELECT min(received_at),max(received_at),count(*) FILTER(WHERE event_type='node_failover') INTO first_at,last_at,fail_count FROM media.session_lifecycle_events WHERE deployment_id=p_deployment AND tenant_id=p_tenant AND session_id=p_session;
 SELECT node_token INTO retained_node FROM media.session_lifecycle_events WHERE deployment_id=p_deployment AND tenant_id=p_tenant AND session_id=p_session AND event_type='node_failover' ORDER BY applied_version DESC,event_id DESC LIMIT 1;
 RETURN jsonb_build_object('schema_version',1,'deployment_id',e.deployment_id,'tenant_id',e.tenant_id,'session_id',e.session_id,'provider_id',e.provider_id,'profile_id',e.profile_id,'confirmed_state',e.normalized_state,'confirmed_rank',CASE WHEN e.normalized_state='ended' THEN 3 ELSE 2 END,'last_event_type',e.event_type,'last_source_event_id',e.event_id,'last_source_request_hash',e.request_hash,'last_source_applied_version',e.applied_version,'lifecycle_watermark_nanos',e.occurred_at_nanos,'confirmed_at',e.occurred_at,'observed_site_id',e.site_id,'observed_deployment_epoch',e.deployment_epoch,'node_token',to_jsonb(retained_node),'failover_count',fail_count,'ended_at',CASE WHEN e.normalized_state='ended' THEN to_jsonb(e.occurred_at) ELSE 'null'::jsonb END,'observed_duration_seconds',to_jsonb(e.duration_seconds),'termination_code',to_jsonb(e.termination_code),'created_at',first_at,'updated_at',last_at);
END; $$;
CREATE FUNCTION media.verify_session_lifecycle_source_v1(src media.xms_provider_events) RETURNS void LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path='' AS $lifecycle$
DECLARE binding media.xms_session_bindings%ROWTYPE; expected_node text; reconstructed_binding jsonb;
BEGIN
 SELECT * INTO STRICT binding FROM media.xms_session_bindings WHERE deployment_id=src.deployment_id AND tenant_id=src.tenant_id AND session_id=src.session_id;
 IF binding.provider_id IS DISTINCT FROM src.provider_id OR binding.profile_id IS DISTINCT FROM src.profile_id
 OR binding.created_binding_document IS NULL OR binding.binding_document IS NULL
 OR binding.created_binding_document#>>'{session,deployment_id}' IS DISTINCT FROM src.deployment_id::text OR binding.created_binding_document#>>'{session,tenant_id}' IS DISTINCT FROM src.tenant_id::text
 OR binding.created_binding_document#>>'{session,session_id}' IS DISTINCT FROM src.session_id::text OR binding.created_binding_document#>>'{session,provider_id}' IS DISTINCT FROM src.provider_id OR binding.created_binding_document#>>'{session,profile_id}' IS DISTINCT FROM src.profile_id
 OR binding.binding_document#>>'{session,deployment_id}' IS DISTINCT FROM src.deployment_id::text OR binding.binding_document#>>'{session,tenant_id}' IS DISTINCT FROM src.tenant_id::text
 OR binding.binding_document#>>'{session,session_id}' IS DISTINCT FROM src.session_id::text OR binding.binding_document#>>'{session,provider_id}' IS DISTINCT FROM src.provider_id OR binding.binding_document#>>'{session,profile_id}' IS DISTINCT FROM src.profile_id THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='lifecycle binding identity conflict';
 END IF;
 IF src.event_type='node_failover' THEN
  expected_node:=src.event_document->>'node_token';
 ELSE
  SELECT prior.event_document->>'node_token' INTO expected_node
    FROM media.xms_provider_events AS prior
   WHERE prior.deployment_id=src.deployment_id AND prior.tenant_id=src.tenant_id
     AND prior.provider_id=src.provider_id AND prior.profile_id=src.profile_id
     AND prior.session_id=src.session_id AND prior.event_type='node_failover'
     AND prior.applied_version<src.applied_version
   ORDER BY prior.applied_version DESC,prior.event_id DESC LIMIT 1;
  expected_node:=COALESCE(expected_node,binding.created_binding_document#>>'{session,node_token}');
 END IF;
 reconstructed_binding:=jsonb_set(binding.binding_document,'{session,node_token}',to_jsonb(expected_node),false);
 IF src.event_type NOT IN('session_established','session_ended','node_failover') OR media.xms_valid_document_v1(src.event_document,'event') IS NOT TRUE OR media.xms_valid_document_v1(src.result_document,'event_result') IS NOT TRUE
 OR src.event_document->>'deployment_id' IS DISTINCT FROM src.deployment_id::text OR src.event_document->>'tenant_id' IS DISTINCT FROM src.tenant_id::text OR src.event_document->>'provider_id' IS DISTINCT FROM src.provider_id OR src.event_document->>'profile_id' IS DISTINCT FROM src.profile_id
 OR src.event_document->>'session_id' IS DISTINCT FROM src.session_id::text OR src.event_document->>'aggregate_id' IS DISTINCT FROM src.session_id::text OR src.event_document->>'event_id' IS DISTINCT FROM src.event_id OR src.event_document->>'idempotency_key' IS DISTINCT FROM src.event_id
 OR src.event_document->>'request_hash' IS DISTINCT FROM src.request_hash OR src.event_document->>'type' IS DISTINCT FROM src.event_type OR media.xms_timestamp_nanos(src.event_document->>'occurred_at') IS DISTINCT FROM src.occurred_at_nanos
 OR src.result_document->>'event_id' IS DISTINCT FROM src.event_id OR src.result_document#>>'{session,tenant_id}' IS DISTINCT FROM src.tenant_id::text OR src.result_document#>>'{session,session_id}' IS DISTINCT FROM src.session_id::text
 OR src.result_document#>>'{session,event_id}' IS DISTINCT FROM src.event_id OR src.result_document#>>'{session,type}' IS DISTINCT FROM src.event_type OR src.result_document#>>'{session,state}' IS DISTINCT FROM (CASE WHEN src.event_type='session_ended' THEN 'ended' ELSE 'active' END)
 OR src.result_document#>>'{session,occurred_at}' IS DISTINCT FROM src.event_document->>'occurred_at' OR media.xms_timestamp_nanos(src.result_document#>>'{session,occurred_at}') IS DISTINCT FROM src.occurred_at_nanos
 OR media.xms_event_result_matches(src.result_document,src.event_document,reconstructed_binding) IS NOT TRUE THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='lifecycle source parity conflict'; END IF;
END; $lifecycle$;
CREATE FUNCTION media.guard_session_lifecycle_v1() RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path='' AS $$ BEGIN IF current_setting('app.media_lifecycle_writer',true) IS DISTINCT FROM 'on' THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='lifecycle tables are trigger-only'; END IF; RETURN NEW; END; $$;
CREATE FUNCTION media.reject_session_lifecycle_delete_v1() RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path='' AS $$ BEGIN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='lifecycle evidence is permanent'; END; $$;
CREATE TRIGGER lifecycle_events_guard BEFORE INSERT OR UPDATE ON media.session_lifecycle_events FOR EACH ROW EXECUTE FUNCTION media.guard_session_lifecycle_v1();
CREATE TRIGGER lifecycle_guard BEFORE INSERT OR UPDATE ON media.session_lifecycle FOR EACH ROW EXECUTE FUNCTION media.guard_session_lifecycle_v1();
CREATE TRIGGER lifecycle_events_no_delete BEFORE DELETE ON media.session_lifecycle_events FOR EACH ROW EXECUTE FUNCTION media.reject_session_lifecycle_delete_v1();
CREATE TRIGGER lifecycle_no_delete BEFORE DELETE ON media.session_lifecycle FOR EACH ROW EXECUTE FUNCTION media.reject_session_lifecycle_delete_v1();

CREATE FUNCTION media.apply_session_lifecycle_source_v1(src media.xms_provider_events) RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path='' AS $$
DECLARE core media.sessions%ROWTYPE; cur media.session_lifecycle%ROWTYPE; ev media.session_lifecycle_events%ROWTYPE; site text; epoch bigint; node text; dur bigint; term text; occurred text; next_fail bigint; had_cur boolean;
BEGIN
 IF src.event_type='media_quality' THEN RETURN; END IF;
 IF src.event_type NOT IN('session_established','session_ended','node_failover') THEN RETURN; END IF;
 PERFORM media.verify_session_lifecycle_source_v1(src);
 SELECT * INTO STRICT core FROM media.sessions WHERE deployment_id=src.deployment_id AND tenant_id=src.tenant_id AND id=src.session_id;
 IF core.provider_id IS DISTINCT FROM src.provider_id OR core.profile_id IS DISTINCT FROM src.profile_id THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='lifecycle core identity conflict'; END IF;
 site:=src.event_document->>'site_id'; epoch:=(src.event_document->>'deployment_epoch')::bigint; occurred:=media.lifecycle_nanos_rfc3339_v1(src.occurred_at_nanos);
 node:=CASE WHEN src.event_type='node_failover' THEN src.event_document->>'node_token' END;
 dur:=CASE WHEN src.event_type='session_ended' THEN (src.event_document->>'duration_seconds')::bigint END;
 term:=CASE WHEN src.event_type='session_ended' THEN src.event_document->>'termination_code' END;
 SELECT * INTO ev FROM media.session_lifecycle_events WHERE deployment_id=src.deployment_id AND tenant_id=src.tenant_id AND provider_id=src.provider_id AND profile_id=src.profile_id AND event_id=src.event_id;
 IF FOUND THEN
  IF ev.session_id IS DISTINCT FROM src.session_id OR ev.request_hash IS DISTINCT FROM src.request_hash OR ev.applied_version IS DISTINCT FROM src.applied_version OR ev.event_type IS DISTINCT FROM src.event_type OR ev.occurred_at_nanos IS DISTINCT FROM src.occurred_at_nanos OR ev.occurred_at IS DISTINCT FROM occurred OR ev.site_id IS DISTINCT FROM site OR ev.deployment_epoch IS DISTINCT FROM epoch OR ev.normalized_state IS DISTINCT FROM (CASE WHEN src.event_type='session_ended' THEN 'ended' ELSE 'active' END) OR ev.node_token IS DISTINCT FROM node OR ev.duration_seconds IS DISTINCT FROM dur OR ev.termination_code IS DISTINCT FROM term OR ev.received_at IS DISTINCT FROM src.applied_at THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='lifecycle exact replay conflict'; END IF;
  SELECT * INTO STRICT cur FROM media.session_lifecycle WHERE deployment_id=src.deployment_id AND tenant_id=src.tenant_id AND session_id=src.session_id;
  IF media.session_lifecycle_event_document_v1(ev) IS DISTINCT FROM media.expected_session_lifecycle_event_v1(src) OR media.session_lifecycle_document_v1(cur) IS DISTINCT FROM media.expected_session_lifecycle_v1(src.deployment_id,src.tenant_id,src.session_id) THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='lifecycle replay aggregate conflict'; END IF;
  RETURN;
 END IF;
 SELECT * INTO cur FROM media.session_lifecycle WHERE deployment_id=src.deployment_id AND tenant_id=src.tenant_id AND session_id=src.session_id FOR UPDATE;
 had_cur:=FOUND;
 IF had_cur AND media.session_lifecycle_document_v1(cur) IS DISTINCT FROM media.expected_session_lifecycle_v1(src.deployment_id,src.tenant_id,src.session_id) THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='lifecycle projection precondition conflict'; END IF;
 IF had_cur AND (cur.confirmed_state='ended' OR src.applied_version<=cur.last_source_applied_version OR src.occurred_at_nanos<cur.lifecycle_watermark_nanos OR epoch<cur.deployment_epoch OR (epoch=cur.deployment_epoch AND site IS DISTINCT FROM cur.site_id)) THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='lifecycle monotonicity conflict'; END IF;
 next_fail:=COALESCE(cur.failover_count,0)+CASE WHEN src.event_type='node_failover' THEN 1 ELSE 0 END;
 PERFORM set_config('app.media_lifecycle_writer','on',true);
 INSERT INTO media.session_lifecycle_events VALUES(src.deployment_id,src.tenant_id,src.provider_id,src.profile_id,src.event_id,src.session_id,src.request_hash,src.applied_version,src.event_type,src.occurred_at_nanos,occurred,site,epoch,CASE WHEN src.event_type='session_ended' THEN 'ended' ELSE 'active' END,node,dur,term,src.applied_at);
 IF NOT had_cur THEN
  INSERT INTO media.session_lifecycle VALUES(src.deployment_id,src.tenant_id,src.session_id,src.provider_id,src.profile_id,CASE WHEN src.event_type='session_ended' THEN 'ended' ELSE 'active' END,CASE WHEN src.event_type='session_ended' THEN 3 ELSE 2 END,src.event_id,src.event_type,src.request_hash,src.applied_version,src.occurred_at_nanos,occurred,site,epoch,node,next_fail,CASE WHEN src.event_type='session_ended' THEN occurred END,dur,term,src.applied_at,src.applied_at);
 ELSE
  UPDATE media.session_lifecycle SET confirmed_state=CASE WHEN src.event_type='session_ended' THEN 'ended' ELSE 'active' END,confirmed_rank=CASE WHEN src.event_type='session_ended' THEN 3 ELSE 2 END,last_source_event_id=src.event_id,last_source_event_type=src.event_type,last_source_request_hash=src.request_hash,last_source_applied_version=src.applied_version,lifecycle_watermark_nanos=src.occurred_at_nanos,lifecycle_confirmed_at=occurred,site_id=site,deployment_epoch=epoch,node_token=COALESCE(node,cur.node_token),failover_count=next_fail,ended_at=CASE WHEN src.event_type='session_ended' THEN occurred END,duration_seconds=dur,termination_code=term,created_at=LEAST(cur.created_at,src.applied_at),updated_at=GREATEST(cur.updated_at,src.applied_at) WHERE deployment_id=src.deployment_id AND tenant_id=src.tenant_id AND session_id=src.session_id;
 END IF;
 PERFORM set_config('app.media_lifecycle_writer','',true);
 SELECT * INTO STRICT ev FROM media.session_lifecycle_events WHERE deployment_id=src.deployment_id AND tenant_id=src.tenant_id AND provider_id=src.provider_id AND profile_id=src.profile_id AND event_id=src.event_id;
 SELECT * INTO STRICT cur FROM media.session_lifecycle WHERE deployment_id=src.deployment_id AND tenant_id=src.tenant_id AND session_id=src.session_id;
 IF media.session_lifecycle_event_document_v1(ev) IS DISTINCT FROM media.expected_session_lifecycle_event_v1(src) OR media.session_lifecycle_document_v1(cur) IS DISTINCT FROM media.expected_session_lifecycle_v1(src.deployment_id,src.tenant_id,src.session_id) THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='lifecycle projection postcondition conflict'; END IF;
END; $$;
CREATE FUNCTION media.project_xms_lifecycle_v1() RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path='' AS $$ BEGIN PERFORM media.apply_session_lifecycle_source_v1(NEW); RETURN NULL; END; $$;
CREATE TRIGGER xms_provider_event_lifecycle AFTER INSERT ON media.xms_provider_events FOR EACH ROW EXECUTE FUNCTION media.project_xms_lifecycle_v1();
RESET ROLE;
DO $$ DECLARE s media.xms_provider_events%ROWTYPE; expected bigint; expected_sessions bigint; BEGIN
 SELECT count(*),count(DISTINCT (deployment_id,tenant_id,session_id)) INTO expected,expected_sessions FROM media.xms_provider_events WHERE event_type IN('session_established','session_ended','node_failover');
 FOR s IN SELECT x.* FROM media.xms_provider_events x WHERE event_type IN('session_established','session_ended','node_failover') ORDER BY deployment_id,tenant_id,session_id,applied_version,event_id LOOP PERFORM media.apply_session_lifecycle_source_v1(s); END LOOP;
 IF (SELECT count(*) FROM media.session_lifecycle_events)<>expected THEN RAISE EXCEPTION '067 lifecycle backfill count mismatch'; END IF;
 IF (SELECT count(*) FROM media.session_lifecycle)<>expected_sessions THEN RAISE EXCEPTION '067 lifecycle backfill session count mismatch'; END IF;
 IF EXISTS(SELECT 1 FROM media.xms_provider_events x LEFT JOIN media.session_lifecycle_events e ON (e.deployment_id,e.tenant_id,e.provider_id,e.profile_id,e.event_id)=(x.deployment_id,x.tenant_id,x.provider_id,x.profile_id,x.event_id) WHERE x.event_type IN('session_established','session_ended','node_failover') AND (e.event_id IS NULL OR media.session_lifecycle_event_document_v1(e) IS DISTINCT FROM media.expected_session_lifecycle_event_v1(x))) THEN RAISE EXCEPTION '067 lifecycle backfill event mismatch'; END IF;
 FOR s IN SELECT x.* FROM media.xms_provider_events x WHERE event_type IN('session_established','session_ended','node_failover') LOOP PERFORM media.verify_session_lifecycle_source_v1(s); END LOOP;
 IF EXISTS(SELECT 1 FROM media.session_lifecycle l WHERE media.session_lifecycle_document_v1(l) IS DISTINCT FROM media.expected_session_lifecycle_v1(l.deployment_id,l.tenant_id,l.session_id)) THEN RAISE EXCEPTION '067 lifecycle backfill projection mismatch'; END IF;
END; $$;
SET LOCAL ROLE owner_media;
CREATE FUNCTION media.lookup_session_lifecycle_v1(p_tenant_id uuid,p_session_id uuid) RETURNS TABLE(lifecycle_document jsonb,latest_event_document jsonb) LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path='' SET TimeZone='UTC' AS $$
DECLARE l media.session_lifecycle%ROWTYPE; e media.session_lifecycle_events%ROWTYPE; s media.sessions%ROWTYPE; x media.xms_provider_events%ROWTYPE;
BEGIN
 IF private.current_deployment_id() IS NULL OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id OR private.current_actor_id() IS NULL OR private.current_request_id() IS NULL OR p_tenant_id IS NULL OR p_session_id IS NULL OR NOT pg_has_role(session_user,'svc_media_gateway','USAGE') THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='invalid lifecycle lookup context'; END IF;
 SELECT * INTO l FROM media.session_lifecycle WHERE deployment_id=private.current_deployment_id() AND tenant_id=p_tenant_id AND session_id=p_session_id; IF NOT FOUND THEN RETURN; END IF;
 SELECT * INTO STRICT s FROM media.sessions WHERE deployment_id=l.deployment_id AND tenant_id=l.tenant_id AND id=l.session_id;
 SELECT * INTO STRICT e FROM media.session_lifecycle_events WHERE deployment_id=l.deployment_id AND tenant_id=l.tenant_id AND provider_id=l.provider_id AND profile_id=l.profile_id AND event_id=l.last_source_event_id;
 SELECT * INTO STRICT x FROM media.xms_provider_events WHERE deployment_id=e.deployment_id AND tenant_id=e.tenant_id AND provider_id=e.provider_id AND profile_id=e.profile_id AND event_id=e.event_id;
 PERFORM media.verify_session_lifecycle_source_v1(x);
 IF s.provider_id IS DISTINCT FROM l.provider_id OR s.profile_id IS DISTINCT FROM l.profile_id OR x.session_id IS DISTINCT FROM e.session_id OR x.request_hash IS DISTINCT FROM e.request_hash OR x.applied_version IS DISTINCT FROM e.applied_version OR x.occurred_at_nanos IS DISTINCT FROM e.occurred_at_nanos OR media.session_lifecycle_event_document_v1(e) IS DISTINCT FROM media.expected_session_lifecycle_event_v1(x) OR media.session_lifecycle_document_v1(l) IS DISTINCT FROM media.expected_session_lifecycle_v1(l.deployment_id,l.tenant_id,l.session_id) THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='lifecycle lookup integrity conflict'; END IF;
 RETURN QUERY SELECT media.session_lifecycle_document_v1(l),media.session_lifecycle_event_document_v1(e);
END; $$;
RESET ROLE;
REVOKE ALL ON media.session_lifecycle_events,media.session_lifecycle FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,svc_archive,svc_audit_writer,svc_media_gateway;
REVOKE ALL ON FUNCTION media.lifecycle_nanos_rfc3339_v1(bigint),media.session_lifecycle_event_document_v1(media.session_lifecycle_events),media.session_lifecycle_document_v1(media.session_lifecycle),media.expected_session_lifecycle_event_v1(media.xms_provider_events),media.expected_session_lifecycle_v1(uuid,uuid,uuid),media.verify_session_lifecycle_source_v1(media.xms_provider_events),media.guard_session_lifecycle_v1(),media.reject_session_lifecycle_delete_v1(),media.apply_session_lifecycle_source_v1(media.xms_provider_events),media.project_xms_lifecycle_v1(),media.lookup_session_lifecycle_v1(uuid,uuid) FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,svc_archive,svc_audit_writer,svc_media_gateway;
GRANT EXECUTE ON FUNCTION media.lookup_session_lifecycle_v1(uuid,uuid) TO svc_media_gateway;
COMMIT;



