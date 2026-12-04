BEGIN;

-- Phase 4 tenant permissions and deliberately narrow system role templates.
-- Existing templates keep their meaning; these additions only enrich them.
INSERT INTO iam.permissions (id, code, name, scope, description) VALUES
    ('10000000-0000-4000-8000-000000000401', 'campaigns.read', 'Campaigns: read', 'tenant', 'Read campaign metadata and immutable snapshot summaries'),
    ('10000000-0000-4000-8000-000000000402', 'campaigns.manage', 'Campaigns: manage', 'tenant', 'Create and operate campaigns'),
    ('10000000-0000-4000-8000-000000000403', 'campaigns.approve', 'Campaigns: approve', 'tenant', 'Approve a four-eyes campaign review'),
    ('10000000-0000-4000-8000-000000000404', 'campaigns.test_send', 'Campaigns: test send', 'tenant', 'Request a compliance-gated campaign test send'),
    ('10000000-0000-4000-8000-000000000405', 'templates.read', 'Templates: read', 'tenant', 'Read template metadata without message plaintext'),
    ('10000000-0000-4000-8000-000000000406', 'templates.manage', 'Templates: manage', 'tenant', 'Create templates and immutable versions'),
    ('10000000-0000-4000-8000-000000000407', 'templates.approve', 'Templates: approve', 'tenant', 'Approve or reject template versions with four-eyes review'),
    ('10000000-0000-4000-8000-000000000408', 'segments.read', 'Segments: read', 'tenant', 'Read segment metadata and bounded rule ASTs'),
    ('10000000-0000-4000-8000-000000000409', 'segments.manage', 'Segments: manage', 'tenant', 'Create segments and immutable rule versions'),
    ('10000000-0000-4000-8000-00000000040a', 'compliance.consent.read', 'Consent: read', 'tenant', 'Read PII-free consent status'),
    ('10000000-0000-4000-8000-00000000040b', 'compliance.consent.manage', 'Consent: manage', 'tenant', 'Record RET opt-outs; ONAY is not accepted by this control surface')
ON CONFLICT (id) DO UPDATE
SET code = EXCLUDED.code, name = EXCLUDED.name, scope = EXCLUDED.scope,
    description = EXCLUDED.description;

INSERT INTO iam.roles (id, tenant_id, code, name, scope, description, is_system, status) VALUES
    ('20000000-0000-4000-8000-000000000101', NULL, 'campaign_manager', 'Campaign Manager', 'tenant', 'Campaign, template, and segment authoring without approvals', true, 'active'),
    ('20000000-0000-4000-8000-000000000102', NULL, 'sender', 'Sender', 'tenant', 'Campaign read and compliance-gated test-send operations', true, 'active'),
    ('20000000-0000-4000-8000-000000000103', NULL, 'compliance', 'Compliance', 'tenant', 'Consent administration and four-eyes template approval', true, 'active')
ON CONFLICT (id) DO UPDATE
SET code = EXCLUDED.code, name = EXCLUDED.name, scope = EXCLUDED.scope,
    description = EXCLUDED.description, is_system = EXCLUDED.is_system,
    status = EXCLUDED.status;

INSERT INTO iam.role_permissions (role_id, permission_id)
SELECT role.id, permission.id
FROM iam.roles AS role CROSS JOIN iam.permissions AS permission
WHERE role.code = 'tenant_owner' AND role.tenant_id IS NULL AND role.is_system
  AND permission.code LIKE ANY (ARRAY['campaigns.%', 'templates.%', 'segments.%', 'compliance.consent.%'])
ON CONFLICT DO NOTHING;

INSERT INTO iam.role_permissions (role_id, permission_id)
SELECT role.id, permission.id
FROM iam.roles AS role JOIN iam.permissions AS permission ON permission.code = ANY (
  CASE role.code
    WHEN 'tenant_admin' THEN ARRAY['campaigns.read','campaigns.manage','campaigns.approve','campaigns.test_send','templates.read','templates.manage','templates.approve','segments.read','segments.manage','compliance.consent.read','compliance.consent.manage']
    WHEN 'tenant_operator' THEN ARRAY['campaigns.read','campaigns.manage','campaigns.test_send','templates.read','segments.read','compliance.consent.read']
    WHEN 'tenant_auditor' THEN ARRAY['campaigns.read','templates.read','segments.read','compliance.consent.read']
    WHEN 'tenant_viewer' THEN ARRAY['campaigns.read','templates.read','segments.read']
    WHEN 'campaign_manager' THEN ARRAY['campaigns.read','campaigns.manage','campaigns.test_send','templates.read','templates.manage','segments.read','segments.manage']
    WHEN 'sender' THEN ARRAY['campaigns.read','campaigns.test_send','templates.read','segments.read']
    WHEN 'compliance' THEN ARRAY['campaigns.read','templates.read','templates.approve','segments.read','compliance.consent.read','compliance.consent.manage']
    ELSE ARRAY[]::text[]
  END
)
WHERE role.tenant_id IS NULL AND role.is_system AND role.status = 'active'
  AND role.code IN ('tenant_admin','tenant_operator','tenant_auditor','tenant_viewer','campaign_manager','sender','compliance')
ON CONFLICT DO NOTHING;

GRANT USAGE ON SCHEMA private TO owner_campaign, owner_contacts, owner_compliance;
GRANT USAGE ON SCHEMA platform, iam, compliance TO owner_campaign;
GRANT USAGE ON SCHEMA platform TO owner_compliance;
GRANT USAGE ON SCHEMA extensions TO owner_compliance;
GRANT EXECUTE ON FUNCTION extensions.digest(bytea,text) TO owner_compliance;
GRANT EXECUTE ON FUNCTION private.current_deployment_id(), private.current_tenant_id(),
    private.current_actor_id(), private.current_request_id()
    TO owner_campaign, owner_contacts, owner_compliance, app_audit_definer;

SET LOCAL ROLE owner_private;
CREATE FUNCTION private.require_phase4_control_context(
    p_deployment_id uuid, p_tenant_id uuid, p_actor_id uuid, p_request_id uuid
)
RETURNS void
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $$
DECLARE caller_role text := COALESCE(pg_catalog.current_setting('role', true), 'none');
BEGIN
    IF (caller_role <> 'none' AND caller_role <> 'svc_control_api')
       OR (caller_role = 'none' AND (
            session_user IN ('postgres', 'supabase_admin', 'service_role')
            OR NOT pg_catalog.pg_has_role(session_user, 'svc_control_api', 'USAGE')
            OR EXISTS (
                SELECT 1 FROM pg_catalog.pg_roles AS forbidden
                 WHERE (forbidden.rolname LIKE 'owner\_%' ESCAPE '\'
                        OR forbidden.rolname IN ('app_migrator','app_authz_definer','app_audit_definer','app_workflow_definer'))
                   AND pg_catalog.pg_has_role(session_user, forbidden.oid, 'MEMBER')
            )
       ))
       OR p_deployment_id IS NULL OR p_tenant_id IS NULL
       OR p_actor_id IS NULL OR p_request_id IS NULL
       OR p_deployment_id IS DISTINCT FROM private.current_deployment_id()
       OR p_tenant_id IS DISTINCT FROM private.current_tenant_id()
       OR p_actor_id IS DISTINCT FROM private.current_actor_id()
       OR p_request_id IS DISTINCT FROM private.current_request_id() THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'unauthorized Phase 4 control context';
    END IF;
END;
$$;
RESET ROLE;

GRANT INSERT (
  deployment_id,tenant_id,occurred_at,actor_type,actor_id,event_type,target_type,
  target_id,reason_code,request_id,metadata
) ON audit.events TO app_audit_definer;
SET LOCAL ROLE owner_private;
CREATE FUNCTION private.audit_phase4_control()
RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE row_data jsonb:=pg_catalog.to_jsonb(NEW); event_name text; target_type_name text;
        reason text:=NULLIF(row_data->>'reason_code',''); metadata_value jsonb;
BEGIN
    event_name:=CASE TG_TABLE_SCHEMA||'.'||TG_TABLE_NAME
      WHEN 'campaign.templates' THEN 'campaign.template_created'
      WHEN 'campaign.template_versions' THEN 'campaign.template_version_created'
      WHEN 'campaign.template_reviews' THEN 'campaign.template_reviewed'
      WHEN 'contacts.segments' THEN 'campaign.segment_created'
      WHEN 'contacts.segment_versions' THEN 'campaign.segment_version_created'
      WHEN 'campaign.campaigns' THEN 'campaign.created'
      WHEN 'campaign.transitions' THEN 'campaign.transitioned'
      WHEN 'compliance.opt_out_events' THEN 'compliance.consent_ret_recorded'
      ELSE 'campaign.control_changed' END;
    target_type_name:=CASE TG_TABLE_NAME
      WHEN 'template_versions' THEN 'template_version'
      WHEN 'template_reviews' THEN 'template_review'
      WHEN 'segment_versions' THEN 'segment_version'
      WHEN 'opt_out_events' THEN 'opt_out_event'
      ELSE rtrim(TG_TABLE_NAME,'s') END;
    metadata_value:=pg_catalog.jsonb_strip_nulls(pg_catalog.jsonb_build_object(
      'state',row_data->>'state','status',row_data->>'status','decision',row_data->>'decision',
      'version',row_data->>'version','from_state',row_data->>'from_state','to_state',row_data->>'to_state',
      'cancelled_recipient_count',row_data->>'cancelled_recipient_count'));
    INSERT INTO audit.events(
      deployment_id,tenant_id,occurred_at,actor_type,actor_id,event_type,target_type,
      target_id,reason_code,request_id,metadata
    ) VALUES(
      (row_data->>'deployment_id')::uuid,(row_data->>'tenant_id')::uuid,statement_timestamp(),
      'user',private.current_actor_id(),event_name,target_type_name,(row_data->>'id')::uuid,
      reason,private.current_request_id(),metadata_value);
    RETURN NEW;
END;
$function$;
RESET ROLE;
ALTER FUNCTION private.audit_phase4_control() OWNER TO app_audit_definer;
REVOKE ALL ON FUNCTION private.audit_phase4_control() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION private.audit_phase4_control()
  TO owner_campaign,owner_contacts,owner_compliance;

SET LOCAL ROLE owner_campaign;
CREATE TRIGGER templates_phase4_audit AFTER INSERT ON campaign.templates
FOR EACH ROW EXECUTE FUNCTION private.audit_phase4_control();
CREATE TRIGGER template_versions_phase4_audit AFTER INSERT ON campaign.template_versions
FOR EACH ROW EXECUTE FUNCTION private.audit_phase4_control();
CREATE TRIGGER template_reviews_phase4_audit AFTER INSERT ON campaign.template_reviews
FOR EACH ROW EXECUTE FUNCTION private.audit_phase4_control();
CREATE TRIGGER campaigns_phase4_audit AFTER INSERT ON campaign.campaigns
FOR EACH ROW EXECUTE FUNCTION private.audit_phase4_control();
CREATE TRIGGER transitions_phase4_audit AFTER INSERT ON campaign.transitions
FOR EACH ROW EXECUTE FUNCTION private.audit_phase4_control();
RESET ROLE;
SET LOCAL ROLE owner_contacts;
CREATE TRIGGER segments_phase4_audit AFTER INSERT ON contacts.segments
FOR EACH ROW EXECUTE FUNCTION private.audit_phase4_control();
CREATE TRIGGER segment_versions_phase4_audit AFTER INSERT ON contacts.segment_versions
FOR EACH ROW EXECUTE FUNCTION private.audit_phase4_control();
RESET ROLE;
SET LOCAL ROLE owner_compliance;
CREATE TRIGGER opt_out_events_phase4_audit AFTER INSERT ON compliance.opt_out_events
FOR EACH ROW EXECUTE FUNCTION private.audit_phase4_control();
RESET ROLE;

GRANT USAGE ON SCHEMA contacts,campaign,messaging TO owner_compliance;
GRANT SELECT,INSERT (
  id,deployment_id,tenant_id,msisdn_token,reason_code,source,evidence_object_id,
  starts_at,expires_at,lifted_at,created_by,lifted_by,created_at
) ON contacts.suppressions TO owner_compliance;
GRANT SELECT,UPDATE (state,cancellation_reason,cancelled_at)
  ON campaign.recipient_snapshot_items TO owner_compliance;
GRANT INSERT (
  deployment_id,tenant_id,id,aggregate_type,aggregate_id,topic,partition_key,payload,
  deployment_epoch,created_at,available_at,attempt_count
) ON messaging.outbox TO owner_compliance;

SET LOCAL ROLE owner_contacts;
CREATE POLICY suppressions_phase4_compliance_owner ON contacts.suppressions
FOR ALL TO owner_compliance
USING (deployment_id=private.current_deployment_id() AND tenant_id=private.current_tenant_id())
WITH CHECK (deployment_id=private.current_deployment_id() AND tenant_id=private.current_tenant_id());
RESET ROLE;
SET LOCAL ROLE owner_campaign;
CREATE POLICY snapshot_items_phase4_compliance_owner ON campaign.recipient_snapshot_items
FOR UPDATE TO owner_compliance
USING (deployment_id=private.current_deployment_id() AND tenant_id=private.current_tenant_id())
WITH CHECK (deployment_id=private.current_deployment_id() AND tenant_id=private.current_tenant_id());
RESET ROLE;
SET LOCAL ROLE owner_messaging;
CREATE POLICY outbox_phase4_compliance_owner ON messaging.outbox
FOR INSERT TO owner_compliance
WITH CHECK (deployment_id=private.current_deployment_id() AND tenant_id=private.current_tenant_id());
RESET ROLE;

SET LOCAL ROLE owner_compliance;
CREATE FUNCTION compliance.control_get_consent(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_brand_id uuid,p_recipient_token bytea
)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE result jsonb;
BEGIN
    PERFORM private.require_phase4_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
    IF p_brand_id IS NULL OR p_recipient_token IS NULL OR octet_length(p_recipient_token)<>32 THEN
      RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid consent lookup'; END IF;
    SELECT pg_catalog.jsonb_build_object(
      'id',c.id,'brand_id',c.brand_id,'consent_type',c.consent_type,'status',c.status,
      'consent_occurred_at',c.consent_occurred_at,'observed_at',c.observed_at,
      'cache_expires_at',c.cache_expires_at,'source',c.source,'stale',c.cache_expires_at<=statement_timestamp()
    ) INTO result FROM compliance.iys_consents c
     WHERE c.tenant_id=p_tenant_id AND c.brand_id=p_brand_id
       AND c.recipient_token=p_recipient_token AND c.consent_type='MESAJ';
    IF result IS NULL THEN RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='consent not found'; END IF;
    RETURN result;
END;
$function$;

CREATE FUNCTION compliance.control_apply_ret(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_brand_id uuid,p_recipient_token bytea,p_occurred_at timestamptz,
    p_consent_id uuid,p_job_id uuid,p_event_id uuid,p_suppression_id uuid,p_outbox_id uuid
)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE existing compliance.opt_out_events%ROWTYPE; cancelled_count integer:=0;
        request_hash bytea; effect_hash bytea; payload jsonb;
BEGIN
    PERFORM private.require_phase4_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
    IF p_brand_id IS NULL OR p_recipient_token IS NULL OR octet_length(p_recipient_token)<>32
       OR p_occurred_at IS NULL OR p_occurred_at>statement_timestamp()+interval '5 minutes'
       OR p_occurred_at<statement_timestamp()-interval '5 years'
       OR p_consent_id IS NULL OR p_job_id IS NULL OR p_event_id IS NULL
       OR p_suppression_id IS NULL OR p_outbox_id IS NULL
       OR NOT EXISTS (SELECT 1 FROM platform.brands b WHERE b.tenant_id=p_tenant_id AND b.id=p_brand_id AND b.status='active') THEN
      RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid RET command'; END IF;
    SELECT * INTO existing FROM compliance.opt_out_events
     WHERE tenant_id=p_tenant_id AND source_event_id=p_request_id::text;
    IF FOUND THEN
      IF existing.brand_id<>p_brand_id OR existing.recipient_token<>p_recipient_token THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='RET idempotency binding conflict'; END IF;
      RETURN pg_catalog.jsonb_build_object(
        'id',existing.id,'brand_id',existing.brand_id,'status','RET','source',existing.source,
        'occurred_at',existing.occurred_at,'committed_at',existing.committed_at,
        'cancelled_recipient_count',existing.cancelled_recipient_count,'replayed',true);
    END IF;
    INSERT INTO compliance.iys_consents AS consent(
      id,deployment_id,tenant_id,brand_id,recipient_token,consent_type,status,
      consent_occurred_at,observed_at,cache_expires_at,source,source_change_id
    ) VALUES(
      p_consent_id,p_deployment_id,p_tenant_id,p_brand_id,p_recipient_token,'MESAJ','RET',
      p_occurred_at,statement_timestamp(),statement_timestamp()+interval '24 hours',
      'consent_api',p_request_id::text
    ) ON CONFLICT (tenant_id,brand_id,recipient_token,consent_type) DO UPDATE SET
      status='RET',
      consent_occurred_at=LEAST(consent.consent_occurred_at,EXCLUDED.consent_occurred_at),
      observed_at=EXCLUDED.observed_at,cache_expires_at=EXCLUDED.cache_expires_at,
      source='consent_api',source_change_id=EXCLUDED.source_change_id;
    request_hash:=extensions.digest(pg_catalog.convert_to(
      p_tenant_id::text||':'||p_brand_id::text||':'||pg_catalog.encode(p_recipient_token,'hex')||':RET','UTF8'),'sha256');
    INSERT INTO compliance.iys_write_jobs(
      id,deployment_id,tenant_id,brand_id,recipient_token,desired_status,
      source_event_id,occurred_at,request_hash
    ) VALUES(p_job_id,p_deployment_id,p_tenant_id,p_brand_id,p_recipient_token,'RET',
      p_request_id::text,p_occurred_at,request_hash);
    INSERT INTO contacts.suppressions(
      id,deployment_id,tenant_id,msisdn_token,reason_code,source,created_by
    ) VALUES(p_suppression_id,p_deployment_id,p_tenant_id,p_recipient_token,'consent_ret','ret',p_actor_id)
    ON CONFLICT (tenant_id,msisdn_token) WHERE lifted_at IS NULL DO NOTHING;
    UPDATE campaign.recipient_snapshot_items
       SET state='cancel_requested',cancellation_reason='consent_ret',cancelled_at=NULL
     WHERE tenant_id=p_tenant_id AND recipient_token=p_recipient_token AND state IN ('pending','accepted');
    GET DIAGNOSTICS cancelled_count=ROW_COUNT;
    effect_hash:=extensions.digest(pg_catalog.convert_to(
      p_request_id::text||':'||cancelled_count::text||':'||p_job_id::text,'UTF8'),'sha256');
    INSERT INTO compliance.opt_out_events(
      id,deployment_id,tenant_id,brand_id,recipient_token,source,source_event_id,
      occurred_at,cancelled_recipient_count,iys_write_job_id,effect_manifest_hash
    ) VALUES(p_event_id,p_deployment_id,p_tenant_id,p_brand_id,p_recipient_token,
      'consent_api',p_request_id::text,p_occurred_at,cancelled_count,p_job_id,effect_hash);
    payload:=pg_catalog.jsonb_build_object(
      'event_id',p_outbox_id,'event_type','consent.changed','schema_version',1,
      'deployment_id',p_deployment_id,'tenant_id',p_tenant_id,'aggregate_id',p_event_id,
      'correlation_id',p_request_id,'occurred_at',statement_timestamp(),
      'payload',pg_catalog.jsonb_build_object(
        'brand_id',p_brand_id,'recipient_token',pg_catalog.encode(p_recipient_token,'hex'),
        'consent_type','MESAJ','status','RET','source','consent_api',
        'cancelled_recipient_count',cancelled_count));
    INSERT INTO messaging.outbox(
      deployment_id,tenant_id,id,aggregate_type,aggregate_id,topic,partition_key,payload
    ) VALUES(
      p_deployment_id,p_tenant_id,p_outbox_id,'webhook',p_event_id,'consents.changed.v1',
      p_tenant_id::text||':'||p_event_id::text,convert_to(payload::text,'UTF8'));
    RETURN pg_catalog.jsonb_build_object(
      'id',p_event_id,'brand_id',p_brand_id,'status','RET','source','consent_api',
      'occurred_at',p_occurred_at,'committed_at',statement_timestamp(),
      'cancelled_recipient_count',cancelled_count,'replayed',false);
END;
$function$;
RESET ROLE;

SET LOCAL ROLE owner_campaign;
CREATE FUNCTION campaign.guard_phase4_campaign_state()
RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = ''
AS $function$
BEGIN
    IF pg_catalog.pg_has_role(current_user,'app_migrator','USAGE') THEN RETURN NEW; END IF;
    IF TG_OP='INSERT' THEN
        IF NEW.state<>'draft' OR NEW.created_by IS DISTINCT FROM private.current_actor_id() THEN
            RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='campaign must enter as actor-owned draft';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.state IS DISTINCT FROM OLD.state
       AND pg_catalog.current_setting('app.phase4_transition_guard',true) IS DISTINCT FROM 'allowed' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='campaign state requires control transition RPC';
    END IF;
    RETURN NEW;
END;
$function$;
REVOKE ALL ON FUNCTION campaign.guard_phase4_campaign_state() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION campaign.guard_phase4_campaign_state() TO owner_campaign;
CREATE TRIGGER campaigns_phase4_state_guard
BEFORE INSERT OR UPDATE OF state ON campaign.campaigns
FOR EACH ROW EXECUTE FUNCTION campaign.guard_phase4_campaign_state();

CREATE FUNCTION campaign.control_create_campaign(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_campaign_id uuid,p_variant_id uuid,p_brand_id uuid,p_sender_header_id uuid,
    p_template_version_id uuid,p_authorization_session_id uuid,p_name text,p_requested_rate_tps integer
)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE template_class text; timezone_name text; result jsonb;
BEGIN
    PERFORM private.require_phase4_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
    IF p_campaign_id IS NULL OR p_variant_id IS NULL OR p_brand_id IS NULL OR p_sender_header_id IS NULL
       OR p_template_version_id IS NULL OR p_authorization_session_id IS NULL
       OR char_length(btrim(coalesce(p_name,''))) NOT BETWEEN 1 AND 200
       OR coalesce(p_name,'')~'[[:cntrl:]]' OR p_requested_rate_tps NOT BETWEEN 1 AND 8000 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid campaign input'; END IF;
    SELECT v.message_class INTO template_class
      FROM campaign.template_versions v JOIN campaign.templates t
        ON t.tenant_id=v.tenant_id AND t.id=v.template_id AND t.current_version=v.version
     WHERE v.tenant_id=p_tenant_id AND v.id=p_template_version_id AND t.brand_id=p_brand_id
       AND t.status='active'
       AND (SELECT r.decision FROM campaign.template_reviews r
             WHERE r.tenant_id=p_tenant_id AND r.template_version_id=v.id
             ORDER BY r.created_at DESC,r.id DESC LIMIT 1)='approve';
    IF NOT FOUND
       OR NOT EXISTS (SELECT 1 FROM platform.brands b WHERE b.tenant_id=p_tenant_id AND b.id=p_brand_id AND b.status='active')
       OR NOT EXISTS (SELECT 1 FROM compliance.sender_headers h WHERE h.tenant_id=p_tenant_id AND h.id=p_sender_header_id AND h.status='approved')
       OR NOT EXISTS (SELECT 1 FROM iam.esign_sessions e WHERE e.tenant_id=p_tenant_id AND e.id=p_authorization_session_id
                       AND e.user_id=p_actor_id AND e.purpose='campaign_send' AND e.ocsp_status='good'
                       AND e.revoked_at IS NULL AND e.expires_at>statement_timestamp()) THEN
        RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='campaign prerequisites are not satisfied'; END IF;
    SELECT coalesce(s.timezone,'Europe/Istanbul') INTO timezone_name
      FROM platform.tenant_settings s WHERE s.tenant_id=p_tenant_id;
    timezone_name:=coalesce(timezone_name,'Europe/Istanbul');
    INSERT INTO campaign.campaigns(
      id,deployment_id,tenant_id,brand_id,sender_header_id,template_version_id,
      authorization_session_id,name,message_class,timezone,review_required,requested_rate_tps,created_by
    ) VALUES(
      p_campaign_id,p_deployment_id,p_tenant_id,p_brand_id,p_sender_header_id,p_template_version_id,
      p_authorization_session_id,btrim(p_name),template_class,timezone_name,true,p_requested_rate_tps,p_actor_id);
    INSERT INTO campaign.campaign_variants(
      id,deployment_id,tenant_id,campaign_id,template_version_id,name,weight
    ) VALUES(p_variant_id,p_deployment_id,p_tenant_id,p_campaign_id,p_template_version_id,'A',100);
    SELECT pg_catalog.jsonb_build_object(
      'id',c.id,'brand_id',c.brand_id,'sender_header_id',c.sender_header_id,
      'template_version_id',c.template_version_id,'authorization_session_id',c.authorization_session_id,
      'name',c.name,'message_class',c.message_class,'timezone',c.timezone,'state',c.state,
      'review_required',c.review_required,'requested_rate_tps',c.requested_rate_tps,
      'version',c.version,'created_at',c.created_at,'updated_at',c.updated_at
    ) INTO result FROM campaign.campaigns c WHERE c.id=p_campaign_id;
    RETURN result;
END;
$function$;

CREATE FUNCTION campaign.control_get_campaign(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,p_campaign_id uuid
)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE result jsonb;
BEGIN
    PERFORM private.require_phase4_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
    SELECT pg_catalog.jsonb_build_object(
      'id',c.id,'brand_id',c.brand_id,'sender_header_id',c.sender_header_id,
      'template_version_id',c.template_version_id,'authorization_session_id',c.authorization_session_id,
      'name',c.name,'message_class',c.message_class,'timezone',c.timezone,'state',c.state,
      'review_required',c.review_required,'requested_rate_tps',c.requested_rate_tps,'version',c.version,
      'scheduled_at',c.scheduled_at,'started_at',c.started_at,'completed_at',c.completed_at,
      'paused_at',c.paused_at,'cancelled_at',c.cancelled_at,'created_at',c.created_at,'updated_at',c.updated_at
    ) INTO result FROM campaign.campaigns c WHERE c.tenant_id=p_tenant_id AND c.id=p_campaign_id;
    IF result IS NULL THEN RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='campaign not found'; END IF;
    RETURN result;
END;
$function$;

CREATE FUNCTION campaign.control_list_campaigns(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_state text,p_cursor_at timestamptz,p_cursor_id uuid,p_limit integer
)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE result jsonb;
BEGIN
    PERFORM private.require_phase4_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
    IF p_limit NOT BETWEEN 1 AND 201 OR (p_cursor_at IS NULL)<>(p_cursor_id IS NULL)
       OR (p_state IS NOT NULL AND p_state NOT IN ('draft','previewing','ready_for_review','approved','scheduled','reserving','running','paused','completed','cancelled','failed')) THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid campaign page'; END IF;
    SELECT coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
      'id',q.id,'brand_id',q.brand_id,'sender_header_id',q.sender_header_id,
      'template_version_id',q.template_version_id,'name',q.name,'message_class',q.message_class,
      'timezone',q.timezone,'state',q.state,'review_required',q.review_required,
      'requested_rate_tps',q.requested_rate_tps,'version',q.version,
      'scheduled_at',q.scheduled_at,'created_at',q.created_at,'updated_at',q.updated_at
    ) ORDER BY q.updated_at DESC,q.id DESC),'[]'::jsonb) INTO result
    FROM (SELECT * FROM campaign.campaigns c WHERE c.tenant_id=p_tenant_id
      AND (p_state IS NULL OR c.state=p_state)
      AND (p_cursor_at IS NULL OR (c.updated_at,c.id)<(p_cursor_at,p_cursor_id))
      ORDER BY c.updated_at DESC,c.id DESC LIMIT p_limit) q;
    RETURN result;
END;
$function$;

CREATE FUNCTION campaign.control_get_snapshot(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,p_campaign_id uuid
)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE result jsonb;
BEGIN
    PERFORM private.require_phase4_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
    SELECT pg_catalog.jsonb_build_object(
      'id',s.id,'campaign_id',s.campaign_id,'segment_version_id',s.segment_version_id,
      'template_version_id',s.template_version_id,'policy_version',s.policy_version,
      'price_version',s.price_version,'total_count',s.total_count,'eligible_count',s.eligible_count,
      'suppressed_count',s.suppressed_count,'invalid_count',s.invalid_count,
      'finalized_at',s.finalized_at,'created_at',s.created_at
    ) INTO result FROM campaign.recipient_snapshots s
     WHERE s.tenant_id=p_tenant_id AND s.campaign_id=p_campaign_id;
    IF result IS NULL THEN RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='campaign snapshot not found'; END IF;
    RETURN result;
END;
$function$;

CREATE FUNCTION campaign.control_submit_campaign_review(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_campaign_id uuid,p_transition_id uuid,p_review_id uuid,p_expected_version bigint,
    p_reason_code text,p_policy_version text
)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE selected campaign.campaigns%ROWTYPE; snapshot campaign.recipient_snapshots%ROWTYPE; body_hash bytea;
BEGIN
    PERFORM private.require_phase4_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
    IF p_transition_id IS NULL OR p_review_id IS NULL OR p_expected_version<1
       OR p_reason_code !~ '^[a-z][a-z0-9_]{1,62}$'
       OR char_length(btrim(coalesce(p_policy_version,''))) NOT BETWEEN 1 AND 128 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid campaign review submission'; END IF;
    SELECT * INTO selected FROM campaign.campaigns WHERE tenant_id=p_tenant_id AND id=p_campaign_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='campaign not found'; END IF;
    IF selected.version<>p_expected_version OR selected.state NOT IN ('draft','previewing') THEN
        RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='campaign version/state conflict'; END IF;
    SELECT * INTO snapshot FROM campaign.recipient_snapshots WHERE tenant_id=p_tenant_id AND campaign_id=p_campaign_id;
    IF NOT FOUND OR snapshot.finalized_at IS NULL OR snapshot.eligible_count<1 THEN
        RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='finalized non-empty snapshot required'; END IF;
    SELECT v.body_hash INTO body_hash FROM campaign.template_versions v
     WHERE v.tenant_id=p_tenant_id AND v.id=selected.template_version_id;
    PERFORM pg_catalog.set_config('app.phase4_transition_guard','allowed',true);
    IF selected.state='draft' THEN
      INSERT INTO campaign.transitions(id,deployment_id,tenant_id,campaign_id,from_state,to_state,actor_id,reason_code,request_id)
      VALUES(gen_random_uuid(),p_deployment_id,p_tenant_id,p_campaign_id,'draft','previewing',p_actor_id,'snapshot_finalized',gen_random_uuid());
      selected.state:='previewing'; selected.version:=selected.version+1;
    END IF;
    INSERT INTO compliance.content_reviews(
      id,deployment_id,tenant_id,target_type,target_id,body_hash,policy_version,reason_code
    ) VALUES(p_review_id,p_deployment_id,p_tenant_id,'campaign',p_campaign_id,body_hash,btrim(p_policy_version),p_reason_code);
    UPDATE campaign.campaigns SET state='ready_for_review',version=selected.version+1 WHERE id=p_campaign_id;
    INSERT INTO campaign.transitions(id,deployment_id,tenant_id,campaign_id,from_state,to_state,actor_id,reason_code,request_id)
    VALUES(p_transition_id,p_deployment_id,p_tenant_id,p_campaign_id,'previewing','ready_for_review',p_actor_id,p_reason_code,p_request_id);
    RETURN campaign.control_get_campaign(p_deployment_id,p_tenant_id,p_actor_id,p_request_id,p_campaign_id);
END;
$function$;

CREATE FUNCTION campaign.control_decide_campaign(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_campaign_id uuid,p_transition_id uuid,p_expected_version bigint,p_approve boolean,
    p_reason_code text,p_reason_text text
)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE selected campaign.campaigns%ROWTYPE; target text; affected integer;
BEGIN
    PERFORM private.require_phase4_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
    IF p_transition_id IS NULL OR p_expected_version<1 OR p_reason_code !~ '^[a-z][a-z0-9_]{1,62}$'
       OR char_length(btrim(coalesce(p_reason_text,''))) NOT BETWEEN 1 AND 1000 OR coalesce(p_reason_text,'')~'[[:cntrl:]]' THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid campaign decision'; END IF;
    SELECT * INTO selected FROM campaign.campaigns WHERE tenant_id=p_tenant_id AND id=p_campaign_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='campaign not found'; END IF;
    IF selected.version<>p_expected_version OR selected.state<>'ready_for_review' THEN
        RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='campaign version/state conflict'; END IF;
    IF selected.created_by=p_actor_id THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='four-eyes campaign approval required'; END IF;
    target:=CASE WHEN p_approve THEN 'approved' ELSE 'draft' END;
    UPDATE compliance.content_reviews SET status=CASE WHEN p_approve THEN 'approved' ELSE 'rejected' END,
      reviewer_actor_id=p_actor_id,decision_reason=btrim(p_reason_text),decided_at=statement_timestamp()
     WHERE tenant_id=p_tenant_id AND target_type='campaign' AND target_id=p_campaign_id AND status='pending';
    GET DIAGNOSTICS affected=ROW_COUNT;
    IF affected<>1 THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='pending campaign review not found'; END IF;
    PERFORM pg_catalog.set_config('app.phase4_transition_guard','allowed',true);
    UPDATE campaign.campaigns SET state=target,version=version+1 WHERE id=p_campaign_id;
    INSERT INTO campaign.transitions(id,deployment_id,tenant_id,campaign_id,from_state,to_state,actor_id,reason_code,request_id)
    VALUES(p_transition_id,p_deployment_id,p_tenant_id,p_campaign_id,'ready_for_review',target,p_actor_id,p_reason_code,p_request_id);
    RETURN campaign.control_get_campaign(p_deployment_id,p_tenant_id,p_actor_id,p_request_id,p_campaign_id);
END;
$function$;

CREATE FUNCTION campaign.control_schedule_campaign(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_campaign_id uuid,p_transition_id uuid,p_schedule_id uuid,p_expected_version bigint,
    p_scheduled_at timestamptz,p_send_window_start time,p_send_window_end time,p_reason_code text
)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE selected campaign.campaigns%ROWTYPE; eligible bigint; item_count bigint;
BEGIN
    PERFORM private.require_phase4_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
    IF p_transition_id IS NULL OR p_schedule_id IS NULL OR p_expected_version<1
       OR p_scheduled_at<=statement_timestamp()+interval '5 seconds'
       OR p_scheduled_at>statement_timestamp()+interval '366 days'
       OR p_send_window_start=p_send_window_end OR p_reason_code !~ '^[a-z][a-z0-9_]{1,62}$' THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid campaign schedule'; END IF;
    SELECT * INTO selected FROM campaign.campaigns WHERE tenant_id=p_tenant_id AND id=p_campaign_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='campaign not found'; END IF;
    IF selected.version<>p_expected_version OR selected.state<>'approved' THEN
        RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='campaign version/state conflict'; END IF;
    SELECT s.eligible_count,count(i.id) INTO eligible,item_count
      FROM campaign.recipient_snapshots s LEFT JOIN campaign.recipient_snapshot_items i
        ON i.tenant_id=s.tenant_id AND i.snapshot_id=s.id
     WHERE s.tenant_id=p_tenant_id AND s.campaign_id=p_campaign_id GROUP BY s.eligible_count;
    IF eligible IS NULL OR eligible<1 OR item_count<>eligible
       OR NOT EXISTS (SELECT 1 FROM campaign.template_versions v JOIN campaign.templates t
          ON t.tenant_id=v.tenant_id AND t.id=v.template_id AND t.current_version=v.version
          WHERE v.tenant_id=p_tenant_id AND v.id=selected.template_version_id AND t.status='active'
            AND (SELECT r.decision FROM campaign.template_reviews r WHERE r.tenant_id=p_tenant_id
                 AND r.template_version_id=v.id ORDER BY r.created_at DESC,r.id DESC LIMIT 1)='approve')
       OR NOT EXISTS (SELECT 1 FROM compliance.sender_headers h WHERE h.tenant_id=p_tenant_id AND h.id=selected.sender_header_id AND h.status='approved')
       OR NOT EXISTS (SELECT 1 FROM iam.esign_sessions e WHERE e.tenant_id=p_tenant_id AND e.id=selected.authorization_session_id
                       AND e.user_id=selected.created_by AND e.purpose='campaign_send' AND e.revoked_at IS NULL
                       AND e.expires_at>statement_timestamp()) THEN
        RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='campaign schedule gates are not satisfied'; END IF;
    PERFORM pg_catalog.set_config('app.phase4_transition_guard','allowed',true);
    UPDATE campaign.campaigns SET state='scheduled',scheduled_at=p_scheduled_at,version=version+1 WHERE id=p_campaign_id;
    INSERT INTO campaign.schedules(
      id,deployment_id,tenant_id,campaign_id,timezone,local_schedule,send_window_start,send_window_end,next_run_at
    ) VALUES(
      p_schedule_id,p_deployment_id,p_tenant_id,p_campaign_id,selected.timezone,
      pg_catalog.jsonb_build_object('scheduled_at',p_scheduled_at),p_send_window_start,p_send_window_end,p_scheduled_at);
    INSERT INTO campaign.transitions(id,deployment_id,tenant_id,campaign_id,from_state,to_state,actor_id,reason_code,request_id)
    VALUES(p_transition_id,p_deployment_id,p_tenant_id,p_campaign_id,'approved','scheduled',p_actor_id,p_reason_code,p_request_id);
    RETURN campaign.control_get_campaign(p_deployment_id,p_tenant_id,p_actor_id,p_request_id,p_campaign_id);
END;
$function$;

CREATE FUNCTION campaign.control_operate_campaign(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_campaign_id uuid,p_transition_id uuid,p_expected_version bigint,p_action text,p_reason_code text
)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE selected campaign.campaigns%ROWTYPE; target text;
BEGIN
    PERFORM private.require_phase4_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
    IF p_transition_id IS NULL OR p_expected_version<1 OR p_action NOT IN ('pause','resume','cancel')
       OR p_reason_code !~ '^[a-z][a-z0-9_]{1,62}$' THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid campaign operation'; END IF;
    SELECT * INTO selected FROM campaign.campaigns WHERE tenant_id=p_tenant_id AND id=p_campaign_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='campaign not found'; END IF;
    IF selected.version<>p_expected_version THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='campaign version conflict'; END IF;
    target:=CASE
      WHEN p_action='pause' AND selected.state='running' THEN 'paused'
      WHEN p_action='resume' AND selected.state='paused' THEN 'running'
      WHEN p_action='cancel' AND selected.state IN ('draft','previewing','ready_for_review','approved','scheduled','reserving','running','paused') THEN 'cancelled'
      ELSE NULL END;
    IF target IS NULL THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='invalid campaign state transition'; END IF;
    PERFORM pg_catalog.set_config('app.phase4_transition_guard','allowed',true);
    UPDATE campaign.campaigns SET state=target,version=version+1,
      paused_at=CASE WHEN target='paused' THEN statement_timestamp() ELSE paused_at END,
      cancelled_at=CASE WHEN target='cancelled' THEN statement_timestamp() ELSE cancelled_at END
     WHERE id=p_campaign_id;
    IF selected.state='scheduled' AND target='cancelled' THEN
      UPDATE campaign.schedules SET status='cancelled',next_run_at=NULL WHERE tenant_id=p_tenant_id AND campaign_id=p_campaign_id;
    ELSIF target='paused' THEN
      UPDATE campaign.schedules SET status='paused' WHERE tenant_id=p_tenant_id AND campaign_id=p_campaign_id;
    ELSIF target='running' THEN
      UPDATE campaign.schedules SET status='active' WHERE tenant_id=p_tenant_id AND campaign_id=p_campaign_id;
    END IF;
    INSERT INTO campaign.transitions(id,deployment_id,tenant_id,campaign_id,from_state,to_state,actor_id,reason_code,request_id)
    VALUES(p_transition_id,p_deployment_id,p_tenant_id,p_campaign_id,selected.state,target,p_actor_id,p_reason_code,p_request_id);
    RETURN campaign.control_get_campaign(p_deployment_id,p_tenant_id,p_actor_id,p_request_id,p_campaign_id);
END;
$function$;
RESET ROLE;

SET LOCAL ROLE owner_contacts;
CREATE FUNCTION contacts.phase4_rule_node_count(p_rule jsonb,p_depth integer DEFAULT 1)
RETURNS integer
LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path = ''
AS $function$
DECLARE op text; field_name text; child jsonb; child_count integer; total integer := 1;
BEGIN
    IF p_rule IS NULL OR pg_catalog.jsonb_typeof(p_rule)<>'object' OR p_depth NOT BETWEEN 1 AND 8
       OR EXISTS (SELECT 1 FROM pg_catalog.jsonb_object_keys(p_rule) k
                  WHERE k NOT IN ('op','field','value','values','children')) THEN
        RETURN -1;
    END IF;
    op := p_rule->>'op'; field_name := p_rule->>'field';
    IF op IN ('and','or') THEN
        IF p_rule ? 'field' OR p_rule ? 'value' OR p_rule ? 'values'
           OR pg_catalog.jsonb_typeof(p_rule->'children')<>'array'
           OR pg_catalog.jsonb_array_length(p_rule->'children') NOT BETWEEN 2 AND 128 THEN RETURN -1; END IF;
        FOR child IN SELECT value FROM pg_catalog.jsonb_array_elements(p_rule->'children') LOOP
            child_count := contacts.phase4_rule_node_count(child,p_depth+1);
            IF child_count<1 THEN RETURN -1; END IF;
            total := total+child_count; IF total>128 THEN RETURN -1; END IF;
        END LOOP;
        RETURN total;
    ELSIF op='not' THEN
        IF p_rule ? 'field' OR p_rule ? 'value' OR p_rule ? 'values'
           OR pg_catalog.jsonb_typeof(p_rule->'children')<>'array'
           OR pg_catalog.jsonb_array_length(p_rule->'children')<>1 THEN RETURN -1; END IF;
        child_count := contacts.phase4_rule_node_count((p_rule->'children')->0,p_depth+1);
        IF child_count<1 OR child_count+1>128 THEN RETURN -1; END IF;
        RETURN child_count+1;
    END IF;
    IF field_name IS NULL OR NOT (
        field_name IN ('contact_id','list_id','tag','created_at')
        OR field_name ~ '^attributes\.[a-z][a-z0-9_]{0,62}$'
    ) OR p_rule ? 'children' THEN RETURN -1; END IF;
    IF op IN ('eq','neq','prefix') THEN
        IF p_rule ? 'values' OR pg_catalog.jsonb_typeof(p_rule->'value')<>'string'
           OR char_length(p_rule->>'value') NOT BETWEEN 1 AND 256 THEN RETURN -1; END IF;
    ELSIF op='in' THEN
        IF p_rule ? 'value' OR pg_catalog.jsonb_typeof(p_rule->'values')<>'array'
           OR pg_catalog.jsonb_array_length(p_rule->'values') NOT BETWEEN 1 AND 100
           OR EXISTS (SELECT 1 FROM pg_catalog.jsonb_array_elements(p_rule->'values') v
                      WHERE pg_catalog.jsonb_typeof(v)<>'string' OR char_length(v#>>'{}') NOT BETWEEN 1 AND 256)
           OR (SELECT count(*) FROM pg_catalog.jsonb_array_elements_text(p_rule->'values'))
              <> (SELECT count(DISTINCT v) FROM pg_catalog.jsonb_array_elements_text(p_rule->'values') v)
        THEN RETURN -1; END IF;
    ELSIF op='exists' THEN
        IF p_rule ? 'value' OR p_rule ? 'values' THEN RETURN -1; END IF;
    ELSE RETURN -1;
    END IF;
    RETURN total;
END;
$function$;

CREATE FUNCTION contacts.phase4_rule_has_attributes(p_rule jsonb)
RETURNS boolean
LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path = ''
AS $function$
DECLARE child jsonb;
BEGIN
    IF coalesce(p_rule->>'field','') LIKE 'attributes.%' THEN RETURN true; END IF;
    IF pg_catalog.jsonb_typeof(p_rule->'children')='array' THEN
        FOR child IN SELECT value FROM pg_catalog.jsonb_array_elements(p_rule->'children') LOOP
            IF contacts.phase4_rule_has_attributes(child) THEN RETURN true; END IF;
        END LOOP;
    END IF;
    RETURN false;
END;
$function$;

CREATE FUNCTION contacts.phase4_rule_matches(
    p_tenant_id uuid,p_contact_id uuid,p_created_at timestamptz,p_rule jsonb
)
RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = ''
AS $function$
DECLARE op text := p_rule->>'op'; field_name text := p_rule->>'field'; wanted text := p_rule->>'value';
        child jsonb; value_found boolean;
BEGIN
    IF op='and' THEN
        FOR child IN SELECT value FROM pg_catalog.jsonb_array_elements(p_rule->'children') LOOP
            IF NOT contacts.phase4_rule_matches(p_tenant_id,p_contact_id,p_created_at,child) THEN RETURN false; END IF;
        END LOOP; RETURN true;
    ELSIF op='or' THEN
        FOR child IN SELECT value FROM pg_catalog.jsonb_array_elements(p_rule->'children') LOOP
            IF contacts.phase4_rule_matches(p_tenant_id,p_contact_id,p_created_at,child) THEN RETURN true; END IF;
        END LOOP; RETURN false;
    ELSIF op='not' THEN
        RETURN NOT contacts.phase4_rule_matches(p_tenant_id,p_contact_id,p_created_at,(p_rule->'children')->0);
    ELSIF field_name='contact_id' THEN
        IF op='exists' THEN RETURN true; END IF;
        IF op='in' THEN RETURN p_contact_id::text IN (SELECT value FROM pg_catalog.jsonb_array_elements_text(p_rule->'values')); END IF;
        value_found := CASE WHEN op='prefix' THEN p_contact_id::text LIKE wanted||'%' ELSE p_contact_id::text=wanted END;
    ELSIF field_name='created_at' THEN
        IF op='exists' THEN RETURN true; END IF;
        IF op='in' THEN RETURN p_created_at::text IN (SELECT value FROM pg_catalog.jsonb_array_elements_text(p_rule->'values')); END IF;
        value_found := CASE WHEN op='prefix' THEN p_created_at::text LIKE wanted||'%' ELSE p_created_at::text=wanted END;
    ELSIF field_name='list_id' THEN
        IF op='exists' THEN RETURN EXISTS (SELECT 1 FROM contacts.list_members m WHERE m.tenant_id=p_tenant_id AND m.contact_id=p_contact_id); END IF;
        IF op='in' THEN RETURN EXISTS (
            SELECT 1 FROM contacts.list_members m WHERE m.tenant_id=p_tenant_id AND m.contact_id=p_contact_id
              AND m.list_id::text IN (SELECT value FROM pg_catalog.jsonb_array_elements_text(p_rule->'values'))); END IF;
        value_found := EXISTS (SELECT 1 FROM contacts.list_members m
            WHERE m.tenant_id=p_tenant_id AND m.contact_id=p_contact_id
              AND CASE WHEN op='prefix' THEN m.list_id::text LIKE wanted||'%' ELSE m.list_id::text=wanted END);
    ELSIF field_name='tag' THEN
        IF op='exists' THEN RETURN EXISTS (SELECT 1 FROM contacts.contact_tags ct WHERE ct.tenant_id=p_tenant_id AND ct.contact_id=p_contact_id); END IF;
        IF op='in' THEN RETURN EXISTS (
            SELECT 1 FROM contacts.contact_tags ct JOIN contacts.tags t ON t.tenant_id=ct.tenant_id AND t.id=ct.tag_id
             WHERE ct.tenant_id=p_tenant_id AND ct.contact_id=p_contact_id
               AND t.name IN (SELECT value FROM pg_catalog.jsonb_array_elements_text(p_rule->'values'))); END IF;
        value_found := EXISTS (
            SELECT 1 FROM contacts.contact_tags ct JOIN contacts.tags t ON t.tenant_id=ct.tenant_id AND t.id=ct.tag_id
             WHERE ct.tenant_id=p_tenant_id AND ct.contact_id=p_contact_id
               AND CASE WHEN op='prefix' THEN t.name LIKE wanted||'%' ELSE t.name=wanted END);
    ELSE
        RAISE EXCEPTION USING ERRCODE='0A000',MESSAGE='encrypted attribute segment estimate is unavailable';
    END IF;
    IF op='neq' THEN RETURN NOT value_found; END IF;
    RETURN value_found;
END;
$function$;

CREATE FUNCTION contacts.control_create_segment(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_segment_id uuid,p_name text,p_description text
)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE result jsonb;
BEGIN
    PERFORM private.require_phase4_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
    IF p_segment_id IS NULL OR char_length(btrim(coalesce(p_name,''))) NOT BETWEEN 1 AND 200
       OR char_length(coalesce(p_description,''))>1000
       OR coalesce(p_name,'')~'[[:cntrl:]]' OR coalesce(p_description,'')~'[[:cntrl:]]' THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid segment input'; END IF;
    INSERT INTO contacts.segments(id,deployment_id,tenant_id,name,description,created_by)
    VALUES(p_segment_id,p_deployment_id,p_tenant_id,btrim(p_name),NULLIF(btrim(p_description),''),p_actor_id)
    RETURNING pg_catalog.jsonb_build_object(
        'id',id,'name',name,'description',coalesce(description,''),'status',status,
        'current_version',current_version,'created_at',created_at,'updated_at',updated_at
    ) INTO result;
    RETURN result;
END;
$function$;

CREATE FUNCTION contacts.control_add_segment_version(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_version_id uuid,p_segment_id uuid,p_rule_ast jsonb,p_rule_hash bytea
)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE selected contacts.segments%ROWTYPE; next_version integer; result jsonb;
BEGIN
    PERFORM private.require_phase4_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
    IF p_version_id IS NULL OR p_segment_id IS NULL OR contacts.phase4_rule_node_count(p_rule_ast)<1
       OR pg_catalog.length(p_rule_ast::text)>65536 OR p_rule_hash IS NULL OR octet_length(p_rule_hash)<>32 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid segment rule'; END IF;
    SELECT * INTO selected FROM contacts.segments WHERE tenant_id=p_tenant_id AND id=p_segment_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='segment not found'; END IF;
    IF selected.status='archived' THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='segment is archived'; END IF;
    next_version:=selected.current_version+1;
    INSERT INTO contacts.segment_versions(
        id,deployment_id,tenant_id,segment_id,version,rule_ast,rule_hash,created_by
    ) VALUES(p_version_id,p_deployment_id,p_tenant_id,p_segment_id,next_version,p_rule_ast,p_rule_hash,p_actor_id);
    UPDATE contacts.segments SET current_version=next_version,status='active' WHERE id=p_segment_id;
    SELECT pg_catalog.jsonb_build_object(
        'id',v.id,'segment_id',v.segment_id,'version',v.version,'rule_ast',v.rule_ast,
        'estimated_count',v.estimated_count,'created_at',v.created_at
    ) INTO result FROM contacts.segment_versions v WHERE v.id=p_version_id;
    RETURN result;
END;
$function$;

CREATE FUNCTION contacts.control_get_segment(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,p_segment_id uuid
)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE result jsonb;
BEGIN
    PERFORM private.require_phase4_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
    SELECT pg_catalog.jsonb_build_object(
        'id',s.id,'name',s.name,'description',coalesce(s.description,''),'status',s.status,
        'current_version',s.current_version,'created_at',s.created_at,'updated_at',s.updated_at,
        'version',CASE WHEN v.id IS NULL THEN NULL ELSE pg_catalog.jsonb_build_object(
          'id',v.id,'version',v.version,'rule_ast',v.rule_ast,'estimated_count',v.estimated_count,'created_at',v.created_at) END
    ) INTO result FROM contacts.segments s
    LEFT JOIN contacts.segment_versions v ON v.tenant_id=s.tenant_id AND v.segment_id=s.id AND v.version=s.current_version
    WHERE s.tenant_id=p_tenant_id AND s.id=p_segment_id;
    IF result IS NULL THEN RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='segment not found'; END IF;
    RETURN result;
END;
$function$;

CREATE FUNCTION contacts.control_list_segments(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_cursor_at timestamptz,p_cursor_id uuid,p_limit integer
)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE result jsonb;
BEGIN
    PERFORM private.require_phase4_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
    IF p_limit NOT BETWEEN 1 AND 201 OR (p_cursor_at IS NULL)<>(p_cursor_id IS NULL) THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid page'; END IF;
    SELECT coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
      'id',q.id,'name',q.name,'description',coalesce(q.description,''),'status',q.status,
      'current_version',q.current_version,'created_at',q.created_at,'updated_at',q.updated_at
    ) ORDER BY q.updated_at DESC,q.id DESC),'[]'::jsonb) INTO result
    FROM (SELECT * FROM contacts.segments s WHERE s.tenant_id=p_tenant_id
      AND (p_cursor_at IS NULL OR (s.updated_at,s.id)<(p_cursor_at,p_cursor_id))
      ORDER BY s.updated_at DESC,s.id DESC LIMIT p_limit) q;
    RETURN result;
END;
$function$;

CREATE FUNCTION contacts.control_estimate_segment(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,p_segment_id uuid
)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE rule jsonb; version_id uuid; version_no integer; estimate bigint;
BEGIN
    PERFORM private.require_phase4_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
    SELECT v.rule_ast,v.id,v.version INTO rule,version_id,version_no
      FROM contacts.segments s JOIN contacts.segment_versions v
        ON v.tenant_id=s.tenant_id AND v.segment_id=s.id AND v.version=s.current_version
     WHERE s.tenant_id=p_tenant_id AND s.id=p_segment_id AND s.status='active';
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='active segment version not found'; END IF;
    IF contacts.phase4_rule_has_attributes(rule) THEN
        RAISE EXCEPTION USING ERRCODE='0A000',MESSAGE='encrypted attribute segment estimate is unavailable'; END IF;
    SELECT count(*) INTO estimate FROM contacts.contacts c
     WHERE c.tenant_id=p_tenant_id AND c.status='active'
       AND contacts.phase4_rule_matches(p_tenant_id,c.id,c.created_at,rule);
    RETURN pg_catalog.jsonb_build_object(
      'segment_id',p_segment_id,'version_id',version_id,'version',version_no,
      'estimated_count',estimate,'estimated_at',statement_timestamp());
END;
$function$;
RESET ROLE;
REVOKE ALL ON FUNCTION private.require_phase4_control_context(uuid,uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION private.require_phase4_control_context(uuid,uuid,uuid,uuid)
    TO owner_campaign, owner_contacts, owner_compliance;

-- FORCE RLS remains effective for the non-login function owners. No runtime
-- role receives direct table access; all access is through the RPCs below.
SET LOCAL ROLE owner_campaign;
CREATE POLICY templates_phase4_owner ON campaign.templates FOR ALL TO owner_campaign
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id())
WITH CHECK (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY template_versions_phase4_owner ON campaign.template_versions FOR ALL TO owner_campaign
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id())
WITH CHECK (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY template_reviews_phase4_owner ON campaign.template_reviews FOR ALL TO owner_campaign
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id())
WITH CHECK (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY campaigns_phase4_owner ON campaign.campaigns FOR ALL TO owner_campaign
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id())
WITH CHECK (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY variants_phase4_owner ON campaign.campaign_variants FOR ALL TO owner_campaign
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id())
WITH CHECK (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY snapshots_phase4_owner ON campaign.recipient_snapshots FOR SELECT TO owner_campaign
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY transitions_phase4_owner ON campaign.transitions FOR ALL TO owner_campaign
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id())
WITH CHECK (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY schedules_phase4_owner ON campaign.schedules FOR ALL TO owner_campaign
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id())
WITH CHECK (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
RESET ROLE;

SET LOCAL ROLE owner_contacts;
CREATE POLICY segments_phase4_owner ON contacts.segments FOR ALL TO owner_contacts
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id())
WITH CHECK (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY segment_versions_phase4_owner ON contacts.segment_versions FOR ALL TO owner_contacts
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id())
WITH CHECK (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY contacts_phase4_estimate_owner ON contacts.contacts FOR SELECT TO owner_contacts
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY lists_phase4_estimate_owner ON contacts.lists FOR SELECT TO owner_contacts
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY list_members_phase4_estimate_owner ON contacts.list_members FOR SELECT TO owner_contacts
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY tags_phase4_estimate_owner ON contacts.tags FOR SELECT TO owner_contacts
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY contact_tags_phase4_estimate_owner ON contacts.contact_tags FOR SELECT TO owner_contacts
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
RESET ROLE;

SET LOCAL ROLE owner_compliance;
CREATE POLICY iys_consents_phase4_owner ON compliance.iys_consents FOR ALL TO owner_compliance
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id())
WITH CHECK (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY iys_write_jobs_phase4_owner ON compliance.iys_write_jobs FOR ALL TO owner_compliance
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id())
WITH CHECK (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY opt_out_events_phase4_owner ON compliance.opt_out_events FOR ALL TO owner_compliance
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id())
WITH CHECK (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
RESET ROLE;

SET LOCAL ROLE owner_platform;
CREATE POLICY brands_phase4_campaign_owner ON platform.brands FOR SELECT TO owner_campaign, owner_compliance
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY settings_phase4_campaign_owner ON platform.tenant_settings FOR SELECT TO owner_campaign
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY holidays_phase4_campaign_owner ON platform.tenant_holidays FOR SELECT TO owner_campaign
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
RESET ROLE;

SET LOCAL ROLE owner_iam;
CREATE POLICY esign_phase4_campaign_owner ON iam.esign_sessions FOR SELECT TO owner_campaign
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
RESET ROLE;

SET LOCAL ROLE owner_compliance;
CREATE POLICY headers_phase4_campaign_owner ON compliance.sender_headers FOR SELECT TO owner_campaign
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY content_reviews_phase4_campaign_owner ON compliance.content_reviews FOR ALL TO owner_campaign
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id())
WITH CHECK (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
RESET ROLE;

GRANT SELECT ON platform.brands, platform.tenant_settings, platform.tenant_holidays TO owner_campaign;
GRANT SELECT ON platform.brands TO owner_compliance;
GRANT SELECT ON iam.esign_sessions TO owner_campaign;
GRANT SELECT ON compliance.sender_headers TO owner_campaign;
GRANT SELECT, INSERT ON compliance.content_reviews TO owner_campaign;

-- Timestamp/scope and append-only integrity for the mutable control objects.
GRANT EXECUTE ON FUNCTION private.touch_updated_at(), private.reject_phase2_scope_reassignment()
    TO owner_campaign, owner_contacts, owner_compliance;
SET LOCAL ROLE owner_campaign;
CREATE TRIGGER templates_phase4_touch BEFORE UPDATE ON campaign.templates
FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();
CREATE TRIGGER campaigns_phase4_touch BEFORE UPDATE ON campaign.campaigns
FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();
CREATE TRIGGER schedules_phase4_touch BEFORE UPDATE ON campaign.schedules
FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();
CREATE TRIGGER templates_phase4_scope BEFORE UPDATE OF deployment_id,tenant_id ON campaign.templates
FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
CREATE TRIGGER campaigns_phase4_scope BEFORE UPDATE OF deployment_id,tenant_id ON campaign.campaigns
FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
CREATE TRIGGER schedules_phase4_scope BEFORE UPDATE OF deployment_id,tenant_id ON campaign.schedules
FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
RESET ROLE;
SET LOCAL ROLE owner_contacts;
CREATE TRIGGER segments_phase4_touch BEFORE UPDATE ON contacts.segments
FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();
CREATE TRIGGER segments_phase4_scope BEFORE UPDATE OF deployment_id,tenant_id ON contacts.segments
FOR EACH ROW EXECUTE FUNCTION private.reject_phase2_scope_reassignment();
RESET ROLE;

-- RPC functions are appended below; every one has a fixed empty search_path,
-- validates transaction-local scope/actor/request, and returns only PII-safe data.

SET LOCAL ROLE owner_campaign;
CREATE FUNCTION campaign.control_create_template(
    p_deployment_id uuid, p_tenant_id uuid, p_actor_id uuid, p_request_id uuid,
    p_template_id uuid, p_brand_id uuid, p_name text, p_message_class text
)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE result jsonb;
BEGIN
    PERFORM private.require_phase4_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
    IF p_template_id IS NULL OR p_brand_id IS NULL OR p_name IS NULL
       OR char_length(btrim(p_name)) NOT BETWEEN 1 AND 200
       OR p_name ~ '[[:cntrl:]]'
       OR p_message_class NOT IN ('commercial','transactional','informational','otp')
       OR NOT EXISTS (SELECT 1 FROM platform.brands b WHERE b.id=p_brand_id AND b.tenant_id=p_tenant_id AND b.status='active') THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid template input';
    END IF;
    INSERT INTO campaign.templates(id,deployment_id,tenant_id,brand_id,name,message_class,created_by)
    VALUES(p_template_id,p_deployment_id,p_tenant_id,p_brand_id,btrim(p_name),p_message_class,p_actor_id)
    RETURNING pg_catalog.jsonb_build_object(
        'id',id,'brand_id',brand_id,'name',name,'message_class',message_class,
        'status',status,'current_version',current_version,'created_at',created_at,'updated_at',updated_at
    ) INTO result;
    RETURN result;
END;
$function$;

CREATE FUNCTION campaign.control_add_template_version(
    p_deployment_id uuid, p_tenant_id uuid, p_actor_id uuid, p_request_id uuid,
    p_version_id uuid, p_template_id uuid, p_body_ciphertext jsonb, p_body_hash bytea,
    p_variable_schema jsonb, p_policy_version text
)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE selected campaign.templates%ROWTYPE; next_version integer; result jsonb;
BEGIN
    PERFORM private.require_phase4_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
    IF p_version_id IS NULL OR p_template_id IS NULL
       OR p_body_ciphertext IS NULL OR pg_catalog.jsonb_typeof(p_body_ciphertext)<>'object'
       OR pg_catalog.length(p_body_ciphertext::text)>32768
       OR p_body_hash IS NULL OR pg_catalog.octet_length(p_body_hash)<>32
       OR p_variable_schema IS NULL OR pg_catalog.jsonb_typeof(p_variable_schema)<>'object'
       OR pg_catalog.length(p_variable_schema::text)>16384
       OR p_policy_version IS NULL OR char_length(btrim(p_policy_version)) NOT BETWEEN 1 AND 128
       OR p_policy_version ~ '[[:cntrl:]]' THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid template version input';
    END IF;
    SELECT * INTO selected FROM campaign.templates
     WHERE id=p_template_id AND tenant_id=p_tenant_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='P0002', MESSAGE='template not found'; END IF;
    IF selected.status='archived' THEN RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='template is archived'; END IF;
    next_version := selected.current_version + 1;
    INSERT INTO campaign.template_versions(
        id,deployment_id,tenant_id,template_id,version,body_ciphertext,body_hash,
        variable_schema,message_class,policy_version,created_by
    ) VALUES(
        p_version_id,p_deployment_id,p_tenant_id,p_template_id,next_version,p_body_ciphertext,
        p_body_hash,p_variable_schema,selected.message_class,btrim(p_policy_version),p_actor_id
    );
    UPDATE campaign.templates SET current_version=next_version,status='draft' WHERE id=p_template_id;
    SELECT pg_catalog.jsonb_build_object(
        'id',v.id,'template_id',v.template_id,'version',v.version,'message_class',v.message_class,
        'policy_version',v.policy_version,'review_status','draft','created_at',v.created_at
    ) INTO result FROM campaign.template_versions v WHERE v.id=p_version_id;
    RETURN result;
END;
$function$;

CREATE FUNCTION campaign.control_review_template(
    p_deployment_id uuid, p_tenant_id uuid, p_actor_id uuid, p_request_id uuid,
    p_review_id uuid, p_template_id uuid, p_version_id uuid, p_decision text,
    p_reason_code text, p_reason_text text, p_policy_version text
)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE selected campaign.template_versions%ROWTYPE; parent campaign.templates%ROWTYPE;
        latest text; result jsonb;
BEGIN
    PERFORM private.require_phase4_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
    IF p_review_id IS NULL OR p_template_id IS NULL OR p_version_id IS NULL
       OR p_decision NOT IN ('submit','approve','reject')
       OR p_reason_code !~ '^[a-z][a-z0-9_]{1,62}$'
       OR p_reason_text IS NULL OR char_length(btrim(p_reason_text)) NOT BETWEEN 1 AND 1000
       OR p_reason_text ~ '[[:cntrl:]]'
       OR p_policy_version IS NULL OR char_length(btrim(p_policy_version)) NOT BETWEEN 1 AND 128
       OR p_policy_version ~ '[[:cntrl:]]' THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid template review input';
    END IF;
    SELECT * INTO parent FROM campaign.templates
     WHERE id=p_template_id AND tenant_id=p_tenant_id FOR UPDATE;
    SELECT * INTO selected FROM campaign.template_versions
     WHERE id=p_version_id AND template_id=p_template_id AND tenant_id=p_tenant_id;
    IF NOT FOUND OR parent.id IS NULL THEN RAISE EXCEPTION USING ERRCODE='P0002', MESSAGE='template version not found'; END IF;
    IF selected.version<>parent.current_version THEN RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='only current template version can be reviewed'; END IF;
    SELECT r.decision INTO latest FROM campaign.template_reviews r
     WHERE r.template_version_id=p_version_id AND r.tenant_id=p_tenant_id
     ORDER BY r.created_at DESC,r.id DESC LIMIT 1;
    IF (p_decision='submit' AND latest IS NOT NULL)
       OR (p_decision IN ('approve','reject') AND latest IS DISTINCT FROM 'submit') THEN
        RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='invalid template review transition';
    END IF;
    IF p_decision IN ('approve','reject') AND selected.created_by=p_actor_id THEN
        RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='four-eyes template review required';
    END IF;
    INSERT INTO campaign.template_reviews(
        id,deployment_id,tenant_id,template_version_id,decision,reviewer_actor_id,
        reason_code,reason_text,policy_version,request_id
    ) VALUES(
        p_review_id,p_deployment_id,p_tenant_id,p_version_id,p_decision,p_actor_id,
        p_reason_code,btrim(p_reason_text),btrim(p_policy_version),p_request_id
    );
    IF p_decision='approve' THEN
        UPDATE campaign.templates SET status='active' WHERE id=p_template_id;
    ELSIF p_decision='reject' THEN
        UPDATE campaign.templates SET status='draft' WHERE id=p_template_id;
    END IF;
    result := pg_catalog.jsonb_build_object(
        'id',p_review_id,'template_id',p_template_id,'version_id',p_version_id,
        'decision',p_decision,'reason_code',p_reason_code,'policy_version',p_policy_version,
        'created_at',statement_timestamp()
    );
    RETURN result;
END;
$function$;

CREATE FUNCTION campaign.control_get_template(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,p_template_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE result jsonb;
BEGIN
    PERFORM private.require_phase4_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
    SELECT pg_catalog.jsonb_build_object(
        'id',t.id,'brand_id',t.brand_id,'name',t.name,'message_class',t.message_class,
        'status',t.status,'current_version',t.current_version,'created_at',t.created_at,'updated_at',t.updated_at,
        'version',CASE WHEN v.id IS NULL THEN NULL ELSE pg_catalog.jsonb_build_object(
            'id',v.id,'version',v.version,'message_class',v.message_class,'policy_version',v.policy_version,
            'review_status',coalesce(r.decision,'draft'),'created_at',v.created_at) END
    ) INTO result
    FROM campaign.templates t
    LEFT JOIN campaign.template_versions v ON v.tenant_id=t.tenant_id AND v.template_id=t.id AND v.version=t.current_version
    LEFT JOIN LATERAL (
        SELECT tr.decision FROM campaign.template_reviews tr
        WHERE tr.tenant_id=t.tenant_id AND tr.template_version_id=v.id
        ORDER BY tr.created_at DESC,tr.id DESC LIMIT 1
    ) r ON true
    WHERE t.tenant_id=p_tenant_id AND t.id=p_template_id;
    IF result IS NULL THEN RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='template not found'; END IF;
    RETURN result;
END;
$function$;

CREATE FUNCTION campaign.control_list_templates(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_cursor_at timestamptz,p_cursor_id uuid,p_limit integer
)
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE result jsonb;
BEGIN
    PERFORM private.require_phase4_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
    IF p_limit NOT BETWEEN 1 AND 201 OR (p_cursor_at IS NULL)<>(p_cursor_id IS NULL) THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid page';
    END IF;
    SELECT coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
        'id',q.id,'brand_id',q.brand_id,'name',q.name,'message_class',q.message_class,
        'status',q.status,'current_version',q.current_version,'created_at',q.created_at,'updated_at',q.updated_at
    ) ORDER BY q.updated_at DESC,q.id DESC),'[]'::jsonb) INTO result
    FROM (SELECT * FROM campaign.templates t
          WHERE t.tenant_id=p_tenant_id AND (p_cursor_at IS NULL OR (t.updated_at,t.id)<(p_cursor_at,p_cursor_id))
          ORDER BY t.updated_at DESC,t.id DESC LIMIT p_limit) q;
    RETURN result;
END;
$function$;
RESET ROLE;

REVOKE ALL ON ALL TABLES IN SCHEMA campaign
  FROM PUBLIC,anon,authenticated,service_role,svc_control_api;
REVOKE ALL ON TABLE contacts.segments,contacts.segment_versions,
  compliance.iys_consents,compliance.iys_write_jobs,compliance.opt_out_events,
  compliance.content_reviews
  FROM PUBLIC,anon,authenticated,service_role,svc_control_api;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA campaign FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION contacts.phase4_rule_node_count(jsonb,integer),
  contacts.phase4_rule_has_attributes(jsonb),
  contacts.phase4_rule_matches(uuid,uuid,timestamptz,jsonb),
  contacts.control_create_segment(uuid,uuid,uuid,uuid,uuid,text,text),
  contacts.control_add_segment_version(uuid,uuid,uuid,uuid,uuid,uuid,jsonb,bytea),
  contacts.control_get_segment(uuid,uuid,uuid,uuid,uuid),
  contacts.control_list_segments(uuid,uuid,uuid,uuid,timestamptz,uuid,integer),
  contacts.control_estimate_segment(uuid,uuid,uuid,uuid,uuid),
  compliance.control_get_consent(uuid,uuid,uuid,uuid,uuid,bytea),
  compliance.control_apply_ret(uuid,uuid,uuid,uuid,uuid,bytea,timestamptz,uuid,uuid,uuid,uuid,uuid)
  FROM PUBLIC,anon,authenticated,service_role;

GRANT USAGE ON SCHEMA campaign,contacts,compliance TO svc_control_api;
GRANT EXECUTE ON FUNCTION
  campaign.control_create_template(uuid,uuid,uuid,uuid,uuid,uuid,text,text),
  campaign.control_add_template_version(uuid,uuid,uuid,uuid,uuid,uuid,jsonb,bytea,jsonb,text),
  campaign.control_review_template(uuid,uuid,uuid,uuid,uuid,uuid,uuid,text,text,text,text),
  campaign.control_get_template(uuid,uuid,uuid,uuid,uuid),
  campaign.control_list_templates(uuid,uuid,uuid,uuid,timestamptz,uuid,integer),
  campaign.control_create_campaign(uuid,uuid,uuid,uuid,uuid,uuid,uuid,uuid,uuid,uuid,text,integer),
  campaign.control_get_campaign(uuid,uuid,uuid,uuid,uuid),
  campaign.control_list_campaigns(uuid,uuid,uuid,uuid,text,timestamptz,uuid,integer),
  campaign.control_get_snapshot(uuid,uuid,uuid,uuid,uuid),
  campaign.control_submit_campaign_review(uuid,uuid,uuid,uuid,uuid,uuid,uuid,bigint,text,text),
  campaign.control_decide_campaign(uuid,uuid,uuid,uuid,uuid,uuid,bigint,boolean,text,text),
  campaign.control_schedule_campaign(uuid,uuid,uuid,uuid,uuid,uuid,uuid,bigint,timestamptz,time,time,text),
  campaign.control_operate_campaign(uuid,uuid,uuid,uuid,uuid,uuid,bigint,text,text),
  contacts.control_create_segment(uuid,uuid,uuid,uuid,uuid,text,text),
  contacts.control_add_segment_version(uuid,uuid,uuid,uuid,uuid,uuid,jsonb,bytea),
  contacts.control_get_segment(uuid,uuid,uuid,uuid,uuid),
  contacts.control_list_segments(uuid,uuid,uuid,uuid,timestamptz,uuid,integer),
  contacts.control_estimate_segment(uuid,uuid,uuid,uuid,uuid),
  compliance.control_get_consent(uuid,uuid,uuid,uuid,uuid,bytea),
  compliance.control_apply_ret(uuid,uuid,uuid,uuid,uuid,bytea,timestamptz,uuid,uuid,uuid,uuid,uuid)
  TO svc_control_api;

COMMENT ON FUNCTION campaign.control_schedule_campaign(uuid,uuid,uuid,uuid,uuid,uuid,uuid,bigint,timestamptz,time,time,text)
IS 'Schedules only an approved campaign with an approved current template/header, active e-sign authorization, and a finalized fully quoted recipient snapshot';
COMMENT ON FUNCTION compliance.control_apply_ret(uuid,uuid,uuid,uuid,uuid,bytea,timestamptz,uuid,uuid,uuid,uuid,uuid)
IS 'Atomic RET: consent cache, active suppression, nonterminal recipient cancellation, IYS write job, append-only evidence, audit and outbox';

COMMIT;
