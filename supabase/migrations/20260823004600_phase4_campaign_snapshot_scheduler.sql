BEGIN;

-- A scheduler is a deployment-wide principal, never a tenant principal.  Its
-- login identity is provisioned outside migrations and receives this NOLOGIN
-- group role.  The BYPASSRLS definer owns one narrowly guarded workflow RPC;
-- runtime identities can never become a member of it.
CREATE ROLE svc_scheduler NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE app_workflow_definer NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION BYPASSRLS;
GRANT app_workflow_definer TO app_migrator;
ALTER DEFAULT PRIVILEGES FOR ROLE app_workflow_definer REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
COMMENT ON ROLE app_workflow_definer IS
    'NOLOGIN definer for guarded deployment-wide workflow claims; never a connection role';

GRANT USAGE ON SCHEMA platform TO svc_scheduler;
GRANT EXECUTE ON FUNCTION platform.runtime_integrity() TO svc_scheduler;

-- Real message acceptance already recognizes informational as a server-owned
-- campaign class.  Widen only the two stale persistence constraints.
SET LOCAL ROLE owner_messaging;
ALTER TABLE messaging.batches
    DROP CONSTRAINT batches_message_class,
    ADD CONSTRAINT batches_message_class CHECK (
        message_class IN ('commercial', 'informational', 'transactional', 'otp')
    );
ALTER TABLE messaging.messages
    DROP CONSTRAINT messages_class,
    ADD CONSTRAINT messages_class CHECK (
        message_class IN ('commercial', 'informational', 'transactional', 'otp')
    );

-- A campaign run request is the scheduler's durable, PII-free hand-off.  Its
-- site and epoch are immutable outbox identity evidence just like dispatch.
ALTER TABLE messaging.outbox
    DROP CONSTRAINT outbox_aggregate,
    DROP CONSTRAINT outbox_topic,
    DROP CONSTRAINT outbox_dispatch_epoch_shape,
    ADD CONSTRAINT outbox_aggregate CHECK (
        aggregate_type IN ('message', 'attempt', 'delivery', 'inbound', 'webhook', 'campaign')
    ),
    ADD CONSTRAINT outbox_topic CHECK (topic IN (
        'messages.accepted.v1', 'messages.cleared.v1', 'messages.quoted.v1',
        'messages.funded.v1', 'messages.dispatch.v1', 'messages.priority.otp.v1',
        'deliveries.received.v1', 'inbound.received.v1', 'consents.changed.v1',
        'audit.events.v1', 'webhooks.pending.v1', 'campaigns.run.requested.v1'
    )),
    ADD CONSTRAINT outbox_dispatch_epoch_shape CHECK (
        (topic IN ('messages.dispatch.v1', 'messages.priority.otp.v1', 'campaigns.run.requested.v1')
            AND deployment_epoch >= 1)
        OR
        (topic NOT IN ('messages.dispatch.v1', 'messages.priority.otp.v1', 'campaigns.run.requested.v1')
            AND deployment_epoch IS NULL)
    );
RESET ROLE;

-- The control-plane snapshot projection is ciphertext-only and bounded.  It is
-- evaluated/decrypted only by an injected finalizer (or the local/CI finalizer)
-- and is never part of the public HTTP response.
GRANT USAGE ON SCHEMA contacts TO owner_campaign;
GRANT SELECT ON contacts.contacts, contacts.lists, contacts.list_members,
    contacts.tags, contacts.contact_tags, contacts.segments,
    contacts.segment_versions, contacts.suppressions TO owner_campaign;
GRANT INSERT ON campaign.recipient_snapshots, campaign.recipient_snapshot_items TO owner_campaign;

SET LOCAL ROLE owner_contacts;
CREATE POLICY contacts_phase4_snapshot_owner ON contacts.contacts FOR SELECT TO owner_campaign
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY lists_phase4_snapshot_owner ON contacts.lists FOR SELECT TO owner_campaign
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY list_members_phase4_snapshot_owner ON contacts.list_members FOR SELECT TO owner_campaign
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY tags_phase4_snapshot_owner ON contacts.tags FOR SELECT TO owner_campaign
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY contact_tags_phase4_snapshot_owner ON contacts.contact_tags FOR SELECT TO owner_campaign
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY segments_phase4_snapshot_owner ON contacts.segments FOR SELECT TO owner_campaign
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY segment_versions_phase4_snapshot_owner ON contacts.segment_versions FOR SELECT TO owner_campaign
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY suppressions_phase4_snapshot_owner ON contacts.suppressions FOR SELECT TO owner_campaign
USING (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
RESET ROLE;

SET LOCAL ROLE owner_campaign;
CREATE POLICY snapshots_phase4_finalize_owner ON campaign.recipient_snapshots FOR INSERT TO owner_campaign
WITH CHECK (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());
CREATE POLICY snapshot_items_phase4_finalize_owner ON campaign.recipient_snapshot_items FOR INSERT TO owner_campaign
WITH CHECK (deployment_id = private.current_deployment_id() AND tenant_id = private.current_tenant_id());

CREATE FUNCTION campaign.control_snapshot_material(
    p_deployment_id uuid, p_tenant_id uuid, p_actor_id uuid, p_request_id uuid,
    p_campaign_id uuid, p_segment_version_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE result jsonb;
BEGIN
    PERFORM private.require_phase4_control_context(
        p_deployment_id, p_tenant_id, p_actor_id, p_request_id
    );
    SELECT pg_catalog.jsonb_build_object(
        'campaign_id', selected.id,
        'campaign_version', selected.version,
        'segment_version_id', segment_version.id,
        'template_version_id', selected.template_version_id,
        'policy_version', primary_template.policy_version,
        'brand_id', selected.brand_id,
        'sender_header_id', selected.sender_header_id,
        'message_class', selected.message_class,
        'rule_ast', segment_version.rule_ast,
        'variants', COALESCE((
            SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
                'id', variant.id,
                'template_version_id', variant.template_version_id,
                'weight', variant.weight,
                'body_ciphertext', template_version.body_ciphertext
            ) ORDER BY variant.id)
            FROM campaign.campaign_variants AS variant
            JOIN campaign.template_versions AS template_version
              ON template_version.tenant_id = variant.tenant_id
             AND template_version.id = variant.template_version_id
            WHERE variant.tenant_id = p_tenant_id
              AND variant.campaign_id = selected.id
        ), '[]'::jsonb),
        'contacts', COALESCE((
            SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
                'id', contact.id,
                'msisdn_ciphertext', contact.msisdn_ciphertext,
                'msisdn_token', pg_catalog.encode(contact.msisdn_token, 'hex'),
                'first_name_ciphertext', contact.first_name_ciphertext,
                'last_name_ciphertext', contact.last_name_ciphertext,
                'attributes_ciphertext', contact.attributes_ciphertext,
                'list_ids', COALESCE((
                    SELECT pg_catalog.jsonb_agg(member.list_id::text ORDER BY member.list_id)
                    FROM contacts.list_members AS member
                    WHERE member.tenant_id = p_tenant_id AND member.contact_id = contact.id
                ), '[]'::jsonb),
                'tags', COALESCE((
                    SELECT pg_catalog.jsonb_agg(tag.name ORDER BY tag.name, tag.id)
                    FROM contacts.contact_tags AS contact_tag
                    JOIN contacts.tags AS tag
                      ON tag.tenant_id = contact_tag.tenant_id AND tag.id = contact_tag.tag_id
                    WHERE contact_tag.tenant_id = p_tenant_id AND contact_tag.contact_id = contact.id
                ), '[]'::jsonb),
                'suppressed', contact.status = 'suppressed' OR EXISTS (
                    SELECT 1 FROM contacts.suppressions AS suppression
                    WHERE suppression.tenant_id = p_tenant_id
                      AND suppression.msisdn_token = contact.msisdn_token
                      AND suppression.lifted_at IS NULL
                      AND suppression.starts_at <= pg_catalog.statement_timestamp()
                      AND (suppression.expires_at IS NULL
                           OR suppression.expires_at > pg_catalog.statement_timestamp())
                ),
                'created_at', contact.created_at
            ) ORDER BY contact.id)
            FROM (
                SELECT candidate.*
                FROM contacts.contacts AS candidate
                WHERE candidate.tenant_id = p_tenant_id
                  AND candidate.status IN ('active', 'suppressed')
                ORDER BY candidate.id
                LIMIT 1001
            ) AS contact
        ), '[]'::jsonb)
    ) INTO result
    FROM campaign.campaigns AS selected
    JOIN campaign.template_versions AS primary_template
      ON primary_template.tenant_id = selected.tenant_id
     AND primary_template.id = selected.template_version_id
    JOIN contacts.segment_versions AS segment_version
      ON segment_version.tenant_id = selected.tenant_id
     AND segment_version.id = p_segment_version_id
    JOIN contacts.segments AS segment
      ON segment.tenant_id = segment_version.tenant_id
     AND segment.id = segment_version.segment_id
     AND segment.current_version = segment_version.version
     AND segment.status = 'active'
    WHERE selected.deployment_id = p_deployment_id
      AND selected.tenant_id = p_tenant_id
      AND selected.id = p_campaign_id
      AND selected.state IN ('draft', 'previewing');
    IF result IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'P0002', MESSAGE = 'snapshot material not found';
    END IF;
    RETURN result;
END;
$function$;

CREATE FUNCTION campaign.control_test_send_material(
    p_deployment_id uuid, p_tenant_id uuid, p_actor_id uuid, p_request_id uuid,
    p_campaign_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE result jsonb;
BEGIN
    PERFORM private.require_phase4_control_context(
        p_deployment_id, p_tenant_id, p_actor_id, p_request_id
    );
    SELECT pg_catalog.jsonb_build_object(
        'campaign_id', selected.id,
        'template_version_id', selected.template_version_id,
        'brand_id', selected.brand_id,
        'sender_header_id', selected.sender_header_id,
        'message_class', selected.message_class,
        'body_ciphertext', template_version.body_ciphertext
    ) INTO result
    FROM campaign.campaigns AS selected
    JOIN campaign.template_versions AS template_version
      ON template_version.tenant_id = selected.tenant_id
     AND template_version.id = selected.template_version_id
    WHERE selected.deployment_id = p_deployment_id
      AND selected.tenant_id = p_tenant_id
      AND selected.id = p_campaign_id
      AND selected.state IN (
        'draft', 'previewing', 'ready_for_review', 'approved', 'scheduled', 'paused'
      );
    IF result IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'P0002', MESSAGE = 'test send material not found';
    END IF;
    RETURN result;
END;
$function$;

CREATE FUNCTION campaign.control_finalize_snapshot(
    p_deployment_id uuid, p_tenant_id uuid, p_actor_id uuid, p_request_id uuid,
    p_snapshot_id uuid, p_campaign_id uuid, p_segment_version_id uuid,
    p_template_version_id uuid, p_expected_version bigint, p_policy_version text,
    p_price_version text, p_manifest_hash bytea, p_total_count bigint,
    p_eligible_count bigint, p_suppressed_count bigint, p_invalid_count bigint,
    p_items jsonb
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
    selected campaign.campaigns%ROWTYPE;
    segment_version contacts.segment_versions%ROWTYPE;
    item jsonb;
    item_token bytea;
    item_body_hash bytea;
    item_quote_hash bytea;
    expected_token bytea;
    item_contact uuid;
    item_variant uuid;
BEGIN
    PERFORM private.require_phase4_control_context(
        p_deployment_id, p_tenant_id, p_actor_id, p_request_id
    );
    IF p_snapshot_id IS NULL OR p_campaign_id IS NULL OR p_segment_version_id IS NULL
       OR p_template_version_id IS NULL OR p_expected_version < 1
       OR char_length(btrim(COALESCE(p_policy_version, ''))) NOT BETWEEN 1 AND 128
       OR char_length(btrim(COALESCE(p_price_version, ''))) NOT BETWEEN 1 AND 128
       OR pg_catalog.octet_length(p_manifest_hash) <> 32
       OR p_total_count NOT BETWEEN 1 AND 1000
       OR p_eligible_count NOT BETWEEN 1 AND 1000
       OR p_suppressed_count < 0 OR p_invalid_count < 0
       OR p_total_count <> p_eligible_count + p_suppressed_count + p_invalid_count
       OR pg_catalog.jsonb_typeof(p_items) IS DISTINCT FROM 'array'
       OR pg_catalog.jsonb_array_length(p_items) <> p_eligible_count
       OR pg_catalog.pg_column_size(p_items) > 2097152 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid snapshot evidence';
    END IF;

    SELECT campaign_row.* INTO selected
    FROM campaign.campaigns AS campaign_row
    WHERE campaign_row.deployment_id = p_deployment_id
      AND campaign_row.tenant_id = p_tenant_id
      AND campaign_row.id = p_campaign_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'P0002', MESSAGE = 'campaign not found';
    END IF;
    IF selected.version <> p_expected_version
       OR selected.state NOT IN ('draft', 'previewing')
       OR selected.template_version_id <> p_template_version_id
       OR EXISTS (
            SELECT 1 FROM campaign.recipient_snapshots AS existing
            WHERE existing.tenant_id = p_tenant_id AND existing.campaign_id = p_campaign_id
       ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'campaign snapshot conflict';
    END IF;
    SELECT version_row.* INTO segment_version
    FROM contacts.segment_versions AS version_row
    JOIN contacts.segments AS segment
      ON segment.tenant_id = version_row.tenant_id
     AND segment.id = version_row.segment_id
     AND segment.current_version = version_row.version
     AND segment.status = 'active'
    WHERE version_row.tenant_id = p_tenant_id
      AND version_row.id = p_segment_version_id;
    IF NOT FOUND OR NOT EXISTS (
        SELECT 1 FROM campaign.template_versions AS template_version
        WHERE template_version.tenant_id = p_tenant_id
          AND template_version.id = p_template_version_id
          AND template_version.policy_version = btrim(p_policy_version)
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'snapshot references are not current';
    END IF;
    IF (SELECT count(*) FROM pg_catalog.jsonb_array_elements(p_items))
       <> (SELECT count(DISTINCT value ->> 'contact_id')
           FROM pg_catalog.jsonb_array_elements(p_items)) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'duplicate snapshot contact';
    END IF;

    FOR item IN SELECT value FROM pg_catalog.jsonb_array_elements(p_items) LOOP
        IF pg_catalog.jsonb_typeof(item) IS DISTINCT FROM 'object'
           OR item - ARRAY[
                'contact_id', 'variant_id', 'recipient_token',
                'variables_ciphertext', 'rendered_body_hash', 'quote_hash'
              ] <> '{}'::jsonb
           OR NOT (item ?& ARRAY[
                'contact_id', 'variant_id', 'recipient_token',
                'variables_ciphertext', 'rendered_body_hash', 'quote_hash'
              ])
           OR pg_catalog.jsonb_typeof(item -> 'variables_ciphertext') IS DISTINCT FROM 'object'
           OR pg_catalog.pg_column_size(item -> 'variables_ciphertext') > 32768
           OR item ->> 'recipient_token' !~ '^[0-9a-f]{64}$'
           OR item ->> 'rendered_body_hash' !~ '^[0-9a-f]{64}$'
           OR item ->> 'quote_hash' !~ '^[0-9a-f]{64}$' THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid snapshot item';
        END IF;
        BEGIN
            item_contact := (item ->> 'contact_id')::uuid;
            item_variant := (item ->> 'variant_id')::uuid;
            item_token := pg_catalog.decode(item ->> 'recipient_token', 'hex');
            item_body_hash := pg_catalog.decode(item ->> 'rendered_body_hash', 'hex');
            item_quote_hash := pg_catalog.decode(item ->> 'quote_hash', 'hex');
        EXCEPTION WHEN invalid_text_representation OR data_exception THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid snapshot item encoding';
        END;
        SELECT contact.msisdn_token INTO expected_token
        FROM contacts.contacts AS contact
        WHERE contact.tenant_id = p_tenant_id
          AND contact.id = item_contact
          AND contact.status IN ('active', 'suppressed');
        IF NOT FOUND OR expected_token <> item_token OR NOT EXISTS (
            SELECT 1 FROM campaign.campaign_variants AS variant
            WHERE variant.tenant_id = p_tenant_id
              AND variant.campaign_id = p_campaign_id
              AND variant.id = item_variant
        ) THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'snapshot item tenant/reference mismatch';
        END IF;
    END LOOP;

    INSERT INTO campaign.recipient_snapshots(
        id, deployment_id, tenant_id, campaign_id, segment_version_id,
        template_version_id, policy_version, price_version, manifest_hash,
        total_count, eligible_count, suppressed_count, invalid_count, finalized_at
    ) VALUES (
        p_snapshot_id, p_deployment_id, p_tenant_id, p_campaign_id,
        p_segment_version_id, p_template_version_id, btrim(p_policy_version),
        btrim(p_price_version), p_manifest_hash, p_total_count, p_eligible_count,
        p_suppressed_count, p_invalid_count, pg_catalog.statement_timestamp()
    );
    FOR item IN SELECT value FROM pg_catalog.jsonb_array_elements(p_items) LOOP
        INSERT INTO campaign.recipient_snapshot_items(
            id, deployment_id, tenant_id, campaign_id, snapshot_id, contact_id,
            variant_id, recipient_token, variables_ciphertext,
            rendered_body_hash, quote_hash
        ) VALUES (
            gen_random_uuid(), p_deployment_id, p_tenant_id, p_campaign_id,
            p_snapshot_id, (item ->> 'contact_id')::uuid, (item ->> 'variant_id')::uuid,
            pg_catalog.decode(item ->> 'recipient_token', 'hex'),
            item -> 'variables_ciphertext',
            pg_catalog.decode(item ->> 'rendered_body_hash', 'hex'),
            pg_catalog.decode(item ->> 'quote_hash', 'hex')
        );
    END LOOP;
    RETURN campaign.control_get_snapshot(
        p_deployment_id, p_tenant_id, p_actor_id, p_request_id, p_campaign_id
    );
END;
$function$;
RESET ROLE;

REVOKE ALL ON FUNCTION campaign.control_snapshot_material(uuid,uuid,uuid,uuid,uuid,uuid),
    campaign.control_test_send_material(uuid,uuid,uuid,uuid,uuid),
    campaign.control_finalize_snapshot(
        uuid,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bigint,text,text,bytea,
        bigint,bigint,bigint,bigint,jsonb
    ) FROM PUBLIC, anon, authenticated, service_role;
GRANT USAGE ON SCHEMA campaign TO svc_control_api;
GRANT EXECUTE ON FUNCTION
    campaign.control_snapshot_material(uuid,uuid,uuid,uuid,uuid,uuid),
    campaign.control_test_send_material(uuid,uuid,uuid,uuid,uuid),
    campaign.control_finalize_snapshot(
        uuid,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bigint,text,text,bytea,
        bigint,bigint,bigint,bigint,jsonb
    ) TO svc_control_api;

-- Cross-tenant due-schedule selection requires BYPASSRLS, but the definer owns
-- only this function and receives only the exact table privileges it needs.
GRANT USAGE ON SCHEMA private, campaign, messaging, platform TO app_workflow_definer;
GRANT EXECUTE ON FUNCTION private.current_deployment_id(), private.current_tenant_id(),
    private.current_actor_id(), private.current_request_id() TO app_workflow_definer;
GRANT SELECT, UPDATE (state, version) ON campaign.campaigns TO app_workflow_definer;
GRANT SELECT, UPDATE (status, next_run_at) ON campaign.schedules TO app_workflow_definer;
GRANT SELECT ON campaign.recipient_snapshots, campaign.recipient_snapshot_items TO app_workflow_definer;
GRANT SELECT ON messaging.outbox TO app_workflow_definer;
GRANT INSERT ON campaign.transitions, messaging.outbox TO app_workflow_definer;
GRANT CREATE ON SCHEMA campaign TO app_workflow_definer;

SET LOCAL ROLE app_workflow_definer;
CREATE FUNCTION campaign.scheduler_claim_due(
    p_deployment_id uuid, p_actor_id uuid, p_request_id uuid,
    p_site_id uuid, p_deployment_epoch bigint, p_limit integer
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
    caller_role text := COALESCE(pg_catalog.current_setting('role', true), 'none');
    candidate record;
    event_id uuid;
    occurred timestamptz;
    event_payload jsonb;
    result jsonb := '[]'::jsonb;
BEGIN
    IF (caller_role <> 'none' AND caller_role <> 'svc_scheduler')
       OR (caller_role = 'none' AND (
            session_user IN ('postgres', 'supabase_admin', 'service_role')
            OR NOT pg_catalog.pg_has_role(session_user, 'svc_scheduler', 'USAGE')
            OR EXISTS (
                SELECT 1 FROM pg_catalog.pg_roles AS forbidden
                WHERE (forbidden.rolname LIKE 'owner\_%' ESCAPE '\'
                       OR forbidden.rolname IN (
                            'app_migrator', 'app_authz_definer',
                            'app_audit_definer', 'app_workflow_definer'
                       ))
                  AND pg_catalog.pg_has_role(session_user, forbidden.oid, 'MEMBER')
            )
       ))
       OR p_deployment_id IS NULL OR p_actor_id IS NULL OR p_request_id IS NULL
       OR p_site_id IS NULL OR p_deployment_epoch < 1 OR p_limit NOT BETWEEN 1 AND 100
       OR private.current_deployment_id() IS DISTINCT FROM p_deployment_id
       OR private.current_tenant_id() IS NOT NULL
       OR private.current_actor_id() IS DISTINCT FROM p_actor_id
       OR private.current_request_id() IS DISTINCT FROM p_request_id THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'unauthorized scheduler context';
    END IF;
    IF EXISTS (
        SELECT 1 FROM messaging.outbox AS prior
        WHERE prior.deployment_id = p_deployment_id
          AND prior.topic = 'campaigns.run.requested.v1'
          AND prior.deployment_epoch > p_deployment_epoch
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'scheduler epoch rollback';
    END IF;

    PERFORM pg_catalog.set_config('app.phase4_transition_guard', 'allowed', true);
    FOR candidate IN
        SELECT schedule.id AS schedule_id, schedule.tenant_id, schedule.campaign_id,
               schedule.next_run_at AS scheduled_at, snapshot.id AS snapshot_id,
               campaign.version AS campaign_version
        FROM campaign.schedules AS schedule
        JOIN campaign.campaigns AS campaign
          ON campaign.deployment_id = schedule.deployment_id
         AND campaign.tenant_id = schedule.tenant_id
         AND campaign.id = schedule.campaign_id
        JOIN campaign.recipient_snapshots AS snapshot
          ON snapshot.deployment_id = campaign.deployment_id
         AND snapshot.tenant_id = campaign.tenant_id
         AND snapshot.campaign_id = campaign.id
        WHERE schedule.deployment_id = p_deployment_id
          AND schedule.status = 'active'
          AND schedule.next_run_at IS NOT NULL
          AND schedule.next_run_at <= pg_catalog.statement_timestamp()
          AND campaign.state = 'scheduled'
          AND snapshot.finalized_at IS NOT NULL
          AND snapshot.eligible_count > 0
          AND (SELECT count(*) FROM campaign.recipient_snapshot_items AS item
               WHERE item.tenant_id = snapshot.tenant_id
                 AND item.snapshot_id = snapshot.id) = snapshot.eligible_count
        ORDER BY schedule.next_run_at, schedule.id
        FOR UPDATE OF schedule, campaign SKIP LOCKED
        LIMIT p_limit
    LOOP
        event_id := gen_random_uuid();
        occurred := pg_catalog.statement_timestamp();
        UPDATE campaign.campaigns
        SET state = 'reserving', version = version + 1
        WHERE deployment_id = p_deployment_id
          AND tenant_id = candidate.tenant_id
          AND id = candidate.campaign_id
          AND state = 'scheduled'
          AND version = candidate.campaign_version;
        IF NOT FOUND THEN
            CONTINUE;
        END IF;
        UPDATE campaign.schedules
        SET status = 'completed', next_run_at = NULL
        WHERE deployment_id = p_deployment_id
          AND tenant_id = candidate.tenant_id
          AND id = candidate.schedule_id;
        INSERT INTO campaign.transitions(
            id, deployment_id, tenant_id, campaign_id, from_state, to_state,
            actor_id, reason_code, request_id
        ) VALUES (
            gen_random_uuid(), p_deployment_id, candidate.tenant_id,
            candidate.campaign_id, 'scheduled', 'reserving', p_actor_id,
            'scheduler_due', gen_random_uuid()
        );
        event_payload := pg_catalog.jsonb_build_object(
            'event_id', event_id,
            'event_type', 'campaign.run.requested',
            'schema_version', 1,
            'deployment_id', p_deployment_id,
            'tenant_id', candidate.tenant_id,
            'aggregate_id', candidate.campaign_id,
            'correlation_id', p_request_id,
            'causation_id', NULL,
            'traceparent', NULL,
            'occurred_at', occurred,
            'payload', pg_catalog.jsonb_build_object(
                'campaign_id', candidate.campaign_id,
                'snapshot_id', candidate.snapshot_id,
                'schedule_id', candidate.schedule_id,
                'scheduled_at', candidate.scheduled_at,
                'site_id', p_site_id,
                'deployment_epoch', p_deployment_epoch
            )
        );
        INSERT INTO messaging.outbox(
            deployment_id, tenant_id, id, aggregate_type, aggregate_id,
            topic, partition_key, payload, deployment_epoch
        ) VALUES (
            p_deployment_id, candidate.tenant_id, event_id, 'campaign',
            candidate.campaign_id, 'campaigns.run.requested.v1',
            candidate.tenant_id::text || ':' || candidate.campaign_id::text,
            pg_catalog.convert_to(event_payload::text, 'UTF8'), p_deployment_epoch
        );
        result := result || pg_catalog.jsonb_build_array(pg_catalog.jsonb_build_object(
            'event_id', event_id,
            'tenant_id', candidate.tenant_id,
            'campaign_id', candidate.campaign_id,
            'snapshot_id', candidate.snapshot_id,
            'schedule_id', candidate.schedule_id,
            'scheduled_at', candidate.scheduled_at,
            'claimed_at', occurred,
            'site_id', p_site_id,
            'deployment_epoch', p_deployment_epoch
        ));
    END LOOP;
    RETURN result;
END;
$function$;
RESET ROLE;
REVOKE CREATE ON SCHEMA campaign FROM app_workflow_definer;
REVOKE ALL ON FUNCTION campaign.scheduler_claim_due(uuid,uuid,uuid,uuid,bigint,integer)
    FROM PUBLIC, anon, authenticated, service_role, svc_control_api, svc_ingest,
         svc_compliance, svc_billing, svc_routing, svc_dlr, svc_archive,
         svc_audit_writer;
GRANT USAGE ON SCHEMA campaign TO svc_scheduler;
GRANT EXECUTE ON FUNCTION campaign.scheduler_claim_due(uuid,uuid,uuid,uuid,bigint,integer)
    TO svc_scheduler;

COMMENT ON FUNCTION campaign.control_finalize_snapshot(
    uuid,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bigint,text,text,bytea,
    bigint,bigint,bigint,bigint,jsonb
) IS 'Atomically persists one immutable server-owned recipient, render, policy and price snapshot';
COMMENT ON FUNCTION campaign.scheduler_claim_due(uuid,uuid,uuid,uuid,bigint,integer)
IS 'Primary-site fenced due schedule claim: scheduled to reserving plus one PII-free durable run event';

COMMIT;
