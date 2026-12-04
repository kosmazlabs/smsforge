BEGIN;

-- Phase 3 compliance dispatch decision runtime writer.
-- Evaluates authoritative tenant jurisdiction, approved sender header, active
-- opt-out suppressions, consent state, and (for TR jurisdiction) active e-sign
-- authorization inside a narrow SECURITY DEFINER RPC owned by owner_compliance.
-- Callers receive EXECUTE only via svc_compliance; direct DML on
-- compliance.dispatch_decisions remains forbidden to every runtime role.

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

GRANT USAGE ON SCHEMA extensions, platform, messaging, contacts, iam TO owner_compliance;
GRANT EXECUTE ON FUNCTION extensions.digest(bytea, text) TO owner_compliance;

GRANT SELECT (id, deployment_id, status, jurisdiction_profile)
    ON platform.tenants TO owner_compliance;
GRANT SELECT (id, deployment_id, tenant_id, sender_header_id, brand_id, destination_token, message_class, request_hash, state)
    ON messaging.messages TO owner_compliance;
GRANT SELECT (id, deployment_id, tenant_id, msisdn_token, starts_at, expires_at, lifted_at)
    ON contacts.suppressions TO owner_compliance;
GRANT SELECT (id, deployment_id, tenant_id, user_id, verified_at, expires_at, revoked_at)
    ON iam.esign_sessions TO owner_compliance;

SET LOCAL ROLE owner_platform;
CREATE POLICY tenants_compliance_pipeline_read
ON platform.tenants
FOR SELECT TO owner_compliance
USING (
    deployment_id = private.current_deployment_id()
    AND id = private.current_tenant_id()
);
RESET ROLE;

SET LOCAL ROLE owner_messaging;
CREATE POLICY messages_compliance_pipeline_read
ON messaging.messages
FOR SELECT TO owner_compliance
USING (
    deployment_id = private.current_deployment_id()
    AND tenant_id = private.current_tenant_id()
);
RESET ROLE;

SET LOCAL ROLE owner_contacts;
CREATE POLICY suppressions_compliance_pipeline_read
ON contacts.suppressions
FOR SELECT TO owner_compliance
USING (
    deployment_id = private.current_deployment_id()
    AND tenant_id = private.current_tenant_id()
);
RESET ROLE;

SET LOCAL ROLE owner_iam;
CREATE POLICY esign_sessions_compliance_pipeline_read
ON iam.esign_sessions
FOR SELECT TO owner_compliance
USING (
    deployment_id = private.current_deployment_id()
    AND tenant_id = private.current_tenant_id()
);
RESET ROLE;

SET LOCAL ROLE owner_compliance;

CREATE POLICY dispatch_decisions_pipeline_owner_insert
ON compliance.dispatch_decisions
FOR INSERT TO owner_compliance
WITH CHECK (
    deployment_id = private.current_deployment_id()
    AND tenant_id = private.current_tenant_id()
);

CREATE POLICY sender_headers_compliance_pipeline_read
ON compliance.sender_headers
FOR SELECT TO owner_compliance
USING (
    deployment_id = private.current_deployment_id()
    AND tenant_id = private.current_tenant_id()
);

CREATE POLICY iys_consents_compliance_pipeline_read
ON compliance.iys_consents
FOR SELECT TO owner_compliance
USING (
    deployment_id = private.current_deployment_id()
    AND tenant_id = private.current_tenant_id()
);

CREATE FUNCTION compliance.pipeline_evaluate_message_decision_v1(
    p_tenant_id uuid,
    p_message_id uuid
)
RETURNS TABLE (
    snapshot_id uuid,
    decision text,
    reason_code text,
    policy_version text,
    decided_at timestamptz
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
    context_actor uuid := private.current_actor_id();
    context_request uuid := private.current_request_id();
    now_ts timestamptz := statement_timestamp();

    existing_row record;
    tenant_row record;
    msg_row record;
    consent_row record;

    header_approved boolean := false;
    is_suppressed boolean := false;
    esign_id uuid := NULL;

    v_decision text := 'allow';
    v_reason text := 'policy_cleared';
    v_policy text;
    v_consent_hash bytea := NULL;
    inserted_id uuid;
    inserted_at timestamptz;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR context_actor IS NULL OR context_request IS NULL OR p_message_id IS NULL
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_compliance', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid compliance pipeline context';
    END IF;

    -- Serialize concurrent evaluations for the same message so at most one immutable
    -- decision row is written per message.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtext('compliance_dispatch_decision_v1'),
        pg_catalog.hashtext(p_tenant_id::text || ':' || p_message_id::text)
    );

    SELECT candidate.id, candidate.decision, candidate.reason_code,
           candidate.policy_version, candidate.decided_at
      INTO existing_row
      FROM compliance.dispatch_decisions AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.aggregate_type = 'message'
       AND candidate.aggregate_id = p_message_id
     ORDER BY candidate.decided_at DESC, candidate.id DESC
     LIMIT 1;

    IF FOUND THEN
        RETURN QUERY SELECT existing_row.id, existing_row.decision, existing_row.reason_code,
                            existing_row.policy_version, existing_row.decided_at;
        RETURN;
    END IF;

    SELECT t.status, t.jurisdiction_profile
      INTO tenant_row
      FROM platform.tenants AS t
     WHERE t.deployment_id = context_deployment
       AND t.id = p_tenant_id
     LIMIT 1;

    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'tenant not found in compliance scope';
    END IF;

    SELECT m.id, m.sender_header_id, m.brand_id, m.destination_token,
           m.message_class, m.request_hash, m.state
      INTO msg_row
      FROM messaging.messages AS m
     WHERE m.deployment_id = context_deployment
       AND m.tenant_id = p_tenant_id
       AND m.id = p_message_id
     LIMIT 1;

    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'P0002', MESSAGE = 'message not found in compliance scope';
    END IF;

    v_policy := pg_catalog.lower(tenant_row.jurisdiction_profile) || '-policy-v1';

    -- Prepare mandatory consent_snapshot_hash for commercial/informational classes.
    IF msg_row.message_class IN ('commercial', 'informational') THEN
        IF msg_row.brand_id IS NOT NULL THEN
            SELECT c.id, c.status, c.cache_expires_at
              INTO consent_row
              FROM compliance.iys_consents AS c
             WHERE c.deployment_id = context_deployment
               AND c.tenant_id = p_tenant_id
               AND c.brand_id = msg_row.brand_id
               AND c.recipient_token = msg_row.destination_token
               AND c.consent_type = 'MESAJ'
             ORDER BY c.consent_occurred_at DESC, c.id DESC
             LIMIT 1;
        END IF;

        IF consent_row.id IS NOT NULL THEN
            v_consent_hash := extensions.digest(
                pg_catalog.convert_to(consent_row.id::text || ':' || consent_row.status, 'UTF8'),
                'sha256'
            );
        ELSE
            v_consent_hash := extensions.digest(
                pg_catalog.convert_to('no_consent_record:' || tenant_row.jurisdiction_profile || ':' || p_message_id::text, 'UTF8'),
                'sha256'
            );
        END IF;
    END IF;

    -- Gate 1: Active tenant
    IF tenant_row.status <> 'active' THEN
        v_decision := 'block';
        v_reason := 'tenant_not_active';
    END IF;

    -- Gate 2: Approved sender header
    IF v_decision = 'allow' THEN
        IF msg_row.sender_header_id IS NOT NULL THEN
            SELECT EXISTS (
                SELECT 1
                  FROM compliance.sender_headers AS h
                 WHERE h.deployment_id = context_deployment
                   AND h.tenant_id = p_tenant_id
                   AND h.id = msg_row.sender_header_id
                   AND h.status = 'approved'
            ) INTO header_approved;
        END IF;
        IF NOT header_approved THEN
            v_decision := 'block';
            v_reason := 'header_not_approved';
        END IF;
    END IF;

    -- Gate 3: Active opt-out / suppression list
    IF v_decision = 'allow' THEN
        SELECT EXISTS (
            SELECT 1
              FROM contacts.suppressions AS s
             WHERE s.deployment_id = context_deployment
               AND s.tenant_id = p_tenant_id
               AND s.msisdn_token = msg_row.destination_token
               AND s.lifted_at IS NULL
               AND s.starts_at <= now_ts
               AND (s.expires_at IS NULL OR s.expires_at > now_ts)
        ) INTO is_suppressed;
        IF is_suppressed THEN
            v_decision := 'block';
            v_reason := 'recipient_suppressed';
        END IF;
    END IF;

    -- Gate 4: Consent verification for commercial / informational classes
    IF v_decision = 'allow' AND msg_row.message_class IN ('commercial', 'informational') THEN
        IF consent_row.id IS NOT NULL AND consent_row.status = 'RET' THEN
            v_decision := 'block';
            v_reason := 'consent_denied';
        ELSIF tenant_row.jurisdiction_profile = 'TR' THEN
            IF consent_row.id IS NULL
               OR consent_row.status <> 'ONAY'
               OR consent_row.cache_expires_at <= now_ts THEN
                v_decision := 'block';
                v_reason := 'consent_denied';
            END IF;
        END IF;
    END IF;

    -- Gate 5: Jurisdiction TR immutable e-sign authorization hard gate
    IF v_decision = 'allow' AND tenant_row.jurisdiction_profile = 'TR' THEN
        SELECT es.id
          INTO esign_id
          FROM iam.esign_sessions AS es
         WHERE es.deployment_id = context_deployment
           AND es.tenant_id = p_tenant_id
           AND es.revoked_at IS NULL
           AND es.verified_at <= now_ts
           AND es.expires_at > now_ts
         ORDER BY es.verified_at DESC, es.id DESC
         LIMIT 1;
        IF esign_id IS NULL THEN
            v_decision := 'block';
            v_reason := 'esign_required';
        END IF;
    END IF;

    INSERT INTO compliance.dispatch_decisions (
        deployment_id,
        tenant_id,
        aggregate_type,
        aggregate_id,
        message_class,
        jurisdiction_code,
        decision,
        reason_code,
        policy_version,
        consent_snapshot_hash,
        content_snapshot_hash,
        authorization_session_id,
        decided_at
    ) VALUES (
        context_deployment,
        p_tenant_id,
        'message',
        p_message_id,
        msg_row.message_class,
        tenant_row.jurisdiction_profile,
        v_decision,
        v_reason,
        v_policy,
        v_consent_hash,
        msg_row.request_hash,
        esign_id,
        now_ts
    )
    RETURNING id, compliance.dispatch_decisions.decided_at
         INTO inserted_id, inserted_at;

    RETURN QUERY SELECT inserted_id, v_decision, v_reason, v_policy, inserted_at;
END;
$function$;

RESET ROLE;

REVOKE ALL ON FUNCTION compliance.pipeline_evaluate_message_decision_v1(uuid, uuid)
    FROM PUBLIC, anon, authenticated, service_role, svc_control_api,
         svc_ingest, svc_billing, svc_routing, svc_dlr, svc_archive;
GRANT EXECUTE ON FUNCTION compliance.pipeline_evaluate_message_decision_v1(uuid, uuid)
    TO svc_compliance;

COMMIT;
