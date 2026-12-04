BEGIN;

-- Specific IYS write jobs below are the durable integration work queue, not a
-- generic event outbox. consent.changed/webhook/audit publication must join the
-- canonical messaging.outbox transaction when that Phase 3 table is introduced.
GRANT USAGE ON SCHEMA platform, campaign, iam, objectstore TO owner_compliance;
GRANT REFERENCES ON TABLE platform.tenants, platform.brands TO owner_compliance;
GRANT REFERENCES ON TABLE campaign.campaigns, campaign.template_versions TO owner_compliance;
GRANT REFERENCES ON TABLE iam.esign_sessions TO owner_compliance;
GRANT REFERENCES ON TABLE objectstore.objects TO owner_compliance;
GRANT USAGE ON SCHEMA platform, objectstore TO owner_audit;
GRANT REFERENCES ON TABLE platform.tenants TO owner_audit;
GRANT REFERENCES ON TABLE objectstore.objects TO owner_audit;

SET LOCAL ROLE owner_compliance;

CREATE TABLE compliance.jurisdiction_profiles (
    code text PRIMARY KEY,
    hard_gates jsonb NOT NULL,
    suffix_reserved_chars integer NOT NULL,
    active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT jurisdiction_profiles_code CHECK (code IN ('TR', 'INTL')),
    CONSTRAINT jurisdiction_profiles_gates_object CHECK (jsonb_typeof(hard_gates) = 'object'),
    CONSTRAINT jurisdiction_profiles_suffix CHECK (suffix_reserved_chars >= 0 AND suffix_reserved_chars <= 10),
    CONSTRAINT jurisdiction_profiles_tr_active CHECK (code <> 'TR' OR active),
    CONSTRAINT jurisdiction_profiles_tr_hard_gates CHECK (
        code <> 'TR' OR hard_gates @> '{"esign":true,"kep":true,"iys_commercial":true,"verified_domain":true,"shortener_block":true,"audit_archive":true}'::jsonb
    )
);

INSERT INTO compliance.jurisdiction_profiles (code, hard_gates, suffix_reserved_chars) VALUES
    ('TR', '{"esign":true,"kep":true,"iys_commercial":true,"verified_domain":true,"shortener_block":true,"audit_archive":true}'::jsonb, 5),
    ('INTL', '{"audit_archive":true}'::jsonb, 0);

CREATE TABLE compliance.legal_rule_sets (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    jurisdiction_code text NOT NULL,
    version text NOT NULL,
    parameters jsonb NOT NULL,
    document_hash bytea NOT NULL,
    approved_by uuid NOT NULL,
    effective_from timestamptz NOT NULL,
    effective_until timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT legal_rule_sets_jurisdiction_fk FOREIGN KEY (jurisdiction_code)
        REFERENCES compliance.jurisdiction_profiles (code) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT legal_rule_sets_version_uidx UNIQUE (jurisdiction_code, version),
    CONSTRAINT legal_rule_sets_version_nonempty CHECK (btrim(version) <> ''),
    CONSTRAINT legal_rule_sets_parameters_object CHECK (jsonb_typeof(parameters) = 'object'),
    CONSTRAINT legal_rule_sets_document_hash_length CHECK (octet_length(document_hash) = 32),
    CONSTRAINT legal_rule_sets_window CHECK (effective_until IS NULL OR effective_until > effective_from)
);
CREATE INDEX legal_rule_sets_effective_idx
    ON compliance.legal_rule_sets (jurisdiction_code, effective_from DESC, effective_until);

CREATE TABLE compliance.iys_consents (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    brand_id uuid NOT NULL,
    recipient_token bytea NOT NULL,
    consent_type text NOT NULL DEFAULT 'MESAJ',
    status text NOT NULL,
    consent_occurred_at timestamptz NOT NULL,
    observed_at timestamptz NOT NULL,
    cache_expires_at timestamptz NOT NULL,
    source text NOT NULL,
    source_change_id text NOT NULL,
    sync_cursor_token bytea,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT iys_consents_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT iys_consents_brand_same_tenant_fk FOREIGN KEY (tenant_id, brand_id)
        REFERENCES platform.brands (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT iys_consents_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT iys_consents_recipient_uidx UNIQUE (tenant_id, brand_id, recipient_token, consent_type),
    CONSTRAINT iys_consents_recipient_length CHECK (octet_length(recipient_token) = 32),
    CONSTRAINT iys_consents_type CHECK (consent_type IN ('MESAJ', 'ARAMA', 'EPOSTA')),
    CONSTRAINT iys_consents_status CHECK (status IN ('ONAY', 'RET')),
    CONSTRAINT iys_consents_source CHECK (source IN ('iys_pull', 'iys_live', 'mo', 'consent_api', 'operator', 'reconciliation')),
    CONSTRAINT iys_consents_change_nonempty CHECK (btrim(source_change_id) <> ''),
    CONSTRAINT iys_consents_cursor_length CHECK (sync_cursor_token IS NULL OR octet_length(sync_cursor_token) = 32),
    CONSTRAINT iys_consents_time_order CHECK (
        observed_at >= consent_occurred_at - interval '5 minutes' AND cache_expires_at > observed_at
    )
);
CREATE INDEX iys_consents_dispatch_lookup_idx
    ON compliance.iys_consents (tenant_id, brand_id, recipient_token, status, cache_expires_at);

CREATE TABLE compliance.iys_sync_jobs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    brand_id uuid NOT NULL,
    kind text NOT NULL,
    status text NOT NULL DEFAULT 'pending',
    cursor_before_token bytea,
    cursor_after_token bytea,
    pulled_count integer NOT NULL DEFAULT 0,
    error_count integer NOT NULL DEFAULT 0,
    scheduled_at timestamptz NOT NULL,
    started_at timestamptz,
    completed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT iys_sync_jobs_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT iys_sync_jobs_brand_same_tenant_fk FOREIGN KEY (tenant_id, brand_id)
        REFERENCES platform.brands (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT iys_sync_jobs_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT iys_sync_jobs_kind CHECK (kind IN ('incremental_pull', 'daily_reconciliation', 'credential_probe')),
    CONSTRAINT iys_sync_jobs_status CHECK (status IN ('pending', 'running', 'completed', 'failed', 'cancelled')),
    CONSTRAINT iys_sync_jobs_cursor_lengths CHECK (
        (cursor_before_token IS NULL OR octet_length(cursor_before_token) = 32)
        AND (cursor_after_token IS NULL OR octet_length(cursor_after_token) = 32)
    ),
    CONSTRAINT iys_sync_jobs_counts CHECK (pulled_count >= 0 AND error_count >= 0),
    CONSTRAINT iys_sync_jobs_started_shape CHECK (status = 'pending' OR started_at IS NOT NULL),
    CONSTRAINT iys_sync_jobs_completed_shape CHECK (
        status NOT IN ('completed', 'failed', 'cancelled') OR completed_at IS NOT NULL
    )
);
CREATE INDEX iys_sync_jobs_due_idx ON compliance.iys_sync_jobs (status, scheduled_at, tenant_id, id);
CREATE INDEX iys_sync_jobs_lag_idx ON compliance.iys_sync_jobs (tenant_id, brand_id, completed_at DESC)
    WHERE status = 'completed' AND kind = 'incremental_pull';

CREATE TABLE compliance.iys_sync_errors (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    sync_job_id uuid NOT NULL,
    safe_error_code text NOT NULL,
    retryable boolean NOT NULL,
    source_record_hash bytea,
    occurred_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT iys_sync_errors_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT iys_sync_errors_job_same_tenant_fk FOREIGN KEY (tenant_id, sync_job_id)
        REFERENCES compliance.iys_sync_jobs (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT iys_sync_errors_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT iys_sync_errors_code_format CHECK (safe_error_code ~ '^[a-z][a-z0-9_]{1,62}$'),
    CONSTRAINT iys_sync_errors_hash_length CHECK (source_record_hash IS NULL OR octet_length(source_record_hash) = 32)
);
CREATE INDEX iys_sync_errors_job_idx ON compliance.iys_sync_errors (tenant_id, sync_job_id, occurred_at, id);

CREATE TABLE compliance.iys_write_jobs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    brand_id uuid NOT NULL,
    recipient_token bytea NOT NULL,
    desired_status text NOT NULL,
    source_event_id text NOT NULL,
    occurred_at timestamptz NOT NULL,
    request_hash bytea NOT NULL,
    status text NOT NULL DEFAULT 'pending',
    attempt_count integer NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    provider_change_id text,
    last_error_code text,
    completed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT iys_write_jobs_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT iys_write_jobs_brand_same_tenant_fk FOREIGN KEY (tenant_id, brand_id)
        REFERENCES platform.brands (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT iys_write_jobs_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT iys_write_jobs_event_uidx UNIQUE (tenant_id, source_event_id),
    CONSTRAINT iys_write_jobs_recipient_length CHECK (octet_length(recipient_token) = 32),
    CONSTRAINT iys_write_jobs_ret_only CHECK (desired_status = 'RET'),
    CONSTRAINT iys_write_jobs_event_nonempty CHECK (btrim(source_event_id) <> ''),
    CONSTRAINT iys_write_jobs_request_hash_length CHECK (octet_length(request_hash) = 32),
    CONSTRAINT iys_write_jobs_status CHECK (status IN ('pending', 'in_flight', 'retry', 'completed', 'dead_letter')),
    CONSTRAINT iys_write_jobs_attempts CHECK (attempt_count >= 0),
    CONSTRAINT iys_write_jobs_error_format CHECK (last_error_code IS NULL OR last_error_code ~ '^[a-z][a-z0-9_]{1,62}$'),
    CONSTRAINT iys_write_jobs_completed_shape CHECK ((status = 'completed') = (completed_at IS NOT NULL))
);
CREATE INDEX iys_write_jobs_due_idx
    ON compliance.iys_write_jobs (next_attempt_at, tenant_id, id)
    WHERE status IN ('pending', 'retry');

CREATE TABLE compliance.opt_out_events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    brand_id uuid NOT NULL,
    recipient_token bytea NOT NULL,
    source text NOT NULL,
    source_event_id text NOT NULL,
    keyword_code text,
    occurred_at timestamptz NOT NULL,
    committed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    cancelled_recipient_count integer NOT NULL DEFAULT 0,
    iys_write_job_id uuid NOT NULL,
    effect_manifest_hash bytea NOT NULL,
    CONSTRAINT opt_out_events_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT opt_out_events_brand_same_tenant_fk FOREIGN KEY (tenant_id, brand_id)
        REFERENCES platform.brands (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT opt_out_events_iys_job_same_tenant_fk FOREIGN KEY (tenant_id, iys_write_job_id)
        REFERENCES compliance.iys_write_jobs (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT opt_out_events_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT opt_out_events_source_uidx UNIQUE (tenant_id, source_event_id),
    CONSTRAINT opt_out_events_recipient_length CHECK (octet_length(recipient_token) = 32),
    CONSTRAINT opt_out_events_source CHECK (source IN ('mo', 'iys_pull', 'consent_api', 'operator')),
    CONSTRAINT opt_out_events_source_nonempty CHECK (btrim(source_event_id) <> ''),
    CONSTRAINT opt_out_events_keyword CHECK (keyword_code IS NULL OR keyword_code IN ('RET', 'IPTAL', 'CIKIS')),
    CONSTRAINT opt_out_events_time_order CHECK (committed_at >= occurred_at - interval '5 minutes'),
    CONSTRAINT opt_out_events_cancelled_nonnegative CHECK (cancelled_recipient_count >= 0),
    CONSTRAINT opt_out_events_manifest_length CHECK (octet_length(effect_manifest_hash) = 32)
);
CREATE INDEX opt_out_events_dispatch_lookup_idx
    ON compliance.opt_out_events (tenant_id, brand_id, recipient_token, committed_at DESC);

CREATE TABLE compliance.content_policies (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    version text NOT NULL,
    rule_type text NOT NULL,
    rule_config jsonb NOT NULL,
    action text NOT NULL,
    active_from timestamptz NOT NULL,
    active_until timestamptz,
    approved_by uuid NOT NULL,
    approval_reason text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT content_policies_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT content_policies_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT content_policies_version_uidx UNIQUE (tenant_id, version, rule_type),
    CONSTRAINT content_policies_version_nonempty CHECK (btrim(version) <> ''),
    CONSTRAINT content_policies_type CHECK (rule_type IN ('shortener', 'verified_domain', 'prohibited_content', 'brand_similarity', 'classification')),
    CONSTRAINT content_policies_config_object CHECK (jsonb_typeof(rule_config) = 'object'),
    CONSTRAINT content_policies_action CHECK (action IN ('block', 'review')),
    CONSTRAINT content_policies_window CHECK (active_until IS NULL OR active_until > active_from),
    CONSTRAINT content_policies_approval_nonempty CHECK (btrim(approval_reason) <> '')
);
CREATE INDEX content_policies_active_idx ON compliance.content_policies (tenant_id, rule_type, active_from DESC, active_until);

CREATE TABLE compliance.shortener_domains (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    version text NOT NULL,
    normalized_domain text NOT NULL,
    source_document_hash bytea NOT NULL,
    approved_by uuid NOT NULL,
    effective_from timestamptz NOT NULL,
    effective_until timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT shortener_domains_version_uidx UNIQUE (version, normalized_domain),
    CONSTRAINT shortener_domains_version_nonempty CHECK (btrim(version) <> ''),
    CONSTRAINT shortener_domains_domain_format CHECK (
        normalized_domain = lower(normalized_domain)
        AND normalized_domain ~ '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$'
    ),
    CONSTRAINT shortener_domains_document_hash_length CHECK (octet_length(source_document_hash) = 32),
    CONSTRAINT shortener_domains_window CHECK (effective_until IS NULL OR effective_until > effective_from)
);
CREATE INDEX shortener_domains_active_idx ON compliance.shortener_domains (normalized_domain, effective_from DESC, effective_until);

CREATE TABLE compliance.content_reviews (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    target_type text NOT NULL,
    target_id uuid NOT NULL,
    body_hash bytea NOT NULL,
    policy_version text NOT NULL,
    reason_code text NOT NULL,
    status text NOT NULL DEFAULT 'pending',
    reviewer_actor_id uuid,
    decision_reason text,
    decided_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT content_reviews_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT content_reviews_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT content_reviews_target_uidx UNIQUE (tenant_id, target_type, target_id, body_hash, policy_version),
    CONSTRAINT content_reviews_target_type CHECK (target_type IN ('template_version', 'campaign', 'message')),
    CONSTRAINT content_reviews_body_hash_length CHECK (octet_length(body_hash) = 32),
    CONSTRAINT content_reviews_policy_nonempty CHECK (btrim(policy_version) <> ''),
    CONSTRAINT content_reviews_reason_format CHECK (reason_code ~ '^[a-z][a-z0-9_]{1,62}$'),
    CONSTRAINT content_reviews_status CHECK (status IN ('pending', 'approved', 'rejected')),
    CONSTRAINT content_reviews_decision_shape CHECK (
        (status = 'pending' AND reviewer_actor_id IS NULL AND decision_reason IS NULL AND decided_at IS NULL)
        OR (status IN ('approved', 'rejected') AND reviewer_actor_id IS NOT NULL AND btrim(decision_reason) <> '' AND decided_at IS NOT NULL)
    )
);
CREATE INDEX content_reviews_queue_idx ON compliance.content_reviews (status, created_at, tenant_id, id);

CREATE TABLE compliance.kep_evidence (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    purpose text NOT NULL,
    direction text NOT NULL,
    provider_message_id_token bytea NOT NULL,
    counterparty_token bytea NOT NULL,
    headers_hash bytea NOT NULL,
    body_hash bytea NOT NULL,
    attachment_manifest_hash bytea NOT NULL,
    content_hash bytea NOT NULL,
    evidence_object_id uuid NOT NULL,
    provider_occurred_at timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT kep_evidence_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT kep_evidence_object_same_tenant_fk FOREIGN KEY (tenant_id, evidence_object_id)
        REFERENCES objectstore.objects (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT kep_evidence_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT kep_evidence_provider_uidx UNIQUE (tenant_id, provider_message_id_token, content_hash),
    CONSTRAINT kep_evidence_purpose CHECK (purpose IN ('onboarding', 'sender_header', 'contract', 'official_notification')),
    CONSTRAINT kep_evidence_direction CHECK (direction IN ('inbound', 'outbound')),
    CONSTRAINT kep_evidence_hash_lengths CHECK (
        octet_length(provider_message_id_token) = 32
        AND octet_length(counterparty_token) = 32
        AND octet_length(headers_hash) = 32
        AND octet_length(body_hash) = 32
        AND octet_length(attachment_manifest_hash) = 32
        AND octet_length(content_hash) = 32
    ),
    CONSTRAINT kep_evidence_recording_order CHECK (recorded_at >= provider_occurred_at - interval '5 minutes')
);
CREATE INDEX kep_evidence_time_idx ON compliance.kep_evidence (tenant_id, provider_occurred_at DESC, id);

CREATE TABLE compliance.esign_verifications (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    esign_session_id uuid NOT NULL,
    challenge_token bytea NOT NULL,
    payload_hash bytea NOT NULL,
    certificate_hash bytea NOT NULL,
    timestamp_hash bytea NOT NULL,
    ocsp_response_hash bytea NOT NULL,
    evidence_object_id uuid NOT NULL,
    verified_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT esign_verifications_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT esign_verifications_session_same_tenant_fk FOREIGN KEY (tenant_id, esign_session_id)
        REFERENCES iam.esign_sessions (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT esign_verifications_object_same_tenant_fk FOREIGN KEY (tenant_id, evidence_object_id)
        REFERENCES objectstore.objects (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT esign_verifications_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT esign_verifications_session_uidx UNIQUE (tenant_id, esign_session_id),
    CONSTRAINT esign_verifications_hash_lengths CHECK (
        octet_length(challenge_token) = 32
        AND octet_length(payload_hash) = 32
        AND octet_length(certificate_hash) = 32
        AND octet_length(timestamp_hash) = 32
        AND octet_length(ocsp_response_hash) = 32
    )
);

CREATE TABLE compliance.dispatch_decisions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    aggregate_type text NOT NULL,
    aggregate_id uuid NOT NULL,
    message_class text NOT NULL,
    jurisdiction_code text NOT NULL,
    decision text NOT NULL,
    reason_code text NOT NULL,
    policy_version text NOT NULL,
    consent_snapshot_hash bytea,
    content_snapshot_hash bytea NOT NULL,
    authorization_session_id uuid,
    decided_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT dispatch_decisions_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT dispatch_decisions_jurisdiction_fk FOREIGN KEY (jurisdiction_code)
        REFERENCES compliance.jurisdiction_profiles (code) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT dispatch_decisions_authorization_same_tenant_fk FOREIGN KEY (tenant_id, authorization_session_id)
        REFERENCES iam.esign_sessions (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT dispatch_decisions_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT dispatch_decisions_aggregate_type CHECK (aggregate_type IN ('message', 'campaign_recipient', 'test_send')),
    CONSTRAINT dispatch_decisions_class CHECK (message_class IN ('commercial', 'transactional', 'informational', 'otp')),
    CONSTRAINT dispatch_decisions_decision CHECK (decision IN ('allow', 'block', 'review')),
    CONSTRAINT dispatch_decisions_reason_format CHECK (reason_code ~ '^[a-z][a-z0-9_]{1,62}$'),
    CONSTRAINT dispatch_decisions_policy_nonempty CHECK (btrim(policy_version) <> ''),
    CONSTRAINT dispatch_decisions_hash_lengths CHECK (
        (consent_snapshot_hash IS NULL OR octet_length(consent_snapshot_hash) = 32)
        AND octet_length(content_snapshot_hash) = 32
    ),
    CONSTRAINT dispatch_decisions_commercial_consent CHECK (
        message_class NOT IN ('commercial', 'informational') OR consent_snapshot_hash IS NOT NULL
    ),
    CONSTRAINT dispatch_decisions_tr_allow_esign CHECK (
        jurisdiction_code <> 'TR' OR decision <> 'allow' OR authorization_session_id IS NOT NULL
    )
);
CREATE INDEX dispatch_decisions_aggregate_idx
    ON compliance.dispatch_decisions (tenant_id, aggregate_type, aggregate_id, decided_at DESC, id);

ALTER TABLE compliance.jurisdiction_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance.jurisdiction_profiles FORCE ROW LEVEL SECURITY;
ALTER TABLE compliance.legal_rule_sets ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance.legal_rule_sets FORCE ROW LEVEL SECURITY;
ALTER TABLE compliance.iys_consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance.iys_consents FORCE ROW LEVEL SECURITY;
ALTER TABLE compliance.iys_sync_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance.iys_sync_jobs FORCE ROW LEVEL SECURITY;
ALTER TABLE compliance.iys_sync_errors ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance.iys_sync_errors FORCE ROW LEVEL SECURITY;
ALTER TABLE compliance.iys_write_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance.iys_write_jobs FORCE ROW LEVEL SECURITY;
ALTER TABLE compliance.opt_out_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance.opt_out_events FORCE ROW LEVEL SECURITY;
ALTER TABLE compliance.content_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance.content_policies FORCE ROW LEVEL SECURITY;
ALTER TABLE compliance.shortener_domains ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance.shortener_domains FORCE ROW LEVEL SECURITY;
ALTER TABLE compliance.content_reviews ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance.content_reviews FORCE ROW LEVEL SECURITY;
ALTER TABLE compliance.kep_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance.kep_evidence FORCE ROW LEVEL SECURITY;
ALTER TABLE compliance.esign_verifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance.esign_verifications FORCE ROW LEVEL SECURITY;
ALTER TABLE compliance.dispatch_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance.dispatch_decisions FORCE ROW LEVEL SECURITY;

CREATE FUNCTION compliance.reject_immutable_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'compliance evidence/version rows are immutable';
END;
$$;
REVOKE ALL ON FUNCTION compliance.reject_immutable_mutation() FROM PUBLIC;

CREATE FUNCTION compliance.preserve_iys_ret()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN
    IF TG_OP = 'DELETE' AND OLD.status = 'RET' THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'IYS RET consent cannot be deleted';
    END IF;
    IF TG_OP = 'UPDATE' AND OLD.status = 'RET' AND NEW.status <> 'RET' THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'IYS RET consent cannot be downgraded to ONAY';
    END IF;
    RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END;
$$;
REVOKE ALL ON FUNCTION compliance.preserve_iys_ret() FROM PUBLIC;

CREATE TRIGGER jurisdiction_profiles_immutable
BEFORE UPDATE OR DELETE ON compliance.jurisdiction_profiles
FOR EACH ROW EXECUTE FUNCTION compliance.reject_immutable_mutation();
CREATE TRIGGER iys_consents_ret_precedence
BEFORE UPDATE OR DELETE ON compliance.iys_consents
FOR EACH ROW EXECUTE FUNCTION compliance.preserve_iys_ret();

CREATE TRIGGER legal_rule_sets_immutable
BEFORE UPDATE OR DELETE ON compliance.legal_rule_sets
FOR EACH ROW EXECUTE FUNCTION compliance.reject_immutable_mutation();
CREATE TRIGGER opt_out_events_immutable
BEFORE UPDATE OR DELETE ON compliance.opt_out_events
FOR EACH ROW EXECUTE FUNCTION compliance.reject_immutable_mutation();
CREATE TRIGGER content_policies_immutable
BEFORE UPDATE OR DELETE ON compliance.content_policies
FOR EACH ROW EXECUTE FUNCTION compliance.reject_immutable_mutation();
CREATE TRIGGER shortener_domains_immutable
BEFORE UPDATE OR DELETE ON compliance.shortener_domains
FOR EACH ROW EXECUTE FUNCTION compliance.reject_immutable_mutation();
CREATE TRIGGER kep_evidence_immutable
BEFORE UPDATE OR DELETE ON compliance.kep_evidence
FOR EACH ROW EXECUTE FUNCTION compliance.reject_immutable_mutation();
CREATE TRIGGER esign_verifications_immutable
BEFORE UPDATE OR DELETE ON compliance.esign_verifications
FOR EACH ROW EXECUTE FUNCTION compliance.reject_immutable_mutation();
CREATE TRIGGER dispatch_decisions_immutable
BEFORE UPDATE OR DELETE ON compliance.dispatch_decisions
FOR EACH ROW EXECUTE FUNCTION compliance.reject_immutable_mutation();

COMMENT ON TABLE compliance.iys_write_jobs IS 'IYS RET integration jobs only; not the canonical domain-event/webhook outbox';
COMMENT ON TABLE compliance.opt_out_events IS 'Append-only RET commit manifest; local suppression and campaign cancellation are transaction preconditions';
COMMENT ON TABLE compliance.dispatch_decisions IS 'Append-only server-side class, jurisdiction, consent, content and e-sign gate result';

RESET ROLE;

SET LOCAL ROLE owner_audit;

CREATE TABLE audit.evidence_manifests (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    evidence_id text NOT NULL,
    sequence bigint NOT NULL,
    event_type text NOT NULL,
    aggregate_type text NOT NULL,
    aggregate_id uuid NOT NULL,
    event_occurred_at timestamptz NOT NULL,
    requested_at timestamptz NOT NULL,
    generated_at timestamptz NOT NULL,
    payload_hash bytea NOT NULL,
    previous_hash bytea,
    chain_hash bytea NOT NULL,
    evidence_object_id uuid NOT NULL,
    object_version_token bytea NOT NULL,
    retention_until timestamptz NOT NULL,
    legal_hold boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT evidence_manifests_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT evidence_manifests_object_same_tenant_fk FOREIGN KEY (tenant_id, evidence_object_id)
        REFERENCES objectstore.objects (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT evidence_manifests_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT evidence_manifests_evidence_uidx UNIQUE (tenant_id, evidence_id),
    CONSTRAINT evidence_manifests_sequence_uidx UNIQUE (tenant_id, sequence),
    CONSTRAINT evidence_manifests_id_nonempty CHECK (btrim(evidence_id) <> ''),
    CONSTRAINT evidence_manifests_sequence_positive CHECK (sequence > 0),
    CONSTRAINT evidence_manifests_event_format CHECK (event_type ~ '^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$'),
    CONSTRAINT evidence_manifests_aggregate_type CHECK (aggregate_type IN ('message', 'campaign', 'consent', 'kep', 'esign', 'audit_export')),
    CONSTRAINT evidence_manifests_hash_lengths CHECK (
        octet_length(payload_hash) = 32
        AND (previous_hash IS NULL OR octet_length(previous_hash) = 32)
        AND octet_length(chain_hash) = 32
        AND octet_length(object_version_token) = 32
    ),
    CONSTRAINT evidence_manifests_first_link CHECK ((sequence = 1) = (previous_hash IS NULL)),
    CONSTRAINT evidence_manifests_sla CHECK (
        generated_at >= requested_at AND generated_at <= requested_at + interval '30 minutes'
    ),
    CONSTRAINT evidence_manifests_retention CHECK (retention_until >= generated_at + interval '3 years')
);
CREATE INDEX evidence_manifests_aggregate_idx
    ON audit.evidence_manifests (tenant_id, aggregate_type, aggregate_id, event_occurred_at DESC, id);
CREATE INDEX evidence_manifests_retention_idx
    ON audit.evidence_manifests (retention_until, tenant_id, id) WHERE NOT legal_hold;

CREATE TABLE audit.worm_mutation_attempts (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    evidence_manifest_id uuid NOT NULL,
    operation text NOT NULL,
    actor_type text NOT NULL,
    actor_id uuid NOT NULL,
    reason_code text NOT NULL,
    request_id uuid NOT NULL,
    attempted_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    outcome text NOT NULL DEFAULT 'blocked',
    CONSTRAINT worm_mutation_attempts_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT worm_mutation_attempts_manifest_same_tenant_fk FOREIGN KEY (tenant_id, evidence_manifest_id)
        REFERENCES audit.evidence_manifests (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT worm_mutation_attempts_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT worm_mutation_attempts_request_uidx UNIQUE (request_id),
    CONSTRAINT worm_mutation_attempts_operation CHECK (operation IN ('update', 'delete', 'shorten_retention', 'release_legal_hold')),
    CONSTRAINT worm_mutation_attempts_actor_type CHECK (actor_type IN ('user', 'service_account', 'operator')),
    CONSTRAINT worm_mutation_attempts_reason_format CHECK (reason_code ~ '^[a-z][a-z0-9_]{1,62}$'),
    CONSTRAINT worm_mutation_attempts_blocked CHECK (outcome = 'blocked')
);
CREATE INDEX worm_mutation_attempts_manifest_idx
    ON audit.worm_mutation_attempts (tenant_id, evidence_manifest_id, attempted_at DESC, id);

ALTER TABLE audit.evidence_manifests ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.evidence_manifests FORCE ROW LEVEL SECURITY;
ALTER TABLE audit.worm_mutation_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.worm_mutation_attempts FORCE ROW LEVEL SECURITY;

CREATE FUNCTION audit.reject_evidence_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'WORM evidence metadata is immutable';
END;
$$;
REVOKE ALL ON FUNCTION audit.reject_evidence_mutation() FROM PUBLIC;
CREATE TRIGGER evidence_manifests_immutable
BEFORE UPDATE OR DELETE ON audit.evidence_manifests
FOR EACH ROW EXECUTE FUNCTION audit.reject_evidence_mutation();
CREATE TRIGGER worm_mutation_attempts_immutable
BEFORE UPDATE OR DELETE ON audit.worm_mutation_attempts
FOR EACH ROW EXECUTE FUNCTION audit.reject_evidence_mutation();

COMMENT ON TABLE audit.evidence_manifests IS 'Hash-chain manifest bound to a versioned Object-Lock COMPLIANCE object';
COMMENT ON TABLE audit.worm_mutation_attempts IS 'Append-only application/object-store mutation denial evidence';

RESET ROLE;

REVOKE REFERENCES ON TABLE platform.tenants, platform.brands FROM owner_compliance;
REVOKE REFERENCES ON TABLE campaign.campaigns, campaign.template_versions FROM owner_compliance;
REVOKE REFERENCES ON TABLE iam.esign_sessions FROM owner_compliance;
REVOKE REFERENCES ON TABLE objectstore.objects FROM owner_compliance;
REVOKE USAGE ON SCHEMA platform, campaign, iam, objectstore FROM owner_compliance;
REVOKE REFERENCES ON TABLE platform.tenants FROM owner_audit;
REVOKE REFERENCES ON TABLE objectstore.objects FROM owner_audit;
REVOKE USAGE ON SCHEMA platform, objectstore FROM owner_audit;

COMMIT;
